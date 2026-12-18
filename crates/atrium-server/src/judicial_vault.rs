//! Serviço do cofre de credenciais judiciais por workspace.
//!
//! Orquestra [`atrium_security::JudicialCredentialVault`] com persistência
//! cifrada AES-256-GCM em
//! `<ATRIUM_DATA_DIR>/workspaces/<workspaceId>/judicial-credentials.json`
//! (`0600`, gravação atômica), estado anti-replay de TOTP por credencial
//! (`judicial-credentials-totp.json`, somente contadores inteiros, `0600`) e
//! trilha de auditoria sem segredos (`judicial-credentials-audit.jsonl`,
//! `0600`, limitada).
//!
//! Nenhum segredo (PFX, base64, senha, segredo base32, URI `otpauth://` ou
//! código TOTP) aparece em `Debug`, respostas HTTP, erros ou auditoria.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atrium_judicial::a1::{load_a1_identity, A1CertificateMetadata};
use atrium_judicial::redact_secrets;
pub use atrium_security::MAX_ENVELOPE_BYTES;
use atrium_security::{
    constant_time_eq_str, generate_credential_id, CertificateCredential, CertificateMetadata,
    CredentialMetadata, EncryptionKey, JudicialCredential, JudicialCredentialEnvelope,
    JudicialCredentialVault, NewJudicialCredential, SecretString, SecurityError, TotpCredential,
    TotpReplayGuard, MAX_METADATA_FIELD_CHARS,
};
use atrium_storage::atomic::{atomic_write_bytes, ensure_private_dir, read_to_string_limited};
use atrium_storage::{validate_workspace_id, DEFAULT_WORKSPACE_ID};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ports::Clock;
use crate::timefmt::format_iso8601_utc;

/// Nome do envelope cifrado do cofre dentro do diretório do workspace.
pub const VAULT_FILE_NAME: &str = "judicial-credentials.json";
/// Nome da trilha de auditoria sem segredos do cofre.
pub const VAULT_AUDIT_FILE_NAME: &str = "judicial-credentials-audit.jsonl";
/// Nome do arquivo de contadores anti-replay TOTP por credencial (sem segredos).
pub const VAULT_TOTP_STATE_FILE_NAME: &str = "judicial-credentials-totp.json";
/// Subdiretório de workspaces sob `ATRIUM_DATA_DIR`.
pub const WORKSPACES_DIR_NAME: &str = "workspaces";
/// Limite do corpo JSON de `POST /api/judicial/credentials` (2 MiB, comporta
/// certificado A1/PFX de até 1 MiB em base64 + metadados).
pub const CREDENTIALS_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Teto padrão seguro do envelope cifrado do cofre (10 MiB, alinhado a
/// `ServerConfig::DEFAULT_MAX_STATE_BYTES` e estritamente abaixo de
/// [`MAX_ENVELOPE_BYTES`]).
pub const DEFAULT_MAX_VAULT_ENVELOPE_BYTES: usize = 10 * 1024 * 1024;
/// Limite de linhas mantidas na trilha de auditoria do cofre.
pub const MAX_AUDIT_ENTRIES: usize = 1000;
const MAX_AUDIT_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTP_STATE_BYTES: usize = 512 * 1024;
const MAX_AUDIT_FIELD_CHARS: usize = 120;

/// Erro tipado do cofre judicial (mensagens públicas seguras, sem segredos).
#[derive(Debug, Error)]
pub enum VaultError {
    /// Entrada recusada pela validação (HTTP 400).
    #[error("{0}")]
    InvalidInput(String),
    /// Credencial não encontrada (HTTP 404).
    #[error("Credencial judicial não encontrada.")]
    NotFound,
    /// Envelope não pôde ser aberto com a chave vigente (HTTP 500).
    #[error("Não foi possível abrir o cofre de credenciais com a chave configurada.")]
    DecryptionFailed,
    /// Envelope pertence a outro workspace (HTTP 403).
    #[error("Cofre de credenciais incompatível com o workspace da sessão.")]
    WorkspaceMismatch,
    /// Envelope do cofre excedeu o teto seguro configurado (HTTP 413).
    #[error("O cofre de credenciais excedeu o limite seguro de tamanho.")]
    VaultTooLarge,
    /// Falha interna de E/S ou trava (HTTP 500).
    #[error("Não foi possível acessar o cofre de credenciais.")]
    Io,
}

/// Metadados públicos de uma credencial judicial (sem PFX, senha, segredo
/// base32 ou URI `otpauth://`).
///
/// Emite um único nome por conceito (`oab`, `hasPfx`) — sem duplicar aliases no
/// mesmo objeto JSON — e aceita `oabNumber`/`hasCertificate` apenas na
/// desserialização, evitando erros `duplicate field` em consumidores `serde`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicCredentialMetadata {
    pub id: String,
    pub label: String,
    pub portal: String,
    #[serde(alias = "oabNumber")]
    pub oab: String,
    pub oab_uf: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub holder_name: Option<String>,
    #[serde(alias = "hasCertificate")]
    pub has_pfx: bool,
    pub has_totp: bool,
    #[serde(skip_serializing_if = "CertificateMetadata::is_empty", default)]
    pub certificate: CertificateMetadata,
    pub created_at: String,
    pub updated_at: String,
}

impl From<CredentialMetadata> for PublicCredentialMetadata {
    fn from(meta: CredentialMetadata) -> Self {
        Self {
            id: meta.id,
            label: meta.label,
            portal: meta.portal,
            oab: meta.oab_number,
            oab_uf: meta.oab_uf,
            holder_name: meta.holder_name,
            has_pfx: meta.has_certificate,
            has_totp: meta.has_totp,
            certificate: meta.certificate,
            created_at: meta.created_at,
            updated_at: meta.updated_at,
        }
    }
}

/// Mascara o número da OAB preservando apenas os 3 últimos dígitos (quando
/// houver mais de 3).
pub fn mask_oab(number: &str, uf: &str) -> String {
    let digits: String = number
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect();
    if digits.is_empty() {
        return String::new();
    }
    let suffix = if digits.len() > 3 {
        let start = digits.len() - 3;
        format!("***{}", &digits[start..])
    } else {
        "***".to_string()
    };
    let uf_clean = uf.trim().to_ascii_uppercase();
    if uf_clean.is_empty() {
        format!("OAB {suffix}")
    } else {
        format!("OAB/{uf_clean} {suffix}")
    }
}

/// Entrada de criação/atualização de credencial judicial. Todos os campos
/// sensíveis são redigidos em `Debug` e limpos no `Drop`.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpsertCredentialInput {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub portal: String,
    #[serde(default, alias = "oabNumber", alias = "oab_number")]
    pub oab: String,
    #[serde(default, alias = "oab_uf")]
    pub oab_uf: String,
    #[serde(default, alias = "holder_name")]
    pub holder_name: Option<String>,
    #[serde(default, alias = "pfx_base64")]
    pub pfx_base64: Option<String>,
    #[serde(default, alias = "pfx_file_name")]
    pub pfx_file_name: Option<String>,
    #[serde(
        default,
        alias = "password",
        alias = "certificate_password",
        alias = "pfxPassword"
    )]
    pub certificate_password: Option<String>,
    #[serde(default, alias = "totp_secret")]
    pub totp_secret: Option<String>,
    #[serde(
        default,
        alias = "otpauthUri",
        alias = "otpauth_uri",
        alias = "totp_uri"
    )]
    pub totp_uri: Option<String>,
    #[serde(default, alias = "qr_payload")]
    pub qr_payload: Option<String>,
    #[serde(default, alias = "totp_code", alias = "verificationCode")]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub metadata: Option<CertificateMetadata>,
}

impl std::fmt::Debug for UpsertCredentialInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |value: &Option<String>| {
            value
                .as_deref()
                .filter(|text| !text.trim().is_empty())
                .map(|_| "<redigido>")
        };
        f.debug_struct("UpsertCredentialInput")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("portal", &self.portal)
            .field("oab_present", &!self.oab.trim().is_empty())
            .field("oab_uf", &self.oab_uf)
            .field("holder_name_present", &self.holder_name.is_some())
            .field("pfx_base64", &redact(&self.pfx_base64))
            .field("pfx_file_name_present", &self.pfx_file_name.is_some())
            .field("certificate_password", &redact(&self.certificate_password))
            .field("totp_secret", &redact(&self.totp_secret))
            .field("totp_uri", &redact(&self.totp_uri))
            .field("qr_payload", &redact(&self.qr_payload))
            .field("totp_code", &redact(&self.totp_code))
            .field("metadata", &self.metadata)
            .finish()
    }
}

impl Drop for UpsertCredentialInput {
    fn drop(&mut self) {
        if let Some(secret) = self.pfx_base64.as_mut() {
            secret.clear();
        }
        if let Some(secret) = self.certificate_password.as_mut() {
            secret.clear();
        }
        if let Some(secret) = self.totp_secret.as_mut() {
            secret.clear();
        }
        if let Some(secret) = self.totp_uri.as_mut() {
            secret.clear();
        }
        if let Some(secret) = self.qr_payload.as_mut() {
            secret.clear();
        }
        if let Some(secret) = self.totp_code.as_mut() {
            secret.clear();
        }
    }
}

/// Evento da trilha de auditoria do cofre (zero segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultAuditEntry {
    pub action: String,
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    pub portal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    pub timestamp: String,
}

fn sanitize_audit_field(raw: &str) -> String {
    raw.chars()
        .filter(|character| !character.is_control())
        .take(MAX_AUDIT_FIELD_CHARS)
        .collect::<String>()
        .trim()
        .to_string()
}

fn normalize_workspace(workspace_id: &str) -> Result<String, VaultError> {
    let candidate = if workspace_id.trim().is_empty() {
        DEFAULT_WORKSPACE_ID
    } else {
        workspace_id.trim()
    };
    validate_workspace_id(candidate)
        .map_err(|_| VaultError::InvalidInput("Identificador de workspace inválido.".to_string()))
}

/// Resolve o diretório do cofre em `<ATRIUM_DATA_DIR>/workspaces/<workspaceId>`,
/// garantindo que o identificador seja estrito e não permita travessia.
pub fn workspace_vault_dir(data_dir: &Path, workspace_id: &str) -> Result<PathBuf, VaultError> {
    let valid_id = normalize_workspace(workspace_id)?;
    let workspaces_root = data_dir.join(WORKSPACES_DIR_NAME);
    let target = workspaces_root.join(&valid_id);
    let boundary_ok = target
        .strip_prefix(&workspaces_root)
        .map(|relative| {
            let mut components = relative.components();
            matches!(components.next(), Some(std::path::Component::Normal(_)))
                && components.next().is_none()
        })
        .unwrap_or(false);
    if !boundary_ok {
        return Err(VaultError::InvalidInput(
            "Caminho de workspace inválido.".to_string(),
        ));
    }
    Ok(target)
}

/// Caminho do envelope cifrado `judicial-credentials.json` do workspace.
pub fn vault_file_path(data_dir: &Path, workspace_id: &str) -> Result<PathBuf, VaultError> {
    Ok(workspace_vault_dir(data_dir, workspace_id)?.join(VAULT_FILE_NAME))
}

/// Caminho da trilha de auditoria sem segredos do workspace.
pub fn vault_audit_path(data_dir: &Path, workspace_id: &str) -> Result<PathBuf, VaultError> {
    Ok(workspace_vault_dir(data_dir, workspace_id)?.join(VAULT_AUDIT_FILE_NAME))
}

/// Caminho do estado anti-replay TOTP do workspace (apenas passos numéricos).
pub fn vault_totp_state_path(data_dir: &Path, workspace_id: &str) -> Result<PathBuf, VaultError> {
    Ok(workspace_vault_dir(data_dir, workspace_id)?.join(VAULT_TOTP_STATE_FILE_NAME))
}

fn non_empty_trimmed(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn strip_data_url_base64(raw: &str) -> String {
    let trimmed = raw.trim();
    let body = match trimmed.split_once(',') {
        Some((prefix, rest))
            if prefix
                .get(..5)
                .is_some_and(|head| head.eq_ignore_ascii_case("data:"))
                && prefix.to_ascii_lowercase().contains(";base64") =>
        {
            rest
        }
        _ => trimmed,
    };
    body.chars().filter(|c| !c.is_whitespace()).collect()
}

fn map_security_error(error: SecurityError) -> VaultError {
    match error {
        SecurityError::InvalidCredential(message) | SecurityError::InvalidInput(message) => {
            VaultError::InvalidInput(message)
        }
        SecurityError::CredentialWorkspaceMismatch => VaultError::WorkspaceMismatch,
        SecurityError::DecryptionFailed
        | SecurityError::InvalidEnvelope
        | SecurityError::UnsupportedEnvelopeVersion
        | SecurityError::UnsupportedAlgorithm => VaultError::DecryptionFailed,
        SecurityError::SecurityIo(_) | SecurityError::InstanceLocked { .. } => VaultError::Io,
        _ => VaultError::InvalidInput("Dados da credencial judicial inválidos.".to_string()),
    }
}

fn parse_totp_inputs(input: &UpsertCredentialInput) -> Result<Option<TotpCredential>, VaultError> {
    let mut parsed: Vec<TotpCredential> = Vec::new();
    if let Some(secret) = non_empty_trimmed(&input.totp_secret) {
        parsed.push(TotpCredential::from_secret(secret).map_err(map_security_error)?);
    }
    if let Some(uri) = non_empty_trimmed(&input.totp_uri) {
        parsed.push(TotpCredential::from_otpauth_uri(uri).map_err(map_security_error)?);
    }
    if let Some(qr) = non_empty_trimmed(&input.qr_payload) {
        parsed.push(TotpCredential::from_qr_payload(qr).map_err(map_security_error)?);
    }
    let Some(first) = parsed.first() else {
        return Ok(None);
    };
    let expected = first.secret_base32();
    for candidate in parsed.iter().skip(1) {
        if !constant_time_eq_str(expected, candidate.secret_base32()) {
            return Err(VaultError::InvalidInput(
                "Segredo TOTP, URI otpauth e payload QR informados são divergentes.".to_string(),
            ));
        }
    }
    let chosen = parsed
        .iter()
        .find(|item| item.otpauth_uri().is_some())
        .unwrap_or(first)
        .clone();
    Ok(Some(chosen))
}

fn sanitize_metadata_field(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_METADATA_FIELD_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Converte metadados mascarados extraídos pelo decodificador pure-Rust A1 em
/// [`CertificateMetadata`] do cofre, respeitando sanitização e limites de tamanho.
pub(crate) fn a1_metadata_to_certificate_metadata(
    meta: &A1CertificateMetadata,
) -> CertificateMetadata {
    CertificateMetadata {
        algorithm: sanitize_metadata_field(&meta.key_algorithm),
        not_before: sanitize_metadata_field(&meta.not_before),
        not_after: sanitize_metadata_field(&meta.not_after),
        holder_masked: sanitize_metadata_field(&meta.subject_masked),
        issuer: sanitize_metadata_field(&meta.issuer),
        fingerprint_sha256_masked: sanitize_metadata_field(&meta.sha256_fingerprint_masked),
        has_private_key: Some(meta.has_private_key),
    }
}

fn parse_certificate_input(
    input: &UpsertCredentialInput,
    now_unix: i64,
) -> Result<Option<(CertificateCredential, CertificateMetadata)>, VaultError> {
    let Some(raw_pfx) = non_empty_trimmed(&input.pfx_base64) else {
        return Ok(None);
    };
    let cleaned = SecretString::new(strip_data_url_base64(raw_pfx));
    if cleaned.is_empty() {
        return Ok(None);
    }
    let password = input.certificate_password.clone().unwrap_or_default();
    let credential = CertificateCredential::from_pfx_base64(cleaned.expose_secret(), password)
        .map_err(map_security_error)?;
    let identity =
        load_a1_identity(credential.pfx(), credential.password(), now_unix).map_err(|error| {
            let mut safe = redact_secrets(&error.message, &[cleaned.expose_secret()]);
            if credential.password().chars().count() >= 4 {
                safe = redact_secrets(&safe, &[credential.password()]);
            }
            VaultError::InvalidInput(safe)
        })?;
    let metadata = a1_metadata_to_certificate_metadata(identity.metadata());
    metadata.validate().map_err(map_security_error)?;
    Ok(Some((credential, metadata)))
}

/// Garante permissão `0700` (no Unix) em `data_dir`, `data_dir/workspaces` e
/// `data_dir/workspaces/<workspaceId>`.
fn ensure_vault_dirs(data_dir: &Path, workspace_id: &str) -> Result<PathBuf, VaultError> {
    let dir = workspace_vault_dir(data_dir, workspace_id)?;
    let workspaces_root = data_dir.join(WORKSPACES_DIR_NAME);
    ensure_private_dir(data_dir).map_err(|_| VaultError::Io)?;
    ensure_private_dir(&workspaces_root).map_err(|_| VaultError::Io)?;
    ensure_private_dir(&dir).map_err(|_| VaultError::Io)?;
    Ok(dir)
}

/// Lê no máximo `max_bytes` de um arquivo regular sem TOCTOU entre `stat` e
/// `read`. Retorna `Ok(None)` se o arquivo não existir e `Err(VaultTooLarge)` se
/// exceder `max_bytes`.
fn read_file_bytes_limited(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, VaultError> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(VaultError::Io),
    };
    let meta = file.metadata().map_err(|_| VaultError::Io)?;
    if !meta.is_file() {
        return Err(VaultError::Io);
    }
    let mut bytes = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|_| VaultError::Io)?;
    if bytes.len() > max_bytes {
        return Err(VaultError::VaultTooLarge);
    }
    Ok(Some(bytes))
}

/// Serviço thread-safe do cofre de credenciais judiciais.
///
/// Para mutações fora do servidor (ex.: CLI), o chamador deve adquirir
/// [`atrium_storage::WorkspaceLock`] sobre `data_dir` antes de invocar
/// `upsert`, `remove` ou `verify_totp`.
pub struct JudicialVaultService {
    data_dir: PathBuf,
    key: EncryptionKey,
    clock: Arc<dyn Clock>,
    max_envelope_bytes: usize,
    lock: Mutex<()>,
}

impl std::fmt::Debug for JudicialVaultService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JudicialVaultService")
            .field("data_dir", &self.data_dir)
            .field("max_envelope_bytes", &self.max_envelope_bytes)
            .finish_non_exhaustive()
    }
}

impl JudicialVaultService {
    /// Cria o serviço com o diretório de dados, chave AES-256-GCM, relógio e
    /// teto padrão seguro ([`DEFAULT_MAX_VAULT_ENVELOPE_BYTES`]).
    pub fn new(data_dir: impl Into<PathBuf>, key: EncryptionKey, clock: Arc<dyn Clock>) -> Self {
        Self {
            data_dir: data_dir.into(),
            key,
            clock,
            max_envelope_bytes: DEFAULT_MAX_VAULT_ENVELOPE_BYTES,
            lock: Mutex::new(()),
        }
    }

    /// Ajusta o teto máximo do envelope cifrado gravado em `upsert`, sempre
    /// limitado a `1..=MAX_ENVELOPE_BYTES`.
    pub fn with_max_envelope_bytes(mut self, max_bytes: usize) -> Self {
        self.max_envelope_bytes = max_bytes.clamp(1, MAX_ENVELOPE_BYTES);
        self
    }

    /// Teto configurado para gravação do envelope cifrado em bytes.
    pub fn max_envelope_bytes(&self) -> usize {
        self.max_envelope_bytes
    }

    fn now_iso(&self) -> String {
        format_iso8601_utc(self.clock.now_unix())
    }

    fn now_ms(&self) -> u64 {
        self.clock.now_unix_ms()
    }

    fn load_vault_locked(
        &self,
        workspace_id: &str,
    ) -> Result<(JudicialCredentialVault, bool), VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let path = vault_file_path(&self.data_dir, &valid_ws)?;
        let Some(bytes) = read_file_bytes_limited(&path, MAX_ENVELOPE_BYTES)? else {
            let empty = JudicialCredentialVault::new(&valid_ws).map_err(map_security_error)?;
            return Ok((empty, false));
        };
        let envelope =
            JudicialCredentialEnvelope::from_json_bytes(&bytes).map_err(map_security_error)?;
        let vault = JudicialCredentialVault::open(&envelope, &self.key, &valid_ws)
            .map_err(map_security_error)?;
        Ok((vault, true))
    }

    fn save_vault_locked(
        &self,
        workspace_id: &str,
        vault: &JudicialCredentialVault,
        updated_at: &str,
        max_bytes: usize,
    ) -> Result<(), VaultError> {
        let path = vault_file_path(&self.data_dir, workspace_id)?;
        let envelope = vault
            .seal(&self.key, updated_at)
            .map_err(map_security_error)?;
        let bytes = envelope.to_json_bytes().map_err(map_security_error)?;
        let effective_limit = max_bytes.min(MAX_ENVELOPE_BYTES);
        if bytes.len() > effective_limit {
            return Err(VaultError::VaultTooLarge);
        }
        ensure_vault_dirs(&self.data_dir, workspace_id)?;
        atomic_write_bytes(&path, &bytes).map_err(|_| VaultError::Io)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    fn load_totp_steps_locked(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, u64>, VaultError> {
        let path = vault_totp_state_path(&self.data_dir, workspace_id)?;
        let Some(text) =
            read_to_string_limited(&path, MAX_TOTP_STATE_BYTES).map_err(|_| VaultError::Io)?
        else {
            return Ok(BTreeMap::new());
        };
        serde_json::from_str(&text).map_err(|_| VaultError::Io)
    }

    fn save_totp_steps_locked(
        &self,
        workspace_id: &str,
        steps: &BTreeMap<String, u64>,
    ) -> Result<(), VaultError> {
        let dir = ensure_vault_dirs(&self.data_dir, workspace_id)?;
        let path = dir.join(VAULT_TOTP_STATE_FILE_NAME);
        let bytes = serde_json::to_vec_pretty(steps).map_err(|_| VaultError::Io)?;
        atomic_write_bytes(&path, &bytes).map_err(|_| VaultError::Io)
    }

    fn append_audit_locked(
        &self,
        workspace_id: &str,
        entry: VaultAuditEntry,
    ) -> Result<(), VaultError> {
        let dir = ensure_vault_dirs(&self.data_dir, workspace_id)?;
        let path = dir.join(VAULT_AUDIT_FILE_NAME);
        let existing =
            read_to_string_limited(&path, MAX_AUDIT_FILE_BYTES).map_err(|_| VaultError::Io)?;
        let mut lines: Vec<String> = existing
            .map(|text| {
                text.lines()
                    .filter(|line| !line.trim().is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let line = serde_json::to_string(&entry).map_err(|_| VaultError::Io)?;
        lines.push(line);
        if lines.len() > MAX_AUDIT_ENTRIES {
            let excess = lines.len() - MAX_AUDIT_ENTRIES;
            lines.drain(0..excess);
        }
        let mut output = lines.join("\n");
        output.push('\n');
        atomic_write_bytes(&path, output.as_bytes()).map_err(|_| VaultError::Io)
    }

    /// Lista apenas metadados públicos (redigidos) das credenciais do workspace.
    pub fn list(&self, workspace_id: &str) -> Result<Vec<PublicCredentialMetadata>, VaultError> {
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let (vault, exists) = self.load_vault_locked(workspace_id)?;
        if !exists {
            return Ok(Vec::new());
        }
        Ok(vault
            .list_metadata()
            .into_iter()
            .map(PublicCredentialMetadata::from)
            .collect())
    }

    /// Carrega uma credencial completa exclusivamente em memória (uso interno
    /// de diagnóstico/coleta — nunca serializar em resposta HTTP).
    pub fn get_credential(
        &self,
        workspace_id: &str,
        id: &str,
    ) -> Result<Option<JudicialCredential>, VaultError> {
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let (vault, exists) = self.load_vault_locked(workspace_id)?;
        if !exists {
            return Ok(None);
        }
        Ok(vault.get(id).cloned())
    }

    /// Cria ou atualiza uma credencial judicial, grava o envelope cifrado
    /// atomicamente (`0600`) e registra auditoria sem segredos.
    ///
    /// Devolve `(metadados_redigidos, criada)`.
    pub fn upsert(
        &self,
        workspace_id: &str,
        input: UpsertCredentialInput,
        actor: &str,
    ) -> Result<(PublicCredentialMetadata, bool), VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let now_unix = self.clock.now_unix();
        let incoming_certificate = parse_certificate_input(&input, now_unix)?;
        if incoming_certificate.is_none()
            && non_empty_trimmed(&input.certificate_password).is_some()
        {
            return Err(VaultError::InvalidInput(
                "Para definir ou alterar a senha do certificado, envie o arquivo PFX em base64."
                    .to_string(),
            ));
        }
        let incoming_totp = parse_totp_inputs(&input)?;

        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let (mut vault, _) = self.load_vault_locked(&valid_ws)?;

        let requested_id = non_empty_trimmed(&input.id).map(str::to_string);
        let existing = requested_id
            .as_deref()
            .and_then(|id| vault.get(id).cloned());
        let created = existing.is_none();

        let id = match requested_id {
            Some(id) => id,
            None => generate_credential_id().map_err(map_security_error)?,
        };

        let (certificate, totp, metadata, created_at, totp_secret_changed) = match &existing {
            Some(prev) => {
                let (cert, meta) = match incoming_certificate {
                    Some((new_cert, extracted_meta)) => (Some(new_cert), extracted_meta),
                    None if prev.certificate.is_some() => {
                        (prev.certificate.clone(), prev.metadata.clone())
                    }
                    None => (
                        None,
                        input
                            .metadata
                            .clone()
                            .unwrap_or_else(|| prev.metadata.clone()),
                    ),
                };
                let (next_totp, secret_changed) = match incoming_totp {
                    Some(new_totp) => {
                        let changed = prev.totp.as_ref().is_none_or(|old| {
                            !constant_time_eq_str(old.secret_base32(), new_totp.secret_base32())
                        });
                        (Some(new_totp), changed)
                    }
                    None => (prev.totp.clone(), false),
                };
                (
                    cert,
                    next_totp,
                    meta,
                    prev.created_at.clone(),
                    secret_changed,
                )
            }
            None => {
                let (cert, meta) = match incoming_certificate {
                    Some((new_cert, extracted_meta)) => (Some(new_cert), extracted_meta),
                    None => (None, input.metadata.clone().unwrap_or_default()),
                };
                (cert, incoming_totp, meta, self.now_iso(), true)
            }
        };

        let now_iso = self.now_iso();
        let now_ms = self.now_ms();
        let credential = JudicialCredential::create(NewJudicialCredential {
            id,
            label: input.label.clone(),
            portal: input.portal.clone(),
            oab_number: input.oab.clone(),
            oab_uf: input.oab_uf.clone(),
            holder_name: input.holder_name.clone(),
            certificate,
            totp,
            metadata,
            created_at,
            updated_at: now_iso.clone(),
        })
        .map_err(map_security_error)?;

        let mut steps = self.load_totp_steps_locked(&valid_ws)?;
        let mut steps_dirty = false;
        if let Some(code) = non_empty_trimmed(&input.totp_code) {
            let Some(totp_cred) = &credential.totp else {
                return Err(VaultError::InvalidInput(
                    "Não há segredo TOTP configurado para verificar o código informado."
                        .to_string(),
                ));
            };
            let initial_step = if totp_secret_changed {
                None
            } else {
                steps.get(&credential.id).copied()
            };
            let mut replay_guard = TotpReplayGuard::new(initial_step);
            let consumed = totp_cred
                .verify_and_consume(&mut replay_guard, code, now_ms)
                .map_err(|_| {
                    VaultError::InvalidInput("Código TOTP inválido ou já utilizado.".to_string())
                })?;
            steps.insert(credential.id.clone(), consumed);
            steps_dirty = true;
        } else if totp_secret_changed && steps.remove(&credential.id).is_some() {
            steps_dirty = true;
        }

        let public_meta = PublicCredentialMetadata::from(credential.metadata());
        vault
            .save(credential, &now_iso)
            .map_err(map_security_error)?;
        self.save_vault_locked(&valid_ws, &vault, &now_iso, self.max_envelope_bytes)?;
        if steps_dirty {
            self.save_totp_steps_locked(&valid_ws, &steps)?;
        }

        let action = if created {
            "credential.created"
        } else {
            "credential.updated"
        };
        let _ = self.append_audit_locked(
            &valid_ws,
            VaultAuditEntry {
                action: action.to_string(),
                actor: sanitize_audit_field(actor),
                credential_id: Some(public_meta.id.clone()),
                portal: public_meta.portal.clone(),
                label: Some(sanitize_audit_field(&public_meta.label)),
                outcome: Some("ok".to_string()),
                timestamp: now_iso,
            },
        );
        Ok((public_meta, created))
    }

    /// Remove/revoga uma credencial por identificador. Devolve `true` se existia.
    pub fn remove(&self, workspace_id: &str, id: &str, actor: &str) -> Result<bool, VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let (mut vault, exists) = self.load_vault_locked(&valid_ws)?;
        if !exists {
            return Ok(false);
        }
        let Some(existing) = vault.get(id).cloned() else {
            return Ok(false);
        };
        if !vault.remove(id) {
            return Ok(false);
        }
        let now_iso = self.now_iso();
        self.save_vault_locked(&valid_ws, &vault, &now_iso, MAX_ENVELOPE_BYTES)?;
        let mut steps = self.load_totp_steps_locked(&valid_ws)?;
        if steps.remove(&existing.id).is_some() {
            self.save_totp_steps_locked(&valid_ws, &steps)?;
        }
        let _ = self.append_audit_locked(
            &valid_ws,
            VaultAuditEntry {
                action: "credential.deleted".to_string(),
                actor: sanitize_audit_field(actor),
                credential_id: Some(existing.id),
                portal: existing.portal,
                label: Some(sanitize_audit_field(&existing.label)),
                outcome: Some("ok".to_string()),
                timestamp: now_iso,
            },
        );
        Ok(true)
    }

    /// Verifica um código TOTP contra o segredo da credencial com anti-replay
    /// persistido. Nunca devolve o segredo.
    pub fn verify_totp(
        &self,
        workspace_id: &str,
        id: &str,
        code: &str,
        actor: &str,
    ) -> Result<bool, VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let (vault, exists) = self.load_vault_locked(&valid_ws)?;
        if !exists {
            return Err(VaultError::NotFound);
        }
        let Some(credential) = vault.get(id) else {
            return Err(VaultError::NotFound);
        };
        let Some(totp) = &credential.totp else {
            return Err(VaultError::InvalidInput(
                "Esta credencial não possui segredo TOTP configurado.".to_string(),
            ));
        };
        let mut steps = self.load_totp_steps_locked(&valid_ws)?;
        let mut replay_guard = TotpReplayGuard::new(steps.get(&credential.id).copied());
        let now_ms = self.now_ms();
        let valid = match totp.verify_and_consume(&mut replay_guard, code, now_ms) {
            Ok(step) => {
                steps.insert(credential.id.clone(), step);
                self.save_totp_steps_locked(&valid_ws, &steps)?;
                true
            }
            Err(_) => false,
        };
        let _ = self.append_audit_locked(
            &valid_ws,
            VaultAuditEntry {
                action: "credential.totp_verified".to_string(),
                actor: sanitize_audit_field(actor),
                credential_id: Some(credential.id.clone()),
                portal: credential.portal.clone(),
                label: Some(sanitize_audit_field(&credential.label)),
                outcome: Some(if valid { "valid" } else { "invalid" }.to_string()),
                timestamp: self.now_iso(),
            },
        );
        Ok(valid)
    }

    /// Pré-checa um código TOTP respeitando o anti-replay já persistido, sem
    /// consumir o passo (usado pelo diagnóstico somente leitura para evitar
    /// impedir uma validação subsequente em `/totp/verify`).
    pub fn check_totp_readonly(
        &self,
        workspace_id: &str,
        id: &str,
        code: &str,
    ) -> Result<bool, VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let (vault, exists) = self.load_vault_locked(&valid_ws)?;
        if !exists {
            return Err(VaultError::NotFound);
        }
        let Some(credential) = vault.get(id) else {
            return Err(VaultError::NotFound);
        };
        let Some(totp) = &credential.totp else {
            return Err(VaultError::InvalidInput(
                "Esta credencial não possui segredo TOTP configurado.".to_string(),
            ));
        };
        let steps = self.load_totp_steps_locked(&valid_ws)?;
        let replay_guard = TotpReplayGuard::new(steps.get(&credential.id).copied());
        Ok(totp.check(&replay_guard, code, self.now_ms()))
    }

    /// Registra na trilha de auditoria um diagnóstico somente leitura, sem
    /// gravar segredos nem dados processuais.
    pub fn record_diagnose_audit(
        &self,
        workspace_id: &str,
        actor: &str,
        credential_id: Option<&str>,
        portal: &str,
        outcome: &str,
    ) {
        let Ok(valid_ws) = normalize_workspace(workspace_id) else {
            return;
        };
        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        let _ = self.append_audit_locked(
            &valid_ws,
            VaultAuditEntry {
                action: "collector.diagnosed".to_string(),
                actor: sanitize_audit_field(actor),
                credential_id: credential_id.map(sanitize_audit_field),
                portal: sanitize_audit_field(portal),
                label: None,
                outcome: Some(sanitize_audit_field(outcome)),
                timestamp: self.now_iso(),
            },
        );
    }

    /// Lê os registros de auditoria sem segredos do cofre.
    pub fn read_audit(&self, workspace_id: &str) -> Result<Vec<VaultAuditEntry>, VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let path = vault_audit_path(&self.data_dir, &valid_ws)?;
        let Some(text) =
            read_to_string_limited(&path, MAX_AUDIT_FILE_BYTES).map_err(|_| VaultError::Io)?
        else {
            return Ok(Vec::new());
        };
        let mut entries = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<VaultAuditEntry>(line) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ports::SystemClock;

    const SYNTHETIC_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    #[test]
    fn mascara_oab_e_rejeita_workspace_invalido() {
        assert_eq!(mask_oab("123456", "rs"), "OAB/RS ***456");
        assert_eq!(mask_oab("123", "RS"), "OAB/RS ***");
        assert_eq!(mask_oab("", "RS"), "");
        let temp = tempfile::tempdir().expect("tempdir");
        assert!(workspace_vault_dir(temp.path(), "ws-default").is_ok());
        assert!(workspace_vault_dir(temp.path(), "../escape").is_err());
        assert!(workspace_vault_dir(temp.path(), "ws-invalido").is_err());
    }

    #[test]
    fn input_debug_redige_todos_os_segredos() {
        let input = UpsertCredentialInput {
            id: None,
            label: "TJRS teste".to_string(),
            portal: "tjrs".to_string(),
            oab: String::new(),
            oab_uf: String::new(),
            holder_name: None,
            pfx_base64: Some("QUJDRA==".to_string()),
            pfx_file_name: None,
            certificate_password: Some("senha-super-secreta".to_string()),
            totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            totp_uri: Some("otpauth://totp/TJRS:x?secret=JBSWY3DPEHPK3PXP".to_string()),
            qr_payload: Some("otpauth://totp/TJRS:y?secret=JBSWY3DPEHPK3PXP".to_string()),
            totp_code: Some("654321".to_string()),
            metadata: None,
        };
        let debug = format!("{input:?}");
        for secret in [
            "QUJDRA==",
            "senha-super-secreta",
            "JBSWY3DPEHPK3PXP",
            "654321",
        ] {
            assert!(!debug.contains(secret), "vazou no Debug: {secret}");
        }
        assert!(debug.contains("<redigido>"));
    }

    #[test]
    fn remove_data_url_prefixo_base64() {
        assert_eq!(
            strip_data_url_base64("data:application/x-pkcs12;base64,QUJD\nRA=="),
            "QUJDRA=="
        );
        assert_eq!(strip_data_url_base64("  QUJDRA== "), "QUJDRA==");
        let key = EncryptionKey::from_base64(SYNTHETIC_KEY).expect("chave");
        let temp = tempfile::tempdir().expect("tempdir");
        let svc = JudicialVaultService::new(temp.path(), key, Arc::new(SystemClock));
        assert!(svc.list("ws-default").expect("lista vazia").is_empty());
    }

    #[test]
    fn metadados_publicos_sem_campos_duplicados_e_leitura_limitada() {
        let meta = PublicCredentialMetadata {
            id: "cred-1".to_string(),
            label: "TJRS".to_string(),
            portal: "tjrs".to_string(),
            oab: "000123".to_string(),
            oab_uf: "RS".to_string(),
            holder_name: None,
            has_pfx: true,
            has_totp: false,
            certificate: CertificateMetadata::default(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        };
        let value = serde_json::to_value(&meta).expect("serializa");
        assert_eq!(value.get("oab").and_then(|v| v.as_str()), Some("000123"));
        assert!(value.get("oabNumber").is_none());
        assert_eq!(value.get("hasPfx").and_then(|v| v.as_bool()), Some(true));
        assert!(value.get("hasCertificate").is_none());

        let temp = tempfile::tempdir().expect("tempdir");
        let file = temp.path().join("grande.json");
        fs::write(&file, vec![b'a'; 64]).expect("grava");
        assert!(matches!(
            read_file_bytes_limited(&file, 32),
            Err(VaultError::VaultTooLarge)
        ));
        assert_eq!(
            read_file_bytes_limited(&file, 64)
                .expect("dentro do limite")
                .expect("presente")
                .len(),
            64
        );
        let key = EncryptionKey::from_base64(SYNTHETIC_KEY).expect("chave");
        let svc = JudicialVaultService::new(temp.path(), key, Arc::new(SystemClock))
            .with_max_envelope_bytes(MAX_ENVELOPE_BYTES.saturating_add(1024));
        assert_eq!(svc.max_envelope_bytes(), MAX_ENVELOPE_BYTES);
    }

    #[test]
    fn upsert_valida_pfx_senha_e_totp_antes_de_adquirir_lock_do_cofre() {
        let temp = tempfile::tempdir().expect("tempdir");
        let key = EncryptionKey::from_base64(SYNTHETIC_KEY).expect("chave");
        let svc = JudicialVaultService::new(temp.path(), key, Arc::new(SystemClock));
        // Mantém o mutex global retido na mesma thread: se `upsert` tentasse
        // adquirir `self.lock` antes de validar PFX/senha/TOTP, travaria aqui.
        let _held_guard = svc.lock.lock().expect("lock");

        let bad_pfx = UpsertCredentialInput {
            id: None,
            label: "PFX inválido".to_string(),
            portal: "tjrs".to_string(),
            oab: "123456".to_string(),
            oab_uf: "RS".to_string(),
            holder_name: None,
            pfx_base64: Some("UEZYLUlOVkFMSURP".to_string()),
            pfx_file_name: None,
            certificate_password: Some("senha-errada".to_string()),
            totp_secret: None,
            totp_uri: None,
            qr_payload: None,
            totp_code: None,
            metadata: None,
        };
        assert!(matches!(
            svc.upsert("ws-default", bad_pfx, "tester"),
            Err(VaultError::InvalidInput(_))
        ));

        let pwd_without_pfx = UpsertCredentialInput {
            id: None,
            label: "Sem PFX".to_string(),
            portal: "tjrs".to_string(),
            oab: "123456".to_string(),
            oab_uf: "RS".to_string(),
            holder_name: None,
            pfx_base64: None,
            pfx_file_name: None,
            certificate_password: Some("senha-sem-pfx".to_string()),
            totp_secret: None,
            totp_uri: None,
            qr_payload: None,
            totp_code: None,
            metadata: None,
        };
        assert!(matches!(
            svc.upsert("ws-default", pwd_without_pfx, "tester"),
            Err(VaultError::InvalidInput(_))
        ));

        let bad_totp = UpsertCredentialInput {
            id: None,
            label: "TOTP inválido".to_string(),
            portal: "tjrs".to_string(),
            oab: "123456".to_string(),
            oab_uf: "RS".to_string(),
            holder_name: None,
            pfx_base64: None,
            pfx_file_name: None,
            certificate_password: None,
            totp_secret: Some("!!!invalido!!!".to_string()),
            totp_uri: None,
            qr_payload: None,
            totp_code: None,
            metadata: None,
        };
        assert!(matches!(
            svc.upsert("ws-default", bad_totp, "tester"),
            Err(VaultError::InvalidInput(_))
        ));

        assert!(
            !temp.path().join(WORKSPACES_DIR_NAME).exists(),
            "nenhum diretório de cofre deve ser criado ao rejeitar entrada inválida"
        );
    }
}
