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
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use atrium_core::search::contains_secret_material;
use atrium_judicial::a1::{load_a1_identity, A1CertificateMetadata};
use atrium_judicial::redact_secrets;
pub use atrium_security::MAX_ENVELOPE_BYTES;
use atrium_security::{
    constant_time_eq_str, generate_credential_id, lexical_absolute_path,
    parse_otpauth_migration_payload, parse_otpauth_migration_uri, parse_otpauth_uri,
    parse_totp_qr_payload, select_migration_entry_by_index, CertificateCredential,
    CertificateMetadata, CredentialMetadata, EncryptionKey, JudicialCredential,
    JudicialCredentialEnvelope, JudicialCredentialVault, NewJudicialCredential, SecretString,
    SecurityError, TotpCredential, TotpReplayGuard, MAX_METADATA_FIELD_CHARS,
};
use atrium_storage::atomic::{
    atomic_write_bytes, check_dir_not_symlink_if_exists, ensure_private_dir,
    read_bytes_limited_no_symlink, read_to_string_limited, remove_file_no_symlink,
};
use atrium_storage::{validate_workspace_id, StorageError, DEFAULT_WORKSPACE_ID};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::app::scrub_opt_string;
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
/// Limite do corpo JSON de `POST /api/judicial/credentials/inspect-qr` (16 KiB).
pub const INSPECT_QR_BODY_LIMIT: usize = 16 * 1024;
/// Quantidade padrão de eventos retornados por `GET /api/judicial/credentials/audit`.
pub const DEFAULT_AUDIT_LIMIT: usize = 50;
/// Quantidade máxima de eventos retornados por `GET /api/judicial/credentials/audit`.
pub const MAX_AUDIT_LIMIT: usize = 200;
/// Teto padrão seguro do envelope cifrado do cofre (10 MiB, alinhado a
/// `ServerConfig::DEFAULT_MAX_STATE_BYTES` e estritamente abaixo de
/// [`MAX_ENVELOPE_BYTES`]).
pub const DEFAULT_MAX_VAULT_ENVELOPE_BYTES: usize = 10 * 1024 * 1024;
/// Limite de linhas mantidas na trilha de auditoria do cofre.
pub const MAX_AUDIT_ENTRIES: usize = 1000;
const MAX_AUDIT_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_TOTP_STATE_BYTES: usize = 512 * 1024;
const MAX_AUDIT_FIELD_CHARS: usize = 120;
const MAX_QR_DISPLAY_CHARS: usize = 120;

/// Erro tipado do cofre judicial (mensagens públicas seguras, sem segredos).
#[derive(Debug, Error)]
pub enum VaultError {
    /// Entrada recusada pela validação (HTTP 400).
    #[error("{0}")]
    InvalidInput(String),
    /// Payload QR inválido ou incompatível (HTTP 400 `INVALID_QR_PAYLOAD`).
    #[error("{0}")]
    InvalidQrPayload(String),
    /// Índice de conta QR inválido, ausente ou incompatível (HTTP 400 `INVALID_QR_ACCOUNT_INDEX`).
    #[error("{0}")]
    InvalidQrAccountIndex(String),
    /// Credencial não encontrada (HTTP 404).
    #[error("Credencial judicial não encontrada.")]
    NotFound,
    /// Envelope não pôde ser aberto com a chave vigente (HTTP 500).
    #[error("Não foi possível abrir o cofre de credenciais com a chave configurada.")]
    DecryptionFailed,
    /// Envelope pertence a outro workspace (HTTP 403).
    #[error("Cofre de credenciais incompatível com o workspace da sessão.")]
    WorkspaceMismatch,
    /// Caminho do cofre recusado por verificação anti-symlink/tipo (HTTP 403).
    #[error("{0}")]
    UnsafePath(String),
    /// Envelope ou auditoria do cofre excedeu o teto seguro configurado (HTTP 413).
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
    #[serde(
        default,
        alias = "qr_payload",
        alias = "totpQrPayload",
        alias = "totp_qr_payload"
    )]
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
        scrub_opt_string(&mut self.pfx_base64);
        scrub_opt_string(&mut self.certificate_password);
        scrub_opt_string(&mut self.totp_secret);
        scrub_opt_string(&mut self.totp_uri);
        scrub_opt_string(&mut self.qr_payload);
        scrub_opt_string(&mut self.totp_code);
    }
}

/// Conta mascarada retornada por `POST /api/judicial/credentials/inspect-qr`
/// (zero segredo, zero Base32, zero URI e zero nome bruto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectedQrAccount {
    pub index: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    pub account_masked: String,
    pub label_masked: String,
    pub algorithm: &'static str,
    pub digits: u32,
    pub otp_type: &'static str,
    pub totp_compatible: bool,
}

/// Resposta pública e mascarada de inspeção de payload QR TOTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct InspectQrResponse {
    pub ok: bool,
    pub format: &'static str,
    pub count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_size: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch_index: Option<i32>,
    pub accounts: Vec<InspectedQrAccount>,
}

/// Evento público e sanitizado da trilha de auditoria retornado por
/// `GET /api/judicial/credentials/audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditEntryDto {
    pub timestamp: String,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    pub portal: String,
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Resultado filtrado e ordenado (mais recente primeiro) da consulta de auditoria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditQueryResult {
    pub ok: bool,
    pub workspace_id: String,
    pub total: usize,
    pub truncated: bool,
    pub entries: Vec<AuditEntryDto>,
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

fn contains_sensitive_text(text: &str) -> bool {
    if contains_secret_material(text) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("otpauth-migration:")
        || lower.contains("otpauth://")
        || lower.contains("data:application/x-pkcs12")
        || lower.contains(";base64,")
        || lower.contains("data=")
}

fn sanitize_audit_field(raw: &str) -> String {
    let cleaned = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_AUDIT_FIELD_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    if contains_sensitive_text(&cleaned) {
        "[redigido]".to_string()
    } else {
        cleaned
    }
}

fn starts_with_ignore_ascii_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn normalize_secret_cmp(raw: &str) -> String {
    raw.chars()
        .filter(|character| !character.is_whitespace() && *character != '-' && *character != '=')
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn contains_extracted_secret(text: &str, secret_base32: &str) -> bool {
    let needle = SecretString::new(normalize_secret_cmp(secret_base32));
    if needle.is_empty() {
        return false;
    }
    let haystack = SecretString::new(normalize_secret_cmp(text));
    haystack.expose_secret().contains(needle.expose_secret())
}

fn mask_account_display(account: &str, secret_base32: &str) -> String {
    let trimmed = account.trim();
    if trimmed.is_empty()
        || contains_sensitive_text(trimmed)
        || contains_extracted_secret(trimmed, secret_base32)
    {
        return "***".to_string();
    }
    let masked = if let Some((local, domain)) = trimmed.split_once('@') {
        if !domain.is_empty() && !domain.contains('@') {
            let local_chars: Vec<char> = local.chars().collect();
            match local_chars.len() {
                0..=2 => format!("***@{domain}"),
                3..=5 => format!("{}***@{domain}", local_chars[0]),
                _ => format!("{}{}***@{domain}", local_chars[0], local_chars[1]),
            }
        } else {
            mask_plain_account(trimmed)
        }
    } else {
        mask_plain_account(trimmed)
    };
    let cleaned: String = masked
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_QR_DISPLAY_CHARS)
        .collect();
    if cleaned.is_empty()
        || contains_sensitive_text(&cleaned)
        || contains_extracted_secret(&cleaned, secret_base32)
    {
        "***".to_string()
    } else {
        cleaned
    }
}

fn mask_plain_account(trimmed: &str) -> String {
    let chars: Vec<char> = trimmed.chars().collect();
    match chars.len() {
        0..=4 => "***".to_string(),
        5..=8 => format!("{}***", chars[0]),
        _ => format!("{}{}***", chars[0], chars[1]),
    }
}

fn sanitize_qr_issuer(raw: Option<&str>, secret_base32: &str) -> Option<String> {
    let value = raw?.trim();
    if value.is_empty() {
        return None;
    }
    let cleaned: String = value
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_QR_DISPLAY_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty()
        || contains_sensitive_text(&cleaned)
        || contains_extracted_secret(&cleaned, secret_base32)
    {
        None
    } else {
        Some(cleaned)
    }
}

fn sanitize_qr_masked_value(raw: &str, secret_base32: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_QR_DISPLAY_CHARS)
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty()
        || contains_sensitive_text(&cleaned)
        || contains_extracted_secret(&cleaned, secret_base32)
    {
        "***".to_string()
    } else {
        cleaned
    }
}

fn safe_qr_error(error: &SecurityError, raw_input: &str, fallback: &str) -> String {
    if let SecurityError::InvalidCredential(message) | SecurityError::InvalidInput(message) = error
    {
        let trimmed = message.trim();
        if !trimmed.is_empty()
            && !trimmed.chars().any(char::is_control)
            && !contains_sensitive_text(trimmed)
            && (raw_input.len() < 4 || !trimmed.contains(raw_input))
        {
            return trimmed.to_string();
        }
    }
    fallback.to_string()
}

/// Inspeciona um payload QR TOTP (`otpauth-migration://` ou `otpauth://totp/...`)
/// e devolve exclusivamente metadados mascarados, sem segredo, Base32, URI ou
/// nome completo de conta.
pub fn inspect_qr_payload(raw_qr: &str) -> Result<InspectQrResponse, VaultError> {
    let trimmed = raw_qr.trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidQrPayload(
            "Payload de QR Code ausente ou vazio.".to_string(),
        ));
    }
    if trimmed.len() > INSPECT_QR_BODY_LIMIT {
        return Err(VaultError::InvalidQrPayload(
            "Payload de QR Code excede o limite de tamanho.".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(VaultError::InvalidQrPayload(
            "Payload de QR Code contém caracteres de controle inválidos.".to_string(),
        ));
    }

    if starts_with_ignore_ascii_case(trimmed, "otpauth-migration://") {
        let payload = parse_otpauth_migration_payload(trimmed).map_err(|err| {
            VaultError::InvalidQrPayload(safe_qr_error(
                &err,
                trimmed,
                "Payload de migração otpauth-migration inválido ou incompatível.",
            ))
        })?;
        let accounts: Vec<InspectedQrAccount> = payload
            .entries()
            .iter()
            .map(|entry| {
                let secret_b32 = entry.secret_base32();
                let issuer = sanitize_qr_issuer(entry.resolved_issuer(), secret_b32);
                let account_masked = if contains_extracted_secret(entry.account(), secret_b32) {
                    "***".to_string()
                } else {
                    sanitize_qr_masked_value(&entry.masked_name(), secret_b32)
                };
                let label_masked = match &issuer {
                    Some(iss) => {
                        sanitize_qr_masked_value(&format!("{iss}:{account_masked}"), secret_b32)
                    }
                    None => account_masked.clone(),
                };
                InspectedQrAccount {
                    index: entry.index(),
                    issuer,
                    account_masked,
                    label_masked,
                    algorithm: entry.algorithm().as_str(),
                    digits: entry.digits().as_u32(),
                    otp_type: entry.otp_type().as_str(),
                    totp_compatible: entry.is_totp_compatible(),
                }
            })
            .collect();
        return Ok(InspectQrResponse {
            ok: true,
            format: "otpauth-migration",
            count: accounts.len(),
            version: Some(payload.version()),
            batch_size: Some(payload.batch_size()),
            batch_index: Some(payload.batch_index()),
            accounts,
        });
    }

    if starts_with_ignore_ascii_case(trimmed, "otpauth://") {
        let _validated = parse_totp_qr_payload(trimmed).map_err(|err| {
            VaultError::InvalidQrPayload(safe_qr_error(&err, trimmed, "URI otpauth TOTP inválida."))
        })?;
        let parsed = parse_otpauth_uri(trimmed).map_err(|err| {
            VaultError::InvalidQrPayload(safe_qr_error(&err, trimmed, "URI otpauth TOTP inválida."))
        })?;
        let secret_b32 = parsed.secret_base32();
        let issuer = sanitize_qr_issuer(parsed.issuer(), secret_b32);
        let account_masked = mask_account_display(parsed.account(), secret_b32);
        let label_masked = match &issuer {
            Some(iss) => sanitize_qr_masked_value(&format!("{iss}:{account_masked}"), secret_b32),
            None => account_masked.clone(),
        };
        return Ok(InspectQrResponse {
            ok: true,
            format: "otpauth",
            count: 1,
            version: None,
            batch_size: None,
            batch_index: None,
            accounts: vec![InspectedQrAccount {
                index: 0,
                issuer,
                account_masked,
                label_masked,
                algorithm: "SHA1",
                digits: 6,
                otp_type: "TOTP",
                totp_compatible: true,
            }],
        });
    }

    Err(VaultError::InvalidQrPayload(
        "Formato de QR Code inválido. Envie uma URI otpauth-migration:// ou otpauth://totp/."
            .to_string(),
    ))
}

/// Resolve a seleção explícita `qrAccountIndex` em `input.qr_payload` ou
/// `input.totp_uri` (`otpauthUri` enviado pela UI) antes de invocar
/// [`JudicialVaultService::upsert`], mantendo zeroização em sucesso e erro.
/// Quando `qr_account_index` é `None`, preserva integralmente o comportamento
/// existente.
pub fn resolve_qr_account_index(
    input: &mut UpsertCredentialInput,
    qr_account_index: Option<usize>,
) -> Result<(), VaultError> {
    let Some(idx) = qr_account_index else {
        return Ok(());
    };
    let qr_present = non_empty_trimmed(&input.qr_payload).is_some();
    let uri_present = non_empty_trimmed(&input.totp_uri).is_some();
    let (target_is_uri, raw_secret) = match (qr_present, uri_present) {
        (false, false) => {
            scrub_opt_string(&mut input.qr_payload);
            scrub_opt_string(&mut input.totp_uri);
            return Err(VaultError::InvalidQrAccountIndex(
                "O campo qrAccountIndex exige o envio de qrPayload ou otpauthUri.".to_string(),
            ));
        }
        (true, true) => {
            let qr_owned = input.qr_payload.take().unwrap_or_default();
            let uri_owned = input.totp_uri.take().unwrap_or_default();
            let qr_secret = SecretString::new(qr_owned);
            let uri_secret = SecretString::new(uri_owned);
            if !constant_time_eq_str(
                qr_secret.expose_secret().trim(),
                uri_secret.expose_secret().trim(),
            ) {
                return Err(VaultError::InvalidQrAccountIndex(
                    "Os campos qrPayload e otpauthUri divergem com qrAccountIndex informado."
                        .to_string(),
                ));
            }
            (false, qr_secret)
        }
        (true, false) => {
            scrub_opt_string(&mut input.totp_uri);
            let qr_owned = input.qr_payload.take().unwrap_or_default();
            (false, SecretString::new(qr_owned))
        }
        (false, true) => {
            scrub_opt_string(&mut input.qr_payload);
            let uri_owned = input.totp_uri.take().unwrap_or_default();
            (true, SecretString::new(uri_owned))
        }
    };
    let trimmed = raw_secret.expose_secret().trim();
    if trimmed.is_empty() {
        return Err(VaultError::InvalidQrAccountIndex(
            "O campo qrAccountIndex exige o envio de qrPayload ou otpauthUri não vazio."
                .to_string(),
        ));
    }

    let normalized_uri = if starts_with_ignore_ascii_case(trimmed, "otpauth-migration://") {
        let entries = parse_otpauth_migration_uri(trimmed).map_err(|err| {
            VaultError::InvalidQrPayload(safe_qr_error(
                &err,
                trimmed,
                "Payload de migração otpauth-migration inválido.",
            ))
        })?;
        let entry = select_migration_entry_by_index(&entries, idx).map_err(|_| {
            VaultError::InvalidQrAccountIndex(
                "Índice de conta fora da faixa para o QR Code de migração.".to_string(),
            )
        })?;
        let selected = entry.to_totp_credential().map_err(|err| {
            VaultError::InvalidQrAccountIndex(safe_qr_error(
                &err,
                trimmed,
                "A conta selecionada no QR Code não é compatível com TOTP (exige TOTP, SHA1 e 6 dígitos).",
            ))
        })?;
        selected
            .otpauth_uri()
            .map(|uri| uri.expose_secret().to_string())
            .ok_or_else(|| {
                VaultError::InvalidQrPayload(
                    "Não foi possível converter a conta selecionada do QR Code.".to_string(),
                )
            })?
    } else if starts_with_ignore_ascii_case(trimmed, "otpauth://") {
        if idx != 0 {
            return Err(VaultError::InvalidQrAccountIndex(
                "Índice de conta inválido para URI otpauth simples; apenas o índice 0 é aceito."
                    .to_string(),
            ));
        }
        let selected = parse_totp_qr_payload(trimmed).map_err(|err| {
            VaultError::InvalidQrPayload(safe_qr_error(&err, trimmed, "URI otpauth TOTP inválida."))
        })?;
        selected
            .otpauth_uri()
            .map(|uri| uri.expose_secret().to_string())
            .ok_or_else(|| VaultError::InvalidQrPayload("URI otpauth TOTP inválida.".to_string()))?
    } else if idx != 0 {
        return Err(VaultError::InvalidQrAccountIndex(
            "Índice de conta inválido para o payload QR informado.".to_string(),
        ));
    } else {
        return Err(VaultError::InvalidQrPayload(
            "O campo qrAccountIndex exige uma URI otpauth-migration:// ou otpauth://totp/."
                .to_string(),
        ));
    };

    if target_is_uri {
        input.totp_uri = Some(normalized_uri);
    } else {
        input.qr_payload = Some(normalized_uri);
    }
    Ok(())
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
        let cred = if starts_with_ignore_ascii_case(uri, "otpauth-migration://") {
            TotpCredential::from_qr_payload(uri)
        } else {
            TotpCredential::from_otpauth_uri(uri)
        }
        .map_err(map_security_error)?;
        parsed.push(cred);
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

/// Lê no máximo `max_bytes` de um arquivo regular recusando links simbólicos e
/// sem TOCTOU entre `stat` e `read`. Retorna `Ok(None)` se o arquivo não existir
/// e `Err(VaultTooLarge)` se exceder `max_bytes`.
fn read_file_bytes_limited(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, VaultError> {
    match read_bytes_limited_no_symlink(path, max_bytes) {
        Ok(bytes) => Ok(bytes),
        Err(StorageError::PayloadTooLarge { .. }) => Err(VaultError::VaultTooLarge),
        Err(StorageError::InvalidWorkspacePath(_)) => Err(VaultError::UnsafePath(
            "Caminho do cofre recusado por segurança.".to_string(),
        )),
        Err(_) => Err(VaultError::Io),
    }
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
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|_| VaultError::Io)?;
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

    fn read_audit_text_no_symlink(&self, valid_ws: &str) -> Result<Option<String>, VaultError> {
        let map_dir_err = |error: StorageError| match error {
            StorageError::InvalidWorkspacePath(_) => {
                VaultError::UnsafePath("Caminho de auditoria recusado por segurança.".to_string())
            }
            _ => VaultError::Io,
        };
        let normalized_data_dir = lexical_absolute_path(&self.data_dir);
        check_dir_not_symlink_if_exists(&normalized_data_dir, "data_dir").map_err(map_dir_err)?;
        let workspaces_root = normalized_data_dir.join(WORKSPACES_DIR_NAME);
        check_dir_not_symlink_if_exists(&workspaces_root, WORKSPACES_DIR_NAME)
            .map_err(map_dir_err)?;
        let ws_dir = workspace_vault_dir(&normalized_data_dir, valid_ws)?;
        check_dir_not_symlink_if_exists(&ws_dir, valid_ws).map_err(map_dir_err)?;
        let path = ws_dir.join(VAULT_AUDIT_FILE_NAME);
        if path.parent() != Some(ws_dir.as_path())
            || path.file_name() != Some(std::ffi::OsStr::new(VAULT_AUDIT_FILE_NAME))
        {
            return Err(VaultError::UnsafePath(
                "Caminho de auditoria recusado por segurança.".to_string(),
            ));
        }
        let bytes_opt = match read_bytes_limited_no_symlink(&path, MAX_AUDIT_FILE_BYTES) {
            Ok(Some(bytes)) => Some(bytes),
            Ok(None) => None,
            Err(StorageError::InvalidWorkspacePath(_)) => {
                return Err(VaultError::UnsafePath(
                    "Caminho de auditoria recusado por segurança.".to_string(),
                ));
            }
            Err(StorageError::PayloadTooLarge { .. }) => {
                return Err(VaultError::VaultTooLarge);
            }
            Err(_) => return Err(VaultError::Io),
        };
        match bytes_opt {
            None => Ok(None),
            Some(bytes) => String::from_utf8(bytes)
                .map(Some)
                .map_err(|_| VaultError::Io),
        }
    }

    fn append_audit_locked(
        &self,
        workspace_id: &str,
        entry: VaultAuditEntry,
    ) -> Result<(), VaultError> {
        let existing = self.read_audit_text_no_symlink(workspace_id)?;
        let dir = ensure_vault_dirs(&self.data_dir, workspace_id)?;
        let path = dir.join(VAULT_AUDIT_FILE_NAME);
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

        let vault_path = vault_file_path(&self.data_dir, &valid_ws)?;
        let previous_vault_bytes = read_file_bytes_limited(&vault_path, MAX_ENVELOPE_BYTES)?;
        let public_meta = PublicCredentialMetadata::from(credential.metadata());
        vault
            .save(credential, &now_iso)
            .map_err(map_security_error)?;
        self.save_vault_locked(&valid_ws, &vault, &now_iso, self.max_envelope_bytes)?;
        if steps_dirty {
            if let Err(err) = self.save_totp_steps_locked(&valid_ws, &steps) {
                match previous_vault_bytes {
                    Some(prev) => {
                        let _ = atomic_write_bytes(&vault_path, &prev);
                    }
                    None => {
                        let _ = remove_file_no_symlink(&vault_path);
                    }
                }
                return Err(err);
            }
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
        let vault_path = vault_file_path(&self.data_dir, &valid_ws)?;
        let previous_vault_bytes = read_file_bytes_limited(&vault_path, MAX_ENVELOPE_BYTES)?;
        let mut steps = self.load_totp_steps_locked(&valid_ws)?;
        let steps_dirty = steps.remove(&existing.id).is_some();
        let now_iso = self.now_iso();
        self.save_vault_locked(&valid_ws, &vault, &now_iso, MAX_ENVELOPE_BYTES)?;
        if steps_dirty {
            if let Err(err) = self.save_totp_steps_locked(&valid_ws, &steps) {
                match previous_vault_bytes {
                    Some(prev) => {
                        let _ = atomic_write_bytes(&vault_path, &prev);
                    }
                    None => {
                        let _ = remove_file_no_symlink(&vault_path);
                    }
                }
                return Err(err);
            }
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

    /// Lê os registros de auditoria sem segredos do cofre com proteção
    /// anti-symlink (`O_NOFOLLOW` + `symlink_metadata`) e teto de 2 MiB.
    /// Linhas JSON corrompidas são ignoradas sem pânico.
    pub fn read_audit(&self, workspace_id: &str) -> Result<Vec<VaultAuditEntry>, VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let _guard = self.lock.lock().map_err(|_| VaultError::Io)?;
        let Some(text) = self.read_audit_text_no_symlink(&valid_ws)? else {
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

    /// Consulta a trilha de auditoria do workspace ordenada do evento mais
    /// recente para o mais antigo (estável para mesmo timestamp), com filtros
    /// opcionais por `credential_id` e `action`, limite `1..=200` e sanitização
    /// defensiva extra contra vazamento de segredos em todos os campos.
    pub fn read_audit_filtered(
        &self,
        workspace_id: &str,
        limit: usize,
        credential_id: Option<&str>,
        action: Option<&str>,
    ) -> Result<AuditQueryResult, VaultError> {
        let valid_ws = normalize_workspace(workspace_id)?;
        let safe_limit = limit.clamp(1, MAX_AUDIT_LIMIT);
        let raw_entries = self.read_audit(&valid_ws)?;
        let mut sanitized: Vec<AuditEntryDto> = raw_entries
            .into_iter()
            .map(|entry| AuditEntryDto {
                timestamp: sanitize_audit_field(&entry.timestamp),
                action: sanitize_audit_field(&entry.action),
                credential_id: entry
                    .credential_id
                    .as_deref()
                    .map(sanitize_audit_field)
                    .filter(|s| !s.is_empty()),
                portal: sanitize_audit_field(&entry.portal),
                actor: sanitize_audit_field(&entry.actor),
                outcome: entry
                    .outcome
                    .as_deref()
                    .map(sanitize_audit_field)
                    .filter(|s| !s.is_empty()),
                detail: entry
                    .label
                    .as_deref()
                    .map(sanitize_audit_field)
                    .filter(|s| !s.is_empty()),
            })
            .collect();
        sanitized.reverse();
        sanitized.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));

        let filtered: Vec<AuditEntryDto> = sanitized
            .into_iter()
            .filter(|entry| {
                credential_id.is_none_or(|target| entry.credential_id.as_deref() == Some(target))
                    && action.is_none_or(|target| entry.action == target)
            })
            .collect();

        let total = filtered.len();
        let truncated = total > safe_limit;
        let entries = filtered.into_iter().take(safe_limit).collect();

        Ok(AuditQueryResult {
            ok: true,
            workspace_id: valid_ws,
            total,
            truncated,
            entries,
        })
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
