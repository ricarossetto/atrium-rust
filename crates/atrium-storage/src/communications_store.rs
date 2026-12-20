//! Store cifrado dedicado de comunicações judiciais (DJEN/Domicílio/eproc)
//! por workspace (`communications.enc.json`, AES-256-GCM, modo `0600`, escrita
//! atômica).
//!
//! # Garantias
//!
//! - Deduplicação estável por SHA-256 com codificação prefixada por tamanho
//!   (imune a colisões por delimitador e ruído de espaços/pontuação).
//! - Referências de prazo e data de ciência são guardadas exclusivamente como
//!   texto informativo (`InformationalDeadlineRef`) — este store **nunca**
//!   infere, calcula ou armazena `fatalDeadline`.
//! - Triagem interna ([`TreatmentStatus`] do `atrium-core`) e status de
//!   leitura (`read`) são ortogonais e preservados durante reingestão de
//!   duplicatas.
//! - Tetos de contagem e de bytes (envelope e plaintext) são checados **antes**
//!   de ler/decifrar e **antes** de gravar em disco.
//! - Divergência de `workspaceId` retorna
//!   [`StorageError::Security(SecurityError::WorkspaceMismatch)`] com
//!   precedência estrita pré e pós-decifragem.

use crate::atomic::{atomic_write_bytes, read_bytes_limited_no_symlink, with_shared_path_lock};
use crate::envelope::{
    open_workspace_json_envelope, seal_workspace_envelope, workspace_mismatch_error,
};
use crate::error::{Result, StorageError};
use crate::time::format_iso8601_ms;
use crate::workspace::WorkspacePaths;
use atrium_core::entities::TreatmentStatus;
use atrium_security::{constant_time_eq_str, random_token_base64url, sha256_hex, EncryptionKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Schema do envelope cifrado de comunicações judiciais.
pub const COMMUNICATIONS_SCHEMA: &str = "atrium-communications-v1";
/// Teto padrão de comunicações armazenadas por workspace.
pub const MAX_COMMUNICATIONS_ITEMS: usize = 5_000;
/// Teto padrão do plaintext JSON de comunicações (8 MiB).
pub const MAX_COMMUNICATIONS_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
/// Teto padrão do envelope JSON cifrado em disco (12 MiB).
pub const MAX_COMMUNICATIONS_ENVELOPE_BYTES: usize = 12 * 1024 * 1024;
/// Tamanho padrão de página na listagem.
pub const DEFAULT_PAGE_LIMIT: usize = 50;
/// Tamanho máximo de página na listagem.
pub const MAX_PAGE_LIMIT: usize = 200;
/// Teto de caracteres de campos textuais extensos (`summary`/`body`).
pub const MAX_COMMUNICATION_TEXT_CHARS: usize = 16_000;
/// Teto de caracteres de identificadores curtos e referências.
pub const MAX_COMMUNICATION_REF_CHARS: usize = 256;

const ID_RANDOM_BYTES: usize = 12;

/// Origem oficial da comunicação judicial armazenada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunicationSource {
    /// Diário de Justiça Eletrônico Nacional.
    Djen,
    /// Domicílio Judicial Eletrônico.
    Domicilio,
    /// Sistema eproc.
    Eproc,
}

impl CommunicationSource {
    /// Nome estável em minúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            CommunicationSource::Djen => "djen",
            CommunicationSource::Domicilio => "domicilio",
            CommunicationSource::Eproc => "eproc",
        }
    }
}

impl fmt::Display for CommunicationSource {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Referência informativa de data de ciência ou prazo reportada pela fonte.
///
/// Por regra de domínio, não existe campo `fatalDeadline`: o store jamais
/// infere ou calcula prazos fatais.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InformationalDeadlineRef {
    /// Data de ciência/disponibilização conforme informado pela fonte (texto informativo).
    pub notice_date_ref: Option<String>,
    /// Referência de prazo reportada pelo portal (texto informativo).
    pub portal_deadline_ref: Option<String>,
    /// Observação descritiva da origem sobre o prazo informado.
    pub source_note: Option<String>,
}

impl fmt::Debug for InformationalDeadlineRef {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InformationalDeadlineRef")
            .field(
                "notice_date_ref",
                &self.notice_date_ref.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "portal_deadline_ref",
                &self.portal_deadline_ref.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "source_note",
                &self.source_note.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Registro cifrado de uma comunicação judicial.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommunicationRecord {
    /// Identificador único local.
    pub id: String,
    /// Workspace dono deste registro.
    pub workspace_id: String,
    /// Fonte judicial (`djen`, `domicilio`, `eproc`).
    pub source: CommunicationSource,
    /// Identificador externo da fonte, quando fornecido.
    pub external_id: Option<String>,
    /// Número do processo (redigido em `Debug`).
    pub process_number: Option<String>,
    /// Órgão julgador ou vara.
    pub organ: Option<String>,
    /// Data/instante de publicação ou disponibilização informado pela fonte.
    pub published_at: Option<String>,
    /// Resumo/teor curto (redigido em `Debug`).
    pub summary: String,
    /// Texto integral opcional (redigido em `Debug`).
    pub body: Option<String>,
    /// Chave estável de deduplicação (SHA-256 hex).
    pub dedup_key: String,
    /// Referência meramente informativa de ciência/prazo (nunca `fatalDeadline`).
    pub deadline_ref: Option<InformationalDeadlineRef>,
    /// Marcação de leitura interna (independente de ciência judicial e triagem).
    pub read: bool,
    /// Instante ISO 8601 da marcação de leitura.
    pub read_at: Option<String>,
    /// Usuário que marcou leitura.
    pub read_by_user_id: Option<String>,
    /// Situação de triagem interna (reaproveita [`TreatmentStatus`] do core).
    pub treatment_status: TreatmentStatus,
    /// Instante ISO 8601 da última marcação de tratamento.
    pub treated_at: Option<String>,
    /// Usuário responsável pelo tratamento.
    pub treated_by_user_id: Option<String>,
    /// Instante ISO 8601 da primeira ingestão no workspace.
    pub ingested_at: String,
    /// Instante ISO 8601 da última atualização.
    pub updated_at: String,
}

impl fmt::Debug for CommunicationRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommunicationRecord")
            .field("id", &self.id)
            .field("workspace_id", &self.workspace_id)
            .field("source", &self.source)
            .field(
                "external_id",
                &self.external_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "process_number",
                &self.process_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("organ", &self.organ.as_ref().map(|_| "[REDACTED]"))
            .field("published_at", &self.published_at)
            .field("summary", &"[REDACTED]")
            .field("body", &self.body.as_ref().map(|_| "[REDACTED]"))
            .field("dedup_key", &self.dedup_key)
            .field("deadline_ref", &self.deadline_ref)
            .field("read", &self.read)
            .field("treatment_status", &self.treatment_status)
            .field("ingested_at", &self.ingested_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Comunicação a ser ingerida em [`CommunicationsStore::upsert_batch`].
///
/// Não aceita `fatalDeadline` por construção.
#[derive(Clone, PartialEq, Eq)]
pub struct NewCommunication {
    /// Fonte judicial.
    pub source: CommunicationSource,
    /// Identificador externo estável fornecido pela fonte, quando houver.
    pub external_id: Option<String>,
    /// Número do processo (CNJ ou formato legado).
    pub process_number: Option<String>,
    /// Órgão emissor.
    pub organ: Option<String>,
    /// Data/instante de publicação ou disponibilização.
    pub published_at: Option<String>,
    /// Resumo/título da comunicação.
    pub summary: String,
    /// Texto integral opcional.
    pub body: Option<String>,
    /// Referência informativa opcional de ciência/prazo (nunca `fatalDeadline`).
    pub deadline_ref: Option<InformationalDeadlineRef>,
}

impl fmt::Debug for NewCommunication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NewCommunication")
            .field("source", &self.source)
            .field("published_at", &self.published_at)
            .field("summary", &"[REDACTED]")
            .field("body", &self.body.as_ref().map(|_| "[REDACTED]"))
            .field("deadline_ref", &self.deadline_ref)
            .finish()
    }
}

/// Filtros e parâmetros de paginação para [`CommunicationsStore::list_page`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct CommunicationsQuery {
    /// Filtra pela fonte judicial.
    pub source: Option<CommunicationSource>,
    /// Filtra por status de leitura.
    pub read: Option<bool>,
    /// Filtra por status de triagem/tratamento.
    pub treatment_status: Option<TreatmentStatus>,
    /// Filtra por número de processo (normalizado por dígitos ou texto; redigido em `Debug`).
    pub process_number: Option<String>,
    /// Deslocamento inicial (0-based).
    pub offset: usize,
    /// Limite de itens por página (`0` assume [`DEFAULT_PAGE_LIMIT`], teto [`MAX_PAGE_LIMIT`]).
    pub limit: usize,
}

impl fmt::Debug for CommunicationsQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommunicationsQuery")
            .field("source", &self.source)
            .field("read", &self.read)
            .field("treatment_status", &self.treatment_status)
            .field(
                "process_number",
                &self.process_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("offset", &self.offset)
            .field("limit", &self.limit)
            .finish()
    }
}

/// Página retornada por [`CommunicationsStore::list_page`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommunicationsPage {
    /// Registros da página corrente.
    pub items: Vec<CommunicationRecord>,
    /// Total de registros que satisfazem os filtros aplicados.
    pub total: usize,
    /// Deslocamento efetivamente aplicado.
    pub offset: usize,
    /// Limite efetivamente aplicado.
    pub limit: usize,
    /// Indica se há mais registros após esta página.
    pub has_more: bool,
}

/// Resultado de ingerir um lote de comunicações.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpsertCommunicationsOutcome {
    /// Quantidade de registros novos persistidos.
    pub inserted: usize,
    /// Quantidade de itens ignorados por deduplicação.
    pub deduplicated: usize,
    /// Total de comunicações no workspace após a operação.
    pub total: usize,
    /// Registros resultantes correspondentes aos itens do lote (na ordem de entrada).
    pub records: Vec<CommunicationRecord>,
}

/// Limites configuráveis de armazenamento de comunicações.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommunicationsLimits {
    /// Teto de comunicações retidas no workspace.
    pub max_items: usize,
    /// Teto em bytes do plaintext JSON antes de cifrar e após decifrar.
    pub max_plaintext_bytes: usize,
    /// Teto em bytes do envelope JSON cifrado em disco.
    pub max_envelope_bytes: usize,
}

impl Default for CommunicationsLimits {
    fn default() -> Self {
        Self {
            max_items: MAX_COMMUNICATIONS_ITEMS,
            max_plaintext_bytes: MAX_COMMUNICATIONS_PLAINTEXT_BYTES,
            max_envelope_bytes: MAX_COMMUNICATIONS_ENVELOPE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CommunicationsPayload {
    schema: String,
    workspace_id: String,
    items: Vec<CommunicationRecord>,
}

impl CommunicationsPayload {
    fn empty(workspace_id: &str) -> Self {
        Self {
            schema: COMMUNICATIONS_SCHEMA.to_string(),
            workspace_id: workspace_id.to_string(),
            items: Vec::new(),
        }
    }
}

fn normalize_text(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn normalize_process_key(value: &str) -> String {
    let digits: String = value.chars().filter(char::is_ascii_digit).collect();
    if !digits.is_empty() {
        digits
    } else {
        normalize_text(value)
    }
}

fn push_len_prefixed(buffer: &mut String, tag: &str, value: &str) {
    buffer.push_str(tag);
    buffer.push(':');
    buffer.push_str(&value.len().to_string());
    buffer.push(':');
    buffer.push_str(value);
    buffer.push(';');
}

/// Calcula uma chave de deduplicação estável (SHA-256 hex) com codificação
/// prefixada por tamanho, imune a colisões de delimitador e variações de
/// espaço ou pontuação do número de processo.
pub fn compute_communication_dedup_key(
    source: CommunicationSource,
    external_id: Option<&str>,
    process_number: Option<&str>,
    published_at: Option<&str>,
    summary: &str,
) -> String {
    let mut key_input = String::new();
    push_len_prefixed(&mut key_input, "src", source.as_str());
    let norm_ext = external_id.map(normalize_text).unwrap_or_default();
    if !norm_ext.is_empty() {
        push_len_prefixed(&mut key_input, "mode", "ext");
        push_len_prefixed(&mut key_input, "ext", &norm_ext);
        return sha256_hex(key_input.as_bytes());
    }
    let norm_proc = process_number
        .map(normalize_process_key)
        .unwrap_or_default();
    let norm_pub = published_at.map(normalize_text).unwrap_or_default();
    let norm_sum = normalize_text(summary);
    push_len_prefixed(&mut key_input, "mode", "fp");
    push_len_prefixed(&mut key_input, "proc", &norm_proc);
    push_len_prefixed(&mut key_input, "pub", &norm_pub);
    push_len_prefixed(&mut key_input, "sum", &norm_sum);
    sha256_hex(key_input.as_bytes())
}

fn sanitize_single_line_opt(
    raw: Option<&str>,
    max_chars: usize,
    label: &str,
) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) {
        return Err(StorageError::InvalidState(format!(
            "{label} contém caracteres de controle inválidos."
        )));
    }
    if trimmed.chars().count() > max_chars {
        return Err(StorageError::InvalidState(format!(
            "{label} excede o limite de {max_chars} caracteres."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn sanitize_body_opt(raw: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(StorageError::InvalidState(
            "Corpo da comunicação contém caracteres de controle inválidos.".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_COMMUNICATION_TEXT_CHARS {
        return Err(StorageError::InvalidState(format!(
            "Corpo da comunicação excede o limite de {MAX_COMMUNICATION_TEXT_CHARS} caracteres."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn sanitize_summary(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidState(
            "Resumo da comunicação não pode ser vazio.".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(StorageError::InvalidState(
            "Resumo da comunicação contém caracteres de controle inválidos.".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_COMMUNICATION_TEXT_CHARS {
        return Err(StorageError::InvalidState(format!(
            "Resumo da comunicação excede o limite de {MAX_COMMUNICATION_TEXT_CHARS} caracteres."
        )));
    }
    Ok(trimmed.to_string())
}

fn sanitize_deadline_ref(
    raw: Option<&InformationalDeadlineRef>,
) -> Result<Option<InformationalDeadlineRef>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let notice_date_ref = sanitize_single_line_opt(
        raw.notice_date_ref.as_deref(),
        MAX_COMMUNICATION_REF_CHARS,
        "notice_date_ref",
    )?;
    let portal_deadline_ref = sanitize_single_line_opt(
        raw.portal_deadline_ref.as_deref(),
        MAX_COMMUNICATION_REF_CHARS,
        "portal_deadline_ref",
    )?;
    let source_note = sanitize_single_line_opt(
        raw.source_note.as_deref(),
        MAX_COMMUNICATION_REF_CHARS,
        "source_note",
    )?;
    if notice_date_ref.is_none() && portal_deadline_ref.is_none() && source_note.is_none() {
        return Ok(None);
    }
    Ok(Some(InformationalDeadlineRef {
        notice_date_ref,
        portal_deadline_ref,
        source_note,
    }))
}

fn check_payload_workspace_ids(raw: &Value, expected_workspace_id: &str) -> Result<()> {
    let Some(object) = raw.as_object() else {
        return Err(StorageError::corrupted(
            "Payload de comunicações deve ser objeto JSON.",
        ));
    };
    if let Some(ws) = object.get("workspaceId").and_then(Value::as_str) {
        if !constant_time_eq_str(ws, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    if let Some(items) = object.get("items").and_then(Value::as_array) {
        for item in items {
            if let Some(ws) = item.get("workspaceId").and_then(Value::as_str) {
                if !constant_time_eq_str(ws, expected_workspace_id) {
                    return Err(workspace_mismatch_error());
                }
            }
        }
    }
    Ok(())
}

fn validate_payload(
    payload: &CommunicationsPayload,
    expected_workspace_id: &str,
    limits: &CommunicationsLimits,
) -> Result<()> {
    if !constant_time_eq_str(&payload.workspace_id, expected_workspace_id) {
        return Err(workspace_mismatch_error());
    }
    for item in &payload.items {
        if !constant_time_eq_str(&item.workspace_id, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    if payload.schema != COMMUNICATIONS_SCHEMA {
        return Err(StorageError::corrupted(
            "Schema interno de comunicações inesperado.",
        ));
    }
    if payload.items.len() > limits.max_items {
        return Err(StorageError::corrupted(
            "Quantidade de comunicações excede o limite configurado.",
        ));
    }
    let mut seen_ids = HashSet::with_capacity(payload.items.len());
    let mut seen_keys = HashSet::with_capacity(payload.items.len());
    for item in &payload.items {
        if item.id.is_empty() || !seen_ids.insert(item.id.as_str()) {
            return Err(StorageError::corrupted(
                "Store de comunicações contém identificador inválido ou duplicado.",
            ));
        }
        if item.dedup_key.len() != 64
            || !item.dedup_key.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !seen_keys.insert(item.dedup_key.as_str())
        {
            return Err(StorageError::corrupted(
                "Store de comunicações contém dedup_key inválida ou duplicada.",
            ));
        }
    }
    Ok(())
}

fn generate_comm_id() -> Result<String> {
    let token = random_token_base64url(ID_RANDOM_BYTES)?;
    Ok(format!("comm-{token}"))
}

/// Store cifrado de comunicações judiciais por workspace (`communications.enc.json`).
pub struct CommunicationsStore {
    paths: WorkspacePaths,
    key: EncryptionKey,
    limits: CommunicationsLimits,
}

impl fmt::Debug for CommunicationsStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CommunicationsStore")
            .field("workspace_id", &self.paths.workspace_id())
            .field("file_path", &self.file_path())
            .field("limits", &self.limits)
            .finish()
    }
}

impl CommunicationsStore {
    /// Cria o store usando caminhos resolvidos e chave AES-256-GCM.
    pub fn new(paths: WorkspacePaths, key: EncryptionKey) -> Self {
        Self {
            paths,
            key,
            limits: CommunicationsLimits::default(),
        }
    }

    /// Cria o store para um workspace validado via [`WorkspacePaths::for_workspace`].
    pub fn for_workspace(
        data_directory: impl AsRef<Path>,
        workspace_id: &str,
        key: EncryptionKey,
    ) -> Result<Self> {
        let paths = WorkspacePaths::for_workspace(data_directory, workspace_id)?;
        Ok(Self::new(paths, key))
    }

    /// Sobrescreve os limites de itens e bytes (útil em testes).
    pub fn with_limits(mut self, limits: CommunicationsLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Caminho completo de `communications.enc.json` deste workspace.
    pub fn file_path(&self) -> PathBuf {
        self.paths.communications_file()
    }

    /// Workspace dono deste store.
    pub fn workspace_id(&self) -> &str {
        self.paths.workspace_id()
    }

    fn load_locked(&self) -> Result<CommunicationsPayload> {
        self.paths.verify_workspace_dirs_no_symlink()?;
        let Some(bytes) =
            read_bytes_limited_no_symlink(&self.file_path(), self.limits.max_envelope_bytes)?
        else {
            return Ok(CommunicationsPayload::empty(self.paths.workspace_id()));
        };
        let raw_payload = open_workspace_json_envelope(
            &bytes,
            &self.key,
            self.paths.workspace_id(),
            COMMUNICATIONS_SCHEMA,
            self.limits.max_plaintext_bytes,
            self.limits.max_envelope_bytes,
        )?;
        // Precedência estrita pós-decifragem de WorkspaceMismatch em todo o payload.
        check_payload_workspace_ids(&raw_payload, self.paths.workspace_id())?;
        let payload: CommunicationsPayload = serde_json::from_value(raw_payload)
            .map_err(|_| StorageError::corrupted("Estrutura interna de comunicações inválida."))?;
        validate_payload(&payload, self.paths.workspace_id(), &self.limits)?;
        Ok(payload)
    }

    fn save_locked(&self, payload: &CommunicationsPayload, now_ms: i64) -> Result<()> {
        validate_payload(payload, self.paths.workspace_id(), &self.limits)?;
        let plaintext = serde_json::to_vec(payload).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar comunicações: {error}"))
        })?;
        let updated_at = format_iso8601_ms(now_ms);
        let encoded = seal_workspace_envelope(
            &self.key,
            self.paths.workspace_id(),
            COMMUNICATIONS_SCHEMA,
            &updated_at,
            &plaintext,
            self.limits.max_plaintext_bytes,
            self.limits.max_envelope_bytes,
        )?;
        self.paths.ensure_workspace_dir()?;
        atomic_write_bytes(&self.file_path(), &encoded)
    }

    /// Ingere um lote deduplicando por `dedup_key` estável (dentro do lote e
    /// contra itens existentes). Duplicatas preservam leitura, triagem e
    /// timestamps originais.
    pub fn upsert_batch(
        &self,
        incoming: &[NewCommunication],
        now_ms: i64,
    ) -> Result<UpsertCommunicationsOutcome> {
        let now_iso = format_iso8601_ms(now_ms);
        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let mut index_by_key: HashMap<String, usize> = payload
                .items
                .iter()
                .enumerate()
                .map(|(index, item)| (item.dedup_key.clone(), index))
                .collect();

            let mut inserted = 0usize;
            let mut deduplicated = 0usize;
            let mut records = Vec::with_capacity(incoming.len());

            for item in incoming {
                let external_id = sanitize_single_line_opt(
                    item.external_id.as_deref(),
                    MAX_COMMUNICATION_REF_CHARS,
                    "external_id",
                )?;
                let process_number = sanitize_single_line_opt(
                    item.process_number.as_deref(),
                    MAX_COMMUNICATION_REF_CHARS,
                    "process_number",
                )?;
                let organ = sanitize_single_line_opt(
                    item.organ.as_deref(),
                    MAX_COMMUNICATION_REF_CHARS,
                    "organ",
                )?;
                let published_at = sanitize_single_line_opt(
                    item.published_at.as_deref(),
                    MAX_COMMUNICATION_REF_CHARS,
                    "published_at",
                )?;
                let summary = sanitize_summary(&item.summary)?;
                let body = sanitize_body_opt(item.body.as_deref())?;
                let deadline_ref = sanitize_deadline_ref(item.deadline_ref.as_ref())?;
                let dedup_key = compute_communication_dedup_key(
                    item.source,
                    external_id.as_deref(),
                    process_number.as_deref(),
                    published_at.as_deref(),
                    &summary,
                );

                if let Some(&existing_index) = index_by_key.get(&dedup_key) {
                    if let Some(existing) = payload.items.get(existing_index) {
                        deduplicated = deduplicated.saturating_add(1);
                        records.push(existing.clone());
                        continue;
                    }
                }
                if payload.items.len() >= self.limits.max_items {
                    return Err(StorageError::InvalidState(format!(
                        "Store de comunicações atingiu o limite máximo de {} itens.",
                        self.limits.max_items
                    )));
                }
                let record = CommunicationRecord {
                    id: generate_comm_id()?,
                    workspace_id: self.paths.workspace_id().to_string(),
                    source: item.source,
                    external_id,
                    process_number,
                    organ,
                    published_at,
                    summary,
                    body,
                    dedup_key: dedup_key.clone(),
                    deadline_ref,
                    read: false,
                    read_at: None,
                    read_by_user_id: None,
                    treatment_status: TreatmentStatus::Untreated,
                    treated_at: None,
                    treated_by_user_id: None,
                    ingested_at: now_iso.clone(),
                    updated_at: now_iso.clone(),
                };
                let new_index = payload.items.len();
                payload.items.push(record.clone());
                index_by_key.insert(dedup_key, new_index);
                inserted = inserted.saturating_add(1);
                records.push(record);
            }

            if inserted > 0 {
                self.save_locked(&payload, now_ms)?;
            }
            Ok(UpsertCommunicationsOutcome {
                inserted,
                deduplicated,
                total: payload.items.len(),
                records,
            })
        })
    }

    /// Consulta uma comunicação pelo identificador local.
    pub fn get(&self, id: &str) -> Result<Option<CommunicationRecord>> {
        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            Ok(payload.items.into_iter().find(|item| item.id == id))
        })
    }

    /// Quantidade total de comunicações armazenadas neste workspace.
    pub fn count(&self) -> Result<usize> {
        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            Ok(payload.items.len())
        })
    }

    /// Retorna `true` quando não há nenhuma comunicação armazenada (evita
    /// leitura/decifragem completa quando o arquivo ainda não existe).
    pub fn is_empty(&self) -> Result<bool> {
        let path = self.file_path();
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(StorageError::InvalidWorkspacePath(
                    "Link simbólico não permitido para arquivo de comunicações.".to_string(),
                ));
            }
            _ => {}
        }
        with_shared_path_lock(&path, || {
            let payload = self.load_locked()?;
            Ok(payload.items.is_empty())
        })
    }

    /// Lista até `limit` comunicações filtradas por `query` e por um predicado
    /// adicional (ex.: permissão de visualização por processo) em uma única
    /// leitura/decifragem sob lock compartilhado, ordenadas das mais recentes
    /// para as mais antigas.
    pub fn list_filtered<F>(
        &self,
        query: &CommunicationsQuery,
        limit: usize,
        mut predicate: F,
    ) -> Result<Vec<CommunicationRecord>>
    where
        F: FnMut(&CommunicationRecord) -> bool,
    {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let process_filter = query
            .process_number
            .as_deref()
            .map(normalize_process_key)
            .filter(|value| !value.is_empty());

        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            if payload.items.is_empty() {
                return Ok(Vec::new());
            }
            let mut filtered: Vec<CommunicationRecord> = payload
                .items
                .into_iter()
                .filter(|item| {
                    query.source.is_none_or(|source| item.source == source)
                        && query.read.is_none_or(|read| item.read == read)
                        && query
                            .treatment_status
                            .is_none_or(|status| item.treatment_status == status)
                        && process_filter.as_deref().is_none_or(|filter| {
                            item.process_number
                                .as_deref()
                                .is_some_and(|num| normalize_process_key(num) == filter)
                        })
                        && predicate(item)
                })
                .collect();
            filtered.sort_by(|left, right| {
                right
                    .published_at
                    .as_deref()
                    .unwrap_or("")
                    .cmp(left.published_at.as_deref().unwrap_or(""))
                    .then_with(|| right.ingested_at.cmp(&left.ingested_at))
                    .then_with(|| left.id.cmp(&right.id))
            });
            filtered.truncate(limit);
            Ok(filtered)
        })
    }

    /// Lista comunicações filtradas e paginadas (mais recentes primeiro).
    pub fn list_page(&self, query: &CommunicationsQuery) -> Result<CommunicationsPage> {
        let limit = if query.limit == 0 {
            DEFAULT_PAGE_LIMIT
        } else {
            query.limit.min(MAX_PAGE_LIMIT)
        };
        let process_filter = query
            .process_number
            .as_deref()
            .map(normalize_process_key)
            .filter(|value| !value.is_empty());

        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            let mut filtered: Vec<CommunicationRecord> = payload
                .items
                .into_iter()
                .filter(|item| {
                    query.source.is_none_or(|source| item.source == source)
                        && query.read.is_none_or(|read| item.read == read)
                        && query
                            .treatment_status
                            .is_none_or(|status| item.treatment_status == status)
                        && process_filter.as_deref().is_none_or(|filter| {
                            item.process_number
                                .as_deref()
                                .is_some_and(|num| normalize_process_key(num) == filter)
                        })
                })
                .collect();
            filtered.sort_by(|left, right| {
                right
                    .published_at
                    .as_deref()
                    .unwrap_or("")
                    .cmp(left.published_at.as_deref().unwrap_or(""))
                    .then_with(|| right.ingested_at.cmp(&left.ingested_at))
                    .then_with(|| left.id.cmp(&right.id))
            });

            let total = filtered.len();
            let offset = query.offset.min(total);
            let items: Vec<CommunicationRecord> =
                filtered.into_iter().skip(offset).take(limit).collect();
            let has_more = offset.saturating_add(items.len()) < total;
            Ok(CommunicationsPage {
                items,
                total,
                offset,
                limit,
                has_more,
            })
        })
    }

    /// Atualiza apenas o status de leitura (sem alterar tratamento nem prazos).
    pub fn mark_read(
        &self,
        id: &str,
        read: bool,
        actor_user_id: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<CommunicationRecord>> {
        let actor =
            sanitize_single_line_opt(actor_user_id, MAX_COMMUNICATION_REF_CHARS, "actor_user_id")?;
        let now_iso = format_iso8601_ms(now_ms);
        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let Some(index) = payload.items.iter().position(|item| item.id == id) else {
                return Ok(None);
            };
            let Some(entry) = payload.items.get_mut(index) else {
                return Ok(None);
            };
            entry.read = read;
            if read {
                entry.read_at = Some(now_iso.clone());
                entry.read_by_user_id = actor;
            } else {
                entry.read_at = None;
                entry.read_by_user_id = None;
            }
            entry.updated_at = now_iso;
            let updated = entry.clone();
            self.save_locked(&payload, now_ms)?;
            Ok(Some(updated))
        })
    }

    /// Atualiza apenas a triagem/tratamento interno (separado de leitura e de
    /// ciência judicial; nunca altera `deadline_ref` nem infere `fatalDeadline`).
    pub fn mark_treatment(
        &self,
        id: &str,
        status: TreatmentStatus,
        actor_user_id: Option<&str>,
        now_ms: i64,
    ) -> Result<Option<CommunicationRecord>> {
        let actor =
            sanitize_single_line_opt(actor_user_id, MAX_COMMUNICATION_REF_CHARS, "actor_user_id")?;
        let now_iso = format_iso8601_ms(now_ms);
        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let Some(index) = payload.items.iter().position(|item| item.id == id) else {
                return Ok(None);
            };
            let Some(entry) = payload.items.get_mut(index) else {
                return Ok(None);
            };
            entry.treatment_status = status;
            if status == TreatmentStatus::Untreated {
                entry.treated_at = None;
                entry.treated_by_user_id = None;
            } else {
                entry.treated_at = Some(now_iso.clone());
                entry.treated_by_user_id = actor;
            }
            entry.updated_at = now_iso;
            let updated = entry.clone();
            self.save_locked(&payload, now_ms)?;
            Ok(Some(updated))
        })
    }
}
