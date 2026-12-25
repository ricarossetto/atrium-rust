//! Store cifrado dedicado de documentos por workspace (`<workspace>/documents/`).
//!
//! # Layout e garantias
//!
//! - `<workspace>/documents/documents-index.enc.json`: índice cifrado
//!   AES-256-GCM com metadados (`id`, `workspace_id`, `process_id`, `title`,
//!   `mime_type`, `size_bytes`, `sha256`, `created_at`, `visibility_scope`,
//!   `owner_user_id`), gravado atomicamente em modo `0600`.
//! - `<workspace>/documents/<document_id>.doc.enc.json`: envelope cifrado
//!   AES-256-GCM contendo framing binário `[len u32 BE][header JSON][bytes]`
//!   vinculando `workspaceId`, `documentId` e `sha256` dentro do ciphertext
//!   autenticado (sem dupla codificação base64), modo `0600`, escrita atômica.
//! - Tetos de tamanho por documento (padrão 16 MiB), total por workspace
//!   (padrão 256 MiB), contagem e envelope são validados **antes** de
//!   ler/decifrar e **antes** de gravar.
//! - `document_id` aceita somente ASCII `[A-Za-z0-9_-]`, iniciando em
//!   `[A-Za-z0-9]`, bloqueando `.`, `..`, `/`, `\`, `%`, null bytes e links
//!   simbólicos.
//! - Integridade SHA-256 e `documentId` são conferidos em toda leitura.
//! - Divergência de `workspaceId` retorna
//!   [`StorageError::Security(SecurityError::WorkspaceMismatch)`] com
//!   precedência estrita pré e pós-decifragem.

use crate::atomic::{
    atomic_write_bytes, check_dir_not_symlink_if_exists, check_file_not_symlink_if_exists,
    ensure_private_dir_no_symlink, is_windows_reserved_name, read_bytes_limited_no_symlink,
    remove_file_no_symlink, with_shared_path_lock,
};
use crate::envelope::{
    check_json_workspace_id_precedence, open_workspace_envelope, open_workspace_json_envelope,
    seal_workspace_envelope, workspace_mismatch_error,
};
use crate::error::{Result, StorageError};
use crate::time::format_iso8601_ms;
use crate::workspace::{resolve_child_file, WorkspacePaths};
use atrium_core::item_ids::same_id;
use atrium_security::{constant_time_eq_str, random_bytes, sha256_hex, EncryptionKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// Schema do índice cifrado de documentos.
pub const DOCUMENTS_INDEX_SCHEMA: &str = "atrium-documents-index-v1";
/// Schema do envelope cifrado de conteúdo de documento.
pub const DOCUMENT_BLOB_SCHEMA: &str = "atrium-document-blob-v1";
/// Sufixo dos arquivos cifrados de documento.
pub const DOCUMENT_FILE_SUFFIX: &str = ".doc.enc.json";
/// Comprimento máximo de `document_id`.
pub const MAX_DOCUMENT_ID_CHARS: usize = 64;
/// Comprimento máximo de `title` (caracteres).
pub const MAX_DOCUMENT_TITLE_CHARS: usize = 240;
/// Comprimento máximo de `mime_type` (caracteres).
pub const MAX_MIME_TYPE_CHARS: usize = 128;
/// Comprimento máximo de identificadores de processo/usuário.
pub const MAX_DOCUMENT_REF_CHARS: usize = 128;
/// Teto padrão por documento (16 MiB de bytes crus).
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
/// Teto padrão do envelope JSON cifrado por documento (22 MiB).
pub const MAX_DOCUMENT_ENVELOPE_BYTES: usize = 22 * 1024 * 1024;
/// Teto padrão somado de bytes crus por workspace (256 MiB).
pub const MAX_WORKSPACE_DOCUMENTS_BYTES: u64 = 256 * 1024 * 1024;
/// Teto padrão de documentos indexados por workspace.
pub const MAX_DOCUMENTS_COUNT: usize = 4_096;
/// Teto padrão do plaintext JSON do índice (4 MiB).
pub const MAX_DOCUMENTS_INDEX_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
/// Teto padrão do envelope JSON cifrado do índice (6 MiB).
pub const MAX_DOCUMENTS_INDEX_ENVELOPE_BYTES: usize = 6 * 1024 * 1024;

const MAX_BLOB_HEADER_BYTES: usize = 1024;
/// Subdiretório de `recovery/` que recebe blobs órfãos retirados de `documents/`.
const ORPHAN_BLOBS_DIR_NAME: &str = "orphan-blobs";

/// Escopo de visibilidade do documento dentro do workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityScope {
    /// Visível conforme RBAC padrão do escritório.
    Workspace,
    /// Privado ao `owner_user_id` declarado (fail-closed se ausente).
    Private,
}

/// Metadados cifrados de um documento armazenado fora do `app-state.json`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DocumentMetadata {
    /// Identificador único validado (sem path traversal).
    pub id: String,
    /// Workspace dono deste documento.
    pub workspace_id: String,
    /// Identificador do processo vinculado, quando houver.
    pub process_id: Option<String>,
    /// Título do documento (redigido em `Debug`).
    pub title: String,
    /// Tipo MIME validado (ex.: `application/pdf`).
    pub mime_type: String,
    /// Tamanho exato do conteúdo cru em bytes.
    pub size_bytes: u64,
    /// Digest SHA-256 hexadecimal minúsculo do conteúdo cru.
    pub sha256: String,
    /// Instante ISO 8601 UTC de criação/gravação.
    pub created_at: String,
    /// Escopo de visibilidade (`workspace` ou `private`).
    pub visibility_scope: VisibilityScope,
    /// Usuário proprietário (obrigatório quando `visibility_scope == Private`).
    pub owner_user_id: Option<String>,
    /// Nome versionado do arquivo de blob cifrado dentro de `documents/`
    /// (`<id>.<rev>.doc.enc.json`). Quando ausente (formato anterior),
    /// resolve para `<id>.doc.enc.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blob_file_name: Option<String>,
    /// Carimbo de alteração de metadados após a gravação, em milissegundos UTC
    /// (ex.: desvínculo de processo). Ausente em documentos nunca alterados.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at_ms: Option<i64>,
}

impl fmt::Debug for DocumentMetadata {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentMetadata")
            .field("id", &self.id)
            .field("workspace_id", &self.workspace_id)
            .field(
                "process_id",
                &self.process_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field("title", &"[REDACTED]")
            .field("mime_type", &self.mime_type)
            .field("size_bytes", &self.size_bytes)
            .field("sha256", &self.sha256)
            .field("created_at", &self.created_at)
            .field("visibility_scope", &self.visibility_scope)
            .field(
                "owner_user_id",
                &self.owner_user_id.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Entrada para gravação cifrada de um documento.
pub struct PutDocumentInput<'a> {
    /// Identificador único validado (`[A-Za-z0-9][A-Za-z0-9_-]*`).
    pub id: &'a str,
    /// Processo vinculado (opcional).
    pub process_id: Option<&'a str>,
    /// Título descritivo (sanitizado e cifrado no índice).
    pub title: &'a str,
    /// Tipo MIME ASCII seguro.
    pub mime_type: &'a str,
    /// Escopo de visibilidade (`Workspace` ou `Private`).
    pub visibility_scope: VisibilityScope,
    /// Proprietário do documento (obrigatório para `Private`).
    pub owner_user_id: Option<&'a str>,
    /// Conteúdo binário cru a ser cifrado.
    pub bytes: &'a [u8],
}

impl fmt::Debug for PutDocumentInput<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PutDocumentInput")
            .field("id", &self.id)
            .field("mime_type", &self.mime_type)
            .field("visibility_scope", &self.visibility_scope)
            .field("title", &"[REDACTED]")
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

/// Documento carregado e validado com integridade SHA-256 conferida.
#[derive(Clone, PartialEq, Eq)]
pub struct LoadedDocument {
    /// Metadados do índice cifrado.
    pub metadata: DocumentMetadata,
    /// Conteúdo binário cru (redigido em `Debug`).
    pub bytes: Vec<u8>,
}

impl fmt::Debug for LoadedDocument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LoadedDocument")
            .field("metadata", &self.metadata)
            .field("bytes", &format!("[REDACTED {} bytes]", self.bytes.len()))
            .finish()
    }
}

/// Limites configuráveis de armazenamento de documentos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocumentsLimits {
    /// Teto em bytes crus por documento.
    pub max_document_bytes: usize,
    /// Teto em bytes do envelope JSON cifrado por documento.
    pub max_document_envelope_bytes: usize,
    /// Teto total somado de bytes crus por workspace.
    pub max_workspace_total_bytes: u64,
    /// Teto de documentos no índice por workspace.
    pub max_documents_count: usize,
    /// Teto em bytes do plaintext JSON do índice.
    pub max_index_plaintext_bytes: usize,
    /// Teto em bytes do envelope JSON cifrado do índice.
    pub max_index_envelope_bytes: usize,
}

impl Default for DocumentsLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: MAX_DOCUMENT_BYTES,
            max_document_envelope_bytes: MAX_DOCUMENT_ENVELOPE_BYTES,
            max_workspace_total_bytes: MAX_WORKSPACE_DOCUMENTS_BYTES,
            max_documents_count: MAX_DOCUMENTS_COUNT,
            max_index_plaintext_bytes: MAX_DOCUMENTS_INDEX_PLAINTEXT_BYTES,
            max_index_envelope_bytes: MAX_DOCUMENTS_INDEX_ENVELOPE_BYTES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DocumentsIndexPayload {
    schema: String,
    workspace_id: String,
    documents: Vec<DocumentMetadata>,
}

impl DocumentsIndexPayload {
    fn empty(workspace_id: &str) -> Self {
        Self {
            schema: DOCUMENTS_INDEX_SCHEMA.to_string(),
            workspace_id: workspace_id.to_string(),
            documents: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DocumentBlobHeader {
    workspace_id: String,
    document_id: String,
    sha256: String,
}

/// Valida `document_id` estritamente contra travessia de diretório e colisões
/// case-insensitive em macOS/Windows: somente ASCII minúsculo `[a-z0-9_-]`,
/// iniciando em `[a-z0-9]`, tamanho `1..=MAX_DOCUMENT_ID_CHARS`, recusando nomes
/// reservados de dispositivos do Windows.
pub fn validate_document_id(document_id: &str) -> Result<String> {
    let bytes = document_id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DOCUMENT_ID_CHARS {
        return Err(StorageError::InvalidFileName(document_id.to_string()));
    }
    let Some(&first) = bytes.first() else {
        return Err(StorageError::InvalidFileName(document_id.to_string()));
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(StorageError::InvalidFileName(document_id.to_string()));
    }
    if !bytes.iter().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-' || *byte == b'_'
    }) {
        return Err(StorageError::InvalidFileName(document_id.to_string()));
    }
    if is_windows_reserved_name(document_id) {
        return Err(StorageError::InvalidFileName(document_id.to_string()));
    }
    Ok(document_id.to_string())
}

fn generate_blob_file_name(document_id: &str) -> String {
    let mut rev = String::with_capacity(24);
    for byte in random_bytes(12) {
        use std::fmt::Write as _;
        let _ = write!(&mut rev, "{byte:02x}");
    }
    format!("{document_id}.{rev}{DOCUMENT_FILE_SUFFIX}")
}

fn validate_blob_file_name(document_id: &str, file_name: &str) -> Result<()> {
    let legacy = format!("{document_id}{DOCUMENT_FILE_SUFFIX}");
    if file_name == legacy {
        return Ok(());
    }
    let prefix = format!("{document_id}.");
    let Some(rest) = file_name
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(DOCUMENT_FILE_SUFFIX))
    else {
        return Err(StorageError::corrupted(
            "Nome de blob cifrado inválido no índice.",
        ));
    };
    if !(16..=32).contains(&rest.len())
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(StorageError::corrupted(
            "Revisão de blob cifrado inválida no índice.",
        ));
    }
    Ok(())
}

/// Move um blob órfão para a quarentena sem sobrescrever outro de mesmo nome.
fn quarantine_orphan_blob(source: &Path, quarantine_dir: &Path, name: &str) -> std::io::Result<()> {
    let mut target = quarantine_dir.join(name);
    while target.symlink_metadata().is_ok() {
        let suffix = random_bytes(4)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        target = quarantine_dir.join(format!("{name}.{suffix}"));
    }
    std::fs::rename(source, &target)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn resolve_blob_file_name(metadata: &DocumentMetadata) -> Result<String> {
    match metadata.blob_file_name.as_deref() {
        Some(name) => {
            validate_blob_file_name(&metadata.id, name)?;
            Ok(name.to_string())
        }
        None => Ok(format!("{}{DOCUMENT_FILE_SUFFIX}", metadata.id)),
    }
}

fn is_forbidden_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

fn sanitize_title(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StorageError::InvalidState(
            "Título do documento não pode ser vazio.".to_string(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_forbidden_bidi_or_invisible(c))
    {
        return Err(StorageError::InvalidState(
            "Título do documento contém caracteres de controle ou bidirecionais inválidos."
                .to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_DOCUMENT_TITLE_CHARS {
        return Err(StorageError::InvalidState(format!(
            "Título do documento excede o limite de {MAX_DOCUMENT_TITLE_CHARS} caracteres."
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_mime_type(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MIME_TYPE_CHARS {
        return Err(StorageError::InvalidState(
            "Tipo MIME do documento inválido.".to_string(),
        ));
    }
    let Some((kind, subtype)) = trimmed.split_once('/') else {
        return Err(StorageError::InvalidState(
            "Tipo MIME do documento deve seguir o formato tipo/subtipo.".to_string(),
        ));
    };
    let valid_part = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'+' | b'_')
            })
    };
    if !valid_part(kind) || !valid_part(subtype) {
        return Err(StorageError::InvalidState(
            "Tipo MIME do documento contém caracteres inválidos.".to_string(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_optional_ref(raw: Option<&str>, label: &str) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(char::is_control) || trimmed.chars().count() > MAX_DOCUMENT_REF_CHARS {
        return Err(StorageError::InvalidState(format!(
            "{label} do documento inválido."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn encode_blob_plaintext(
    workspace_id: &str,
    document_id: &str,
    sha256: &str,
    content: &[u8],
) -> Result<Vec<u8>> {
    let header = DocumentBlobHeader {
        workspace_id: workspace_id.to_string(),
        document_id: document_id.to_string(),
        sha256: sha256.to_string(),
    };
    let header_bytes = serde_json::to_vec(&header).map_err(|error| {
        StorageError::InvalidState(format!(
            "Falha ao serializar cabeçalho do documento: {error}"
        ))
    })?;
    if header_bytes.len() > MAX_BLOB_HEADER_BYTES {
        return Err(StorageError::InvalidState(
            "Cabeçalho interno do documento excede o limite permitido.".to_string(),
        ));
    }
    let header_len = u32::try_from(header_bytes.len()).map_err(|_| {
        StorageError::InvalidState("Tamanho do cabeçalho do documento inválido.".to_string())
    })?;
    let mut plaintext = Vec::with_capacity(4 + header_bytes.len() + content.len());
    plaintext.extend_from_slice(&header_len.to_be_bytes());
    plaintext.extend_from_slice(&header_bytes);
    plaintext.extend_from_slice(content);
    Ok(plaintext)
}

fn decode_blob_plaintext(
    plaintext: &[u8],
    expected_workspace_id: &str,
    expected_document_id: &str,
    max_document_bytes: usize,
) -> Result<(DocumentBlobHeader, Vec<u8>)> {
    if plaintext.len() < 4 {
        return Err(StorageError::corrupted(
            "Blob cifrado do documento truncado.",
        ));
    }
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&plaintext[..4]);
    let header_len = u32::from_be_bytes(len_bytes) as usize;
    if header_len == 0 || header_len > MAX_BLOB_HEADER_BYTES {
        return Err(StorageError::corrupted(
            "Cabeçalho interno do documento com tamanho inválido.",
        ));
    }
    let content_start = 4usize
        .checked_add(header_len)
        .filter(|end| *end <= plaintext.len())
        .ok_or_else(|| StorageError::corrupted("Blob cifrado do documento truncado."))?;
    let raw_header: Value = serde_json::from_slice(&plaintext[4..content_start])
        .map_err(|_| StorageError::corrupted("Cabeçalho interno do documento inválido."))?;
    if !raw_header.is_object() {
        return Err(StorageError::corrupted(
            "Cabeçalho interno do documento deve ser objeto JSON.",
        ));
    }
    // Precedência estrita pós-decifragem de WorkspaceMismatch.
    check_json_workspace_id_precedence(&raw_header, expected_workspace_id)?;

    let header: DocumentBlobHeader = serde_json::from_value(raw_header)
        .map_err(|_| StorageError::corrupted("Metadados internos do blob inválidos."))?;
    if !constant_time_eq_str(&header.workspace_id, expected_workspace_id) {
        return Err(workspace_mismatch_error());
    }
    if !constant_time_eq_str(&header.document_id, expected_document_id) {
        return Err(StorageError::corrupted(
            "Identificador do documento no blob diverge do índice.",
        ));
    }
    let content = plaintext[content_start..].to_vec();
    if content.len() > max_document_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_document_bytes,
        });
    }
    Ok((header, content))
}

fn check_index_workspace_ids(raw: &Value, expected_workspace_id: &str) -> Result<()> {
    let Some(object) = raw.as_object() else {
        return Err(StorageError::corrupted(
            "Índice de documentos deve ser objeto JSON.",
        ));
    };
    if let Some(ws) = object.get("workspaceId").and_then(Value::as_str) {
        if !constant_time_eq_str(ws, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    if let Some(entries) = object.get("documents").and_then(Value::as_array) {
        for entry in entries {
            if let Some(ws) = entry.get("workspaceId").and_then(Value::as_str) {
                if !constant_time_eq_str(ws, expected_workspace_id) {
                    return Err(workspace_mismatch_error());
                }
            }
        }
    }
    Ok(())
}

fn validate_index(
    index: &DocumentsIndexPayload,
    expected_workspace_id: &str,
    limits: &DocumentsLimits,
) -> Result<()> {
    if !constant_time_eq_str(&index.workspace_id, expected_workspace_id) {
        return Err(workspace_mismatch_error());
    }
    for doc in &index.documents {
        if !constant_time_eq_str(&doc.workspace_id, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    if index.schema != DOCUMENTS_INDEX_SCHEMA {
        return Err(StorageError::corrupted(
            "Schema interno do índice de documentos inesperado.",
        ));
    }
    if index.documents.len() > limits.max_documents_count {
        return Err(StorageError::corrupted(
            "Quantidade de documentos no índice excede o limite configurado.",
        ));
    }
    let mut seen_lower = HashSet::with_capacity(index.documents.len());
    for doc in &index.documents {
        validate_document_id(&doc.id)
            .map_err(|_| StorageError::corrupted("Índice contém document_id inválido."))?;
        if !seen_lower.insert(doc.id.to_ascii_lowercase()) {
            return Err(StorageError::corrupted(
                "Índice de documentos contém identificador duplicado.",
            ));
        }
        if let Some(name) = doc.blob_file_name.as_deref() {
            validate_blob_file_name(&doc.id, name)?;
        }
        if doc.visibility_scope == VisibilityScope::Private
            && doc
                .owner_user_id
                .as_deref()
                .is_none_or(|owner| owner.trim().is_empty())
        {
            return Err(StorageError::corrupted(
                "Documento privado no índice está sem owner_user_id.",
            ));
        }
        if doc.sha256.len() != 64 || !doc.sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(StorageError::corrupted(
                "Índice contém checksum SHA-256 inválido.",
            ));
        }
    }
    Ok(())
}

/// Store cifrado de documentos por workspace (`<workspace>/documents/`).
pub struct DocumentsStore {
    paths: WorkspacePaths,
    key: EncryptionKey,
    limits: DocumentsLimits,
}

impl fmt::Debug for DocumentsStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentsStore")
            .field("workspace_id", &self.paths.workspace_id())
            .field("documents_dir", &self.paths.documents_dir())
            .field("limits", &self.limits)
            .finish()
    }
}

impl DocumentsStore {
    /// Cria o store usando caminhos resolvidos e chave AES-256-GCM.
    pub fn new(paths: WorkspacePaths, key: EncryptionKey) -> Self {
        Self {
            paths,
            key,
            limits: DocumentsLimits::default(),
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

    /// Sobrescreve limites de tamanho e contagem (útil para testes).
    pub fn with_limits(mut self, limits: DocumentsLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Diretório `<workspace>/documents/`.
    pub fn documents_dir(&self) -> PathBuf {
        self.paths.documents_dir()
    }

    /// Caminho do índice cifrado `<workspace>/documents/documents-index.enc.json`.
    pub fn index_file_path(&self) -> PathBuf {
        self.paths.documents_index_file()
    }

    /// Workspace dono deste store.
    pub fn workspace_id(&self) -> &str {
        self.paths.workspace_id()
    }

    fn verify_docs_dirs_no_symlink(&self) -> Result<()> {
        self.paths.verify_workspace_dirs_no_symlink()?;
        check_dir_not_symlink_if_exists(
            &self.paths.documents_dir(),
            "Diretório de documentos simbólico ou inválido recusado.",
        )
    }

    fn blob_path_for_file_name(&self, document_id: &str, file_name: &str) -> Result<PathBuf> {
        self.verify_docs_dirs_no_symlink()?;
        let dir = self.paths.documents_dir();
        let candidate = resolve_child_file(&dir, file_name)?;
        let boundary_ok = candidate
            .strip_prefix(&dir)
            .map(|relative| {
                let mut components = relative.components();
                matches!(
                    components.next(),
                    Some(Component::Normal(name)) if name == OsStr::new(file_name)
                ) && components.next().is_none()
            })
            .unwrap_or(false);
        if !boundary_ok {
            return Err(StorageError::InvalidFileName(document_id.to_string()));
        }
        Ok(candidate)
    }

    fn load_index_locked(&self) -> Result<DocumentsIndexPayload> {
        self.verify_docs_dirs_no_symlink()?;
        let Some(bytes) = read_bytes_limited_no_symlink(
            &self.index_file_path(),
            self.limits.max_index_envelope_bytes,
        )?
        else {
            return Ok(DocumentsIndexPayload::empty(self.paths.workspace_id()));
        };
        let raw_payload = open_workspace_json_envelope(
            &bytes,
            &self.key,
            self.paths.workspace_id(),
            DOCUMENTS_INDEX_SCHEMA,
            self.limits.max_index_plaintext_bytes,
            self.limits.max_index_envelope_bytes,
        )?;
        check_index_workspace_ids(&raw_payload, self.paths.workspace_id())?;
        let index: DocumentsIndexPayload = serde_json::from_value(raw_payload).map_err(|_| {
            StorageError::corrupted("Estrutura interna do índice de documentos inválida.")
        })?;
        validate_index(&index, self.paths.workspace_id(), &self.limits)?;
        Ok(index)
    }

    fn seal_index(&self, index: &DocumentsIndexPayload, updated_at: &str) -> Result<Vec<u8>> {
        validate_index(index, self.paths.workspace_id(), &self.limits)?;
        let plaintext = serde_json::to_vec(index).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar índice de documentos: {error}"))
        })?;
        seal_workspace_envelope(
            &self.key,
            self.paths.workspace_id(),
            DOCUMENTS_INDEX_SCHEMA,
            updated_at,
            &plaintext,
            self.limits.max_index_plaintext_bytes,
            self.limits.max_index_envelope_bytes,
        )
    }

    /// Grava (ou substitui) um documento cifrado e atualiza o índice cifrado,
    /// ambos atomicamente em modo `0600`.
    ///
    /// Cada gravação utiliza um nome de blob versionado único para que uma
    /// substituição nunca sobrescreva nem corrompa o blob anterior caso a
    /// persistência do índice falhe; o blob anterior só é removido após o
    /// commit atômico do novo índice.
    pub fn put(&self, input: PutDocumentInput<'_>, now_ms: i64) -> Result<DocumentMetadata> {
        self.put_with_writers(input, now_ms, atomic_write_bytes, atomic_write_bytes)
    }

    fn put_with_writers<WB, WI>(
        &self,
        input: PutDocumentInput<'_>,
        now_ms: i64,
        write_blob: WB,
        write_index: WI,
    ) -> Result<DocumentMetadata>
    where
        WB: FnOnce(&Path, &[u8]) -> Result<()>,
        WI: FnOnce(&Path, &[u8]) -> Result<()>,
    {
        let id = validate_document_id(input.id)?;
        let title = sanitize_title(input.title)?;
        let mime_type = validate_mime_type(input.mime_type)?;
        let process_id = validate_optional_ref(input.process_id, "process_id")?;
        let owner_user_id = validate_optional_ref(input.owner_user_id, "owner_user_id")?;
        if input.visibility_scope == VisibilityScope::Private && owner_user_id.is_none() {
            return Err(StorageError::InvalidState(
                "Documento privado exige owner_user_id.".to_string(),
            ));
        }
        if input.bytes.len() > self.limits.max_document_bytes {
            return Err(StorageError::PayloadTooLarge {
                limit_bytes: self.limits.max_document_bytes,
            });
        }
        let new_size = input.bytes.len() as u64;
        let sha256 = sha256_hex(input.bytes);
        let now_iso = format_iso8601_ms(now_ms);

        with_shared_path_lock(&self.index_file_path(), || {
            let mut index = self.load_index_locked()?;
            let existing_pos = index.documents.iter().position(|doc| doc.id == id);
            let (existing_size, old_blob_path) =
                match existing_pos.and_then(|pos| index.documents.get(pos)) {
                    Some(existing) => {
                        let old_name = resolve_blob_file_name(existing)?;
                        let old_path = self.blob_path_for_file_name(&existing.id, &old_name)?;
                        let _ = check_file_not_symlink_if_exists(&old_path)?;
                        (existing.size_bytes, Some(old_path))
                    }
                    None => (0, None),
                };
            if existing_pos.is_none() && index.documents.len() >= self.limits.max_documents_count {
                return Err(StorageError::InvalidState(format!(
                    "Workspace atingiu o limite máximo de {} documentos.",
                    self.limits.max_documents_count
                )));
            }
            let current_total = index
                .documents
                .iter()
                .fold(0u64, |acc, doc| acc.saturating_add(doc.size_bytes));
            let projected_total = current_total
                .saturating_sub(existing_size)
                .checked_add(new_size);
            match projected_total {
                Some(total) if total <= self.limits.max_workspace_total_bytes => {}
                _ => {
                    return Err(StorageError::PayloadTooLarge {
                        limit_bytes: usize::try_from(self.limits.max_workspace_total_bytes)
                            .unwrap_or(usize::MAX),
                    });
                }
            }

            let new_blob_name = generate_blob_file_name(&id);
            let new_blob_path = self.blob_path_for_file_name(&id, &new_blob_name)?;
            let metadata = DocumentMetadata {
                id: id.clone(),
                workspace_id: self.paths.workspace_id().to_string(),
                process_id,
                title,
                mime_type,
                size_bytes: new_size,
                sha256: sha256.clone(),
                created_at: now_iso.clone(),
                visibility_scope: input.visibility_scope,
                owner_user_id,
                blob_file_name: Some(new_blob_name),
                // `created_at` já registra a gravação; omitir o campo mantém o
                // índice legível por versões que não conhecem `updatedAtMs`.
                updated_at_ms: None,
            };
            let blob_plaintext =
                encode_blob_plaintext(self.paths.workspace_id(), &id, &sha256, input.bytes)?;
            let max_blob_plaintext = self
                .limits
                .max_document_bytes
                .saturating_add(MAX_BLOB_HEADER_BYTES)
                .saturating_add(4);
            let blob_encoded = seal_workspace_envelope(
                &self.key,
                self.paths.workspace_id(),
                DOCUMENT_BLOB_SCHEMA,
                &now_iso,
                &blob_plaintext,
                max_blob_plaintext,
                self.limits.max_document_envelope_bytes,
            )?;

            if let Some(pos) = existing_pos {
                if let Some(slot) = index.documents.get_mut(pos) {
                    *slot = metadata.clone();
                }
            } else {
                index.documents.push(metadata.clone());
            }
            let index_encoded = self.seal_index(&index, &now_iso)?;

            self.paths.ensure_documents_dir()?;
            write_blob(&new_blob_path, &blob_encoded)?;
            if let Err(error) = write_index(&self.index_file_path(), &index_encoded) {
                let _ = remove_file_no_symlink(&new_blob_path);
                return Err(error);
            }
            if let Some(old_path) = old_blob_path {
                if old_path != new_blob_path {
                    let _ = remove_file_no_symlink(&old_path);
                }
            }
            Ok(metadata)
        })
    }

    /// Lê e decifra um documento conferindo `workspaceId`, `documentId`, tamanho
    /// e integridade SHA-256. Retorna `Ok(None)` quando inexistente no índice.
    pub fn get(&self, document_id: &str) -> Result<Option<LoadedDocument>> {
        let id = validate_document_id(document_id)?;
        with_shared_path_lock(&self.index_file_path(), || {
            let index = self.load_index_locked()?;
            let Some(metadata) = index.documents.into_iter().find(|doc| doc.id == id) else {
                return Ok(None);
            };
            let file_name = resolve_blob_file_name(&metadata)?;
            let blob_path = self.blob_path_for_file_name(&metadata.id, &file_name)?;
            let Some(blob_bytes) =
                read_bytes_limited_no_symlink(&blob_path, self.limits.max_document_envelope_bytes)?
            else {
                return Err(StorageError::corrupted(
                    "Arquivo cifrado do documento não encontrado no disco.",
                ));
            };
            let max_blob_plaintext = self
                .limits
                .max_document_bytes
                .saturating_add(MAX_BLOB_HEADER_BYTES)
                .saturating_add(4);
            let plaintext = open_workspace_envelope(
                &blob_bytes,
                &self.key,
                self.paths.workspace_id(),
                DOCUMENT_BLOB_SCHEMA,
                max_blob_plaintext,
                self.limits.max_document_envelope_bytes,
            )?;
            let (header, content) = decode_blob_plaintext(
                &plaintext,
                self.paths.workspace_id(),
                &metadata.id,
                self.limits.max_document_bytes,
            )?;
            if content.len() as u64 != metadata.size_bytes {
                return Err(StorageError::corrupted(
                    "Tamanho do documento decifrado diverge do índice.",
                ));
            }
            let actual_sha256 = sha256_hex(&content);
            if !constant_time_eq_str(&actual_sha256, &metadata.sha256)
                || !constant_time_eq_str(&actual_sha256, &header.sha256)
            {
                return Err(StorageError::corrupted(
                    "Integridade SHA-256 do documento inválida.",
                ));
            }
            Ok(Some(LoadedDocument {
                metadata,
                bytes: content,
            }))
        })
    }

    /// Consulta somente os metadados cifrados de um documento.
    pub fn get_metadata(&self, document_id: &str) -> Result<Option<DocumentMetadata>> {
        let id = validate_document_id(document_id)?;
        with_shared_path_lock(&self.index_file_path(), || {
            let index = self.load_index_locked()?;
            Ok(index.documents.into_iter().find(|doc| doc.id == id))
        })
    }

    /// Lista metadados de documentos ordenados por `(created_at, id)`.
    pub fn list(&self, process_id_filter: Option<&str>) -> Result<Vec<DocumentMetadata>> {
        with_shared_path_lock(&self.index_file_path(), || {
            let index = self.load_index_locked()?;
            let mut docs: Vec<DocumentMetadata> = index
                .documents
                .into_iter()
                .filter(|doc| {
                    process_id_filter.is_none_or(|filter| {
                        let process_id = doc.process_id.as_deref();
                        process_id.is_some_and(|id| same_id(id, filter))
                    })
                })
                .collect();
            docs.sort_by(|left, right| {
                left.created_at
                    .cmp(&right.created_at)
                    .then_with(|| left.id.cmp(&right.id))
            });
            Ok(docs)
        })
    }

    /// Remove um documento do índice cifrado (atomicamente) e apaga seu blob.
    /// Valida symlink/contenção do blob **antes** de mutar o índice.
    pub fn delete(&self, document_id: &str, now_ms: i64) -> Result<bool> {
        let id = validate_document_id(document_id)?;
        with_shared_path_lock(&self.index_file_path(), || {
            let mut index = self.load_index_locked()?;
            let Some(pos) = index.documents.iter().position(|doc| doc.id == id) else {
                return Ok(false);
            };
            let Some(removed) = index.documents.get(pos) else {
                return Ok(false);
            };
            let file_name = resolve_blob_file_name(removed)?;
            let blob_path = self.blob_path_for_file_name(&removed.id, &file_name)?;
            // Verifica symlink/tipo regular ANTES de persistir a remoção no índice.
            let _ = check_file_not_symlink_if_exists(&blob_path)?;

            index.documents.remove(pos);
            let now_iso = format_iso8601_ms(now_ms);
            let index_encoded = self.seal_index(&index, &now_iso)?;
            self.paths.ensure_documents_dir()?;
            atomic_write_bytes(&self.index_file_path(), &index_encoded)?;
            let _ = remove_file_no_symlink(&blob_path)?;
            let _ = self.gc_orphan_blobs_locked(&index);
            Ok(true)
        })
    }

    /// Remove o vínculo `process_id` de todos os documentos que apontem para
    /// qualquer processo em `removed_process_ids`, atualizando `updated_at_ms`.
    /// Retorna a quantidade de documentos desvinculados.
    pub fn unlink_process_ids(
        &self,
        removed_process_ids: &std::collections::HashSet<String>,
        now_ms: i64,
    ) -> Result<usize> {
        self.update_process_documents(removed_process_ids, now_ms, |doc| {
            doc.process_id = None;
            true
        })
    }

    /// Torna particulares de `owner_user_id` os documentos comuns ligados a
    /// `process_ids`. Usado antes de excluir processo particular, para que o
    /// desvínculo não os mostre ao escritório. Retorna quantos mudaram.
    pub fn restrict_process_documents(
        &self,
        process_ids: &std::collections::HashSet<String>,
        owner_user_id: &str,
        now_ms: i64,
    ) -> Result<usize> {
        self.update_process_documents(process_ids, now_ms, |doc| {
            if doc.visibility_scope == VisibilityScope::Private {
                return false;
            }
            doc.visibility_scope = VisibilityScope::Private;
            doc.owner_user_id = Some(owner_user_id.to_string());
            true
        })
    }

    /// Altera os metadados dos documentos ligados a `process_ids`. `change`
    /// devolve se mudou algo.
    fn update_process_documents(
        &self,
        process_ids: &std::collections::HashSet<String>,
        now_ms: i64,
        change: impl Fn(&mut DocumentMetadata) -> bool,
    ) -> Result<usize> {
        if process_ids.is_empty() {
            return Ok(0);
        }
        with_shared_path_lock(&self.index_file_path(), || {
            if !self.index_file_path().exists() {
                return Ok(0);
            }
            let mut index = self.load_index_locked()?;
            let mut changed = 0usize;
            for doc in &mut index.documents {
                let linked = doc
                    .process_id
                    .as_deref()
                    .is_some_and(|pid| process_ids.iter().any(|id| same_id(id, pid)));
                if linked && change(doc) {
                    doc.updated_at_ms = Some(now_ms);
                    changed += 1;
                }
            }
            if changed > 0 {
                let now_iso = format_iso8601_ms(now_ms);
                let index_encoded = self.seal_index(&index, &now_iso)?;
                self.paths.ensure_documents_dir()?;
                atomic_write_bytes(&self.index_file_path(), &index_encoded)?;
            }
            Ok(changed)
        })
    }

    /// Coleta oportunista sob o lock do store: move blobs regulares
    /// `*.doc.enc.json` (nunca symlinks) não referenciados pelo índice atual de
    /// `documents/` para a quarentena `recovery/orphan-blobs/` (`0700`/`0600`).
    /// Nenhum blob é apagado. Retorna a quantidade de blobs movidos.
    ///
    /// Não faz nada quando o índice está ausente ou quando há mais de um órfão
    /// e eles superam os documentos referenciados: esse quadro indica índice
    /// perdido ou recriado, não resíduo de gravação interrompida.
    pub fn gc_orphan_blobs(&self) -> Result<usize> {
        with_shared_path_lock(&self.index_file_path(), || {
            if !check_file_not_symlink_if_exists(&self.index_file_path())? {
                return Ok(0);
            }
            let index = self.load_index_locked()?;
            self.gc_orphan_blobs_locked(&index)
        })
    }

    /// Exige que o índice já existisse em disco antes da operação corrente.
    fn gc_orphan_blobs_locked(&self, index: &DocumentsIndexPayload) -> Result<usize> {
        let docs_dir = self.paths.documents_dir();
        let mut referenced = HashSet::with_capacity(index.documents.len());
        for doc in &index.documents {
            referenced.insert(resolve_blob_file_name(doc)?);
        }
        let entries = match std::fs::read_dir(&docs_dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(StorageError::io("listar diretório de documentos", error)),
        };
        let mut orphans: Vec<String> = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                continue;
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            if !name.ends_with(DOCUMENT_FILE_SUFFIX) || referenced.contains(name) {
                continue;
            }
            // `DirEntry::file_type` não segue links simbólicos.
            if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                orphans.push(name.to_string());
            }
        }
        if orphans.is_empty() || (orphans.len() > 1 && orphans.len() > referenced.len()) {
            return Ok(0);
        }
        let quarantine_dir = self
            .paths
            .ensure_recovery_dir()?
            .join(ORPHAN_BLOBS_DIR_NAME);
        ensure_private_dir_no_symlink(&quarantine_dir)?;
        let mut moved = 0usize;
        for name in orphans {
            if quarantine_orphan_blob(&docs_dir.join(&name), &quarantine_dir, &name).is_ok() {
                moved += 1;
            }
        }
        Ok(moved)
    }

    /// Total de bytes crus atualmente contabilizados no índice do workspace.
    pub fn total_bytes(&self) -> Result<u64> {
        with_shared_path_lock(&self.index_file_path(), || {
            let index = self.load_index_locked()?;
            Ok(index
                .documents
                .iter()
                .fold(0u64, |acc, doc| acc.saturating_add(doc.size_bytes)))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn substituicao_com_falha_no_indice_preserva_versao_anterior_integra() {
        let dir = TempDir::new().expect("tempdir");
        let key = EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
            .expect("key");
        let store = DocumentsStore::for_workspace(dir.path(), "ws-b4", key).expect("store");

        let v1_meta = store
            .put(
                PutDocumentInput {
                    id: "doc-swap",
                    process_id: Some("proc-1"),
                    title: "Versão 1",
                    mime_type: "text/plain",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: b"conteudo-v1-integro",
                },
                1_767_225_600_000,
            )
            .expect("put v1");
        let v1_blob_name = v1_meta.blob_file_name.clone().expect("blob_file_name v1");
        let v1_blob_path = store.documents_dir().join(&v1_blob_name);
        assert!(v1_blob_path.exists());

        // Simula falha de gravação do índice após o novo blob já ter sido escrito.
        let err = store
            .put_with_writers(
                PutDocumentInput {
                    id: "doc-swap",
                    process_id: Some("proc-1"),
                    title: "Versão 2",
                    mime_type: "text/plain",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: b"conteudo-v2-falho",
                },
                1_767_225_601_000,
                atomic_write_bytes,
                |_path, _bytes| Err(StorageError::io("gravar índice simulado", "ENOSPC")),
            )
            .expect_err("deve propagar erro de índice");
        assert_eq!(err.status_code(), 500);

        // v1 continua íntegro e acessível, e o blob v2 estagiado foi limpo.
        let loaded = store.get("doc-swap").expect("get v1").expect("doc v1");
        assert_eq!(loaded.bytes, b"conteudo-v1-integro");
        assert_eq!(loaded.metadata.sha256, v1_meta.sha256);
        let files: Vec<String> = std::fs::read_dir(store.documents_dir())
            .expect("readdir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(files.len(), 2);
        assert!(files.contains(&v1_blob_name));
        assert!(files.contains(&"documents-index.enc.json".to_string()));

        // Substituição bem-sucedida remove blob v1 antigo após commit do índice v2.
        let v2_meta = store
            .put(
                PutDocumentInput {
                    id: "doc-swap",
                    process_id: Some("proc-1"),
                    title: "Versão 2",
                    mime_type: "text/plain",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: b"conteudo-v2-ok",
                },
                1_767_225_602_000,
            )
            .expect("put v2");
        let v2_blob_name = v2_meta.blob_file_name.clone().expect("blob_file_name v2");
        assert_ne!(v1_blob_name, v2_blob_name);
        assert!(!v1_blob_path.exists());
        assert!(store.documents_dir().join(&v2_blob_name).exists());
        assert_eq!(
            store
                .get("doc-swap")
                .expect("get v2")
                .expect("doc v2")
                .bytes,
            b"conteudo-v2-ok"
        );
    }
}
