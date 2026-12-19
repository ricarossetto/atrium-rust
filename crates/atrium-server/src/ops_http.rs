//! Rotas HTTP operacionais da Onda 3B:
//! - Backups e restauração (`GET|POST /api/system/backups`, `POST /api/system/backups/restore`)
//! - Busca global projetada por principal (`GET /api/search?q=<termo>&limit=<n>`)
//! - Fila durável e execução read-only de coleta (`GET|POST /api/judicial/jobs`, `POST /api/judicial/jobs/{id}/run`)
//! - Comunicações cifradas (`GET /api/communications?limit=<n>`)
//! - Documentos cifrados (`GET|POST /api/documents`, `DELETE /api/documents/{id}`)
//! - Workspaces autorizados (`GET /api/workspaces`)
//!
//! Todas as operações de E/S, criptografia e coleta rodam em
//! `tokio::task::spawn_blocking`, respeitando workspace da sessão, RBAC,
//! origem, CSRF, step-up `backup:restore` (uso único) e redação de segredos.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;
use std::time::Duration;

use atrium_core::entities::TreatmentStatus;
use atrium_core::projection::{project_state_for_principal, PrincipalContext};
use atrium_core::search::contains_secret_material;
use atrium_core::text::{digits_only, strip_accents_lowercase};
use atrium_judicial::cnj::clean_cnj;
use atrium_judicial::collector_runner::{
    run_read_only_collection_round, CollectionRoundClients, CollectionRoundPlan,
    CollectionRoundReport, CollectorSourceConfig, CollectorSourceStatus, DataJudRoundSource,
    DjenRoundSource,
};
use atrium_judicial::datajud::{DataJudBatchOptions, DATAJUD_API_HOST, DATAJUD_KEY_PAGE_HOST};
use atrium_judicial::djen::{
    sao_paulo_date_from_unix, DjenFetchOptions, DjenWorkspaceCollectionOptions, DjenWorkspaceTerm,
    DJEN_OFFICIAL_HOST,
};
use atrium_judicial::redact_secrets;
use atrium_security::{random_bytes, EncryptionKey, SecretBytes, SecurityError};
use atrium_storage::{
    format_iso8601_ms, validate_document_id, validate_file_name, CollectorErrorKind, CollectorJob,
    CollectorJobStatus, CollectorPortal, CollectorQueueStore, CommunicationSource,
    CommunicationsQuery, CommunicationsStore, DocumentMetadata, DocumentsStore, EnqueueJobRequest,
    InformationalDeadlineRef, NewCommunication, PutDocumentInput, RunMetrics, StorageError,
    VisibilityScope, WorkspaceRegistry, WorkspaceStatus, BACKUP_SUFFIX,
};
use axum::extract::{Path as AxumPath, Request, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::app::{
    context_from_request, ensure_allowed_origin, ensure_json_content_type, now_ms_i64,
    parse_json_body, principal_context_from_session, read_body_limited, repo_load,
    require_judicial_admin, require_mutation_session_async, require_session_async, scrub_string,
    session_workspace, step_up_header_required, AppState, AUTH_BODY_LIMIT,
};
use crate::error::ApiError;
use crate::judicial_diagnose::CollectorRuntime;
use crate::ports::{AuthService, SessionInfo};

/// Limite máximo da consulta de busca global (caracteres).
pub const MAX_SEARCH_QUERY_CHARS: usize = 200;
/// Limite padrão de resultados na busca global.
pub const DEFAULT_SEARCH_LIMIT: usize = 25;
/// Teto máximo de resultados na busca global.
pub const MAX_SEARCH_LIMIT: usize = 100;
/// Limite padrão de itens em listagens de documentos/comunicações.
pub const DEFAULT_LIST_LIMIT: usize = 50;
/// Teto máximo de itens em listagens de documentos/comunicações.
pub const MAX_LIST_LIMIT: usize = 200;
/// Limite máximo decodificado para upload de documento cifrado (5 MiB).
pub const MAX_DOCUMENT_UPLOAD_BYTES: usize = 5 * 1024 * 1024;
/// Limite do corpo JSON para `POST /api/documents` (8 MiB para base64 de 5 MiB).
pub const DOCUMENTS_UPLOAD_BODY_LIMIT: usize = 8 * 1024 * 1024;
/// Comprimento máximo do nome de arquivo de backup.
const MAX_BACKUP_NAME_LEN: usize = 255;
/// Comprimento máximo do nome de documento exibido.
const MAX_DOCUMENT_NAME_CHARS: usize = 240;
/// Comprimento máximo do identificador de job de coleta.
const MAX_JOB_ID_CHARS: usize = 128;
/// Escopo de step-up exigido para restaurar backups.
pub const BACKUP_RESTORE_STEP_UP_SCOPE: &str = "backup:restore";

// ---------------------------------------------------------------------------
// Helpers compartilhados (RBAC, query string, erros de storage)
// ---------------------------------------------------------------------------

fn is_office_admin(auth: &dyn AuthService, session: &SessionInfo) -> bool {
    let role = session.user.role.trim().to_ascii_lowercase();
    let office_role = session.office_role_id.trim().to_ascii_lowercase();
    session.is_principal
        || matches!(role.as_str(), "master_admin" | "admin" | "office_principal")
        || matches!(office_role.as_str(), "office_principal" | "office_manager")
        || auth.has_permission(session, "office.principal")
        || auth.has_permission(session, "office.manage")
}

fn require_office_admin(state: &AppState, session: &SessionInfo) -> Result<(), ApiError> {
    if !is_office_admin(state.inner.auth.as_ref(), session) {
        return Err(ApiError::forbidden(
            "Esta operação exige permissão administrativa do escritório.",
        )
        .with_code("FORBIDDEN"));
    }
    Ok(())
}

fn encryption_key_required(state: &AppState) -> Result<EncryptionKey, ApiError> {
    state.inner.config.encryption_key().map_err(|_| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Recurso indisponível sem ATRIUM_ENCRYPTION_KEY configurada.",
        )
        .with_code("STORAGE_KEY_UNAVAILABLE")
    })
}

fn map_store_error(error: StorageError, default_code: &'static str) -> ApiError {
    match error {
        StorageError::InvalidState(message) => {
            ApiError::bad_request(message).with_code(default_code)
        }
        StorageError::InvalidFileName(_) => {
            ApiError::bad_request("Identificador ou nome de arquivo inválido.")
                .with_code(default_code)
        }
        StorageError::PayloadTooLarge { .. } => {
            ApiError::payload_too_large("Conteúdo acima do limite aceito pelo servidor.")
                .with_code("PAYLOAD_TOO_LARGE")
        }
        StorageError::Security(SecurityError::WorkspaceMismatch) => ApiError::forbidden(
            "O registro pertence a outro escritório e não pode ser acessado neste workspace.",
        )
        .with_code("WORKSPACE_MISMATCH"),
        StorageError::RevisionConflict { .. } => {
            ApiError::conflict("Conflito de estado na operação solicitada.").with_code("CONFLICT")
        }
        _ => ApiError::internal(),
    }
}

fn decode_percent_query(raw: &str) -> Result<String, ApiError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0usize;
    while idx < bytes.len() {
        let byte = bytes[idx];
        if byte == b'+' {
            out.push(b' ');
            idx += 1;
        } else if byte == b'%' {
            let Some(&hi) = bytes.get(idx + 1) else {
                return Err(ApiError::bad_request("Parâmetro de consulta inválido.")
                    .with_code("INVALID_QUERY"));
            };
            let Some(&lo) = bytes.get(idx + 2) else {
                return Err(ApiError::bad_request("Parâmetro de consulta inválido.")
                    .with_code("INVALID_QUERY"));
            };
            let hex = [hi, lo];
            let hex_str = std::str::from_utf8(&hex).map_err(|_| {
                ApiError::bad_request("Parâmetro de consulta inválido.").with_code("INVALID_QUERY")
            })?;
            let decoded = u8::from_str_radix(hex_str, 16).map_err(|_| {
                ApiError::bad_request("Parâmetro de consulta inválido.").with_code("INVALID_QUERY")
            })?;
            out.push(decoded);
            idx += 3;
        } else {
            out.push(byte);
            idx += 1;
        }
    }
    String::from_utf8(out).map_err(|_| {
        ApiError::bad_request("Parâmetro de consulta inválido.").with_code("INVALID_QUERY")
    })
}

fn parse_query_params(raw_query: Option<&str>) -> Result<HashMap<String, String>, ApiError> {
    let mut map = HashMap::new();
    let Some(query) = raw_query else {
        return Ok(map);
    };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key_raw, val_raw) = pair.split_once('=').unwrap_or((pair, ""));
        let key = decode_percent_query(key_raw)?;
        let value = decode_percent_query(val_raw)?;
        map.insert(key, value);
    }
    Ok(map)
}

fn parse_limit_param(
    params: &HashMap<String, String>,
    default_limit: usize,
    max_limit: usize,
) -> Result<usize, ApiError> {
    let Some(raw) = params
        .get("limit")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    else {
        return Ok(default_limit);
    };
    let parsed = raw.parse::<usize>().map_err(|_| {
        ApiError::bad_request("Parâmetro limit inválido. Informe um inteiro positivo.")
            .with_code("INVALID_LIMIT")
    })?;
    if parsed == 0 {
        return Ok(default_limit);
    }
    Ok(parsed.min(max_limit))
}

fn validate_backup_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > MAX_BACKUP_NAME_LEN
        || name.starts_with('.')
        || name.contains(['/', '\\', '%', '\0'])
        || name.contains("..")
        || name.chars().any(char::is_control)
        || !name.ends_with(BACKUP_SUFFIX)
    {
        return Err(
            ApiError::bad_request("Nome de backup inválido.").with_code("INVALID_BACKUP_NAME")
        );
    }
    validate_file_name(name).map_err(|_| {
        ApiError::bad_request("Nome de backup inválido.").with_code("INVALID_BACKUP_NAME")
    })?;
    Ok(name.to_string())
}

fn validate_document_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > MAX_DOCUMENT_NAME_CHARS
        || name.starts_with('.')
        || name.contains(['/', '\\', '%', '\0'])
        || name.contains("..")
        || name.chars().any(char::is_control)
    {
        return Err(
            ApiError::bad_request("Nome do documento inválido.").with_code("INVALID_DOCUMENT_NAME")
        );
    }
    Ok(name.to_string())
}

fn validate_job_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_JOB_ID_CHARS
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(
            ApiError::bad_request("Identificador do job inválido.").with_code("INVALID_JOB_ID")
        );
    }
    Ok(trimmed.to_string())
}

fn generate_document_id() -> String {
    let mut id = String::with_capacity(4 + 24);
    id.push_str("doc-");
    for byte in random_bytes(12) {
        use std::fmt::Write as _;
        let _ = write!(&mut id, "{byte:02x}");
    }
    id
}

fn has_all_read_permission(principal: &PrincipalContext, perm: &str) -> bool {
    principal.is_principal
        || principal.has_permission(perm)
        || principal.has_permission("office.manage")
        || principal.has_permission("office.principal")
}

fn collect_visible_process_sets(projected_state: &Value) -> (HashSet<String>, HashSet<String>) {
    let mut ids = HashSet::new();
    let mut digits = HashSet::new();
    if let Some(processes) = projected_state.get("processes").and_then(Value::as_array) {
        for process in processes {
            if let Some(id) = process
                .get("id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                ids.insert(id.to_string());
            }
            for key in ["number", "cnj", "processNumber"] {
                if let Some(num) = process.get(key).and_then(Value::as_str) {
                    let norm = digits_only(num);
                    if !norm.is_empty() {
                        digits.insert(norm);
                    }
                }
            }
        }
    }
    (ids, digits)
}

fn can_view_document_meta(
    meta: &DocumentMetadata,
    principal: &PrincipalContext,
    visible_process_ids: &HashSet<String>,
) -> bool {
    if principal.is_unknown() {
        return false;
    }
    match meta.visibility_scope {
        VisibilityScope::Private => meta
            .owner_user_id
            .as_deref()
            .is_some_and(|owner| principal.matches_identity(owner)),
        VisibilityScope::Workspace => {
            if has_all_read_permission(principal, "documents.read_all") {
                return true;
            }
            match meta
                .process_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(process_id) => visible_process_ids.contains(process_id),
                None => true,
            }
        }
    }
}

fn can_view_communication(
    process_number: Option<&str>,
    principal: &PrincipalContext,
    visible_process_digits: &HashSet<String>,
) -> bool {
    if principal.is_unknown() || principal.is_secretary_restricted() {
        return false;
    }
    if has_all_read_permission(principal, "publications.read_all") {
        return true;
    }
    let Some(raw) = process_number.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let norm = digits_only(raw);
    !norm.is_empty() && visible_process_digits.contains(&norm)
}

async fn load_projected_state_for_session(
    state: &AppState,
    principal: &PrincipalContext,
) -> Result<Value, ApiError> {
    let envelope = repo_load(state.inner.states.clone()).await?;
    let Some(raw) = envelope.and_then(|env| env.state) else {
        return Ok(json!({}));
    };
    let p = principal.clone();
    let projected = tokio::task::spawn_blocking(move || project_state_for_principal(&raw, &p))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(|_| ApiError::internal())?;
    Ok(projected.state)
}

// ---------------------------------------------------------------------------
// 1. Backups e restauração
// ---------------------------------------------------------------------------

/// `GET /api/system/backups`
pub(crate) async fn list_system_backups(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let (_, session) = require_session_async(&state, ctx).await?;
    require_office_admin(&state, &session)?;

    let repo = state.inner.states.clone();
    let backups = tokio::task::spawn_blocking(move || repo.list_backups())
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "ok": true,
        "backups": backups,
    })))
}

/// `POST /api/system/backups`
pub(crate) async fn create_system_backup(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    require_office_admin(&state, &session)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
        if !bytes.is_empty() {
            let _: Value = parse_json_body(&bytes, "JSON inválido.")?;
        }
    }

    let actor = session.user.username.clone();
    let repo = state.inner.states.clone();
    let backup = tokio::task::spawn_blocking(move || repo.create_backup(&actor))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "backup": backup,
        })),
    )
        .into_response())
}

#[derive(Debug, Default, Deserialize)]
struct BackupRestoreBody {
    #[serde(default, alias = "filename", alias = "backupId", alias = "backup_id")]
    name: String,
}

/// `POST /api/system/backups/restore`
pub(crate) async fn restore_system_backup(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    require_office_admin(&state, &session)?;
    let step_up_token = step_up_header_required(&headers)?;

    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: BackupRestoreBody = parse_json_body(&bytes, "JSON de restauração inválido.")?;
    let backup_name = validate_backup_name(&body.name)?;

    // Consome a prova de step-up (uso único, escopo `backup:restore`) antes de
    // consultar ou restaurar o arquivo em disco, evitando oráculo de existência.
    let auth = state.inner.auth.clone();
    let token_for_step_up = token.clone();
    let ctx_for_step_up = ctx.clone();
    tokio::task::spawn_blocking(move || {
        auth.consume_step_up(
            &token_for_step_up,
            &step_up_token,
            BACKUP_RESTORE_STEP_UP_SCOPE,
            &ctx_for_step_up,
        )
    })
    .await
    .map_err(|_| ApiError::internal())??;

    let actor = session.user.username.clone();
    let repo = state.inner.states.clone();
    let restored =
        tokio::task::spawn_blocking(move || repo.restore_backup_file(&backup_name, &actor))
            .await
            .map_err(|_| ApiError::internal())??;

    let mut payload = serde_json::Map::new();
    payload.insert("ok".to_string(), json!(true));
    payload.insert("restoredFrom".to_string(), json!(restored.restored_from));
    payload.insert("revision".to_string(), json!(restored.revision));
    if let Some(snapshot) = restored.safety_snapshot {
        payload.insert("safetySnapshot".to_string(), json!(snapshot));
    }
    Ok(Json(Value::Object(payload)))
}

// ---------------------------------------------------------------------------
// 2. Busca global projetada por principal
// ---------------------------------------------------------------------------

struct SearchItemCandidate {
    kind: &'static str,
    id: String,
    title: String,
    subtitle: String,
    matched_field: String,
    updated_at: String,
    rank: u8,
}

fn clean_text_opt(value: Option<&Value>) -> Option<String> {
    let raw = match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(num)) => num.to_string(),
        _ => return None,
    };
    if raw.is_empty() || contains_secret_material(&raw) {
        return None;
    }
    Some(raw)
}

fn first_clean(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| clean_text_opt(obj.get(*key)))
        .unwrap_or_default()
}

fn match_tokens_in_fields(
    tokens: &[String],
    fields: &[(&'static str, String)],
) -> Option<(String, u8)> {
    let normalized_fields: Vec<(&'static str, String)> = fields
        .iter()
        .filter(|(_, val)| !val.is_empty() && !contains_secret_material(val))
        .map(|(name, val)| (*name, strip_accents_lowercase(val)))
        .collect();
    if normalized_fields.is_empty() {
        return None;
    }
    let mut first_hit: Option<(&'static str, usize)> = None;
    for token in tokens {
        let hit = normalized_fields
            .iter()
            .enumerate()
            .find(|(_, (_, hay))| hay.contains(token.as_str()));
        let (idx, (name, _)) = hit?;
        if first_hit.is_none() {
            first_hit = Some((*name, idx));
        }
    }
    let (matched_name, field_idx) = first_hit?;
    let rank = if field_idx == 0 { 0 } else { 1 };
    Some((matched_name.to_string(), rank))
}

struct SearchSpec<'a> {
    collection: &'a str,
    kind: &'static str,
    title_keys: &'a [&'static str],
    subtitle_keys: &'a [&'static str],
    extra_fields: &'a [&'static str],
}

fn push_collection_matches(
    out: &mut Vec<SearchItemCandidate>,
    tokens: &[String],
    state: &Value,
    spec: &SearchSpec<'_>,
    seen_ids: &mut HashSet<(String, String)>,
) {
    let Some(items) = state.get(spec.collection).and_then(Value::as_array) else {
        return;
    };
    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let id = first_clean(obj, &["id", "key", "code"]);
        if id.is_empty() || !seen_ids.insert((spec.kind.to_string(), id.clone())) {
            continue;
        }
        let title = first_clean(obj, spec.title_keys);
        let subtitle = first_clean(obj, spec.subtitle_keys);
        let updated_at = first_clean(
            obj,
            &["updatedAt", "createdAt", "publishedAt", "at", "date"],
        );

        let mut fields: Vec<(&'static str, String)> = Vec::new();
        if let Some(&first_title) = spec.title_keys.first() {
            fields.push((first_title, title.clone()));
        }
        for &k in spec.title_keys.iter().skip(1) {
            if let Some(val) = clean_text_opt(obj.get(k)) {
                fields.push((k, val));
            }
        }
        for &k in spec.subtitle_keys {
            if let Some(val) = clean_text_opt(obj.get(k)) {
                fields.push((k, val));
            }
        }
        for &k in spec.extra_fields {
            if let Some(val) = clean_text_opt(obj.get(k)) {
                fields.push((k, val));
            }
        }
        if let Some((matched_field, rank)) = match_tokens_in_fields(tokens, &fields) {
            let display_title = if !title.is_empty() {
                title
            } else if !subtitle.is_empty() {
                subtitle.clone()
            } else {
                id.clone()
            };
            out.push(SearchItemCandidate {
                kind: spec.kind,
                id,
                title: display_title,
                subtitle,
                matched_field,
                updated_at,
                rank,
            });
        }
    }
}

/// `GET /api/search?q=<termo>&limit=<n>`
pub(crate) async fn global_search(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let raw_query = request.uri().query().map(str::to_string);
    let (_, session) = require_session_async(&state, ctx).await?;

    let params = parse_query_params(raw_query.as_deref())?;
    let query = params
        .get("q")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if query.chars().count() > MAX_SEARCH_QUERY_CHARS {
        return Err(ApiError::bad_request(
            "A consulta de busca excede o limite de 200 caracteres.",
        )
        .with_code("INVALID_QUERY"));
    }
    let limit = parse_limit_param(&params, DEFAULT_SEARCH_LIMIT, MAX_SEARCH_LIMIT)?;
    if query.is_empty() {
        return Ok(Json(json!({
            "ok": true,
            "query": "",
            "total": 0,
            "items": [],
        })));
    }
    let tokens: Vec<String> = strip_accents_lowercase(&query)
        .split_whitespace()
        .filter(|tok| !tok.is_empty())
        .map(str::to_string)
        .collect();
    if tokens.is_empty() {
        return Ok(Json(json!({
            "ok": true,
            "query": query,
            "total": 0,
            "items": [],
        })));
    }

    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Ok(Json(json!({
            "ok": true,
            "query": query,
            "total": 0,
            "items": [],
        })));
    }

    let envelope = repo_load(state.inner.states.clone()).await?;
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();
    let docs_key = state.inner.config.encryption_key().ok();
    let comms_key = state.inner.config.encryption_key().ok();

    let (total, items) =
        tokio::task::spawn_blocking(move || -> Result<(usize, Vec<Value>), ApiError> {
            let projected = match envelope.and_then(|env| env.state) {
                Some(raw) => {
                    project_state_for_principal(&raw, &principal)
                        .map_err(|_| ApiError::internal())?
                        .state
                }
                None => json!({}),
            };

            let (visible_proc_ids, visible_proc_digits) = collect_visible_process_sets(&projected);
            let mut seen = HashSet::new();
            let mut hits: Vec<SearchItemCandidate> = Vec::new();

            let specs = [
                SearchSpec {
                    collection: "processes",
                    kind: "process",
                    title_keys: &["title", "name", "number"],
                    subtitle_keys: &["client", "number", "court"],
                    extra_fields: &["cnj", "subject", "notes", "status", "vara", "feeNotes"],
                },
                SearchSpec {
                    collection: "contacts",
                    kind: "contact",
                    title_keys: &["name", "company"],
                    subtitle_keys: &["email", "phone", "document"],
                    extra_fields: &["cpf", "cnpj", "notes", "role", "city"],
                },
                SearchSpec {
                    collection: "tasks",
                    kind: "task",
                    title_keys: &["title", "name"],
                    subtitle_keys: &["process", "assignee", "status"],
                    extra_fields: &["description", "notes", "priority", "dueDate"],
                },
                SearchSpec {
                    collection: "publications",
                    kind: "publication",
                    title_keys: &["title", "process", "processNumber"],
                    subtitle_keys: &["court", "organ", "client"],
                    extra_fields: &["summary", "body", "text", "notes"],
                },
                SearchSpec {
                    collection: "intimations",
                    kind: "publication",
                    title_keys: &["title", "process", "processNumber"],
                    subtitle_keys: &["court", "organ", "client"],
                    extra_fields: &["summary", "body", "text", "notes"],
                },
                SearchSpec {
                    collection: "calculations",
                    kind: "calculation",
                    title_keys: &["title", "name", "kind"],
                    subtitle_keys: &["client", "process", "type"],
                    extra_fields: &["notes", "summary", "description"],
                },
                SearchSpec {
                    collection: "documents",
                    kind: "document",
                    title_keys: &["name", "title"],
                    subtitle_keys: &["mimeType", "processId", "process"],
                    extra_fields: &["notes", "category", "description"],
                },
            ];
            for spec in &specs {
                push_collection_matches(&mut hits, &tokens, &projected, spec, &mut seen);
            }

            if let Some(key) = docs_key {
                if let Ok(store) = DocumentsStore::for_workspace(&data_dir, &workspace_id, key) {
                    if let Ok(docs) = store.list(None) {
                        for meta in docs {
                            if !can_view_document_meta(&meta, &principal, &visible_proc_ids) {
                                continue;
                            }
                            if !seen.insert(("document".to_string(), meta.id.clone())) {
                                continue;
                            }
                            let fields = [
                                ("name", meta.title.clone()),
                                ("mimeType", meta.mime_type.clone()),
                                ("processId", meta.process_id.clone().unwrap_or_default()),
                            ];
                            if let Some((matched_field, rank)) =
                                match_tokens_in_fields(&tokens, &fields)
                            {
                                hits.push(SearchItemCandidate {
                                    kind: "document",
                                    id: meta.id,
                                    title: meta.title,
                                    subtitle: meta.mime_type,
                                    matched_field,
                                    updated_at: meta.created_at,
                                    rank,
                                });
                            }
                        }
                    }
                }
            }

            if let Some(key) = comms_key {
                if !principal.is_secretary_restricted() {
                    if let Ok(store) =
                        CommunicationsStore::for_workspace(&data_dir, &workspace_id, key)
                    {
                        let query_opts = CommunicationsQuery {
                            limit: MAX_LIST_LIMIT,
                            ..CommunicationsQuery::default()
                        };
                        if let Ok(page) = store.list_page(&query_opts) {
                            for comm in page.items {
                                if !can_view_communication(
                                    comm.process_number.as_deref(),
                                    &principal,
                                    &visible_proc_digits,
                                ) {
                                    continue;
                                }
                                if !seen.insert(("communication".to_string(), comm.id.clone())) {
                                    continue;
                                }
                                let title = comm
                                    .process_number
                                    .clone()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or_else(|| comm.summary.chars().take(120).collect());
                                let fields = [
                                    (
                                        "processNumber",
                                        comm.process_number.clone().unwrap_or_default(),
                                    ),
                                    ("summary", comm.summary.clone()),
                                    ("source", comm.source.as_str().to_string()),
                                    ("organ", comm.organ.clone().unwrap_or_default()),
                                ];
                                if let Some((matched_field, rank)) =
                                    match_tokens_in_fields(&tokens, &fields)
                                {
                                    hits.push(SearchItemCandidate {
                                        kind: "communication",
                                        id: comm.id,
                                        title,
                                        subtitle: comm.summary.chars().take(180).collect(),
                                        matched_field,
                                        updated_at: comm.published_at.unwrap_or(comm.updated_at),
                                        rank,
                                    });
                                }
                            }
                        }
                    }
                }
            }

            hits.sort_by(|left, right| {
                left.rank
                    .cmp(&right.rank)
                    .then_with(|| left.kind.cmp(right.kind))
                    .then_with(|| left.title.cmp(&right.title))
                    .then_with(|| left.id.cmp(&right.id))
            });
            let total = hits.len();
            let items: Vec<Value> = hits
                .into_iter()
                .take(limit)
                .map(|item| {
                    json!({
                        "kind": item.kind,
                        "id": item.id,
                        "title": item.title,
                        "subtitle": item.subtitle,
                        "matchedField": item.matched_field,
                        "updatedAt": item.updated_at,
                    })
                })
                .collect();
            Ok((total, items))
        })
        .await
        .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "query": query,
        "total": total,
        "items": items,
    })))
}

// ---------------------------------------------------------------------------
// 3. Fila durável de coleta e execução read-only
// ---------------------------------------------------------------------------

fn job_status_str(status: CollectorJobStatus) -> &'static str {
    match status {
        CollectorJobStatus::Pending => "pending",
        CollectorJobStatus::Running => "running",
        CollectorJobStatus::Completed => "completed",
        CollectorJobStatus::FailedPermanent => "failed_permanent",
    }
}

fn error_kind_str(kind: CollectorErrorKind) -> &'static str {
    match kind {
        CollectorErrorKind::RateLimited => "rate_limited",
        CollectorErrorKind::Timeout => "timeout",
        CollectorErrorKind::NetworkError => "network_error",
        CollectorErrorKind::UpstreamUnavailable => "upstream_unavailable",
        CollectorErrorKind::AuthRequired => "auth_required",
        CollectorErrorKind::CertificateError => "certificate_error",
        CollectorErrorKind::InvalidResponse => "invalid_response",
        CollectorErrorKind::InternalError => "internal_error",
    }
}

fn job_to_json(job: &CollectorJob) -> Value {
    json!({
        "id": job.job_id,
        "portal": job.portal.as_str(),
        "status": job_status_str(job.status),
        "workspaceId": job.workspace_id,
        "attempts": job.attempts,
        "scheduledAt": format_iso8601_ms(job.next_attempt_at_ms),
        "updatedAt": format_iso8601_ms(job.updated_at_ms),
        "lastError": job.last_error_kind.map(error_kind_str),
    })
}

fn sanitize_term_segment(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':'))
        .take(64)
        .collect()
}

fn derive_term_id(
    cnj: Option<&str>,
    oab: Option<&str>,
    uf: Option<&str>,
    portal_id: Option<&str>,
    credential_id: Option<&str>,
) -> Option<String> {
    if let Some(raw_cnj) = cnj.map(digits_only).filter(|s| !s.is_empty()) {
        return Some(format!("cnj:{raw_cnj}"));
    }
    if let Some(raw_oab) = oab.map(digits_only).filter(|s| !s.is_empty()) {
        let uf_clean = uf
            .map(|s| {
                s.trim()
                    .chars()
                    .filter(char::is_ascii_alphabetic)
                    .collect::<String>()
                    .to_ascii_uppercase()
            })
            .filter(|s| s.len() == 2)
            .unwrap_or_else(|| "BR".to_string());
        return Some(format!("oab:{uf_clean}:{raw_oab}"));
    }
    if let Some(pid) = portal_id
        .map(sanitize_term_segment)
        .filter(|s| !s.is_empty())
    {
        return Some(format!("portal:{pid}"));
    }
    if let Some(cid) = credential_id
        .map(sanitize_term_segment)
        .filter(|s| !s.is_empty())
    {
        return Some(format!("cred:{cid}"));
    }
    None
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnqueueJobBody {
    #[serde(default)]
    portal: String,
    #[serde(default, alias = "credential_id")]
    credential_id: Option<String>,
    #[serde(default)]
    oab: Option<String>,
    #[serde(default)]
    uf: Option<String>,
    #[serde(default)]
    cnj: Option<String>,
    #[serde(default, alias = "portal_id")]
    portal_id: Option<String>,
    #[serde(default, alias = "dry_run")]
    dry_run: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunJobBody {
    #[serde(default, alias = "dry_run")]
    dry_run: Option<bool>,
    #[serde(default, alias = "credential_id")]
    credential_id: Option<String>,
    #[serde(default)]
    oab: Option<String>,
    #[serde(default)]
    uf: Option<String>,
    #[serde(default)]
    cnj: Option<String>,
    #[serde(default, alias = "portal_id")]
    portal_id: Option<String>,
}

/// `GET /api/judicial/jobs`
pub(crate) async fn list_judicial_jobs(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let (_, session) = require_session_async(&state, ctx).await?;
    require_judicial_admin(&state, &session)?;
    let key = encryption_key_required(&state)?;
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();

    let jobs = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let store = CollectorQueueStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
        let items = store
            .list_jobs(None, None)
            .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
        Ok(items.iter().map(job_to_json).collect())
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "jobs": jobs,
    })))
}

/// `POST /api/judicial/jobs`
pub(crate) async fn enqueue_judicial_job(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    let key = encryption_key_required(&state)?;

    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: EnqueueJobBody = parse_json_body(&bytes, "JSON de job inválido.")?;
    let portal =
        CollectorPortal::parse(&body.portal.trim().to_ascii_lowercase()).map_err(|_| {
            ApiError::bad_request("Portal inválido. Use djen, datajud, eproc, pje ou domicilio.")
                .with_code("INVALID_PORTAL")
        })?;
    let term_id = derive_term_id(
        body.cnj.as_deref(),
        body.oab.as_deref(),
        body.uf.as_deref(),
        body.portal_id.as_deref(),
        body.credential_id.as_deref(),
    );
    let _dry_run = body.dry_run.unwrap_or(false);
    let now_ms = now_ms_i64(&state);
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();

    let job_json = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let store = CollectorQueueStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
        let mut req = EnqueueJobRequest::for_portal(portal);
        req.term_id = term_id;
        let job = store
            .enqueue_job(&req, now_ms)
            .map_err(|err| map_store_error(err, "INVALID_JOB"))?;
        Ok(job_to_json(&job))
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "job": job_json,
        })),
    )
        .into_response())
}

fn map_source_status_to_error_kind(status: CollectorSourceStatus) -> CollectorErrorKind {
    match status {
        CollectorSourceStatus::RateLimited => CollectorErrorKind::RateLimited,
        CollectorSourceStatus::AuthRequired
        | CollectorSourceStatus::TotpRequired
        | CollectorSourceStatus::CaptchaRequired => CollectorErrorKind::AuthRequired,
        CollectorSourceStatus::Unavailable => CollectorErrorKind::UpstreamUnavailable,
        _ => CollectorErrorKind::InternalError,
    }
}

fn ingest_round_communications(
    data_dir: &Path,
    workspace_id: &str,
    comms_key: EncryptionKey,
    report: &CollectionRoundReport,
    now_ms: i64,
) -> Result<usize, ApiError> {
    let mut batch: Vec<NewCommunication> = Vec::new();
    for item in &report.djen_communications {
        let summary = if !item.title.trim().is_empty() {
            item.title.trim().to_string()
        } else if !item.text.trim().is_empty() {
            item.text.trim().chars().take(500).collect()
        } else {
            "Comunicação DJEN".to_string()
        };
        batch.push(NewCommunication {
            source: CommunicationSource::Djen,
            external_id: (!item.external_id.trim().is_empty()).then(|| item.external_id.clone()),
            process_number: (!item.process.trim().is_empty()).then(|| item.process.clone()),
            organ: (!item.court.trim().is_empty()).then(|| item.court.clone()),
            published_at: (!item.published_at.trim().is_empty()).then(|| item.published_at.clone()),
            summary,
            body: (!item.text.trim().is_empty()).then(|| item.text.clone()),
            deadline_ref: None,
        });
    }
    for item in &report.domicilio_intimations {
        let summary = if !item.title.trim().is_empty() {
            item.title.trim().to_string()
        } else if !item.text.trim().is_empty() {
            item.text.trim().chars().take(500).collect()
        } else {
            "Intimação Domicílio Eletrônico".to_string()
        };
        let deadline_ref = (item.source_reported_deadline_at.is_some()
            || item.disponibilizado_em.is_some())
        .then(|| InformationalDeadlineRef {
            notice_date_ref: item.disponibilizado_em.clone(),
            portal_deadline_ref: item.source_reported_deadline_at.clone(),
            source_note: item.source_reported_deadline_source.clone(),
        });
        batch.push(NewCommunication {
            source: CommunicationSource::Domicilio,
            external_id: (!item.external_id.trim().is_empty()).then(|| item.external_id.clone()),
            process_number: (!item.process_number.trim().is_empty())
                .then(|| item.process_number.clone()),
            organ: item.court.clone(),
            published_at: item.disponibilizado_em.clone(),
            summary,
            body: (!item.text.trim().is_empty()).then(|| item.text.clone()),
            deadline_ref,
        });
    }
    if batch.is_empty() {
        return Ok(0);
    }
    let store = CommunicationsStore::for_workspace(data_dir, workspace_id, comms_key)
        .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
    let outcome = store
        .upsert_batch(&batch, now_ms)
        .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
    Ok(outcome.inserted)
}

fn execute_collector_job_live(
    runtime: &CollectorRuntime,
    workspace_id: &str,
    job: &CollectorJob,
    body: &RunJobBody,
    now_ms: i64,
) -> (
    CollectionRoundReport,
    Option<CollectorErrorKind>,
    Option<i64>,
    Option<u16>,
) {
    let now_unix = (now_ms / 1000).max(0) as u64;
    let end_date = sao_paulo_date_from_unix(now_ms / 1000);
    let collected_at = format_iso8601_ms(now_ms);
    let mut plan = CollectionRoundPlan::new(
        workspace_id,
        format!("round-{}", job.job_id),
        collected_at.clone(),
        end_date,
        now_unix,
    );
    plan.max_duration = Duration::from_secs(30);

    match job.portal {
        CollectorPortal::Djen => {
            let endpoint = runtime.djen_endpoint();
            let mut allowlist = vec![DJEN_OFFICIAL_HOST.to_string()];
            if let Some(host) = CollectorRuntime::host_from_url_checked(&endpoint) {
                if !allowlist.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                    allowlist.push(host);
                }
            }
            let client = runtime.build_http_client(&allowlist);
            let mut terms = Vec::new();
            let cnj_clean = body
                .cnj
                .as_deref()
                .map(clean_cnj)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    job.term_id
                        .as_deref()
                        .and_then(|t| t.strip_prefix("cnj:"))
                        .map(str::to_string)
                });
            let (oab_num, oab_uf) = match (body.oab.as_deref(), body.uf.as_deref()) {
                (Some(oab), Some(uf)) => {
                    let o = digits_only(oab);
                    let u = uf.trim().to_ascii_uppercase();
                    ((!o.is_empty()).then_some(o), (!u.is_empty()).then_some(u))
                }
                _ => match job
                    .term_id
                    .as_deref()
                    .and_then(|t| t.strip_prefix("oab:"))
                    .and_then(|rest| rest.split_once(':'))
                {
                    Some((u, o)) => (Some(o.to_string()), Some(u.to_string())),
                    None => (None, None),
                },
            };
            if cnj_clean.is_some() || (oab_num.is_some() && oab_uf.is_some()) {
                terms.push(DjenWorkspaceTerm {
                    term_id: job
                        .term_id
                        .clone()
                        .unwrap_or_else(|| format!("job-{}", job.job_id)),
                    name: "Consulta somente leitura".to_string(),
                    oab_number: oab_num,
                    oab_uf,
                    process_number: cnj_clean,
                    scope: "office".to_string(),
                    private_owner_user_id: None,
                });
            }
            let mut options = DjenWorkspaceCollectionOptions::new(end_date, collected_at);
            options.fetch_options = DjenFetchOptions {
                max_attempts: 1,
                allow_loopback_http_test: runtime.allow_loopback_http_test(),
                ..DjenFetchOptions::default()
            };
            options.max_pages = 2;
            plan.sources
                .push(CollectorSourceConfig::Djen(DjenRoundSource {
                    endpoint: Some(endpoint),
                    terms,
                    marker: None,
                    options,
                }));
            let mut clients = CollectionRoundClients {
                djen: Some(client.as_ref()),
                ..CollectionRoundClients::default()
            };
            let report = run_read_only_collection_round(&plan, &mut clients);
            let err_info = report.failed_sources.first().map(|entry| {
                (
                    map_source_status_to_error_kind(entry.status),
                    entry
                        .retry_after_seconds
                        .map(|secs| (secs.saturating_mul(1000)).min(i64::MAX as u64) as i64),
                    entry.status_code,
                )
            });
            match err_info {
                Some((kind, retry, status_code)) => (report, Some(kind), retry, status_code),
                None => (report, None, None, None),
            }
        }
        CollectorPortal::Datajud => {
            let Some(api_key) = runtime.datajud_api_key() else {
                let report =
                    run_read_only_collection_round(&plan, &mut CollectionRoundClients::default());
                return (report, Some(CollectorErrorKind::AuthRequired), None, None);
            };
            let api_base = runtime.datajud_api_base();
            let key_page = runtime.datajud_key_page();
            let mut allowlist = vec![
                DATAJUD_API_HOST.to_string(),
                DATAJUD_KEY_PAGE_HOST.to_string(),
            ];
            for candidate in [Some(api_base.as_str()), key_page.as_deref()]
                .into_iter()
                .flatten()
            {
                if let Some(host) = CollectorRuntime::host_from_url_checked(candidate) {
                    if !allowlist.iter().any(|h| h.eq_ignore_ascii_case(&host)) {
                        allowlist.push(host);
                    }
                }
            }
            let client = runtime.build_http_client(&allowlist);
            let mut numbers = Vec::new();
            if let Some(cnj) = body
                .cnj
                .as_deref()
                .map(clean_cnj)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    job.term_id
                        .as_deref()
                        .and_then(|t| t.strip_prefix("cnj:"))
                        .map(str::to_string)
                })
            {
                numbers.push(cnj);
            }
            plan.sources
                .push(CollectorSourceConfig::Datajud(DataJudRoundSource {
                    api_base: Some(api_base),
                    key_page_url: key_page,
                    allow_loopback_http_for_tests: runtime.allow_loopback_http_test(),
                    numbers,
                    api_key: api_key.into(),
                    options: DataJudBatchOptions::default(),
                }));
            let mut clients = CollectionRoundClients {
                datajud: Some(client.as_ref()),
                ..CollectionRoundClients::default()
            };
            let report = run_read_only_collection_round(&plan, &mut clients);
            let err_info = report.failed_sources.first().map(|entry| {
                (
                    map_source_status_to_error_kind(entry.status),
                    entry
                        .retry_after_seconds
                        .map(|secs| (secs.saturating_mul(1000)).min(i64::MAX as u64) as i64),
                    entry.status_code,
                )
            });
            match err_info {
                Some((kind, retry, status_code)) => (report, Some(kind), retry, status_code),
                None => (report, None, None, None),
            }
        }
        CollectorPortal::Eproc | CollectorPortal::Pje | CollectorPortal::Domicilio => {
            // Sem sidecar/sessão autenticada ativa neste servidor HTTP, falha
            // de forma honesta e estritamente read-only sem expor segredos.
            let report =
                run_read_only_collection_round(&plan, &mut CollectionRoundClients::default());
            (report, Some(CollectorErrorKind::AuthRequired), None, None)
        }
    }
}

/// `POST /api/judicial/jobs/{id}/run`
pub(crate) async fn run_judicial_job(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    let queue_key = encryption_key_required(&state)?;
    let comms_key = encryption_key_required(&state)?;

    let job_id = validate_job_id(&id)?;
    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: RunJobBody = if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
        if bytes.is_empty() {
            RunJobBody::default()
        } else {
            parse_json_body(&bytes, "JSON inválido.")?
        }
    } else {
        RunJobBody::default()
    };

    for opt_ref in [body.credential_id.as_deref(), body.portal_id.as_deref()]
        .into_iter()
        .flatten()
    {
        let trimmed = opt_ref.trim();
        if trimmed.len() > MAX_JOB_ID_CHARS || trimmed.chars().any(char::is_control) {
            return Err(
                ApiError::bad_request("Parâmetro de referência do job inválido.")
                    .with_code("INVALID_JOB_PARAMS"),
            );
        }
    }

    let dry_run = body.dry_run.unwrap_or(false);
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();
    let runtime = state.inner.collector_runtime.clone();
    let now_ms = now_ms_i64(&state);
    let state_for_lock = state.clone();

    let (job_json, report_json) =
        tokio::task::spawn_blocking(move || -> Result<(Value, Value), ApiError> {
            let store = CollectorQueueStore::for_workspace(&data_dir, &workspace_id, queue_key)
                .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;

            let claimed = {
                let _guard = state_for_lock
                    .job_claim_lock()
                    .map_err(|_| ApiError::internal())?;
                let all_jobs = store
                    .list_jobs(None, None)
                    .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
                let Some(target) = all_jobs.into_iter().find(|item| item.job_id == job_id) else {
                    return Err(
                        ApiError::not_found("Job de coleta não encontrado.").with_code("JOB_NOT_FOUND")
                    );
                };
                match target.status {
                    CollectorJobStatus::Running => {
                        return Err(ApiError::conflict("Este job já está em execução.")
                            .with_code("JOB_ALREADY_RUNNING"));
                    }
                    CollectorJobStatus::Completed | CollectorJobStatus::FailedPermanent => {
                        return Err(ApiError::conflict("Este job já foi finalizado.")
                            .with_code("JOB_ALREADY_FINISHED"));
                    }
                    CollectorJobStatus::Pending => {}
                }
                let next_due = store
                    .claim_next_due_job("server-http", Some(target.portal), None, now_ms)
                    .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
                match next_due {
                    Some(claimed) if claimed.job.job_id == job_id => claimed,
                    Some(other) => {
                        let _ = store.fail_job_with_backoff(
                            &other.job.job_id,
                            other.lease_token(),
                            CollectorErrorKind::InternalError,
                            Some(0),
                            None,
                            now_ms,
                        );
                        return Err(ApiError::conflict(
                            "Outro job deste portal está na frente da fila ou ainda não venceu o agendamento.",
                        )
                        .with_code("JOB_NOT_CLAIMABLE"));
                    }
                    None => {
                        return Err(ApiError::conflict(
                            "O job solicitado ainda não está elegível para execução.",
                        )
                        .with_code("JOB_NOT_CLAIMABLE"));
                    }
                }
            };

            let (round_report, failure_info) = if dry_run {
                let now_unix = (now_ms / 1000).max(0) as u64;
                let end_date = sao_paulo_date_from_unix(now_ms / 1000);
                let plan = CollectionRoundPlan::new(
                    &workspace_id,
                    format!("dry-run-{}", claimed.job.job_id),
                    format_iso8601_ms(now_ms),
                    end_date,
                    now_unix,
                );
                let mut empty_clients = CollectionRoundClients::default();
                let report = run_read_only_collection_round(&plan, &mut empty_clients);
                (report, None)
            } else {
                let (report, err_kind, retry_after_ms, http_status) =
                    execute_collector_job_live(&runtime, &workspace_id, &claimed.job, &body, now_ms);
                (report, err_kind.map(|k| (k, retry_after_ms, http_status)))
            };

            let ingested = ingest_round_communications(
                &data_dir,
                &workspace_id,
                comms_key,
                &round_report,
                now_ms,
            )?;

            let final_job = match failure_info {
                None => store
                    .complete_job(
                        &claimed.job.job_id,
                        claimed.lease_token(),
                        RunMetrics {
                            items_fetched: round_report.total_items_collected as u64,
                            items_ingested: ingested as u64,
                            http_status: round_report
                                .source_results
                                .first()
                                .and_then(|s| s.status_code),
                            advance_watermark_to_ms: None,
                        },
                        now_ms,
                    )
                    .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?,
                Some((error_kind, retry_after_ms, http_status)) => store
                    .fail_job_with_backoff(
                        &claimed.job.job_id,
                        claimed.lease_token(),
                        error_kind,
                        retry_after_ms,
                        http_status,
                        now_ms,
                    )
                    .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?,
            };

            let failed_sources: Vec<Value> = round_report
                .failed_sources
                .iter()
                .map(|entry| {
                    json!({
                        "source": entry.source.as_str(),
                        "status": entry.status,
                        "code": entry.code,
                        "message": redact_secrets(&entry.message, &[]),
                        "statusCode": entry.status_code,
                    })
                })
                .collect();

            let report_json = json!({
                "roundId": round_report.round_id,
                "portal": claimed.job.portal.as_str(),
                "dryRun": dry_run,
                "readOnly": round_report.read_only,
                "itemsCollected": round_report.total_items_collected,
                "duplicatesSkipped": round_report.total_duplicates_skipped,
                "ingested": ingested,
                "failedSources": failed_sources,
                "collectedAt": round_report.collected_at,
            });
            Ok((job_to_json(&final_job), report_json))
        })
        .await
        .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "job": job_json,
        "report": report_json,
    })))
}

// ---------------------------------------------------------------------------
// 4. Comunicações cifradas
// ---------------------------------------------------------------------------

fn treatment_status_str(status: TreatmentStatus) -> &'static str {
    match status {
        TreatmentStatus::Untreated => "untreated",
        TreatmentStatus::InReview => "in_review",
        TreatmentStatus::Treated => "treated",
        TreatmentStatus::Discarded => "discarded",
    }
}

/// `GET /api/communications?limit=<n>`
pub(crate) async fn list_communications(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let raw_query = request.uri().query().map(str::to_string);
    let (_, session) = require_session_async(&state, ctx).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() || principal.is_secretary_restricted() {
        return Err(ApiError::forbidden(
            "Você não tem permissão para consultar comunicações judiciais.",
        )
        .with_code("FORBIDDEN"));
    }
    let params = parse_query_params(raw_query.as_deref())?;
    let limit = parse_limit_param(&params, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT)?;
    let key = encryption_key_required(&state)?;
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();

    let visible_digits = if has_all_read_permission(&principal, "publications.read_all") {
        HashSet::new()
    } else {
        let projected = load_projected_state_for_session(&state, &principal).await?;
        collect_visible_process_sets(&projected).1
    };

    let items = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let store = CommunicationsStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
        let page = store
            .list_page(&CommunicationsQuery {
                limit: MAX_LIST_LIMIT,
                ..CommunicationsQuery::default()
            })
            .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
        let filtered: Vec<Value> = page
            .items
            .into_iter()
            .filter(|comm| {
                can_view_communication(comm.process_number.as_deref(), &principal, &visible_digits)
            })
            .take(limit)
            .map(|comm| {
                let status = if comm.read { "read" } else { "unread" };
                json!({
                    "id": comm.id,
                    "source": comm.source.as_str(),
                    "processNumber": comm.process_number.unwrap_or_default(),
                    "publishedAt": comm.published_at.unwrap_or_default(),
                    "summary": comm.summary,
                    "status": status,
                    "treatmentStatus": treatment_status_str(comm.treatment_status),
                })
            })
            .collect();
        Ok(filtered)
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "communications": items,
    })))
}

// ---------------------------------------------------------------------------
// 5. Documentos cifrados
// ---------------------------------------------------------------------------

fn doc_meta_to_json(meta: &DocumentMetadata) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(meta.id));
    obj.insert("name".to_string(), json!(meta.title));
    obj.insert("mimeType".to_string(), json!(meta.mime_type));
    obj.insert("sizeBytes".to_string(), json!(meta.size_bytes));
    if let Some(process_id) = &meta.process_id {
        obj.insert("processId".to_string(), json!(process_id));
    }
    obj.insert("createdAt".to_string(), json!(meta.created_at));
    Value::Object(obj)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadDocumentBody {
    #[serde(default)]
    name: String,
    #[serde(default, alias = "mime_type")]
    mime_type: String,
    #[serde(default, alias = "content_base64")]
    content_base64: String,
    #[serde(default, alias = "process_id")]
    process_id: Option<String>,
    #[serde(default)]
    private: bool,
}

impl fmt::Debug for UploadDocumentBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadDocumentBody")
            .field("name", &self.name)
            .field("mime_type", &self.mime_type)
            .field("content_base64", &"<redigido>")
            .field("process_id", &self.process_id)
            .field("private", &self.private)
            .finish()
    }
}

impl Drop for UploadDocumentBody {
    fn drop(&mut self) {
        scrub_string(&mut self.content_base64);
    }
}

/// `GET /api/documents?limit=<n>`
pub(crate) async fn list_documents(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let raw_query = request.uri().query().map(str::to_string);
    let (_, session) = require_session_async(&state, ctx).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Err(
            ApiError::forbidden("Você não tem permissão para listar documentos.")
                .with_code("FORBIDDEN"),
        );
    }
    let params = parse_query_params(raw_query.as_deref())?;
    let limit = parse_limit_param(&params, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT)?;
    let key = encryption_key_required(&state)?;
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();

    let visible_proc_ids = if has_all_read_permission(&principal, "documents.read_all") {
        HashSet::new()
    } else {
        let projected = load_projected_state_for_session(&state, &principal).await?;
        collect_visible_process_sets(&projected).0
    };

    let docs = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let store = DocumentsStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        let mut all = store
            .list(None)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        all.reverse();
        let filtered: Vec<Value> = all
            .iter()
            .filter(|meta| can_view_document_meta(meta, &principal, &visible_proc_ids))
            .take(limit)
            .map(doc_meta_to_json)
            .collect();
        Ok(filtered)
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "documents": docs,
    })))
}

/// `POST /api/documents`
pub(crate) async fn upload_document(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Err(
            ApiError::forbidden("Você não tem permissão para enviar documentos.")
                .with_code("FORBIDDEN"),
        );
    }
    let key = encryption_key_required(&state)?;

    let bytes = read_body_limited(request, DOCUMENTS_UPLOAD_BODY_LIMIT).await?;
    let mut body: UploadDocumentBody = parse_json_body(&bytes, "JSON de documento inválido.")?;
    let name = validate_document_name(&body.name)?;
    let mime_type = body.mime_type.trim().to_string();
    let process_id = body
        .process_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let encoded_raw = std::mem::take(&mut body.content_base64);
    let is_private = body.private;

    let visible_proc_ids =
        if process_id.is_some() && !has_all_read_permission(&principal, "documents.read_all") {
            let projected = load_projected_state_for_session(&state, &principal).await?;
            collect_visible_process_sets(&projected).0
        } else {
            HashSet::new()
        };
    if let Some(pid) = process_id.as_deref() {
        if !has_all_read_permission(&principal, "documents.read_all")
            && !visible_proc_ids.contains(pid)
        {
            return Err(ApiError::forbidden(
                "Processo vinculado não está acessível para esta conta.",
            )
            .with_code("FORBIDDEN"));
        }
    }

    let workspace_id = session_workspace(&session);
    let owner_user_id = session.user.id.clone();
    let data_dir = state.inner.config.data_dir.clone();
    let now_ms = now_ms_i64(&state);

    let doc_json = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let compact: String = encoded_raw
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        if compact.is_empty() {
            return Err(
                ApiError::bad_request("Conteúdo base64 do documento ausente ou vazio.")
                    .with_code("INVALID_DOCUMENT"),
            );
        }
        let max_b64_len = MAX_DOCUMENT_UPLOAD_BYTES.div_ceil(3).saturating_mul(4);
        if compact.len() > max_b64_len {
            return Err(
                ApiError::payload_too_large("O documento excede o limite de 5 MiB.")
                    .with_code("PAYLOAD_TOO_LARGE"),
            );
        }
        let decoded = SecretBytes::new(STANDARD.decode(compact.as_bytes()).map_err(|_| {
            ApiError::bad_request("Conteúdo base64 do documento inválido.")
                .with_code("INVALID_DOCUMENT")
        })?);
        let decoded_slice = decoded.expose_secret();
        if decoded_slice.is_empty() {
            return Err(ApiError::bad_request("O documento enviado está vazio.")
                .with_code("INVALID_DOCUMENT"));
        }
        if decoded_slice.len() > MAX_DOCUMENT_UPLOAD_BYTES {
            return Err(
                ApiError::payload_too_large("O documento excede o limite de 5 MiB.")
                    .with_code("PAYLOAD_TOO_LARGE"),
            );
        }

        let store = DocumentsStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        let doc_id = generate_document_id();
        let visibility_scope = if is_private {
            VisibilityScope::Private
        } else {
            VisibilityScope::Workspace
        };
        let meta = store
            .put(
                PutDocumentInput {
                    id: &doc_id,
                    process_id: process_id.as_deref(),
                    title: &name,
                    mime_type: &mime_type,
                    visibility_scope,
                    owner_user_id: Some(owner_user_id.as_str()),
                    bytes: decoded_slice,
                },
                now_ms,
            )
            .map_err(|err| map_store_error(err, "INVALID_DOCUMENT"))?;
        Ok(doc_meta_to_json(&meta))
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "document": doc_json,
        })),
    )
        .into_response())
}

/// `DELETE /api/documents/{id}`
pub(crate) async fn delete_document(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Err(
            ApiError::forbidden("Você não tem permissão para remover documentos.")
                .with_code("FORBIDDEN"),
        );
    }
    let key = encryption_key_required(&state)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
    }
    let doc_id = validate_document_id(&id).map_err(|_| {
        ApiError::bad_request("Identificador de documento inválido.")
            .with_code("INVALID_DOCUMENT_ID")
    })?;

    let visible_proc_ids = if has_all_read_permission(&principal, "documents.read_all") {
        HashSet::new()
    } else {
        let projected = load_projected_state_for_session(&state, &principal).await?;
        collect_visible_process_sets(&projected).0
    };

    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();
    let now_ms = now_ms_i64(&state);

    tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
        let store = DocumentsStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        let Some(meta) = store
            .get_metadata(&doc_id)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?
        else {
            return Err(
                ApiError::not_found("Documento não encontrado.").with_code("DOCUMENT_NOT_FOUND")
            );
        };
        if !can_view_document_meta(&meta, &principal, &visible_proc_ids) {
            return Err(
                ApiError::not_found("Documento não encontrado.").with_code("DOCUMENT_NOT_FOUND")
            );
        }
        let deleted = store
            .delete(&doc_id, now_ms)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        if !deleted {
            return Err(
                ApiError::not_found("Documento não encontrado.").with_code("DOCUMENT_NOT_FOUND")
            );
        }
        Ok(())
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "deleted": true,
    })))
}

// ---------------------------------------------------------------------------
// 6. Workspaces (restrito estritamente ao workspace autorizado da sessão)
// ---------------------------------------------------------------------------

fn workspace_status_str(status: WorkspaceStatus) -> &'static str {
    match status {
        WorkspaceStatus::Active => "active",
        WorkspaceStatus::Archived => "archived",
    }
}

/// `GET /api/workspaces`
pub(crate) async fn list_workspaces(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let (_, session) = require_session_async(&state, ctx).await?;
    let current_workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();
    let current_ws_clone = current_workspace_id.clone();

    let workspaces = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let registry = WorkspaceRegistry::new(&data_dir);
        let records = registry
            .list(true)
            .map_err(|err| map_store_error(err, "WORKSPACES_ERROR"))?;
        let mut authorized: Vec<Value> = records
            .into_iter()
            .filter(|rec| rec.workspace_id == current_ws_clone)
            .map(|rec| {
                json!({
                    "id": rec.workspace_id,
                    "name": rec.display_name,
                    "status": workspace_status_str(rec.status),
                })
            })
            .collect();
        if authorized.is_empty() {
            authorized.push(json!({
                "id": current_ws_clone,
                "name": current_ws_clone,
                "status": "active",
            }));
        }
        Ok(authorized)
    })
    .await
    .map_err(|_| ApiError::internal())??;

    Ok(Json(json!({
        "ok": true,
        "currentWorkspaceId": current_workspace_id,
        "workspaces": workspaces,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validacao_anti_traversal_em_backup_e_documento() {
        assert!(validate_backup_name("atrium-backup-2026.atrium-backup").is_ok());
        assert!(validate_backup_name("../segredo.atrium-backup").is_err());
        assert!(validate_backup_name("dir/backup.atrium-backup").is_err());
        assert!(validate_backup_name("backup.json").is_err());
        assert!(validate_backup_name(".hidden.atrium-backup").is_err());
        assert!(validate_backup_name("a%2e%2e.atrium-backup").is_err());

        assert!(validate_document_name("contrato-social.pdf").is_ok());
        assert!(validate_document_name("../segredo.pdf").is_err());
        assert!(validate_document_name("sub/arquivo.pdf").is_err());
        assert!(validate_document_name("a\\b.pdf").is_err());
        assert!(validate_document_name(".env").is_err());
    }

    #[test]
    fn upload_document_debug_redige_base64() {
        let body = UploadDocumentBody {
            name: "peticao.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            content_base64: "U0VHUkVETy1TSU5URVRJQ08=".to_string(),
            process_id: None,
            private: false,
        };
        let debug = format!("{body:?}");
        assert!(!debug.contains("U0VHUkVETy1TSU5URVRJQ08="));
        assert!(debug.contains("<redigido>"));
    }

    #[test]
    fn busca_nao_indexa_campos_com_credencial() {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let state = json!({
            "processes": [
                {
                    "id": "proc-1",
                    "title": "Ação Previdenciária",
                    "notes": "password=SuperSecretValue123"
                }
            ]
        });
        let tokens = vec!["supersecretvalue123".to_string()];
        push_collection_matches(
            &mut out,
            &tokens,
            &state,
            &SearchSpec {
                collection: "processes",
                kind: "process",
                title_keys: &["title", "name"],
                subtitle_keys: &["client"],
                extra_fields: &["notes"],
            },
            &mut seen,
        );
        assert!(out.is_empty());
    }
}
