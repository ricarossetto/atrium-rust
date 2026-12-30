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

use atrium_core::access_policy::{
    classify_monitored_terms, AccessPolicy, AccessPrincipal, MonitoredTermsOutcome, RecordAccess,
};
use atrium_core::entities::TreatmentStatus;
use atrium_core::item_ids::id_key;
use atrium_core::privacy::{extra_is_secret, mask_secret_value, SEGREDO_PLACEHOLDER};
use atrium_core::projection::{project_state_for_principal, AccessMode, PrincipalContext};
use atrium_core::search::contains_secret_material;
use atrium_core::text::{digits_only, strip_accents_lowercase};
use atrium_judicial::cnj::clean_cnj;
use atrium_judicial::collector_runner::{
    run_read_only_collection_round, CollectionRoundClients, CollectionRoundPlan,
    CollectionRoundReport, CollectorSourceConfig, CollectorSourceKind, CollectorSourceStatus,
    DataJudRoundSource, DjenRoundSource, DomicilioSidecarRoundSource, FailedSourceEntry,
    SourceRunSummary,
};
use atrium_judicial::datajud::{DataJudBatchOptions, DATAJUD_API_HOST, DATAJUD_KEY_PAGE_HOST};
use atrium_judicial::djen::{
    sao_paulo_date_from_unix, DjenFetchOptions, DjenMarker, DjenWorkspaceCollectionOptions,
    DjenWorkspaceTerm, DJEN_OFFICIAL_HOST,
};
use atrium_judicial::domicilio::{
    capture_window_from_unix, list_domicilio_communications_with_policy, normalize_domicilio_batch,
    DomicilioListingParams,
};
use atrium_judicial::redact_secrets;
use atrium_security::{random_bytes, EncryptionKey, SecretBytes, SecretString, SecurityError};
use atrium_storage::{
    format_iso8601_ms, validate_document_id, validate_file_name, CaptureMode, CollectorErrorKind,
    CollectorJob, CollectorJobStatus, CollectorPortal, CollectorQueueStore, CommunicationSource,
    CommunicationsQuery, CommunicationsStore, DocumentMetadata, DocumentsStore, EnqueueJobRequest,
    InformationalDeadlineRef, NewCommunication, PutDocumentInput, RunMetrics, StorageError,
    VisibilityScope, WorkspaceRegistry, WorkspaceStatus, BACKUP_SUFFIX, MAX_COMMUNICATIONS_ITEMS,
    MAX_PAGE_LIMIT,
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
    consume_step_up_async, context_from_request, ensure_allowed_origin, ensure_json_content_type,
    now_ms_i64, parse_json_body, principal_context_from_session, read_body_limited, repo_load,
    require_judicial_admin, require_mutation_session_async, require_session_async,
    revalidate_mutation_session_async, scrub_string, session_workspace, step_up_header_required,
    AppState, AUTH_BODY_LIMIT,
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
/// Sentinela de agendamento para jobs `dryRun: true`: mantém
/// `next_attempt_at_ms > now_ms` para evitar head-of-line deadlock sobre jobs
/// live do mesmo portal e impedir disparo ao vivo por override acidental.
const DRY_RUN_DEFERRED_MS: i64 = i64::MAX;
/// Escopo de step-up exigido para criar backups.
pub const BACKUP_CREATE_STEP_UP_SCOPE: &str = "backup:create";
/// Escopo de step-up exigido para restaurar backups.
pub const BACKUP_RESTORE_STEP_UP_SCOPE: &str = "backup:restore";

// ---------------------------------------------------------------------------
// Helpers compartilhados (RBAC, query string, erros de storage)
// ---------------------------------------------------------------------------

fn is_office_admin(auth: &dyn AuthService, session: &SessionInfo) -> bool {
    let role = session.user.role.trim().to_ascii_lowercase();
    let office_role = session.office_role_id.trim().to_ascii_lowercase();
    if role == "secretary" || office_role == "secretary" {
        return false;
    }
    session.is_principal
        || matches!(
            role.as_str(),
            "master_admin" | "admin" | "office_principal" | "office_manager"
        )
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

fn ensure_backup_workspace(state: &AppState, session: &SessionInfo) -> Result<(), ApiError> {
    let session_ws = session_workspace(session);
    if let Some(repo_ws) = state.inner.states.workspace_id() {
        if repo_ws != session_ws {
            return Err(ApiError::forbidden(
                "O workspace da sessão não corresponde ao repositório de backups deste servidor.",
            )
            .with_code("WORKSPACE_MISMATCH"));
        }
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

fn validate_document_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty()
        || name.chars().count() > MAX_DOCUMENT_NAME_CHARS
        || name.starts_with('.')
        || name.contains(['/', '\\', '\0'])
        || name.contains("..")
        || name
            .chars()
            .any(|c| c.is_control() || is_forbidden_bidi_or_invisible(c))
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

#[derive(Default)]
struct ProcessAccessSets {
    visible_ids: HashSet<String>,
    visible_digits: HashSet<String>,
    hidden_private_ids: HashSet<String>,
    hidden_private_digits: HashSet<String>,
    secret_process_ids: HashSet<String>,
    secret_process_digits: HashSet<String>,
}

fn record_process_identifiers(
    process: &Value,
    ids: &mut HashSet<String>,
    digits: &mut HashSet<String>,
) {
    if let Some(id) = process
        .get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ids.insert(id_key(id));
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

fn build_terms_index(raw_state: Option<&Value>) -> HashMap<String, &Value> {
    let mut index = HashMap::new();
    let Some(terms) = raw_state
        .and_then(|s| s.get("terms"))
        .and_then(Value::as_array)
    else {
        return index;
    };
    for term in terms {
        for key in ["id", "externalId"] {
            if let Some(id) = term
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                index.insert(id_key(id), term);
            }
        }
    }
    index
}

fn process_is_hidden_by_terms(
    process: &Value,
    principal: &PrincipalContext,
    terms_by_id: &HashMap<String, &Value>,
) -> bool {
    let Some(ids) = process.get("monitoredTermIds").and_then(Value::as_array) else {
        return false;
    };
    let terms = ids.iter().filter_map(|raw| {
        let id = raw.as_str()?.trim();
        if id.is_empty() {
            return None;
        }
        terms_by_id.get(&id_key(id)).copied()
    });
    classify_monitored_terms(terms, AccessPrincipal::Context(principal))
        != MonitoredTermsOutcome::Visible
}

fn collect_process_access_sets(
    raw_state: Option<&Value>,
    projected_state: &Value,
    principal: &PrincipalContext,
) -> ProcessAccessSets {
    let mut sets = ProcessAccessSets::default();
    if let Some(processes) = projected_state.get("processes").and_then(Value::as_array) {
        for process in processes {
            record_process_identifiers(process, &mut sets.visible_ids, &mut sets.visible_digits);
            if item_is_secret(process) {
                record_process_identifiers(
                    process,
                    &mut sets.secret_process_ids,
                    &mut sets.secret_process_digits,
                );
            }
        }
    }
    let terms_by_id = build_terms_index(raw_state);
    if let Some(raw_processes) = raw_state
        .and_then(|s| s.get("processes"))
        .and_then(Value::as_array)
    {
        for process in raw_processes {
            if item_is_secret(process) {
                record_process_identifiers(
                    process,
                    &mut sets.secret_process_ids,
                    &mut sets.secret_process_digits,
                );
            }
            let privacy_hidden = !AccessPolicy::new(
                RecordAccess::from_value(process),
                Some(AccessPrincipal::Context(principal)),
            )
            .visible();
            if privacy_hidden || process_is_hidden_by_terms(process, principal, &terms_by_id) {
                record_process_identifiers(
                    process,
                    &mut sets.hidden_private_ids,
                    &mut sets.hidden_private_digits,
                );
            }
        }
    }
    sets
}

fn item_is_secret(item: &Value) -> bool {
    let Some(obj) = item.as_object() else {
        return false;
    };
    extra_is_secret(obj)
}

fn value_links_secret_process(value: &Value, access: &ProcessAccessSets) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    if access.secret_process_ids.is_empty() && access.secret_process_digits.is_empty() {
        return false;
    }
    if let Some(pid) = obj
        .get("processId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if access.secret_process_ids.contains(&id_key(pid)) {
            return true;
        }
        let norm = digits_only(pid);
        if !norm.is_empty() && access.secret_process_digits.contains(&norm) {
            return true;
        }
    }
    if obj.get("ownerType").and_then(Value::as_str) == Some("process") {
        if let Some(oid) = obj
            .get("ownerId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if access.secret_process_ids.contains(&id_key(oid)) {
                return true;
            }
        }
    }
    for key in ["process", "processNumber", "number", "cnj"] {
        if let Some(num) = obj
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let norm = digits_only(num);
            if !norm.is_empty() && access.secret_process_digits.contains(&norm) {
                return true;
            }
        }
    }
    if let Some(entrada) = obj.get("entrada") {
        if value_links_secret_process(entrada, access) {
            return true;
        }
    }
    false
}

fn doc_meta_is_secret(meta: &DocumentMetadata, access: &ProcessAccessSets) -> bool {
    let Some(pid) = meta
        .process_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    if access.secret_process_ids.contains(&id_key(pid)) {
        return true;
    }
    let norm = digits_only(pid);
    !norm.is_empty() && access.secret_process_digits.contains(&norm)
}

fn comm_is_secret(process_number: Option<&str>, access: &ProcessAccessSets) -> bool {
    let Some(raw) = process_number.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    if access.secret_process_ids.contains(&id_key(raw)) {
        return true;
    }
    let norm = digits_only(raw);
    !norm.is_empty() && access.secret_process_digits.contains(&norm)
}

fn can_view_document_meta(
    meta: &DocumentMetadata,
    principal: &PrincipalContext,
    access: &ProcessAccessSets,
) -> bool {
    if principal.is_unknown() {
        return false;
    }
    let process_id = meta
        .process_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // Cascata de privacidade/supressão antes de broad_read ou dono do documento (B-03).
    if let Some(pid) = process_id {
        if access.hidden_private_ids.contains(&id_key(pid)) {
            return false;
        }
    }
    let record = match meta.visibility_scope {
        VisibilityScope::Private => RecordAccess {
            scope: Some("private"),
            private_owner_user_id: meta.owner_user_id.as_deref(),
            owner_user_id: meta.owner_user_id.as_deref(),
            workspace_id: Some(meta.workspace_id.as_str()),
            ..RecordAccess::default()
        },
        VisibilityScope::Workspace => RecordAccess {
            scope: Some("office"),
            workspace_id: Some(meta.workspace_id.as_str()),
            ..RecordAccess::default()
        },
    };
    let policy = AccessPolicy::new(record, Some(AccessPrincipal::Context(principal)));
    if !policy.visible() {
        return false;
    }
    let is_owner = meta
        .owner_user_id
        .as_deref()
        .is_some_and(|owner| principal.matches_identity(owner));
    match meta.visibility_scope {
        VisibilityScope::Private => true,
        VisibilityScope::Workspace => {
            if is_owner
                || has_all_read_permission(principal, "documents.read_all")
                || principal.access_mode == AccessMode::Shadow
            {
                return true;
            }
            match process_id {
                Some(pid) => access.visible_ids.contains(&id_key(pid)),
                None => false,
            }
        }
    }
}

fn can_view_communication(
    process_number: Option<&str>,
    principal: &PrincipalContext,
    access: &ProcessAccessSets,
) -> bool {
    if principal.is_unknown() || principal.is_secretary_restricted() {
        return false;
    }
    let norm = process_number
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(digits_only)
        .filter(|s| !s.is_empty());
    // Cascata de privacidade/supressão antes de broad_read (B-03).
    if let Some(ref digits) = norm {
        if access.hidden_private_digits.contains(digits) {
            return false;
        }
    }
    if has_all_read_permission(principal, "publications.read_all")
        || principal.access_mode == AccessMode::Shadow
    {
        return true;
    }
    match norm {
        Some(digits) => access.visible_digits.contains(&digits),
        None => false,
    }
}

async fn load_process_access_sets(
    state: &AppState,
    principal: &PrincipalContext,
) -> Result<ProcessAccessSets, ApiError> {
    let envelope = repo_load(state.inner.states.clone()).await?;
    let Some(raw) = envelope.and_then(|env| env.state) else {
        return Ok(ProcessAccessSets::default());
    };
    let p = principal.clone();
    tokio::task::spawn_blocking(move || -> Result<ProcessAccessSets, ApiError> {
        let projected = project_state_for_principal(&raw, &p)
            .map_err(|_| ApiError::internal())?
            .state;
        Ok(collect_process_access_sets(Some(&raw), &projected, &p))
    })
    .await
    .map_err(|_| ApiError::internal())?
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
    ensure_backup_workspace(&state, &session)?;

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
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    require_office_admin(&state, &session)?;
    ensure_backup_workspace(&state, &session)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
        if !bytes.is_empty() {
            let _: Value = parse_json_body(&bytes, "JSON inválido.")?;
        }
    }
    let step_up_token = step_up_header_required(&headers)?;
    let (ctx, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_office_admin(&state, &session)?;
    ensure_backup_workspace(&state, &session)?;
    consume_step_up_async(
        &state,
        token,
        step_up_token,
        BACKUP_CREATE_STEP_UP_SCOPE,
        ctx,
    )
    .await?;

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
    ensure_backup_workspace(&state, &session)?;
    let step_up_token = step_up_header_required(&headers)?;

    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: BackupRestoreBody = parse_json_body(&bytes, "JSON de restauração inválido.")?;
    let backup_name = validate_backup_name(&body.name)?;
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_office_admin(&state, &session)?;
    ensure_backup_workspace(&state, &session)?;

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
    primary_count: usize,
) -> Option<(String, u8)> {
    let normalized_fields: Vec<(&'static str, String, bool)> = fields
        .iter()
        .enumerate()
        .filter(|(_, (_, val))| !val.is_empty() && !contains_secret_material(val))
        .map(|(idx, (name, val))| (*name, strip_accents_lowercase(val), idx < primary_count))
        .collect();
    if normalized_fields.is_empty() {
        return None;
    }
    let mut first_hit: Option<(&'static str, bool)> = None;
    for token in tokens {
        let hit = normalized_fields
            .iter()
            .find(|(_, hay, _)| hay.contains(token.as_str()));
        let (name, _, is_primary) = hit?;
        if first_hit.is_none() {
            first_hit = Some((*name, *is_primary));
        }
    }
    let (matched_name, is_primary) = first_hit?;
    let rank = if is_primary { 0 } else { 1 };
    Some((matched_name.to_string(), rank))
}

struct SearchSpec<'a> {
    collection: &'a str,
    kind: &'static str,
    title_keys: &'a [&'static str],
    subtitle_keys: &'a [&'static str],
    extra_fields: &'a [&'static str],
    mask_secret: bool,
}

fn push_collection_matches(
    out: &mut Vec<SearchItemCandidate>,
    tokens: &[String],
    state: &Value,
    spec: &SearchSpec<'_>,
    access: &ProcessAccessSets,
    seen_ids: &mut HashSet<(String, String)>,
) {
    let Some(items) = state.get(spec.collection).and_then(Value::as_array) else {
        return;
    };
    for item in items {
        let masked_storage;
        let effective = if spec.mask_secret
            && (item_is_secret(item) || value_links_secret_process(item, access))
        {
            masked_storage = mask_secret_value(item);
            &masked_storage
        } else {
            item
        };
        let Some(obj) = effective.as_object() else {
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
        for &k in spec.title_keys {
            if let Some(val) = clean_text_opt(obj.get(k)) {
                fields.push((k, val));
            }
        }
        let primary_count = fields.len();
        for &k in spec.subtitle_keys {
            if let Some(val) = clean_text_opt(obj.get(k)) {
                fields.push((k, val));
            }
        }
        for &k in spec.extra_fields {
            if let Some(val) = clean_text_opt(obj.get(k)) {
                fields.push((k, val));
            }
            // Anotações de processo são uma lista de itens com texto.
            for item in obj.get(k).and_then(Value::as_array).into_iter().flatten() {
                if let Some(val) = clean_text_opt(item.get("text")) {
                    fields.push((k, val));
                }
            }
        }
        if let Some((matched_field, rank)) = match_tokens_in_fields(tokens, &fields, primary_count)
        {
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

/// Projeta a coleção legada `state["publications"]` usando o mesmo motor de
/// `intimations` de `atrium-core`, bloqueando `secretary`, privados de
/// terceiros, outra equipe em modo `enforced` e vínculos privados em cascata (B-04).
fn project_legacy_publications(
    raw: &Value,
    principal: &PrincipalContext,
) -> Result<Value, ApiError> {
    let Some(raw_obj) = raw.as_object() else {
        return Ok(json!({}));
    };
    let Some(legacy_pubs) = raw_obj.get("publications").and_then(Value::as_array) else {
        return Ok(json!({}));
    };
    if legacy_pubs.is_empty() {
        return Ok(json!({}));
    }
    let mut synthetic = serde_json::Map::new();
    synthetic.insert("intimations".to_string(), Value::Array(legacy_pubs.clone()));
    for ctx_key in ["processes", "contacts", "terms", "monitoredTerms"] {
        if let Some(val) = raw_obj.get(ctx_key) {
            synthetic.insert(ctx_key.to_string(), val.clone());
        }
    }
    let projected = project_state_for_principal(&Value::Object(synthetic), principal)
        .map_err(|_| ApiError::internal())?;
    Ok(projected.state)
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
            let raw_state = envelope.and_then(|env| env.state);
            let projected = match raw_state.as_ref() {
                Some(raw) => {
                    project_state_for_principal(raw, &principal)
                        .map_err(|_| ApiError::internal())?
                        .state
                }
                None => json!({}),
            };
            let projected_legacy_pubs = match raw_state.as_ref() {
                Some(raw) => project_legacy_publications(raw, &principal)?,
                None => json!({}),
            };

            let access = collect_process_access_sets(raw_state.as_ref(), &projected, &principal);
            let mut seen = HashSet::new();
            let mut hits: Vec<SearchItemCandidate> = Vec::new();

            let specs = [
                SearchSpec {
                    collection: "processes",
                    kind: "process",
                    title_keys: &["title", "name", "number"],
                    subtitle_keys: &["client", "number", "court"],
                    extra_fields: &["cnj", "subject", "notes", "status", "vara", "feeNotes"],
                    mask_secret: true,
                },
                SearchSpec {
                    collection: "contacts",
                    kind: "contact",
                    title_keys: &["name", "company"],
                    subtitle_keys: &["email", "phone", "document"],
                    extra_fields: &["cpf", "cnpj", "notes", "role", "city"],
                    mask_secret: true,
                },
                SearchSpec {
                    collection: "tasks",
                    kind: "task",
                    title_keys: &["title", "name"],
                    subtitle_keys: &["process", "assignee", "status"],
                    extra_fields: &["description", "notes", "priority", "dueDate"],
                    mask_secret: true,
                },
                SearchSpec {
                    collection: "intimations",
                    kind: "publication",
                    title_keys: &["title", "process", "processNumber"],
                    subtitle_keys: &["court", "organ", "client"],
                    extra_fields: &["summary", "body", "text", "notes"],
                    mask_secret: true,
                },
                SearchSpec {
                    collection: "communications",
                    kind: "communication",
                    title_keys: &["title", "process", "processNumber"],
                    subtitle_keys: &["court", "organ", "client"],
                    extra_fields: &["summary", "body", "text", "notes"],
                    mask_secret: true,
                },
                SearchSpec {
                    collection: "calculations",
                    kind: "calculation",
                    title_keys: &["title", "name", "kind"],
                    subtitle_keys: &["client", "process", "type"],
                    extra_fields: &["notes", "summary", "description"],
                    mask_secret: true,
                },
                SearchSpec {
                    collection: "documents",
                    kind: "document",
                    title_keys: &["name", "title"],
                    subtitle_keys: &["mimeType", "processId", "process"],
                    extra_fields: &["notes", "category", "description"],
                    mask_secret: true,
                },
            ];
            for spec in &specs {
                push_collection_matches(&mut hits, &tokens, &projected, spec, &access, &mut seen);
            }
            push_collection_matches(
                &mut hits,
                &tokens,
                &projected_legacy_pubs,
                &SearchSpec {
                    collection: "intimations",
                    kind: "publication",
                    title_keys: &["title", "process", "processNumber"],
                    subtitle_keys: &["court", "organ", "client"],
                    extra_fields: &["summary", "body", "text", "notes"],
                    mask_secret: true,
                },
                &access,
                &mut seen,
            );

            if let Some(key) = docs_key {
                if let Ok(store) = DocumentsStore::for_workspace(&data_dir, &workspace_id, key) {
                    if let Ok(docs) = store.list(None) {
                        for meta in docs {
                            if !can_view_document_meta(&meta, &principal, &access) {
                                continue;
                            }
                            if !seen.insert(("document".to_string(), meta.id.clone())) {
                                continue;
                            }
                            let is_secret = doc_meta_is_secret(&meta, &access);
                            let indexed_title =
                                if is_secret || contains_secret_material(&meta.title) {
                                    String::new()
                                } else {
                                    meta.title.clone()
                                };
                            let safe_mime = if contains_secret_material(&meta.mime_type) {
                                String::new()
                            } else {
                                meta.mime_type.clone()
                            };
                            let safe_pid = meta
                                .process_id
                                .clone()
                                .filter(|s| !contains_secret_material(s))
                                .unwrap_or_default();
                            let fields = [
                                ("name", indexed_title.clone()),
                                ("mimeType", safe_mime.clone()),
                                ("processId", safe_pid),
                            ];
                            if let Some((matched_field, rank)) =
                                match_tokens_in_fields(&tokens, &fields, 1)
                            {
                                let display_title = if is_secret {
                                    SEGREDO_PLACEHOLDER.to_string()
                                } else if !indexed_title.is_empty() {
                                    indexed_title
                                } else {
                                    meta.id.clone()
                                };
                                hits.push(SearchItemCandidate {
                                    kind: "document",
                                    id: meta.id,
                                    title: display_title,
                                    subtitle: safe_mime,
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
                        let mut offset = 0usize;
                        while offset < MAX_COMMUNICATIONS_ITEMS {
                            let query_opts = CommunicationsQuery {
                                offset,
                                limit: MAX_PAGE_LIMIT,
                                ..CommunicationsQuery::default()
                            };
                            let Ok(page) = store.list_page(&query_opts) else {
                                break;
                            };
                            if page.items.is_empty() {
                                break;
                            }
                            let fetched = page.items.len();
                            for comm in page.items {
                                if !can_view_communication(
                                    comm.process_number.as_deref(),
                                    &principal,
                                    &access,
                                ) {
                                    continue;
                                }
                                if !seen.insert(("communication".to_string(), comm.id.clone())) {
                                    continue;
                                }
                                let is_secret =
                                    comm_is_secret(comm.process_number.as_deref(), &access);
                                let safe_proc = comm
                                    .process_number
                                    .clone()
                                    .filter(|s| !s.is_empty() && !contains_secret_material(s))
                                    .unwrap_or_default();
                                let indexed_summary =
                                    if is_secret || contains_secret_material(&comm.summary) {
                                        String::new()
                                    } else {
                                        comm.summary.clone()
                                    };
                                let safe_organ = comm
                                    .organ
                                    .clone()
                                    .filter(|s| !contains_secret_material(s))
                                    .unwrap_or_default();
                                let safe_source = comm.source.as_str().to_string();
                                let fields = [
                                    ("processNumber", safe_proc.clone()),
                                    ("summary", indexed_summary.clone()),
                                    ("source", safe_source),
                                    ("organ", safe_organ),
                                ];
                                if let Some((matched_field, rank)) =
                                    match_tokens_in_fields(&tokens, &fields, 1)
                                {
                                    let display_summary = if is_secret {
                                        if comm.summary.trim().is_empty() {
                                            String::new()
                                        } else {
                                            SEGREDO_PLACEHOLDER.to_string()
                                        }
                                    } else {
                                        indexed_summary.chars().take(180).collect()
                                    };
                                    let title = if !safe_proc.is_empty() {
                                        safe_proc
                                    } else if is_secret {
                                        SEGREDO_PLACEHOLDER.to_string()
                                    } else if !indexed_summary.is_empty() {
                                        indexed_summary.chars().take(120).collect()
                                    } else {
                                        comm.id.clone()
                                    };
                                    hits.push(SearchItemCandidate {
                                        kind: "communication",
                                        id: comm.id,
                                        title,
                                        subtitle: display_summary,
                                        matched_field,
                                        updated_at: comm.published_at.unwrap_or(comm.updated_at),
                                        rank,
                                    });
                                }
                            }
                            if !page.has_more {
                                break;
                            }
                            offset = offset.saturating_add(fetched);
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

#[derive(Debug, Default, PartialEq, Eq)]
struct ParsedJobTerm {
    dry_run: bool,
    is_tjrs: bool,
    oab_number: Option<String>,
    oab_uf: Option<String>,
    cnj: Option<String>,
    portal_id: Option<String>,
    credential_id: Option<String>,
}

fn parse_job_term_id(raw: Option<&str>) -> ParsedJobTerm {
    let mut parsed = ParsedJobTerm::default();
    let Some(mut rest) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return parsed;
    };
    if let Some(after_dry) = rest.strip_prefix("dry:") {
        parsed.dry_run = true;
        rest = after_dry;
    }
    if let Some(after_tjrs) = rest.strip_prefix("tjrs:") {
        parsed.is_tjrs = true;
        rest = after_tjrs;
    }
    if let Some(cnj) = rest.strip_prefix("cnj:") {
        let cleaned = digits_only(cnj);
        if !cleaned.is_empty() {
            parsed.cnj = Some(cleaned);
        }
    } else if let Some(oab_part) = rest.strip_prefix("oab:") {
        if let Some((uf, num)) = oab_part.split_once(':') {
            let uf_clean = uf.trim().to_ascii_uppercase();
            let num_clean = digits_only(num);
            if !num_clean.is_empty() {
                parsed.oab_number = Some(num_clean);
                if uf_clean.len() == 2 && uf_clean.bytes().all(|b| b.is_ascii_alphabetic()) {
                    parsed.oab_uf = Some(uf_clean);
                }
            }
        }
    } else if let Some(pid) = rest.strip_prefix("portal:") {
        let cleaned = sanitize_term_segment(pid);
        if !cleaned.is_empty() {
            parsed.portal_id = Some(cleaned);
        }
    } else if let Some(cid) = rest.strip_prefix("cred:") {
        let cleaned = sanitize_term_segment(cid);
        if !cleaned.is_empty() {
            parsed.credential_id = Some(cleaned);
        }
    }
    parsed
}

fn parse_enqueue_portal(raw: &str) -> Result<(CollectorPortal, bool), ApiError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized == "tjrs" {
        return Ok((CollectorPortal::Eproc, true));
    }
    CollectorPortal::parse(&normalized)
        .map(|portal| (portal, false))
        .map_err(|_| {
            ApiError::bad_request(
                "Portal inválido. Use djen, datajud, eproc, pje, tjrs ou domicilio.",
            )
            .with_code("INVALID_PORTAL")
        })
}

fn job_to_json(job: &CollectorJob) -> Value {
    let parsed = parse_job_term_id(job.term_id.as_deref());
    let portal_label = if parsed.is_tjrs {
        "tjrs"
    } else {
        job.portal.as_str()
    };
    let mode_label = if parsed.dry_run {
        "dry_run"
    } else {
        match job.mode {
            CaptureMode::FirstCapture => "first_capture",
            CaptureMode::Routine => "routine",
        }
    };
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(job.job_id));
    obj.insert("portal".to_string(), json!(portal_label));
    obj.insert("status".to_string(), json!(job_status_str(job.status)));
    obj.insert("mode".to_string(), json!(mode_label));
    obj.insert("dryRun".to_string(), json!(parsed.dry_run));
    obj.insert("workspaceId".to_string(), json!(job.workspace_id));
    obj.insert("attempts".to_string(), json!(job.attempts));
    obj.insert("maxAttempts".to_string(), json!(job.max_attempts));
    let scheduled_at_ms = if parsed.dry_run {
        job.created_at_ms
    } else {
        job.next_attempt_at_ms
    };
    obj.insert(
        "scheduledAt".to_string(),
        json!(format_iso8601_ms(scheduled_at_ms)),
    );
    obj.insert(
        "createdAt".to_string(),
        json!(format_iso8601_ms(job.created_at_ms)),
    );
    obj.insert(
        "updatedAt".to_string(),
        json!(format_iso8601_ms(job.updated_at_ms)),
    );
    obj.insert(
        "lastError".to_string(),
        json!(job.last_error_kind.map(error_kind_str)),
    );
    if let Some(oab) = parsed.oab_number {
        obj.insert("oabNumber".to_string(), json!(oab));
    }
    if let Some(uf) = parsed.oab_uf {
        obj.insert("oabUf".to_string(), json!(uf));
    }
    if let Some(cnj) = parsed.cnj {
        obj.insert("cnj".to_string(), json!(cnj));
    }
    if let Some(pid) = parsed.portal_id {
        obj.insert("portalId".to_string(), json!(pid));
    }
    if let Some(cid) = parsed.credential_id {
        obj.insert("credentialId".to_string(), json!(cid));
    }
    Value::Object(obj)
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
    dry_run: bool,
    is_tjrs: bool,
) -> Option<String> {
    let mut prefix = String::new();
    if dry_run {
        prefix.push_str("dry:");
    }
    if is_tjrs {
        prefix.push_str("tjrs:");
    }
    let body = if let Some(raw_cnj) = cnj.map(digits_only).filter(|s| !s.is_empty()) {
        Some(format!("cnj:{raw_cnj}"))
    } else if let Some(raw_oab) = oab.map(digits_only).filter(|s| !s.is_empty()) {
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
        Some(format!("oab:{uf_clean}:{raw_oab}"))
    } else if let Some(pid) = portal_id
        .map(sanitize_term_segment)
        .filter(|s| !s.is_empty())
    {
        Some(format!("portal:{pid}"))
    } else {
        credential_id
            .map(sanitize_term_segment)
            .filter(|s| !s.is_empty())
            .map(|cid| format!("cred:{cid}"))
    };
    match (prefix.is_empty(), body) {
        (true, None) => None,
        (true, Some(segment)) => Some(segment),
        (false, Some(segment)) => {
            let mut combined = format!("{prefix}{segment}");
            combined.truncate(128);
            Some(combined)
        }
        (false, None) => Some(format!("{prefix}all")),
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct EnqueueJobBody {
    #[serde(default)]
    portal: String,
    #[serde(default, alias = "credential_id")]
    credential_id: Option<String>,
    #[serde(default, alias = "oabNumber", alias = "oab_number")]
    oab: Option<String>,
    #[serde(default, alias = "oabUf", alias = "oab_uf")]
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
    #[serde(default, alias = "oabNumber", alias = "oab_number")]
    oab: Option<String>,
    #[serde(default, alias = "oabUf", alias = "oab_uf")]
    uf: Option<String>,
    #[serde(default)]
    cnj: Option<String>,
    #[serde(default, alias = "portal_id")]
    portal_id: Option<String>,
    #[serde(default, alias = "max_pages")]
    max_pages: Option<usize>,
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
        let mut items = store
            .list_jobs(None, None)
            .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
        items.sort_by(|left, right| {
            right
                .created_at_ms
                .cmp(&left.created_at_ms)
                .then_with(|| right.job_id.cmp(&left.job_id))
        });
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
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    require_judicial_admin(&state, &session)?;
    let key = encryption_key_required(&state)?;

    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: EnqueueJobBody = parse_json_body(&bytes, "JSON de job inválido.")?;
    let (portal, is_tjrs) = parse_enqueue_portal(&body.portal)?;
    let dry_run = body.dry_run.unwrap_or(false);
    let portal_id_eff = body
        .portal_id
        .as_deref()
        .or(is_tjrs.then_some("tjrs-eproc-1g"));
    let term_id = derive_term_id(
        body.cnj.as_deref(),
        body.oab.as_deref(),
        body.uf.as_deref(),
        portal_id_eff,
        body.credential_id.as_deref(),
        dry_run,
        is_tjrs,
    );
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    let now_ms = now_ms_i64(&state);
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();
    let state_for_lock = state.clone();

    let job_json = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let _guard = state_for_lock
            .job_claim_lock()
            .map_err(|_| ApiError::internal())?;
        let store = CollectorQueueStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
        let mut req = EnqueueJobRequest::for_portal(portal);
        req.term_id = term_id;
        if dry_run {
            req.run_at_ms = Some(DRY_RUN_DEFERRED_MS);
        }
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
    portal_first_capture_completed: bool,
    portal_watermark_ms: Option<i64>,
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
    plan.max_duration = match job.portal {
        CollectorPortal::Datajud => Duration::from_secs(90),
        _ => Duration::from_secs(60),
    };

    let parsed_term = parse_job_term_id(job.term_id.as_deref());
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
                .or_else(|| parsed_term.cnj.clone());
            let (oab_num, oab_uf) = match (body.oab.as_deref(), body.uf.as_deref()) {
                (Some(oab), Some(uf)) => {
                    let o = digits_only(oab);
                    let u = uf.trim().to_ascii_uppercase();
                    ((!o.is_empty()).then_some(o), (!u.is_empty()).then_some(u))
                }
                _ => (parsed_term.oab_number.clone(), parsed_term.oab_uf.clone()),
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
                max_attempts: 3,
                retry_base_delay_ms: if runtime.allow_loopback_http_test() {
                    10
                } else {
                    500
                },
                retry_max_delay_ms: if runtime.allow_loopback_http_test() {
                    50
                } else {
                    5_000
                },
                allow_loopback_http_test: runtime.allow_loopback_http_test(),
                ..DjenFetchOptions::default()
            };
            options.max_pages = body.max_pages.unwrap_or(20).clamp(1, 50);
            if !runtime.allow_loopback_http_test() {
                options.inter_page_delay = Duration::from_millis(200);
                options.inter_term_delay = Duration::from_millis(400);
            }
            let marker = if portal_first_capture_completed {
                let ts = portal_watermark_ms.map(format_iso8601_ms);
                Some(DjenMarker {
                    initial_capture_completed_at: ts
                        .clone()
                        .or_else(|| Some("completed".to_string())),
                    last_successful_sync_at: ts,
                    term_cursor: None,
                })
            } else {
                None
            };
            plan.sources
                .push(CollectorSourceConfig::Djen(DjenRoundSource {
                    endpoint: Some(endpoint),
                    terms,
                    marker,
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
            let Ok((api_key, _from_wiki)) = runtime.resolve_datajud_api_key() else {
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
                .or_else(|| parsed_term.cnj.clone())
            {
                numbers.push(cnj);
            }
            let options = DataJudBatchOptions {
                max_run_duration: Duration::from_secs(90),
                ..DataJudBatchOptions::default()
            };
            plan.sources
                .push(CollectorSourceConfig::Datajud(DataJudRoundSource {
                    api_base: Some(api_base),
                    key_page_url: key_page,
                    allow_loopback_http_for_tests: runtime.allow_loopback_http_test(),
                    numbers,
                    api_key: api_key.into(),
                    options,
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
        CollectorPortal::Domicilio => {
            let base_url = runtime.domicilio_base_url();
            let allowed_origins = runtime.domicilio_allowed_origins();
            let allowlist: Vec<String> = allowed_origins
                .iter()
                .filter_map(|origin| CollectorRuntime::host_from_url_checked(origin))
                .collect();
            let window = capture_window_from_unix(now_unix as i64, !portal_first_capture_completed);
            let max_pages = body.max_pages.unwrap_or(5).clamp(1, 20) as u32;

            if let Some(session) = runtime.domicilio_session() {
                let client = runtime.build_http_client(&allowlist);
                let params =
                    DomicilioListingParams::for_window(&window.data_inicio, &window.data_fim, 0);
                let mut report =
                    run_read_only_collection_round(&plan, &mut CollectionRoundClients::default());
                match list_domicilio_communications_with_policy(
                    client.as_ref(),
                    &base_url,
                    session.as_ref(),
                    &params,
                    max_pages,
                    &allowed_origins,
                    runtime.allow_loopback_http_test(),
                ) {
                    Ok(listing) => {
                        let normalized = normalize_domicilio_batch(&listing.items, &collected_at);
                        let count = normalized.intimations.len();
                        report.domicilio_intimations = normalized.intimations;
                        report.total_items_collected = count;
                        report.partial = listing.truncated;
                        report.source_results.push(SourceRunSummary {
                            source: CollectorSourceKind::DomicilioSidecar,
                            portal_id: None,
                            status: if listing.truncated {
                                CollectorSourceStatus::Partial
                            } else {
                                CollectorSourceStatus::Ok
                            },
                            items_collected: count,
                            duplicates_skipped: normalized.resumo.ignoradas,
                            retry_after_seconds: None,
                            status_code: Some(200),
                            detail: Some(format!(
                                "Domicílio Eletrônico coletou {count} comunicação(ões) ({} a {}).",
                                listing.data_inicio, listing.data_fim
                            )),
                            next_djen_marker: None,
                            eproc_outcome: None,
                            pje_health: None,
                            read_only: true,
                        });
                        return (report, None, None, Some(200));
                    }
                    Err(error) => {
                        let err_kind = match error.status_code {
                            401 | 403 if error.code != "DOMICILIO_GEO_BLOCKED" => {
                                CollectorErrorKind::AuthRequired
                            }
                            429 => CollectorErrorKind::RateLimited,
                            _ => CollectorErrorKind::NetworkError,
                        };
                        let source_status = match err_kind {
                            CollectorErrorKind::AuthRequired => CollectorSourceStatus::AuthRequired,
                            CollectorErrorKind::RateLimited => CollectorSourceStatus::RateLimited,
                            _ => CollectorSourceStatus::Unavailable,
                        };
                        report.failed_sources.push(FailedSourceEntry {
                            source: CollectorSourceKind::DomicilioSidecar,
                            portal_id: None,
                            status: source_status,
                            code: error.code.clone(),
                            message: error.message.clone(),
                            status_code: Some(error.status_code),
                            retry_after_seconds: error.retry_after_seconds,
                            retryable: matches!(error.status_code, 429 | 500..=599),
                        });
                        let retry_ms = error
                            .retry_after_seconds
                            .map(|secs| (secs.saturating_mul(1000)).min(i64::MAX as u64) as i64);
                        return (report, Some(err_kind), retry_ms, Some(error.status_code));
                    }
                }
            }

            if let Some(sidecar) = runtime.domicilio_sidecar_client() {
                let api_client = runtime.build_http_client(&allowlist);
                let (oab_num, oab_uf) = match (body.oab.as_deref(), body.uf.as_deref()) {
                    (Some(oab), Some(uf)) => (digits_only(oab), uf.trim().to_ascii_uppercase()),
                    _ => (
                        parsed_term.oab_number.clone().unwrap_or_default(),
                        parsed_term.oab_uf.clone().unwrap_or_default(),
                    ),
                };
                plan.sources.push(CollectorSourceConfig::DomicilioSidecar(
                    DomicilioSidecarRoundSource {
                        session_path: None,
                        api_base_url: base_url,
                        allowed_origins,
                        allow_loopback_http_for_tests: runtime.allow_loopback_http_test(),
                        uf_oab: oab_uf,
                        numero_oab: oab_num,
                        data_inicio: window.data_inicio,
                        data_fim: window.data_fim,
                        max_pages,
                        max_session_ttl_secs: None,
                    },
                ));
                let mut clients = CollectionRoundClients {
                    domicilio_sidecar: Some((&sidecar, api_client.as_ref())),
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
                return match err_info {
                    Some((kind, retry, status_code)) => (report, Some(kind), retry, status_code),
                    None => (report, None, None, None),
                };
            }

            let report =
                run_read_only_collection_round(&plan, &mut CollectionRoundClients::default());
            (report, Some(CollectorErrorKind::AuthRequired), None, None)
        }
        CollectorPortal::Eproc | CollectorPortal::Pje => {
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
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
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

    let dry_run_override = body.dry_run;
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();
    let runtime = state.inner.collector_runtime.clone();
    let now_ms = now_ms_i64(&state);
    let state_for_lock = state.clone();

    let (job_json, report_json) =
        tokio::task::spawn_blocking(move || -> Result<(Value, Value), ApiError> {
            let store = CollectorQueueStore::for_workspace(&data_dir, &workspace_id, queue_key)
                .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;

            enum Dispatch {
                DryRun {
                    job: CollectorJob,
                    is_tjrs: bool,
                },
                Live {
                    claimed: atrium_storage::ClaimedJob,
                    is_tjrs: bool,
                    portal_first_capture_completed: bool,
                    portal_watermark_ms: Option<i64>,
                },
            }

            let dispatch = {
                let _guard = state_for_lock
                    .job_claim_lock()
                    .map_err(|_| ApiError::internal())?;
                let all_jobs = store
                    .list_jobs(None, None)
                    .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
                let Some(target) = all_jobs.iter().find(|item| item.job_id == job_id).cloned()
                else {
                    return Err(ApiError::not_found("Job de coleta não encontrado.")
                        .with_code("JOB_NOT_FOUND"));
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
                let parsed = parse_job_term_id(target.term_id.as_deref());
                let effective_dry_run = dry_run_override.unwrap_or(parsed.dry_run);
                if effective_dry_run {
                    // Em dryRun nunca reservamos, concluímos nem avançamos watermark_ms /
                    // first_capture_completed, preservando a janela inicial de 60 dias (B-02).
                    Dispatch::DryRun {
                        job: target,
                        is_tjrs: parsed.is_tjrs,
                    }
                } else {
                    let portal_state = store
                        .portal_state(target.portal)
                        .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
                    if portal_state
                        .active_lease
                        .as_ref()
                        .is_some_and(|lease| lease.is_active_at(now_ms))
                    {
                        return Err(ApiError::conflict(
                            "Já existe uma coleta em andamento neste portal.",
                        )
                        .with_code("JOB_NOT_CLAIMABLE"));
                    }
                    if all_jobs.iter().any(|item| {
                        item.portal == target.portal && item.status == CollectorJobStatus::Running
                    }) {
                        return Err(ApiError::conflict(
                            "Existe um job anterior deste portal aguardando liberação de lease expirado na fila.",
                        )
                        .with_code("JOB_NOT_CLAIMABLE"));
                    }
                    if target.next_attempt_at_ms > now_ms {
                        return Err(ApiError::conflict(
                            "O job solicitado ainda não está elegível para execução.",
                        )
                        .with_code("JOB_NOT_CLAIMABLE"));
                    }
                    let mut eligible: Vec<&CollectorJob> = all_jobs
                        .iter()
                        .filter(|item| {
                            item.status == CollectorJobStatus::Pending
                                && item.portal == target.portal
                                && item.next_attempt_at_ms <= now_ms
                        })
                        .collect();
                    eligible.sort_by(|left, right| {
                        left.next_attempt_at_ms
                            .cmp(&right.next_attempt_at_ms)
                            .then_with(|| left.created_at_ms.cmp(&right.created_at_ms))
                            .then_with(|| left.job_id.cmp(&right.job_id))
                    });
                    if eligible.first().map(|j| j.job_id.as_str()) != Some(job_id.as_str()) {
                        return Err(ApiError::conflict(
                            "Outro job deste portal está na frente da fila.",
                        )
                        .with_code("JOB_NOT_CLAIMABLE"));
                    }
                    let next_due = store
                        .claim_next_due_job("server-http", Some(target.portal), None, now_ms)
                        .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?;
                    match next_due {
                        Some(claimed) if claimed.job.job_id == job_id => Dispatch::Live {
                            claimed,
                            is_tjrs: parsed.is_tjrs,
                            portal_first_capture_completed: portal_state.first_capture_completed,
                            portal_watermark_ms: portal_state.watermark_ms,
                        },
                        Some(_) | None => {
                            // Não mutamos nem aplicamos backoff em outro job da fila (B-02).
                            return Err(ApiError::conflict(
                                "O job solicitado não pôde ser reservado porque outro job ficou elegível primeiro.",
                            )
                            .with_code("JOB_NOT_CLAIMABLE"));
                        }
                    }
                }
            };

            match dispatch {
                Dispatch::DryRun { job, is_tjrs } => {
                    let now_unix = (now_ms / 1000).max(0) as u64;
                    let end_date = sao_paulo_date_from_unix(now_ms / 1000);
                    let plan = CollectionRoundPlan::new(
                        &workspace_id,
                        format!("dry-run-{}", job.job_id),
                        format_iso8601_ms(now_ms),
                        end_date,
                        now_unix,
                    );
                    let mut empty_clients = CollectionRoundClients::default();
                    let round_report = run_read_only_collection_round(&plan, &mut empty_clients);
                    let portal_label = if is_tjrs { "tjrs" } else { job.portal.as_str() };
                    let report_json = json!({
                        "roundId": round_report.round_id,
                        "portal": portal_label,
                        "dryRun": true,
                        "readOnly": round_report.read_only,
                        "queueMutated": false,
                        "watermarkAdvanced": false,
                        "itemsCollected": round_report.total_items_collected,
                        "duplicatesSkipped": round_report.total_duplicates_skipped,
                        "ingested": 0,
                        "failedSources": [],
                        "collectedAt": round_report.collected_at,
                    });
                    Ok((job_to_json(&job), report_json))
                }
                Dispatch::Live {
                    claimed,
                    is_tjrs,
                    portal_first_capture_completed,
                    portal_watermark_ms,
                } => {
                    let (round_report, err_kind, retry_after_ms, http_status) =
                        execute_collector_job_live(
                            &runtime,
                            &workspace_id,
                            &claimed.job,
                            &body,
                            now_ms,
                            portal_first_capture_completed,
                            portal_watermark_ms,
                        );
                    let failure_info = err_kind.map(|k| (k, retry_after_ms, http_status));
                    // Relê o relógio após a execução de rede (I-03).
                    let finished_ms = now_ms_i64(&state_for_lock).max(now_ms);

                    let ingested = match ingest_round_communications(
                        &data_dir,
                        &workspace_id,
                        comms_key,
                        &round_report,
                        finished_ms,
                    ) {
                        Ok(count) => count,
                        Err(err) => {
                            let _ = store.fail_job_with_backoff(
                                &claimed.job.job_id,
                                claimed.lease_token(),
                                CollectorErrorKind::InternalError,
                                None,
                                None,
                                finished_ms,
                            );
                            return Err(err);
                        }
                    };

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
                                    advance_watermark_to_ms: if !round_report.partial
                                        && round_report.failed_sources.is_empty()
                                    {
                                        Some(finished_ms)
                                    } else {
                                        None
                                    },
                                },
                                finished_ms,
                            )
                            .map_err(|err| map_store_error(err, "INVALID_QUEUE"))?,
                        Some((error_kind, retry_after_ms, http_status)) => store
                            .fail_job_with_backoff(
                                &claimed.job.job_id,
                                claimed.lease_token(),
                                error_kind,
                                retry_after_ms,
                                http_status,
                                finished_ms,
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

                    let portal_label = if is_tjrs {
                        "tjrs"
                    } else {
                        claimed.job.portal.as_str()
                    };
                    let report_json = json!({
                        "roundId": round_report.round_id,
                        "portal": portal_label,
                        "dryRun": false,
                        "readOnly": round_report.read_only,
                        "queueMutated": true,
                        "itemsCollected": round_report.total_items_collected,
                        "duplicatesSkipped": round_report.total_duplicates_skipped,
                        "ingested": ingested,
                        "failedSources": failed_sources,
                        "collectedAt": round_report.collected_at,
                    });
                    Ok((job_to_json(&final_job), report_json))
                }
            }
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
    let key_probe = encryption_key_required(&state)?;
    let workspace_id = session_workspace(&session);
    let data_dir = state.inner.config.data_dir.clone();

    let empty = {
        let data_dir_probe = data_dir.clone();
        let workspace_probe = workspace_id.clone();
        tokio::task::spawn_blocking(move || -> Result<bool, ApiError> {
            let store =
                CommunicationsStore::for_workspace(&data_dir_probe, &workspace_probe, key_probe)
                    .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
            store
                .is_empty()
                .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))
        })
        .await
        .map_err(|_| ApiError::internal())??
    };
    if empty {
        return Ok(Json(json!({
            "ok": true,
            "communications": [],
        })));
    }

    let key = encryption_key_required(&state)?;
    let access = load_process_access_sets(&state, &principal).await?;

    let items = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let store = CommunicationsStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
        let records = store
            .list_filtered(&CommunicationsQuery::default(), limit, |comm| {
                can_view_communication(comm.process_number.as_deref(), &principal, &access)
            })
            .map_err(|err| map_store_error(err, "COMMUNICATIONS_ERROR"))?;
        let filtered: Vec<Value> = records
            .into_iter()
            .map(|comm| {
                let status = if comm.read { "read" } else { "unread" };
                let is_secret = comm_is_secret(comm.process_number.as_deref(), &access);
                let summary = if is_secret {
                    if comm.summary.trim().is_empty() {
                        String::new()
                    } else {
                        SEGREDO_PLACEHOLDER.to_string()
                    }
                } else {
                    comm.summary
                };
                json!({
                    "id": comm.id,
                    "source": comm.source.as_str(),
                    "processNumber": comm.process_number.unwrap_or_default(),
                    "organ": comm.organ.unwrap_or_default(),
                    "publishedAt": comm.published_at.unwrap_or_default(),
                    "summary": summary,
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

fn doc_meta_to_json(meta: &DocumentMetadata, secret: bool) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".to_string(), json!(meta.id));
    let name = if secret && !meta.title.trim().is_empty() {
        SEGREDO_PLACEHOLDER
    } else {
        meta.title.as_str()
    };
    obj.insert("name".to_string(), json!(name));
    obj.insert("mimeType".to_string(), json!(meta.mime_type));
    obj.insert("sizeBytes".to_string(), json!(meta.size_bytes));
    obj.insert("sha256".to_string(), json!(meta.sha256));
    obj.insert("encrypted".to_string(), json!(true));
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

    let access = load_process_access_sets(&state, &principal).await?;

    let docs = tokio::task::spawn_blocking(move || -> Result<Vec<Value>, ApiError> {
        let store = DocumentsStore::for_workspace(&data_dir, &workspace_id, key)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        let mut all = store
            .list(None)
            .map_err(|err| map_store_error(err, "DOCUMENTS_ERROR"))?;
        all.reverse();
        let filtered: Vec<Value> = all
            .iter()
            .filter(|meta| can_view_document_meta(meta, &principal, &access))
            .take(limit)
            .map(|meta| doc_meta_to_json(meta, doc_meta_is_secret(meta, &access)))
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
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Err(
            ApiError::forbidden("Você não tem permissão para enviar documentos.")
                .with_code("FORBIDDEN"),
        );
    }
    let key = encryption_key_required(&state)?;

    let bytes = read_body_limited(request, DOCUMENTS_UPLOAD_BODY_LIMIT).await?;
    let mut body: UploadDocumentBody =
        tokio::task::spawn_blocking(move || parse_json_body(&bytes, "JSON de documento inválido."))
            .await
            .map_err(|_| ApiError::internal())??;
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Err(
            ApiError::forbidden("Você não tem permissão para enviar documentos.")
                .with_code("FORBIDDEN"),
        );
    }
    let name = validate_document_name(&body.name)?;
    let mime_type = body.mime_type.trim().to_string();
    let process_id = body
        .process_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let encoded_raw = SecretString::new(std::mem::take(&mut body.content_base64));
    let is_private = body.private;
    if is_private && !principal.can_create_private() {
        return Err(ApiError::forbidden(
            "Esta conta não tem permissão para criar documentos privados.",
        )
        .with_code("FORBIDDEN"));
    }

    let mut linked_process_secret = false;
    if let Some(pid) = process_id.as_deref() {
        let access = load_process_access_sets(&state, &principal).await?;
        if access.hidden_private_ids.contains(&id_key(pid))
            || (!has_all_read_permission(&principal, "documents.read_all")
                && !access.visible_ids.contains(&id_key(pid)))
        {
            return Err(ApiError::forbidden(
                "Processo vinculado não está acessível para esta conta.",
            )
            .with_code("FORBIDDEN"));
        }
        let norm = digits_only(pid);
        linked_process_secret = access.secret_process_ids.contains(&id_key(pid))
            || (!norm.is_empty() && access.secret_process_digits.contains(&norm));
    }

    let workspace_id = session_workspace(&session);
    let owner_user_id = session.user.id.clone();
    let data_dir = state.inner.config.data_dir.clone();
    let now_ms = now_ms_i64(&state);

    let doc_json = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut compact_raw: String = encoded_raw
            .expose_secret()
            .chars()
            .filter(|ch| !ch.is_ascii_whitespace())
            .collect();
        if compact_raw.is_empty() {
            scrub_string(&mut compact_raw);
            return Err(
                ApiError::bad_request("Conteúdo base64 do documento ausente ou vazio.")
                    .with_code("INVALID_DOCUMENT"),
            );
        }
        let compact = SecretString::new(compact_raw);
        let max_b64_len = MAX_DOCUMENT_UPLOAD_BYTES.div_ceil(3).saturating_mul(4);
        if compact.expose_secret().len() > max_b64_len {
            return Err(
                ApiError::payload_too_large("O documento excede o limite de 5 MiB.")
                    .with_code("PAYLOAD_TOO_LARGE"),
            );
        }
        let decoded = SecretBytes::new(
            STANDARD
                .decode(compact.expose_secret().as_bytes())
                .map_err(|_| {
                    ApiError::bad_request("Conteúdo base64 do documento inválido.")
                        .with_code("INVALID_DOCUMENT")
                })?,
        );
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
        Ok(doc_meta_to_json(&meta, linked_process_secret))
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
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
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
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    if principal.is_unknown() {
        return Err(
            ApiError::forbidden("Você não tem permissão para remover documentos.")
                .with_code("FORBIDDEN"),
        );
    }
    let doc_id = validate_document_id(&id).map_err(|_| {
        ApiError::bad_request("Identificador de documento inválido.")
            .with_code("INVALID_DOCUMENT_ID")
    })?;

    let actor_is_admin = is_office_admin(state.inner.auth.as_ref(), &session);
    let access = load_process_access_sets(&state, &principal).await?;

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
        // Nunca revela existência de documento privado ou vinculado a processo privado de terceiro.
        if !can_view_document_meta(&meta, &principal, &access) {
            return Err(
                ApiError::not_found("Documento não encontrado.").with_code("DOCUMENT_NOT_FOUND")
            );
        }
        let is_owner = meta
            .owner_user_id
            .as_deref()
            .is_some_and(|owner| principal.matches_identity(owner));
        if !is_owner && !actor_is_admin {
            return Err(ApiError::forbidden(
                "Apenas o proprietário do documento ou um administrador pode removê-lo.",
            )
            .with_code("FORBIDDEN"));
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
                    "active": true,
                })
            })
            .collect();
        if authorized.is_empty() {
            authorized.push(json!({
                "id": current_ws_clone,
                "name": current_ws_clone,
                "status": "active",
                "active": true,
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
        assert!(validate_document_name("desconto_10%_contrato.pdf").is_ok());
        assert!(validate_document_name("../segredo.pdf").is_err());
        assert!(validate_document_name("sub/arquivo.pdf").is_err());
        assert!(validate_document_name("a\\b.pdf").is_err());
        assert!(validate_document_name(".env").is_err());
    }

    #[test]
    fn parse_job_term_id_preserva_dry_run_tjrs_e_oab() {
        let term =
            derive_term_id(None, Some("123456"), Some("rs"), None, None, true, true).expect("term");
        assert_eq!(term, "dry:tjrs:oab:RS:123456");
        let parsed = parse_job_term_id(Some(&term));
        assert!(parsed.dry_run);
        assert!(parsed.is_tjrs);
        assert_eq!(parsed.oab_number.as_deref(), Some("123456"));
        assert_eq!(parsed.oab_uf.as_deref(), Some("RS"));

        let dry_only = derive_term_id(None, None, None, None, None, true, false).expect("dry");
        assert_eq!(dry_only, "dry:all");
        let parsed_dry = parse_job_term_id(Some(&dry_only));
        assert!(parsed_dry.dry_run);
        assert!(!parsed_dry.is_tjrs);
        assert_eq!(parsed_dry.oab_number, None);

        assert_eq!(
            derive_term_id(None, None, None, None, None, false, false),
            None
        );
    }

    #[test]
    fn busca_mascara_segredo_de_justica_e_reporta_matched_field_real() {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let state = json!({
            "processes": [
                {
                    "id": "proc-sec",
                    "number": "5009999-00.2024.4.04.7100",
                    "title": "Ação Ultra Sigilosa",
                    "client": "Pessoa Protegida",
                    "segredoJustica": true
                },
                {
                    "id": "proc-num",
                    "number": "5008888-11.2024.4.04.7100",
                    "client": "Cliente Normal"
                }
            ]
        });
        let spec = SearchSpec {
            collection: "processes",
            kind: "process",
            title_keys: &["title", "name", "number"],
            subtitle_keys: &["client", "number", "court"],
            extra_fields: &["notes"],
            mask_secret: true,
        };
        let access = ProcessAccessSets::default();
        push_collection_matches(
            &mut out,
            &["pessoa protegida".to_string()],
            &state,
            &spec,
            &access,
            &mut seen,
        );
        assert!(out.is_empty());

        seen.clear();
        push_collection_matches(
            &mut out,
            &["5009999-00".to_string()],
            &state,
            &spec,
            &access,
            &mut seen,
        );
        assert_eq!(out.len(), 1);
        assert!(!out[0].title.contains("Ultra Sigilosa"));
        assert!(!out[0].subtitle.contains("Pessoa Protegida"));
        assert_eq!(out[0].matched_field, "number");

        out.clear();
        seen.clear();
        push_collection_matches(
            &mut out,
            &["5008888-11".to_string()],
            &state,
            &spec,
            &access,
            &mut seen,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].matched_field, "number");
        assert_eq!(out[0].rank, 0);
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
        let access = ProcessAccessSets::default();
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
                mask_secret: true,
            },
            &access,
            &mut seen,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn access_policy_unifica_documentos_e_processos_no_servidor() {
        use atrium_core::projection::PrincipalRole;
        use atrium_storage::{DocumentMetadata, VisibilityScope};

        let meta = |id: &str,
                    ws: &str,
                    visibility_scope: VisibilityScope,
                    owner: Option<&str>,
                    process: Option<&str>| {
            DocumentMetadata {
                id: id.to_string(),
                workspace_id: ws.to_string(),
                process_id: process.map(str::to_string),
                title: format!("{id}.pdf"),
                mime_type: "application/pdf".to_string(),
                size_bytes: 1,
                sha256: "0".repeat(64),
                created_at: "2026-01-01T00:00:00.000Z".to_string(),
                visibility_scope,
                owner_user_id: owner.map(str::to_string),
                blob_file_name: None,
                updated_at_ms: None,
            }
        };
        let manager = PrincipalContext::with_permissions(
            "u-mgr",
            "manager",
            PrincipalRole::OfficeManager,
            [
                "documents.read_all",
                "office.manage",
                "publications.read_all",
            ],
        )
        .with_workspace("ws-A");
        let alice = PrincipalContext::with_permissions(
            "u-alice",
            "alice",
            PrincipalRole::Associate,
            std::iter::empty::<String>(),
        )
        .with_workspace("ws-A");
        let access = ProcessAccessSets::default();

        assert!(can_view_document_meta(
            &meta("ok", "ws-A", VisibilityScope::Workspace, None, None),
            &manager,
            &access
        ));
        assert!(
            !can_view_document_meta(
                &meta("outra-ws", "ws-B", VisibilityScope::Workspace, None, None),
                &manager,
                &access
            ),
            "documento de outro workspace deve falhar fechado"
        );
        let private_doc = meta(
            "priv",
            "ws-A",
            VisibilityScope::Private,
            Some("u-alice"),
            None,
        );
        assert!(!can_view_document_meta(&private_doc, &manager, &access));
        assert!(can_view_document_meta(&private_doc, &alice, &access));

        let raw = json!({
            "terms": [
                { "id": "term-alias", "scope": "office", "workspaceId": "ws-A", "mergedInto": "term-outro" },
                { "id": "term-malformed", "scope": 1, "workspaceId": "ws-A" },
                { "id": "term-office", "scope": "office", "workspaceId": "ws-A" }
            ],
            "processes": [
                { "id": "p-sup", "captureSuppressed": 1, "workspaceId": "ws-A" },
                { "id": "p-priv", "scope": "private", "privateOwnerUserId": "u-alice", "workspaceId": "ws-A" },
                { "id": "p-ws", "workspaceId": "ws-B" },
                { "id": "p-term-alias", "workspaceId": "ws-A", "monitoredTermIds": ["term-alias"] },
                { "id": "p-term-malformed", "workspaceId": "ws-A", "monitoredTermIds": ["term-malformed"] },
                { "id": "p-term-office", "workspaceId": "ws-A", "monitoredTermIds": ["term-office"] },
                { "id": "p-ok", "scope": "office", "workspaceId": "ws-A" }
            ]
        });
        let sets = collect_process_access_sets(Some(&raw), &json!({"processes": []}), &manager);
        for hidden in [
            "p-sup",
            "p-priv",
            "p-ws",
            "p-term-alias",
            "p-term-malformed",
        ] {
            assert!(
                sets.hidden_private_ids.contains(&id_key(hidden)),
                "{hidden} deveria estar oculto no servidor"
            );
        }
        assert!(!sets.hidden_private_ids.contains(&id_key("p-ok")));
        assert!(!sets.hidden_private_ids.contains(&id_key("p-term-office")));
    }
}
