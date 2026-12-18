//! Roteador HTTP, handlers e inicialização do servidor.
//!
//! Rotas desta primeira etapa (contratos equivalentes ao Senda):
//! `GET /api/health`, `GET /api/version`, `GET /api/auth/status`,
//! `POST /api/auth/setup|login|logout`, `GET|POST /api/state`,
//! `GET /api/system/api-metadata` (autenticado) e estáticos com allowlist.
//! As demais famílias do Senda (judicial, e-mail, cálculos, documentos, …)
//! entram quando os crates de domínio/`atrium-storage`/`atrium-security`
//! estiverem prontos; são registradas como lacuna no relatório de entrega.

use std::io;
use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::ports::{
    AuthError, AuthService, Clock, LoginOutcome, SessionInfo, SetupInput, StateRepository,
    StateValidator, SystemClock, AUTH_FILE_NAME, SCHEMA_VERSION, STATE_FILE_NAME,
};
use crate::reference::{FileStateRepository, ReferenceAuthService};
use crate::static_files::{
    decode_static_path, mime_type_for, resolve_static_file, StaticResolution,
};
use crate::timefmt::format_iso8601_utc;

/// Versão do contrato interno da API, a mesma do Senda (`lib/api/api-contract.mjs`).
pub const API_CONTRACT_VERSION: &str = "2026-09-01";
/// Estabilidade declarada do contrato interno.
pub const API_STABILITY: &str = "internal";

/// CSP servida em toda resposta. Mantém a política do Senda
/// (`applySecurityHeaders`) com `'wasm-unsafe-eval'` em `script-src` para
/// permitir a instanciação do bundle WASM da `atrium-ui` sob `script-src 'self'`.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
    style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; \
    connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
    frame-ancestors 'none'";

/// Nome principal do cookie de sessão (o Senda também aceita o legado abaixo).
pub const SESSION_COOKIE_NAME: &str = "atrium_session";
const LEGACY_SESSION_COOKIE_NAME: &str = "keller_session";
/// Vida máxima do cookie de sessão, em segundos (8 horas, como no Senda).
const SESSION_COOKIE_MAX_AGE: u64 = 8 * 3600;
/// Limite do corpo JSON das rotas de autenticação (64 KiB).
const AUTH_BODY_LIMIT: usize = 64 * 1024;

/// Erro ao montar o roteador com os adaptadores de arquivo padrão.
#[derive(Debug, Error)]
pub enum BuildError {
    /// A autenticação de referência não pôde ser aberta no diretório de dados.
    #[error("não foi possível preparar a autenticação de referência")]
    Auth(#[from] AuthError),
}

/// Erro ao executar o servidor.
#[derive(Debug, Error)]
pub enum ServeError {
    /// Falha ao montar o roteador.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// Falha de rede/disco ao escutar ou servir.
    #[error("falha ao executar o servidor: {0}")]
    Io(#[from] io::Error),
}

impl ServeError {
    /// `true` quando a porta já está em uso (o Senda sai com código `98` nesse caso).
    pub fn is_addr_in_use(&self) -> bool {
        matches!(self, ServeError::Io(error) if error.kind() == io::ErrorKind::AddrInUse)
    }
}

struct AppInner {
    config: ServerConfig,
    states: Arc<dyn StateRepository>,
    auth: Arc<dyn AuthService>,
    validator: Arc<dyn StateValidator>,
    clock: Arc<dyn Clock>,
    started_at: Instant,
}

/// Estado compartilhado das rotas (clonável, barato).
#[derive(Clone)]
pub struct AppState {
    inner: Arc<AppInner>,
}

/// Monta o roteador com adaptadores de referência em arquivo, dentro de
/// `config.data_dir` (`state.reference.json`/`auth.reference.json`).
pub fn build_router(config: ServerConfig) -> Result<Router, BuildError> {
    let states: Arc<dyn StateRepository> = Arc::new(FileStateRepository::with_clock(
        config.data_dir.join(STATE_FILE_NAME),
        Arc::new(SystemClock),
    ));
    let auth: Arc<dyn AuthService> = Arc::new(ReferenceAuthService::with_clock(
        config.data_dir.join(AUTH_FILE_NAME),
        Arc::new(SystemClock),
    )?);
    Ok(build_router_with_ports(
        config,
        states,
        auth,
        Arc::new(crate::ports::SchemaVersionValidator),
        Arc::new(SystemClock),
    ))
}

/// Monta o roteador com portas explícitas — o ponto de integração futuro:
/// `atrium-storage` fornecerá `states`, `atrium-security` fornecerá `auth` e
/// `atrium-core` fornecerá `validator`.
pub fn build_router_with_ports(
    config: ServerConfig,
    states: Arc<dyn StateRepository>,
    auth: Arc<dyn AuthService>,
    validator: Arc<dyn StateValidator>,
    clock: Arc<dyn Clock>,
) -> Router {
    let app_state = AppState {
        inner: Arc::new(AppInner {
            config,
            states,
            auth,
            validator,
            clock,
            started_at: Instant::now(),
        }),
    };
    Router::new()
        .route("/api/health", get(health).head(health))
        .route("/api/version", get(health).head(health))
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route("/api/state", get(get_state).post(post_state))
        .route("/api/system/api-metadata", get(api_metadata))
        .fallback(static_or_unknown_api)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn(security_headers))
        .with_state(app_state)
}

/// Cria o diretório de dados, se preciso, escuta na `bind_addr` configurada e
/// serve até o processo terminar (ou a porta estar ocupada).
pub async fn serve(config: ServerConfig) -> Result<(), ServeError> {
    std::fs::create_dir_all(&config.data_dir)?;
    let bind_addr = config.bind_addr;
    let version = config.version.clone();
    let router = build_router(config)?;
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr().unwrap_or(bind_addr);
    println!("ATRIUM {version} — servidor em http://{local_addr} (schema {SCHEMA_VERSION})");
    axum::serve(listener, router).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Middleware de segurança e validação de caminho da API
// ---------------------------------------------------------------------------

fn is_api_like_path(raw_path: &str) -> bool {
    if raw_path == "/api" || raw_path.starts_with("/api/") {
        return true;
    }
    match decode_static_path(raw_path) {
        Ok(decoded) => decoded == "/api" || decoded.starts_with("/api/"),
        Err(_) => false,
    }
}

/// Espelha `hasDotPathSegment` do Senda: qualquer segmento `.`/`..` (inclusive
/// percent-encoded aninhado) em caminho de API é recusado com 400.
fn has_dot_path_segment(raw_path: &str) -> bool {
    match decode_static_path(raw_path) {
        Ok(decoded) => decoded
            .replace('\\', "/")
            .split('/')
            .any(|segment| segment == "." || segment == ".."),
        Err(_) => true,
    }
}

fn insert_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(header_value) = HeaderValue::from_str(value) {
        headers.insert(name, header_value);
    }
}

async fn security_headers(request: Request, next: Next) -> Response {
    let raw_path = request.uri().path().to_string();
    let is_api = is_api_like_path(&raw_path);
    let mut response = if is_api && has_dot_path_segment(&raw_path) {
        ApiError::bad_request("Caminho da requisição inválido.").into_response()
    } else {
        next.run(request).await
    };
    let headers = response.headers_mut();
    insert_header(headers, "Content-Security-Policy", CONTENT_SECURITY_POLICY);
    insert_header(headers, "Referrer-Policy", "no-referrer");
    insert_header(headers, "X-Content-Type-Options", "nosniff");
    insert_header(headers, "X-Frame-Options", "DENY");
    insert_header(
        headers,
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    );
    insert_header(headers, "Cross-Origin-Opener-Policy", "same-origin");
    if !headers.contains_key("Cross-Origin-Resource-Policy") {
        insert_header(headers, "Cross-Origin-Resource-Policy", "same-origin");
    }
    if is_api {
        insert_header(headers, "X-Atrium-API-Version", API_CONTRACT_VERSION);
        insert_header(headers, "X-Atrium-API-Stability", API_STABILITY);
        if !headers.contains_key(header::CACHE_CONTROL) {
            insert_header(headers, "Cache-Control", "no-store, private");
        }
    }
    response
}

async fn method_not_allowed() -> ApiError {
    ApiError::new(
        StatusCode::METHOD_NOT_ALLOWED,
        "Método não permitido para este endereço.",
    )
}

// ---------------------------------------------------------------------------
// Sessão, cookies e CSRF
// ---------------------------------------------------------------------------

fn session_tokens_from(headers: &HeaderMap) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let Some(cookie) = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
    else {
        return tokens;
    };
    for preferred in [SESSION_COOKIE_NAME, LEGACY_SESSION_COOKIE_NAME] {
        for part in cookie.split(';') {
            let part = part.trim();
            if let Some((name, value)) = part.split_once('=') {
                let value = value.trim();
                if name.trim() == preferred
                    && !value.is_empty()
                    && !tokens.iter().any(|existing| existing == value)
                {
                    tokens.push(value.to_string());
                }
            }
        }
    }
    tokens
}

fn resolve_session(state: &AppState, headers: &HeaderMap) -> Option<(String, SessionInfo)> {
    for token in session_tokens_from(headers) {
        if let Some(session) = state.inner.auth.resolve(&token) {
            return Some((token, session));
        }
    }
    None
}

fn require_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(String, SessionInfo), ApiError> {
    resolve_session(state, headers).ok_or_else(|| {
        ApiError::unauthorized("Faça login para acessar a Central.").with_code("NOT_AUTHENTICATED")
    })
}

fn require_mutation_session(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<(String, SessionInfo), ApiError> {
    let (token, session) = require_session(state, headers)?;
    let supplied = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    if !state.inner.auth.validate_csrf(&session, supplied) {
        return Err(
            ApiError::forbidden("Validação de segurança da sessão ausente ou inválida.")
                .with_code("INVALID_CSRF_TOKEN"),
        );
    }
    Ok((token, session))
}

fn session_cookie_value(token: &str, secure: bool) -> String {
    format!(
        "{SESSION_COOKIE_NAME}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_COOKIE_MAX_AGE}{}",
        if secure { "; Secure" } else { "" }
    )
}

fn clear_cookie_value(name: &str, secure: bool) -> String {
    format!(
        "{name}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0{}",
        if secure { "; Secure" } else { "" }
    )
}

fn login_response(state: &AppState, outcome: &LoginOutcome) -> Response {
    let mut response = Json(json!({
        "authenticated": true,
        "csrfToken": outcome.csrf_token,
        "user": outcome.user,
        "mfaRequired": false,
        "trustedDevice": false,
    }))
    .into_response();
    if let Ok(value) = HeaderValue::from_str(&session_cookie_value(
        &outcome.token,
        state.inner.config.secure_cookie,
    )) {
        response.headers_mut().insert(header::SET_COOKIE, value);
    }
    response
}

fn etag_for(revision: &str, session: &SessionInfo) -> String {
    // A etiqueta inclui o principal: sem isso, cache reutilizaria o corpo
    // projetado para outro usuário (o Senda faz o mesmo com mais campos).
    let principal = format!(
        "{}:{}:{}",
        session.user.id, session.user.username, session.user.role
    );
    let mut hasher = Sha256::new();
    hasher.update(format!("{revision}:{principal}"));
    let digest = hex_lower(&hasher.finalize());
    format!("\"{}\"", &digest[..32])
}

fn hex_lower(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for byte in data {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn revision_conflict(current_revision: Option<String>) -> ApiError {
    let mut error = ApiError::conflict(
        "Os dados foram atualizados em outra aba ou por outro processo. \
         Recarregue a Central antes de salvar.",
    )
    .with_code("REVISION_CONFLICT");
    if let Some(revision) = current_revision {
        error = error.with_field("currentRevision", json!(revision));
    }
    error
}

fn json_with_headers(
    status: StatusCode,
    value: Value,
    extra_headers: &[(&'static str, String)],
) -> Response {
    let mut response = (status, Json(value)).into_response();
    for (name, header_value) in extra_headers {
        if let Ok(parsed) = HeaderValue::from_str(header_value) {
            response.headers_mut().insert(*name, parsed);
        }
    }
    response
}

fn not_modified(etag: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::NOT_MODIFIED;
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(etag) {
        headers.insert(header::ETAG, value);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, private"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    response
}

async fn read_body_limited(request: Request, limit: usize) -> Result<Bytes, ApiError> {
    to_bytes(request.into_body(), limit).await.map_err(|_| {
        ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "O corpo da requisição excede o limite aceito pelo servidor.",
        )
    })
}

fn parse_json_body<T: DeserializeOwned>(
    bytes: &[u8],
    invalid_message: &str,
) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|_| ApiError::bad_request(invalid_message))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn health(State(state): State<AppState>) -> Response {
    let (store_status, store_integrity) = match state.inner.states.load() {
        Ok(Some(_)) => ("READY", "ok"),
        Ok(None) => ("NEW_INSTALL", "ok"),
        Err(_) => ("RECOVERY_REQUIRED", "degraded"),
    };
    let uptime = state.inner.started_at.elapsed().as_secs();
    let version = state.inner.config.version.clone();
    Json(json!({
        "ok": true,
        "service": "atrium-api",
        "status": "ok",
        "version": version,
        "appVersion": version,
        "commitSha": state.inner.config.commit_sha,
        "gitSha": state.inner.config.commit_sha,
        "schemaVersion": SCHEMA_VERSION,
        "runtimeVersion": "rust",
        "uptime": uptime,
        "uptimeSeconds": uptime,
        "storeIntegrity": store_integrity,
        "storeStatus": store_status,
        "environment": state.inner.config.environment,
        "timestamp": format_iso8601_utc(state.inner.clock.now_unix()),
    }))
    .into_response()
}

async fn auth_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let tokens = session_tokens_from(&headers);
    let status = tokens
        .iter()
        .find_map(|token| {
            let candidate = state.inner.auth.status(Some(token));
            if candidate.authenticated {
                Some(candidate)
            } else {
                None
            }
        })
        .unwrap_or_else(|| state.inner.auth.status(None));
    // `AuthStatus` serializa com os nomes do contrato do Senda (csrfToken etc.).
    let value = serde_json::to_value(status).map_err(|_| ApiError::internal())?;
    Ok(Json(value))
}

#[derive(Debug, Default, Deserialize)]
struct SetupRequest {
    #[serde(default)]
    username: String,
    #[serde(default, alias = "displayName", alias = "display_name")]
    display_name: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default, alias = "confirmPassword", alias = "confirm_password")]
    confirm_password: Option<String>,
    #[serde(default)]
    oab: Option<String>,
    #[serde(default, alias = "oabUf", alias = "oab_uf")]
    oab_uf: Option<String>,
    #[serde(default, alias = "enableMonitoring", alias = "enable_monitoring")]
    enable_monitoring: bool,
}

async fn auth_setup(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: SetupRequest = parse_json_body(&bytes, "JSON inválido.")?;
    if let Some(confirm) = &body.confirm_password {
        if *confirm != body.password {
            return Err(ApiError::bad_request("As senhas informadas não conferem."));
        }
    }
    if body.enable_monitoring
        && (body.oab.as_deref().unwrap_or("").trim().is_empty()
            || body.oab_uf.as_deref().unwrap_or("").trim().is_empty())
    {
        return Err(ApiError::bad_request(
            "Informe a OAB e a UF para ativar o monitoramento automático.",
        ));
    }
    let outcome = state.inner.auth.setup(SetupInput {
        username: body.username,
        display_name: body.display_name,
        email: body.email,
        password: body.password,
        oab: body.oab,
        oab_uf: body.oab_uf,
        enable_monitoring: body.enable_monitoring,
    })?;
    Ok(login_response(&state, &outcome))
}

#[derive(Debug, Default, Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

async fn auth_login(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: LoginRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let outcome = state.inner.auth.login(&body.username, &body.password)?;
    Ok(login_response(&state, &outcome))
}

async fn auth_logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (token, session) = require_mutation_session(&state, &headers)?;
    state.inner.auth.logout(&token);
    for extra in session_tokens_from(&headers) {
        state.inner.auth.logout(&extra);
    }
    let secure = state.inner.config.secure_cookie;
    let mut response = Json(json!({ "ok": true, "user": session.user.username })).into_response();
    for name in [SESSION_COOKIE_NAME, LEGACY_SESSION_COOKIE_NAME] {
        if let Ok(value) = HeaderValue::from_str(&clear_cookie_value(name, secure)) {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    Ok(response)
}

async fn get_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (_, session) = require_session(&state, &headers)?;
    let envelope = state.inner.states.load()?;
    let Some(envelope) = envelope else {
        return Ok(Json(json!({
            "state": Value::Null,
            "revision": Value::Null,
            "schemaVersion": SCHEMA_VERSION,
            "updatedAt": Value::Null,
        }))
        .into_response());
    };
    let revision = envelope.revision.clone().unwrap_or_default();
    let etag = etag_for(&revision, &session);
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .trim();
    if if_none_match == etag || if_none_match == format!("W/{etag}") {
        return Ok(not_modified(&etag));
    }
    let payload = json!({
        "state": envelope.state,
        "revision": envelope.revision,
        "schemaVersion": envelope.schema_version,
        "updatedAt": if envelope.updated_at.is_empty() {
            Value::Null
        } else {
            json!(envelope.updated_at)
        },
    });
    Ok(json_with_headers(
        StatusCode::OK,
        payload,
        &[
            ("ETag", etag),
            ("Cache-Control", "no-cache, private".to_string()),
            ("Vary", "Cookie".to_string()),
        ],
    ))
}

/// Interpreta `If-Match`: devolve a revisão esperada, `Some("*")` quando o
/// cliente pede "qualquer revisão vigente", ou erro 400 se malformado.
fn parse_if_match(headers: &HeaderMap) -> Result<Option<String>, ApiError> {
    let Some(raw) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let raw = raw
        .to_str()
        .map_err(|_| ApiError::bad_request("Cabeçalho If-Match inválido."))?;
    let value = raw.trim();
    let value = value.strip_prefix("W/").unwrap_or(value).trim();
    if value == "*" {
        return Ok(Some("*".to_string()));
    }
    let value = value.trim_matches('"');
    if value.is_empty() {
        return Err(ApiError::bad_request("Cabeçalho If-Match inválido."));
    }
    Ok(Some(value.to_string()))
}

async fn post_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    let (_, session) = require_mutation_session(&state, &headers)?;

    let bytes = read_body_limited(request, state.inner.config.max_state_bytes).await?;
    let body: Value = parse_json_body(&bytes, "JSON inválido.")?;
    let next_state = body
        .get("state")
        .cloned()
        .ok_or_else(|| ApiError::bad_request("Estado da aplicação inválido."))?;
    if !next_state.is_object() {
        return Err(ApiError::bad_request("Estado da aplicação inválido."));
    }
    state
        .inner
        .validator
        .validate(&next_state)
        .map_err(|error| match error {
            crate::ports::StateValidationError::FutureSchema { found_version } => {
                ApiError::unprocessable(format!(
                    "Estes dados foram criados por uma versão mais nova do ATRIUM \
                     (schema {found_version} > {SCHEMA_VERSION}). Atualize o ATRIUM."
                ))
                .with_code("FUTURE_SCHEMA")
            }
            crate::ports::StateValidationError::Invalid(message) => ApiError::bad_request(message),
        })?;

    let body_expected = match body
        .get("expectedRevision")
        .or_else(|| body.get("revision"))
    {
        Some(Value::Null) | None => None,
        Some(Value::String(text)) => Some(text.clone()),
        Some(_) => {
            return Err(ApiError::bad_request(
                "Revisão inválida. Envie expectedRevision como texto.",
            ))
        }
    };
    let header_raw = parse_if_match(&headers)?;
    let current_envelope = state.inner.states.load()?;
    let current_revision = current_envelope
        .as_ref()
        .and_then(|env| env.revision.clone());
    let header_constraint = match header_raw {
        None => None,
        Some(token) if token == "*" => match current_revision.clone() {
            Some(revision) => Some(revision),
            None => return Err(revision_conflict(None)),
        },
        Some(token) => {
            let matches_etag = current_revision
                .as_deref()
                .map(|revision| etag_for(revision, &session))
                .is_some_and(|etag| etag.trim_matches('"') == token);
            if matches_etag {
                current_revision.clone()
            } else {
                Some(token)
            }
        }
    };
    let expected = match (header_constraint, body_expected) {
        (Some(header), Some(body)) if header != body => {
            return Err(revision_conflict(current_revision));
        }
        (Some(header), _) => Some(header),
        (None, Some(body)) => Some(body),
        (None, None) => None,
    };

    let saved = state.inner.states.save(expected.as_deref(), next_state)?;
    let revision = saved.revision.clone().unwrap_or_default();
    let etag = etag_for(&revision, &session);
    Ok(json_with_headers(
        StatusCode::OK,
        json!({
            "ok": true,
            "revision": saved.revision,
            "schemaVersion": saved.schema_version,
            "updatedAt": saved.updated_at,
        }),
        &[("ETag", etag)],
    ))
}

async fn api_metadata(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    require_session(&state, &headers)?;
    Ok(Json(json!({
        "product": "ATRIUM",
        "applicationVersion": state.inner.config.version,
        "contractVersion": API_CONTRACT_VERSION,
        "stability": API_STABILITY,
        "routeVersioning": "unversioned-internal",
        "publicApi": false,
        "supportedVersionPrefixes": [],
    })))
}

// ---------------------------------------------------------------------------
// Estáticos e rotas desconhecidas
// ---------------------------------------------------------------------------

fn is_versioned_api_path(path: &str) -> bool {
    let mut segments = path.trim_matches('/').split('/');
    if segments.next() != Some("api") {
        return false;
    }
    match segments.next() {
        Some(segment) => {
            let bytes = segment.as_bytes();
            bytes.len() > 1
                && (bytes[0] == b'v' || bytes[0] == b'V')
                && bytes[1..].iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

async fn static_or_unknown_api(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: Request,
) -> Result<Response, ApiError> {
    let raw_path = request.uri().path().to_string();
    let method = request.method().clone();
    let decoded_path = decode_static_path(&raw_path).unwrap_or_else(|_| raw_path.clone());
    let api_like = raw_path == "/api"
        || raw_path.starts_with("/api/")
        || decoded_path == "/api"
        || decoded_path.starts_with("/api/");
    if api_like {
        if is_versioned_api_path(&decoded_path) {
            // Falha fechada, como na spec de evolução da API do Senda.
            require_session(&state, &headers)?;
            return Err(ApiError::not_found("Versão de API não suportada.")
                .with_code("UNSUPPORTED_API_VERSION"));
        }
        return Err(ApiError::not_found("Rota não encontrada.").with_code("NOT_FOUND"));
    }
    if method != Method::GET && method != Method::HEAD {
        return Err(ApiError::new(
            StatusCode::METHOD_NOT_ALLOWED,
            "Método não permitido para este endereço.",
        ));
    }
    match resolve_static_file(&state.inner.config.static_dir, &raw_path) {
        StaticResolution::InvalidPath => Err(ApiError::bad_request("Caminho inválido.")),
        StaticResolution::NotFound => Err(ApiError::not_found("Arquivo não encontrado.")),
        StaticResolution::File(file) => {
            let mime = mime_type_for(&file);
            let is_head = method == Method::HEAD;
            let (body, length) = if is_head {
                let length = tokio::fs::metadata(&file)
                    .await
                    .map(|info| info.len())
                    .unwrap_or(0);
                (Body::empty(), length)
            } else {
                match tokio::fs::read(&file).await {
                    Ok(bytes) => {
                        let length = bytes.len() as u64;
                        (Body::from(bytes), length)
                    }
                    Err(_) => return Err(ApiError::not_found("Arquivo não encontrado.")),
                }
            };
            let mut response = Response::new(body);
            *response.status_mut() = StatusCode::OK;
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-store, private"),
            );
            if let Ok(value) = HeaderValue::from_str(&length.to_string()) {
                response.headers_mut().insert(header::CONTENT_LENGTH, value);
            }
            Ok(response)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caminhos_versionados_sao_reconhecidos_sem_distinguir_caixa() {
        assert!(is_versioned_api_path("/api/v1/state"));
        assert!(is_versioned_api_path("/api/V999"));
        assert!(!is_versioned_api_path("/api/version"));
        assert!(!is_versioned_api_path("/api/state"));
        assert!(!is_versioned_api_path("/api/vx/state"));
    }

    #[test]
    fn segmentos_ponto_sao_detectados_inclusive_codificados() {
        assert!(has_dot_path_segment("/api/../state"));
        assert!(has_dot_path_segment("/api/%2e%2e/state"));
        assert!(has_dot_path_segment("/api/%252e%252e/state"));
        assert!(!has_dot_path_segment("/api/state"));
        assert!(!has_dot_path_segment("/api/system/api-metadata"));
    }
}
