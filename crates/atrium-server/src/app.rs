//! Roteador HTTP, handlers e inicialização do servidor com os crates reais.
//!
//! Rotas desta integração (contratos equivalentes ao Senda):
//! `GET /api/health`, `GET /api/version`, `GET /api/auth/status`,
//! `POST /api/auth/setup|setup/verify|login|logout`,
//! `POST /api/auth/trusted-device/revoke`, `GET|POST /api/state`,
//! `GET /api/system/api-metadata` (autenticado) e estáticos com allowlist.
//! O estado usa `atrium-storage` + `atrium-core`; a autenticação usa
//! `atrium-security` + `security.json`; o lock de instância é adquirido em
//! `serve` antes de abrir o socket. As demais famílias do Senda (judicial,
//! e-mail, cálculos, documentos, credenciais, backups HTTP, …) permanecem como
//! lacunas documentadas no relatório de entrega.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Instant;

use axum::body::{to_bytes, Body, Bytes};
use axum::extract::{ConnectInfo, Path as AxumPath, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use thiserror::Error;

use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, AccessMode, PrincipalContext,
    PrincipalRole, ProjectionError, WriteMergePolicy,
};
use atrium_security::{
    clear_trusted_device_cookie_header, etag_matches, principal_tag, state_etag,
    trusted_device_cookie_header, SecretString, SecurityError, TRUSTED_DEVICE_COOKIE_NAME,
};
use atrium_storage::{StorageLimits, WorkspaceLock, MAX_BACKUP_RESTORE_BYTES};

use crate::config::{ConfigError, ServerConfig};
use crate::error::ApiError;
use crate::http_limits::{serve_with_limits, BodyReadTimeout, HttpLimits, BODY_READ_TIMEOUT};
use crate::judicial_diagnose::{
    run_collector_diagnose, CollectorRuntime, DiagnoseRequest, DIAGNOSE_BODY_LIMIT,
};
use crate::judicial_vault::{
    inspect_qr_payload, resolve_qr_account_index, JudicialVaultService, UpsertCredentialInput,
    VaultError, CREDENTIALS_BODY_LIMIT, DEFAULT_AUDIT_LIMIT, INSPECT_QR_BODY_LIMIT,
    MAX_AUDIT_LIMIT, MAX_ENVELOPE_BYTES,
};
use crate::ports::{
    AcceptInviteDtoInput, AuthContext, AuthError, AuthService, ChangeUserRoleDtoInput, Clock,
    CreateInviteDtoInput, LoginInput, LoginOutcome, MfaDisableInput, MfaRotateAction,
    MfaRotateInput, MfaRotateOutcome, MfaVerifyInput, PasswordChangeDtoInput,
    PasswordForgotDtoInput, PasswordResetDtoInput, RotatedSession, SessionInfo, SetupBeginOutcome,
    SetupInput, SetupVerifyInput, StateRepository, StateRepositoryError, StateValidator,
    StepUpIssueInput, StoreHealthInfo, SystemClock, SCHEMA_VERSION,
};
use crate::security_adapter::SecurityAuthService;
use crate::static_files::{
    decode_static_path, is_compressible_mime, resolve_static_file, StaticFileCache,
    StaticResolution, GZIP_MIN_BYTES,
};
use crate::storage_adapter::StorageStateRepository;
use crate::timefmt::format_iso8601_utc;
use crate::updater_http::UpdateManager;
use crate::validator::CoreStateValidator;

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

/// Nome principal do cookie de sessão emitido pelo servidor (o Senda também
/// aceita o legado abaixo).
pub const SESSION_COOKIE_NAME: &str = "atrium_session";
const LEGACY_SESSION_COOKIE_NAME: &str = "keller_session";
/// Vida máxima do cookie de sessão, em segundos (8 horas, como no Senda).
const SESSION_COOKIE_MAX_AGE: u64 = 8 * 3600;
/// Limite do corpo JSON das rotas de autenticação (64 KiB).
pub(crate) const AUTH_BODY_LIMIT: usize = 64 * 1024;

/// Erro ao montar o roteador com os adaptadores reais padrão.
#[derive(Debug, Error)]
pub enum BuildError {
    /// A autenticação real (`security.json`) não pôde ser aberta.
    #[error(transparent)]
    Auth(#[from] AuthError),
    /// Configuração inválida (chave de workspace ausente/inválida etc.).
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// O armazenamento real não pôde ser preparado/inicializado.
    #[error("não foi possível preparar o armazenamento real: {0}")]
    Storage(String),
}

impl From<atrium_storage::StorageError> for BuildError {
    fn from(error: atrium_storage::StorageError) -> Self {
        BuildError::Storage(error.to_string())
    }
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
    /// Outra instância viva mantém o lock do diretório de dados.
    #[error(
        "ATRIUM já está em execução neste diretório de dados (PID {holder_pid}). \
         Encerrando para evitar perda de dados."
    )]
    InstanceLocked {
        /// PID do processo que segura o lock.
        holder_pid: i64,
    },
    /// Falha de lock não atribuível a outro PID vivo.
    #[error("não foi possível adquirir a trava de instância: {0}")]
    InstanceLock(String),
}

impl ServeError {
    /// `true` quando a porta já está em uso (o Senda sai com código `98` nesse caso).
    pub fn is_addr_in_use(&self) -> bool {
        matches!(self, ServeError::Io(error) if error.kind() == io::ErrorKind::AddrInUse)
    }

    /// PID que mantém o lock, quando houver (para o log `[ATRIUM_INSTANCE_LOCKED]`).
    pub fn locked_holder_pid(&self) -> Option<i64> {
        match self {
            ServeError::InstanceLocked { holder_pid } => Some(*holder_pid),
            _ => None,
        }
    }
}

pub(crate) struct AppInner {
    pub(crate) config: ServerConfig,
    pub(crate) states: Arc<dyn StateRepository>,
    pub(crate) auth: Arc<dyn AuthService>,
    validator: Arc<dyn StateValidator>,
    pub(crate) clock: Arc<dyn Clock>,
    vault: Option<Arc<JudicialVaultService>>,
    pub(crate) collector_runtime: Arc<CollectorRuntime>,
    pub(crate) updater: Arc<UpdateManager>,
    static_cache: Arc<StaticFileCache>,
    claim_lock: std::sync::Mutex<()>,
    started_at: Instant,
}

/// Estado compartilhado das rotas (clonável, barato).
#[derive(Clone)]
pub struct AppState {
    pub(crate) inner: Arc<AppInner>,
}

impl AppState {
    pub(crate) fn job_claim_lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, ()>, std::sync::PoisonError<std::sync::MutexGuard<'_, ()>>>
    {
        self.inner.claim_lock.lock()
    }
}

/// Monta o roteador com os adaptadores reais: `atrium-storage` para estado,
/// `atrium-security` para autenticação e `atrium-core` para validação.
///
/// Exige a chave de workspace (`ATRIUM_ENCRYPTION_KEY`/`AUTH_ENCRYPTION_KEY` ou
/// `ServerConfig::with_encryption_key`). O store executa `init()` no boot; a
/// falha de schema futuro/recuperação é refletida em `/api/health` e
/// `/api/state`, não impede o servidor de subir.
pub fn build_router(config: ServerConfig) -> Result<Router, BuildError> {
    let updater = Arc::new(UpdateManager::from_config(&config));
    build_router_with_updater(config, updater)
}

fn build_router_with_updater(
    config: ServerConfig,
    updater: Arc<UpdateManager>,
) -> Result<Router, BuildError> {
    let storage_key = config.encryption_key()?;
    let auth_key = config.encryption_key()?;
    let vault_key = config.encryption_key()?;
    let limits = StorageLimits {
        max_state_bytes: config.max_state_bytes.max(1),
        max_backup_bytes: MAX_BACKUP_RESTORE_BYTES,
    };
    let repository = StorageStateRepository::new(
        &config.data_dir,
        storage_key,
        config.version.clone(),
        limits,
    )?;
    repository.init()?;
    let session_secret = match config.session_secret_bytes() {
        Some(bytes) => bytes.to_vec(),
        None => {
            if !cfg!(test) && !config.environment.eq_ignore_ascii_case("test") {
                eprintln!(
                    "[atrium-server] AVISO: ATRIUM_SESSION_SECRET ausente; segredo efêmero em memória será usado e desafios pendentes (setup, convites, resets de senha e MFA) serão invalidados ao reiniciar."
                );
            }
            atrium_security::random_bytes(48)
        }
    };
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let auth = SecurityAuthService::new(&config.data_dir, auth_key, session_secret, clock.clone())?;
    let max_vault_bytes = config
        .max_state_bytes
        .clamp(CREDENTIALS_BODY_LIMIT, MAX_ENVELOPE_BYTES);
    let vault = Arc::new(
        JudicialVaultService::new(&config.data_dir, vault_key, clock.clone())
            .with_max_envelope_bytes(max_vault_bytes),
    );
    let collector_runtime = Arc::new(CollectorRuntime::from_env());
    Ok(build_router_with_ports_and_judicial_and_updater(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
        Some(vault),
        collector_runtime,
        updater,
    ))
}

/// Monta o roteador com portas explícitas — ponto de injeção para testes e
/// para o `atrium-qa`.
pub fn build_router_with_ports(
    config: ServerConfig,
    states: Arc<dyn StateRepository>,
    auth: Arc<dyn AuthService>,
    validator: Arc<dyn StateValidator>,
    clock: Arc<dyn Clock>,
) -> Router {
    let max_vault_bytes = config
        .max_state_bytes
        .clamp(CREDENTIALS_BODY_LIMIT, MAX_ENVELOPE_BYTES);
    let vault = config.encryption_key().ok().map(|key| {
        Arc::new(
            JudicialVaultService::new(&config.data_dir, key, clock.clone())
                .with_max_envelope_bytes(max_vault_bytes),
        )
    });
    let collector_runtime = Arc::new(CollectorRuntime::from_env());
    build_router_with_ports_and_judicial(
        config,
        states,
        auth,
        validator,
        clock,
        vault,
        collector_runtime,
    )
}

/// Monta o roteador com portas explícitas, cofre judicial e runtime de
/// coletores injetáveis (permite testes locais em `127.0.0.1` sem rede externa).
pub fn build_router_with_ports_and_judicial(
    config: ServerConfig,
    states: Arc<dyn StateRepository>,
    auth: Arc<dyn AuthService>,
    validator: Arc<dyn StateValidator>,
    clock: Arc<dyn Clock>,
    vault: Option<Arc<JudicialVaultService>>,
    collector_runtime: Arc<CollectorRuntime>,
) -> Router {
    let updater = Arc::new(UpdateManager::from_config(&config));
    build_router_with_ports_and_judicial_and_updater(
        config,
        states,
        auth,
        validator,
        clock,
        vault,
        collector_runtime,
        updater,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_router_with_ports_and_judicial_and_updater(
    config: ServerConfig,
    states: Arc<dyn StateRepository>,
    auth: Arc<dyn AuthService>,
    validator: Arc<dyn StateValidator>,
    clock: Arc<dyn Clock>,
    vault: Option<Arc<JudicialVaultService>>,
    collector_runtime: Arc<CollectorRuntime>,
    updater: Arc<UpdateManager>,
) -> Router {
    let app_state = AppState {
        inner: Arc::new(AppInner {
            config,
            states,
            auth,
            validator,
            clock,
            vault,
            collector_runtime,
            updater,
            static_cache: Arc::new(StaticFileCache::new()),
            claim_lock: std::sync::Mutex::new(()),
            started_at: Instant::now(),
        }),
    };
    Router::new()
        .route("/api/health", get(health).head(health))
        .route("/api/version", get(version).head(version))
        .route("/api/auth/status", get(auth_status))
        .route("/api/auth/setup", post(auth_setup))
        .route("/api/auth/setup/verify", post(auth_setup_verify))
        .route("/api/auth/login", post(auth_login))
        .route("/api/auth/logout", post(auth_logout))
        .route(
            "/api/auth/trusted-device/revoke",
            post(auth_trusted_device_revoke),
        )
        .route("/api/auth/trusted-devices", get(auth_trusted_devices_list))
        .route(
            "/api/auth/trusted-devices/revoke-all",
            post(auth_trusted_devices_revoke_all),
        )
        .route(
            "/api/auth/trusted-devices/{id}",
            delete(auth_trusted_devices_revoke_one),
        )
        .route("/api/auth/mfa/enroll", post(auth_mfa_enroll))
        .route("/api/auth/mfa/verify", post(auth_mfa_verify))
        .route("/api/auth/mfa/disable", post(auth_mfa_disable))
        .route("/api/auth/mfa/rotate", post(auth_mfa_rotate))
        .route("/api/auth/step-up", post(auth_step_up))
        .route("/api/auth/password/change", post(auth_password_change))
        .route("/api/auth/password/forgot", post(auth_password_forgot))
        .route("/api/auth/password/reset", post(auth_password_reset))
        .route("/api/auth/invite/accept", post(auth_invite_accept))
        .route("/api/admin/users", get(admin_list_users))
        .route(
            "/api/admin/invites",
            get(admin_list_invites).post(admin_create_invite),
        )
        .route("/api/admin/invites/{id}", delete(admin_delete_invite))
        .route(
            "/api/admin/users/{id}/status",
            post(admin_change_user_status),
        )
        .route("/api/admin/users/{id}/role", post(admin_change_user_role))
        .route(
            "/api/admin/ownership/transfer",
            post(admin_transfer_ownership),
        )
        .route("/api/state", get(get_state).post(post_state))
        .route("/api/system/api-metadata", get(api_metadata))
        .route(
            "/api/system/backups",
            get(crate::ops_http::list_system_backups).post(crate::ops_http::create_system_backup),
        )
        .route(
            "/api/system/backups/restore",
            post(crate::ops_http::restore_system_backup),
        )
        .route(
            "/api/system/updates",
            get(crate::updater_http::get_system_updates),
        )
        .route(
            "/api/system/updates/check",
            post(crate::updater_http::check_system_updates),
        )
        .route(
            "/api/system/updates/apply",
            post(crate::updater_http::apply_system_update),
        )
        .route(
            "/api/system/updates/rollback",
            post(crate::updater_http::rollback_system_update),
        )
        .route(
            "/api/system/updates/settings",
            post(crate::updater_http::save_system_update_settings),
        )
        .route(
            "/api/calculations/cnis/import",
            post(crate::calculations_http::import_cnis),
        )
        .route(
            "/api/calculations/run",
            post(crate::calculations_http::run_calculation_handler),
        )
        .route(
            "/api/calculations/memorial",
            post(crate::calculations_http::memorial_handler),
        )
        .route("/api/search", get(crate::ops_http::global_search))
        .route(
            "/api/communications",
            get(crate::ops_http::list_communications),
        )
        .route(
            "/api/documents",
            get(crate::ops_http::list_documents).post(crate::ops_http::upload_document),
        )
        .route(
            "/api/documents/{id}",
            delete(crate::ops_http::delete_document),
        )
        .route("/api/workspaces", get(crate::ops_http::list_workspaces))
        .route(
            "/api/judicial/credentials",
            get(list_judicial_credentials).post(upsert_judicial_credential),
        )
        .route(
            "/api/judicial/credentials/inspect-qr",
            post(inspect_judicial_credential_qr),
        )
        .route(
            "/api/judicial/credentials/audit",
            get(get_judicial_credential_audit),
        )
        .route(
            "/api/judicial/credentials/{id}",
            delete(delete_judicial_credential),
        )
        .route(
            "/api/judicial/credentials/{id}/totp/verify",
            post(verify_judicial_credential_totp),
        )
        .route(
            "/api/judicial/collectors/diagnose",
            post(diagnose_judicial_collector),
        )
        .route(
            "/api/judicial/jobs",
            get(crate::ops_http::list_judicial_jobs).post(crate::ops_http::enqueue_judicial_job),
        )
        .route(
            "/api/judicial/jobs/{id}/run",
            post(crate::ops_http::run_judicial_job),
        )
        .fallback(static_or_unknown_api)
        .method_not_allowed_fallback(method_not_allowed)
        .layer(middleware::from_fn(gzip_compression_middleware))
        .layer(middleware::from_fn(security_headers))
        .with_state(app_state)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut signal) => {
                let _ = signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

/// Cria o diretório de dados, adquire o lock de instância, inicializa o store
/// real e escuta na `bind_addr` configurada até SIGINT/SIGTERM.
pub async fn serve(config: ServerConfig) -> Result<(), ServeError> {
    atrium_storage::atomic::ensure_private_dir_no_symlink(&config.data_dir)
        .map_err(|error| ServeError::Io(std::io::Error::other(error.to_string())))?;
    let mut lock = match WorkspaceLock::acquire(&config.data_dir) {
        Ok(lock) => lock,
        Err(SecurityError::InstanceLocked { holder_pid }) => {
            return Err(ServeError::InstanceLocked { holder_pid });
        }
        Err(error) => return Err(ServeError::InstanceLock(error.to_string())),
    };
    let bind_addr = config.bind_addr;
    let version = config.version.clone();
    let updater_for_loop = Arc::new(UpdateManager::from_config(&config));
    let router = match build_router_with_updater(config, Arc::clone(&updater_for_loop)) {
        Ok(router) => router,
        Err(error) => {
            let _ = lock.release();
            return Err(ServeError::Build(error));
        }
    };
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(listener) => listener,
        Err(error) => {
            let _ = lock.release();
            return Err(ServeError::Io(error));
        }
    };
    crate::updater_http::refresh_scripts_of_running_install(&version);
    let auto_update_task = updater_for_loop.spawn_auto_update_loop();
    let local_addr = listener.local_addr().unwrap_or(bind_addr);
    println!("ATRIUM {version} — servidor em http://{local_addr} (schema {SCHEMA_VERSION})");
    let result =
        serve_with_limits(listener, router, HttpLimits::default(), shutdown_signal()).await;
    if let Some(handle) = auto_update_task {
        handle.abort();
    }
    let _ = lock.release();
    result?;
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
        match headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
        {
            None => insert_header(headers, "Cache-Control", "no-store, private"),
            Some(existing)
                if !existing
                    .split(',')
                    .any(|part| part.trim().eq_ignore_ascii_case("no-store")) =>
            {
                let hardened = format!("no-store, {existing}");
                insert_header(headers, "Cache-Control", &hardened);
            }
            Some(_) => {}
        }
    }
    response
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    let Some(raw) = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|value| value.to_str().ok())
    else {
        return false;
    };
    for part in raw.split(',') {
        let mut segments = part.split(';');
        let coding = segments.next().unwrap_or("").trim();
        if !coding.eq_ignore_ascii_case("gzip") {
            continue;
        }
        let mut quality = 1.0_f32;
        for param in segments {
            let trimmed = param.trim();
            if let Some(q_raw) = trimmed
                .strip_prefix("q=")
                .or_else(|| trimmed.strip_prefix("Q="))
            {
                if let Ok(parsed) = q_raw.trim().parse::<f32>() {
                    quality = parsed;
                }
            }
        }
        if quality > 0.0 {
            return true;
        }
    }
    false
}

fn append_vary_accept_encoding(headers: &mut HeaderMap) {
    if let Some(existing) = headers
        .get(header::VARY)
        .and_then(|value| value.to_str().ok())
    {
        if existing
            .split(',')
            .any(|item| item.trim().eq_ignore_ascii_case("accept-encoding"))
        {
            return;
        }
        let combined = format!("{existing}, Accept-Encoding");
        if let Ok(value) = HeaderValue::from_str(&combined) {
            headers.insert(header::VARY, value);
        }
    } else {
        headers.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

const GZIP_MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

async fn gzip_compression_middleware(request: Request, next: Next) -> Response {
    let is_head = request.method() == Method::HEAD;
    let client_accepts_gzip = accepts_gzip(request.headers());
    let mut response = next.run(request).await;
    if is_head || response.status() != StatusCode::OK {
        return response;
    }
    if response.headers().contains_key(header::CONTENT_ENCODING) {
        return response;
    }
    let compressible = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(is_compressible_mime);
    if !compressible {
        return response;
    }
    if let Some(content_len) = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
    {
        if !(GZIP_MIN_BYTES..=GZIP_MAX_BODY_BYTES).contains(&content_len) {
            return response;
        }
        if !client_accepts_gzip {
            append_vary_accept_encoding(response.headers_mut());
            return response;
        }
    }
    let (mut parts, body) = response.into_parts();
    let Ok(bytes) = to_bytes(body, GZIP_MAX_BODY_BYTES).await else {
        let mut error_response = Response::new(Body::empty());
        *error_response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        return error_response;
    };
    if bytes.len() < GZIP_MIN_BYTES {
        return Response::from_parts(parts, Body::from(bytes));
    }
    if !client_accepts_gzip {
        append_vary_accept_encoding(&mut parts.headers);
        return Response::from_parts(parts, Body::from(bytes));
    }
    let raw_for_compress = bytes.clone();
    let compressed =
        tokio::task::spawn_blocking(move || atrium_judicial::gzip_compress_fast(&raw_for_compress))
            .await;
    match compressed {
        Ok(Ok(gz)) if gz.len() < bytes.len() => {
            parts
                .headers
                .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            append_vary_accept_encoding(&mut parts.headers);
            if let Ok(length_val) = HeaderValue::from_str(&gz.len().to_string()) {
                parts.headers.insert(header::CONTENT_LENGTH, length_val);
            } else {
                parts.headers.remove(header::CONTENT_LENGTH);
            }
            Response::from_parts(parts, Body::from(gz))
        }
        _ => {
            append_vary_accept_encoding(&mut parts.headers);
            Response::from_parts(parts, Body::from(bytes))
        }
    }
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

fn trusted_token_from(headers: &HeaderMap) -> Option<String> {
    let cookie = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())?;
    for part in cookie.split(';') {
        let part = part.trim();
        if let Some((name, value)) = part.split_once('=') {
            let value = value.trim();
            if name.trim() == TRUSTED_DEVICE_COOKIE_NAME && !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

pub(crate) fn context_from_request(request: &Request) -> AuthContext {
    let headers = request.headers();
    let session_tokens = session_tokens_from(headers);
    let trusted_token = trusted_token_from(headers);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let remote_address = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|connect| normalized_peer_ip(connect.0.ip()).to_string());
    AuthContext {
        session_tokens,
        trusted_token,
        user_agent,
        remote_address,
    }
}

/// Normaliza IPv4-mapeado em IPv6 (`::ffff:a.b.c.d`) para o IPv4 textual.
fn normalized_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    }
}

pub(crate) fn scrub_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    bytes.fill(0);
    std::hint::black_box(&bytes);
}

pub(crate) fn scrub_opt_string(value: &mut Option<String>) {
    if let Some(text) = value.as_mut() {
        scrub_string(text);
    }
    *value = None;
}

async fn resolve_session_async(
    state: &AppState,
    ctx: AuthContext,
) -> Result<Option<(String, SessionInfo)>, ApiError> {
    let auth = state.inner.auth.clone();
    tokio::task::spawn_blocking(move || auth.resolve_with_context(&ctx))
        .await
        .map_err(|_| ApiError::internal())
}

pub(crate) async fn require_session_async(
    state: &AppState,
    ctx: AuthContext,
) -> Result<(String, SessionInfo), ApiError> {
    resolve_session_async(state, ctx)
        .await?
        .ok_or_else(not_authenticated)
}

fn not_authenticated() -> ApiError {
    ApiError::unauthorized("Faça login para acessar a Central.").with_code("NOT_AUTHENTICATED")
}

fn invalid_csrf() -> ApiError {
    ApiError::forbidden("Validação de segurança da sessão ausente ou inválida.")
        .with_code("INVALID_CSRF_TOKEN")
}

pub(crate) async fn require_mutation_session_async(
    state: &AppState,
    ctx: AuthContext,
    csrf: Option<&str>,
) -> Result<(String, SessionInfo), ApiError> {
    let (token, session) = require_session_async(state, ctx).await?;
    if !state.inner.auth.validate_csrf(&session, csrf) {
        return Err(invalid_csrf());
    }
    Ok((token, session))
}

/// Relê a sessão já aceita (somente o token que autenticou) depois de ler um
/// corpo grande, para que suspensão/rebaixamento durante o envio valham antes da escrita.
pub(crate) async fn revalidate_mutation_session_async(
    state: &AppState,
    token: &str,
    ctx: &AuthContext,
    csrf: Option<&str>,
) -> Result<(AuthContext, SessionInfo), ApiError> {
    let scoped = AuthContext {
        session_tokens: vec![token.to_string()],
        ..ctx.clone()
    };
    let (_, session) = require_mutation_session_async(state, scoped.clone(), csrf).await?;
    Ok((scoped, session))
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

fn append_set_cookie(response: &mut Response, value: &str) {
    if let Ok(header_value) = HeaderValue::from_str(value) {
        response
            .headers_mut()
            .append(header::SET_COOKIE, header_value);
    }
}

/// Publica a sessão substituta e apaga cookies que ficaram inválidos: o nome
/// legado (que apontaria para um token revogado) e o dispositivo confiável.
fn append_rotated_session_cookies(response: &mut Response, session: &RotatedSession, secure: bool) {
    append_set_cookie(
        response,
        &session_cookie_value(session.token.expose_secret(), secure),
    );
    append_set_cookie(
        response,
        &clear_cookie_value(LEGACY_SESSION_COOKIE_NAME, secure),
    );
    append_set_cookie(response, &clear_trusted_device_cookie_header(secure));
}

/// Apaga sessão (nomes atual e legado) e dispositivo confiável do navegador.
fn append_cleared_auth_cookies(response: &mut Response, secure: bool) {
    for name in [SESSION_COOKIE_NAME, LEGACY_SESSION_COOKIE_NAME] {
        append_set_cookie(response, &clear_cookie_value(name, secure));
    }
    append_set_cookie(response, &clear_trusted_device_cookie_header(secure));
}

fn login_response(state: &AppState, outcome: &LoginOutcome) -> Response {
    let mut body = serde_json::Map::new();
    body.insert("authenticated".to_string(), json!(true));
    body.insert("csrfToken".to_string(), json!(outcome.csrf_token));
    body.insert(
        "user".to_string(),
        serde_json::to_value(&outcome.user).unwrap_or(Value::Null),
    );
    body.insert("mfaRequired".to_string(), json!(false));
    body.insert("trustedDevice".to_string(), json!(outcome.trusted_device));
    if !outcome.recovery_codes.is_empty() {
        body.insert("recoveryCodes".to_string(), json!(outcome.recovery_codes));
    }
    let mut response = Json(Value::Object(body)).into_response();
    let secure = state.inner.config.secure_cookie;
    append_set_cookie(&mut response, &session_cookie_value(&outcome.token, secure));
    append_set_cookie(
        &mut response,
        &clear_cookie_value(LEGACY_SESSION_COOKIE_NAME, secure),
    );
    if let Some(trusted_token) = &outcome.trusted_token {
        append_set_cookie(
            &mut response,
            &trusted_device_cookie_header(trusted_token, secure),
        );
    } else {
        append_set_cookie(&mut response, &clear_trusted_device_cookie_header(secure));
    }
    response
}

fn setup_challenge_response(
    setup_token: &str,
    manual_secret: &str,
    otpauth_url: &str,
    expires_at_ms: u64,
) -> Response {
    Json(json!({
        "setupToken": setup_token,
        "manualSecret": manual_secret,
        "otpauthUrl": otpauth_url,
        "expiresAt": expires_at_ms,
    }))
    .into_response()
}

/// Constrói o [`PrincipalContext`] usado por [`project_state_for_principal`] e
/// [`merge_projected_write`] a partir da sessão autenticada, em modo estritamente
/// fail-closed para papéis e modos de acesso desconhecidos.
pub fn principal_context_from_session(session: &SessionInfo, now_ms: i64) -> PrincipalContext {
    let raw_office = session.office_role_id.trim();
    let base_role = if !raw_office.is_empty() {
        PrincipalRole::from_role_str(raw_office)
    } else {
        PrincipalRole::from_legacy_strict(&session.user.role)
    };
    let role = if session.user.role.trim().eq_ignore_ascii_case("secretary")
        && base_role != PrincipalRole::Unknown
        && !base_role.is_principal_role()
    {
        PrincipalRole::Secretary
    } else {
        base_role
    };
    let access_mode = match session.access_mode.trim().to_ascii_lowercase().as_str() {
        "shadow" => AccessMode::Shadow,
        "enforced" => AccessMode::Enforced,
        _ => AccessMode::Enforced,
    };
    let mut ctx = PrincipalContext::with_permissions(
        session.user.id.clone(),
        session.user.username.clone(),
        role,
        session.permissions.iter().map(String::as_str),
    )
    .with_teams(session.team_ids.iter().map(String::as_str))
    .with_access_mode(access_mode)
    .with_now_ms(now_ms);
    ctx.display_name = Some(session.user.display_name.clone()).filter(|s| !s.trim().is_empty());
    let workspace_id = session.workspace_id.trim();
    if !workspace_id.is_empty() {
        ctx = ctx.with_workspace(workspace_id.to_string());
    }
    ctx.is_principal = session.is_principal && role.is_principal_role();
    ctx
}

pub(crate) fn now_ms_i64(state: &AppState) -> i64 {
    state.inner.clock.now_unix_ms().min(i64::MAX as u64) as i64
}

/// Converte falhas da projeção/guarda de escrita em respostas HTTP seguras em
/// pt-BR sem expor IDs, CNJs, campos ou nomes de coleções ocultas (zero oráculo).
fn map_projection_error(error: ProjectionError) -> ApiError {
    match error {
        ProjectionError::HiddenRecordCollision { .. } => ApiError::conflict(
            "Não foi possível concluir a gravação devido a um conflito de identificador ou registro.",
        )
        .with_code("RECORD_CONFLICT"),
        ProjectionError::UnauthorizedMutation { .. } => ApiError::forbidden(
            "Você não tem permissão para realizar esta alteração no estado do escritório.",
        )
        .with_code("FORBIDDEN"),
        ProjectionError::InvalidState(_) => ApiError::bad_request(
            "Estado da aplicação inválido ou incompatível com as regras do servidor.",
        )
        .with_code("INVALID_STATE"),
        ProjectionError::OutdatedItems => {
            ApiError::unprocessable(error.to_string()).with_code("RELOAD_REQUIRED")
        }
    }
}

fn etag_for(revision: &str, session: &SessionInfo, principal: &PrincipalContext) -> String {
    let security_tag = principal_tag(
        &session.workspace_id,
        &session.user.username,
        &session.access_mode,
        &session.office_role_id,
        session.is_principal,
        &session.team_ids,
        &session.permissions,
    );
    // `ids`: página aberta antes de todo item ter id lê de novo antes de gravar.
    let combined = format!("{security_tag}|ids|{}", principal.principal_tag());
    state_etag(revision, &combined)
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

/// Compara `If-None-Match` aceitando igualdade forte/fraca, `*` e lista
/// separada por vírgulas (em cima de `atrium_security::etag_matches`).
fn if_none_match_matches(raw: Option<&str>, etag: &str) -> bool {
    let Some(raw) = raw else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed == "*" {
        return true;
    }
    raw.split(',')
        .any(|candidate| etag_matches(Some(candidate.trim()), etag))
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
        HeaderValue::from_static("no-store, private"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Cookie"));
    response
}

/// Lê o corpo inteiro dentro do limite de bytes (`413`) e do prazo (`408`).
/// O prazo é total: enviar aos poucos não o renova.
pub(crate) async fn read_body_limited(request: Request, limit: usize) -> Result<Bytes, ApiError> {
    let timeout = request
        .extensions()
        .get::<BodyReadTimeout>()
        .map_or(BODY_READ_TIMEOUT, |value| value.0);
    match tokio::time::timeout(timeout, to_bytes(request.into_body(), limit)).await {
        Ok(result) => result.map_err(|_| {
            ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "O corpo da requisição excede o limite aceito pelo servidor.",
            )
        }),
        Err(_) => Err(ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "O envio da requisição demorou demais. Verifique a conexão e tente novamente.",
        )
        .with_code("REQUEST_TIMEOUT")
        .with_field("error", json!("REQUEST_TIMEOUT"))),
    }
}

/// Acrescenta o código estável ao `413`, sem encobrir outras falhas de leitura.
pub(crate) fn code_payload_too_large(error: ApiError) -> ApiError {
    if error.status() == StatusCode::PAYLOAD_TOO_LARGE {
        error.with_code("PAYLOAD_TOO_LARGE")
    } else {
        error
    }
}

pub(crate) fn parse_json_body<T: DeserializeOwned>(
    bytes: &[u8],
    invalid_message: &str,
) -> Result<T, ApiError> {
    serde_json::from_slice(bytes).map_err(|_| ApiError::bad_request(invalid_message))
}

pub(crate) fn ensure_json_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let raw = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    let mime = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_json =
        mime == "application/json" || (mime.starts_with("application/") && mime.ends_with("+json"));
    if !is_json {
        return Err(ApiError::unsupported_media_type(
            "Content-Type inválido. Envie application/json.",
        )
        .with_code("UNSUPPORTED_MEDIA_TYPE"));
    }
    Ok(())
}

fn origin_rejected() -> ApiError {
    ApiError::forbidden("Origem da requisição não permitida.").with_code("ORIGIN_NOT_ALLOWED")
}

/// Valida `Origin`/`Sec-Fetch-Site` quando presentes (mesma origem do `Host`)
/// sem exigir cabeçalhos que clientes não-navegador não enviam.
pub(crate) fn ensure_allowed_origin(headers: &HeaderMap) -> Result<(), ApiError> {
    if let Some(site) = headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    {
        if !site.is_empty()
            && !site.eq_ignore_ascii_case("same-origin")
            && !site.eq_ignore_ascii_case("none")
        {
            return Err(origin_rejected());
        }
    }
    let Some(raw_origin) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    let origin = raw_origin
        .to_str()
        .map_err(|_| origin_rejected())?
        .trim()
        .trim_end_matches('/');
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
        return Err(origin_rejected());
    }
    let Some((scheme, authority)) = origin.split_once("://") else {
        return Err(origin_rejected());
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(origin_rejected());
    }
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.chars().any(char::is_whitespace)
    {
        return Err(origin_rejected());
    }
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(origin_rejected)?;
    if !authority.eq_ignore_ascii_case(host) {
        return Err(origin_rejected());
    }
    Ok(())
}

fn validate_setup_bootstrap(
    config: &ServerConfig,
    ctx: &AuthContext,
    provided: Option<&str>,
) -> Result<(), ApiError> {
    let provided = provided.map(str::trim).filter(|value| !value.is_empty());
    match config.setup_bootstrap_token() {
        Some(expected) => match provided {
            Some(token)
                if crate::ports::constant_time_eq(expected.as_bytes(), token.as_bytes()) =>
            {
                Ok(())
            }
            Some(_) => Err(ApiError::forbidden("Token de bootstrap inválido.")
                .with_code("INVALID_BOOTSTRAP_TOKEN")),
            None => Err(ApiError::forbidden(
                "Token de bootstrap obrigatório para configurar esta instalação.",
            )
            .with_code("BOOTSTRAP_TOKEN_REQUIRED")),
        },
        None => {
            if provided.is_some() {
                return Err(ApiError::bad_request(
                    "Token de bootstrap não está configurado neste servidor.",
                )
                .with_code("BOOTSTRAP_TOKEN_UNCONFIGURED"));
            }
            if let Some(remote) = ctx.remote_address.as_deref() {
                let is_loopback = remote
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false);
                if !is_loopback {
                    return Err(ApiError::forbidden(
                        "A configuração inicial só é permitida em endereço local (loopback) \
                         sem token de bootstrap.",
                    )
                    .with_code("SETUP_LOCAL_ONLY"));
                }
            }
            Ok(())
        }
    }
}

fn public_recovery_details(details: Option<&Value>) -> Option<Value> {
    let source = details?.as_object()?;
    let mut output = serde_json::Map::new();
    for key in ["reason", "at", "foundVersion", "expectedVersion", "message"] {
        if let Some(value) = source.get(key).filter(|value| !value.is_null()) {
            output.insert(key.to_string(), value.clone());
        }
    }
    if let Some(Value::String(file)) = source.get("file") {
        let safe = !file.is_empty()
            && !file.contains(['/', '\\'])
            && !file.contains("..")
            && !file.starts_with('.');
        if safe {
            output.insert("file".to_string(), Value::String(file.clone()));
        }
    }
    Some(Value::Object(output))
}

pub(crate) async fn repo_load(
    states: Arc<dyn StateRepository>,
) -> Result<Option<crate::ports::StateEnvelope>, StateRepositoryError> {
    match tokio::task::spawn_blocking(move || states.load()).await {
        Ok(result) => result,
        Err(_) => Err(StateRepositoryError::Io),
    }
}

async fn repo_current_revision(
    states: Arc<dyn StateRepository>,
) -> Result<Option<String>, StateRepositoryError> {
    match tokio::task::spawn_blocking(move || states.current_revision()).await {
        Ok(result) => result,
        Err(_) => Err(StateRepositoryError::Io),
    }
}

/// Grava o estado só se a sessão que autorizou a mesclagem ainda valer.
///
/// Sessão, CSRF e conta são resolvidos de novo na mesma tarefa bloqueante da
/// gravação, imediatamente antes dela. Sessão revogada ou conta suspensa dá
/// `401`; papel, permissões ou equipes diferentes dos usados na mesclagem dão
/// `403`, porque o estado mesclado reflete a autorização antiga.
async fn save_state_revalidated(
    state: &AppState,
    ctx: AuthContext,
    csrf: Option<String>,
    principal: PrincipalContext,
    now_ms: i64,
    expected_revision: Option<String>,
    next_state: Value,
) -> Result<crate::ports::StateEnvelope, ApiError> {
    let auth = state.inner.auth.clone();
    let states = state.inner.states.clone();
    tokio::task::spawn_blocking(move || {
        let session = auth
            .resolve_with_context(&ctx)
            .map(|(_, session)| session)
            .ok_or_else(not_authenticated)?;
        if !auth.validate_csrf(&session, csrf.as_deref()) {
            return Err(invalid_csrf());
        }
        if principal_context_from_session(&session, now_ms) != principal {
            return Err(ApiError::forbidden(
                "Suas permissões mudaram durante o envio. Recarregue a Central antes de salvar.",
            )
            .with_code("SESSION_PERMISSIONS_CHANGED"));
        }
        Ok(states.save(expected_revision.as_deref(), next_state)?)
    })
    .await
    .map_err(|_| ApiError::internal())?
}

async fn repo_health(
    states: Arc<dyn StateRepository>,
) -> Result<StoreHealthInfo, StateRepositoryError> {
    match tokio::task::spawn_blocking(move || states.health()).await {
        Ok(result) => result,
        Err(_) => Err(StateRepositoryError::Io),
    }
}

async fn auth_setup_begin_blocking(
    auth: Arc<dyn AuthService>,
    input: SetupInput,
    ctx: AuthContext,
) -> Result<SetupBeginOutcome, AuthError> {
    match tokio::task::spawn_blocking(move || auth.setup_begin(input, &ctx)).await {
        Ok(result) => result,
        Err(_) => Err(AuthError::Internal),
    }
}

async fn auth_setup_verify_blocking(
    auth: Arc<dyn AuthService>,
    input: SetupVerifyInput,
    ctx: AuthContext,
) -> Result<LoginOutcome, AuthError> {
    match tokio::task::spawn_blocking(move || auth.setup_verify(input, &ctx)).await {
        Ok(result) => result,
        Err(_) => Err(AuthError::Internal),
    }
}

async fn auth_login_blocking(
    auth: Arc<dyn AuthService>,
    input: LoginInput,
    ctx: AuthContext,
) -> Result<LoginOutcome, AuthError> {
    match tokio::task::spawn_blocking(move || auth.login_with_context(input, &ctx)).await {
        Ok(result) => result,
        Err(_) => Err(AuthError::Internal),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn health(State(state): State<AppState>) -> Response {
    health_payload(state, true).await
}

/// `/api/version` mantém o mesmo payload de saúde do Senda, porém sem expor o
/// `bootToken` (contrato desktop reserva o token a `GET /api/health`).
async fn version(State(state): State<AppState>) -> Response {
    health_payload(state, false).await
}

async fn health_payload(state: AppState, include_boot_token: bool) -> Response {
    let health = repo_health(state.inner.states.clone())
        .await
        .unwrap_or_else(|_| StoreHealthInfo {
            store_status: "RECOVERY_REQUIRED".to_string(),
            store_integrity: "degraded".to_string(),
            recovery_details: None,
            last_migration_at: None,
        });
    // Contrato HTTP preservado com a UI/desktop: instalação nova é sucesso
    // operacional com `storeIntegrity: ok` (o store interno ainda reporta
    // `NEW_INSTALL`/`degraded` antes da primeira gravação).
    let store_integrity = if health.store_status == "NEW_INSTALL" {
        "ok"
    } else {
        health.store_integrity.as_str()
    };
    let uptime = state.inner.started_at.elapsed().as_secs();
    let version = state.inner.config.version.clone();
    let mut body = serde_json::Map::new();
    body.insert("ok".to_string(), json!(true));
    body.insert("service".to_string(), json!("atrium-api"));
    body.insert("status".to_string(), json!("ok"));
    body.insert("version".to_string(), json!(version));
    body.insert("appVersion".to_string(), json!(version));
    body.insert(
        "commitSha".to_string(),
        json!(state.inner.config.commit_sha),
    );
    body.insert("gitSha".to_string(), json!(state.inner.config.commit_sha));
    body.insert("schemaVersion".to_string(), json!(SCHEMA_VERSION));
    body.insert("runtimeVersion".to_string(), json!("rust"));
    body.insert("uptime".to_string(), json!(uptime));
    body.insert("uptimeSeconds".to_string(), json!(uptime));
    body.insert("storeIntegrity".to_string(), json!(store_integrity));
    body.insert("storeStatus".to_string(), json!(health.store_status));
    body.insert(
        "environment".to_string(),
        json!(state.inner.config.environment),
    );
    body.insert(
        "timestamp".to_string(),
        json!(format_iso8601_utc(state.inner.clock.now_unix())),
    );
    if include_boot_token {
        if let Some(boot_token) = state.inner.config.boot_token() {
            body.insert("bootToken".to_string(), json!(boot_token));
        }
    }
    Json(Value::Object(body)).into_response()
}

async fn auth_status(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let auth = state.inner.auth.clone();
    let status = tokio::task::spawn_blocking(move || {
        let first = ctx.session_tokens.first().cloned();
        auth.status_with_context(first.as_deref(), &ctx)
    })
    .await
    .map_err(|_| ApiError::internal())?;
    let value = serde_json::to_value(status).map_err(|_| ApiError::internal())?;
    Ok(Json(value))
}

#[derive(Default, Deserialize)]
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
    #[serde(default, alias = "workspaceName", alias = "workspace_name")]
    workspace_name: Option<String>,
    #[serde(default, alias = "bootstrapToken", alias = "bootstrap_token")]
    bootstrap_token: Option<String>,
}

impl std::fmt::Debug for SetupRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupRequest")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("email", &self.email)
            .field("password", &"<redigido>")
            .field(
                "confirm_password",
                &self.confirm_password.as_ref().map(|_| "<redigido>"),
            )
            .field("enable_monitoring", &self.enable_monitoring)
            .field(
                "bootstrap_token",
                &self.bootstrap_token.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

impl Drop for SetupRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.password);
        scrub_opt_string(&mut self.confirm_password);
        scrub_opt_string(&mut self.bootstrap_token);
    }
}

async fn auth_setup(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: SetupRequest = parse_json_body(&bytes, "JSON inválido.")?;
    validate_setup_bootstrap(&state.inner.config, &ctx, body.bootstrap_token.as_deref())?;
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
    let outcome = auth_setup_begin_blocking(
        state.inner.auth.clone(),
        SetupInput {
            username: std::mem::take(&mut body.username),
            display_name: std::mem::take(&mut body.display_name),
            email: std::mem::take(&mut body.email),
            password: std::mem::take(&mut body.password),
            oab: body.oab.take(),
            oab_uf: body.oab_uf.take(),
            enable_monitoring: body.enable_monitoring,
            workspace_name: body.workspace_name.take(),
            bootstrap_token: body.bootstrap_token.take(),
        },
        ctx,
    )
    .await?;
    match outcome {
        SetupBeginOutcome::Session(outcome) => Ok(login_response(&state, &outcome)),
        SetupBeginOutcome::Challenge {
            setup_token,
            manual_secret,
            otpauth_url,
            expires_at_ms,
        } => Ok(setup_challenge_response(
            &setup_token,
            &manual_secret,
            &otpauth_url,
            expires_at_ms,
        )),
    }
}

#[derive(Default, Deserialize)]
struct SetupVerifyRequest {
    #[serde(default, alias = "setupToken", alias = "setup_token")]
    setup_token: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default, alias = "skipMfa", alias = "skip_mfa")]
    skip_mfa: bool,
}

impl std::fmt::Debug for SetupVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetupVerifyRequest")
            .field("setup_token", &"<redigido>")
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field("skip_mfa", &self.skip_mfa)
            .finish()
    }
}

impl Drop for SetupVerifyRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.setup_token);
        scrub_opt_string(&mut self.code);
    }
}

async fn auth_setup_verify(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: SetupVerifyRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let outcome = auth_setup_verify_blocking(
        state.inner.auth.clone(),
        SetupVerifyInput {
            setup_token: std::mem::take(&mut body.setup_token),
            code: body.code.take(),
            skip_mfa: body.skip_mfa,
        },
        ctx,
    )
    .await?;
    Ok(login_response(&state, &outcome))
}

#[derive(Default, Deserialize)]
struct LoginRequest {
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default, alias = "recoveryCode", alias = "recovery_code")]
    recovery_code: Option<String>,
    #[serde(default, alias = "trustBrowser", alias = "trust_browser")]
    trust_browser: bool,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("username", &self.username)
            .field("password", &"<redigido>")
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .field("trust_browser", &self.trust_browser)
            .finish()
    }
}

impl Drop for LoginRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.password);
        scrub_opt_string(&mut self.code);
        scrub_opt_string(&mut self.recovery_code);
    }
}

async fn auth_login(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: LoginRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let outcome = auth_login_blocking(
        state.inner.auth.clone(),
        LoginInput {
            username: std::mem::take(&mut body.username),
            password: std::mem::take(&mut body.password),
            code: body.code.take(),
            recovery_code: body.recovery_code.take(),
            trust_browser: body.trust_browser,
        },
        ctx,
    )
    .await?;
    Ok(login_response(&state, &outcome))
}

async fn read_optional_empty_or_json_body(
    headers: &HeaderMap,
    request: Request,
    max_bytes: usize,
) -> Result<(), ApiError> {
    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, max_bytes).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(headers)?;
        if !bytes.is_empty() {
            let _: Value = parse_json_body(&bytes, "JSON inválido.")?;
        }
    }
    Ok(())
}

async fn auth_logout(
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
    read_optional_empty_or_json_body(&headers, request, AUTH_BODY_LIMIT).await?;
    let auth = state.inner.auth.clone();
    let token_for_task = token.clone();
    let ctx_for_task = ctx.clone();
    tokio::task::spawn_blocking(move || -> Result<(), AuthError> {
        auth.try_logout_with_context(&token_for_task, &ctx_for_task)?;
        for extra in &ctx_for_task.session_tokens {
            if extra != &token_for_task {
                auth.logout(extra);
            }
        }
        Ok(())
    })
    .await
    .map_err(|_| ApiError::internal())??;
    let secure = state.inner.config.secure_cookie;
    let mut response = Json(json!({ "ok": true, "user": session.user.username })).into_response();
    append_cleared_auth_cookies(&mut response, secure);
    Ok(response)
}

async fn auth_trusted_device_revoke(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    read_optional_empty_or_json_body(&headers, request, AUTH_BODY_LIMIT).await?;
    let auth = state.inner.auth.clone();
    let revoked = tokio::task::spawn_blocking(move || auth.try_revoke_trusted_device(&ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    let secure = state.inner.config.secure_cookie;
    let mut response = Json(json!({ "ok": true, "revoked": revoked })).into_response();
    append_set_cookie(&mut response, &clear_trusted_device_cookie_header(secure));
    Ok(response)
}

/// Dispositivos confiáveis da própria conta. Somente leitura.
async fn auth_trusted_devices_list(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let (_, session) = require_session_async(&state, ctx.clone()).await?;
    let auth = state.inner.auth.clone();
    let devices = tokio::task::spawn_blocking(move || {
        auth.list_trusted_devices_for_user(
            &session.workspace_id,
            &session.user.id,
            ctx.trusted_token.as_deref(),
        )
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(no_store_json(StatusCode::OK, json!({ "devices": devices })))
}

async fn auth_trusted_devices_revoke_one(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    read_optional_empty_or_json_body(&headers, request, AUTH_BODY_LIMIT).await?;
    let auth = state.inner.auth.clone();
    let was_current = tokio::task::spawn_blocking(move || {
        auth.revoke_trusted_device_by_id(
            &session.workspace_id,
            &session.user.id,
            &id,
            ctx.trusted_token.as_deref(),
        )
    })
    .await
    .map_err(|_| ApiError::internal())??;
    let mut response = no_store_json(
        StatusCode::OK,
        json!({ "ok": true, "revoked": 1, "currentRevoked": was_current }),
    );
    if was_current {
        append_set_cookie(
            &mut response,
            &clear_trusted_device_cookie_header(state.inner.config.secure_cookie),
        );
    }
    Ok(response)
}

async fn auth_trusted_devices_revoke_all(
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
    read_optional_empty_or_json_body(&headers, request, AUTH_BODY_LIMIT).await?;
    let auth = state.inner.auth.clone();
    let revoked = tokio::task::spawn_blocking(move || {
        auth.revoke_all_trusted_devices_for_user(&session.workspace_id, &session.user.id)
    })
    .await
    .map_err(|_| ApiError::internal())??;
    let mut response = no_store_json(
        StatusCode::OK,
        json!({ "ok": true, "revoked": revoked, "currentRevoked": true }),
    );
    append_set_cookie(
        &mut response,
        &clear_trusted_device_cookie_header(state.inner.config.secure_cookie),
    );
    Ok(response)
}

// ---------------------------------------------------------------------------
// Conta, MFA, step-up, senha, convites, papéis e titularidade
// ---------------------------------------------------------------------------

pub(crate) fn step_up_header_required(headers: &HeaderMap) -> Result<String, ApiError> {
    headers
        .get("x-step-up-token")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .ok_or_else(|| AuthError::StepUpRequired.into())
}

pub(crate) async fn consume_step_up_async(
    state: &AppState,
    session_token: String,
    step_up_token: String,
    scope: &'static str,
    ctx: AuthContext,
) -> Result<(), ApiError> {
    let auth = state.inner.auth.clone();
    tokio::task::spawn_blocking(move || {
        auth.consume_step_up(&session_token, &step_up_token, scope, &ctx)
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(())
}

fn require_admin_users_permission(
    state: &AppState,
    session: &SessionInfo,
    allow_invite_only: bool,
) -> Result<(), ApiError> {
    let auth = state.inner.auth.as_ref();
    let allowed = session.is_principal
        || auth.has_permission(session, "members.manage")
        || (allow_invite_only && auth.has_permission(session, "members.invite"));
    if !allowed {
        return Err(AuthError::Conflict {
            message: atrium_security::SecurityError::RoleEscalation.to_string(),
            code: Some("ROLE_ESCALATION"),
        }
        .into());
    }
    Ok(())
}

fn non_empty_secret(value: Option<String>) -> Option<SecretString> {
    value
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .map(SecretString::new)
}

async fn auth_mfa_enroll(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() {
        let _: Value = parse_json_body(&bytes, "JSON inválido.")?;
    }
    let auth = state.inner.auth.clone();
    let challenge = tokio::task::spawn_blocking(move || auth.mfa_enroll(&token, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "enrollToken": challenge.enroll_token.expose_secret(),
        "manualSecret": challenge.manual_secret.expose_secret(),
        "otpauthUrl": challenge.otpauth_url.expose_secret(),
        "expiresAt": challenge.expires_at_ms,
    })))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MfaVerifyRequest {
    #[serde(default, alias = "enroll_token")]
    enroll_token: String,
    #[serde(default, alias = "totpCode", alias = "totp_code")]
    code: String,
}

impl std::fmt::Debug for MfaVerifyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaVerifyRequest")
            .field("enroll_token", &"<redigido>")
            .field("code", &"<redigido>")
            .finish()
    }
}

impl Drop for MfaVerifyRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.enroll_token);
        scrub_string(&mut self.code);
    }
}

async fn auth_mfa_verify(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: MfaVerifyRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = MfaVerifyInput {
        enroll_token: SecretString::new(std::mem::take(&mut body.enroll_token)),
        code: SecretString::new(std::mem::take(&mut body.code)),
    };
    let auth = state.inner.auth.clone();
    let outcome = tokio::task::spawn_blocking(move || auth.mfa_verify(&token, input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    let codes: Vec<&str> = outcome
        .recovery_codes
        .iter()
        .map(SecretString::expose_secret)
        .collect();
    let secure = state.inner.config.secure_cookie;
    let mut response = Json(json!({
        "ok": true,
        "mfaEnabled": outcome.mfa_enabled,
        "recoveryCodes": codes,
    }))
    .into_response();
    append_set_cookie(&mut response, &clear_trusted_device_cookie_header(secure));
    Ok(response)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MfaDisableRequest {
    #[serde(default)]
    password: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default, alias = "recovery_code")]
    recovery_code: Option<String>,
}

impl std::fmt::Debug for MfaDisableRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaDisableRequest")
            .field("password", &"<redigido>")
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

impl Drop for MfaDisableRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.password);
        scrub_opt_string(&mut self.code);
        scrub_opt_string(&mut self.recovery_code);
    }
}

async fn auth_mfa_disable(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: MfaDisableRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = MfaDisableInput {
        password: SecretString::new(std::mem::take(&mut body.password)),
        code: non_empty_secret(body.code.take()),
        recovery_code: non_empty_secret(body.recovery_code.take()),
    };
    let auth = state.inner.auth.clone();
    let session = tokio::task::spawn_blocking(move || auth.mfa_disable(&token, input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    let mut response = Json(json!({
        "ok": true,
        "mfaEnabled": false,
        "csrfToken": session.csrf_token.expose_secret(),
    }))
    .into_response();
    append_rotated_session_cookies(&mut response, &session, state.inner.config.secure_cookie);
    Ok(response)
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MfaRotateRequest {
    #[serde(default)]
    action: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default, alias = "recovery_code")]
    recovery_code: Option<String>,
    #[serde(default, alias = "enroll_token")]
    enroll_token: Option<String>,
}

impl std::fmt::Debug for MfaRotateRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaRotateRequest")
            .field("action", &self.action)
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .field(
                "enroll_token",
                &self.enroll_token.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

impl Drop for MfaRotateRequest {
    fn drop(&mut self) {
        scrub_opt_string(&mut self.code);
        scrub_opt_string(&mut self.recovery_code);
        scrub_opt_string(&mut self.enroll_token);
    }
}

async fn auth_mfa_rotate(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: MfaRotateRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let (action, step_up_token) = match body.action.trim() {
        "recovery_codes" | "regenerate_recovery_codes" => (
            MfaRotateAction::RecoveryCodes,
            step_up_header_required(&headers)?,
        ),
        "totp" | "rotate" => (MfaRotateAction::Totp, step_up_header_required(&headers)?),
        "confirm" => (MfaRotateAction::Confirm, String::new()),
        _ => {
            return Err(ApiError::bad_request(
                "Ação de rotação inválida. Use recovery_codes, regenerate_recovery_codes, totp, rotate ou confirm.",
            ));
        }
    };
    let input = MfaRotateInput {
        action,
        code: non_empty_secret(body.code.take()),
        recovery_code: non_empty_secret(body.recovery_code.take()),
        enroll_token: non_empty_secret(body.enroll_token.take()),
    };
    let auth = state.inner.auth.clone();
    let outcome =
        tokio::task::spawn_blocking(move || auth.mfa_rotate(&token, &step_up_token, input, &ctx))
            .await
            .map_err(|_| ApiError::internal())??;
    match outcome {
        MfaRotateOutcome::RecoveryCodes(codes) => {
            let list: Vec<&str> = codes.iter().map(SecretString::expose_secret).collect();
            Ok(Json(json!({
                "ok": true,
                "recoveryCodes": list,
            }))
            .into_response())
        }
        MfaRotateOutcome::TotpChallenge(challenge) => Ok(Json(json!({
            "ok": true,
            "enrollToken": challenge.enroll_token.expose_secret(),
            "manualSecret": challenge.manual_secret.expose_secret(),
            "otpauthUrl": challenge.otpauth_url.expose_secret(),
            "expiresAt": challenge.expires_at_ms,
        }))
        .into_response()),
        MfaRotateOutcome::TotpConfirmed(confirmed) => {
            let list: Vec<&str> = confirmed
                .recovery_codes
                .iter()
                .map(SecretString::expose_secret)
                .collect();
            let secure = state.inner.config.secure_cookie;
            let mut response = Json(json!({
                "ok": true,
                "mfaEnabled": confirmed.mfa_enabled,
                "recoveryCodes": list,
            }))
            .into_response();
            append_set_cookie(&mut response, &clear_trusted_device_cookie_header(secure));
            Ok(response)
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StepUpRequest {
    #[serde(default)]
    scope: String,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default, alias = "recovery_code")]
    recovery_code: Option<String>,
}

impl std::fmt::Debug for StepUpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepUpRequest")
            .field("scope", &self.scope)
            .field("password", &self.password.as_ref().map(|_| "<redigido>"))
            .field("code", &self.code.as_ref().map(|_| "<redigido>"))
            .field(
                "recovery_code",
                &self.recovery_code.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

impl Drop for StepUpRequest {
    fn drop(&mut self) {
        scrub_opt_string(&mut self.password);
        scrub_opt_string(&mut self.code);
        scrub_opt_string(&mut self.recovery_code);
    }
}

async fn auth_step_up(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: StepUpRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let password = body
        .password
        .take()
        .filter(|value| !value.is_empty())
        .map(SecretString::new);
    let code = non_empty_secret(body.code.take());
    let recovery_code = non_empty_secret(body.recovery_code.take());
    if password.is_none() && code.is_none() && recovery_code.is_none() {
        return Err(ApiError::bad_request(
            "Informe senha, código TOTP ou código de recuperação para confirmar.",
        )
        .with_code("STEP_UP_FACTOR_REQUIRED"));
    }
    let input = StepUpIssueInput {
        scope: std::mem::take(&mut body.scope),
        password,
        code,
        recovery_code,
    };
    let auth = state.inner.auth.clone();
    let issued = tokio::task::spawn_blocking(move || auth.issue_step_up(&token, input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "stepUpToken": issued.step_up_token.expose_secret(),
        "scope": issued.scope,
        "expiresAt": issued.expires_at_ms,
    })))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordChangeRequest {
    #[serde(default, alias = "current_password")]
    current_password: String,
    #[serde(default, alias = "new_password")]
    new_password: String,
}

impl std::fmt::Debug for PasswordChangeRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordChangeRequest")
            .field("current_password", &"<redigido>")
            .field("new_password", &"<redigido>")
            .finish()
    }
}

impl Drop for PasswordChangeRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.current_password);
        scrub_string(&mut self.new_password);
    }
}

async fn auth_password_change(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let step_up_token = step_up_header_required(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: PasswordChangeRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = PasswordChangeDtoInput {
        current_password: SecretString::new(std::mem::take(&mut body.current_password)),
        new_password: SecretString::new(std::mem::take(&mut body.new_password)),
    };
    consume_step_up_async(
        &state,
        token.clone(),
        step_up_token,
        "account:password",
        ctx.clone(),
    )
    .await?;
    let auth = state.inner.auth.clone();
    let outcome = tokio::task::spawn_blocking(move || auth.change_password(&token, input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    let secure = state.inner.config.secure_cookie;
    let mut response = Json(json!({
        "ok": true,
        "sessionsRevoked": outcome.sessions_revoked,
        "csrfToken": outcome.session.csrf_token.expose_secret(),
    }))
    .into_response();
    append_rotated_session_cookies(&mut response, &outcome.session, secure);
    Ok(response)
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordForgotRequest {
    #[serde(default, alias = "email")]
    identifier: String,
}

async fn auth_password_forgot(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: PasswordForgotRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = PasswordForgotDtoInput {
        identifier: body.identifier,
    };
    let auth = state.inner.auth.clone();
    let message = tokio::task::spawn_blocking(move || auth.forgot_password(input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "ok": true,
        "message": message,
    })))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordResetRequest {
    #[serde(default)]
    token: String,
    #[serde(default, alias = "new_password", alias = "password")]
    new_password: String,
}

impl std::fmt::Debug for PasswordResetRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetRequest")
            .field("token", &"<redigido>")
            .field("new_password", &"<redigido>")
            .finish()
    }
}

impl Drop for PasswordResetRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.token);
        scrub_string(&mut self.new_password);
    }
}

async fn auth_password_reset(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: PasswordResetRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = PasswordResetDtoInput {
        token: SecretString::new(std::mem::take(&mut body.token)),
        new_password: SecretString::new(std::mem::take(&mut body.new_password)),
    };
    let auth = state.inner.auth.clone();
    tokio::task::spawn_blocking(move || auth.reset_password(input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    let mut response = Json(json!({ "ok": true })).into_response();
    append_cleared_auth_cookies(&mut response, state.inner.config.secure_cookie);
    Ok(response)
}

async fn admin_list_users(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let (token, _) = require_session_async(&state, ctx.clone()).await?;
    let auth = state.inner.auth.clone();
    let users = tokio::task::spawn_blocking(move || auth.list_users(&token, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({ "users": users })))
}

async fn admin_list_invites(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let (token, _) = require_session_async(&state, ctx.clone()).await?;
    let auth = state.inner.auth.clone();
    let invites = tokio::task::spawn_blocking(move || auth.list_invites(&token, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({ "invites": invites })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateInviteRequest {
    #[serde(default)]
    email: String,
    #[serde(default)]
    role: String,
    #[serde(default, alias = "office_role_id")]
    office_role_id: Option<String>,
    #[serde(default, alias = "member_kind")]
    member_kind: Option<String>,
    #[serde(default, alias = "permission_overrides")]
    permission_overrides: Vec<String>,
    #[serde(default, alias = "requires_approval")]
    requires_approval: bool,
    #[serde(default, alias = "ttl_ms")]
    ttl_ms: Option<u64>,
}

async fn admin_create_invite(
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
    require_admin_users_permission(&state, &session, true)?;
    let step_up_token = step_up_header_required(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: CreateInviteRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = CreateInviteDtoInput {
        email: body.email,
        role: body.role,
        office_role_id: body.office_role_id,
        member_kind: body.member_kind,
        permission_overrides: body.permission_overrides,
        requires_approval: body.requires_approval,
        ttl_ms: body.ttl_ms,
    };
    consume_step_up_async(
        &state,
        token.clone(),
        step_up_token,
        "admin:users",
        ctx.clone(),
    )
    .await?;
    let auth = state.inner.auth.clone();
    let created = tokio::task::spawn_blocking(move || auth.create_invite(&token, input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "invite": created.invite,
            "inviteToken": created.invite_token.expose_secret(),
        })),
    )
        .into_response())
}

async fn admin_delete_invite(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
    }
    let auth = state.inner.auth.clone();
    tokio::task::spawn_blocking(move || auth.revoke_invite(&token, &id, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({ "ok": true, "revoked": true })))
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InviteAcceptRequest {
    #[serde(default, alias = "invite_token")]
    invite_token: String,
    #[serde(default)]
    username: String,
    #[serde(default, alias = "display_name")]
    display_name: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    email: Option<String>,
}

impl std::fmt::Debug for InviteAcceptRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteAcceptRequest")
            .field("invite_token", &"<redigido>")
            .field("username", &self.username)
            .field("display_name", &self.display_name)
            .field("password", &"<redigido>")
            .field("email", &self.email)
            .finish()
    }
}

impl Drop for InviteAcceptRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.invite_token);
        scrub_string(&mut self.password);
    }
}

async fn auth_invite_accept(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: InviteAcceptRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = AcceptInviteDtoInput {
        invite_token: SecretString::new(std::mem::take(&mut body.invite_token)),
        username: std::mem::take(&mut body.username),
        display_name: std::mem::take(&mut body.display_name),
        password: SecretString::new(std::mem::take(&mut body.password)),
        email: body.email.take(),
    };
    let auth = state.inner.auth.clone();
    let user = tokio::task::spawn_blocking(move || auth.accept_invite(input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "ok": true,
            "user": user,
        })),
    )
        .into_response())
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserStatusRequest {
    #[serde(default)]
    status: String,
}

async fn admin_change_user_status(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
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
    require_admin_users_permission(&state, &session, false)?;
    let step_up_token = step_up_header_required(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: UserStatusRequest = parse_json_body(&bytes, "JSON inválido.")?;
    consume_step_up_async(
        &state,
        token.clone(),
        step_up_token,
        "admin:users",
        ctx.clone(),
    )
    .await?;
    let auth = state.inner.auth.clone();
    let user = tokio::task::spawn_blocking(move || {
        auth.change_user_status(&token, &id, &body.status, &ctx)
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "ok": true,
        "user": user,
    })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UserRoleRequest {
    #[serde(default)]
    role: String,
    #[serde(default, alias = "office_role_id")]
    office_role_id: Option<String>,
    #[serde(default, alias = "member_kind")]
    member_kind: Option<String>,
    #[serde(default, alias = "permission_overrides")]
    permission_overrides: Option<Vec<String>>,
}

async fn admin_change_user_role(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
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
    require_admin_users_permission(&state, &session, false)?;
    let step_up_token = step_up_header_required(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: UserRoleRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let input = ChangeUserRoleDtoInput {
        role: body.role,
        office_role_id: body.office_role_id,
        member_kind: body.member_kind,
        permission_overrides: body.permission_overrides,
    };
    consume_step_up_async(
        &state,
        token.clone(),
        step_up_token,
        "admin:users",
        ctx.clone(),
    )
    .await?;
    let auth = state.inner.auth.clone();
    let user = tokio::task::spawn_blocking(move || auth.change_user_role(&token, &id, input, &ctx))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "ok": true,
        "user": user,
    })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OwnershipTransferRequest {
    #[serde(default, alias = "target_user_id")]
    target_user_id: String,
}

async fn admin_transfer_ownership(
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
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let step_up_token = step_up_header_required(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: OwnershipTransferRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let auth = state.inner.auth.clone();
    let transferred = tokio::task::spawn_blocking(move || {
        auth.transfer_ownership(&token, &step_up_token, &body.target_user_id, &ctx)
    })
    .await
    .map_err(|_| ApiError::internal())??;
    let secure = state.inner.config.secure_cookie;
    let mut response = Json(json!({
        "ok": true,
        "previousOwnerId": transferred.previous_owner_id,
        "newOwnerId": transferred.new_owner_id,
    }))
    .into_response();
    append_set_cookie(&mut response, &clear_trusted_device_cookie_header(secure));
    Ok(response)
}

async fn get_state(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    let (_, session) = require_session_async(&state, ctx).await?;
    let health = repo_health(state.inner.states.clone()).await?;
    if health.is_blocked() {
        let public_details = public_recovery_details(health.recovery_details.as_ref());
        let message = if health.store_status == "FUTURE_SCHEMA_ERROR" {
            public_details
                .as_ref()
                .and_then(|details| details.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("Versão de dados incompatível.")
                .to_string()
        } else {
            "O ATRIUM encontrou um problema ao abrir os dados existentes. Nenhum dado foi sobrescrito."
                .to_string()
        };
        return Ok(Json(json!({
            "stateStatus": health.store_status,
            "state": Value::Null,
            "revision": Value::Null,
            "schemaVersion": SCHEMA_VERSION,
            "updatedAt": Value::Null,
            "recoveryDetails": public_details,
            "message": message,
        }))
        .into_response());
    }
    let principal = principal_context_from_session(&session, now_ms_i64(&state));
    let if_none_match = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok());
    if if_none_match.is_some() {
        let Some(revision) = repo_current_revision(state.inner.states.clone()).await? else {
            return Ok(Json(json!({
                "stateStatus": "NEW_INSTALL",
                "state": Value::Null,
                "revision": Value::Null,
                "schemaVersion": SCHEMA_VERSION,
                "updatedAt": Value::Null,
            }))
            .into_response());
        };
        let etag = etag_for(&revision, &session, &principal);
        if if_none_match_matches(if_none_match, &etag) {
            return Ok(not_modified(&etag));
        }
    }
    let envelope = repo_load(state.inner.states.clone()).await?;
    let Some(envelope) = envelope else {
        return Ok(Json(json!({
            "stateStatus": "NEW_INSTALL",
            "state": Value::Null,
            "revision": Value::Null,
            "schemaVersion": SCHEMA_VERSION,
            "updatedAt": Value::Null,
        }))
        .into_response());
    };
    let revision = envelope.revision.clone().unwrap_or_default();
    let etag = etag_for(&revision, &session, &principal);
    if if_none_match_matches(if_none_match, &etag) {
        return Ok(not_modified(&etag));
    }
    let state_value = match envelope.state {
        Some(raw) => {
            let projected =
                tokio::task::spawn_blocking(move || project_state_for_principal(&raw, &principal))
                    .await
                    .map_err(|_| ApiError::internal())?
                    .map_err(map_projection_error)?;
            Some(projected.state)
        }
        None => None,
    };
    let payload = json!({
        "stateStatus": "READY",
        "state": state_value,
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
            ("Cache-Control", "no-store, private".to_string()),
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

async fn post_state(State(state): State<AppState>, request: Request) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (token, _) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;

    let bytes = read_body_limited(request, state.inner.config.max_state_bytes).await?;
    // O envio pode demorar: a autorização vale a partir daqui, com o papel atual.
    // Só o token já aceito conta, para outro cookie do navegador não assumir.
    let ctx = AuthContext {
        session_tokens: vec![token],
        ..ctx
    };
    let (_, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    let validator = state.inner.validator.clone();
    let (next_state, body_expected) =
        tokio::task::spawn_blocking(move || -> Result<(Value, Option<String>), ApiError> {
            let mut body: Value = parse_json_body(&bytes, "JSON inválido.")?;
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
            let next_state = body
                .as_object_mut()
                .and_then(|map| map.remove("state"))
                .ok_or_else(|| ApiError::bad_request("Estado da aplicação inválido."))?;
            if !next_state.is_object() {
                return Err(ApiError::bad_request("Estado da aplicação inválido."));
            }
            validator
                .validate(&next_state)
                .map_err(|error| match error {
                    crate::ports::StateValidationError::FutureSchema { found_version } => {
                        ApiError::unprocessable(format!(
                            "Estes dados foram criados por uma versão mais nova do ATRIUM \
                         (schema {found_version} > {SCHEMA_VERSION}). Atualize o ATRIUM."
                        ))
                        .with_code("FUTURE_SCHEMA")
                    }
                    crate::ports::StateValidationError::Invalid(message) => {
                        ApiError::bad_request(message)
                    }
                })?;
            Ok((next_state, body_expected))
        })
        .await
        .map_err(|_| ApiError::internal())??;
    let authorized_at_ms = now_ms_i64(&state);
    let principal = principal_context_from_session(&session, authorized_at_ms);
    let header_raw = parse_if_match(&headers)?;
    let health = repo_health(state.inner.states.clone()).await?;
    if health.is_blocked() {
        return Err(if health.is_future_schema() {
            let found_version = health
                .recovery_details
                .as_ref()
                .and_then(|details| details.get("foundVersion"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(SCHEMA_VERSION) + 1);
            StateRepositoryError::FutureSchema {
                found_version,
                current_version: SCHEMA_VERSION,
            }
            .into()
        } else {
            StateRepositoryError::RecoveryRequired.into()
        });
    }
    let current_envelope = repo_load(state.inner.states.clone()).await?;
    let current_revision = current_envelope
        .as_ref()
        .and_then(|envelope| envelope.revision.clone());
    let header_constraint = match header_raw {
        None => None,
        Some(token) if token == "*" => match current_revision.clone() {
            Some(revision) => Some(revision),
            None => return Err(revision_conflict(None)),
        },
        Some(token) => {
            let matches_etag = current_revision
                .as_deref()
                .map(|revision| etag_for(revision, &session, &principal))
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

    // Verifica conflito otimista antes da mesclagem projetada para evitar
    // expor erro de projeção sobre uma revisão desatualizada.
    if current_revision != expected {
        return Err(revision_conflict(current_revision));
    }

    let previous_process_ids: std::collections::HashSet<String> = current_envelope
        .as_ref()
        .and_then(|envelope| envelope.state.as_ref())
        .and_then(|s| s.get("processes"))
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(atrium_core::item_ids::item_key)
                .collect()
        })
        .unwrap_or_default();

    let mut removed_private_ids = std::collections::HashSet::new();
    let state_to_save = match current_envelope.and_then(|envelope| envelope.state) {
        Some(persisted_state) => {
            let merge_principal = principal.clone();
            let write_policy = WriteMergePolicy {
                allow_private_creation: true,
                allow_private_term_creation: true,
                ..WriteMergePolicy::default()
            };
            tokio::task::spawn_blocking(move || {
                merge_projected_write(
                    &persisted_state,
                    &next_state,
                    &merge_principal,
                    &write_policy,
                )
            })
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(map_projection_error)
            .map(|result| {
                removed_private_ids.extend(result.removed_private_process_ids);
                result.state
            })?
        }
        None => {
            if principal.is_unknown() || principal.is_secretary_restricted() {
                return Err(ApiError::forbidden(
                    "Você não tem permissão para realizar esta alteração no estado do escritório.",
                )
                .with_code("FORBIDDEN"));
            }
            if principal.can_manage_settings() && principal.can_write_finance() {
                if next_state
                    .as_object()
                    .is_some_and(|map| map.contains_key("contactMergeHistory"))
                {
                    return Err(ApiError::forbidden(
                        "Você não tem permissão para realizar esta alteração no estado do escritório.",
                    )
                    .with_code("FORBIDDEN"));
                }
                let bootstrap_principal = principal.clone();
                let projected = tokio::task::spawn_blocking(move || {
                    project_state_for_principal(&next_state, &bootstrap_principal)
                })
                .await
                .map_err(|_| ApiError::internal())?
                .map_err(map_projection_error)?;
                if projected.stats.total_hidden_or_redacted() > 0 {
                    return Err(ApiError::forbidden(
                        "Você não tem permissão para realizar esta alteração no estado do escritório.",
                    )
                    .with_code("FORBIDDEN"));
                }
                projected.state
            } else {
                let merge_principal = principal.clone();
                let write_policy = WriteMergePolicy {
                    allow_private_creation: true,
                    allow_private_term_creation: true,
                    ..WriteMergePolicy::default()
                };
                tokio::task::spawn_blocking(move || {
                    merge_projected_write(&json!({}), &next_state, &merge_principal, &write_policy)
                })
                .await
                .map_err(|_| ApiError::internal())?
                .map_err(map_projection_error)?
                .state
            }
        }
    };

    let next_process_ids: std::collections::HashSet<String> = state_to_save
        .get("processes")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(atrium_core::item_ids::item_key)
                .collect()
        })
        .unwrap_or_default();
    let removed_process_ids: std::collections::HashSet<String> = previous_process_ids
        .difference(&next_process_ids)
        .cloned()
        .collect();

    // Antes de gravar: arquivo de processo particular não pode aparecer para o
    // escritório nem por um instante. Se a gravação falhar, nada muda para o dono.
    if !removed_private_ids.is_empty() {
        if let Ok(key) = state.inner.config.encryption_key() {
            let data_dir = state.inner.config.data_dir.clone();
            let workspace_id = session_workspace(&session);
            let owner = principal.identity().to_string();
            tokio::task::spawn_blocking(move || {
                atrium_storage::DocumentsStore::for_workspace(&data_dir, &workspace_id, key)?
                    .restrict_process_documents(&removed_private_ids, &owner, authorized_at_ms)
            })
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(|_| ApiError::internal())?;
        }
    }
    let saved = save_state_revalidated(
        &state,
        ctx,
        csrf.map(str::to_string),
        principal.clone(),
        authorized_at_ms,
        expected,
        state_to_save,
    )
    .await?;
    if !removed_process_ids.is_empty() {
        if let Ok(key) = state.inner.config.encryption_key() {
            let data_dir = state.inner.config.data_dir.clone();
            let workspace_id = session_workspace(&session);
            let now_ms = now_ms_i64(&state);
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(store) =
                    atrium_storage::DocumentsStore::for_workspace(&data_dir, &workspace_id, key)
                {
                    if let Err(err) = store.unlink_process_ids(&removed_process_ids, now_ms) {
                        eprintln!(
                            "[aviso] falha ao desvincular documentos de processos removidos: {err}"
                        );
                    }
                }
            })
            .await;
        }
    }
    let revision = saved.revision.clone().unwrap_or_default();
    let etag = etag_for(&revision, &session, &principal);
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
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    require_session_async(&state, ctx).await?;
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
// Cofre judicial e diagnóstico somente leitura de coletores
// ---------------------------------------------------------------------------

fn is_judicial_admin(auth: &dyn AuthService, session: &SessionInfo) -> bool {
    let role = session.user.role.trim().to_ascii_lowercase();
    let office_role = session.office_role_id.trim().to_ascii_lowercase();
    if role == "secretary" || office_role == "secretary" {
        return false;
    }
    session.is_principal
        || role == "master_admin"
        || office_role == "office_principal"
        || auth.has_permission(session, "office.principal")
        || auth.has_permission(session, "office.manage")
        || auth.has_permission(session, "integrations.manage")
}

pub(crate) fn require_judicial_admin(
    state: &AppState,
    session: &SessionInfo,
) -> Result<(), ApiError> {
    if !is_judicial_admin(state.inner.auth.as_ref(), session) {
        return Err(ApiError::forbidden(
            "Esta operação exige permissão administrativa do escritório.",
        )
        .with_code("FORBIDDEN"));
    }
    Ok(())
}

fn require_vault(state: &AppState) -> Result<Arc<JudicialVaultService>, ApiError> {
    state.inner.vault.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Cofre judicial indisponível sem ATRIUM_ENCRYPTION_KEY configurada.",
        )
        .with_code("VAULT_UNAVAILABLE")
    })
}

fn map_vault_error(error: VaultError) -> ApiError {
    match error {
        VaultError::InvalidInput(message) => {
            ApiError::bad_request(message).with_code("INVALID_CREDENTIAL")
        }
        VaultError::InvalidQrPayload(message) => {
            ApiError::bad_request(message).with_code("INVALID_QR_PAYLOAD")
        }
        VaultError::InvalidQrAccountIndex(message) => {
            ApiError::bad_request(message).with_code("INVALID_QR_ACCOUNT_INDEX")
        }
        VaultError::NotFound => ApiError::not_found("Credencial judicial não encontrada.")
            .with_code("CREDENTIAL_NOT_FOUND"),
        VaultError::WorkspaceMismatch => {
            ApiError::forbidden("Cofre de credenciais incompatível com o workspace da sessão.")
                .with_code("WORKSPACE_MISMATCH")
        }
        VaultError::UnsafePath(message) => {
            ApiError::forbidden(message).with_code("VAULT_UNSAFE_PATH")
        }
        VaultError::VaultTooLarge => ApiError::payload_too_large(
            "O cofre de credenciais excedeu o limite seguro de tamanho. Remova credenciais antigas antes de adicionar novas.",
        )
        .with_code("VAULT_TOO_LARGE"),
        VaultError::DecryptionFailed | VaultError::Io => ApiError::internal(),
    }
}

fn no_store_json(status: StatusCode, body: Value) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn parse_zeroized_json_body<T: DeserializeOwned>(
    bytes: Bytes,
    invalid_message: &str,
) -> Result<T, ApiError> {
    let mut raw = Vec::from(bytes);
    let parsed = parse_json_body(&raw, invalid_message);
    raw.fill(0);
    std::hint::black_box(&raw);
    parsed
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpsertCredentialHttpRequest {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    label: String,
    #[serde(default)]
    portal: String,
    #[serde(default, alias = "oabNumber", alias = "oab_number")]
    oab: String,
    #[serde(default, alias = "oab_uf")]
    oab_uf: String,
    #[serde(default, alias = "holder_name")]
    holder_name: Option<String>,
    #[serde(default, alias = "pfx_base64")]
    pfx_base64: Option<String>,
    #[serde(default, alias = "pfx_file_name")]
    pfx_file_name: Option<String>,
    #[serde(
        default,
        alias = "password",
        alias = "certificate_password",
        alias = "pfxPassword"
    )]
    certificate_password: Option<String>,
    #[serde(default, alias = "totp_secret")]
    totp_secret: Option<String>,
    #[serde(
        default,
        alias = "otpauthUri",
        alias = "otpauth_uri",
        alias = "totp_uri"
    )]
    totp_uri: Option<String>,
    #[serde(
        default,
        alias = "qr_payload",
        alias = "totpQrPayload",
        alias = "totp_qr_payload"
    )]
    qr_payload: Option<String>,
    #[serde(default, alias = "totp_code", alias = "verificationCode")]
    totp_code: Option<String>,
    #[serde(default)]
    metadata: Option<atrium_security::CertificateMetadata>,
    #[serde(default, alias = "qr_account_index")]
    qr_account_index: Option<usize>,
}

impl UpsertCredentialHttpRequest {
    fn into_parts(mut self) -> (UpsertCredentialInput, Option<usize>) {
        let input = UpsertCredentialInput {
            id: self.id.take(),
            label: std::mem::take(&mut self.label),
            portal: std::mem::take(&mut self.portal),
            oab: std::mem::take(&mut self.oab),
            oab_uf: std::mem::take(&mut self.oab_uf),
            holder_name: self.holder_name.take(),
            pfx_base64: self.pfx_base64.take(),
            pfx_file_name: self.pfx_file_name.take(),
            certificate_password: self.certificate_password.take(),
            totp_secret: self.totp_secret.take(),
            totp_uri: self.totp_uri.take(),
            qr_payload: self.qr_payload.take(),
            totp_code: self.totp_code.take(),
            metadata: self.metadata.take(),
        };
        let qr_account_index = self.qr_account_index.take();
        (input, qr_account_index)
    }
}

impl std::fmt::Debug for UpsertCredentialHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |value: &Option<String>| {
            value
                .as_deref()
                .filter(|text| !text.trim().is_empty())
                .map(|_| "<redigido>")
        };
        f.debug_struct("UpsertCredentialHttpRequest")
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
            .field("qr_account_index", &self.qr_account_index)
            .finish()
    }
}

impl Drop for UpsertCredentialHttpRequest {
    fn drop(&mut self) {
        scrub_opt_string(&mut self.pfx_base64);
        scrub_opt_string(&mut self.certificate_password);
        scrub_opt_string(&mut self.totp_secret);
        scrub_opt_string(&mut self.totp_uri);
        scrub_opt_string(&mut self.qr_payload);
        scrub_opt_string(&mut self.totp_code);
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InspectQrHttpRequest {
    #[serde(default, alias = "qr_payload")]
    qr_payload: String,
}

impl std::fmt::Debug for InspectQrHttpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InspectQrHttpRequest")
            .field("qr_payload", &"<redigido>")
            .finish()
    }
}

impl Drop for InspectQrHttpRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.qr_payload);
    }
}

fn decode_percent_query_strict(raw: &str) -> Result<String, ApiError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            b'%' => {
                let (Some(&h1), Some(&h2)) = (bytes.get(index + 1), bytes.get(index + 2)) else {
                    return Err(ApiError::bad_request("Parâmetro de consulta inválido.")
                        .with_code("INVALID_AUDIT_QUERY"));
                };
                let hex = |byte: u8| match byte {
                    b'0'..=b'9' => Some(byte - b'0'),
                    b'a'..=b'f' => Some(byte - b'a' + 10),
                    b'A'..=b'F' => Some(byte - b'A' + 10),
                    _ => None,
                };
                let (Some(hi), Some(lo)) = (hex(h1), hex(h2)) else {
                    return Err(ApiError::bad_request("Parâmetro de consulta inválido.")
                        .with_code("INVALID_AUDIT_QUERY"));
                };
                out.push((hi << 4) | lo);
                index += 3;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| {
        ApiError::bad_request("Parâmetro de consulta com codificação UTF-8 inválida.")
            .with_code("INVALID_AUDIT_QUERY")
    })
}

fn validate_audit_filter_value(
    raw: String,
    max_chars: usize,
    label: &str,
) -> Result<Option<String>, ApiError> {
    if raw.chars().any(char::is_control) {
        return Err(ApiError::bad_request(format!(
            "Parâmetro {label} inválido na consulta de auditoria."
        ))
        .with_code("INVALID_AUDIT_QUERY"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.contains(['/', '\\']) || trimmed.contains("..") {
        return Err(ApiError::bad_request(format!(
            "Parâmetro {label} inválido na consulta de auditoria."
        ))
        .with_code("INVALID_AUDIT_QUERY"));
    }
    if trimmed.chars().count() > max_chars {
        return Err(ApiError::bad_request(format!(
            "Parâmetro {label} excede o limite de {max_chars} caracteres."
        ))
        .with_code("INVALID_AUDIT_QUERY"));
    }
    Ok(Some(trimmed.to_string()))
}

fn parse_audit_query_params(
    raw_query: Option<&str>,
) -> Result<(usize, Option<String>, Option<String>), ApiError> {
    let mut limit: Option<usize> = None;
    let mut seen_limit = false;
    let mut credential_id: Option<String> = None;
    let mut seen_credential_id = false;
    let mut action: Option<String> = None;
    let mut seen_action = false;
    if let Some(query) = raw_query {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = decode_percent_query_strict(raw_key)?;
            let value = decode_percent_query_strict(raw_value)?;
            match key.as_str() {
                "limit" => {
                    if seen_limit {
                        return Err(ApiError::bad_request(
                            "Parâmetro limit duplicado na consulta de auditoria.",
                        )
                        .with_code("INVALID_AUDIT_QUERY"));
                    }
                    seen_limit = true;
                    if value.chars().any(char::is_control) {
                        return Err(ApiError::bad_request(
                            "Parâmetro limit inválido; informe um inteiro entre 1 e 200.",
                        )
                        .with_code("INVALID_AUDIT_QUERY"));
                    }
                    let trimmed = value.trim();
                    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(ApiError::bad_request(
                            "Parâmetro limit inválido; informe um inteiro entre 1 e 200.",
                        )
                        .with_code("INVALID_AUDIT_QUERY"));
                    }
                    let parsed = trimmed.parse::<usize>().map_err(|_| {
                        ApiError::bad_request(
                            "Parâmetro limit inválido; informe um inteiro entre 1 e 200.",
                        )
                        .with_code("INVALID_AUDIT_QUERY")
                    })?;
                    if !(1..=MAX_AUDIT_LIMIT).contains(&parsed) {
                        return Err(ApiError::bad_request(
                            "Parâmetro limit fora da faixa permitida (1..=200).",
                        )
                        .with_code("INVALID_AUDIT_QUERY"));
                    }
                    limit = Some(parsed);
                }
                "credentialId" | "credential_id" => {
                    if seen_credential_id {
                        return Err(ApiError::bad_request(
                            "Parâmetro credentialId duplicado na consulta de auditoria.",
                        )
                        .with_code("INVALID_AUDIT_QUERY"));
                    }
                    seen_credential_id = true;
                    credential_id = validate_audit_filter_value(
                        value,
                        atrium_security::MAX_CREDENTIAL_ID_CHARS,
                        "credentialId",
                    )?;
                }
                "action" => {
                    if seen_action {
                        return Err(ApiError::bad_request(
                            "Parâmetro action duplicado na consulta de auditoria.",
                        )
                        .with_code("INVALID_AUDIT_QUERY"));
                    }
                    seen_action = true;
                    action = validate_audit_filter_value(value, 120, "action")?;
                }
                _ => {}
            }
        }
    }
    Ok((limit.unwrap_or(DEFAULT_AUDIT_LIMIT), credential_id, action))
}

pub(crate) fn session_workspace(session: &SessionInfo) -> String {
    let trimmed = session.workspace_id.trim();
    if trimmed.is_empty() {
        atrium_storage::DEFAULT_WORKSPACE_ID.to_string()
    } else {
        trimmed.to_string()
    }
}

async fn list_judicial_credentials(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let (_, session) = require_session_async(&state, ctx).await?;
    require_judicial_admin(&state, &session)?;
    let vault = require_vault(&state)?;
    let workspace_id = session_workspace(&session);
    let credentials = tokio::task::spawn_blocking(move || vault.list(&workspace_id))
        .await
        .map_err(|_| ApiError::internal())?
        .map_err(map_vault_error)?;
    Ok(Json(json!({
        "ok": true,
        "credentials": credentials,
    })))
}

async fn upsert_judicial_credential(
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
    let vault = require_vault(&state)?;
    let step_up_token = step_up_header_required(&headers)?;

    let bytes = read_body_limited(request, CREDENTIALS_BODY_LIMIT)
        .await
        .map_err(code_payload_too_large)?;
    let http_req: UpsertCredentialHttpRequest =
        parse_zeroized_json_body(bytes, "JSON de credencial inválido.")?;
    let (ctx, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    consume_step_up_async(&state, token, step_up_token, "vault:write", ctx).await?;
    let (mut input, qr_account_index) = http_req.into_parts();
    let workspace_id = session_workspace(&session);
    let actor = session.user.username.clone();
    let (credential, created) = tokio::task::spawn_blocking(move || {
        resolve_qr_account_index(&mut input, qr_account_index)?;
        vault.upsert(&workspace_id, input, &actor)
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(map_vault_error)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok(no_store_json(
        status,
        json!({
            "ok": true,
            "credential": credential,
        }),
    ))
}

async fn inspect_judicial_credential_qr(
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

    let bytes = read_body_limited(request, INSPECT_QR_BODY_LIMIT)
        .await
        .map_err(code_payload_too_large)?;
    let mut body: InspectQrHttpRequest =
        parse_zeroized_json_body(bytes, "JSON de inspeção QR inválido.")?;
    let qr_secret = atrium_security::SecretString::new(std::mem::take(&mut body.qr_payload));
    drop(body);
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;

    let inspected =
        tokio::task::spawn_blocking(move || inspect_qr_payload(qr_secret.expose_secret()))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(map_vault_error)?;
    let value = serde_json::to_value(inspected).map_err(|_| ApiError::internal())?;
    Ok(no_store_json(StatusCode::OK, value))
}

async fn get_judicial_credential_audit(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let raw_query = request.uri().query().map(str::to_string);
    let (_, session) = require_session_async(&state, ctx).await?;
    require_judicial_admin(&state, &session)?;
    let vault = require_vault(&state)?;

    let (limit, credential_id, action) = parse_audit_query_params(raw_query.as_deref())?;
    let workspace_id = session_workspace(&session);
    let result = tokio::task::spawn_blocking(move || {
        vault.read_audit_filtered(
            &workspace_id,
            limit,
            credential_id.as_deref(),
            action.as_deref(),
        )
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(map_vault_error)?;
    let value = serde_json::to_value(result).map_err(|_| ApiError::internal())?;
    Ok(no_store_json(StatusCode::OK, value))
}

async fn delete_judicial_credential(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (token, session) = require_mutation_session_async(&state, ctx.clone(), csrf).await?;
    require_judicial_admin(&state, &session)?;
    let vault = require_vault(&state)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
    }
    let step_up_token = step_up_header_required(&headers)?;
    let (ctx, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;

    consume_step_up_async(&state, token, step_up_token, "vault:write", ctx).await?;

    let workspace_id = session_workspace(&session);
    let actor = session.user.username.clone();
    let target_id = id.clone();
    let deleted =
        tokio::task::spawn_blocking(move || vault.remove(&workspace_id, &target_id, &actor))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(map_vault_error)?;
    if !deleted {
        return Err(ApiError::not_found("Credencial judicial não encontrada.")
            .with_code("CREDENTIAL_NOT_FOUND"));
    }
    Ok(Json(json!({
        "ok": true,
        "deleted": true,
        "id": id,
    }))
    .into_response())
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VerifyTotpRequest {
    #[serde(default, alias = "totpCode", alias = "totp_code")]
    code: String,
}

impl std::fmt::Debug for VerifyTotpRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifyTotpRequest")
            .field("code", &"<redigido>")
            .finish()
    }
}

impl Drop for VerifyTotpRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.code);
    }
}

async fn verify_judicial_credential_totp(
    State(state): State<AppState>,
    AxumPath(id): AxumPath<String>,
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
    require_judicial_admin(&state, &session)?;
    let vault = require_vault(&state)?;

    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let mut body: VerifyTotpRequest = parse_json_body(&bytes, "JSON inválido.")?;
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    let workspace_id = session_workspace(&session);
    let actor = session.user.username.clone();
    let code = std::mem::take(&mut body.code);
    let valid =
        tokio::task::spawn_blocking(move || vault.verify_totp(&workspace_id, &id, &code, &actor))
            .await
            .map_err(|_| ApiError::internal())?
            .map_err(map_vault_error)?;
    Ok(Json(json!({ "valid": valid })))
}

async fn diagnose_judicial_collector(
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
    require_judicial_admin(&state, &session)?;

    let bytes = read_body_limited(request, DIAGNOSE_BODY_LIMIT).await?;
    let input: DiagnoseRequest = parse_json_body(&bytes, "JSON de diagnóstico inválido.")?;
    let (_, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_judicial_admin(&state, &session)?;
    let workspace_id = session_workspace(&session);
    let actor = session.user.username.clone();
    let vault = state.inner.vault.clone();
    let runtime = state.inner.collector_runtime.clone();
    let clock = state.inner.clock.clone();

    let response = tokio::task::spawn_blocking(move || {
        let outcome = run_collector_diagnose(
            vault.as_deref(),
            &workspace_id,
            &input,
            &runtime,
            clock.as_ref(),
        );
        if let Some(vault_svc) = &vault {
            vault_svc.record_diagnose_audit(
                &workspace_id,
                &actor,
                input.credential_id.as_deref(),
                &outcome.portal,
                outcome.status.as_str(),
            );
        }
        outcome
    })
    .await
    .map_err(|_| ApiError::internal())?;
    let value = serde_json::to_value(response).map_err(|_| ApiError::internal())?;
    Ok(Json(value))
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
            let ctx = context_from_request(&request);
            require_session_async(&state, ctx).await?;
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
    let request_headers = request.headers().clone();
    let static_dir = state.inner.config.static_dir.clone();
    let static_cache = state.inner.static_cache.clone();
    let path_for_task = raw_path.clone();
    let resolution = tokio::task::spawn_blocking(move || {
        match resolve_static_file(&static_dir, &path_for_task) {
            StaticResolution::InvalidPath => Ok(None),
            StaticResolution::NotFound => Err(StatusCode::NOT_FOUND),
            StaticResolution::File(file) => static_cache
                .get_or_load(&file)
                .map(Some)
                .map_err(|_| StatusCode::NOT_FOUND),
        }
    })
    .await
    .map_err(|_| ApiError::internal())?;
    match resolution {
        Ok(None) => Err(ApiError::bad_request("Caminho inválido.")),
        Err(_) => Err(ApiError::not_found("Arquivo não encontrado.")),
        Ok(Some(asset)) => {
            let if_none_match = request_headers
                .get(header::IF_NONE_MATCH)
                .and_then(|value| value.to_str().ok());
            if if_none_match_matches(if_none_match, &asset.etag) {
                let mut response = Response::new(Body::empty());
                *response.status_mut() = StatusCode::NOT_MODIFIED;
                if let Ok(etag_val) = HeaderValue::from_str(&asset.etag) {
                    response.headers_mut().insert(header::ETAG, etag_val);
                }
                response.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static(asset.cache_control),
                );
                if asset.gzip.is_some() {
                    append_vary_accept_encoding(response.headers_mut());
                }
                return Ok(response);
            }

            let is_head = method == Method::HEAD;
            let use_gzip = accepts_gzip(&request_headers) && asset.gzip.is_some();
            let (body, length) = if let (true, Some(gz)) = (use_gzip, asset.gzip.as_ref()) {
                let len = gz.len() as u64;
                if is_head {
                    (Body::empty(), len)
                } else {
                    (Body::from(gz.clone()), len)
                }
            } else {
                let len = asset.raw.len() as u64;
                if is_head {
                    (Body::empty(), len)
                } else {
                    (Body::from(asset.raw.clone()), len)
                }
            };
            let mut response = Response::new(body);
            *response.status_mut() = StatusCode::OK;
            response
                .headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(asset.mime));
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static(asset.cache_control),
            );
            if let Ok(etag_val) = HeaderValue::from_str(&asset.etag) {
                response.headers_mut().insert(header::ETAG, etag_val);
            }
            if use_gzip {
                response
                    .headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
            }
            if asset.gzip.is_some() {
                append_vary_accept_encoding(response.headers_mut());
            }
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

    #[test]
    fn upsert_credential_http_request_plano_redige_debug_e_preserva_aliases() {
        let raw = serde_json::json!({
            "label": "TJRS UI",
            "portal": "tjrs",
            "oabNumber": "123456",
            "oab_uf": "RS",
            "password": "senha-ultra-secreta-ui",
            "otpauthUri": "otpauth-migration://offline?data=SEGREDO_MIGRACAO",
            "qrAccountIndex": 1
        });
        let req: UpsertCredentialHttpRequest =
            serde_json::from_value(raw).expect("desserializa dto plano");
        let debug = format!("{req:?}");
        assert!(!debug.contains("senha-ultra-secreta-ui"));
        assert!(!debug.contains("SEGREDO_MIGRACAO"));
        assert!(debug.contains("<redigido>"));
        let (input, idx) = req.into_parts();
        assert_eq!(input.oab, "123456");
        assert_eq!(input.oab_uf, "RS");
        assert_eq!(
            input.certificate_password.as_deref(),
            Some("senha-ultra-secreta-ui")
        );
        assert_eq!(
            input.totp_uri.as_deref(),
            Some("otpauth-migration://offline?data=SEGREDO_MIGRACAO")
        );
        assert_eq!(idx, Some(1));

        let alias_raw = serde_json::json!({
            "label": "TJRS QR Alias",
            "portal": "tjrs",
            "totpQrPayload": "otpauth://totp/Eproc:x?secret=JBSWY3DPEHPK3PXP",
            "qr_account_index": 0
        });
        let alias_req: UpsertCredentialHttpRequest =
            serde_json::from_value(alias_raw).expect("desserializa aliases");
        let (alias_input, alias_idx) = alias_req.into_parts();
        assert!(alias_input.qr_payload.is_some());
        assert_eq!(alias_idx, Some(0));
    }
}
