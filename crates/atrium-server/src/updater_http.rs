//! Subsistema de auto-update integrado ao `atrium-server`:
//! - `UpdateManager`: estado em memória thread-safe + trava contra corrida de updates;
//! - Scheduler em background (`spawn_auto_update_loop`) sob `tokio::task::spawn_blocking`;
//! - Rotas HTTP protegidas (`/api/system/updates*`) com autenticação, RBAC de
//!   administrador (`office.manage`), validação de origem e CSRF.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use atrium_installer::EMBEDDED_RELEASE_PUBLIC_KEYS;
use atrium_installer::{
    apply_update, check_for_update, clamp_check_interval_minutes, default_binary_health_probe,
    default_update_feed_url, has_installation, is_official_update_feed_url, load_install_state,
    refresh_installed_scripts, resolve_latest_release_manifest_url, rollback_to_previous,
    save_install_state_atomic, update_feed_for_channel, validate_release_url, InstallState,
    InstallerError, TargetPlatform, TrustedPublicKey, UpdateCheckResult, UpdaterConfig,
    DEFAULT_CHECK_INTERVAL_MINUTES, MAX_CHECK_INTERVAL_MINUTES, MIN_CHECK_INTERVAL_MINUTES,
};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::app::{
    consume_step_up_async, context_from_request, ensure_allowed_origin, ensure_json_content_type,
    parse_json_body, read_body_limited, require_mutation_session_async, require_session_async,
    revalidate_mutation_session_async, step_up_header_required, AppState, AUTH_BODY_LIMIT,
};
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::ports::{AuthService, SessionInfo};
use crate::timefmt::{format_iso8601_utc, now_unix, sanitize_iso8601_utc};

/// Comprimento máximo de mensagem de erro sanitizada exposta na API JSON de atualizações.
const MAX_PUBLIC_ERROR_LEN: usize = 200;
/// Escopo de step-up para aplicar, reverter e configurar atualizações.
pub const UPDATES_STEP_UP_SCOPE: &str = "updates:manage";

#[derive(Debug, Default, Clone)]
struct UpdateRuntimeState {
    last_checked_at: Option<String>,
    available_version: Option<String>,
    release_notes: Option<String>,
    restart_required: bool,
    last_error: Option<String>,
    rolled_back_from: Option<String>,
}

/// DTO sanitizado devolvido pelos endpoints `/api/system/updates*`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUpdateStatusDto {
    pub current_version: String,
    pub platform: String,
    pub managed_install: bool,
    pub channel: String,
    pub auto_update_enabled: bool,
    pub check_interval_minutes: u64,
    pub feed_configured: bool,
    pub keys_configured: bool,
    pub update_in_progress: bool,
    pub last_checked_at: Option<String>,
    pub available_version: Option<String>,
    pub release_notes: Option<String>,
    pub restart_required: bool,
    pub previous_version: Option<String>,
    pub last_error: Option<String>,
    pub rolled_back_from: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateSettingsBody {
    #[serde(default)]
    auto_update_enabled: Option<bool>,
    #[serde(default)]
    check_interval_minutes: Option<u64>,
    #[serde(default)]
    channel: Option<String>,
}

struct InProgressGuard {
    flag: Arc<AtomicBool>,
}

impl InProgressGuard {
    fn try_acquire(flag: &Arc<AtomicBool>) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self {
                flag: Arc::clone(flag),
            })
    }
}

impl Drop for InProgressGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

fn auto_update_should_check(notified: bool, state: &InstallState) -> bool {
    !notified && state.auto_update_enabled
}

fn auto_update_interval_minutes(state: &InstallState) -> u64 {
    clamp_check_interval_minutes(state.check_interval_minutes)
}

/// Gerenciador thread-safe de atualizações do aplicativo.
pub struct UpdateManager {
    running_version: String,
    install_dir: Option<PathBuf>,
    feed_url: Option<String>,
    configured_public_keys: Vec<TrustedPublicKey>,
    allow_loopback_http: bool,
    in_progress: Arc<AtomicBool>,
    runtime: Arc<Mutex<UpdateRuntimeState>>,
    settings_notify: Arc<tokio::sync::Notify>,
}

impl UpdateManager {
    /// Cria um novo gerenciador a partir da configuração do servidor.
    pub fn from_config(config: &ServerConfig) -> Self {
        Self {
            running_version: config.version.clone(),
            install_dir: config.install_dir.clone(),
            feed_url: config.update_feed_url.clone(),
            configured_public_keys: config.update_public_keys.clone(),
            allow_loopback_http: config.update_allow_loopback_http,
            in_progress: Arc::new(AtomicBool::new(false)),
            runtime: Arc::new(Mutex::new(UpdateRuntimeState::default())),
            settings_notify: Arc::new(tokio::sync::Notify::new()),
        }
    }

    fn current_platform() -> Option<TargetPlatform> {
        TargetPlatform::current().ok()
    }

    fn load_managed_state(&self) -> Option<(PathBuf, InstallState)> {
        let dir = self.install_dir.as_ref()?;
        let state = load_install_state(dir).ok()?;
        Some((dir.clone(), state))
    }

    fn effective_feed_url(&self, state: Option<&InstallState>) -> Option<String> {
        self.feed_url
            .clone()
            .or_else(|| state.and_then(|s| s.update_feed_url.clone()))
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
    }

    fn effective_public_keys(&self, state: Option<&InstallState>) -> Vec<TrustedPublicKey> {
        let mut keys = Vec::new();
        for key in &self.configured_public_keys {
            if !keys
                .iter()
                .any(|existing: &TrustedPublicKey| existing.key_id == key.key_id)
            {
                keys.push(key.clone());
            }
        }
        if let Some(st) = state {
            for key in &st.trusted_public_keys {
                if !keys.iter().any(|existing| existing.key_id == key.key_id) {
                    keys.push(key.clone());
                }
            }
        }
        atrium_installer::with_embedded_release_keys(keys)
    }

    fn build_updater_config(
        &self,
    ) -> Result<(TargetPlatform, InstallState, UpdaterConfig), ApiError> {
        self.build_updater_config_with_mobile(true)
    }

    fn load_local_install_state(&self) -> Result<InstallState, ApiError> {
        let Some(install_dir) = self.install_dir.clone() else {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Instalação manual sem diretório de atualizações configurado.",
            )
            .with_code("UPDATES_NOT_CONFIGURED"));
        };
        load_install_state(&install_dir).map_err(|_| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Instalação gerenciada não encontrada neste servidor.",
            )
            .with_code("UPDATES_NOT_MANAGED")
        })
    }

    fn build_updater_config_with_mobile(
        &self,
        resolve_mobile_beta: bool,
    ) -> Result<(TargetPlatform, InstallState, UpdaterConfig), ApiError> {
        let Some(install_dir) = self.install_dir.clone() else {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Instalação manual sem diretório de atualizações configurado.",
            )
            .with_code("UPDATES_NOT_CONFIGURED"));
        };
        let state = self.load_local_install_state()?;
        let configured_feed = self
            .feed_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(str::to_string);
        let state_feed = state
            .update_feed_url
            .as_deref()
            .map(str::trim)
            .filter(|url| !url.is_empty())
            .map(str::to_string);
        let state_feed_custom = state_feed
            .as_deref()
            .is_some_and(|url| !is_official_update_feed_url(url));
        let feed_url = if let Some(url) = configured_feed {
            url
        } else if state_feed_custom {
            state_feed.unwrap_or_default()
        } else if state.channel == "beta" && resolve_mobile_beta {
            resolve_latest_release_manifest_url(self.allow_loopback_http).map_err(|_| {
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "Não foi possível descobrir a release oficial mais recente.",
                )
                .with_code("UPDATE_FEED_RESOLVE_FAILED")
            })?
        } else {
            state_feed
                .or_else(|| default_update_feed_url(&state.channel, &state.active_version))
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Endereço de atualizações não configurado.",
                    )
                    .with_code("UPDATE_FEED_NOT_CONFIGURED")
                })?
        };
        if validate_release_url(&feed_url, self.allow_loopback_http).is_err() {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Endereço de atualizações inválido ou inseguro.",
            )
            .with_code("UPDATE_FEED_INVALID"));
        }
        let trusted_public_keys = self.effective_public_keys(Some(&state));
        if trusted_public_keys.is_empty() {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "Nenhuma chave pública confiável configurada para verificar atualizações.",
            )
            .with_code("UPDATE_KEYS_NOT_CONFIGURED"));
        }
        let platform = state.platform;
        let updater_cfg = UpdaterConfig {
            install_dir,
            feed_url,
            channel: state.channel.clone(),
            trusted_public_keys,
            auto_update_enabled: state.auto_update_enabled,
            check_interval_minutes: clamp_check_interval_minutes(state.check_interval_minutes),
            allow_insecure_loopback_for_tests: self.allow_loopback_http,
            updater_version: Some(self.running_version.clone()),
            allowed_release_hosts: Vec::new(),
        };
        Ok((platform, state, updater_cfg))
    }

    fn snapshot_runtime(&self) -> UpdateRuntimeState {
        match self.runtime.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    fn update_runtime<F>(&self, mutator: F)
    where
        F: FnOnce(&mut UpdateRuntimeState),
    {
        match self.runtime.lock() {
            Ok(mut guard) => mutator(&mut guard),
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                mutator(&mut guard);
            }
        }
    }

    /// Monta o DTO sanitizado do estado atual de atualizações.
    pub fn status_dto(&self) -> SystemUpdateStatusDto {
        let managed = self.load_managed_state();
        let state_ref = managed.as_ref().map(|(_, st)| st);
        let feed_url = self.effective_feed_url(state_ref);
        let feed_configured = feed_url
            .as_deref()
            .is_some_and(|url| validate_release_url(url, self.allow_loopback_http).is_ok());
        let keys_configured = !self.effective_public_keys(state_ref).is_empty();
        let rt = self.snapshot_runtime();
        let in_progress = self.in_progress.load(Ordering::Acquire);

        if let Some((_, st)) = managed {
            let restart_required = rt.restart_required || st.active_version != self.running_version;
            SystemUpdateStatusDto {
                current_version: st.active_version,
                platform: st.platform.id().to_string(),
                managed_install: true,
                channel: st.channel,
                auto_update_enabled: st.auto_update_enabled,
                check_interval_minutes: clamp_check_interval_minutes(st.check_interval_minutes),
                feed_configured,
                keys_configured,
                update_in_progress: in_progress,
                last_checked_at: rt.last_checked_at.as_deref().and_then(sanitize_iso8601_utc),
                available_version: rt.available_version,
                release_notes: rt.release_notes,
                restart_required,
                previous_version: st.previous_version,
                last_error: rt
                    .last_error
                    .or(st.last_error)
                    .and_then(|raw| sanitize_public_error_text(&raw)),
                rolled_back_from: rt.rolled_back_from.or(st.rolled_back_from),
            }
        } else {
            let platform = Self::current_platform()
                .map(|p| p.id().to_string())
                .unwrap_or_else(|| "unknown".to_string());
            SystemUpdateStatusDto {
                current_version: self.running_version.clone(),
                platform,
                managed_install: false,
                channel: "stable".to_string(),
                auto_update_enabled: false,
                check_interval_minutes: DEFAULT_CHECK_INTERVAL_MINUTES,
                feed_configured,
                keys_configured,
                update_in_progress: in_progress,
                last_checked_at: rt.last_checked_at.as_deref().and_then(sanitize_iso8601_utc),
                available_version: None,
                release_notes: None,
                restart_required: false,
                previous_version: None,
                last_error: rt
                    .last_error
                    .and_then(|raw| sanitize_public_error_text(&raw)),
                rolled_back_from: None,
            }
        }
    }

    /// Inicia o loop automático de verificação/aplicação em background somente
    /// quando há instalação gerenciada, feed válido e chaves públicas configuradas.
    pub fn spawn_auto_update_loop(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        let Ok((_, initial_state, _)) = self.build_updater_config_with_mobile(false) else {
            return None;
        };
        let manager = Arc::clone(self);
        let initial_interval = clamp_check_interval_minutes(initial_state.check_interval_minutes);
        Some(tokio::spawn(async move {
            let mut next_minutes = initial_interval;
            loop {
                let notified = tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(next_minutes.saturating_mul(60))) => false,
                    () = manager.settings_notify.notified() => true,
                };
                // Primeiro lê apenas o estado local: mudança de preferência ou
                // atualização desligada não pode consultar a API de releases.
                let local_manager = Arc::clone(&manager);
                let Ok(Ok(local_state)) =
                    tokio::task::spawn_blocking(move || local_manager.load_local_install_state())
                        .await
                else {
                    continue;
                };
                next_minutes = auto_update_interval_minutes(&local_state);
                if !auto_update_should_check(notified, &local_state) {
                    continue;
                }
                // Só depois da decisão de verificar resolve o feed (inclusive a
                // API beta móvel) e confirma o estado mais recente.
                let cfg_manager = Arc::clone(&manager);
                let Ok(Ok((platform, state, cfg))) =
                    tokio::task::spawn_blocking(move || cfg_manager.build_updater_config()).await
                else {
                    // Falha transitória (ex.: API de releases/limite) não encerra o loop.
                    continue;
                };
                next_minutes = auto_update_interval_minutes(&state);
                if !auto_update_should_check(notified, &state) {
                    continue;
                }
                let Some(_guard) = InProgressGuard::try_acquire(&manager.in_progress) else {
                    continue;
                };
                let current_version = state.active_version.clone();
                let check_cfg = cfg.clone();
                let check_res = tokio::task::spawn_blocking(move || {
                    check_for_update(&current_version, platform, &check_cfg)
                })
                .await;

                let now_iso = current_utc_iso();
                match check_res {
                    Ok(Ok(UpdateCheckResult::UpToDate { .. })) => {
                        manager.update_runtime(|rt| {
                            rt.last_checked_at = Some(now_iso);
                            rt.available_version = None;
                            rt.release_notes = None;
                            rt.last_error = None;
                        });
                    }
                    Ok(Ok(available @ UpdateCheckResult::UpdateAvailable { .. })) => {
                        let new_ver = match &available {
                            UpdateCheckResult::UpdateAvailable { new_version, .. } => {
                                new_version.clone()
                            }
                            UpdateCheckResult::UpToDate { .. } => String::new(),
                        };
                        let notes = match &available {
                            UpdateCheckResult::UpdateAvailable { release_notes, .. } => {
                                Some(release_notes.clone())
                            }
                            UpdateCheckResult::UpToDate { .. } => None,
                        };
                        manager.update_runtime(|rt| {
                            rt.last_checked_at = Some(now_iso.clone());
                            rt.available_version = Some(new_ver.clone());
                            rt.release_notes = notes;
                            rt.last_error = None;
                        });

                        let apply_cfg = cfg.clone();
                        let apply_res = tokio::task::spawn_blocking(move || {
                            apply_update(&available, &apply_cfg, default_binary_health_probe)
                        })
                        .await;
                        match apply_res {
                            Ok(Ok(report)) => {
                                eprintln!(
                                    "[atrium-updater] atualização automática aplicada: {} -> {} (reinício necessário)",
                                    report.previous_version, report.active_version
                                );
                                manager.update_runtime(|rt| {
                                    rt.available_version = None;
                                    rt.release_notes = None;
                                    rt.restart_required = true;
                                    rt.last_error = None;
                                    rt.rolled_back_from = None;
                                });
                            }
                            Ok(Err(err)) => {
                                let sanitized = sanitize_updater_error(&err);
                                eprintln!(
                                    "[atrium-updater] falha na atualização automática para {}: {}",
                                    new_ver, sanitized
                                );
                                manager.update_runtime(|rt| {
                                    rt.last_error = Some(sanitized);
                                    if matches!(err, InstallerError::HealthProbeFailed { .. }) {
                                        rt.rolled_back_from = Some(new_ver);
                                    }
                                });
                            }
                            Err(_) => {
                                manager.update_runtime(|rt| {
                                    rt.last_error = Some(
                                        "Falha interna ao executar atualização automática."
                                            .to_string(),
                                    );
                                });
                            }
                        }
                    }
                    Ok(Err(err)) => {
                        let sanitized = sanitize_updater_error(&err);
                        manager.update_runtime(|rt| {
                            rt.last_checked_at = Some(now_iso);
                            rt.last_error = Some(sanitized);
                        });
                    }
                    Err(_) => {
                        manager.update_runtime(|rt| {
                            rt.last_checked_at = Some(now_iso);
                            rt.last_error =
                                Some("Falha interna ao verificar atualizações.".to_string());
                        });
                    }
                }
            }
        }))
    }
}

/// Depois de uma atualização feita por versão antiga, renova os scripts da instalação
/// que contém este executável (`<install>/releases/<versão>/bin/atrium`). Falha aqui não
/// impede o servidor de iniciar.
pub(crate) fn refresh_scripts_of_running_install(running_version: &str) {
    let Some(install_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| managed_install_dir_of(&exe, running_version))
    else {
        return;
    };
    match refresh_installed_scripts(&install_dir, running_version) {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("[atrium-updater] {warning}");
            }
        }
        Err(error) => {
            eprintln!("[atrium-updater] scripts da instalação não renovados: {error}");
        }
    }
}

fn managed_install_dir_of(exe: &Path, version: &str) -> Option<PathBuf> {
    let release = exe.parent()?.parent()?;
    let releases = release.parent()?;
    (release.file_name()? == version && releases.file_name()? == "releases")
        .then(|| releases.parent().map(Path::to_path_buf))?
        .filter(|dir| has_installation(dir))
}

fn current_utc_iso() -> String {
    format_iso8601_utc(now_unix())
}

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

fn require_update_admin(state: &AppState, session: &SessionInfo) -> Result<(), ApiError> {
    if !is_office_admin(state.inner.auth.as_ref(), session) {
        return Err(ApiError::forbidden(
            "Apenas administradores podem gerenciar atualizações do aplicativo.",
        )
        .with_code("FORBIDDEN"));
    }
    Ok(())
}

fn sanitize_public_error_text(raw: &str) -> Option<String> {
    let single_line: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Bloqueia vazamento de caminhos absolutos de filesystem (Unix ou Windows) ou stderr bruto.
    let contains_abs_path = trimmed.contains(":\\")
        || trimmed.contains(":/")
        || trimmed.split_whitespace().any(|tok| {
            let clean = tok.trim_matches(|c: char| matches!(c, '\'' | '"' | '(' | ')' | ',' | ';'));
            clean.starts_with('/') && clean.len() > 1
        });
    if contains_abs_path {
        return Some(
            "Não foi possível concluir a operação de atualização. Consulte os logs do servidor."
                .to_string(),
        );
    }
    if trimmed.chars().count() > MAX_PUBLIC_ERROR_LEN {
        let truncated: String = trimmed.chars().take(MAX_PUBLIC_ERROR_LEN).collect();
        Some(format!("{truncated}…"))
    } else {
        Some(trimmed.to_string())
    }
}

fn sanitize_updater_error(err: &InstallerError) -> String {
    match err {
        InstallerError::Crypto(_) => {
            "Assinatura digital ou chave pública do pacote de atualização é inválida.".to_string()
        }
        InstallerError::InvalidManifest(msg) => {
            let safe = sanitize_public_error_text(msg)
                .unwrap_or_else(|| "estrutura inválida".to_string());
            format!("Manifesto de atualização inválido: {safe}")
        }
        InstallerError::HealthProbeFailed { version, .. } => {
            format!(
                "A versão {version} não passou na verificação de inicialização; a versão anterior foi mantida."
            )
        }
        InstallerError::Network { .. } => {
            "Não foi possível conectar ao servidor de atualizações.".to_string()
        }
        InstallerError::InvalidState(msg) => sanitize_public_error_text(msg)
            .unwrap_or_else(|| "Estado de instalação inválido para esta operação.".to_string()),
        InstallerError::ProtectedInstallation { .. } => {
            "O ATRIUM está instalado, ou guarda os dados, em uma pasta que as atualizações não alteram, como a pasta do usuário. Nada foi mudado e ele continua funcionando nesta versão. Para atualizar, instale em uma pasta própria; o passo a passo está no guia de instalação (INSTALL.md)."
                .to_string()
        }
        InstallerError::Archive(_) => {
            "A verificação de integridade do pacote de atualização falhou ou o arquivo está corrompido."
                .to_string()
        }
        InstallerError::UnsafePath { .. } => {
            "Caminho inseguro detectado no pacote de atualização.".to_string()
        }
        InstallerError::Config(msg) => {
            let safe = sanitize_public_error_text(msg)
                .unwrap_or_else(|| "parâmetros inválidos".to_string());
            format!("Configuração de atualização inválida: {safe}")
        }
        _ => "Não foi possível concluir a operação de atualização.".to_string(),
    }
}

fn map_updater_error(err: &InstallerError) -> ApiError {
    let message = sanitize_updater_error(err);
    match err {
        InstallerError::Crypto(_)
        | InstallerError::InvalidManifest(_)
        | InstallerError::Archive(_)
        | InstallerError::UnsafePath { .. } => {
            ApiError::unprocessable(message).with_code("UPDATE_VERIFICATION_FAILED")
        }
        InstallerError::HealthProbeFailed { .. } => {
            ApiError::unprocessable(message).with_code("UPDATE_HEALTH_PROBE_FAILED")
        }
        InstallerError::Network { .. } => {
            ApiError::new(StatusCode::BAD_GATEWAY, message).with_code("UPDATE_NETWORK_ERROR")
        }
        InstallerError::ProtectedInstallation { .. } => {
            ApiError::conflict(message).with_code("UPDATE_FOLDER_NOT_ALLOWED")
        }
        InstallerError::InvalidState(_) => ApiError::conflict(message).with_code("UPDATE_CONFLICT"),
        InstallerError::Config(_) => {
            ApiError::bad_request(message).with_code("UPDATE_CONFIG_ERROR")
        }
        _ => ApiError::internal(),
    }
}

fn json_no_store(dto: SystemUpdateStatusDto) -> Response {
    let mut response = Json(dto).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /api/system/updates`
pub(crate) async fn get_system_updates(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let (_, session) = require_session_async(&state, ctx).await?;
    require_update_admin(&state, &session)?;

    let manager = state.inner.updater.clone();
    let dto = tokio::task::spawn_blocking(move || manager.status_dto())
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(json_no_store(dto))
}

/// `POST /api/system/updates/check`
pub(crate) async fn check_system_updates(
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
    require_update_admin(&state, &session)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
        if !bytes.is_empty() {
            let _: serde_json::Value = parse_json_body(&bytes, "JSON inválido.")?;
        }
    }

    let manager = state.inner.updater.clone();
    let _guard = InProgressGuard::try_acquire(&manager.in_progress).ok_or_else(|| {
        ApiError::conflict("Já existe uma verificação ou atualização em andamento.")
            .with_code("UPDATE_IN_PROGRESS")
    })?;

    let cfg_manager = Arc::clone(&manager);
    let (platform, install_state, updater_cfg) =
        tokio::task::spawn_blocking(move || cfg_manager.build_updater_config())
            .await
            .map_err(|_| ApiError::internal())??;
    let current_version = install_state.active_version.clone();
    let result = tokio::task::spawn_blocking(move || {
        check_for_update(&current_version, platform, &updater_cfg)
    })
    .await
    .map_err(|_| ApiError::internal())?;

    let now_iso = current_utc_iso();
    match result {
        Ok(UpdateCheckResult::UpToDate { .. }) => {
            manager.update_runtime(|rt| {
                rt.last_checked_at = Some(now_iso);
                rt.available_version = None;
                rt.release_notes = None;
                rt.last_error = None;
            });
            drop(_guard);
            let dto = tokio::task::spawn_blocking(move || manager.status_dto())
                .await
                .map_err(|_| ApiError::internal())?;
            Ok(json_no_store(dto))
        }
        Ok(UpdateCheckResult::UpdateAvailable {
            new_version,
            release_notes,
            ..
        }) => {
            manager.update_runtime(|rt| {
                rt.last_checked_at = Some(now_iso);
                rt.available_version = Some(new_version);
                rt.release_notes = Some(release_notes);
                rt.last_error = None;
            });
            drop(_guard);
            let dto = tokio::task::spawn_blocking(move || manager.status_dto())
                .await
                .map_err(|_| ApiError::internal())?;
            Ok(json_no_store(dto))
        }
        Err(err) => {
            let sanitized = sanitize_updater_error(&err);
            manager.update_runtime(|rt| {
                rt.last_checked_at = Some(now_iso);
                rt.last_error = Some(sanitized);
            });
            Err(map_updater_error(&err))
        }
    }
}

/// `POST /api/system/updates/apply`
pub(crate) async fn apply_system_update(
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
    require_update_admin(&state, &session)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
        if !bytes.is_empty() {
            let _: serde_json::Value = parse_json_body(&bytes, "JSON inválido.")?;
        }
    }
    let step_up_token = step_up_header_required(&headers)?;
    let (ctx, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_update_admin(&state, &session)?;
    consume_step_up_async(&state, token, step_up_token, UPDATES_STEP_UP_SCOPE, ctx).await?;

    let manager = state.inner.updater.clone();
    let _guard = InProgressGuard::try_acquire(&manager.in_progress).ok_or_else(|| {
        ApiError::conflict("Já existe uma atualização em andamento.")
            .with_code("UPDATE_IN_PROGRESS")
    })?;

    let cfg_manager = Arc::clone(&manager);
    let (platform, install_state, updater_cfg) =
        tokio::task::spawn_blocking(move || cfg_manager.build_updater_config())
            .await
            .map_err(|_| ApiError::internal())??;
    let current_version = install_state.active_version.clone();
    let apply_outcome = tokio::task::spawn_blocking(move || {
        let checked = check_for_update(&current_version, platform, &updater_cfg)?;
        let report = apply_update(&checked, &updater_cfg, default_binary_health_probe)?;
        Ok::<_, InstallerError>(report)
    })
    .await
    .map_err(|_| ApiError::internal())?;

    let now_iso = current_utc_iso();
    match apply_outcome {
        Ok(report) => {
            eprintln!(
                "[atrium-updater] atualização aplicada via painel: {} -> {}",
                report.previous_version, report.active_version
            );
            manager.update_runtime(|rt| {
                rt.last_checked_at = Some(now_iso);
                rt.available_version = None;
                rt.release_notes = None;
                rt.restart_required = true;
                rt.last_error = None;
                rt.rolled_back_from = None;
            });
            drop(_guard);
            let dto = tokio::task::spawn_blocking(move || manager.status_dto())
                .await
                .map_err(|_| ApiError::internal())?;
            Ok(json_no_store(dto))
        }
        Err(err) => {
            let sanitized = sanitize_updater_error(&err);
            let rolled_back = match &err {
                InstallerError::HealthProbeFailed { version, .. } => Some(version.clone()),
                _ => None,
            };
            manager.update_runtime(|rt| {
                rt.last_checked_at = Some(now_iso);
                rt.last_error = Some(sanitized);
                if let Some(ver) = rolled_back {
                    rt.rolled_back_from = Some(ver);
                }
            });
            Err(map_updater_error(&err))
        }
    }
}

/// `POST /api/system/updates/rollback`
pub(crate) async fn rollback_system_update(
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
    require_update_admin(&state, &session)?;

    let content_type_present = headers.contains_key(header::CONTENT_TYPE);
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    if !bytes.is_empty() || content_type_present {
        ensure_json_content_type(&headers)?;
        if !bytes.is_empty() {
            let _: serde_json::Value = parse_json_body(&bytes, "JSON inválido.")?;
        }
    }
    let step_up_token = step_up_header_required(&headers)?;
    let (ctx, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_update_admin(&state, &session)?;
    consume_step_up_async(&state, token, step_up_token, UPDATES_STEP_UP_SCOPE, ctx).await?;

    let manager = state.inner.updater.clone();
    let _guard = InProgressGuard::try_acquire(&manager.in_progress).ok_or_else(|| {
        ApiError::conflict("Já existe uma operação de atualização em andamento.")
            .with_code("UPDATE_IN_PROGRESS")
    })?;

    let Some(install_dir) = manager.install_dir.clone() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Instalação gerenciada não configurada neste servidor.",
        )
        .with_code("UPDATES_NOT_CONFIGURED"));
    };

    let result = tokio::task::spawn_blocking(move || {
        rollback_to_previous(&install_dir, Some("rollback solicitado pelo administrador"))
    })
    .await
    .map_err(|_| ApiError::internal())?;

    match result {
        Ok(report) => {
            eprintln!(
                "[atrium-updater] rollback concluído: {} -> {}",
                report.rolled_back_from, report.restored_version
            );
            manager.update_runtime(|rt| {
                rt.available_version = None;
                rt.release_notes = None;
                rt.restart_required = true;
                rt.last_error = None;
                rt.rolled_back_from = Some(report.rolled_back_from);
            });
            drop(_guard);
            let dto = tokio::task::spawn_blocking(move || manager.status_dto())
                .await
                .map_err(|_| ApiError::internal())?;
            Ok(json_no_store(dto))
        }
        Err(err) => Err(map_updater_error(&err)),
    }
}

/// `POST /api/system/updates/settings`
pub(crate) async fn save_system_update_settings(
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
    require_update_admin(&state, &session)?;

    ensure_json_content_type(&headers)?;
    let bytes = read_body_limited(request, AUTH_BODY_LIMIT).await?;
    let body: UpdateSettingsBody = parse_json_body(
        &bytes,
        "Corpo JSON inválido para configurações de atualização.",
    )?;

    if let Some(ref channel) = body.channel {
        if channel != "stable" && channel != "beta" {
            return Err(ApiError::bad_request(
                "Canal inválido. Escolha 'stable' (Estável) ou 'beta' (Beta).",
            )
            .with_code("INVALID_UPDATE_CHANNEL"));
        }
    }
    if let Some(minutes) = body.check_interval_minutes {
        if !(MIN_CHECK_INTERVAL_MINUTES..=MAX_CHECK_INTERVAL_MINUTES).contains(&minutes) {
            return Err(ApiError::bad_request(format!(
                "Frequência inválida. Informe entre {MIN_CHECK_INTERVAL_MINUTES} e {MAX_CHECK_INTERVAL_MINUTES} minutos."
            ))
            .with_code("INVALID_CHECK_INTERVAL"));
        }
    }

    let step_up_token = step_up_header_required(&headers)?;
    let (ctx, session) = revalidate_mutation_session_async(&state, &token, &ctx, csrf).await?;
    require_update_admin(&state, &session)?;
    consume_step_up_async(&state, token, step_up_token, UPDATES_STEP_UP_SCOPE, ctx).await?;

    let manager = state.inner.updater.clone();
    let _guard = InProgressGuard::try_acquire(&manager.in_progress).ok_or_else(|| {
        ApiError::conflict("Já existe uma operação de atualização em andamento.")
            .with_code("UPDATE_IN_PROGRESS")
    })?;
    let Some(install_dir) = manager.install_dir.clone() else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Instalação gerenciada não configurada neste servidor.",
        )
        .with_code("UPDATES_NOT_CONFIGURED"));
    };

    tokio::task::spawn_blocking(move || {
        let mut st = load_install_state(&install_dir)?;
        if let Some(enabled) = body.auto_update_enabled {
            st.auto_update_enabled = enabled;
        }
        if let Some(minutes) = body.check_interval_minutes {
            st.check_interval_minutes = clamp_check_interval_minutes(minutes);
        }
        if let Some(channel) = body.channel {
            if channel != st.channel {
                st.update_feed_url = update_feed_for_channel(
                    st.update_feed_url.as_deref(),
                    &channel,
                    &st.active_version,
                );
                st.channel = channel;
            }
        }
        st.updated_at = current_utc_iso();
        save_install_state_atomic(&install_dir, &st)
    })
    .await
    .map_err(|_| ApiError::internal())?
    .map_err(|err| map_updater_error(&err))?;

    manager.settings_notify.notify_one();
    drop(_guard);
    let dto = tokio::task::spawn_blocking(move || manager.status_dto())
        .await
        .map_err(|_| ApiError::internal())?;
    Ok(json_no_store(dto))
}

#[cfg(test)]
mod tests {
    use super::{
        auto_update_interval_minutes, auto_update_should_check, managed_install_dir_of,
        InstallState, TargetPlatform,
    };
    use std::fs;

    fn install_state_for_schedule(enabled: bool, minutes: u64) -> InstallState {
        InstallState {
            schema_version: 1,
            platform: TargetPlatform::WindowsX64,
            active_version: "0.1.0-beta.4".to_string(),
            previous_version: None,
            channel: "beta".to_string(),
            auto_update_enabled: enabled,
            update_feed_url: None,
            check_interval_minutes: minutes,
            trusted_public_keys: Vec::new(),
            install_dir: std::path::PathBuf::from("/tmp/atrium-teste"),
            data_dir: std::path::PathBuf::from("/tmp/atrium-dados"),
            installed_at: "2026-12-31T00:00:00Z".to_string(),
            updated_at: "2026-12-31T00:00:00Z".to_string(),
            last_error: None,
            rolled_back_from: None,
            managed_files: Vec::new(),
            applications_dir: None,
            service_dir: None,
            vault_origin: None,
        }
    }

    #[test]
    fn agendador_nao_consulta_api_com_preferencia_desligada_ou_aviso_e_respeita_intervalo() {
        let disabled = install_state_for_schedule(false, 15);
        assert!(!auto_update_should_check(false, &disabled));
        assert!(!auto_update_should_check(true, &disabled));
        let enabled = install_state_for_schedule(true, 15);
        assert!(auto_update_should_check(false, &enabled));
        assert!(
            !auto_update_should_check(true, &enabled),
            "aviso de mudança de preferência recarrega o estado sem verificar"
        );
        // Expiração do intervalo e mudança de preferência refletem no próximo ciclo.
        let changed = install_state_for_schedule(true, 240);
        assert_eq!(auto_update_interval_minutes(&changed), 240);
        assert_eq!(
            auto_update_interval_minutes(&install_state_for_schedule(true, 5)),
            15
        );
        assert_eq!(
            auto_update_interval_minutes(&install_state_for_schedule(false, 99_999)),
            10_080
        );
    }

    #[test]
    fn pasta_da_instalacao_e_deduzida_do_executavel_da_versao() {
        let temp = tempfile::tempdir().expect("tempdir");
        let install = temp.path().join("app");
        let exe = install.join("releases/0.1.0-beta.3/bin/atrium");
        assert_eq!(managed_install_dir_of(&exe, "0.1.0-beta.3"), None);
        fs::create_dir_all(&install).expect("app");
        fs::write(install.join("install-state.json"), "{}").expect("estado");
        assert_eq!(
            managed_install_dir_of(&exe, "0.1.0-beta.3"),
            Some(install.clone())
        );
        assert_eq!(managed_install_dir_of(&exe, "0.1.0-beta.2"), None);
        // Compilação local, fora de uma instalação.
        let build = install.join("target/debug/atrium");
        assert_eq!(managed_install_dir_of(&build, "0.1.0-beta.3"), None);
    }
}
