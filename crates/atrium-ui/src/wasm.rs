//! Entrada WebAssembly: monta o HTML puro de `render`, delega eventos por
//! atributos `data-*`, aplica tema/densidade locais e conversa com o backend.
//!
//! - Sondagem somente leitura: `GET /api/health`, `GET /api/auth/status`,
//!   `GET /api/state`.
//! - Setup em duas etapas: `POST /api/auth/setup` devolve o desafio TOTP e
//!   `POST /api/auth/setup/verify` conclui com `code` ou `skipMfa: true`.
//! - Mutações autenticadas: `POST /api/auth/logout`,
//!   `POST /api/auth/trusted-device/revoke`, `POST /api/state` (com `If-Match`/ETag),
//!   `POST /api/judicial/credentials`,
//!   `POST /api/judicial/credentials/{id}/totp/verify`,
//!   `DELETE /api/judicial/credentials/{id}` e
//!   `POST /api/judicial/collectors/diagnose` levam o cabeçalho
//!   `X-CSRF-Token`; login/setup/setup-verify/recuperação são as rotas públicas
//!   de sessão.
//! - Cookies com `credentials: same-origin`; nenhuma senha, PFX, segredo TOTP
//!   ou token é gravada em `localStorage`, log ou console.
//! - Nenhuma regra de permissão, prazo ou persistência é duplicada aqui: o
//!   backend é a autoridade e 401/403/404/409/429 nunca viram sucesso.

use std::cell::{Cell, RefCell};

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    CanvasRenderingContext2d, Document, Element, Event, Headers, HtmlCanvasElement, HtmlElement,
    HtmlImageElement, HtmlInputElement, HtmlSelectElement, HtmlTextAreaElement, ImageBitmap,
    Request, RequestCache, RequestCredentials, RequestInit, RequestMode, Response, Window,
};

use crate::api::{
    admin_invite_delete_path, admin_user_role_path, admin_user_status_path,
    build_credential_payload_detailed, build_diagnose_request, classify_cnis_file_name,
    communications_list_path, credential_delete_path, credential_totp_verify_path,
    credentials_audit_path, document_delete_path, documents_list_path, encode_base64, error_code,
    extract_totp_from_qr_payload, format_invite_accept_error, global_search_path,
    is_otpauth_migration_uri, is_session_expired_401, is_supported_qr_image, judicial_job_run_path,
    login_requires_mfa, map_state_mutation_error, map_status_with_retry_after,
    normalize_pfx_file_name, parse_admin_invite_revoke_response, parse_admin_invites,
    parse_admin_user_mutation_response, parse_admin_users, parse_auth_session, parse_auth_status,
    parse_backup_create_response, parse_backup_restore_response, parse_backups_list,
    parse_calculation_memorial_response, parse_calculation_run_response,
    parse_cnis_import_response, parse_collector_diagnose_response, parse_communications,
    parse_create_invite_response, parse_credential_audit_response, parse_credential_saved,
    parse_credentials, parse_document_delete_response, parse_document_saved, parse_documents,
    parse_global_search_response, parse_health, parse_invite_accept_response,
    parse_judicial_job_response, parse_judicial_jobs, parse_mfa_disable_response,
    parse_mfa_enroll_response, parse_mfa_rotate_response, parse_mfa_verify_response,
    parse_ownership_transfer_response, parse_password_change_response, parse_qr_inspect_response,
    parse_revoke_trusted_device, parse_setup_response, parse_state, parse_state_save_response,
    parse_step_up_response, parse_system_update_status, parse_totp_verify_response,
    parse_trusted_devices, parse_workspaces, sanitize_memorial_filename, scrub_string,
    serialize_system_update_settings, starts_with_ignore_ascii_case, trusted_device_path,
    AcceptInviteRequest, AdminUserRoleRequest, AdminUserStatusRequest, ApiError,
    AuthSessionResponse, BackupRestoreRequest, CalculationMemorialRequest, CalculationRunRequest,
    CnisImportRequest, CreateInviteRequest, CreateJudicialJobRequest, CredentialSecrets,
    DiagnoseRequest, DiagnoseSecrets, ForgotPasswordRequest, LoginRequest, MfaDisableRequest,
    MfaRotateRequest, MfaVerifyRequest, OwnershipTransferRequest, PasswordChangeRequest,
    QrInspectRequest, QrTotpKind, ResetPasswordRequest, SetupRequest, SetupResponse,
    SetupVerifyRequest, StepUpRequest, SystemUpdateSettingsRequest, TotpVerifyRequest,
    UploadDocumentRequest, ADMIN_INVITES_PATH, ADMIN_OWNERSHIP_TRANSFER_PATH, ADMIN_USERS_PATH,
    AUTH_FORGOT_PATH, AUTH_INVITE_ACCEPT_PATH, AUTH_LOGIN_PATH, AUTH_LOGOUT_PATH,
    AUTH_MFA_DISABLE_PATH, AUTH_MFA_ENROLL_PATH, AUTH_MFA_ROTATE_PATH, AUTH_MFA_VERIFY_PATH,
    AUTH_PASSWORD_CHANGE_PATH, AUTH_RESET_PATH, AUTH_SETUP_PATH, AUTH_SETUP_VERIFY_PATH,
    AUTH_STATUS_PATH, AUTH_STEP_UP_PATH, AUTH_TRUSTED_DEVICES_PATH,
    AUTH_TRUSTED_DEVICES_REVOKE_ALL_PATH, AUTH_TRUSTED_DEVICE_REVOKE_PATH,
    CALCULATIONS_CNIS_IMPORT_PATH, CALCULATIONS_MEMORIAL_PATH, CALCULATIONS_RUN_PATH,
    COMMUNICATIONS_LIMIT, CONNECTION_FAILED, CREDENTIALS_AUDIT_LIMIT, DOCUMENTS_LIMIT,
    DOCUMENTS_PATH, GLOBAL_SEARCH_LIMIT, HEALTH_PROBLEM, JUDICIAL_COLLECTORS_DIAGNOSE_PATH,
    JUDICIAL_CREDENTIALS_INSPECT_QR_PATH, JUDICIAL_CREDENTIALS_PATH, JUDICIAL_JOBS_PATH,
    MAX_CNIS_UPLOAD_BYTES, MAX_DOCUMENT_BYTES, MAX_PFX_BYTES, MAX_QR_IMAGE_BYTES, STATE_PATH,
    SYSTEM_BACKUPS_PATH, SYSTEM_BACKUPS_RESTORE_PATH, SYSTEM_UPDATES_APPLY_PATH,
    SYSTEM_UPDATES_CHECK_PATH, SYSTEM_UPDATES_PATH, SYSTEM_UPDATES_ROLLBACK_PATH,
    SYSTEM_UPDATES_SETTINGS_PATH, WORKSPACES_PATH,
};
use crate::model::{Priority, Treatment};
use crate::qr::decode_qr_from_rgba_scrubbing;
use crate::render::{
    parse_auth_mode, parse_contact_role, parse_priority, parse_publication_filter,
    parse_screen_key, parse_task_mode, parse_task_status, parse_treatment, render_app,
    render_list_region,
};
use crate::state::{
    parse_deep_link, parse_ui_beta_query, should_preserve_qr_on_credential_error,
    strip_ui_query_param, AccountTab, AdminGate, App, AuthMode, CalcMemorialState,
    CredentialAuditState, CredentialsState, CredentialsTab, DataSource, IntegrationsTab,
    ProcessesTab, PublicationsTab, QrInspectState, RemoteListState, Screen, SetupVerifyAction,
    StateSaveRequestPlan, SystemUpdateLoadState, TaskViewMode, Theme, UI_MODE_BETA_VALUE,
    UI_MODE_STORAGE_KEY,
};

type EventListener = Closure<dyn Fn(Event)>;
type ListDebounce = (i32, Closure<dyn FnMut()>);

thread_local! {
    static APP: RefCell<App> = RefCell::new(App::default());
    static LISTENERS: RefCell<Vec<EventListener>> = RefCell::new(Vec::new());
    /// PFX lido do seletor de arquivo: (nome do arquivo, base64). Vive apenas
    /// em memória até o envio e é limpo em seguida.
    static PENDING_PFX: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
    /// Arquivo CNIS lido em memória: (nome, formato, base64). Limpo após envio/logout.
    static PENDING_CNIS_FILE: RefCell<Option<(String, String, String)>> = const { RefCell::new(None) };
    /// Segredo/URI TOTP decodificado localmente em pure-Rust/WASM (`rqrr`). Apenas memória.
    static PENDING_QR_TOTP: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Documento selecionado para envio cifrado: (nome, mime, base64). Apenas memória.
    static PENDING_DOCUMENT: RefCell<Option<(String, String, String)>> = const { RefCell::new(None) };
    /// Ação sensível aguardando confirmação de identidade no modal de step-up.
    /// Payloads com segredos (credencial judicial, troca de senha) ficam em
    /// `ScrubOptString` e são zeroizados ao concluir, cancelar ou sair.
    static PENDING_STEP_UP_ACTION: RefCell<Option<PendingStepUpAction>> = const { RefCell::new(None) };
    /// `id` do controle que abriu a confirmação de identidade.
    static STEP_UP_OPENER: RefCell<Option<String>> = const { RefCell::new(None) };
    /// `id` do controle que perdeu o foco por estar desativado durante o envio.
    static FOCUS_WAITING: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Última tela renderizada para acionar `atrium-steps-enter` somente na troca de tela.
    static LAST_RENDERED_SCREEN: RefCell<Option<Screen>> = const { RefCell::new(None) };
    /// Últimos valores de odômetro vistos na UI alternativa Beta, para rolar
    /// números também quando a pessoa volta para a tela.
    static LAST_ODOMETERS: RefCell<Vec<(String, String)>> = const { RefCell::new(Vec::new()) };
    /// Geração da transição atual do ThemeReveal: limpezas antigas não apagam
    /// a revelação de uma transição mais nova.
    static THEME_REVEAL_GENERATION: Cell<u64> = const { Cell::new(0) };
    /// `id` do controle focado antes de abrir/focar a busca beta, para devolver
    /// o foco no Esc (fallback: `#page-title`).
    static BETA_SEARCH_RETURN_FOCUS: RefCell<Option<String>> = const { RefCell::new(None) };
    /// Timer de debounce (150 ms) para filtros de lista (`*-query`).
    static LIST_DEBOUNCE_TIMER: RefCell<Option<ListDebounce>> = const { RefCell::new(None) };
}

const LIST_QUERY_DEBOUNCE_MS: i32 = 150;

const SEND_FAILED: &str = "Não foi possível enviar. Tente novamente.";
const QR_UNREADABLE: &str =
    "Não foi possível ler este QR Code. Tente outra imagem ou cole o código.";
const QR_TOO_LARGE: &str = "A imagem passa de 5 MB. Escolha outra ou cole o código.";
const DOWNLOAD_FAILED: &str = "Não foi possível baixar o arquivo.";
const SIGN_IN_FIRST: &str = "Entre para continuar.";
const ADMIN_SIGN_IN_FIRST: &str = "Entre como administrador para continuar.";
const SESSION_ENDED: &str = "Sua sessão expirou. Entre novamente.";

const THEME_KEY: &str = "atrium_theme";
const AUTH_EVENT_KEY: &str = "atrium_auth_event";

fn current_auth_epoch() -> u64 {
    APP.with(|cell| cell.borrow().auth_epoch)
}

/// Sinaliza encerramento de sessão para outras abas na mesma origem via
/// `localStorage` e remove a chave imediatamente para manter o storage limpo.
fn emit_cross_tab_logout() {
    let Some(win) = window() else { return };
    let Ok(Some(storage)) = win.local_storage() else {
        return;
    };
    let payload = format!("logout:{}:{}", now_ms(), current_auth_epoch());
    let _ = storage.set_item(AUTH_EVENT_KEY, &payload);
    let _ = storage.remove_item(AUTH_EVENT_KEY);
}

/// Avisa outras abas de que a sessão foi trocada para que busquem o CSRF novo.
/// O token em si nunca passa pelo `localStorage`.
fn emit_cross_tab_session_rotated() {
    let Some(win) = window() else { return };
    let Ok(Some(storage)) = win.local_storage() else {
        return;
    };
    let _ = storage.set_item(AUTH_EVENT_KEY, &format!("rotated:{}", now_ms()));
    let _ = storage.remove_item(AUTH_EVENT_KEY);
}

/// Adota a sessão substituta devolvida por `mfa/disable` ou `password/change`.
fn apply_session_rotation(csrf_token: Option<String>) {
    if csrf_token.is_none() {
        return;
    }
    with_app(|app| app.session_rotated(csrf_token));
    emit_cross_tab_session_rotated();
}

/// Outra aba trocou a sessão compartilhada: relê o CSRF em `/api/auth/status`
/// sem recarregar dados nem descartar edições em curso.
async fn refresh_csrf_after_rotation() {
    let epoch = current_auth_epoch();
    let Ok(outcome) = http_request("GET", AUTH_STATUS_PATH, None, None).await else {
        return;
    };
    if current_auth_epoch() != epoch || !(200..300).contains(&outcome.status) {
        return;
    }
    let Ok(status) = parse_auth_status(&outcome.body) else {
        return;
    };
    with_app(|app| {
        let same_user = match (&app.auth_user, &status.user) {
            (Some(current), Some(remote)) => current.id == remote.id,
            _ => false,
        };
        if status.authenticated && same_user {
            app.session_rotated(status.csrf_token);
        }
    });
}

struct FocusSnapshot {
    id: String,
    selection_start: Option<u32>,
    selection_end: Option<u32>,
}

fn window() -> Option<Window> {
    web_sys::window()
}

fn document() -> Option<Document> {
    window().and_then(|win| win.document())
}

fn js_error_text(value: JsValue) -> String {
    value
        .as_string()
        .unwrap_or_else(|| format!("{value:?}").replace('\n', " "))
}

/// Rota sem query e sem identificadores: o console nunca recebe dado pessoal.
fn loggable_route(url: &str) -> String {
    url.split('?')
        .next()
        .unwrap_or_default()
        .split('/')
        .map(|part| {
            if part
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
            {
                part
            } else {
                "*"
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Detalhe técnico somente no console, com rota e status. Nunca corpo, token
/// ou dado do escritório.
fn log_warn(message: &str) {
    let Ok(console) = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("console")) else {
        return;
    };
    let Ok(warn) = js_sys::Reflect::get(&console, &JsValue::from_str("warn")) else {
        return;
    };
    if let Some(warn) = warn.dyn_ref::<js_sys::Function>() {
        let _ = warn.call1(&console, &JsValue::from_str(message));
    }
}

fn with_app<T>(f: impl FnOnce(&mut App) -> T) -> T {
    APP.with(|cell| f(&mut cell.borrow_mut()))
}

fn read_theme_preference() -> Option<String> {
    let win = window()?;
    let storage = win.local_storage().ok().flatten()?;
    storage.get_item(THEME_KEY).ok().flatten()
}

fn persist_theme(theme: Theme) {
    let Some(win) = window() else { return };
    let Ok(Some(storage)) = win.local_storage() else {
        return;
    };
    let _ = storage.set_item(THEME_KEY, theme.as_str());
}

fn read_ui_beta_preference() -> bool {
    let Some(win) = window() else { return false };
    let Ok(Some(storage)) = win.local_storage() else {
        return false;
    };
    storage
        .get_item(UI_MODE_STORAGE_KEY)
        .ok()
        .flatten()
        .is_some_and(|value| value == UI_MODE_BETA_VALUE)
}

fn persist_ui_beta(enabled: bool) {
    let Some(win) = window() else { return };
    let Ok(Some(storage)) = win.local_storage() else {
        return;
    };
    if enabled {
        let _ = storage.set_item(UI_MODE_STORAGE_KEY, UI_MODE_BETA_VALUE);
    } else {
        let _ = storage.remove_item(UI_MODE_STORAGE_KEY);
    }
}

fn replace_location_url(search: &str) {
    let Some(win) = window() else { return };
    let Ok(history) = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("history")) else {
        return;
    };
    let Ok(fn_val) = js_sys::Reflect::get(&history, &JsValue::from_str("replaceState")) else {
        return;
    };
    let Some(history_fn) = fn_val.dyn_ref::<js_sys::Function>() else {
        return;
    };
    let pathname = read_location_prop("pathname").unwrap_or_default();
    let hash = read_location_prop("hash").unwrap_or_default();
    let url = format!("{pathname}{search}{hash}");
    let _ = history_fn.call3(
        &history,
        &JsValue::NULL,
        &JsValue::from_str(""),
        &JsValue::from_str(&url),
    );
}

/// Lê `?ui=beta`/`?ui=padrao` (persistido em `atrium_ui_mode`) e limpa o
/// parâmetro da URL antes de interpretar links diretos.
fn boot_ui_beta_mode() -> bool {
    let mut enabled = read_ui_beta_preference();
    if let Some(search) = read_location_search() {
        if let Some(mode) = parse_ui_beta_query(&search) {
            enabled = mode;
            persist_ui_beta(enabled);
            if let Some(cleaned) = strip_ui_query_param(&search) {
                replace_location_url(&cleaned);
            }
        }
    }
    enabled
}

fn prefers_reduced_motion() -> bool {
    let Some(win) = window() else { return false };
    let Ok(match_media) = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("matchMedia"))
    else {
        return false;
    };
    let Some(func) = match_media.dyn_ref::<js_sys::Function>() else {
        return false;
    };
    let Ok(list) = func.call1(&win, &JsValue::from_str("(prefers-reduced-motion: reduce)")) else {
        return false;
    };
    js_sys::Reflect::get(&list, &JsValue::from_str("matches"))
        .ok()
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn window_metric(prop: &str, fallback: f64) -> f64 {
    window()
        .and_then(|win| js_sys::Reflect::get(win.as_ref(), &JsValue::from_str(prop)).ok())
        .and_then(|value| value.as_f64())
        .unwrap_or(fallback)
}

fn apply_document_chrome(doc: &Document) {
    let (theme, density, ui_beta) = APP.with(|cell| {
        let app = cell.borrow();
        (
            app.theme.as_str().to_string(),
            if app.density_basic {
                "basic".to_string()
            } else {
                "pro".to_string()
            },
            app.ui_beta,
        )
    });
    if let Some(root) = doc.document_element() {
        let _ = root.set_attribute("data-ui", "v2");
        let _ = root.set_attribute("data-ui-density", &density);
        let _ = root.set_attribute("data-theme", &theme);
        if ui_beta {
            let _ = root.set_attribute("data-ui-variant", "beta");
        } else {
            let _ = root.remove_attribute("data-ui-variant");
        }
    }
    if let Some(meta) = doc
        .query_selector("meta[name=\"theme-color\"]")
        .ok()
        .flatten()
    {
        let color = if ui_beta {
            if theme == "light" {
                "#F7F4EC"
            } else {
                "#121417"
            }
        } else if theme == "light" {
            "#F5F5F7"
        } else {
            "#101014"
        };
        let _ = meta.set_attribute("content", color);
    }
}

#[derive(Default)]
struct BetaSnapshot {
    was_app: bool,
    odometers: Vec<(String, String)>,
    active_tabs: Vec<String>,
}

fn read_odometer_values(root: &Element) -> Vec<(String, String)> {
    let mut values = Vec::new();
    if let Ok(list) = root.query_selector_all("[data-odometer]") {
        for index in 0..list.length() {
            if let Some(element) = list
                .item(index)
                .and_then(|node| node.dyn_into::<Element>().ok())
            {
                if let (Some(key), Some(value)) = (
                    element.get_attribute("data-odometer"),
                    element.get_attribute("data-value"),
                ) {
                    values.push((key, value));
                }
            }
        }
    }
    values
}

fn capture_beta_snapshot(root: &Element) -> BetaSnapshot {
    let was_app = root.query_selector(".atrium-app").ok().flatten().is_some();
    let odometers = read_odometer_values(root);
    let mut active_tabs = Vec::new();
    if let Ok(list) = root.query_selector_all(".segmented .segmented-button.is-active") {
        for index in 0..list.length() {
            if let Some(element) = list
                .item(index)
                .and_then(|node| node.dyn_into::<Element>().ok())
            {
                let id = element.id();
                if !id.is_empty() {
                    active_tabs.push(id);
                }
            }
        }
    }
    BetaSnapshot {
        was_app,
        odometers,
        active_tabs,
    }
}

/// Aprimora somente a árvore recém-renderizada na UI alternativa Beta:
/// odômetros que mudaram, estado ocupado dos botões e a aba recém-ativada.
fn enhance_beta_tree(root: &Element, snapshot: &BetaSnapshot) {
    let reduced = prefers_reduced_motion();
    if !reduced {
        if let Ok(list) = root.query_selector_all("[data-odometer]") {
            for index in 0..list.length() {
                let Some(element) = list
                    .item(index)
                    .and_then(|node| node.dyn_into::<Element>().ok())
                else {
                    continue;
                };
                let key = element.get_attribute("data-odometer").unwrap_or_default();
                let new_value = element.get_attribute("data-value").unwrap_or_default();
                let Some((_, old_value)) = snapshot
                    .odometers
                    .iter()
                    .find(|(old_key, _)| *old_key == key)
                else {
                    continue;
                };
                if *old_value == new_value {
                    continue;
                }
                let old_digits: Vec<u8> = old_value
                    .chars()
                    .filter_map(|ch| ch.to_digit(10))
                    .map(|digit| digit as u8)
                    .collect();
                let new_digits: Vec<u8> = new_value
                    .chars()
                    .filter_map(|ch| ch.to_digit(10))
                    .map(|digit| digit as u8)
                    .collect();
                let Ok(digit_nodes) = element.query_selector_all(".ui-odometer-digit") else {
                    continue;
                };
                for digit_index in 0..digit_nodes.length() {
                    let Some(node) = digit_nodes.item(digit_index) else {
                        continue;
                    };
                    let Some(digit_el) = node.dyn_into::<Element>().ok() else {
                        continue;
                    };
                    let Some(new_digit) = new_digits.get(digit_index as usize).copied() else {
                        continue;
                    };
                    let Some(old_digit) = old_digits.get(digit_index as usize).copied() else {
                        continue;
                    };
                    if old_digit == new_digit {
                        continue;
                    }
                    let delta = (new_digit + 10 - old_digit) % 10;
                    let to = old_digit + delta;
                    let _ = digit_el.set_attribute(
                        "style",
                        &format!("--d:{new_digit};--from:{old_digit};--to:{to}"),
                    );
                    let class = digit_el.get_attribute("class").unwrap_or_default();
                    let _ = digit_el.set_attribute("class", &format!("{class} is-rolling"));
                }
            }
        }
    }
    if snapshot.was_app && !reduced {
        if let Ok(list) = root.query_selector_all(".segmented .segmented-button.is-active") {
            for index in 0..list.length() {
                let Some(element) = list
                    .item(index)
                    .and_then(|node| node.dyn_into::<Element>().ok())
                else {
                    continue;
                };
                let id = element.id();
                if id.is_empty() || snapshot.active_tabs.contains(&id) {
                    continue;
                }
                let class = element.get_attribute("class").unwrap_or_default();
                let _ = element.set_attribute("class", &format!("{class} is-tab-expand"));
            }
        }
    }
}

/// Troca o HTML mantendo abertos os `<details id>` que a pessoa abriu.
fn set_html_keeping_details(doc: &Document, root: &Element, html: &str) {
    let beta_now = with_app(|app| app.ui_beta);
    let mut beta_snapshot = if beta_now {
        Some(capture_beta_snapshot(root))
    } else {
        None
    };
    let mut open_ids: Vec<String> = Vec::new();
    if let Ok(list) = root.query_selector_all("details[open][id]") {
        for index in 0..list.length() {
            if let Some(element) = list
                .item(index)
                .and_then(|node| node.dyn_into::<Element>().ok())
            {
                open_ids.push(element.id());
            }
        }
    }
    root.set_inner_html(html);
    for id in open_ids {
        if let Some(element) = doc.get_element_by_id(&id) {
            let _ = element.set_attribute("open", "");
        }
    }
    if beta_now {
        let is_app_root = root.query_selector(".atrium-app").ok().flatten().is_some();
        if let Some(snapshot) = beta_snapshot.as_mut() {
            if is_app_root && snapshot.odometers.is_empty() {
                snapshot.odometers = LAST_ODOMETERS.with(|cell| cell.borrow().clone());
            }
            enhance_beta_tree(root, snapshot);
        }
        if is_app_root {
            let new_values = read_odometer_values(root);
            if !new_values.is_empty() {
                LAST_ODOMETERS.with(|cell| *cell.borrow_mut() = new_values);
            }
        }
    } else {
        LAST_ODOMETERS.with(|cell| cell.borrow_mut().clear());
    }
}

fn render_now() {
    cancel_list_debounce();
    let (html, screen) = APP.with(|cell| {
        let app = cell.borrow();
        (render_app(&app), app.screen)
    });
    let screen_changed = LAST_RENDERED_SCREEN.with(|cell| {
        let prev = *cell.borrow();
        if prev != Some(screen) {
            *cell.borrow_mut() = Some(screen);
            true
        } else {
            false
        }
    });
    let Some(doc) = document() else { return };
    if let Some(root) = doc.get_element_by_id("app") {
        set_html_keeping_details(&doc, &root, &html);
    }
    if screen_changed {
        if let Some(main) = doc.get_element_by_id("appMain") {
            let current = main.get_attribute("class").unwrap_or_default();
            if !current.split_whitespace().any(|c| c == "is-screen-enter") {
                let next = if current.is_empty() {
                    "is-screen-enter".to_string()
                } else {
                    format!("{current} is-screen-enter")
                };
                let _ = main.set_attribute("class", &next);
            }
        }
    }
    apply_document_chrome(&doc);
}

fn cancel_list_debounce() {
    LIST_DEBOUNCE_TIMER.with(|cell| {
        if let Some((handle, _cb)) = cell.borrow_mut().take() {
            if let Some(win) = window() {
                win.clear_timeout_with_handle(handle);
            }
        }
    });
}

fn screen_list_region_id(app: &App) -> Option<&'static str> {
    match app.screen {
        Screen::Processos if app.processes_tab == ProcessesTab::Processes => Some("processes"),
        Screen::Publicacoes if app.publications_tab == PublicationsTab::Publications => {
            Some("publications")
        }
        Screen::Tarefas => Some("tasks"),
        Screen::Agenda => Some("agenda"),
        Screen::Contatos => Some("contacts"),
        Screen::Financeiro => Some("finance"),
        _ => None,
    }
}

fn render_list_region_now() {
    let region_html = APP.with(|cell| render_list_region(&cell.borrow()));
    let Some(html) = region_html else {
        render_preserving_focus();
        return;
    };
    let Some(doc) = document() else { return };
    if let Some(region) = doc.get_element_by_id("list-region") {
        set_html_keeping_details(&doc, &region, &html);
    } else {
        render_preserving_focus();
    }
}

fn render_list_region_if_matching(expected_screen: Screen, expected_region: &'static str) {
    let region_html = APP.with(|cell| {
        let app = cell.borrow();
        if app.screen != expected_screen || screen_list_region_id(&app) != Some(expected_region) {
            return None;
        }
        render_list_region(&app)
    });
    let Some(html) = region_html else {
        return;
    };
    let Some(doc) = document() else { return };
    let Some(region) = doc.get_element_by_id("list-region") else {
        return;
    };
    if region.get_attribute("data-list-region").as_deref() != Some(expected_region) {
        return;
    }
    set_html_keeping_details(&doc, &region, &html);
}

fn schedule_list_region_debounce() {
    cancel_list_debounce();
    let expected = APP.with(|cell| {
        let app = cell.borrow();
        screen_list_region_id(&app).map(|region| (app.screen, region))
    });
    let Some((expected_screen, expected_region)) = expected else {
        return;
    };
    let Some(win) = window() else {
        render_list_region_if_matching(expected_screen, expected_region);
        return;
    };
    let callback = Closure::wrap(Box::new(move || {
        LIST_DEBOUNCE_TIMER.with(|cell| {
            let _ = cell.borrow_mut().take();
        });
        render_list_region_if_matching(expected_screen, expected_region);
    }) as Box<dyn FnMut()>);
    match win.set_timeout_with_callback_and_timeout_and_arguments_0(
        callback.as_ref().unchecked_ref(),
        LIST_QUERY_DEBOUNCE_MS,
    ) {
        Ok(handle) => {
            LIST_DEBOUNCE_TIMER.with(|cell| {
                *cell.borrow_mut() = Some((handle, callback));
            });
        }
        Err(_) => {
            render_list_region_if_matching(expected_screen, expected_region);
        }
    }
}

fn reflect_number(el: &Element, key: &str) -> Option<u32> {
    let value =
        js_sys::Reflect::get(el.unchecked_ref::<JsValue>(), &JsValue::from_str(key)).ok()?;
    value.as_f64().and_then(|number| {
        if number.is_finite() && number >= 0.0 {
            Some(number as u32)
        } else {
            None
        }
    })
}

fn capture_focus(doc: &Document) -> Option<FocusSnapshot> {
    let active = doc.active_element()?;
    let id = active.id();
    if id.is_empty() {
        return None;
    }
    let (selection_start, selection_end) = if active.clone().dyn_into::<HtmlInputElement>().is_ok()
    {
        (
            reflect_number(&active, "selectionStart"),
            reflect_number(&active, "selectionEnd"),
        )
    } else {
        (None, None)
    };
    Some(FocusSnapshot {
        id,
        selection_start,
        selection_end,
    })
}

fn focus_element(element: &Element) {
    if let Ok(html) = element.clone().dyn_into::<HtmlElement>() {
        let _ = html.focus();
    }
}

fn focus_id(doc: &Document, id: &str) -> bool {
    match doc.get_element_by_id(id) {
        Some(element) => {
            focus_element(&element);
            true
        }
        None => false,
    }
}

/// Devolve `true` quando o elemento existe e recebeu o foco.
fn restore_focus(doc: &Document, snapshot: &FocusSnapshot) -> bool {
    let Some(element) = doc.get_element_by_id(&snapshot.id) else {
        return false;
    };
    focus_element(&element);
    if let (Some(start), Some(end)) = (snapshot.selection_start, snapshot.selection_end) {
        let raw = element.unchecked_ref::<JsValue>();
        let _ = js_sys::Reflect::set(
            raw,
            &JsValue::from_str("selectionStart"),
            &JsValue::from_f64(f64::from(start)),
        );
        let _ = js_sys::Reflect::set(
            raw,
            &JsValue::from_str("selectionEnd"),
            &JsValue::from_f64(f64::from(end)),
        );
    }
    doc.active_element()
        .is_some_and(|active| active.id() == snapshot.id)
}

/// Sem elemento focado, o navegador devolve o `body`.
fn focus_was_lost(doc: &Document) -> bool {
    doc.active_element()
        .is_none_or(|active| active.tag_name().eq_ignore_ascii_case("body"))
}

fn render_preserving_focus() {
    let Some(doc) = document() else {
        render_now();
        return;
    };
    // Botão desativado durante o envio perde o foco: ele volta quando reativar.
    let waiting = FOCUS_WAITING.with(|cell| cell.borrow_mut().take());
    let snapshot = capture_focus(&doc).or_else(|| {
        waiting
            .filter(|_| focus_was_lost(&doc))
            .map(|id| FocusSnapshot {
                id,
                selection_start: None,
                selection_end: None,
            })
    });
    render_now();
    if let Some(snapshot) = snapshot {
        if !restore_focus(&doc, &snapshot) {
            FOCUS_WAITING.with(|cell| *cell.borrow_mut() = Some(snapshot.id));
        }
    }
}

/// Fecha a confirmação de identidade sem executar a ação e volta ao botão de origem.
fn cancel_step_up() {
    clear_pending_step_up_action();
    with_app(|app| app.close_step_up_modal());
    render_now();
    focus_step_up_opener();
    announce("Confirmação de identidade cancelada.");
}

fn focus_step_up_opener() {
    let opener = STEP_UP_OPENER.with(|cell| cell.borrow_mut().take());
    let focused = match (document(), opener) {
        (Some(doc), Some(id)) => restore_focus(
            &doc,
            &FocusSnapshot {
                id,
                selection_start: None,
                selection_end: None,
            },
        ),
        _ => false,
    };
    if !focused {
        focus_page_title();
    }
}

fn announce(message: &str) {
    let Some(doc) = document() else { return };
    if let Some(region) = doc.get_element_by_id("announcer") {
        if region.text_content().as_deref() == Some(message) {
            region.set_text_content(Some(""));
        }
        region.set_text_content(Some(message));
    }
}

fn element_reveal_geometry(element: &Element) -> (f64, f64, f64) {
    let vw = window_metric("innerWidth", 1440.0);
    let vh = window_metric("innerHeight", 900.0);
    let raw: &JsValue = element.unchecked_ref();
    let rect = js_sys::Reflect::get(raw, &JsValue::from_str("getBoundingClientRect"))
        .ok()
        .and_then(|func| func.dyn_into::<js_sys::Function>().ok())
        .and_then(|func| func.call0(raw).ok());
    let read = |key: &str| {
        rect.as_ref()
            .and_then(|value| js_sys::Reflect::get(value, &JsValue::from_str(key)).ok())
            .and_then(|value| value.as_f64())
    };
    let left = read("left").unwrap_or(vw / 2.0);
    let right = read("right").unwrap_or(vw / 2.0);
    let top = read("top").unwrap_or(vh / 2.0);
    let bottom = read("bottom").unwrap_or(vh / 2.0);
    let cx = (left + right) / 2.0;
    let cy = (top + bottom) / 2.0;
    let distance = |x: f64, y: f64| ((cx - x).powi(2) + (cy - y).powi(2)).sqrt();
    let radius = [
        distance(0.0, 0.0),
        distance(vw, 0.0),
        distance(0.0, vh),
        distance(vw, vh),
    ]
    .into_iter()
    .fold(0.0, f64::max);
    (cx, cy, radius.max(1.0))
}

fn style_function(root: &Element, method: &str) -> Option<(JsValue, js_sys::Function)> {
    let raw: &JsValue = root.unchecked_ref();
    let style = js_sys::Reflect::get(raw, &JsValue::from_str("style")).ok()?;
    let method_value = js_sys::Reflect::get(&style, &JsValue::from_str(method)).ok()?;
    let method_fn = method_value.dyn_into::<js_sys::Function>().ok()?;
    Some((style, method_fn))
}

fn set_style_property(root: &Element, name: &str, value: &str) {
    if let Some((style, method)) = style_function(root, "setProperty") {
        let _ = method.call2(&style, &JsValue::from_str(name), &JsValue::from_str(value));
    }
}

fn remove_style_property(root: &Element, name: &str) {
    if let Some((style, method)) = style_function(root, "removeProperty") {
        let _ = method.call1(&style, &JsValue::from_str(name));
    }
}

/// Aplica/remove somente o estado do ThemeReveal: classe `is-theme-revealing`
/// e custom properties `--beta-reveal-*`, preservando qualquer outro estilo ou
/// classe do elemento raiz.
fn set_root_theme_reveal(root: &Element, geometry: Option<(f64, f64, f64)>) {
    match geometry {
        Some((x, y, radius)) => {
            set_style_property(root, "--beta-reveal-x", &format!("{x}px"));
            set_style_property(root, "--beta-reveal-y", &format!("{y}px"));
            set_style_property(root, "--beta-reveal-r", &format!("{radius}px"));
            let class = root.get_attribute("class").unwrap_or_default();
            if !class
                .split_whitespace()
                .any(|token| token == "is-theme-revealing")
            {
                let next = if class.trim().is_empty() {
                    "is-theme-revealing".to_string()
                } else {
                    format!("{class} is-theme-revealing")
                };
                let _ = root.set_attribute("class", &next);
            }
        }
        None => {
            remove_style_property(root, "--beta-reveal-x");
            remove_style_property(root, "--beta-reveal-y");
            remove_style_property(root, "--beta-reveal-r");
            let style = root.get_attribute("style").unwrap_or_default();
            if style.trim().is_empty() {
                let _ = root.remove_attribute("style");
            }
            let class = root.get_attribute("class").unwrap_or_default();
            let kept: Vec<&str> = class
                .split_whitespace()
                .filter(|token| *token != "is-theme-revealing")
                .collect();
            if kept.is_empty() {
                let _ = root.remove_attribute("class");
            } else {
                let _ = root.set_attribute("class", &kept.join(" "));
            }
        }
    }
}

fn current_theme_reveal_generation() -> u64 {
    THEME_REVEAL_GENERATION.with(|cell| cell.get())
}

fn next_theme_reveal_generation() -> u64 {
    THEME_REVEAL_GENERATION.with(|cell| {
        let next = cell.get().wrapping_add(1);
        cell.set(next);
        next
    })
}

fn cleanup_theme_reveal_if_current(generation: u64) {
    if current_theme_reveal_generation() == generation {
        if let Some(root) = document().and_then(|doc| doc.document_element()) {
            set_root_theme_reveal(&root, None);
        }
    }
}

fn announce_theme(theme: Theme) {
    announce(if theme == Theme::Dark {
        "Tema escuro ativado."
    } else {
        "Tema claro ativado."
    });
}

fn apply_theme_choice(theme: Theme) {
    with_app(|app| app.theme = theme);
    persist_theme(theme);
    render_preserving_focus();
    announce_theme(theme);
}

/// ThemeReveal (conceito F): círculo a partir do botão via View Transitions;
/// troca direta sem suporte ou com movimento reduzido.
fn toggle_theme_with_reveal(trigger: &Element) {
    let next = with_app(|app| app.theme.toggled());
    let ui_beta = with_app(|app| app.ui_beta);
    if !ui_beta || prefers_reduced_motion() {
        apply_theme_choice(next);
        return;
    }
    let Some(doc) = document() else {
        apply_theme_choice(next);
        return;
    };
    let Some(root) = doc.document_element() else {
        apply_theme_choice(next);
        return;
    };
    let Some(start) = js_sys::Reflect::get(
        doc.unchecked_ref::<JsValue>(),
        &JsValue::from_str("startViewTransition"),
    )
    .ok()
    .and_then(|value| value.dyn_into::<js_sys::Function>().ok()) else {
        apply_theme_choice(next);
        return;
    };
    let generation = next_theme_reveal_generation();
    set_root_theme_reveal(&root, Some(element_reveal_geometry(trigger)));
    let callback = Closure::once_into_js(move || {
        apply_theme_choice(next);
    });
    match start.call1(doc.unchecked_ref::<JsValue>(), &callback) {
        Ok(transition) => {
            let finished = js_sys::Reflect::get(&transition, &JsValue::from_str("finished"))
                .ok()
                .and_then(|value| value.dyn_into::<js_sys::Promise>().ok());
            match finished {
                Some(promise) => {
                    wasm_bindgen_futures::spawn_local(async move {
                        let _ = JsFuture::from(promise).await;
                        cleanup_theme_reveal_if_current(generation);
                    });
                }
                None => cleanup_theme_reveal_if_current(generation),
            }
        }
        Err(_) => {
            cleanup_theme_reveal_if_current(generation);
            apply_theme_choice(next);
        }
    }
}

fn focus_global_search_beta() {
    let Some(doc) = document() else { return };
    let previous = doc.active_element().and_then(|active| {
        let id = active.id();
        let tag = active.tag_name();
        if id == "global-search-input" {
            return BETA_SEARCH_RETURN_FOCUS.with(|cell| cell.borrow().clone());
        }
        if id.is_empty() || tag.eq_ignore_ascii_case("BODY") {
            None
        } else {
            Some(id)
        }
    });
    BETA_SEARCH_RETURN_FOCUS.with(|cell| *cell.borrow_mut() = previous);
    if window_metric("innerWidth", 1440.0) <= 860.0 && !with_app(|app| app.mobile_search_open) {
        with_app(|app| app.mobile_search_open = true);
        render_now();
    }
    let Some(input) = doc.get_element_by_id("global-search-input") else {
        return;
    };
    focus_element(&input);
    if let Ok(field) = input.clone().dyn_into::<HtmlInputElement>() {
        field.select();
    }
    input.scroll_into_view();
    announce("Busca focada.");
}

fn close_global_search_beta() {
    let return_id = BETA_SEARCH_RETURN_FOCUS.with(|cell| cell.borrow_mut().take());
    let closed_mobile = with_app(|app| {
        if app.mobile_search_open {
            app.mobile_search_open = false;
            true
        } else {
            false
        }
    });
    if closed_mobile {
        render_now();
    }
    let restored = return_id
        .filter(|id| !id.is_empty() && id != "global-search-input")
        .and_then(|id| document().and_then(|doc| doc.get_element_by_id(&id)))
        .map(|element| {
            focus_element(&element);
            true
        })
        .unwrap_or(false);
    if !restored {
        focus_page_title();
    }
    announce("Busca fechada.");
}

fn focus_page_title() {
    if let Some(doc) = document() {
        if !focus_id(&doc, "page-title") {
            focus_id(&doc, "appMain");
        }
    }
}

fn focus_sidebar_or_menu() {
    let Some(doc) = document() else { return };
    let open = APP.with(|cell| cell.borrow().sidebar_open);
    if open {
        if let Ok(Some(first)) = doc.query_selector(".sidebar .nav-item") {
            focus_element(&first);
            return;
        }
    }
    focus_id(&doc, "menuToggle");
}

fn listen(
    document: &Document,
    event: &str,
    closure: Closure<dyn Fn(Event)>,
) -> Result<(), JsValue> {
    document.add_event_listener_with_callback(event, closure.as_ref().unchecked_ref())?;
    LISTENERS.with(|listeners| listeners.borrow_mut().push(closure));
    Ok(())
}

fn listen_window(
    win: &Window,
    event: &str,
    closure: Closure<dyn Fn(Event)>,
) -> Result<(), JsValue> {
    win.add_event_listener_with_callback(event, closure.as_ref().unchecked_ref())?;
    LISTENERS.with(|listeners| listeners.borrow_mut().push(closure));
    Ok(())
}

fn read_location_prop(prop: &str) -> Option<String> {
    let win = window()?;
    let loc = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("location")).ok()?;
    js_sys::Reflect::get(&loc, &JsValue::from_str(prop))
        .ok()
        .and_then(|v| v.as_string())
}

fn read_location_search() -> Option<String> {
    read_location_prop("search")
}

fn focus_and_scroll_invalid_field(field_id: Option<&str>) {
    let Some(doc) = document() else { return };
    let target = field_id
        .and_then(|id| doc.get_element_by_id(id))
        .or_else(|| doc.get_element_by_id("credential-submit-error"))
        .or_else(|| doc.get_element_by_id("credential-feedback-error"));
    if let Some(el) = target {
        el.scroll_into_view();
        focus_element(&el);
    }
}

fn clear_credential_invalid_dom(field_id: &str) {
    let Some(doc) = document() else { return };
    if let Some(el) = doc.get_element_by_id(field_id) {
        let _ = el.remove_attribute("aria-invalid");
        let _ = el.remove_attribute("class");
        let _ = el.remove_attribute("aria-describedby");
    }
    if let Some(wrap) = doc.get_element_by_id(&format!("{field_id}-wrap")) {
        wrap.set_class_name("field");
    }
    if field_id == "credential-pfx" {
        if let Some(file_wrap) = doc.get_element_by_id("credential-pfx-file-wrap") {
            file_wrap.set_class_name("field");
        }
    }
    if let Some(err_el) = doc.get_element_by_id(&format!("{field_id}-error")) {
        err_el.remove();
    }
}

/// Atualiza a query string via `history.pushState` ou `history.replaceState` sem
/// duplicar entrada igual e ignorando erros em origens opacas/`file://`.
fn update_history_deep_link(method: &str) {
    let Some(target_query) = with_app(|app| app.is_authenticated().then(|| app.deep_link_query()))
    else {
        return;
    };
    let current = read_location_search().unwrap_or_default();
    if current == target_query {
        return;
    }
    let Some(win) = window() else { return };
    let Ok(history) = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("history")) else {
        return;
    };
    let Ok(fn_val) = js_sys::Reflect::get(&history, &JsValue::from_str(method)) else {
        return;
    };
    let Some(history_fn) = fn_val.dyn_ref::<js_sys::Function>() else {
        return;
    };
    let pathname = read_location_prop("pathname").unwrap_or_default();
    let url = format!("{pathname}{target_query}");
    let _ = history_fn.call3(
        &history,
        &JsValue::NULL,
        &JsValue::from_str(""),
        &JsValue::from_str(&url),
    );
}

/// Nova entrada no histórico: mudança de tela ou de aba.
fn push_deep_link() {
    update_history_deep_link("pushState");
}

/// Mesma entrada do histórico: filtro ou modo da tela atual.
fn replace_deep_link() {
    update_history_deep_link("replaceState");
}

/// Carrega o que a tela atual precisa e ainda não foi carregado.
fn maybe_load_screen_data() {
    let (screen, account_tab, credentials_tab) =
        with_app(|app| (app.screen, app.account_tab, app.credentials_tab));
    match screen {
        Screen::Credenciais => {
            if with_app(|app| {
                matches!(app.credentials, CredentialsState::NotLoaded)
                    && app.admin_gate() == AdminGate::Allowed
            }) {
                spawn_credentials_load();
            }
            if credentials_tab == CredentialsTab::Audit
                && with_app(|app| {
                    matches!(app.credential_audit, CredentialAuditState::NotLoaded)
                        && app.admin_gate() == AdminGate::Allowed
                })
            {
                spawn_credential_audit_load();
            }
        }
        Screen::Acesso => match account_tab {
            AccountTab::Admin => {
                if with_app(|app| {
                    app.is_admin()
                        && (matches!(app.admin_users, RemoteListState::NotLoaded)
                            || matches!(app.admin_invites, RemoteListState::NotLoaded))
                }) {
                    spawn_admin_load();
                }
            }
            AccountTab::Backups => {
                if with_app(|app| {
                    app.is_admin() && matches!(app.backups, RemoteListState::NotLoaded)
                }) {
                    spawn_backups_load();
                }
            }
            AccountTab::Account => {
                if with_app(|app| app.should_load_trusted_devices()) {
                    spawn_trusted_devices_load();
                }
            }
        },
        Screen::Integracoes => {
            if with_app(|app| {
                app.is_admin() && matches!(app.system_updates, SystemUpdateLoadState::NotLoaded)
            }) {
                fetch_system_updates();
            }
            if with_app(|app| {
                app.integrations_tab == IntegrationsTab::Jobs
                    && app.is_authenticated()
                    && matches!(app.judicial_jobs, RemoteListState::NotLoaded)
            }) {
                spawn_judicial_jobs_load();
            }
        }
        Screen::Processos => {
            if with_app(|app| {
                app.processes_tab == ProcessesTab::Documents
                    && app.is_authenticated()
                    && matches!(app.documents, RemoteListState::NotLoaded)
            }) {
                spawn_documents_load();
            }
        }
        Screen::Publicacoes
            if with_app(|app| {
                app.publications_tab == PublicationsTab::Communications
                    && app.is_authenticated()
                    && matches!(app.communications, RemoteListState::NotLoaded)
            }) =>
        {
            spawn_communications_load();
        }
        _ => {}
    }
}

/// Tela ou aba nova: grava a URL, desenha, foca o título e carrega os dados.
fn show_current_view() {
    push_deep_link();
    render_now();
    focus_page_title();
    maybe_load_screen_data();
}

fn apply_pending_deep_link_if_authenticated() {
    let applied = with_app(|app| {
        if !app.is_authenticated() {
            return false;
        }
        let Some(link) = app.take_pending_deep_link() else {
            return false;
        };
        app.apply_deep_link(link);
        true
    });
    if applied {
        replace_deep_link();
        maybe_load_screen_data();
    }
}

// ---------------------------------------------------------------------------
// Transporte HTTP (fetch)
// ---------------------------------------------------------------------------

/// Resposta HTTP crua: status, corpo, `Retry-After` (429) e `ETag`.
struct HttpOutcome {
    status: u16,
    body: String,
    retry_after: Option<String>,
    etag: Option<String>,
}

struct ScrubOptString(Option<String>);

impl Drop for ScrubOptString {
    fn drop(&mut self) {
        if let Some(mut raw) = self.0.take() {
            scrub_string(&mut raw);
        }
    }
}

enum PendingStepUpAction {
    AdminUserRole {
        id: String,
        role: String,
    },
    AdminUserStatus {
        id: String,
        status: String,
    },
    AdminInviteCreate {
        payload: CreateInviteRequest,
    },
    CredentialSave {
        body: ScrubOptString,
        csrf: Option<String>,
    },
    CredentialDelete {
        id: String,
    },
    PasswordChange {
        body: ScrubOptString,
        csrf: Option<String>,
    },
    BackupCreate,
    BackupRestore {
        name: String,
    },
    MfaRotateStart,
    MfaRecoveryCodes,
    OwnershipTransfer {
        target: String,
    },
    SystemUpdateApply,
    SystemUpdateRollback,
    SystemUpdateSettings,
}

impl PendingStepUpAction {
    fn scope(&self) -> &'static str {
        match self {
            Self::AdminUserRole { .. }
            | Self::AdminUserStatus { .. }
            | Self::AdminInviteCreate { .. } => "admin:users",
            Self::CredentialSave { .. } | Self::CredentialDelete { .. } => "vault:write",
            Self::PasswordChange { .. } => "account:password",
            Self::BackupCreate => "backup:create",
            Self::BackupRestore { .. } => "backup:restore",
            Self::MfaRotateStart | Self::MfaRecoveryCodes => "account:mfa",
            Self::OwnershipTransfer { .. } => "office:ownership",
            Self::SystemUpdateApply | Self::SystemUpdateRollback | Self::SystemUpdateSettings => {
                "updates:manage"
            }
        }
    }

    fn prompt(&self) -> &'static str {
        match self {
            Self::AdminUserRole { .. } => {
                "Confirme sua identidade para alterar o papel do usuário."
            }
            Self::AdminUserStatus { .. } => {
                "Confirme sua identidade para alterar a situação do usuário."
            }
            Self::AdminInviteCreate { .. } => "Confirme sua identidade para criar o convite.",
            Self::CredentialSave { .. } => "Confirme sua identidade para salvar a credencial.",
            Self::CredentialDelete { .. } => "Confirme sua identidade para remover a credencial.",
            Self::PasswordChange { .. } => "Confirme sua identidade para alterar sua senha.",
            Self::BackupCreate => "Confirme sua identidade para criar o backup.",
            Self::BackupRestore { .. } => "Confirme sua identidade para restaurar o backup.",
            Self::MfaRotateStart => "Confirme sua identidade para trocar o autenticador.",
            Self::MfaRecoveryCodes => {
                "Confirme sua identidade para gerar novos códigos de recuperação."
            }
            Self::OwnershipTransfer { .. } => {
                "Confirme sua identidade para transferir a titularidade."
            }
            Self::SystemUpdateApply => "Confirme sua identidade para aplicar a atualização.",
            Self::SystemUpdateRollback => {
                "Confirme sua identidade para restaurar a versão anterior."
            }
            Self::SystemUpdateSettings => {
                "Confirme sua identidade para salvar as preferências de atualização."
            }
        }
    }
}

fn clear_pending_step_up_action() {
    PENDING_STEP_UP_ACTION.with(|cell| {
        drop(cell.borrow_mut().take());
    });
}

fn prompt_step_up_for_action(action: PendingStepUpAction) {
    let scope = action.scope();
    let prompt = action.prompt();
    PENDING_STEP_UP_ACTION.with(|cell| {
        drop(cell.borrow_mut().replace(action));
    });
    let opener = document()
        .and_then(|doc| doc.active_element())
        .map(|element| element.id())
        .filter(|id| !id.is_empty());
    STEP_UP_OPENER.with(|cell| *cell.borrow_mut() = opener);
    with_app(|app| app.open_step_up_modal_for(scope, prompt));
    render_now();
    if let Some(doc) = document() {
        if !focus_id(&doc, "step-up-password") {
            focus_id(&doc, "step-up-modal-title");
        }
    }
    announce(prompt);
}

fn dispatch_pending_step_up_action(action: PendingStepUpAction, step_up_token: String) {
    // O modal já fechou: o foco volta ao controle de origem antes do envio.
    render_now();
    focus_step_up_opener();
    match action {
        PendingStepUpAction::AdminUserRole { id, role } => {
            spawn_admin_user_role(id, role, step_up_token);
        }
        PendingStepUpAction::AdminUserStatus { id, status } => {
            spawn_admin_user_status(id, status, step_up_token);
        }
        PendingStepUpAction::AdminInviteCreate { payload } => {
            spawn_admin_invite_create(payload, step_up_token);
        }
        PendingStepUpAction::CredentialSave { body, csrf } => {
            with_app(|app| app.begin_credential_submit());
            render_preserving_focus();
            spawn_save_credential_body(body, csrf, step_up_token);
        }
        PendingStepUpAction::CredentialDelete { id } => {
            spawn_delete_credential(id, step_up_token);
        }
        PendingStepUpAction::PasswordChange { body, csrf } => {
            spawn_password_change_body(body, csrf, step_up_token);
        }
        PendingStepUpAction::BackupCreate => {
            spawn_backup_create(step_up_token);
        }
        PendingStepUpAction::BackupRestore { name } => {
            spawn_backup_restore(name, step_up_token);
        }
        PendingStepUpAction::MfaRotateStart => {
            spawn_mfa_rotate(MfaRotateRequest::start_after_step_up(), step_up_token);
        }
        PendingStepUpAction::MfaRecoveryCodes => {
            spawn_mfa_rotate(MfaRotateRequest::regenerate_recovery_codes(), step_up_token);
        }
        PendingStepUpAction::OwnershipTransfer { target } => {
            spawn_ownership_transfer(target, step_up_token);
        }
        PendingStepUpAction::SystemUpdateApply => {
            apply_system_update(step_up_token);
        }
        PendingStepUpAction::SystemUpdateRollback => {
            rollback_system_update(step_up_token);
        }
        PendingStepUpAction::SystemUpdateSettings => {
            save_system_update_settings(step_up_token);
        }
    }
}

/// Executa uma requisição `fetch` com cookies `same-origin`, `cache: no-store`,
/// e opcionalmente `X-CSRF-Token`, `If-Match` e `X-Step-Up-Token`.
/// Zeroiza o buffer `body` imediatamente após passá-lo ao `RequestInit` (e em
/// qualquer retorno antecipado de erro via `Drop`).
async fn http_request_full(
    method: &str,
    url: &str,
    body: Option<String>,
    csrf: Option<&str>,
    if_match: Option<&str>,
    step_up_token: Option<&str>,
) -> Result<HttpOutcome, String> {
    let result = http_request_raw(method, url, body, csrf, if_match, step_up_token).await;
    match &result {
        Ok(outcome) if outcome.status >= 500 => log_warn(&format!(
            "ATRIUM: {method} {} -> {}",
            loggable_route(url),
            outcome.status
        )),
        Ok(_) => {}
        Err(_) => log_warn(&format!(
            "ATRIUM: {method} {} -> sem resposta",
            loggable_route(url)
        )),
    }
    result
}

async fn http_request_raw(
    method: &str,
    url: &str,
    body: Option<String>,
    csrf: Option<&str>,
    if_match: Option<&str>,
    step_up_token: Option<&str>,
) -> Result<HttpOutcome, String> {
    let mut body_guard = ScrubOptString(body);
    let win = window().ok_or_else(|| "window indisponível".to_string())?;
    let init = RequestInit::new();
    init.set_method(method);
    init.set_mode(RequestMode::SameOrigin);
    init.set_cache(RequestCache::NoStore);
    init.set_credentials(RequestCredentials::SameOrigin);
    let headers = Headers::new().map_err(js_error_text)?;
    headers
        .set("Accept", "application/json")
        .map_err(js_error_text)?;
    if let Some(mut raw) = body_guard.0.take() {
        init.set_body(&JsValue::from_str(&raw));
        scrub_string(&mut raw);
        headers
            .set("Content-Type", "application/json")
            .map_err(js_error_text)?;
    }
    if let Some(csrf) = csrf {
        if !csrf.trim().is_empty() {
            headers.set("X-CSRF-Token", csrf).map_err(js_error_text)?;
        }
    }
    if let Some(if_match) = if_match {
        if !if_match.trim().is_empty() {
            headers.set("If-Match", if_match).map_err(js_error_text)?;
        }
    }
    if let Some(step_up) = step_up_token {
        if !step_up.trim().is_empty() {
            headers
                .set("X-Step-Up-Token", step_up)
                .map_err(js_error_text)?;
        }
    }
    init.set_headers(&headers);
    let request = Request::new_with_str_and_init(url, &init).map_err(js_error_text)?;
    let promise = win.fetch_with_request(&request);
    let value = JsFuture::from(promise)
        .await
        .map_err(|error| format!("fetch recusado ({})", js_error_text(error)))?;
    let response: Response = value
        .dyn_into()
        .map_err(|_| "resposta HTTP inválida".to_string())?;
    let status = response.status();
    let retry_after = response.headers().get("Retry-After").ok().flatten();
    let etag = response.headers().get("ETag").ok().flatten();
    let text_promise = response.text().map_err(js_error_text)?;
    let text_value = JsFuture::from(text_promise).await.map_err(js_error_text)?;
    let body = text_value.as_string().unwrap_or_default();
    Ok(HttpOutcome {
        status,
        body,
        retry_after,
        etag,
    })
}

/// Executa uma requisição `fetch` com cookies `same-origin`, `cache: no-store`,
/// e opcionalmente `X-CSRF-Token` e `If-Match`.
async fn http_request_with_headers(
    method: &str,
    url: &str,
    body: Option<String>,
    csrf: Option<&str>,
    if_match: Option<&str>,
) -> Result<HttpOutcome, String> {
    http_request_full(method, url, body, csrf, if_match, None).await
}

/// Executa uma requisição `fetch` com cookies `same-origin`, `cache: no-store`
/// e, quando informado, o cabeçalho `X-CSRF-Token`.
async fn http_request(
    method: &str,
    url: &str,
    body: Option<String>,
    csrf: Option<&str>,
) -> Result<HttpOutcome, String> {
    http_request_full(method, url, body, csrf, None, None).await
}

fn clear_pending_pfx() {
    PENDING_PFX.with(|cell| {
        if let Some((_, mut encoded)) = cell.borrow_mut().take() {
            scrub_string(&mut encoded);
        }
    });
}

fn clear_all_pending_secrets() {
    clear_pending_pfx();
    clear_pending_cnis();
    clear_pending_qr_totp();
    clear_pending_document();
    clear_pending_step_up_action();
}

fn clear_pending_cnis() {
    PENDING_CNIS_FILE.with(|cell| {
        if let Some((_, _, mut encoded)) = cell.borrow_mut().take() {
            scrub_string(&mut encoded);
        }
    });
}

fn clear_pending_qr_totp() {
    PENDING_QR_TOTP.with(|cell| {
        if let Some(mut secret) = cell.borrow_mut().take() {
            scrub_string(&mut secret);
        }
    });
}

fn clear_pending_document() {
    PENDING_DOCUMENT.with(|cell| {
        if let Some((_, _, mut encoded)) = cell.borrow_mut().take() {
            scrub_string(&mut encoded);
        }
    });
}

fn http_error(outcome: &HttpOutcome) -> ApiError {
    map_status_with_retry_after(
        outcome.status,
        &outcome.body,
        outcome.retry_after.as_deref(),
    )
    .unwrap_or_else(|| ApiError::Server(outcome.status, String::new()))
}

fn apply_http_failure(status: u16, body: &str, retry_after: Option<&str>) {
    let Some(error) = map_status_with_retry_after(status, body, retry_after) else {
        return;
    };
    with_app(|app| app.apply_api_error(&error));
}

// ---------------------------------------------------------------------------
// Leitura de campos do DOM (valores sensíveis nunca são re-renderizados)
// ---------------------------------------------------------------------------

fn input_value(form: &Element, selector: &str) -> String {
    form.query_selector(selector)
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
        .map(|input| input.value())
        .unwrap_or_default()
}

fn textarea_value(form: &Element, selector: &str) -> String {
    form.query_selector(selector)
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
        .map(|area| area.value())
        .unwrap_or_default()
}

fn input_checked(form: &Element, selector: &str) -> bool {
    form.query_selector(selector)
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
        .is_some_and(|input| input.checked())
}

fn clear_input_value(form: &Element, selector: &str) {
    if let Some(input) = form
        .query_selector(selector)
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
    {
        input.set_value("");
    }
}

fn clear_textarea_value(form: &Element, selector: &str) {
    if let Some(area) = form
        .query_selector(selector)
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
    {
        area.set_value("");
    }
}

// ---------------------------------------------------------------------------
// Fluxos assíncronos
// ---------------------------------------------------------------------------

fn json_body<T: serde::Serialize>(payload: &T) -> Option<String> {
    serde_json::to_string(payload).ok()
}

/// Relógio do navegador em ms Unix (usado para checar expiração do desafio).
fn now_ms() -> u64 {
    let value = js_sys::Date::now();
    if value.is_finite() && value > 0.0 {
        value as u64
    } else {
        0
    }
}

fn new_record_id(prefix: &str) -> String {
    let mut bytes = [0u8; 8];
    let filled = web_sys::window()
        .and_then(|window| window.crypto().ok())
        .and_then(|crypto| crypto.get_random_values_with_u8_array(&mut bytes).ok())
        .is_some();
    if !filled {
        bytes.fill_with(|| (js_sys::Math::random() * 256.0) as u8);
    }
    let suffix: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{prefix}-{}-{suffix}", now_ms())
}

/// Aplica uma resposta de sessão autenticada (login ou setup/verify), sem
/// duplicar segredos: CSRF e códigos de recuperação ficam só em memória.
fn apply_session_success(session: AuthSessionResponse) -> bool {
    clear_all_pending_secrets();
    let Some(user) = session.user else {
        with_app(|app| app.auth_failed("Não foi possível entrar. Tente novamente."));
        return false;
    };
    let recovery = session.recovery_codes.clone();
    let trusted = session.trusted_device.unwrap_or(false);
    with_app(|app| {
        app.auth_signed_in(user, session.csrf_token.clone());
        app.set_trusted_device(trusted);
        if !recovery.is_empty() {
            app.set_recovery_codes(recovery);
        }
    });
    apply_pending_deep_link_if_authenticated();
    if with_app(|app| app.screen) == Screen::Acesso {
        // O login feito na própria tela não passa pela navegação que carrega a aba.
        maybe_load_screen_data();
    }
    true
}

fn finish_async() {
    render_preserving_focus();
}

/// Carrega `/api/state` e aplica as coleções reais (ou o fallback honesto).
async fn load_state() {
    fetch_state(false).await;
}

/// `keep_on_failure` é a releitura após gravar. Preserva o que está na tela quando
/// a leitura falha: após um conflito, o texto digitado não pode ser trocado pela
/// demonstração.
async fn fetch_state(keep_on_failure: bool) {
    let epoch = current_auth_epoch();
    let result = http_request("GET", STATE_PATH, None, None).await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => match parse_state(&outcome.body) {
            Ok(loaded) => {
                let loaded = loaded.with_etag(outcome.etag);
                with_app(|app| {
                    if keep_on_failure {
                        app.api_reread_state(loaded);
                    } else {
                        app.api_loaded_state(loaded);
                    }
                });
            }
            Err(_) if keep_on_failure => {}
            Err(error) => with_app(|app| app.state_load_failed(&error)),
        },
        Ok(outcome) => {
            let error = http_error(&outcome);
            if outcome.status == 401 {
                clear_all_pending_secrets();
                with_app(|app| app.auth_signed_out(Some(SESSION_ENDED.to_string())));
                emit_cross_tab_logout();
            } else if keep_on_failure {
                return;
            }
            with_app(|app| app.state_load_failed(&error));
        }
        Err(_) if keep_on_failure => {}
        Err(_) => with_app(|app| app.api_fallback_demo(CONNECTION_FAILED)),
    }
}

async fn run_reload_state() {
    let connected = with_app(|app| app.api.connected());
    if connected {
        load_state().await;
        finish_async();
    } else {
        probe_api().await;
        finish_async();
    }
}

fn spawn_reload_state() {
    wasm_bindgen_futures::spawn_local(async move {
        run_reload_state().await;
    });
}

async fn run_save_state(plan: StateSaveRequestPlan) {
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| app.csrf_token.clone());
    let Some(body) = json_body(&plan.request) else {
        with_app(|app| {
            app.state_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()), false)
        });
        finish_async();
        return;
    };
    let mut announced: Option<&'static str> = None;
    let result = http_request_with_headers(
        "POST",
        STATE_PATH,
        Some(body),
        csrf.as_deref(),
        plan.if_match.as_deref(),
    )
    .await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_state_save_response(&outcome.body) {
                Ok(saved) => {
                    let deleted = with_app(|app| {
                        let deleted = app.pending_delete.is_some();
                        app.state_mutation_saved(plan.next_raw_state, &saved, outcome.etag);
                        deleted
                    });
                    // Excluir pode mudar o escopo do que estava ligado: sem ler
                    // de novo, a próxima gravação enviaria o escopo antigo.
                    if deleted {
                        fetch_state(true).await;
                    }
                    announced = Some("Alteração salva no servidor.");
                }
                Err(error) => {
                    with_app(|app| app.state_mutation_failed(&error, false));
                }
            }
        }
        Ok(outcome) => {
            let error = map_state_mutation_error(
                outcome.status,
                &outcome.body,
                outcome.retry_after.as_deref(),
            );
            let expired = outcome.status == 401;
            if expired {
                clear_all_pending_secrets();
            }
            with_app(|app| app.state_mutation_failed(&error, expired));
            if expired {
                emit_cross_tab_logout();
            } else if matches!(error, ApiError::Conflict(_)) {
                fetch_state(true).await;
            }
        }
        Err(detail) => {
            with_app(|app| app.state_mutation_failed(&ApiError::Unavailable(detail), false));
        }
    }
    finish_async();
    if with_app(|app| app.cadastro_form_error.is_some()) {
        focus_cadastro_error();
    } else if !with_app(|app| app.cadastro_form_open()) {
        focus_id_or_title("page-title");
    }
    if let Some(msg) = announced {
        announce(msg);
    }
}

fn spawn_state_mutation(plan: StateSaveRequestPlan) {
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        run_save_state(plan).await;
    });
}

async fn run_login(username: String, password: String, code: Option<String>, trust_browser: bool) {
    let payload =
        LoginRequest::new(&username, &password, code.as_deref()).with_trust_browser(trust_browser);
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed(SEND_FAILED));
        finish_async();
        return;
    };
    match http_request("POST", AUTH_LOGIN_PATH, Some(body), None).await {
        Ok(outcome) => {
            // Challenge de segundo fator pode vir com 2xx ou erro: decidir
            // antes de tratar o status como sucesso.
            if login_requires_mfa(&outcome.body) {
                with_app(|app| app.auth_requires_totp(&username));
            } else if (200..300).contains(&outcome.status) {
                match parse_auth_session(&outcome.body) {
                    Ok(session) => {
                        if apply_session_success(session) {
                            load_state().await;
                            if with_app(|app| app.is_authenticated()) {
                                load_workspaces().await;
                            }
                        }
                    }
                    Err(error) => with_app(|app| app.auth_failed(error.message())),
                }
            } else {
                let error = http_error(&outcome);
                with_app(|app| app.auth_failed(error.message()));
            }
        }
        Err(_) => with_app(|app| app.auth_failed(CONNECTION_FAILED)),
    }
    finish_async();
}

async fn run_setup(payload: SetupRequest) {
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed(SEND_FAILED));
        finish_async();
        return;
    };
    match http_request("POST", AUTH_SETUP_PATH, Some(body), None).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_setup_response(&outcome.body) {
                Ok(SetupResponse::Challenge(challenge)) => {
                    with_app(|app| app.auth_setup_challenge(challenge));
                }
                Ok(SetupResponse::Session(session)) => {
                    if apply_session_success(session) {
                        load_state().await;
                        if with_app(|app| app.is_authenticated()) {
                            load_workspaces().await;
                        }
                    }
                }
                Err(error) => with_app(|app| app.auth_failed(error.message())),
            }
        }
        Ok(outcome) => {
            let error = http_error(&outcome);
            let message = error.message();
            let code = error_code(&outcome.body);
            if outcome.status == 409 && code.as_deref() == Some("ALREADY_CONFIGURED") {
                with_app(|app| {
                    app.auth_configured = Some(true);
                    app.set_auth_mode(AuthMode::Login);
                    app.auth_failed(message);
                });
            } else {
                with_app(|app| app.auth_failed(message));
            }
        }
        Err(_) => with_app(|app| app.auth_failed(CONNECTION_FAILED)),
    }
    finish_async();
}

async fn run_setup_verify(setup_token: String, code: Option<String>, skip_mfa: bool) {
    let payload = if skip_mfa {
        SetupVerifyRequest::skip_mfa(&setup_token)
    } else {
        SetupVerifyRequest::with_code(&setup_token, code.as_deref().unwrap_or(""))
    };
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed(SEND_FAILED));
        finish_async();
        return;
    };
    match http_request("POST", AUTH_SETUP_VERIFY_PATH, Some(body), None).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_auth_session(&outcome.body) {
                Ok(session) => {
                    if apply_session_success(session) {
                        load_state().await;
                        if with_app(|app| app.is_authenticated()) {
                            load_workspaces().await;
                        }
                    }
                }
                Err(error) => with_app(|app| app.auth_failed(error.message())),
            }
        }
        Ok(outcome) => {
            let error = http_error(&outcome);
            let message = error.message();
            let code = error_code(&outcome.body);
            let lower = message.to_lowercase();
            let expired_or_locked = (outcome.status == 401 && lower.contains("expir"))
                || outcome.status == 429
                || code.as_deref() == Some("SETUP_EXPIRED");
            with_app(|app| {
                if expired_or_locked && !app.is_setup_demo_preview() {
                    app.auth_setup_expired(message);
                } else {
                    app.auth_failed(message);
                }
            });
        }
        Err(_) => with_app(|app| app.auth_failed(CONNECTION_FAILED)),
    }
    finish_async();
}

async fn run_forgot(identifier: String) {
    let payload = ForgotPasswordRequest { identifier };
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed(SEND_FAILED));
        finish_async();
        return;
    };
    match http_request("POST", AUTH_FORGOT_PATH, Some(body), None).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            let message = serde_json::from_str::<serde_json::Value>(&outcome.body)
                .ok()
                .and_then(|value| {
                    value
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                })
                .unwrap_or_else(|| {
                    "Se a conta existir, você receberá um link por e-mail.".to_string()
                });
            with_app(|app| {
                app.auth_busy = false;
                app.auth_notice = Some(message);
                app.auth_form.identifier.clear();
            });
        }
        Ok(outcome) => {
            let error = http_error(&outcome);
            let message = if outcome.status == 404 {
                "Recuperação de senha indisponível neste servidor (404).".to_string()
            } else {
                error.message()
            };
            with_app(|app| app.auth_failed(message));
        }
        Err(_) => with_app(|app| app.auth_failed(CONNECTION_FAILED)),
    }
    finish_async();
}

async fn run_reset(token: String, password: String) {
    let payload = ResetPasswordRequest {
        token,
        new_password: password,
    };
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed(SEND_FAILED));
        finish_async();
        return;
    };
    match http_request("POST", AUTH_RESET_PATH, Some(body), None).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => with_app(|app| {
            app.auth_busy = false;
            app.auth_form.clear_secrets();
            app.auth_mode = AuthMode::Login;
            app.auth_notice = Some("Senha redefinida. Entre com a nova senha.".to_string());
        }),
        Ok(outcome) => {
            let error = http_error(&outcome);
            let message = if outcome.status == 404 {
                "Redefinição de senha indisponível neste servidor (404).".to_string()
            } else {
                error.message()
            };
            with_app(|app| app.auth_failed(message));
        }
        Err(_) => with_app(|app| app.auth_failed(CONNECTION_FAILED)),
    }
    finish_async();
}

/// Limpa RAM, DOM e demais abas antes de falar com o servidor: um backend lento
/// ou travado não pode manter dados do escritório na tela. A resposta só ajusta
/// a mensagem exibida.
async fn run_logout() {
    let csrf = with_app(|app| app.csrf_token.take());
    scrub_after_logout("Saindo…");
    let epoch = current_auth_epoch();
    render_now();

    let result = http_request(
        "POST",
        AUTH_LOGOUT_PATH,
        Some("{}".to_string()),
        csrf.as_deref(),
    )
    .await;
    if let Some(mut token) = csrf {
        scrub_string(&mut token);
    }
    if current_auth_epoch() != epoch {
        // Novo login (ou outro encerramento) já assumiu o estado da aba.
        return;
    }
    if with_app(|app| app.is_authenticated()) {
        // Uma sondagem atendida antes do encerramento repôs a sessão.
        scrub_after_logout("Sessão encerrada.");
    } else {
        // Outra aba recarregada durante a requisição ainda viu a sessão válida.
        emit_cross_tab_logout();
    }
    let failure = match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            with_app(|app| app.auth_notice = Some("Sessão encerrada.".to_string()));
            None
        }
        Ok(outcome) if outcome.status == 401 => {
            with_app(|app| app.auth_notice = Some("Sessão encerrada.".to_string()));
            None
        }
        Ok(outcome) => Some(http_error(&outcome).message()),
        Err(_) => Some(CONNECTION_FAILED.to_string()),
    }
    .map(|reason| {
        format!("Os dados desta aba foram limpos. O servidor não confirmou a saída. {reason}")
    });
    if let Some(message) = failure {
        with_app(|app| {
            app.auth_notice = None;
            app.api_unauthenticated(message.clone());
            app.auth_failed(message);
        });
    }
    finish_async();
}

fn scrub_after_logout(message: &str) {
    clear_all_pending_secrets();
    with_app(|app| {
        app.auth_signed_out(Some(message.to_string()));
        app.api_unauthenticated("Sessão encerrada.");
    });
    emit_cross_tab_logout();
}

async fn run_revoke_trusted_device() {
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| app.csrf_token.clone());
    let mut announced: Option<&'static str> = None;
    let result = http_request(
        "POST",
        AUTH_TRUSTED_DEVICE_REVOKE_PATH,
        Some("{}".to_string()),
        csrf.as_deref(),
    )
    .await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_revoke_trusted_device(&outcome.body) {
                Ok(parsed) => {
                    with_app(|app| app.trusted_device_revoked(parsed.revoked));
                    announced = Some("Dispositivo removido.");
                }
                Err(error) => {
                    with_app(|app| app.revoke_trusted_device_failed(error.message()));
                }
            }
        }
        Ok(outcome) if outcome.status == 401 => {
            let error = http_error(&outcome);
            clear_all_pending_secrets();
            with_app(|app| {
                app.auth_signed_out(None);
                app.api_unauthenticated(error.message());
                app.auth_failed(error.message());
            });
            emit_cross_tab_logout();
        }
        Ok(outcome) => {
            let error = http_error(&outcome);
            with_app(|app| app.revoke_trusted_device_failed(error.message()));
        }
        Err(_) => {
            with_app(|app| app.revoke_trusted_device_failed(CONNECTION_FAILED));
        }
    }
    finish_async();
    if let Some(msg) = announced {
        announce(msg);
    }
}

fn spawn_login(username: String, password: String, code: Option<String>, trust_browser: bool) {
    wasm_bindgen_futures::spawn_local(async move {
        run_login(username, password, code, trust_browser).await;
    });
}

fn spawn_revoke_trusted_device() {
    wasm_bindgen_futures::spawn_local(async move {
        run_revoke_trusted_device().await;
    });
}

fn spawn_trusted_devices_load() {
    if !with_app(|app| app.is_authenticated()) {
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| app.trusted_devices_loading());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request("GET", AUTH_TRUSTED_DEVICES_PATH, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_trusted_devices(&outcome.body) {
                    Ok(items) => with_app(|app| app.trusted_devices_loaded(items)),
                    Err(err) => with_app(|app| app.trusted_devices_load_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.trusted_devices_load_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.trusted_devices_load_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

/// Revoga um dispositivo da lista (`Some(id)`) ou todos os da conta (`None`).
fn spawn_trusted_devices_revoke(id: Option<String>) {
    if !with_app(|app| app.is_authenticated() && !app.trusted_devices_busy) {
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_trusted_devices_revoke();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = match &id {
            Some(id) => {
                http_request("DELETE", &trusted_device_path(id), None, csrf.as_deref()).await
            }
            None => {
                http_request(
                    "POST",
                    AUTH_TRUSTED_DEVICES_REVOKE_ALL_PATH,
                    Some("{}".to_string()),
                    csrf.as_deref(),
                )
                .await
            }
        };
        if current_auth_epoch() != epoch {
            return;
        }
        let mut announced = None;
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                with_app(|app| app.trusted_devices_revoked(id.as_deref()));
                announced = with_app(|app| app.trusted_devices_notice.clone());
            }
            Ok(outcome) => {
                let message = http_error(&outcome).message();
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.trusted_devices_revoke_failed(message));
                }
            }
            Err(_) => with_app(|app| app.trusted_devices_revoke_failed(CONNECTION_FAILED)),
        }
        finish_async();
        if let Some(message) = announced {
            announce(&message);
        }
    });
}

fn spawn_setup(payload: SetupRequest) {
    wasm_bindgen_futures::spawn_local(async move {
        run_setup(payload).await;
    });
}

fn spawn_setup_verify(setup_token: String, code: Option<String>, skip_mfa: bool) {
    wasm_bindgen_futures::spawn_local(async move {
        run_setup_verify(setup_token, code, skip_mfa).await;
    });
}

fn spawn_forgot(identifier: String) {
    wasm_bindgen_futures::spawn_local(async move {
        run_forgot(identifier).await;
    });
}

fn spawn_reset(token: String, password: String) {
    wasm_bindgen_futures::spawn_local(async move {
        run_reset(token, password).await;
    });
}

fn spawn_logout() {
    wasm_bindgen_futures::spawn_local(async move {
        run_logout().await;
    });
}

// ----- Cofre judicial -----

/// Falha do cofre: 401 encerra a sessão local (a UI não pode continuar
/// exibindo “Sessão ativa” com credencial inválida); os demais status ficam
/// duráveis no estado do cofre.
fn credential_http_failure(outcome: &HttpOutcome) {
    let error = http_error(outcome);
    let expired = matches!(&error, ApiError::Unauthorized { .. });
    if expired {
        clear_all_pending_secrets();
    }
    with_app(|app| {
        if expired {
            app.session_expired(SESSION_ENDED);
        }
        app.credentials_failed(&error);
    });
    if expired {
        emit_cross_tab_logout();
    }
}

async fn load_credentials() {
    let epoch = current_auth_epoch();
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        with_app(|app| {
            app.credential_failed(ADMIN_SIGN_IN_FIRST);
        });
        finish_async();
        return;
    }
    with_app(|app| app.credentials_loading());
    render_preserving_focus();
    let result = http_request("GET", JUDICIAL_CREDENTIALS_PATH, None, None).await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_credentials(&outcome.body) {
                Ok(items) => with_app(|app| app.credentials_loaded(items)),
                Err(error) => with_app(|app| app.credentials_failed(&error)),
            }
        }
        Ok(outcome) => credential_http_failure(&outcome),
        Err(detail) => with_app(|app| app.credentials_failed(&ApiError::Unavailable(detail))),
    }
    finish_async();
}

fn spawn_credentials_load() {
    wasm_bindgen_futures::spawn_local(async move {
        load_credentials().await;
    });
}

fn credential_mutation_http_failure(outcome: &HttpOutcome) {
    let error = http_error(outcome);
    let code = error_code(&outcome.body);
    if matches!(&error, ApiError::Unauthorized { .. }) {
        clear_all_pending_secrets();
        with_app(|app| {
            app.session_expired(SESSION_ENDED);
            app.credentials_failed(&error);
        });
        emit_cross_tab_logout();
        return;
    }
    with_app(|app| app.credential_mutation_failed(&error, code.as_deref()));
}

async fn run_save_credential_body(
    mut body_guard: ScrubOptString,
    csrf: Option<String>,
    mut step_up_token: String,
) {
    let epoch = current_auth_epoch();
    let Some(body) = body_guard.0.take() else {
        scrub_string(&mut step_up_token);
        with_app(|app| app.credential_failed(SEND_FAILED));
        finish_async();
        announce("Não foi possível salvar a credencial.");
        return;
    };
    let mut saved_ok = false;
    let result = http_request_full(
        "POST",
        JUDICIAL_CREDENTIALS_PATH,
        Some(body),
        csrf.as_deref(),
        None,
        Some(&step_up_token),
    )
    .await;
    scrub_string(&mut step_up_token);
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            if outcome.body.trim().is_empty() {
                saved_ok = true;
                with_app(|app| app.credential_submitted(None, None, None));
            } else {
                match parse_credential_saved(&outcome.body) {
                    Ok(saved) => {
                        saved_ok = true;
                        with_app(|app| {
                            app.credential_submitted(
                                saved.metadata,
                                saved.qr_data_url,
                                saved.otpauth_uri,
                            )
                        });
                    }
                    Err(_) => with_app(|app| {
                        app.credential_failed("Não foi possível confirmar se a credencial foi salva. Confira a lista antes de repetir.")
                    }),
                }
            }
        }
        Ok(outcome) => credential_mutation_http_failure(&outcome),
        Err(detail) => {
            with_app(|app| app.credential_mutation_failed(&ApiError::Unavailable(detail), None))
        }
    }
    if saved_ok {
        if with_app(|app| app.is_authenticated() && app.screen == Screen::Credenciais) {
            replace_deep_link();
        }
        load_credentials().await;
        announce("Credencial salva.");
    } else {
        finish_async();
        announce("Não foi possível salvar a credencial.");
    }
}

fn spawn_save_credential_body(body: ScrubOptString, csrf: Option<String>, step_up_token: String) {
    wasm_bindgen_futures::spawn_local(async move {
        run_save_credential_body(body, csrf, step_up_token).await;
    });
}

async fn run_delete_credential(id: String, mut step_up_token: String) {
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| app.csrf_token.clone());
    let path = credential_delete_path(&id);
    let mut deleted_ok = false;
    let result = http_request_full(
        "DELETE",
        &path,
        None,
        csrf.as_deref(),
        None,
        Some(&step_up_token),
    )
    .await;
    scrub_string(&mut step_up_token);
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            deleted_ok = true;
            with_app(|app| app.credential_deleted(&id));
        }
        Ok(outcome) => credential_mutation_http_failure(&outcome),
        Err(detail) => {
            with_app(|app| app.credential_mutation_failed(&ApiError::Unavailable(detail), None))
        }
    }
    finish_async();
    announce(if deleted_ok {
        "Credencial removida."
    } else {
        "Não foi possível remover a credencial."
    });
}

fn spawn_delete_credential(id: String, step_up_token: String) {
    wasm_bindgen_futures::spawn_local(async move {
        run_delete_credential(id, step_up_token).await;
    });
}

async fn run_totp_verify(id: String, payload: TotpVerifyRequest, csrf: Option<String>) {
    let epoch = current_auth_epoch();
    let Some(body) = json_body(&payload) else {
        with_app(|app| {
            app.credential_totp_verify_failed(&ApiError::Validation(SEND_FAILED.to_string()))
        });
        finish_async();
        return;
    };
    drop(payload);
    let path = credential_totp_verify_path(&id);
    let result = http_request("POST", &path, Some(body), csrf.as_deref()).await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_totp_verify_response(&outcome.body) {
                Ok(result) => {
                    let message = result.message.unwrap_or_else(|| {
                        if result.valid {
                            "Código confirmado.".to_string()
                        } else {
                            "Código incorreto.".to_string()
                        }
                    });
                    with_app(|app| app.credential_totp_verified(result.valid, message));
                }
                Err(error) => with_app(|app| app.credential_totp_verify_failed(&error)),
            }
        }
        Ok(outcome) => {
            let error = http_error(&outcome);
            let code = error_code(&outcome.body);
            if outcome.status == 401 {
                clear_all_pending_secrets();
                with_app(|app| app.session_expired(SESSION_ENDED));
                emit_cross_tab_logout();
            }
            with_app(|app| app.credential_totp_verify_failed_with_code(&error, code.as_deref()));
        }
        Err(detail) => {
            with_app(|app| app.credential_totp_verify_failed(&ApiError::Unavailable(detail)));
        }
    }
    finish_async();
}

fn spawn_totp_verify(id: String, payload: TotpVerifyRequest, csrf: Option<String>) {
    wasm_bindgen_futures::spawn_local(async move {
        run_totp_verify(id, payload, csrf).await;
    });
}

async fn run_collector_diagnose(payload: DiagnoseRequest, csrf: Option<String>) {
    let epoch = current_auth_epoch();
    let Some(body) = json_body(&payload) else {
        with_app(|app| {
            app.collector_diagnose_failed(&ApiError::Validation(SEND_FAILED.to_string()))
        });
        finish_async();
        return;
    };
    drop(payload);
    let result = http_request(
        "POST",
        JUDICIAL_COLLECTORS_DIAGNOSE_PATH,
        Some(body),
        csrf.as_deref(),
    )
    .await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_collector_diagnose_response(&outcome.body) {
                Ok(result) => with_app(|app| app.collector_diagnose_completed(result)),
                Err(error) => with_app(|app| app.collector_diagnose_failed(&error)),
            }
        }
        Ok(outcome) => {
            let error = http_error(&outcome);
            if outcome.status == 401 {
                clear_all_pending_secrets();
                with_app(|app| app.session_expired(SESSION_ENDED));
                emit_cross_tab_logout();
            }
            with_app(|app| app.collector_diagnose_failed(&error));
        }
        Err(detail) => {
            with_app(|app| app.collector_diagnose_failed(&ApiError::Unavailable(detail)));
        }
    }
    finish_async();
}

fn spawn_collector_diagnose(payload: DiagnoseRequest, csrf: Option<String>) {
    wasm_bindgen_futures::spawn_local(async move {
        run_collector_diagnose(payload, csrf).await;
    });
}

/// Lê o PFX escolhido no seletor de arquivo como bytes e guarda apenas o
/// base64 em memória; o conteúdo nunca é exibido. A extensão e o limite de
/// 1 MiB são validados antes (o backend continua sendo a autoridade).
fn handle_pfx_file(input: &HtmlInputElement) {
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        clear_pending_pfx();
        input.set_value("");
        with_app(|app| app.credential_failed(ADMIN_SIGN_IN_FIRST));
        render_preserving_focus();
        return;
    }
    let Some(files) = input.files() else { return };
    let Some(file) = files.get(0) else { return };
    let Some(name) = normalize_pfx_file_name(&file.name()) else {
        input.set_value("");
        with_app(|app| app.credential_failed("Selecione um certificado .pfx ou .p12."));
        render_preserving_focus();
        return;
    };
    if file.size() > MAX_PFX_BYTES as f64 {
        clear_pending_pfx();
        input.set_value("");
        with_app(|app| {
            app.credential_failed("O certificado passa de 1 MB. Escolha outro arquivo.")
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    let promise = web_sys::Blob::array_buffer(file.unchecked_ref::<web_sys::Blob>());
    wasm_bindgen_futures::spawn_local(async move {
        match JsFuture::from(promise).await {
            Ok(buffer) => {
                let mut bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                if current_auth_epoch() != epoch {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    return;
                }
                if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    clear_pending_pfx();
                    return;
                }
                if bytes.len() > MAX_PFX_BYTES {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    clear_pending_pfx();
                    with_app(|app| {
                        app.credential_failed("O certificado passa de 1 MB. Escolha outro arquivo.")
                    });
                    render_preserving_focus();
                    return;
                }
                let size_bytes = bytes.len();
                let encoded = encode_base64(&bytes);
                bytes.fill(0);
                std::hint::black_box(&bytes);
                PENDING_PFX.with(|cell| {
                    if let Some((_, mut prev)) = cell.borrow_mut().replace((name.clone(), encoded))
                    {
                        scrub_string(&mut prev);
                    }
                });
                with_app(|app| app.set_credential_pfx_loaded(name, size_bytes));
                render_preserving_focus();
                announce("Certificado selecionado.");
            }
            Err(_) => {
                if current_auth_epoch() != epoch {
                    return;
                }
                if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
                    clear_pending_pfx();
                    return;
                }
                with_app(|app| {
                    app.credential_failed(
                        "Não foi possível ler o arquivo. Tente novamente.".to_string(),
                    )
                });
                render_preserving_focus();
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Ações e formulários
// ---------------------------------------------------------------------------

fn submit_auth(form: &Element) {
    let mode = form.get_attribute("data-mode").unwrap_or_default();
    let username = input_value(form, "input[name=\"username\"]");
    let password = input_value(form, "input[name=\"password\"]");
    let totp = input_value(form, "input[name=\"totp\"]");
    match mode.as_str() {
        "login" => {
            let trust_browser = input_checked(form, "#auth-trust-browser");
            clear_input_value(form, "input[name=\"password\"]");
            clear_input_value(form, "input[name=\"totp\"]");
            let code = if totp.trim().is_empty() {
                None
            } else {
                Some(totp)
            };
            with_app(|app| {
                app.auth_form.username = username.clone();
                app.auth_form.password = password.clone();
                app.auth_form.trust_browser = trust_browser;
                app.begin_auth_submit();
            });
            render_now();
            spawn_login(username, password, code, trust_browser);
        }
        "totp" => {
            let trust_browser = input_checked(form, "#auth-trust-browser");
            clear_input_value(form, "input[name=\"password\"]");
            clear_input_value(form, "input[name=\"totp\"]");
            let stored = with_app(|app| app.auth_form.password.clone());
            let effective = if password.is_empty() {
                stored
            } else {
                password
            };
            with_app(|app| {
                app.auth_form.password = effective.clone();
                app.auth_form.totp_code = totp.clone();
                app.auth_form.trust_browser = trust_browser;
                app.begin_auth_submit();
            });
            render_now();
            spawn_login(username, effective, Some(totp), trust_browser);
        }
        "setup" => {
            let display_name = input_value(form, "input[name=\"display-name\"]");
            let email = input_value(form, "input[name=\"email\"]");
            let confirm = input_value(form, "input[name=\"confirm-password\"]");
            let oab = input_value(form, "input[name=\"oab\"]");
            let oab_uf = input_value(form, "input[name=\"oab-uf\"]");
            let enable_monitoring = input_checked(form, "#auth-enable-monitoring");
            let bootstrap_token = input_value(form, "input[name=\"bootstrap-token\"]");
            with_app(|app| {
                app.auth_form.username = username.clone();
                app.auth_form.display_name = display_name.clone();
                app.auth_form.email = email.clone();
                app.auth_form.oab = oab.clone();
                app.auth_form.oab_uf = oab_uf.clone();
                app.auth_form.enable_monitoring = enable_monitoring;
                app.auth_form.bootstrap_token = bootstrap_token.clone();
                app.begin_auth_submit();
            });
            if password != confirm {
                with_app(|app| app.auth_failed("As senhas não são iguais."));
                render_now();
                return;
            }
            render_now();
            spawn_setup(
                SetupRequest {
                    username,
                    display_name,
                    email,
                    password,
                    confirm_password: Some(confirm),
                    oab: if oab.trim().is_empty() {
                        None
                    } else {
                        Some(oab)
                    },
                    oab_uf: if oab_uf.trim().is_empty() {
                        None
                    } else {
                        Some(oab_uf)
                    },
                    enable_monitoring,
                    bootstrap_token: None,
                }
                .with_bootstrap_token(Some(&bootstrap_token)),
            );
        }
        "setup-verify" => {
            let mut setup_code = input_value(form, "input[name=\"setup-code\"]");
            clear_input_value(form, "input[name=\"setup-code\"]");
            let action =
                with_app(|app| app.resolve_setup_verify_submit(&setup_code, false, now_ms()));
            scrub_string(&mut setup_code);
            match action {
                SetupVerifyAction::Send {
                    setup_token,
                    code,
                    skip_mfa,
                } => {
                    render_now();
                    spawn_setup_verify(setup_token, code, skip_mfa);
                }
                SetupVerifyAction::Expired(_) | SetupVerifyAction::Failed(_) => {
                    render_now();
                }
            }
        }
        "forgot" => {
            let identifier = input_value(form, "input[name=\"identifier\"]");
            with_app(|app| {
                app.auth_form.identifier = identifier.clone();
                app.begin_auth_submit();
            });
            render_now();
            spawn_forgot(identifier);
        }
        "reset" => {
            let token = input_value(form, "input[name=\"reset-token\"]");
            let new_password = input_value(form, "input[name=\"new-password\"]");
            clear_input_value(form, "input[name=\"reset-token\"]");
            clear_input_value(form, "input[name=\"new-password\"]");
            with_app(|app| app.begin_auth_submit());
            render_now();
            spawn_reset(token, new_password);
        }
        "invite-accept" => {
            let mut invite_token = input_value(form, "input[name=\"invite-token\"]");
            let display_name = input_value(form, "input[name=\"display-name\"]");
            let email = input_value(form, "input[name=\"email\"]");
            let mut confirm_password = input_value(form, "input[name=\"confirm-password\"]");
            let mut password = password;
            clear_input_value(form, "input[name=\"invite-token\"]");
            clear_input_value(form, "input[name=\"password\"]");
            clear_input_value(form, "input[name=\"confirm-password\"]");
            let req = AcceptInviteRequest::new(
                &invite_token,
                &username,
                &display_name,
                &password,
                &confirm_password,
                &email,
            );
            scrub_string(&mut invite_token);
            scrub_string(&mut password);
            scrub_string(&mut confirm_password);
            match req {
                Ok(payload) => {
                    with_app(|app| {
                        app.auth_form.display_name = display_name;
                        app.auth_form.username = username;
                        app.auth_form.email = email;
                        app.auth_form.clear_secrets();
                        app.begin_auth_submit();
                    });
                    render_now();
                    spawn_invite_accept(payload);
                }
                Err(msg) => {
                    with_app(|app| {
                        app.auth_form.display_name = display_name;
                        app.auth_form.username = username;
                        app.auth_form.email = email;
                        app.auth_failed(msg);
                    });
                    render_now();
                }
            }
        }
        _ => {}
    }
}

fn submit_credential(form: &Element) {
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        clear_pending_pfx();
        clear_pending_qr_totp();
        clear_textarea_value(form, "textarea[name=\"pfx\"]");
        clear_input_value(form, "input[name=\"password\"]");
        clear_textarea_value(form, "textarea[name=\"totp\"]");
        with_app(|app| {
            app.clear_qr_inspection();
            app.credential_failed(ADMIN_SIGN_IN_FIRST)
        });
        render_preserving_focus();
        return;
    }
    let mut pfx_field = textarea_value(form, "textarea[name=\"pfx\"]");
    let mut password = input_value(form, "input[name=\"password\"]");
    let mut totp_raw = textarea_value(form, "textarea[name=\"totp\"]");
    clear_textarea_value(form, "textarea[name=\"pfx\"]");
    clear_input_value(form, "input[name=\"password\"]");
    clear_textarea_value(form, "textarea[name=\"totp\"]");
    let mut pending_qr = PENDING_QR_TOTP.with(|cell| cell.borrow_mut().take());
    let mut pfx_base64 = if pfx_field.trim().is_empty() {
        PENDING_PFX
            .with(|cell| cell.borrow().clone())
            .map(|(_, encoded)| encoded)
            .unwrap_or_default()
    } else {
        std::mem::take(&mut pfx_field)
    };
    scrub_string(&mut pfx_field);
    let mut totp_candidate = if totp_raw.trim().is_empty() {
        pending_qr.take().unwrap_or_default()
    } else {
        std::mem::take(&mut totp_raw)
    };
    scrub_string(&mut totp_raw);
    if let Some(mut old) = pending_qr.take() {
        scrub_string(&mut old);
    }
    let totp_trimmed = totp_candidate.trim();
    let is_migration = starts_with_ignore_ascii_case(totp_trimmed, "otpauth-migration://");
    let (no_compatible_accounts, multi_needs_selection, draft, csrf) = with_app(|app| {
        let no_compat = is_migration
            && matches!(
                &app.qr_inspect_state,
                QrInspectState::Ready(resp)
                    if resp.accounts.iter().all(|acc| !acc.totp_compatible)
            );
        let needs_sel = is_migration
            && !no_compat
            && matches!(
                &app.qr_inspect_state,
                QrInspectState::Ready(resp) if resp.accounts.len() > 1
            )
            && app.selected_qr_account_index.is_none();
        (
            no_compat,
            needs_sel,
            app.credential_draft.clone(),
            app.csrf_token.clone(),
        )
    });
    if no_compatible_accounts {
        scrub_string(&mut pfx_base64);
        scrub_string(&mut password);
        scrub_string(&mut totp_candidate);
        with_app(|app| {
            app.credential_failed_on_field(
                "credential-totp",
                "Nenhuma conta compatível neste QR Code.",
            )
        });
        render_now();
        focus_and_scroll_invalid_field(Some("credential-totp"));
        return;
    }
    if multi_needs_selection {
        let keep = std::mem::take(&mut totp_candidate);
        PENDING_QR_TOTP.with(|cell| {
            if let Some(mut prev) = cell.borrow_mut().replace(keep) {
                scrub_string(&mut prev);
            }
        });
        scrub_string(&mut pfx_base64);
        scrub_string(&mut password);
        with_app(|app| {
            app.credential_failed_on_field(
                "credential-totp",
                "Escolha uma conta do QR Code antes de salvar.",
            )
        });
        render_now();
        focus_and_scroll_invalid_field(Some("credential-totp"));
        return;
    }
    let (totp_secret, otpauth_uri) =
        if starts_with_ignore_ascii_case(totp_trimmed, "otpauth://") || is_migration {
            (String::new(), totp_trimmed.to_string())
        } else {
            (totp_trimmed.to_string(), String::new())
        };
    scrub_string(&mut totp_candidate);
    let mut secrets = CredentialSecrets {
        pfx_base64,
        password: std::mem::take(&mut password),
        totp_secret,
        otpauth_uri,
    };
    let result = build_credential_payload_detailed(&draft, &secrets);
    let mut restored_qr = match &result {
        Err(err) if should_preserve_qr_on_credential_error(err.field) => {
            if !secrets.otpauth_uri.is_empty() {
                Some(std::mem::take(&mut secrets.otpauth_uri))
            } else if !secrets.totp_secret.is_empty() {
                Some(std::mem::take(&mut secrets.totp_secret))
            } else {
                None
            }
        }
        _ => None,
    };
    secrets.scrub();
    match result {
        Ok(payload) => {
            clear_pending_pfx();
            clear_pending_qr_totp();
            let serialized = json_body(&payload);
            drop(payload);
            let Some(body) = serialized else {
                with_app(|app| {
                    app.clear_qr_totp_loaded();
                    app.credential_failed(SEND_FAILED);
                });
                render_preserving_focus();
                return;
            };
            let body_guard = ScrubOptString(Some(body));
            let step_up = with_app(|app| {
                app.clear_qr_totp_loaded();
                app.take_step_up_token("vault:write", now_ms())
            });
            if let Some(step_up) = step_up {
                with_app(|app| app.begin_credential_submit());
                render_preserving_focus();
                spawn_save_credential_body(body_guard, csrf, step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::CredentialSave {
                    body: body_guard,
                    csrf,
                });
            }
        }
        Err(err) => {
            let field = err.field;
            let message = err.message;
            if let Some(qr_value) = restored_qr.take() {
                let detected_kind = extract_totp_from_qr_payload(&qr_value)
                    .ok()
                    .map(|p| p.kind());
                PENDING_QR_TOTP.with(|cell| {
                    if let Some(mut prev) = cell.borrow_mut().replace(qr_value) {
                        scrub_string(&mut prev);
                    }
                });
                with_app(|app| {
                    if app.credential_qr_loaded_kind.is_none() {
                        if let Some(kind) = detected_kind {
                            app.set_qr_totp_loaded(kind);
                        }
                    }
                    app.credential_failed_on_field(field, message);
                });
            } else {
                with_app(|app| {
                    app.clear_qr_totp_loaded();
                    app.credential_failed_on_field(field, message);
                });
            }
            render_now();
            focus_and_scroll_invalid_field(Some(field));
        }
    }
}

fn submit_totp_verify(form: &Element) {
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        with_app(|app| {
            app.credential_totp_verify_failed(&ApiError::Forbidden {
                detail: Some(ADMIN_SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let id = form.get_attribute("data-id").unwrap_or_default();
    let code = input_value(form, "input[name=\"code\"]");
    clear_input_value(form, "input[name=\"code\"]");
    let payload = match TotpVerifyRequest::new(&code) {
        Ok(payload) => payload,
        Err(message) => {
            with_app(|app| app.credential_totp_verified(false, message));
            render_preserving_focus();
            return;
        }
    };
    let csrf = with_app(|app| app.csrf_token.clone());
    with_app(|app| app.begin_credential_totp_verify());
    render_preserving_focus();
    spawn_totp_verify(id, payload, csrf);
}

fn submit_collector_diagnose(form: &Element) {
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        with_app(|app| {
            app.collector_diagnose_failed(&ApiError::Forbidden {
                detail: Some(ADMIN_SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let access_key = input_value(form, "input[name=\"access-key\"]");
    let totp_code = input_value(form, "input[name=\"totp-code\"]");
    clear_input_value(form, "input[name=\"access-key\"]");
    clear_input_value(form, "input[name=\"totp-code\"]");
    let portal = form
        .query_selector("select[name=\"portal\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|select| select.value());
    let credential_id = form
        .query_selector("select[name=\"credential-id\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|select| select.value());
    let oab_number = input_value(form, "input[name=\"oab-number\"]");
    let oab_uf = input_value(form, "input[name=\"oab-uf\"]");
    let cnj = input_value(form, "input[name=\"cnj\"]");
    let dry_run = if form
        .query_selector("input[name=\"diagnose-mode\"]:checked")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
        .is_some_and(|radio| radio.value() == "live")
    {
        false
    } else if form
        .query_selector("#diagnose-mode-dry-run")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
        .is_some()
    {
        input_checked(form, "#diagnose-mode-dry-run")
    } else {
        with_app(|app| app.diagnose_draft.dry_run)
    };
    let (draft, csrf) = with_app(|app| {
        if let Some(portal) = portal {
            app.diagnose_draft.portal = portal;
        }
        if let Some(credential_id) = credential_id {
            app.diagnose_draft.credential_id = credential_id;
        }
        app.diagnose_draft.oab_number = oab_number;
        app.diagnose_draft.oab_uf = oab_uf;
        app.diagnose_draft.cnj = cnj;
        app.diagnose_draft.dry_run = dry_run;
        (app.diagnose_draft.clone(), app.csrf_token.clone())
    });
    let secrets = DiagnoseSecrets {
        access_key,
        totp_code,
    };
    match build_diagnose_request(&draft, &secrets) {
        Ok(payload) => {
            with_app(|app| app.begin_collector_diagnose());
            render_preserving_focus();
            spawn_collector_diagnose(payload, csrf);
        }
        Err(message) => {
            with_app(|app| app.collector_diagnose_failed(&ApiError::Validation(message.into())));
            render_preserving_focus();
        }
    }
}

fn now_iso() -> String {
    let now = js_sys::Date::new_0();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        now.get_utc_full_year(),
        now.get_utc_month() + 1,
        now.get_utc_date(),
        now.get_utc_hours(),
        now.get_utc_minutes(),
        now.get_utc_seconds()
    )
}

fn focus_id_or_title(id: &str) {
    let Some(doc) = document() else { return };
    if !focus_id(&doc, id) {
        focus_id(&doc, "page-title");
    }
}

fn persist_cadastro(
    save: impl FnOnce(
        &mut crate::state::App,
        &str,
    ) -> Result<Option<crate::state::StateSaveRequestPlan>, String>,
) {
    let now = now_iso();
    match with_app(|app| save(app, &now)) {
        Ok(Some(plan)) => spawn_state_mutation(plan),
        Ok(None) => {
            render_preserving_focus();
            announce("Alteração feita só nesta tela.");
        }
        Err(_) => {
            render_preserving_focus();
            focus_cadastro_error();
        }
    }
}

/// Marca a escolha do próprio valor quando a pessoa volta a digitar num campo em
/// conflito. Só ajusta a opção: redesenhar aqui moveria o cursor.
fn show_own_choice(field: &str) {
    let shown = with_app(|app| {
        app.cadastro_conflicts
            .iter()
            .find(|item| item.field == field)
            .map(|item| item.mine_shown.clone())
    });
    let (Some(shown), Some(doc)) = (shown, document()) else {
        return;
    };
    let Some(radio) = doc
        .get_element_by_id(&format!("conflict-{field}-mine"))
        .and_then(|element| element.dyn_into::<HtmlInputElement>().ok())
    else {
        return;
    };
    radio.set_checked(true);
    let label = radio
        .next_element_sibling()
        .and_then(|text| text.query_selector("strong").ok().flatten());
    if let Some(label) = label {
        label.set_text_content(Some(&shown));
    }
}

/// Leva o foco ao que a pessoa precisa resolver: a escolha entre dois valores,
/// o campo errado ou a confirmação que ficou aberta.
fn focus_cadastro_error() {
    let (choice, field, confirming) = with_app(|app| {
        let choice = app
            .cadastro_conflicts
            .iter()
            .find(|item| item.keep_mine.is_none())
            .map(|item| format!("conflict-{}-mine", item.field));
        let field = app
            .cadastro_form_error
            .as_ref()
            .map(|error| error.field)
            .filter(|field| !field.is_empty());
        (choice, field, app.pending_delete.is_some())
    });
    let Some(doc) = document() else { return };
    let target = choice.as_deref().or(field).unwrap_or(if confirming {
        "cadastro-delete-confirm"
    } else {
        "cadastro-error-dismiss"
    });
    if !focus_id(&doc, target) {
        focus_id_or_title("page-title");
    }
}

/// Valor de qualquer controle de formulário; caixa de seleção vira texto.
fn control_value(control: &Element) -> String {
    if let Some(input) = control.dyn_ref::<HtmlInputElement>() {
        if input.type_() == "checkbox" {
            return input.checked().to_string();
        }
        return input.value();
    }
    if let Some(select) = control.dyn_ref::<HtmlSelectElement>() {
        return select.value();
    }
    control
        .dyn_ref::<HtmlTextAreaElement>()
        .map(|area| area.value())
        .unwrap_or_default()
}

fn submit_task_add(form: &Element) {
    let title = input_value(form, "input[name=\"title\"]");
    let client = input_value(form, "input[name=\"client\"]");
    let due_on = input_value(form, "input[name=\"due\"]");
    let fatal = input_checked(form, "#task-new-fatal");
    let priority = form
        .query_selector("select[name=\"priority\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .and_then(|select| parse_priority(&select.value()))
        .unwrap_or(Priority::Normal);
    let (draft, source, seq) = with_app(|app| {
        app.task_draft.title = title;
        app.task_draft.client = client;
        app.task_draft.due_on = due_on;
        app.task_draft.priority = priority;
        app.task_draft.fatal = fatal;
        (app.task_draft.clone(), app.source, app.task_seq)
    });
    let id = format!("task-{}-{}", now_ms(), seq);
    if source == DataSource::Api {
        let plan = with_app(|app| app.prepare_add_task_save(id, &draft));
        match plan {
            Ok(plan) => spawn_state_mutation(plan),
            Err(message) => {
                with_app(|app| app.task_form_error = Some(message));
                render_preserving_focus();
            }
        }
    } else {
        match with_app(|app| app.add_task(id, &draft)) {
            Ok(_) => {
                render_preserving_focus();
                announce("Tarefa adicionada.");
            }
            Err(message) => {
                with_app(|app| app.task_form_error = Some(message.to_string()));
                render_preserving_focus();
            }
        }
    }
}

fn apply_publication_read(id: &str, read: bool) {
    let source = with_app(|app| app.source);
    if source == DataSource::Api {
        match with_app(|app| app.prepare_publication_read_save(id, read)) {
            Ok(plan) => spawn_state_mutation(plan),
            Err(message) => {
                with_app(|app| app.notice = Some(message));
                render_preserving_focus();
            }
        }
    } else {
        with_app(|app| app.set_read(id, read));
        render_preserving_focus();
        announce(if read {
            "Publicação marcada como lida."
        } else {
            "Publicação marcada como não lida."
        });
    }
}

fn apply_publication_treatment(id: &str, treatment: Treatment) {
    let source = with_app(|app| app.source);
    if source == DataSource::Api {
        match with_app(|app| app.prepare_publication_treatment_save(id, treatment)) {
            Ok(plan) => spawn_state_mutation(plan),
            Err(message) => {
                with_app(|app| app.notice = Some(message));
                render_preserving_focus();
            }
        }
    } else {
        with_app(|app| app.set_treatment(id, treatment));
        render_preserving_focus();
        announce(&format!("Tratamento: {}.", treatment.label()));
    }
}

fn apply_task_status_change(id: &str, status: crate::model::TaskStatus) {
    let source = with_app(|app| app.source);
    if source == DataSource::Api {
        match with_app(|app| app.prepare_task_status_save(id, status)) {
            Ok(plan) => spawn_state_mutation(plan),
            Err(message) => {
                with_app(|app| app.notice = Some(message));
                render_preserving_focus();
            }
        }
    } else {
        with_app(|app| app.move_task(id, status));
        render_preserving_focus();
        announce(&format!("Situação da tarefa: {}.", status.label()));
    }
}

fn handle_action(element: &Element, action: &str) {
    let id = element.get_attribute("data-id").unwrap_or_default();
    let value = element.get_attribute("data-value").unwrap_or_default();
    let screen_key = element.get_attribute("data-screen").unwrap_or_default();
    match action {
        "navigate" => {
            let Some(screen) = parse_screen_key(&screen_key) else {
                return;
            };
            with_app(|app| app.navigate(screen));
            show_current_view();
            announce(screen.label());
        }
        "open-account-tab" => {
            let Some(tab) = AccountTab::from_key(&value) else {
                return;
            };
            with_app(|app| app.open_account_tab(tab));
            show_current_view();
        }
        "open-credentials-tab" => {
            let Some(tab) = CredentialsTab::from_key(&value) else {
                return;
            };
            with_app(|app| app.open_credentials_tab(tab));
            show_current_view();
        }
        "open-publication" => {
            if with_app(|app| app.open_publication(&id)) {
                show_current_view();
                announce("Publicação aberta.");
            }
        }
        "open-task" => {
            if with_app(|app| app.open_task(&id)) {
                show_current_view();
                if let Some(doc) = document() {
                    let card_id = format!("task-card-{id}");
                    if let Some(card) = doc.get_element_by_id(&card_id) {
                        card.scroll_into_view();
                        focus_element(&card);
                    }
                }
                announce("Tarefa aberta.");
            }
        }
        "menu" => {
            with_app(|app| app.toggle_sidebar());
            render_now();
            focus_sidebar_or_menu();
        }
        "dismiss-notice" => {
            with_app(|app| app.dismiss_notice());
            render_now();
            focus_page_title();
        }
        "toggle-theme" => {
            toggle_theme_with_reveal(element);
        }
        "toggle-ui-beta" => {
            let enabled = with_app(|app| {
                app.toggle_ui_beta();
                app.ui_beta
            });
            persist_ui_beta(enabled);
            render_now();
            focus_page_title();
            announce(if enabled {
                "UI alternativa Beta ativada."
            } else {
                "Interface padrão ativada."
            });
        }
        "select-process" => {
            let changed = with_app(|app| app.select_process(&id));
            if changed {
                render_preserving_focus();
                announce("Processo selecionado.");
            }
        }
        "select-contact" => {
            let changed = with_app(|app| app.select_contact(&id));
            if changed {
                render_preserving_focus();
                announce("Contato selecionado.");
            }
        }
        "contact-create" => {
            with_app(|app| app.open_contact_create());
            render_preserving_focus();
            focus_id_or_title("contact-name");
        }
        "process-create" => {
            with_app(|app| app.open_process_create());
            render_preserving_focus();
            focus_id_or_title("process-client");
        }
        "finance-create" => {
            if with_app(|app| app.can_write_finance()) {
                with_app(|app| app.open_finance_create());
                render_preserving_focus();
                focus_id_or_title("finance-amount");
            }
        }
        "finance-edit" => {
            if with_app(|app| app.can_write_finance()) {
                with_app(|app| app.open_finance_edit(&id));
                render_preserving_focus();
                focus_id_or_title("finance-amount");
            }
        }
        "cadastro-edit" => {
            let kind = element.get_attribute("data-kind").unwrap_or_default();
            match kind.as_str() {
                "contact" => with_app(|app| app.open_contact_edit(&id)),
                "process" => with_app(|app| app.open_process_edit(&id)),
                _ => {}
            }
            render_preserving_focus();
            match kind.as_str() {
                "contact" => focus_id_or_title("contact-name"),
                "process" => focus_id_or_title("process-client"),
                _ => focus_id_or_title("page-title"),
            }
        }
        "cadastro-delete" => {
            let kind = element.get_attribute("data-kind").unwrap_or_default();
            with_app(|app| app.ask_delete_cadastro(&kind, &id));
            render_preserving_focus();
            if !document().is_some_and(|doc| focus_id(&doc, "cadastro-delete-confirm")) {
                focus_id_or_title("cadastro-delete-cancel");
            }
        }
        "cadastro-delete-cancel" => {
            with_app(|app| app.cancel_delete_cadastro());
            render_preserving_focus();
            focus_id_or_title(if with_app(|app| app.finance_form_open) {
                "finance-delete"
            } else {
                "cadastro-delete"
            });
        }
        "cadastro-error-dismiss" => {
            let field =
                with_app(|app| app.cadastro_form_error.take()).map_or("", |error| error.field);
            render_preserving_focus();
            focus_id_or_title(if field.is_empty() {
                "page-title"
            } else {
                field
            });
        }
        "cadastro-delete-confirm" => {
            persist_cadastro(|app, now| app.confirm_delete_cadastro(now));
        }
        "cadastro-cancel" => {
            let screen = with_app(|app| app.screen);
            with_app(|app| app.close_cadastro_forms());
            render_preserving_focus();
            match screen {
                Screen::Contatos => focus_id_or_title("contact-create"),
                Screen::Processos => focus_id_or_title("process-create"),
                Screen::Financeiro => focus_id_or_title("finance-create"),
                _ => focus_id_or_title("page-title"),
            }
        }
        "finance-filter" => {
            if let Some(filter) = crate::cadastros::FinanceFilter::from_key(&value) {
                cancel_list_debounce();
                with_app(|app| {
                    app.finance_filter = filter;
                    app.reset_region_limit("finance");
                });
                replace_deep_link();
                render_preserving_focus();
            }
        }
        "select-publication" => {
            let changed = with_app(|app| app.select_publication(&id));
            if changed {
                render_preserving_focus();
                announce("Publicação selecionada.");
            }
        }
        "pub-filter" => {
            if let Some(filter) = parse_publication_filter(&value) {
                cancel_list_debounce();
                with_app(|app| {
                    app.publication_filter = filter;
                    app.reset_region_limit("publications");
                });
                replace_deep_link();
                render_preserving_focus();
            }
        }
        "load-more" => {
            cancel_list_debounce();
            let changed = with_app(|app| app.load_more(&value));
            if changed {
                render_list_region_now();
                announce("Mais itens carregados.");
            }
        }
        "toggle-mobile-search" => {
            let (opened, ui_beta) = with_app(|app| {
                app.toggle_mobile_search();
                (app.mobile_search_open, app.ui_beta)
            });
            if ui_beta {
                let id = element.id();
                BETA_SEARCH_RETURN_FOCUS.with(|cell| {
                    *cell.borrow_mut() = if opened && !id.is_empty() {
                        Some(id)
                    } else {
                        None
                    };
                });
            }
            render_now();
            if opened {
                if let Some(doc) = document() {
                    focus_id(&doc, "global-search-input");
                }
            }
        }
        "pub-read" => {
            apply_publication_read(&id, true);
        }
        "pub-unread" => {
            apply_publication_read(&id, false);
        }
        "pub-treatment" => {
            if let Some(treatment) = parse_treatment(&value) {
                apply_publication_treatment(&id, treatment);
            }
        }
        "task-mode" => {
            if let Some(mode) = parse_task_mode(&value) {
                with_app(|app| app.set_task_mode(mode));
                replace_deep_link();
                render_preserving_focus();
                announce(match mode {
                    TaskViewMode::List => "Tarefas em lista.",
                    TaskViewMode::Kanban => "Tarefas em Kanban.",
                });
            }
        }
        "task-toggle" => {
            if let Some(status) = parse_task_status(&value) {
                apply_task_status_change(&id, status);
            }
        }
        "reload-state" => {
            spawn_reload_state();
        }
        "contact-role" => {
            if let Some(role) = parse_contact_role(&value) {
                cancel_list_debounce();
                with_app(|app| {
                    app.contact_role = role;
                    app.reset_region_limit("contacts");
                });
                replace_deep_link();
                render_preserving_focus();
            }
        }
        "refresh-api" => {
            spawn_api_probe();
        }
        "auth-mode" => {
            if let Some(mode) = parse_auth_mode(&value) {
                with_app(|app| app.set_auth_mode(mode));
                render_now();
                if let Some(doc) = document() {
                    if !focus_id(&doc, "auth-username") {
                        focus_id(&doc, "page-title");
                    }
                }
            }
        }
        "logout" => {
            spawn_logout();
        }
        "revoke-trusted-device" => {
            with_app(|app| app.begin_revoke_trusted_device());
            render_preserving_focus();
            spawn_revoke_trusted_device();
        }
        "trusted-devices-refresh" => {
            spawn_trusted_devices_load();
        }
        "trusted-devices-revoke" => {
            if !value.is_empty() {
                spawn_trusted_devices_revoke(Some(value));
            }
        }
        "trusted-devices-revoke-all" => {
            spawn_trusted_devices_revoke(None);
        }
        "setup-preview" => {
            with_app(|app| app.preview_setup_challenge());
            render_now();
            if let Some(doc) = document() {
                if !focus_id(&doc, "setup-challenge-title") {
                    focus_id(&doc, "page-title");
                }
            }
        }
        "setup-restart" => {
            with_app(|app| app.auth_setup_restart());
            render_now();
            if let Some(doc) = document() {
                if !focus_id(&doc, "auth-username") {
                    focus_id(&doc, "page-title");
                }
            }
        }
        "setup-skip-mfa" => {
            let action = with_app(|app| app.resolve_setup_verify_submit("", true, now_ms()));
            match action {
                SetupVerifyAction::Send {
                    setup_token,
                    code,
                    skip_mfa,
                } => {
                    render_now();
                    spawn_setup_verify(setup_token, code, skip_mfa);
                }
                SetupVerifyAction::Expired(_) | SetupVerifyAction::Failed(_) => {
                    render_now();
                }
            }
        }
        "dismiss-recovery" => {
            with_app(|app| app.dismiss_recovery_codes());
            render_preserving_focus();
        }
        "credentials-refresh" => {
            spawn_credentials_load();
        }
        "credential-request-delete" => {
            with_app(|app| app.request_credential_delete(&id));
            render_preserving_focus();
        }
        "credential-cancel-delete" => {
            with_app(|app| app.cancel_credential_delete());
            render_preserving_focus();
        }
        "credential-delete" => {
            let step_up = with_app(|app| app.take_step_up_token("vault:write", now_ms()));
            if let Some(step_up) = step_up {
                spawn_delete_credential(id, step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::CredentialDelete { id });
            }
        }
        "credential-request-totp-verify" => {
            with_app(|app| app.request_credential_totp_verify(&id));
            render_preserving_focus();
        }
        "credential-cancel-totp-verify" => {
            with_app(|app| app.cancel_credential_totp_verify());
            render_preserving_focus();
        }
        "dismiss-credential-feedback" => {
            with_app(|app| app.dismiss_credential_feedback());
            render_preserving_focus();
        }
        "credential-pfx-clear" => {
            clear_pending_pfx();
            if let Some(doc) = document() {
                if let Some(el) = doc
                    .get_element_by_id("credential-pfx-file")
                    .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
                {
                    el.set_value("");
                }
            }
            with_app(|app| app.clear_credential_pfx());
            render_preserving_focus();
            announce("Certificado removido.");
        }
        "credential-qr-clear" => {
            clear_pending_qr_totp();
            if let Some(doc) = document() {
                if let Some(root) = doc.document_element() {
                    clear_textarea_value(&root, "textarea[name=\"totp\"]");
                }
            }
            with_app(|app| app.clear_qr_totp_loaded());
            render_preserving_focus();
            announce("QR Code removido.");
        }
        "close-step-up" => {
            cancel_step_up();
        }
        "mfa-enroll" => {
            spawn_mfa_enroll();
        }
        "mfa-cancel-challenge" => {
            with_app(|app| app.cancel_mfa_challenge());
            render_preserving_focus();
        }
        "mfa-rotate-codes" => {
            let token = with_app(|app| app.take_step_up_token("account:mfa", now_ms()));
            if let Some(step_up) = token {
                spawn_mfa_rotate(MfaRotateRequest::regenerate_recovery_codes(), step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::MfaRecoveryCodes);
            }
        }
        "mfa-rotate-start" => {
            let token = with_app(|app| app.take_step_up_token("account:mfa", now_ms()));
            if let Some(step_up) = token {
                spawn_mfa_rotate(MfaRotateRequest::start_after_step_up(), step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::MfaRotateStart);
            }
        }
        "admin-refresh" => {
            spawn_admin_load();
        }
        "dismiss-invite-token" => {
            with_app(|app| app.dismiss_invite_token());
            render_preserving_focus();
        }
        "admin-invite-revoke" => {
            spawn_admin_invite_revoke(id);
        }
        "ownership-request" => {
            let target = with_app(|app| app.ownership_target_select.clone());
            with_app(|app| app.request_ownership_transfer(&target));
            render_preserving_focus();
        }
        "ownership-cancel" => {
            with_app(|app| app.cancel_ownership_transfer());
            render_preserving_focus();
        }
        "ownership-confirm" => {
            let (target, step_up) = with_app(|app| {
                let target = app.pending_ownership_target.clone();
                let token = if target.is_some() {
                    app.take_step_up_token("office:ownership", now_ms())
                } else {
                    None
                };
                (target, token)
            });
            let Some(target) = target else { return };
            if let Some(step_up) = step_up {
                spawn_ownership_transfer(target, step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::OwnershipTransfer { target });
            }
        }
        "backups-refresh" => {
            spawn_backups_load();
        }
        "system-updates-refresh" => {
            fetch_system_updates();
        }
        "system-updates-check" => {
            check_system_updates();
        }
        "system-updates-apply" => {
            if !with_app(|app| app.is_admin()) {
                return;
            }
            if let Some(step_up) =
                with_app(|app| app.take_step_up_token("updates:manage", now_ms()))
            {
                apply_system_update(step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::SystemUpdateApply);
            }
        }
        "system-updates-rollback" => {
            if !with_app(|app| app.is_admin()) {
                return;
            }
            if let Some(step_up) =
                with_app(|app| app.take_step_up_token("updates:manage", now_ms()))
            {
                rollback_system_update(step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::SystemUpdateRollback);
            }
        }
        "system-updates-save-settings" => {
            if !with_app(|app| app.is_admin()) {
                return;
            }
            if let Some(step_up) =
                with_app(|app| app.take_step_up_token("updates:manage", now_ms()))
            {
                save_system_update_settings(step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::SystemUpdateSettings);
            }
        }
        "backup-create" => {
            if !with_app(|app| app.is_admin()) {
                return;
            }
            let step_up = with_app(|app| app.take_step_up_token("backup:create", now_ms()));
            if let Some(step_up) = step_up {
                spawn_backup_create(step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::BackupCreate);
            }
        }
        "backup-request-restore" => {
            with_app(|app| app.request_backup_restore(&value));
            render_preserving_focus();
        }
        "backup-restore-cancel" => {
            with_app(|app| app.cancel_backup_restore());
            render_preserving_focus();
        }
        "backup-restore-execute" => {
            let (name, confirmed, step_up) = with_app(|app| {
                let name = app.backup_pending_restore.clone();
                let confirmed = app.backup_restore_confirmed;
                let token = if name.is_some() && confirmed {
                    app.take_step_up_token("backup:restore", now_ms())
                } else {
                    None
                };
                (name, confirmed, token)
            });
            let Some(name) = name else { return };
            if !confirmed {
                with_app(|app| {
                    app.backups_error =
                        Some("Marque a confirmação antes de restaurar.".to_string());
                });
                render_preserving_focus();
                return;
            }
            if let Some(step_up) = step_up {
                spawn_backup_restore(name, step_up);
            } else {
                prompt_step_up_for_action(PendingStepUpAction::BackupRestore { name });
            }
        }
        "open-processes-tab" => {
            let Some(tab) = ProcessesTab::from_key(&value) else {
                return;
            };
            with_app(|app| app.open_processes_tab(tab));
            show_current_view();
        }
        "open-publications-tab" => {
            let Some(tab) = PublicationsTab::from_key(&value) else {
                return;
            };
            with_app(|app| app.open_publications_tab(tab));
            show_current_view();
        }
        "open-integrations-tab" => {
            let Some(tab) = IntegrationsTab::from_key(&value) else {
                return;
            };
            with_app(|app| app.open_integrations_tab(tab));
            show_current_view();
        }
        "global-search-close" => {
            with_app(|app| app.close_global_search());
            render_preserving_focus();
        }
        "open-search-result" => {
            with_app(|app| app.open_global_search_item(&value, &id));
            show_current_view();
        }
        "judicial-jobs-refresh" => {
            spawn_judicial_jobs_load();
        }
        "judicial-job-run" => {
            spawn_judicial_job_run(id);
        }
        "communications-refresh" => {
            spawn_communications_load();
        }
        "documents-refresh" => {
            spawn_documents_load();
        }
        "document-clear-file" => {
            clear_pending_document();
            if let Some(doc) = document() {
                if let Ok(Some(el)) = doc.query_selector("#document-file") {
                    if let Ok(input) = el.dyn_into::<HtmlInputElement>() {
                        input.set_value("");
                    }
                }
            }
            with_app(|app| app.clear_document_selection());
            render_preserving_focus();
            announce("Arquivo removido.");
        }
        "document-request-delete" => {
            with_app(|app| app.request_document_delete(&id));
            render_preserving_focus();
        }
        "document-cancel-delete" => {
            with_app(|app| app.cancel_document_delete());
            render_preserving_focus();
        }
        "document-delete" => {
            spawn_document_delete(id);
        }
        "calc-memorial-generate" => {
            trigger_calc_memorial_generate();
        }
        "calc-memorial-download" => {
            trigger_calc_memorial_download();
        }
        "calc-memorial-clear" => {
            with_app(|app| app.clear_calc_memorial());
            render_preserving_focus();
            announce("Memorial removido.");
        }
        "credential-qr-inspect" => {
            trigger_qr_inspect();
        }
        "credential-audit-refresh" => {
            spawn_credential_audit_load();
        }
        // O clique no botão de submit é tratado pelo evento `submit` do formulário.
        "calculate"
        | "auth-submit"
        | "credential-submit"
        | "task-add-submit"
        | "diagnose-submit"
        | "step-up-submit"
        | "mfa-verify-submit"
        | "mfa-disable-submit"
        | "password-change-submit"
        | "invite-create-submit"
        | "cnis-import-submit"
        | "calc-run-submit"
        | "global-search-submit"
        | "job-create-submit"
        | "document-upload-submit" => {}
        _ => {}
    }
}

fn mark_beta_fold_opening(target: &Element) {
    if !with_app(|app| app.ui_beta) {
        return;
    }
    let Ok(Some(summary)) = target.closest("summary") else {
        return;
    };
    let Some(details) = summary.parent_element() else {
        return;
    };
    if !details.tag_name().eq_ignore_ascii_case("DETAILS") {
        return;
    }
    let class = details.get_attribute("class").unwrap_or_default();
    if details.get_attribute("open").is_some() {
        let kept: Vec<&str> = class
            .split_whitespace()
            .filter(|token| *token != "is-fold-opening")
            .collect();
        if kept.is_empty() {
            let _ = details.remove_attribute("class");
        } else {
            let _ = details.set_attribute("class", &kept.join(" "));
        }
        return;
    }
    if !class
        .split_whitespace()
        .any(|token| token == "is-fold-opening")
    {
        let next = if class.trim().is_empty() {
            "is-fold-opening".to_string()
        } else {
            format!("{class} is-fold-opening")
        };
        let _ = details.set_attribute("class", &next);
    }
}

fn install_listeners(doc: Document) -> Result<(), JsValue> {
    let click = Closure::<dyn Fn(Event)>::new(move |event: Event| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        mark_beta_fold_opening(&target);
        let Ok(Some(action_element)) = target.closest("[data-action]") else {
            return;
        };
        let action = action_element
            .get_attribute("data-action")
            .unwrap_or_default();
        handle_action(&action_element, &action);
    });
    listen(&doc, "click", click)?;

    let input = Closure::<dyn Fn(Event)>::new(move |event: Event| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        if let Some(field) = target.get_attribute("data-cadastro") {
            let value = control_value(&target);
            if with_app(|app| app.edit_cadastro_field(&field, &value)) {
                render_preserving_focus();
            } else {
                show_own_choice(&field);
            }
            return;
        }
        if let Some(field) = target.get_attribute("data-conflict") {
            let keep_mine = control_value(&target) == "mine";
            with_app(|app| app.choose_cadastro_value(&field, keep_mine));
            render_preserving_focus();
            return;
        }
        let Ok(Some(field)) = target.closest("[data-input]") else {
            return;
        };
        let Some(key) = field.get_attribute("data-input") else {
            return;
        };
        if let Ok(textarea) = field.clone().dyn_into::<HtmlTextAreaElement>() {
            let mut value = textarea.value();
            match key.as_str() {
                "calc-run-payload" => {
                    with_app(|app| app.calc_run_payload = value);
                }
                "credential-pfx" => {
                    if with_app(|app| app.clear_credential_invalid_field("credential-pfx")) {
                        clear_credential_invalid_dom("credential-pfx");
                    }
                    scrub_string(&mut value);
                }
                "credential-totp" => {
                    clear_pending_qr_totp();
                    let cleared_missing_pfx = with_app(|app| {
                        app.clear_qr_totp_loaded();
                        let _ = app.clear_credential_invalid_field("credential-totp");
                        app.clear_missing_factor_pfx_invalid()
                    });
                    clear_credential_invalid_dom("credential-totp");
                    if cleared_missing_pfx {
                        clear_credential_invalid_dom("credential-pfx");
                    }
                    if let Some(doc) = document() {
                        if let Some(container) =
                            doc.get_element_by_id("credential-qr-inspect-result")
                        {
                            container.set_inner_html("");
                        }
                        if let Some(status) = doc.get_element_by_id("credential-qr-status") {
                            status.set_class_name("file-status");
                            status.set_text_content(Some(""));
                        }
                        if let Some(btn) = doc.get_element_by_id("credential-qr-inspect") {
                            let _ = btn.remove_attribute("disabled");
                        }
                    }
                    scrub_string(&mut value);
                }
                _ => {
                    scrub_string(&mut value);
                }
            }
            return;
        }
        let Ok(input) = field.dyn_into::<HtmlInputElement>() else {
            return;
        };
        let value = input.value();
        let checked = input.checked();
        let is_list_query = matches!(
            key.as_str(),
            "process-query"
                | "publication-query"
                | "task-query"
                | "agenda-query"
                | "contact-query"
                | "finance-query"
        );
        if is_list_query {
            let cleared = value.trim().is_empty();
            with_app(|app| match key.as_str() {
                "process-query" => {
                    app.process_query = value;
                    app.reset_region_limit("processes");
                }
                "publication-query" => {
                    app.publication_query = value;
                    app.reset_region_limit("publications");
                }
                "task-query" => {
                    app.task_query = value;
                    app.reset_region_limit("tasks");
                }
                "agenda-query" => {
                    app.agenda_query = value;
                    app.reset_region_limit("agenda");
                }
                "contact-query" => {
                    app.contact_query = value;
                    app.reset_region_limit("contacts");
                }
                "finance-query" => {
                    app.finance_query = value;
                    app.reset_region_limit("finance");
                }
                _ => {}
            });
            if cleared {
                cancel_list_debounce();
                render_list_region_now();
            } else {
                schedule_list_region_debounce();
            }
            return;
        }
        let needs_render = with_app(|app| match key.as_str() {
            "calc-principal" => {
                app.calc_form.principal = value;
                false
            }
            "calc-months" => {
                app.calc_form.months = value;
                false
            }
            "calc-rate" => {
                app.calc_form.monthly_rate = value;
                false
            }
            "calc-fine" => {
                app.calc_form.fine = value;
                false
            }
            "calc-fees" => {
                app.calc_form.fees = value;
                false
            }
            "auth-username" => {
                app.auth_form.username = value;
                false
            }
            "auth-display-name" => {
                app.auth_form.display_name = value;
                false
            }
            "auth-email" => {
                app.auth_form.email = value;
                false
            }
            "auth-oab" => {
                app.auth_form.oab = value;
                false
            }
            "auth-oab-uf" => {
                app.auth_form.oab_uf = value;
                false
            }
            "auth-identifier" => {
                app.auth_form.identifier = value;
                false
            }
            "auth-enable-monitoring" => {
                app.auth_form.enable_monitoring = checked;
                false
            }
            // Campos sensíveis: guardados somente em memória, nunca re-renderizados.
            "auth-password" => {
                app.auth_form.password = value;
                false
            }
            "auth-totp" => {
                app.auth_form.totp_code = value;
                false
            }
            "auth-setup-code" => {
                app.auth_form.setup_code = value;
                false
            }
            "auth-bootstrap-token" => {
                app.auth_form.bootstrap_token = value;
                false
            }
            "auth-trust-browser" => {
                app.auth_form.trust_browser = checked;
                false
            }
            "global-search-query" => {
                app.global_search_query = value;
                false
            }
            "job-oab-number" => {
                app.judicial_job_draft.oab_number = value;
                false
            }
            "job-oab-uf" => {
                app.judicial_job_draft.oab_uf = value;
                false
            }
            "job-cnj" => {
                app.judicial_job_draft.cnj = value;
                false
            }
            "job-dry-run" => {
                app.judicial_job_draft.dry_run = checked;
                false
            }
            "task-new-title" => {
                app.task_draft.title = value;
                false
            }
            "task-new-client" => {
                app.task_draft.client = value;
                false
            }
            "task-new-due" => {
                app.task_draft.due_on = value;
                false
            }
            "task-new-fatal" => {
                app.task_draft.fatal = checked;
                false
            }
            "credential-label" => {
                app.credential_draft.label = value;
                if app.clear_credential_invalid_field("credential-label") {
                    clear_credential_invalid_dom("credential-label");
                }
                false
            }
            "credential-holder-name" => {
                app.credential_draft.holder_name = value;
                if app.clear_credential_invalid_field("credential-holder-name") {
                    clear_credential_invalid_dom("credential-holder-name");
                }
                false
            }
            "credential-oab" => {
                app.credential_draft.oab = value;
                if app.clear_credential_invalid_field("credential-oab") {
                    clear_credential_invalid_dom("credential-oab");
                }
                false
            }
            "credential-oab-uf" => {
                app.credential_draft.oab_uf = value;
                if app.clear_credential_invalid_field("credential-oab-uf") {
                    clear_credential_invalid_dom("credential-oab-uf");
                }
                false
            }
            "credential-password" => {
                let mut secret = value;
                scrub_string(&mut secret);
                if app.clear_credential_invalid_field("credential-password") {
                    clear_credential_invalid_dom("credential-password");
                }
                false
            }
            "diagnose-oab-number" => {
                app.diagnose_draft.oab_number = value;
                false
            }
            "diagnose-oab-uf" => {
                app.diagnose_draft.oab_uf = value;
                false
            }
            "diagnose-cnj" => {
                app.diagnose_draft.cnj = value;
                false
            }
            "invite-email" => {
                app.invite_draft_email = value;
                false
            }
            "backup-restore-confirm" => {
                app.set_backup_restore_confirmed(checked);
                true
            }
            "update-auto-enabled" => {
                app.update_draft_auto = checked;
                false
            }
            "memorial-titulo" => {
                app.calc_memorial_titulo = value;
                false
            }
            "memorial-processo" => {
                app.calc_memorial_processo = value;
                false
            }
            "memorial-interessado" => {
                app.calc_memorial_interessado = value;
                false
            }
            _ => false,
        });
        if needs_render {
            render_preserving_focus();
        }
    });
    listen(&doc, "input", input)?;

    let change = Closure::<dyn Fn(Event)>::new(move |event: Event| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        // Arquivo PFX: lido em memória, sem exibir o conteúdo.
        if let Ok(Some(file_field)) = target.closest("[data-file=\"credential-pfx\"]") {
            if let Ok(input) = file_field.dyn_into::<HtmlInputElement>() {
                handle_pfx_file(&input);
            }
            return;
        }
        // Imagem QR TOTP: decodificada localmente em pure-Rust/WASM (`rqrr`).
        if let Ok(Some(file_field)) = target.closest("[data-file=\"credential-qr-image\"]") {
            if let Ok(input) = file_field.dyn_into::<HtmlInputElement>() {
                handle_qr_image_file(&input);
            }
            return;
        }
        // Seleção de conta TOTP da inspeção QR (suporta clique e teclado).
        if let Ok(Some(radio)) = target.closest("[data-change=\"credential-qr-select\"]") {
            if let Ok(input) = radio.dyn_into::<HtmlInputElement>() {
                if let Ok(index) = input.value().trim().parse::<usize>() {
                    if with_app(|app| {
                        let ok = app.select_qr_account(index);
                        if ok {
                            let _ = app.clear_credential_invalid_field("credential-totp");
                        }
                        ok
                    }) {
                        render_preserving_focus();
                        announce(&format!("Conta {index} selecionada."));
                    }
                }
            }
            return;
        }
        // Arquivo CNIS (.xlsx/.pdf/.csv/.txt): lido em memória até 10 MiB.
        if let Ok(Some(file_field)) = target.closest("[data-file=\"cnis-upload\"]") {
            if let Ok(input) = file_field.dyn_into::<HtmlInputElement>() {
                handle_cnis_file(&input);
            }
            return;
        }
        // Documento cifrado: lido em memória até 5 MiB (zero localStorage).
        if let Ok(Some(file_field)) = target.closest("[data-file=\"document-upload\"]") {
            if let Ok(input) = file_field.dyn_into::<HtmlInputElement>() {
                handle_document_file(&input);
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"document-process-id\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.document_upload_process_id = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"job-portal\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.judicial_job_draft.portal = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest(
            "[data-change=\"audit-filter-action\"], [data-change=\"audit-filter-credential-id\"]",
        ) {
            // A carga lê os dois filtros direto do formulário.
            if select.is_instance_of::<HtmlSelectElement>() {
                spawn_credential_audit_load();
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"invite-role\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.invite_draft_role = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"ownership-target\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.ownership_target_select = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"update-interval\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                if let Ok(minutes) = select.value().trim().parse::<u64>() {
                    with_app(|app| app.update_draft_interval = minutes);
                }
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"update-channel\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.update_draft_channel = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"admin-user-status\"]") {
            let id = select.get_attribute("data-id").unwrap_or_default();
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                request_admin_user_status(id, select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"admin-user-role\"]") {
            let id = select.get_attribute("data-id").unwrap_or_default();
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                request_admin_user_role(id, select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"calc-run-kind\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.calc_run_kind = select.value());
            }
            return;
        }
        if let Ok(Some(radio)) = target.closest("[data-change=\"diagnose-mode\"]") {
            if let Ok(input) = radio.dyn_into::<HtmlInputElement>() {
                let is_dry_run = input.value() != "live";
                with_app(|app| app.diagnose_draft.dry_run = is_dry_run);
                render_preserving_focus();
                announce(if is_dry_run {
                    "Simulação selecionada."
                } else {
                    "Diagnóstico ao vivo selecionado."
                });
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"credential-portal\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                let cleared = with_app(|app| {
                    app.credential_draft.portal = select.value();
                    app.clear_credential_invalid_field("credential-portal")
                });
                if cleared {
                    clear_credential_invalid_dom("credential-portal");
                }
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"diagnose-portal\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.diagnose_draft.portal = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"diagnose-credential-id\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.diagnose_draft.credential_id = select.value());
            }
            return;
        }
        if let Ok(Some(select)) = target.closest("[data-change=\"task-new-priority\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                if let Some(priority) = parse_priority(&select.value()) {
                    with_app(|app| app.task_draft.priority = priority);
                }
            }
            return;
        }
        let Ok(Some(select)) = target.closest("[data-change=\"task-status\"]") else {
            return;
        };
        let Some(id) = select.get_attribute("data-id") else {
            return;
        };
        let Ok(select) = select.dyn_into::<HtmlSelectElement>() else {
            return;
        };
        if let Some(status) = parse_task_status(&select.value()) {
            apply_task_status_change(&id, status);
        }
    });
    listen(&doc, "change", change)?;

    let submit = Closure::<dyn Fn(Event)>::new(move |event: Event| {
        let Some(form) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        match form.get_attribute("data-form").as_deref() {
            Some("calculation") => {
                event.prevent_default();
                let value_of = |name: &str| -> String {
                    let selector = format!("input[name=\"{name}\"]");
                    form.query_selector(&selector)
                        .ok()
                        .flatten()
                        .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
                        .map(|input| input.value())
                        .unwrap_or_default()
                };
                let principal = value_of("principal");
                let months = value_of("months");
                let rate = value_of("rate");
                let fine = value_of("fine");
                let fees = value_of("fees");
                with_app(|app| {
                    app.submit_calculation(&principal, &months, &rate, &fine, &fees);
                });
                render_now();
                let Some(doc) = document() else { return };
                if !focus_id(&doc, "calc-result") {
                    focus_id(&doc, "page-title");
                }
                announce("Resultado do cálculo atualizado.");
            }
            Some("auth") => {
                event.prevent_default();
                submit_auth(&form);
            }
            Some("credential") => {
                event.prevent_default();
                submit_credential(&form);
            }
            Some("task-add") => {
                event.prevent_default();
                submit_task_add(&form);
            }
            Some("contact-save") => {
                event.prevent_default();
                let id = new_record_id("contact");
                persist_cadastro(|app, now| app.save_contact_draft(id, now));
            }
            Some("process-save") => {
                event.prevent_default();
                let id = new_record_id("process");
                persist_cadastro(|app, now| app.save_process_draft(id, now));
            }
            Some("finance-save") => {
                event.prevent_default();
                let id = new_record_id("fin");
                persist_cadastro(|app, now| app.save_finance_draft(id, now));
            }
            Some("credential-totp-verify") => {
                event.prevent_default();
                submit_totp_verify(&form);
            }
            Some("collector-diagnose") => {
                event.prevent_default();
                submit_collector_diagnose(&form);
            }
            Some("step-up") => {
                event.prevent_default();
                submit_step_up(&form);
            }
            Some("mfa-verify") => {
                event.prevent_default();
                submit_mfa_verify(&form);
            }
            Some("mfa-disable") => {
                event.prevent_default();
                submit_mfa_disable(&form);
            }
            Some("password-change") => {
                event.prevent_default();
                submit_password_change(&form);
            }
            Some("admin-invite-create") => {
                event.prevent_default();
                submit_admin_invite_create(&form);
            }
            Some("cnis-import") => {
                event.prevent_default();
                submit_cnis_import(&form);
            }
            Some("calc-run") => {
                event.prevent_default();
                submit_calc_run(&form);
            }
            Some("global-search") => {
                event.prevent_default();
                submit_global_search(&form);
            }
            Some("judicial-job-create") => {
                event.prevent_default();
                submit_judicial_job_create(&form);
            }
            Some("document-upload") => {
                event.prevent_default();
                submit_document_upload(&form);
            }
            _ => {}
        }
    });
    listen(&doc, "submit", submit)?;

    let paste = Closure::<dyn Fn(Event)>::new(move |event: Event| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        let in_qr_zone = target
            .closest("[data-paste=\"credential-qr-image\"], #credential-totp")
            .ok()
            .flatten()
            .is_some();
        if !in_qr_zone {
            return;
        }
        if target.id() == "credential-totp" && maybe_inspect_pasted_migration_text(&event) {
            return;
        }
        handle_qr_paste_event(&event);
    });
    listen(&doc, "paste", paste)?;

    if let Some(win) = window() {
        let popstate = Closure::<dyn Fn(Event)>::new(move |_event: Event| {
            let modal_open = with_app(|app| app.step_up_modal_open);
            if modal_open {
                clear_pending_step_up_action();
                with_app(|app| app.close_step_up_modal());
            }
            let search = read_location_search().unwrap_or_default();
            let parsed = parse_deep_link(&search);
            let is_auth = with_app(|app| app.is_authenticated());
            match parsed {
                Some(link) if is_auth => {
                    with_app(|app| app.apply_deep_link(link));
                    render_now();
                    focus_page_title();
                    maybe_load_screen_data();
                }
                Some(link) => {
                    with_app(|app| app.set_pending_deep_link(Some(link)));
                    if modal_open {
                        render_now();
                    }
                }
                None if search.trim().is_empty() && is_auth => {
                    with_app(|app| app.navigate(Screen::Dashboard));
                    render_now();
                    focus_page_title();
                }
                None => {
                    if modal_open {
                        render_now();
                    }
                }
            }
        });
        listen_window(&win, "popstate", popstate)?;

        let storage = Closure::<dyn Fn(Event)>::new(move |event: Event| {
            let key = js_sys::Reflect::get(event.as_ref(), &JsValue::from_str("key"))
                .ok()
                .and_then(|v| v.as_string());
            let new_value = js_sys::Reflect::get(event.as_ref(), &JsValue::from_str("newValue"))
                .ok()
                .and_then(|v| v.as_string());
            if key.as_deref() == Some(AUTH_EVENT_KEY)
                && new_value
                    .as_deref()
                    .is_some_and(|val| val.starts_with("rotated:"))
            {
                if with_app(|app| app.is_authenticated()) {
                    wasm_bindgen_futures::spawn_local(refresh_csrf_after_rotation());
                }
                return;
            }
            if key.as_deref() == Some(AUTH_EVENT_KEY)
                && new_value
                    .as_deref()
                    .is_some_and(|val| val.starts_with("logout:"))
            {
                clear_all_pending_secrets();
                with_app(|app| {
                    app.session_expired("Você saiu em outra aba. Entre novamente.");
                });
                render_now();
                announce("Você saiu em outra aba.");
            }
        });
        listen_window(&win, "storage", storage)?;
    }

    let keydown = Closure::<dyn Fn(Event)>::new(move |event: Event| {
        let Some(key_event) = event.dyn_ref::<web_sys::KeyboardEvent>() else {
            return;
        };
        let (open, modal_open, ui_beta) =
            with_app(|app| (app.sidebar_open, app.step_up_modal_open, app.ui_beta));
        if ui_beta && !modal_open && !open {
            let key = key_event.key();
            let target = event
                .target()
                .and_then(|target| target.dyn_into::<Element>().ok());
            let tag = target
                .as_ref()
                .map(|element| element.tag_name().to_ascii_uppercase())
                .unwrap_or_default();
            let editable = matches!(tag.as_str(), "INPUT" | "TEXTAREA" | "SELECT")
                || target
                    .as_ref()
                    .is_some_and(|element| element.get_attribute("contenteditable").is_some());
            let ctrl = key_event.ctrl_key() || key_event.meta_key();
            if (ctrl && key.eq_ignore_ascii_case("k"))
                || (!editable && !ctrl && !key_event.alt_key() && key == "/")
            {
                event.prevent_default();
                focus_global_search_beta();
                return;
            }
            if key == "Escape" {
                if let Some(_element) = target
                    .as_ref()
                    .filter(|element| element.id() == "global-search-input")
                {
                    event.prevent_default();
                    close_global_search_beta();
                    return;
                }
            }
        }
        if key_event.key() == "Escape" && modal_open {
            cancel_step_up();
            return;
        }
        if key_event.key() == "Escape" && open {
            with_app(|app| app.close_sidebar());
            render_now();
            if let Some(current) = document() {
                focus_id(&current, "menuToggle");
            }
            announce("Navegação fechada.");
            return;
        }
        if key_event.key() == "Tab" {
            if modal_open {
                trap_focus_in(key_event, "#step-up-modal");
            } else if open {
                trap_sidebar_focus(key_event);
            }
        }
    });
    listen(&doc, "keydown", keydown)?;
    Ok(())
}

fn same_element(a: &Element, b: &Element) -> bool {
    js_sys::Object::is(a.unchecked_ref::<JsValue>(), b.unchecked_ref::<JsValue>())
}

/// Mantém o foco contido no drawer móvel enquanto `sidebar_open` (Tab/Shift+Tab).
fn trap_sidebar_focus(key_event: &web_sys::KeyboardEvent) {
    trap_focus_in(key_event, "#sidebar");
}

/// Mantém o foco contido no container modal/drawer ativo (Tab/Shift+Tab).
fn trap_focus_in(key_event: &web_sys::KeyboardEvent, selector: &str) {
    let Some(doc) = document() else { return };
    let Ok(Some(container)) = doc.query_selector(selector) else {
        return;
    };
    let Ok(list) = container.query_selector_all(
        "button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), \
         textarea:not([disabled]), [tabindex]:not([tabindex=\"-1\"])",
    ) else {
        return;
    };
    let mut items: Vec<Element> = Vec::new();
    for index in 0..list.length() {
        if let Some(node) = list.item(index) {
            if let Ok(element) = node.dyn_into::<Element>() {
                items.push(element);
            }
        }
    }
    let (Some(first), Some(last)) = (items.first(), items.last()) else {
        return;
    };
    let active = doc.active_element();
    let inside = active
        .as_ref()
        .is_some_and(|current| items.iter().any(|item| same_element(current, item)));
    if key_event.shift_key() {
        let at_first = active
            .as_ref()
            .is_some_and(|current| same_element(current, first));
        if at_first || !inside {
            key_event.prevent_default();
            focus_element(last);
        }
    } else {
        let at_last = active
            .as_ref()
            .is_some_and(|current| same_element(current, last));
        if at_last || !inside {
            key_event.prevent_default();
            focus_element(first);
        }
    }
}

// ---------------------------------------------------------------------------
// Sondagem do backend
// ---------------------------------------------------------------------------

async fn probe_api() {
    // 1. /api/health
    let outcome = match http_request("GET", "/api/health", None, None).await {
        Ok(outcome) => outcome,
        Err(_) => {
            with_app(|app| app.api_fallback_demo(CONNECTION_FAILED));
            return;
        }
    };
    if !(200..300).contains(&outcome.status) {
        if outcome.status == 404 || outcome.status == 405 {
            with_app(|app| app.api_fallback_demo("Servidor não encontrado."));
            return;
        }
        with_app(|app| app.api_health_recorded(false));
        apply_http_failure(
            outcome.status,
            &outcome.body,
            outcome.retry_after.as_deref(),
        );
        return;
    }
    let health = match parse_health(&outcome.body) {
        Ok(health) => health,
        Err(error) => {
            with_app(|app| {
                app.api_health_recorded(false);
                app.apply_api_error(&error);
            });
            return;
        }
    };
    if let Some(detail) = health.degradation_detail() {
        log_warn(&format!("ATRIUM: {detail}"));
        with_app(|app| {
            app.api_health_recorded(false);
            app.api_health_details(health.store_status.clone(), health.store_integrity.clone());
            app.report_error(HEALTH_PROBLEM);
        });
        return;
    }
    with_app(|app| {
        app.api_health_recorded(true);
        app.api_health_details(health.store_status.clone(), health.store_integrity.clone());
    });

    // 2. /api/auth/status: resposta emitida antes de um logout/login é descartada,
    // senão reporia em RAM o perfil e o CSRF da sessão anterior.
    let epoch = current_auth_epoch();
    let result = http_request("GET", AUTH_STATUS_PATH, None, None).await;
    if current_auth_epoch() != epoch {
        return;
    }
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(_) => {
            with_app(|app| app.report_error(CONNECTION_FAILED));
            return;
        }
    };
    if !(200..300).contains(&outcome.status) {
        if is_session_expired_401(outcome.status, &outcome.body, false) {
            handle_session_401(SESSION_ENDED);
        } else {
            apply_http_failure(
                outcome.status,
                &outcome.body,
                outcome.retry_after.as_deref(),
            );
        }
        with_app(|app| app.auth_status_failed("Não foi possível verificar sua sessão."));
        return;
    }
    let auth = match parse_auth_status(&outcome.body) {
        Ok(auth) => auth,
        Err(error) => {
            with_app(|app| app.apply_api_error(&error));
            return;
        }
    };
    let authenticated = auth.authenticated;
    let session_reset = with_app(|app| app.apply_auth_status(auth));
    if session_reset {
        clear_all_pending_secrets();
    }
    if !authenticated {
        if session_reset {
            emit_cross_tab_logout();
        }
        with_app(|app| app.api_unauthenticated(""));
        return;
    }
    with_app(|app| app.api_authenticated());
    apply_pending_deep_link_if_authenticated();

    // 3. /api/state (somente leitura; projeção autorizada pelo servidor)
    load_state().await;
    // 4. /api/workspaces (apenas se a sessão permanece ativa após /api/state)
    if with_app(|app| app.is_authenticated()) {
        load_workspaces().await;
    }
}

fn spawn_api_probe() {
    with_app(|app| app.begin_api_check());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async {
        probe_api().await;
        render_preserving_focus();
    });
}

// ---------------------------------------------------------------------------
// Conta (Step-up, MFA, Troca de Senha), Admin, Backups, CNIS e Leitura de QR
// ---------------------------------------------------------------------------

fn handle_session_401(detail: &str) {
    clear_all_pending_secrets();
    with_app(|app| {
        app.session_expired(detail.to_string());
    });
    emit_cross_tab_logout();
}

// ----- Step-up -----

fn submit_step_up(form: &Element) {
    let scope = input_value(form, "input[name=\"scope\"]");
    let password = input_value(form, "input[name=\"password\"]");
    let code = input_value(form, "input[name=\"code\"]");
    let recovery_code = input_value(form, "input[name=\"recovery-code\"]");
    clear_input_value(form, "input[name=\"password\"]");
    clear_input_value(form, "input[name=\"code\"]");
    clear_input_value(form, "input[name=\"recovery-code\"]");
    let payload = match StepUpRequest::new(&scope, &password, &code, &recovery_code) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.step_up_failed(&ApiError::Validation(msg.to_string())));
            render_now();
            return;
        }
    };
    let csrf = with_app(|app| {
        app.step_up_modal_scope = scope.clone();
        app.begin_step_up();
        app.csrf_token.clone()
    });
    let epoch = current_auth_epoch();
    render_now();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            with_app(|app| app.step_up_failed(&ApiError::Validation(SEND_FAILED.to_string())));
            finish_async();
            return;
        };
        drop(payload);
        let mut succeeded = false;
        let result = http_request("POST", AUTH_STEP_UP_PATH, Some(body), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_step_up_response(&outcome.body) {
                    Ok(resp) => {
                        with_app(|app| app.step_up_succeeded(resp, &scope));
                        succeeded = true;
                    }
                    Err(err) => with_app(|app| app.step_up_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, true) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.step_up_failed(&err));
                }
            }
            Err(detail) => with_app(|app| app.step_up_failed(&ApiError::Unavailable(detail))),
        }
        if succeeded {
            let pending = PENDING_STEP_UP_ACTION.with(|cell| cell.borrow_mut().take());
            if let Some(action) = pending {
                if action.scope() == scope.trim() {
                    if let Some(step_up_token) =
                        with_app(|app| app.take_step_up_token(action.scope(), now_ms()))
                    {
                        dispatch_pending_step_up_action(action, step_up_token);
                        return;
                    }
                }
                drop(action);
            }
            finish_async();
            announce("Identidade confirmada.");
        } else {
            finish_async();
        }
    });
}

// ----- MFA da conta -----

fn spawn_mfa_enroll() {
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_mfa_action();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request(
            "POST",
            AUTH_MFA_ENROLL_PATH,
            Some("{}".to_string()),
            csrf.as_deref(),
        )
        .await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_mfa_enroll_response(&outcome.body) {
                    Ok(challenge) => with_app(|app| app.mfa_enroll_started(challenge)),
                    Err(err) => with_app(|app| app.mfa_action_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.mfa_action_failed(&err));
            }
            Err(detail) => with_app(|app| app.mfa_action_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

fn submit_mfa_verify(form: &Element) {
    let code = input_value(form, "input[name=\"code\"]");
    clear_input_value(form, "input[name=\"code\"]");
    let (enroll_token, expired, csrf) = with_app(|app| {
        let token = app
            .mfa_enroll_challenge
            .as_ref()
            .map(|c| c.enroll_token.clone())
            .unwrap_or_default();
        let expired = app
            .mfa_enroll_challenge
            .as_ref()
            .is_some_and(|c| c.is_expired(now_ms()));
        (token, expired, app.csrf_token.clone())
    });
    if expired {
        with_app(|app| {
            app.cancel_mfa_challenge();
            app.mfa_error = Some("O código expirou. Comece novamente.".to_string());
        });
        render_preserving_focus();
        return;
    }
    let payload = match MfaVerifyRequest::new(&enroll_token, &code) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.mfa_action_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    with_app(|app| app.begin_mfa_action());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            with_app(|app| app.mfa_action_failed(&ApiError::Validation(SEND_FAILED.to_string())));
            finish_async();
            return;
        };
        drop(payload);
        let result = http_request("POST", AUTH_MFA_VERIFY_PATH, Some(body), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_mfa_verify_response(&outcome.body) {
                    Ok(resp) => with_app(|app| {
                        app.mfa_enroll_verified(resp.mfa_enabled, resp.recovery_codes)
                    }),
                    Err(err) => with_app(|app| app.mfa_action_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, true) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.mfa_action_failed(&err));
            }
            Err(detail) => with_app(|app| app.mfa_action_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

fn spawn_mfa_rotate(payload: MfaRotateRequest, mut step_up_token: String) {
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_mfa_action();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            scrub_string(&mut step_up_token);
            with_app(|app| app.mfa_action_failed(&ApiError::Validation(SEND_FAILED.to_string())));
            finish_async();
            return;
        };
        drop(payload);
        let result = http_request_full(
            "POST",
            AUTH_MFA_ROTATE_PATH,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_mfa_rotate_response(&outcome.body) {
                    Ok(resp) => {
                        if resp.enroll_token.is_some() {
                            if let Some(challenge) = resp.into_challenge() {
                                with_app(|app| app.mfa_enroll_started(challenge));
                            } else {
                                with_app(|app| {
                                    app.mfa_action_failed(&ApiError::Server(
                                        200,
                                        "Não foi possível trocar o autenticador. Tente novamente."
                                            .to_string(),
                                    ))
                                });
                            }
                        } else {
                            with_app(|app| app.mfa_recovery_codes_rotated(resp.recovery_codes));
                        }
                    }
                    Err(err) => with_app(|app| app.mfa_action_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, true) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.mfa_action_failed(&err));
            }
            Err(detail) => with_app(|app| app.mfa_action_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

fn submit_mfa_disable(form: &Element) {
    let password = input_value(form, "input[name=\"password\"]");
    let code = input_value(form, "input[name=\"code\"]");
    let recovery_code = input_value(form, "input[name=\"recovery-code\"]");
    clear_input_value(form, "input[name=\"password\"]");
    clear_input_value(form, "input[name=\"code\"]");
    clear_input_value(form, "input[name=\"recovery-code\"]");
    let payload = match MfaDisableRequest::new(&password, &code, &recovery_code) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.mfa_action_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_mfa_action();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            with_app(|app| app.mfa_action_failed(&ApiError::Validation(SEND_FAILED.to_string())));
            finish_async();
            return;
        };
        drop(payload);
        let result = http_request("POST", AUTH_MFA_DISABLE_PATH, Some(body), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_mfa_disable_response(&outcome.body) {
                    Ok(resp) => {
                        apply_session_rotation(resp.csrf_token);
                        with_app(|app| app.mfa_disabled(resp.mfa_enabled));
                    }
                    Err(err) => with_app(|app| app.mfa_action_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, true) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.mfa_action_failed(&err));
            }
            Err(detail) => with_app(|app| app.mfa_action_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

// ----- Troca de senha -----

fn submit_password_change(form: &Element) {
    let mut current = input_value(form, "input[name=\"current-password\"]");
    let mut new_pwd = input_value(form, "input[name=\"new-password\"]");
    clear_input_value(form, "input[name=\"current-password\"]");
    clear_input_value(form, "input[name=\"new-password\"]");
    let payload = match PasswordChangeRequest::new(&current, &new_pwd) {
        Ok(req) => {
            scrub_string(&mut current);
            scrub_string(&mut new_pwd);
            req
        }
        Err(msg) => {
            scrub_string(&mut current);
            scrub_string(&mut new_pwd);
            with_app(|app| app.password_change_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let serialized = json_body(&payload);
    drop(payload);
    let Some(body) = serialized else {
        with_app(|app| app.password_change_failed(&ApiError::Validation(SEND_FAILED.to_string())));
        render_preserving_focus();
        return;
    };
    let body_guard = ScrubOptString(Some(body));
    let (csrf, step_up) = with_app(|app| {
        (
            app.csrf_token.clone(),
            app.take_step_up_token("account:password", now_ms()),
        )
    });
    if let Some(step_up) = step_up {
        spawn_password_change_body(body_guard, csrf, step_up);
    } else {
        prompt_step_up_for_action(PendingStepUpAction::PasswordChange {
            body: body_guard,
            csrf,
        });
    }
}

fn spawn_password_change_body(
    mut body_guard: ScrubOptString,
    csrf: Option<String>,
    mut step_up_token: String,
) {
    let epoch = current_auth_epoch();
    with_app(|app| app.begin_password_change());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = body_guard.0.take() else {
            scrub_string(&mut step_up_token);
            with_app(|app| {
                app.password_change_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            announce("Não foi possível alterar a senha.");
            return;
        };
        let mut changed_ok = false;
        let result = http_request_full(
            "POST",
            AUTH_PASSWORD_CHANGE_PATH,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_password_change_response(&outcome.body) {
                    Ok(resp) => {
                        changed_ok = true;
                        apply_session_rotation(resp.csrf_token);
                        with_app(|app| app.password_changed(resp.sessions_revoked));
                    }
                    Err(err) => with_app(|app| app.password_change_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, true) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.password_change_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.password_change_failed(&ApiError::Unavailable(detail)))
            }
        }
        scrub_string(&mut step_up_token);
        finish_async();
        announce(if changed_ok {
            "Senha alterada."
        } else {
            "Não foi possível alterar a senha."
        });
    });
}

// ----- Administração: usuários, convites e titularidade -----

fn spawn_admin_load() {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| {
        app.admin_users_loading();
        app.admin_invites_loading();
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let users_res = http_request("GET", ADMIN_USERS_PATH, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match users_res {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_admin_users(&outcome.body) {
                    Ok(users) => with_app(|app| app.admin_users_loaded(users)),
                    Err(err) => with_app(|app| app.admin_users_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                    with_app(|app| app.admin_users_failed(&err));
                    finish_async();
                    return;
                }
                with_app(|app| app.admin_users_failed(&err));
            }
            Err(detail) => with_app(|app| app.admin_users_failed(&ApiError::Unavailable(detail))),
        }
        let invites_res = http_request("GET", ADMIN_INVITES_PATH, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match invites_res {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_admin_invites(&outcome.body) {
                    Ok(invites) => with_app(|app| app.admin_invites_loaded(invites)),
                    Err(err) => with_app(|app| app.admin_invites_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.admin_invites_failed(&err));
            }
            Err(detail) => with_app(|app| app.admin_invites_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

fn submit_admin_invite_create(form: &Element) {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    let email = input_value(form, "input[name=\"email\"]");
    let role = form
        .query_selector("select[name=\"role\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|s| s.value())
        .unwrap_or_default();
    let payload = match CreateInviteRequest::new(&email, &role) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.admin_mutation_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let step_up = with_app(|app| {
        app.invite_draft_email = email;
        app.invite_draft_role = role;
        app.take_step_up_token("admin:users", now_ms())
    });
    if let Some(step_up) = step_up {
        spawn_admin_invite_create(payload, step_up);
    } else {
        prompt_step_up_for_action(PendingStepUpAction::AdminInviteCreate { payload });
    }
}

fn spawn_admin_invite_create(payload: CreateInviteRequest, mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_admin_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            scrub_string(&mut step_up_token);
            with_app(|app| {
                app.admin_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            announce("Não foi possível criar o convite.");
            return;
        };
        let mut created_ok = false;
        let result = http_request_full(
            "POST",
            ADMIN_INVITES_PATH,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_create_invite_response(&outcome.body) {
                    Ok(resp) => {
                        created_ok = true;
                        with_app(|app| app.invite_created(resp.invite, resp.invite_token));
                    }
                    Err(err) => with_app(|app| app.admin_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.admin_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.admin_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        scrub_string(&mut step_up_token);
        finish_async();
        announce(if created_ok {
            "Convite criado."
        } else {
            "Não foi possível criar o convite."
        });
    });
}

fn spawn_admin_invite_revoke(id: String) {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_admin_mutation();
        app.csrf_token.clone()
    });
    let path = admin_invite_delete_path(&id);
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request("DELETE", &path, None, csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_admin_invite_revoke_response(&outcome.body) {
                    Ok(resp) if resp.revoked => with_app(|app| app.invite_revoked(&id)),
                    Ok(_) => with_app(|app| {
                        app.admin_mutation_failed(&ApiError::Server(
                            200,
                            "Não foi possível cancelar o convite.".into(),
                        ))
                    }),
                    Err(err) => with_app(|app| app.admin_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.admin_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.admin_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn request_admin_user_status(id: String, status: String) {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    if let Err(msg) = AdminUserStatusRequest::new(&status) {
        with_app(|app| app.admin_mutation_failed(&ApiError::Validation(msg.to_string())));
        render_preserving_focus();
        return;
    }
    let step_up = with_app(|app| app.take_step_up_token("admin:users", now_ms()));
    if let Some(step_up) = step_up {
        spawn_admin_user_status(id, status, step_up);
    } else {
        prompt_step_up_for_action(PendingStepUpAction::AdminUserStatus { id, status });
    }
}

fn spawn_admin_user_status(id: String, status: String, mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let payload = match AdminUserStatusRequest::new(&status) {
        Ok(req) => req,
        Err(msg) => {
            scrub_string(&mut step_up_token);
            with_app(|app| app.admin_mutation_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let path = admin_user_status_path(&id);
    let csrf = with_app(|app| {
        app.begin_admin_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            scrub_string(&mut step_up_token);
            with_app(|app| {
                app.admin_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            announce("Não foi possível alterar a situação.");
            return;
        };
        let mut updated_ok = false;
        let result = http_request_full(
            "POST",
            &path,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_admin_user_mutation_response(&outcome.body) {
                    Ok(resp) => {
                        updated_ok = true;
                        if let Some(user) = resp.user {
                            with_app(|app| app.admin_user_updated(user, "Situação atualizada."));
                        } else {
                            with_app(|app| {
                                app.admin_busy = false;
                                app.admin_notice = Some("Situação atualizada.".to_string());
                            });
                        }
                    }
                    Err(err) => with_app(|app| app.admin_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.admin_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.admin_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        scrub_string(&mut step_up_token);
        finish_async();
        announce(if updated_ok {
            "Situação atualizada."
        } else {
            "Não foi possível alterar a situação."
        });
    });
}

fn request_admin_user_role(id: String, role: String) {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    if let Err(msg) = AdminUserRoleRequest::new(&role) {
        with_app(|app| app.admin_mutation_failed(&ApiError::Validation(msg.to_string())));
        render_preserving_focus();
        return;
    }
    let step_up = with_app(|app| app.take_step_up_token("admin:users", now_ms()));
    if let Some(step_up) = step_up {
        spawn_admin_user_role(id, role, step_up);
    } else {
        prompt_step_up_for_action(PendingStepUpAction::AdminUserRole { id, role });
    }
}

fn spawn_admin_user_role(id: String, role: String, mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let payload = match AdminUserRoleRequest::new(&role) {
        Ok(req) => req,
        Err(msg) => {
            scrub_string(&mut step_up_token);
            with_app(|app| app.admin_mutation_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let path = admin_user_role_path(&id);
    let csrf = with_app(|app| {
        app.begin_admin_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            scrub_string(&mut step_up_token);
            with_app(|app| {
                app.admin_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            announce("Não foi possível alterar o papel.");
            return;
        };
        let mut updated_ok = false;
        let result = http_request_full(
            "POST",
            &path,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_admin_user_mutation_response(&outcome.body) {
                    Ok(resp) => {
                        updated_ok = true;
                        if let Some(user) = resp.user {
                            with_app(|app| app.admin_user_updated(user, "Papel atualizado."));
                        } else {
                            with_app(|app| {
                                app.admin_busy = false;
                                app.admin_notice = Some("Papel atualizado.".to_string());
                            });
                        }
                    }
                    Err(err) => with_app(|app| app.admin_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.admin_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.admin_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        scrub_string(&mut step_up_token);
        finish_async();
        announce(if updated_ok {
            "Papel atualizado."
        } else {
            "Não foi possível alterar o papel."
        });
    });
}

fn spawn_ownership_transfer(target_user_id: String, mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let epoch = current_auth_epoch();
    let payload = match OwnershipTransferRequest::new(&target_user_id) {
        Ok(req) => req,
        Err(msg) => {
            scrub_string(&mut step_up_token);
            with_app(|app| app.admin_mutation_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let csrf = with_app(|app| {
        app.begin_admin_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            scrub_string(&mut step_up_token);
            with_app(|app| {
                app.admin_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            return;
        };
        let result = http_request_full(
            "POST",
            ADMIN_OWNERSHIP_TRANSFER_PATH,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_ownership_transfer_response(&outcome.body) {
                    Ok(resp) => {
                        clear_all_pending_secrets();
                        with_app(|app| app.ownership_transferred(&resp.new_owner_id));
                        emit_cross_tab_logout();
                    }
                    Err(err) => with_app(|app| app.admin_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.admin_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.admin_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

// ----- Backups e restauração -----

fn fetch_system_updates() {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| app.system_updates_loading());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request("GET", SYSTEM_UPDATES_PATH, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_system_update_status(&outcome.body) {
                    Ok(status) => with_app(|app| app.system_updates_loaded(status)),
                    Err(err) => with_app(|app| app.system_updates_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.system_updates_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.system_updates_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn check_system_updates() {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_system_update_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request(
            "POST",
            SYSTEM_UPDATES_CHECK_PATH,
            Some("{}".to_string()),
            csrf.as_deref(),
        )
        .await;
        if current_auth_epoch() != epoch {
            return;
        }
        let announcement = match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_system_update_status(&outcome.body) {
                    Ok(status) => {
                        let msg = match &status.available_version {
                            Some(ver) => format!("Nova versão v{ver} disponível para instalação."),
                            None => "Você já usa a versão mais recente.".to_string(),
                        };
                        with_app(|app| app.system_update_mutation_succeeded(status, msg.clone()));
                        msg
                    }
                    Err(err) => {
                        with_app(|app| app.system_update_mutation_failed(&err));
                        "Não foi possível verificar atualizações.".to_string()
                    }
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.system_update_mutation_failed(&err));
                "Não foi possível verificar atualizações.".to_string()
            }
            Err(detail) => {
                with_app(|app| {
                    app.system_update_mutation_failed(&ApiError::Unavailable(detail));
                });
                "Não foi possível verificar atualizações.".to_string()
            }
        };
        finish_async();
        announce(&announcement);
    });
}

fn apply_system_update(mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_system_update_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request_full(
            "POST",
            SYSTEM_UPDATES_APPLY_PATH,
            Some("{}".to_string()),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        let announcement = match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_system_update_status(&outcome.body) {
                    Ok(status) => {
                        let msg = format!(
                            "Atualização para v{} concluída. Reinicie o aplicativo para finalizar.",
                            status.current_version
                        );
                        with_app(|app| app.system_update_mutation_succeeded(status, msg.clone()));
                        msg
                    }
                    Err(err) => {
                        with_app(|app| app.system_update_mutation_failed(&err));
                        "Não foi possível aplicar a atualização.".to_string()
                    }
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.system_update_mutation_failed(&err));
                "Não foi possível aplicar a atualização.".to_string()
            }
            Err(detail) => {
                with_app(|app| {
                    app.system_update_mutation_failed(&ApiError::Unavailable(detail));
                });
                "Não foi possível aplicar a atualização.".to_string()
            }
        };
        finish_async();
        announce(&announcement);
    });
}

fn rollback_system_update(mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_system_update_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request_full(
            "POST",
            SYSTEM_UPDATES_ROLLBACK_PATH,
            Some("{}".to_string()),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        let announcement = match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_system_update_status(&outcome.body) {
                    Ok(status) => {
                        let msg = format!(
                            "Versão anterior v{} restaurada. Reinicie o aplicativo para finalizar.",
                            status.current_version
                        );
                        with_app(|app| app.system_update_mutation_succeeded(status, msg.clone()));
                        msg
                    }
                    Err(err) => {
                        with_app(|app| app.system_update_mutation_failed(&err));
                        "Não foi possível restaurar a versão anterior.".to_string()
                    }
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.system_update_mutation_failed(&err));
                "Não foi possível restaurar a versão anterior.".to_string()
            }
            Err(detail) => {
                with_app(|app| {
                    app.system_update_mutation_failed(&ApiError::Unavailable(detail));
                });
                "Não foi possível restaurar a versão anterior.".to_string()
            }
        };
        finish_async();
        announce(&announcement);
    });
}

fn save_system_update_settings(mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let (csrf, req) = with_app(|app| {
        app.begin_system_update_mutation();
        let req = SystemUpdateSettingsRequest {
            auto_update_enabled: app.update_draft_auto,
            check_interval_minutes: app.update_draft_interval,
            channel: app.update_draft_channel.clone(),
        };
        (app.csrf_token.clone(), req)
    });
    let payload = match serialize_system_update_settings(&req) {
        Ok(body) => body,
        Err(err) => {
            scrub_string(&mut step_up_token);
            with_app(|app| app.system_update_mutation_failed(&err));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request_full(
            "POST",
            SYSTEM_UPDATES_SETTINGS_PATH,
            Some(payload),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        let announcement = match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_system_update_status(&outcome.body) {
                    Ok(status) => {
                        let msg = "Preferências de atualização salvas.".to_string();
                        with_app(|app| app.system_update_mutation_succeeded(status, msg.clone()));
                        msg
                    }
                    Err(err) => {
                        with_app(|app| app.system_update_mutation_failed(&err));
                        "Não foi possível salvar as preferências de atualização.".to_string()
                    }
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.system_update_mutation_failed(&err));
                "Não foi possível salvar as preferências de atualização.".to_string()
            }
            Err(detail) => {
                with_app(|app| {
                    app.system_update_mutation_failed(&ApiError::Unavailable(detail));
                });
                "Não foi possível salvar as preferências de atualização.".to_string()
            }
        };
        finish_async();
        announce(&announcement);
    });
}

fn spawn_backups_load() {
    if !with_app(|app| app.is_admin()) {
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| app.backups_loading());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request("GET", SYSTEM_BACKUPS_PATH, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_backups_list(&outcome.body) {
                    Ok(items) => with_app(|app| app.backups_loaded(items)),
                    Err(err) => with_app(|app| app.backups_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.backups_failed(&err));
            }
            Err(detail) => with_app(|app| app.backups_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

fn spawn_backup_create(mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_backup_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let mut created_ok = false;
        let result = http_request_full(
            "POST",
            SYSTEM_BACKUPS_PATH,
            Some("{}".to_string()),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_backup_create_response(&outcome.body) {
                    Ok(resp) => {
                        created_ok = true;
                        with_app(|app| app.backup_created(resp.backup));
                    }
                    Err(err) => with_app(|app| app.backup_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.backup_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.backup_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        scrub_string(&mut step_up_token);
        finish_async();
        announce(if created_ok {
            "Backup criado."
        } else {
            "Não foi possível criar o backup."
        });
    });
}

fn spawn_backup_restore(name: String, mut step_up_token: String) {
    if !with_app(|app| app.is_admin()) {
        scrub_string(&mut step_up_token);
        return;
    }
    let epoch = current_auth_epoch();
    let payload = match BackupRestoreRequest::new(&name) {
        Ok(req) => req,
        Err(msg) => {
            scrub_string(&mut step_up_token);
            with_app(|app| app.backup_mutation_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let csrf = with_app(|app| {
        app.begin_backup_mutation();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            scrub_string(&mut step_up_token);
            with_app(|app| {
                app.backup_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            return;
        };
        let result = http_request_full(
            "POST",
            SYSTEM_BACKUPS_RESTORE_PATH,
            Some(body),
            csrf.as_deref(),
            None,
            Some(&step_up_token),
        )
        .await;
        scrub_string(&mut step_up_token);
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_backup_restore_response(&outcome.body) {
                    Ok(_) => with_app(|app| app.backup_restored()),
                    Err(err) => with_app(|app| app.backup_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.backup_mutation_failed(&err));
            }
            Err(detail) => {
                with_app(|app| app.backup_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

// ----- Importação CNIS e execução de cálculo no servidor -----

fn handle_cnis_file(input: &HtmlInputElement) {
    if !with_app(|app| app.is_authenticated()) {
        clear_pending_cnis();
        input.set_value("");
        with_app(|app| {
            app.cnis_file_name = None;
            app.cnis_file_format = None;
            app.cnis_import_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            });
        });
        render_preserving_focus();
        return;
    }
    let Some(files) = input.files() else { return };
    let Some(file) = files.get(0) else { return };
    let Some((name, format)) = classify_cnis_file_name(&file.name()) else {
        clear_pending_cnis();
        input.set_value("");
        with_app(|app| {
            app.cnis_file_name = None;
            app.cnis_file_format = None;
            app.cnis_import_failed(&ApiError::Validation(
                "Selecione um arquivo .xlsx, .pdf, .csv ou .txt.".to_string(),
            ));
        });
        render_preserving_focus();
        return;
    };
    if file.size() > MAX_CNIS_UPLOAD_BYTES as f64 {
        clear_pending_cnis();
        input.set_value("");
        with_app(|app| {
            app.cnis_file_name = None;
            app.cnis_file_format = None;
            app.cnis_import_failed(&ApiError::Validation(
                "O extrato passa de 10 MB. Escolha outro arquivo.".to_string(),
            ));
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    let promise = web_sys::Blob::array_buffer(file.unchecked_ref::<web_sys::Blob>());
    wasm_bindgen_futures::spawn_local(async move {
        match JsFuture::from(promise).await {
            Ok(buffer) => {
                let mut bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                if current_auth_epoch() != epoch {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    return;
                }
                if !with_app(|app| app.is_authenticated()) {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    clear_pending_cnis();
                    return;
                }
                if bytes.len() > MAX_CNIS_UPLOAD_BYTES {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    clear_pending_cnis();
                    with_app(|app| {
                        app.cnis_file_name = None;
                        app.cnis_file_format = None;
                        app.cnis_import_failed(&ApiError::Validation(
                            "O extrato passa de 10 MB. Escolha outro arquivo.".to_string(),
                        ));
                    });
                    render_preserving_focus();
                    return;
                }
                let encoded = encode_base64(&bytes);
                bytes.fill(0);
                std::hint::black_box(&bytes);
                PENDING_CNIS_FILE.with(|cell| {
                    if let Some((_, _, mut old)) =
                        cell.borrow_mut()
                            .replace((name.clone(), format.to_string(), encoded))
                    {
                        scrub_string(&mut old);
                    }
                });
                with_app(|app| {
                    app.cnis_file_name = Some(name);
                    app.cnis_file_format = Some(format.to_string());
                });
                render_preserving_focus();
                announce("Extrato selecionado.");
            }
            Err(_) => {
                if current_auth_epoch() != epoch {
                    return;
                }
                if !with_app(|app| app.is_authenticated()) {
                    clear_pending_cnis();
                    return;
                }
                clear_pending_cnis();
                with_app(|app| {
                    app.cnis_import_failed(&ApiError::Validation(
                        "Não foi possível ler o arquivo. Tente novamente.".to_string(),
                    ))
                });
                render_preserving_focus();
            }
        }
    });
}

fn submit_cnis_import(form: &Element) {
    let text = textarea_value(form, "textarea[name=\"cnis-text\"]");
    clear_textarea_value(form, "textarea[name=\"cnis-text\"]");
    clear_input_value(form, "input[name=\"cnis-file\"]");
    let pending = PENDING_CNIS_FILE.with(|cell| cell.borrow_mut().take());
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.cnis_file_name = None;
            app.cnis_file_format = None;
            app.cnis_import_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            });
        });
        render_preserving_focus();
        return;
    }
    let payload = match pending {
        Some((_, format, encoded)) => CnisImportRequest::from_file(&format, &encoded),
        None => CnisImportRequest::from_text(&text),
    };
    let req = match payload {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| {
                app.cnis_file_name = None;
                app.cnis_file_format = None;
                app.cnis_import_failed(&ApiError::Validation(msg.to_string()));
            });
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_cnis_import();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&req) else {
            with_app(|app| app.cnis_import_failed(&ApiError::Validation(SEND_FAILED.to_string())));
            finish_async();
            return;
        };
        drop(req);
        let result = http_request(
            "POST",
            CALCULATIONS_CNIS_IMPORT_PATH,
            Some(body),
            csrf.as_deref(),
        )
        .await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_cnis_import_response(&outcome.body) {
                    Ok(resp) => with_app(|app| app.cnis_import_completed(resp)),
                    Err(err) => with_app(|app| app.cnis_import_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.cnis_import_failed(&err));
            }
            Err(detail) => with_app(|app| app.cnis_import_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

fn submit_calc_run(form: &Element) {
    let kind = form
        .query_selector("select[name=\"kind\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|s| s.value())
        .unwrap_or_default();
    let payload_text = textarea_value(form, "textarea[name=\"payload\"]");
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.calc_run_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    with_app(|app| {
        app.calc_run_kind = kind.clone();
        app.calc_run_payload = payload_text.clone();
    });
    let req = match CalculationRunRequest::new(&kind, &payload_text) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.calc_run_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_calc_run();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&req) else {
            with_app(|app| app.calc_run_failed(&ApiError::Validation(SEND_FAILED.to_string())));
            finish_async();
            return;
        };
        drop(req);
        let result = http_request("POST", CALCULATIONS_RUN_PATH, Some(body), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_calculation_run_response(&outcome.body) {
                    Ok(resp) => with_app(|app| app.calc_run_completed(resp)),
                    Err(err) => with_app(|app| app.calc_run_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                }
                with_app(|app| app.calc_run_failed(&err));
            }
            Err(detail) => with_app(|app| app.calc_run_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
    });
}

// ----- Leitura local de imagem QR TOTP em pure-Rust/WASM (`rqrr`) -----

const MAX_QR_CANVAS_SIDE: u32 = 2048;

fn handle_qr_image_file(input: &HtmlInputElement) {
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        clear_pending_qr_totp();
        input.set_value("");
        with_app(|app| app.set_qr_totp_error(ADMIN_SIGN_IN_FIRST));
        render_preserving_focus();
        return;
    }
    let Some(files) = input.files() else { return };
    let Some(file) = files.get(0) else { return };
    let mime = file.type_();
    let name = file.name();
    let size = file.size();
    input.set_value("");
    if !is_supported_qr_image(&mime, &name) {
        clear_pending_qr_totp();
        with_app(|app| {
            app.set_qr_totp_error("Use uma imagem PNG, JPEG ou WebP, ou cole o código.")
        });
        render_preserving_focus();
        return;
    }
    if size > MAX_QR_IMAGE_BYTES as f64 {
        clear_pending_qr_totp();
        with_app(|app| app.set_qr_totp_error(QR_TOO_LARGE));
        render_preserving_focus();
        return;
    }
    let blob: web_sys::Blob = file.unchecked_into();
    wasm_bindgen_futures::spawn_local(async move {
        if decode_qr_image_blob(blob).await {
            render_preserving_focus();
        }
    });
}

fn handle_qr_paste_event(event: &Event) {
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        return;
    }
    let Ok(clipboard) = js_sys::Reflect::get(event.as_ref(), &JsValue::from_str("clipboardData"))
    else {
        return;
    };
    if clipboard.is_null() || clipboard.is_undefined() {
        return;
    }
    let Ok(files_val) = js_sys::Reflect::get(&clipboard, &JsValue::from_str("files")) else {
        return;
    };
    let Ok(files) = files_val.dyn_into::<web_sys::FileList>() else {
        return;
    };
    let Some(file) = files.get(0) else { return };
    let mime = file.type_();
    let name = file.name();
    let size = file.size();
    if !is_supported_qr_image(&mime, &name) {
        return;
    }
    event.prevent_default();
    if size > MAX_QR_IMAGE_BYTES as f64 {
        clear_pending_qr_totp();
        with_app(|app| app.set_qr_totp_error(QR_TOO_LARGE));
        render_preserving_focus();
        return;
    }
    let blob: web_sys::Blob = file.unchecked_into();
    wasm_bindgen_futures::spawn_local(async move {
        if decode_qr_image_blob(blob).await {
            render_preserving_focus();
        }
    });
}

fn safe_qr_data_url_mime(raw_mime: &str) -> &'static str {
    match raw_mime.trim().to_ascii_lowercase().as_str() {
        "image/jpeg" | "image/jpg" => "image/jpeg",
        "image/webp" => "image/webp",
        _ => "image/png",
    }
}

fn cap_qr_dimensions(nat_w: u32, nat_h: u32) -> Option<(u32, u32)> {
    if nat_w == 0 || nat_h == 0 {
        return None;
    }
    let max_side = nat_w.max(nat_h);
    if max_side > MAX_QR_CANVAS_SIDE {
        let ratio = f64::from(MAX_QR_CANVAS_SIDE) / f64::from(max_side);
        let dw = (f64::from(nat_w) * ratio).round().max(1.0) as u32;
        let dh = (f64::from(nat_h) * ratio).round().max(1.0) as u32;
        Some((dw.min(MAX_QR_CANVAS_SIDE), dh.min(MAX_QR_CANVAS_SIDE)))
    } else {
        Some((nat_w, nat_h))
    }
}

/// Lê os pixels RGBA da imagem em `<canvas>` offscreen (`<= 2048 px`, fundo branco),
/// sem usar URLs `blob:` (respeitando `img-src 'self' data:` da CSP estrita).
async fn extract_qr_rgba_from_blob(
    doc: &Document,
    blob: &web_sys::Blob,
) -> Result<(Vec<u8>, u32, u32), &'static str> {
    let canvas_el = doc.create_element("canvas").map_err(|_| QR_UNREADABLE)?;
    let canvas = canvas_el
        .dyn_into::<HtmlCanvasElement>()
        .map_err(|_| QR_UNREADABLE)?;

    // Caminho principal: createImageBitmap(blob) — não aciona img-src da CSP e evita base64.
    let maybe_create_bitmap = window()
        .and_then(|win| {
            js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("createImageBitmap")).ok()
        })
        .filter(JsValue::is_function)
        .map(|val| val.unchecked_into::<js_sys::Function>());

    if let (Some(win), Some(create_bitmap)) = (window(), maybe_create_bitmap) {
        let promise_val = create_bitmap
            .call1(win.as_ref(), blob.as_ref())
            .map_err(|_| QR_UNREADABLE)?;
        let promise = promise_val
            .dyn_into::<js_sys::Promise>()
            .map_err(|_| QR_UNREADABLE)?;
        let bitmap_val = JsFuture::from(promise).await.map_err(|_| QR_UNREADABLE)?;
        let bitmap = bitmap_val
            .dyn_into::<ImageBitmap>()
            .map_err(|_| QR_UNREADABLE)?;
        let Some((draw_w, draw_h)) = cap_qr_dimensions(bitmap.width(), bitmap.height()) else {
            bitmap.close();
            return Err(QR_UNREADABLE);
        };
        canvas.set_width(draw_w);
        canvas.set_height(draw_h);
        let Some(ctx) = canvas
            .get_context("2d")
            .ok()
            .flatten()
            .and_then(|c| c.dyn_into::<CanvasRenderingContext2d>().ok())
        else {
            bitmap.close();
            canvas.set_width(0);
            canvas.set_height(0);
            return Err(QR_UNREADABLE);
        };
        let dw_f = f64::from(draw_w);
        let dh_f = f64::from(draw_h);
        ctx.set_fill_style_str("#ffffff");
        ctx.fill_rect(0.0, 0.0, dw_f, dh_f);
        let draw_res =
            ctx.draw_image_with_image_bitmap_and_dw_and_dh(&bitmap, 0.0, 0.0, dw_f, dh_f);
        bitmap.close();
        if draw_res.is_err() {
            ctx.clear_rect(0.0, 0.0, dw_f, dh_f);
            canvas.set_width(0);
            canvas.set_height(0);
            return Err(QR_UNREADABLE);
        }
        let image_data = ctx.get_image_data(0.0, 0.0, dw_f, dh_f);
        ctx.clear_rect(0.0, 0.0, dw_f, dh_f);
        canvas.set_width(0);
        canvas.set_height(0);
        let image_data = image_data.map_err(|_| QR_UNREADABLE)?;
        return Ok((image_data.data().0, draw_w, draw_h));
    }

    // Fallback sem createImageBitmap: data URL compatível com img-src 'self' data:.
    let buffer = JsFuture::from(blob.array_buffer())
        .await
        .map_err(|_| QR_UNREADABLE)?;
    let mut bytes = js_sys::Uint8Array::new(&buffer).to_vec();
    if bytes.len() > MAX_QR_IMAGE_BYTES {
        bytes.fill(0);
        std::hint::black_box(&bytes);
        return Err(QR_TOO_LARGE);
    }
    let mime = safe_qr_data_url_mime(&blob.type_());
    let mut b64 = encode_base64(&bytes);
    bytes.fill(0);
    std::hint::black_box(&bytes);
    let mut data_url = format!("data:{mime};base64,{b64}");
    scrub_string(&mut b64);

    let Ok(img) = HtmlImageElement::new() else {
        scrub_string(&mut data_url);
        return Err(QR_UNREADABLE);
    };
    img.set_src(&data_url);
    scrub_string(&mut data_url);
    let decode_res = JsFuture::from(img.decode()).await;
    if decode_res.is_err() {
        img.set_src("");
        return Err(QR_UNREADABLE);
    }
    let Some((draw_w, draw_h)) = cap_qr_dimensions(img.natural_width(), img.natural_height())
    else {
        img.set_src("");
        return Err(QR_UNREADABLE);
    };
    canvas.set_width(draw_w);
    canvas.set_height(draw_h);
    let Some(ctx) = canvas
        .get_context("2d")
        .ok()
        .flatten()
        .and_then(|c| c.dyn_into::<CanvasRenderingContext2d>().ok())
    else {
        canvas.set_width(0);
        canvas.set_height(0);
        img.set_src("");
        return Err(QR_UNREADABLE);
    };
    let dw_f = f64::from(draw_w);
    let dh_f = f64::from(draw_h);
    ctx.set_fill_style_str("#ffffff");
    ctx.fill_rect(0.0, 0.0, dw_f, dh_f);
    let draw_res = ctx.draw_image_with_html_image_element_and_dw_and_dh(&img, 0.0, 0.0, dw_f, dh_f);
    img.set_src("");
    if draw_res.is_err() {
        ctx.clear_rect(0.0, 0.0, dw_f, dh_f);
        canvas.set_width(0);
        canvas.set_height(0);
        return Err(QR_UNREADABLE);
    }
    let image_data = ctx.get_image_data(0.0, 0.0, dw_f, dh_f);
    ctx.clear_rect(0.0, 0.0, dw_f, dh_f);
    canvas.set_width(0);
    canvas.set_height(0);
    let image_data = image_data.map_err(|_| QR_UNREADABLE)?;
    Ok((image_data.data().0, draw_w, draw_h))
}

async fn decode_qr_image_blob(blob: web_sys::Blob) -> bool {
    let Some(doc) = document() else {
        clear_pending_qr_totp();
        if with_app(|app| app.admin_gate()) == AdminGate::Allowed {
            with_app(|app| app.set_qr_totp_error(QR_UNREADABLE));
            return true;
        }
        return false;
    };
    let (mut rgba, draw_w, draw_h) = match extract_qr_rgba_from_blob(&doc, &blob).await {
        Ok(pixels) => pixels,
        Err(msg) => {
            clear_pending_qr_totp();
            if with_app(|app| app.admin_gate()) == AdminGate::Allowed {
                with_app(|app| app.set_qr_totp_error(msg));
                return true;
            }
            return false;
        }
    };
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        rgba.fill(0);
        std::hint::black_box(&rgba);
        clear_pending_qr_totp();
        return false;
    }
    let decoded = decode_qr_from_rgba_scrubbing(&mut rgba, draw_w, draw_h);
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        if let Ok(mut secret_text) = decoded {
            scrub_string(&mut secret_text);
        }
        clear_pending_qr_totp();
        return false;
    }
    let mut raw_text = match decoded {
        Ok(text) => text,
        Err(msg) => {
            clear_pending_qr_totp();
            with_app(|app| app.set_qr_totp_error(msg));
            return true;
        }
    };
    let extracted = extract_totp_from_qr_payload(&raw_text);
    scrub_string(&mut raw_text);
    match extracted {
        Ok(payload) => {
            if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
                let mut inner = payload.into_inner();
                scrub_string(&mut inner);
                clear_pending_qr_totp();
                return false;
            }
            let kind = payload.kind();
            let inner = payload.into_inner();
            let auto_req = if kind == QrTotpKind::OtpAuthMigration {
                QrInspectRequest::new(&inner).ok()
            } else {
                None
            };
            PENDING_QR_TOTP.with(|cell| {
                if let Some(mut prev) = cell.borrow_mut().replace(inner) {
                    scrub_string(&mut prev);
                }
            });
            with_app(|app| {
                let _ = app.clear_credential_invalid_field("credential-totp");
                let _ = app.clear_missing_factor_pfx_invalid();
                app.set_qr_totp_loaded(kind);
            });
            if let Some(req) = auto_req {
                let (seq, csrf) = with_app(|app| (app.begin_qr_inspect(), app.csrf_token.clone()));
                spawn_inspect_qr(req, csrf, seq);
            } else {
                announce("QR Code lido.");
            }
            true
        }
        Err(msg) => {
            clear_pending_qr_totp();
            with_app(|app| app.set_qr_totp_error(msg));
            true
        }
    }
}

fn current_local_iso_date() -> String {
    let now = js_sys::Date::new_0();
    format!(
        "{:04}-{:02}-{:02}",
        now.get_full_year(),
        now.get_month() + 1,
        now.get_date()
    )
}

/// Ponto de entrada chamado pelo carregador wasm-bindgen ao iniciar a página.
#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsValue> {
    let doc = document().ok_or_else(|| JsValue::from_str("documento indisponível"))?;
    let theme = Theme::from_str_or_light(read_theme_preference().as_deref());
    let ui_beta = boot_ui_beta_mode();
    let initial_link = read_location_search().and_then(|s| parse_deep_link(&s));
    let today_iso = current_local_iso_date();
    with_app(|app| {
        app.theme = theme;
        app.ui_beta = ui_beta;
        app.today_iso = today_iso;
        app.begin_api_check();
        if let Some(link) = initial_link {
            app.set_pending_deep_link(Some(link));
        }
    });
    apply_document_chrome(&doc);
    render_now();
    install_listeners(doc)?;
    spawn_api_probe();
    Ok(())
}

// ---------------------------------------------------------------------------
// Onda 3B-3: aceite de convite, busca global, fila, comunicações, documentos e workspaces
// ---------------------------------------------------------------------------

fn spawn_invite_accept(payload: AcceptInviteRequest) {
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&payload) else {
            drop(payload);
            with_app(|app| app.auth_failed(SEND_FAILED.to_string()));
            finish_async();
            return;
        };
        drop(payload);
        // `http_request_full` zeroiza o buffer `body` imediatamente após `init.set_body`.
        let result = http_request("POST", AUTH_INVITE_ACCEPT_PATH, Some(body), None).await;
        let mut announced: Option<&'static str> = None;
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_invite_accept_response(&outcome.body) {
                    Ok(resp) => {
                        with_app(|app| app.invite_accepted(&resp.user.username, &resp.user.status));
                        announced = Some("Convite aceito. Entre com sua nova senha.");
                    }
                    Err(err) => with_app(|app| app.auth_failed(err.message())),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                let message = format_invite_accept_error(&err);
                with_app(|app| app.auth_failed(message));
            }
            Err(_) => with_app(|app| app.auth_failed(CONNECTION_FAILED)),
        }
        finish_async();
        if let Some(msg) = announced {
            announce(msg);
        }
    });
}

fn submit_global_search(form: &Element) {
    let query = input_value(form, "input[name=\"q\"]");
    let trimmed = query.trim();
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.global_search_query = trimmed.to_string();
            app.global_search_validation_error("Entre para pesquisar.");
        });
        render_preserving_focus();
        return;
    }
    if trimmed.is_empty() {
        with_app(|app| {
            app.global_search_query.clear();
            app.global_search_validation_error("Digite o que procura.");
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    let query_owned = trimmed.to_string();
    let seq = with_app(|app| app.begin_global_search(&query_owned));
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let path = global_search_path(&query_owned, GLOBAL_SEARCH_LIMIT);
        let result = http_request("GET", &path, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_global_search_response(&outcome.body) {
                    Ok(resp) => with_app(|app| app.global_search_loaded(seq, resp)),
                    Err(err) => with_app(|app| app.global_search_failed(seq, &err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.global_search_failed(seq, &err));
                }
            }
            Err(detail) => {
                with_app(|app| app.global_search_failed(seq, &ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn spawn_judicial_jobs_load() {
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.judicial_jobs_load_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| app.judicial_jobs_loading());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let result = http_request("GET", JUDICIAL_JOBS_PATH, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_judicial_jobs(&outcome.body) {
                    Ok(jobs) => with_app(|app| app.judicial_jobs_loaded(jobs)),
                    Err(err) => with_app(|app| app.judicial_jobs_load_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.judicial_jobs_load_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.judicial_jobs_load_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn submit_judicial_job_create(form: &Element) {
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.judicial_job_mutation_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let portal = form
        .query_selector("select[name=\"portal\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|s| s.value())
        .unwrap_or_default();
    let oab_number = input_value(form, "input[name=\"oab-number\"]");
    let oab_uf = input_value(form, "input[name=\"oab-uf\"]");
    let cnj = input_value(form, "input[name=\"cnj\"]");
    let dry_run = input_checked(form, "#job-dry-run");
    let req = match CreateJudicialJobRequest::new(
        &portal,
        dry_run,
        "collect",
        "",
        &oab_number,
        &oab_uf,
        &cnj,
    ) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| {
                app.judicial_job_mutation_failed(&ApiError::Validation(msg.to_string()))
            });
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.judicial_job_draft.portal = portal;
        app.judicial_job_draft.dry_run = dry_run;
        app.judicial_job_draft.oab_number = oab_number;
        app.judicial_job_draft.oab_uf = oab_uf;
        app.judicial_job_draft.cnj = cnj;
        app.begin_judicial_job_create();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&req) else {
            with_app(|app| {
                app.judicial_job_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            return;
        };
        let result = http_request("POST", JUDICIAL_JOBS_PATH, Some(body), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_judicial_job_response(&outcome.body) {
                    Ok(job) => with_app(|app| app.judicial_job_created(job)),
                    Err(err) => with_app(|app| app.judicial_job_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.judicial_job_mutation_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.judicial_job_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn spawn_judicial_job_run(id: String) {
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.judicial_job_mutation_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_judicial_job_run(&id);
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let path = judicial_job_run_path(&id);
        let result = http_request("POST", &path, Some("{}".to_string()), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_judicial_job_response(&outcome.body) {
                    Ok(job) => with_app(|app| app.judicial_job_ran(job)),
                    Err(err) => with_app(|app| app.judicial_job_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.judicial_job_mutation_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.judicial_job_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn spawn_communications_load() {
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.communications_load_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| app.communications_loading());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let path = communications_list_path(COMMUNICATIONS_LIMIT);
        let result = http_request("GET", &path, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_communications(&outcome.body) {
                    Ok(items) => with_app(|app| app.communications_loaded(items)),
                    Err(err) => with_app(|app| app.communications_load_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.communications_load_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.communications_load_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn spawn_documents_load() {
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.documents_load_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    with_app(|app| app.documents_loading());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let path = documents_list_path(DOCUMENTS_LIMIT);
        let result = http_request("GET", &path, None, None).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_documents(&outcome.body) {
                    Ok(items) => with_app(|app| app.documents_loaded(items)),
                    Err(err) => with_app(|app| app.documents_load_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.documents_load_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.documents_load_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn handle_document_file(input: &HtmlInputElement) {
    if !with_app(|app| app.is_authenticated()) {
        clear_pending_document();
        input.set_value("");
        with_app(|app| {
            app.document_mutation_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let Some(files) = input.files() else { return };
    let Some(file) = files.get(0) else { return };
    let file_name = file.name();
    let mime_type = {
        let raw = file.type_();
        if raw.trim().is_empty() {
            "application/octet-stream".to_string()
        } else {
            raw
        }
    };
    if file.size() > MAX_DOCUMENT_BYTES as f64 {
        clear_pending_document();
        input.set_value("");
        with_app(|app| {
            app.document_mutation_failed(&ApiError::Validation(
                "O documento passa de 5 MB. Escolha outro arquivo.".to_string(),
            ))
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    let promise = web_sys::Blob::array_buffer(file.unchecked_ref::<web_sys::Blob>());
    wasm_bindgen_futures::spawn_local(async move {
        match JsFuture::from(promise).await {
            Ok(buffer) => {
                let mut bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                if current_auth_epoch() != epoch {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    return;
                }
                if !with_app(|app| app.is_authenticated()) {
                    bytes.fill(0);
                    std::hint::black_box(&bytes);
                    clear_pending_document();
                    return;
                }
                if bytes.is_empty() {
                    clear_pending_document();
                    with_app(|app| {
                        app.document_mutation_failed(&ApiError::Validation(
                            "O arquivo está vazio. Escolha outro.".to_string(),
                        ))
                    });
                    render_preserving_focus();
                    return;
                }
                if bytes.len() > MAX_DOCUMENT_BYTES {
                    bytes.fill(0);
                    clear_pending_document();
                    with_app(|app| {
                        app.document_mutation_failed(&ApiError::Validation(
                            "O documento passa de 5 MB. Escolha outro arquivo.".to_string(),
                        ))
                    });
                    render_preserving_focus();
                    return;
                }
                let size_bytes = bytes.len();
                let encoded = encode_base64(&bytes);
                bytes.fill(0);
                std::hint::black_box(&bytes);
                PENDING_DOCUMENT.with(|cell| {
                    if let Some((_, _, mut old)) =
                        cell.borrow_mut()
                            .replace((file_name.clone(), mime_type.clone(), encoded))
                    {
                        scrub_string(&mut old);
                    }
                });
                with_app(|app| {
                    app.document_upload_name = Some(file_name);
                    app.document_upload_size = Some(size_bytes);
                    app.document_upload_mime = mime_type;
                    app.document_error = None;
                });
                render_preserving_focus();
                announce("Documento selecionado.");
            }
            Err(_) => {
                if current_auth_epoch() != epoch {
                    return;
                }
                clear_pending_document();
                if !with_app(|app| app.is_authenticated()) {
                    return;
                }
                with_app(|app| {
                    app.document_mutation_failed(&ApiError::Validation(
                        "Não foi possível ler o arquivo. Tente novamente.".to_string(),
                    ))
                });
                render_preserving_focus();
            }
        }
    });
}

fn submit_document_upload(form: &Element) {
    clear_input_value(form, "input[name=\"document-file\"]");
    let pending = PENDING_DOCUMENT.with(|cell| cell.borrow_mut().take());
    if !with_app(|app| app.is_authenticated()) {
        if let Some((_, _, mut encoded)) = pending {
            scrub_string(&mut encoded);
        }
        with_app(|app| {
            app.document_mutation_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let Some((name, mime, mut encoded)) = pending else {
        with_app(|app| {
            app.document_mutation_failed(&ApiError::Validation(
                "Selecione um arquivo antes de enviar.".to_string(),
            ))
        });
        render_preserving_focus();
        return;
    };
    let process_id = form
        .query_selector("select[name=\"process-id\"]")
        .ok()
        .flatten()
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|s| s.value())
        .unwrap_or_default();
    let req_result = UploadDocumentRequest::new(&name, &mime, &encoded, &process_id);
    scrub_string(&mut encoded);
    let req = match req_result {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.document_mutation_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.document_upload_process_id = process_id;
        app.begin_document_upload();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&req) else {
            drop(req);
            with_app(|app| {
                app.document_mutation_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            return;
        };
        drop(req);
        // `http_request_full` zeroiza o buffer `body` imediatamente após `init.set_body`.
        let result = http_request("POST", DOCUMENTS_PATH, Some(body), csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_document_saved(&outcome.body) {
                    Ok(doc) => with_app(|app| app.document_uploaded(doc)),
                    Err(err) => with_app(|app| app.document_mutation_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.document_mutation_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.document_mutation_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

fn spawn_document_delete(id: String) {
    if !with_app(|app| app.is_authenticated()) {
        with_app(|app| {
            app.document_mutation_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.document_busy = true;
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let path = document_delete_path(&id);
        let result = http_request("DELETE", &path, None, csrf.as_deref()).await;
        if current_auth_epoch() != epoch {
            return;
        }
        match result {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_document_delete_response(&outcome.body) {
                    Ok(_) => with_app(|app| app.document_deleted(&id)),
                    Err(err) => with_app(|app| app.document_delete_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.document_delete_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.document_delete_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}

async fn load_workspaces() {
    let epoch = current_auth_epoch();
    with_app(|app| app.workspaces_loading());
    let result = http_request("GET", WORKSPACES_PATH, None, None).await;
    if current_auth_epoch() != epoch {
        return;
    }
    match result {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_workspaces(&outcome.body) {
                Ok(resp) => with_app(|app| app.workspaces_loaded(resp)),
                Err(err) => with_app(|app| app.workspaces_load_failed(&err)),
            }
        }
        Ok(outcome) => {
            let err = http_error(&outcome);
            if is_session_expired_401(outcome.status, &outcome.body, false) {
                handle_session_401(SESSION_ENDED);
                return;
            }
            with_app(|app| app.workspaces_load_failed(&err));
        }
        Err(detail) => with_app(|app| app.workspaces_load_failed(&ApiError::Unavailable(detail))),
    }
}

// ---------------------------------------------------------------------------
// Onda 5: Memorial HTML, inspeção QR `otpauth-migration` e auditoria do cofre
// ---------------------------------------------------------------------------

fn trigger_calc_memorial_generate() {
    let doc = document();
    let read_input = |selector: &str, fallback: String| -> String {
        doc.as_ref()
            .and_then(|d| d.query_selector(selector).ok().flatten())
            .and_then(|el| el.dyn_into::<HtmlInputElement>().ok())
            .map(|el| el.value())
            .unwrap_or(fallback)
    };
    let kind = doc
        .as_ref()
        .and_then(|d| d.query_selector("#calc-run-kind").ok().flatten())
        .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
        .map(|s| s.value())
        .unwrap_or_else(|| with_app(|app| app.calc_run_kind.clone()));
    let payload_text = doc
        .as_ref()
        .and_then(|d| d.query_selector("#calc-run-payload").ok().flatten())
        .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
        .map(|t| t.value())
        .unwrap_or_else(|| with_app(|app| app.calc_run_payload.clone()));
    let (fb_titulo, fb_processo, fb_interessado, is_auth) = with_app(|app| {
        (
            app.calc_memorial_titulo.clone(),
            app.calc_memorial_processo.clone(),
            app.calc_memorial_interessado.clone(),
            app.is_authenticated(),
        )
    });
    let titulo = read_input("#memorial-titulo", fb_titulo);
    let processo = read_input("#memorial-processo", fb_processo);
    let interessado = read_input("#memorial-interessado", fb_interessado);
    with_app(|app| {
        app.calc_run_kind = kind.clone();
        app.calc_run_payload = payload_text.clone();
        app.calc_memorial_titulo = titulo.clone();
        app.calc_memorial_processo = processo.clone();
        app.calc_memorial_interessado = interessado.clone();
    });
    if !is_auth {
        with_app(|app| {
            app.calc_memorial_failed(&ApiError::Unauthorized {
                detail: Some(SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let req = match CalculationMemorialRequest::new(
        &kind,
        &titulo,
        &processo,
        &interessado,
        &payload_text,
    ) {
        Ok(req) => req,
        Err(msg) => {
            with_app(|app| app.calc_memorial_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    let epoch = current_auth_epoch();
    let csrf = with_app(|app| {
        app.begin_calc_memorial();
        app.csrf_token.clone()
    });
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&req) else {
            with_app(|app| {
                app.calc_memorial_failed(&ApiError::Validation(SEND_FAILED.to_string()))
            });
            finish_async();
            return;
        };
        drop(req);
        let outcome = http_request(
            "POST",
            CALCULATIONS_MEMORIAL_PATH,
            Some(body),
            csrf.as_deref(),
        )
        .await;
        if current_auth_epoch() != epoch || !with_app(|app| app.is_authenticated()) {
            return;
        }
        let mut announced: Option<&'static str> = None;
        match outcome {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_calculation_memorial_response(&outcome.body) {
                    Ok(resp) => {
                        with_app(|app| app.calc_memorial_completed(resp));
                        announced = Some("Memorial pronto.");
                    }
                    Err(err) => with_app(|app| app.calc_memorial_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.calc_memorial_failed(&err));
                }
            }
            Err(detail) => with_app(|app| app.calc_memorial_failed(&ApiError::Unavailable(detail))),
        }
        finish_async();
        if let Some(msg) = announced {
            announce(msg);
        }
    });
}

fn trigger_html_download(html: &str, raw_filename: &str) -> Result<(), &'static str> {
    let safe_name = sanitize_memorial_filename(raw_filename);
    let win = window().ok_or(DOWNLOAD_FAILED)?;
    let doc = document().ok_or(DOWNLOAD_FAILED)?;
    let blob_ctor_val = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("Blob"))
        .map_err(|_| DOWNLOAD_FAILED)?;
    let blob_ctor: js_sys::Function = blob_ctor_val.dyn_into().map_err(|_| DOWNLOAD_FAILED)?;
    let parts = js_sys::Array::of1(&JsValue::from_str(html));
    let opts = js_sys::Object::new();
    let _ = js_sys::Reflect::set(
        &opts,
        &JsValue::from_str("type"),
        &JsValue::from_str("text/html;charset=utf-8"),
    );
    let blob_args = js_sys::Array::of2(&parts, &opts);
    let blob = js_sys::Reflect::construct(&blob_ctor, &blob_args).map_err(|_| DOWNLOAD_FAILED)?;
    let url_ns = js_sys::Reflect::get(win.as_ref(), &JsValue::from_str("URL"))
        .map_err(|_| DOWNLOAD_FAILED)?;
    let create_val = js_sys::Reflect::get(&url_ns, &JsValue::from_str("createObjectURL"))
        .map_err(|_| DOWNLOAD_FAILED)?;
    let create_fn = create_val
        .dyn_ref::<js_sys::Function>()
        .ok_or(DOWNLOAD_FAILED)?;
    let object_url_val = create_fn
        .call1(&url_ns, &blob)
        .map_err(|_| DOWNLOAD_FAILED)?;
    let object_url = object_url_val.as_string().ok_or(DOWNLOAD_FAILED)?;

    let anchor_res = doc.create_element("a").map_err(|_| DOWNLOAD_FAILED);
    let anchor_err = match anchor_res {
        Ok(anchor) => {
            let _ = anchor.set_attribute("href", &object_url);
            let _ = anchor.set_attribute("download", &safe_name);
            let _ = anchor.set_attribute("rel", "noopener");
            let _ = anchor.set_attribute("hidden", "");
            let body = doc.body();
            if let Some(ref b) = body {
                let _ = b.append_child(&anchor);
            }
            if let Ok(html_anchor) = anchor.clone().dyn_into::<HtmlElement>() {
                html_anchor.click();
            }
            if let Some(ref b) = body {
                let _ = b.remove_child(&anchor);
            }
            None
        }
        Err(err) => Some(err),
    };
    if anchor_err.is_some() {
        if let Ok(revoke_val) = js_sys::Reflect::get(&url_ns, &JsValue::from_str("revokeObjectURL"))
        {
            if let Some(revoke_fn) = revoke_val.dyn_ref::<js_sys::Function>() {
                let _ = revoke_fn.call1(&url_ns, &object_url_val);
            }
        }
    } else {
        let revoke_cb = Closure::once_into_js(move || {
            if let Ok(revoke_val) =
                js_sys::Reflect::get(&url_ns, &JsValue::from_str("revokeObjectURL"))
            {
                if let Some(revoke_fn) = revoke_val.dyn_ref::<js_sys::Function>() {
                    let _ = revoke_fn.call1(&url_ns, &object_url_val);
                }
            }
        });
        let scheduled = revoke_cb
            .dyn_ref::<js_sys::Function>()
            .and_then(|cb| {
                win.set_timeout_with_callback_and_timeout_and_arguments_0(cb, 1_000)
                    .ok()
            })
            .is_some();
        if !scheduled {
            if let Some(cb) = revoke_cb.dyn_ref::<js_sys::Function>() {
                let _ = cb.call0(&JsValue::NULL);
            }
        }
    }
    match anchor_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

fn trigger_calc_memorial_download() {
    let payload = with_app(|app| match &app.calc_memorial_state {
        CalcMemorialState::Ready(resp) => Some((resp.html.clone(), resp.safe_filename())),
        _ => None,
    });
    let Some((html, safe_name)) = payload else {
        return;
    };
    let mut html_guard = html;
    let res = trigger_html_download(&html_guard, &safe_name);
    scrub_string(&mut html_guard);
    match res {
        Ok(()) => announce(&format!("Arquivo baixado: {safe_name}.")),
        Err(msg) => {
            with_app(|app| app.notice = Some(msg.to_string()));
            render_preserving_focus();
            announce(msg);
        }
    }
}

fn trigger_qr_inspect() {
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        with_app(|app| {
            app.qr_inspect_failed(&ApiError::Forbidden {
                detail: Some(ADMIN_SIGN_IN_FIRST.to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let mut dom_raw = document()
        .and_then(|d| d.get_element_by_id("credential-totp"))
        .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
        .map(|el| el.value())
        .unwrap_or_default();
    let mut raw = if dom_raw.trim().is_empty() {
        PENDING_QR_TOTP
            .with(|cell| cell.borrow().clone())
            .unwrap_or_default()
    } else {
        std::mem::take(&mut dom_raw)
    };
    scrub_string(&mut dom_raw);
    let req = match QrInspectRequest::new(&raw) {
        Ok(req) => req,
        Err(msg) => {
            scrub_string(&mut raw);
            clear_pending_qr_totp();
            with_app(|app| app.qr_inspect_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return;
        }
    };
    PENDING_QR_TOTP.with(|cell| {
        if let Some(mut prev) = cell.borrow_mut().replace(raw) {
            scrub_string(&mut prev);
        }
    });
    if let Some(el) = document()
        .and_then(|d| d.get_element_by_id("credential-totp"))
        .and_then(|el| el.dyn_into::<HtmlTextAreaElement>().ok())
    {
        el.set_value("");
    }
    let (seq, csrf) = with_app(|app| (app.begin_qr_inspect(), app.csrf_token.clone()));
    render_preserving_focus();
    spawn_inspect_qr(req, csrf, seq);
}

fn maybe_inspect_pasted_migration_text(event: &Event) -> bool {
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        return false;
    }
    let Ok(clipboard) = js_sys::Reflect::get(event.as_ref(), &JsValue::from_str("clipboardData"))
    else {
        return false;
    };
    if clipboard.is_null() || clipboard.is_undefined() {
        return false;
    }
    let Ok(get_data_val) = js_sys::Reflect::get(&clipboard, &JsValue::from_str("getData")) else {
        return false;
    };
    let Some(get_data_fn) = get_data_val.dyn_ref::<js_sys::Function>() else {
        return false;
    };
    let Ok(text_val) = get_data_fn.call1(&clipboard, &JsValue::from_str("text")) else {
        return false;
    };
    let Some(mut text) = text_val.as_string() else {
        return false;
    };
    if !is_otpauth_migration_uri(&text) {
        scrub_string(&mut text);
        return false;
    }
    event.prevent_default();
    let req = match QrInspectRequest::new(&text) {
        Ok(req) => req,
        Err(msg) => {
            scrub_string(&mut text);
            clear_pending_qr_totp();
            with_app(|app| app.qr_inspect_failed(&ApiError::Validation(msg.to_string())));
            render_preserving_focus();
            return true;
        }
    };
    PENDING_QR_TOTP.with(|cell| {
        if let Some(mut prev) = cell.borrow_mut().replace(text) {
            scrub_string(&mut prev);
        }
    });
    let (seq, csrf) = with_app(|app| (app.begin_qr_inspect(), app.csrf_token.clone()));
    render_preserving_focus();
    spawn_inspect_qr(req, csrf, seq);
    true
}

fn spawn_inspect_qr(req: QrInspectRequest, csrf: Option<String>, seq: u64) {
    let epoch = current_auth_epoch();
    wasm_bindgen_futures::spawn_local(async move {
        let Some(body) = json_body(&req) else {
            drop(req);
            if with_app(|app| {
                app.admin_gate() == AdminGate::Allowed
                    && app
                        .qr_inspect_failed_seq(seq, &ApiError::Validation(SEND_FAILED.to_string()))
            }) {
                finish_async();
            }
            return;
        };
        drop(req);
        // `http_request_full` zeroiza o buffer `body` imediatamente após `init.set_body`.
        let outcome = http_request(
            "POST",
            JUDICIAL_CREDENTIALS_INSPECT_QR_PATH,
            Some(body),
            csrf.as_deref(),
        )
        .await;
        if current_auth_epoch() != epoch || with_app(|app| app.admin_gate()) != AdminGate::Allowed {
            return;
        }
        let mut announced: Option<String> = None;
        let applied = match outcome {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                if !with_app(|app| app.qr_inspect_seq == seq) {
                    return;
                }
                match parse_qr_inspect_response(&outcome.body) {
                    Ok(resp) => {
                        let count = resp.count;
                        let ok = with_app(|app| app.qr_inspect_completed_seq(seq, resp));
                        if ok {
                            announced = Some(format!("QR Code lido. Contas encontradas: {count}."));
                        }
                        ok
                    }
                    Err(err) => with_app(|app| app.qr_inspect_failed_seq(seq, &err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                    true
                } else {
                    with_app(|app| app.qr_inspect_failed_seq(seq, &err))
                }
            }
            Err(detail) => {
                with_app(|app| app.qr_inspect_failed_seq(seq, &ApiError::Unavailable(detail)))
            }
        };
        if applied {
            finish_async();
            if let Some(msg) = announced {
                announce(&msg);
            }
        }
    });
}

fn spawn_credential_audit_load() {
    if with_app(|app| app.admin_gate()) != AdminGate::Allowed {
        with_app(|app| {
            app.credential_audit_failed(&ApiError::Forbidden {
                detail: Some("Só administradores podem ver a auditoria".to_string()),
            })
        });
        render_preserving_focus();
        return;
    }
    let read_select = |id: &str, fallback: String| -> String {
        document()
            .and_then(|d| d.get_element_by_id(id))
            .and_then(|el| el.dyn_into::<HtmlSelectElement>().ok())
            .map(|el| el.value())
            .unwrap_or(fallback)
    };
    let (fb_action, fb_cred) = with_app(|app| {
        (
            app.credential_audit_filter_action.clone(),
            app.credential_audit_filter_credential_id.clone(),
        )
    });
    let action = read_select("audit-filter-action", fb_action);
    let credential_id = read_select("audit-filter-credential-id", fb_cred);
    with_app(|app| {
        app.credential_audit_filter_action = action.clone();
        app.credential_audit_filter_credential_id = credential_id.clone();
        app.begin_credential_audit_load();
    });
    let epoch = current_auth_epoch();
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async move {
        let path = credentials_audit_path(CREDENTIALS_AUDIT_LIMIT, &action, &credential_id);
        let outcome = http_request("GET", &path, None, None).await;
        if current_auth_epoch() != epoch || with_app(|app| app.admin_gate()) != AdminGate::Allowed {
            return;
        }
        match outcome {
            Ok(outcome) if (200..300).contains(&outcome.status) => {
                match parse_credential_audit_response(&outcome.body) {
                    Ok(resp) => with_app(|app| app.credential_audit_loaded(resp)),
                    Err(err) => with_app(|app| app.credential_audit_failed(&err)),
                }
            }
            Ok(outcome) => {
                let err = http_error(&outcome);
                if is_session_expired_401(outcome.status, &outcome.body, false) {
                    handle_session_401(SESSION_ENDED);
                } else {
                    with_app(|app| app.credential_audit_failed(&err));
                }
            }
            Err(detail) => {
                with_app(|app| app.credential_audit_failed(&ApiError::Unavailable(detail)))
            }
        }
        finish_async();
    });
}
