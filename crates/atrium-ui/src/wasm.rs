//! Entrada WebAssembly: monta o HTML puro de `render`, delega eventos por
//! atributos `data-*`, aplica tema/densidade locais e conversa com o backend.
//!
//! - Sondagem somente leitura: `GET /api/health`, `GET /api/auth/status`,
//!   `GET /api/state`.
//! - Setup em duas etapas: `POST /api/auth/setup` devolve o desafio TOTP e
//!   `POST /api/auth/setup/verify` conclui com `code` ou `skipMfa: true`.
//! - Mutações autenticadas: `POST /api/auth/logout`, `POST /api/judicial/credentials`
//!   e `DELETE /api/judicial/credentials/{id}` levam o cabeçalho
//!   `X-CSRF-Token`; login/setup/setup-verify/recuperação são as rotas públicas
//!   de sessão.
//! - Cookies com `credentials: same-origin`; nenhuma senha, PFX, segredo TOTP
//!   ou token é gravada em `localStorage`, log ou console.
//! - Nenhuma regra de permissão, prazo ou persistência é duplicada aqui: o
//!   backend é a autoridade e 401/403/404/409/429 nunca viram sucesso.

use std::cell::RefCell;

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    Document, Element, Event, Headers, HtmlElement, HtmlInputElement, HtmlSelectElement,
    HtmlTextAreaElement, Request, RequestCache, RequestCredentials, RequestInit, RequestMode,
    Response, Window,
};

use crate::api::{
    build_credential_payload, credential_delete_path, encode_base64, error_code,
    login_requires_mfa, map_status_with_retry_after, normalize_pfx_file_name, parse_auth_session,
    parse_auth_status, parse_credential_saved, parse_credentials, parse_health,
    parse_setup_response, parse_state, ApiError, AuthSessionResponse, CredentialPayload,
    CredentialSecrets, ForgotPasswordRequest, LoginRequest, ResetPasswordRequest, SetupRequest,
    SetupResponse, SetupVerifyRequest, AUTH_FORGOT_PATH, AUTH_LOGIN_PATH, AUTH_LOGOUT_PATH,
    AUTH_RESET_PATH, AUTH_SETUP_PATH, AUTH_SETUP_VERIFY_PATH, AUTH_STATUS_PATH,
    JUDICIAL_CREDENTIALS_PATH, STATE_PATH,
};
use crate::render::{
    parse_auth_mode, parse_contact_role, parse_publication_filter, parse_screen_key,
    parse_task_mode, parse_task_status, parse_treatment, render_app,
};
use crate::state::{AdminGate, App, AuthMode, CredentialsState, Screen, TaskViewMode, Theme};

type EventListener = Closure<dyn FnMut(Event)>;

thread_local! {
    static APP: RefCell<App> = RefCell::new(App::default());
    static LISTENERS: RefCell<Vec<EventListener>> = RefCell::new(Vec::new());
    /// PFX lido do seletor de arquivo: (nome do arquivo, base64). Vive apenas
    /// em memória até o envio e é limpo em seguida.
    static PENDING_PFX: RefCell<Option<(String, String)>> = const { RefCell::new(None) };
}

const THEME_KEY: &str = "atrium_theme";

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

fn apply_document_chrome(doc: &Document) {
    let (theme, density) = APP.with(|cell| {
        let app = cell.borrow();
        (
            app.theme.as_str().to_string(),
            if app.density_basic {
                "basic".to_string()
            } else {
                "pro".to_string()
            },
        )
    });
    if let Some(root) = doc.document_element() {
        let _ = root.set_attribute("data-ui", "v2");
        let _ = root.set_attribute("data-ui-density", &density);
        let _ = root.set_attribute("data-theme", &theme);
    }
    if let Some(meta) = doc
        .query_selector("meta[name=\"theme-color\"]")
        .ok()
        .flatten()
    {
        let color = if theme == "light" {
            "#F3F4F2"
        } else {
            "#111315"
        };
        let _ = meta.set_attribute("content", color);
    }
}

fn render_now() {
    let html = APP.with(|cell| render_app(&cell.borrow()));
    let Some(doc) = document() else { return };
    if let Some(root) = doc.get_element_by_id("app") {
        root.set_inner_html(&html);
    }
    apply_document_chrome(&doc);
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

fn restore_focus(doc: &Document, snapshot: Option<FocusSnapshot>) {
    let Some(snapshot) = snapshot else { return };
    let Some(element) = doc.get_element_by_id(&snapshot.id) else {
        return;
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
}

fn render_preserving_focus() {
    let Some(doc) = document() else {
        render_now();
        return;
    };
    let snapshot = capture_focus(&doc);
    render_now();
    restore_focus(&doc, snapshot);
}

fn announce(message: &str) {
    let Some(doc) = document() else { return };
    if let Some(region) = doc.get_element_by_id("announcer") {
        region.set_text_content(Some(message));
    }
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
    closure: Closure<dyn FnMut(Event)>,
) -> Result<(), JsValue> {
    document.add_event_listener_with_callback(event, closure.as_ref().unchecked_ref())?;
    LISTENERS.with(|listeners| listeners.borrow_mut().push(closure));
    Ok(())
}

// ---------------------------------------------------------------------------
// Transporte HTTP (fetch)
// ---------------------------------------------------------------------------

/// Resposta HTTP crua: status, corpo e `Retry-After` (429).
struct HttpOutcome {
    status: u16,
    body: String,
    retry_after: Option<String>,
}

/// Executa uma requisição `fetch` com cookies `same-origin`, `cache: no-store`
/// e, quando informado, o cabeçalho `X-CSRF-Token`.
async fn http_request(
    method: &str,
    url: &str,
    body: Option<String>,
    csrf: Option<&str>,
) -> Result<HttpOutcome, String> {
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
    if let Some(body) = &body {
        init.set_body(&JsValue::from_str(body));
        headers
            .set("Content-Type", "application/json")
            .map_err(js_error_text)?;
    }
    if let Some(csrf) = csrf {
        if !csrf.trim().is_empty() {
            headers.set("X-CSRF-Token", csrf).map_err(js_error_text)?;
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
    let text_promise = response.text().map_err(js_error_text)?;
    let text_value = JsFuture::from(text_promise).await.map_err(js_error_text)?;
    let body = text_value.as_string().unwrap_or_default();
    Ok(HttpOutcome {
        status,
        body,
        retry_after,
    })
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

/// Aplica uma resposta de sessão autenticada (login ou setup/verify), sem
/// duplicar segredos: CSRF e códigos de recuperação ficam só em memória.
fn apply_session_success(session: AuthSessionResponse) -> bool {
    let Some(user) = session.user else {
        with_app(|app| {
            app.auth_failed(
                "O backend respondeu sem o perfil público. Recarregue o status antes de continuar.",
            )
        });
        return false;
    };
    let recovery = session.recovery_codes.clone();
    with_app(|app| {
        app.auth_signed_in(user, session.csrf_token.clone());
        if !recovery.is_empty() {
            app.set_recovery_codes(recovery);
        }
    });
    true
}

fn finish_async() {
    render_preserving_focus();
}

/// Carrega `/api/state` e aplica as coleções reais (ou o fallback honesto).
async fn load_state() {
    match http_request("GET", STATE_PATH, None, None).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => match parse_state(&outcome.body) {
            Ok(loaded) => with_app(|app| app.api_loaded_state(loaded)),
            Err(error) => with_app(|app| app.state_load_failed(&error)),
        },
        Ok(outcome) => {
            let error = http_error(&outcome);
            if outcome.status == 401 {
                with_app(|app| {
                    app.auth_signed_out(Some(
                        "A sessão expirou. Entre novamente para acessar os dados.".to_string(),
                    ))
                });
            }
            with_app(|app| app.state_load_failed(&error));
        }
        Err(detail) => with_app(|app| {
            app.api_fallback_demo(format!("Backend não respondeu em {STATE_PATH}: {detail}"))
        }),
    }
}

async fn run_login(username: String, password: String, code: Option<String>) {
    let payload = LoginRequest::new(&username, &password, code.as_deref());
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed("Não foi possível preparar a requisição de login."));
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
                        }
                    }
                    Err(error) => with_app(|app| app.auth_failed(error.message())),
                }
            } else {
                let error = http_error(&outcome);
                with_app(|app| app.auth_failed(error.message()));
            }
        }
        Err(detail) => with_app(|app| {
            app.auth_failed(format!(
                "Não foi possível alcançar o backend: {detail}. Nada foi enviado ao servidor."
            ))
        }),
    }
    finish_async();
}

async fn run_setup(payload: SetupRequest) {
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed("Não foi possível preparar a requisição de cadastro."));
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
        Err(detail) => with_app(|app| {
            app.auth_failed(format!(
                "Não foi possível alcançar o backend: {detail}. Nada foi enviado ao servidor."
            ))
        }),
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
        with_app(|app| app.auth_failed("Não foi possível preparar a confirmação do cadastro."));
        finish_async();
        return;
    };
    match http_request("POST", AUTH_SETUP_VERIFY_PATH, Some(body), None).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            match parse_auth_session(&outcome.body) {
                Ok(session) => {
                    if apply_session_success(session) {
                        load_state().await;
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
        Err(detail) => with_app(|app| {
            app.auth_failed(format!(
                "Não foi possível alcançar o backend: {detail}. Nada foi enviado ao servidor."
            ))
        }),
    }
    finish_async();
}

async fn run_forgot(identifier: String) {
    let payload = ForgotPasswordRequest { identifier };
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed("Não foi possível preparar a solicitação."));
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
                    "Se o identificador existir, o servidor enviará um link de redefinição."
                        .to_string()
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
                format!(
                    "Recuperação de senha indisponível neste servidor (404). {}",
                    error.message()
                )
            } else {
                error.message()
            };
            with_app(|app| app.auth_failed(message));
        }
        Err(detail) => with_app(|app| {
            app.auth_failed(format!(
                "Não foi possível alcançar o backend: {detail}. Nada foi enviado ao servidor."
            ))
        }),
    }
    finish_async();
}

async fn run_reset(token: String, password: String) {
    let payload = ResetPasswordRequest { token, password };
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.auth_failed("Não foi possível preparar a redefinição."));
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
                format!(
                    "Redefinição de senha indisponível neste servidor (404). {}",
                    error.message()
                )
            } else {
                error.message()
            };
            with_app(|app| app.auth_failed(message));
        }
        Err(detail) => with_app(|app| {
            app.auth_failed(format!(
                "Não foi possível alcançar o backend: {detail}. Nada foi enviado ao servidor."
            ))
        }),
    }
    finish_async();
}

async fn run_logout() {
    let csrf = with_app(|app| app.csrf_token.clone());
    match http_request(
        "POST",
        AUTH_LOGOUT_PATH,
        Some("{}".to_string()),
        csrf.as_deref(),
    )
    .await
    {
        Ok(outcome) if (200..300).contains(&outcome.status) => with_app(|app| {
            app.auth_signed_out(Some("Sessão encerrada.".to_string()));
            app.api_unauthenticated("Sessão encerrada pelo usuário.");
        }),
        Ok(outcome) if outcome.status == 401 => with_app(|app| {
            app.auth_signed_out(Some("A sessão já estava expirada.".to_string()));
            app.api_unauthenticated("Sessão expirada.".to_string());
        }),
        Ok(outcome) => {
            let error = http_error(&outcome);
            with_app(|app| app.auth_failed(error.message()));
        }
        Err(detail) => with_app(|app| {
            app.auth_failed(format!(
                "Não foi possível encerrar a sessão no servidor: {detail}."
            ))
        }),
    }
    finish_async();
}

fn spawn_login(username: String, password: String, code: Option<String>) {
    wasm_bindgen_futures::spawn_local(async move {
        run_login(username, password, code).await;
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
    with_app(|app| {
        if matches!(&error, ApiError::Unauthorized { .. }) {
            app.session_expired(
                "A sessão expirou ao acessar o cofre judicial. Entre novamente como administrador.",
            );
        }
        app.credentials_failed(&error);
    });
}

async fn load_credentials() {
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        with_app(|app| {
            app.credential_failed("Entre como administrador para consultar o cofre judicial.");
        });
        finish_async();
        return;
    }
    with_app(|app| app.credentials_loading());
    render_preserving_focus();
    match http_request("GET", JUDICIAL_CREDENTIALS_PATH, None, None).await {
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

async fn run_save_credential(payload: CredentialPayload, csrf: Option<String>) {
    let Some(body) = json_body(&payload) else {
        with_app(|app| app.credential_failed("Não foi possível preparar o envio da credencial."));
        finish_async();
        return;
    };
    drop(payload);
    let mut saved_ok = false;
    match http_request(
        "POST",
        JUDICIAL_CREDENTIALS_PATH,
        Some(body),
        csrf.as_deref(),
    )
    .await
    {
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
                        app.credential_failed(format!(
                            "O servidor respondeu {} mas o corpo da credencial não pôde ser lido. \
                             Consulte o cofre antes de repetir o envio.",
                            outcome.status
                        ))
                    }),
                }
            }
        }
        Ok(outcome) => credential_http_failure(&outcome),
        Err(detail) => with_app(|app| app.credentials_failed(&ApiError::Unavailable(detail))),
    }
    if saved_ok {
        load_credentials().await;
    } else {
        finish_async();
    }
}

fn spawn_save_credential(payload: CredentialPayload, csrf: Option<String>) {
    wasm_bindgen_futures::spawn_local(async move {
        run_save_credential(payload, csrf).await;
    });
}

async fn run_delete_credential(id: String) {
    let csrf = with_app(|app| app.csrf_token.clone());
    let path = credential_delete_path(&id);
    match http_request("DELETE", &path, None, csrf.as_deref()).await {
        Ok(outcome) if (200..300).contains(&outcome.status) => {
            with_app(|app| app.credential_deleted(&id));
        }
        Ok(outcome) => credential_http_failure(&outcome),
        Err(detail) => with_app(|app| app.credentials_failed(&ApiError::Unavailable(detail))),
    }
    finish_async();
}

fn spawn_delete_credential(id: String) {
    wasm_bindgen_futures::spawn_local(async move {
        run_delete_credential(id).await;
    });
}

/// Lê o PFX escolhido no seletor de arquivo como bytes e guarda apenas o
/// base64 em memória; o conteúdo nunca é exibido. A extensão é validada antes
/// (o backend continua sendo a autoridade do formato).
fn handle_pfx_file(input: &HtmlInputElement) {
    let Some(files) = input.files() else { return };
    let Some(file) = files.get(0) else { return };
    let Some(name) = normalize_pfx_file_name(&file.name()) else {
        with_app(|app| app.credential_failed("Selecione um certificado .pfx ou .p12."));
        render_preserving_focus();
        return;
    };
    let promise = web_sys::Blob::array_buffer(file.unchecked_ref::<web_sys::Blob>());
    wasm_bindgen_futures::spawn_local(async move {
        match JsFuture::from(promise).await {
            Ok(buffer) => {
                let bytes = js_sys::Uint8Array::new(&buffer).to_vec();
                let encoded = encode_base64(&bytes);
                PENDING_PFX.with(|cell| *cell.borrow_mut() = Some((name.clone(), encoded)));
                with_app(|app| app.credential_draft.pfx_file_name = name);
                render_preserving_focus();
                announce("Arquivo de certificado lido localmente.");
            }
            Err(detail) => {
                with_app(|app| {
                    app.credential_failed(format!(
                        "Não foi possível ler o arquivo: {}.",
                        js_error_text(detail)
                    ))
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
            let code = if totp.trim().is_empty() {
                None
            } else {
                Some(totp)
            };
            with_app(|app| {
                app.auth_form.username = username.clone();
                app.auth_form.password = password.clone();
                app.begin_auth_submit();
            });
            render_now();
            spawn_login(username, password, code);
        }
        "totp" => {
            let stored = with_app(|app| app.auth_form.password.clone());
            let effective = if password.is_empty() {
                stored
            } else {
                password
            };
            with_app(|app| {
                app.auth_form.password = effective.clone();
                app.auth_form.totp_code = totp.clone();
                app.begin_auth_submit();
            });
            render_now();
            spawn_login(username, effective, Some(totp));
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
                with_app(|app| app.auth_failed("As senhas informadas não conferem."));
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
            let setup_code = input_value(form, "input[name=\"setup-code\"]");
            let skip_mfa =
                input_checked(form, "#auth-skip-mfa") || with_app(|app| app.auth_form.skip_mfa);
            let (setup_token, demo_preview, expired) = with_app(|app| {
                let demo = app.is_setup_demo_preview();
                let expired = app.setup_challenge_expired(now_ms());
                let token = app
                    .setup_challenge
                    .as_ref()
                    .map(|challenge| challenge.setup_token.clone())
                    .unwrap_or_default();
                app.auth_form.setup_code = setup_code.clone();
                app.auth_form.skip_mfa = skip_mfa;
                app.begin_auth_submit();
                (token, demo, expired)
            });
            if demo_preview {
                with_app(|app| {
                    app.auth_failed(
                        "Pré-visualização (demonstração): nenhum cadastro foi enviado ao servidor.",
                    )
                });
                render_now();
                return;
            }
            if expired {
                with_app(|app| {
                    app.auth_setup_expired(
                        "O desafio de configuração expirou. Recomece o cadastro para gerar um novo.",
                    )
                });
                render_now();
                return;
            }
            if setup_token.trim().is_empty() {
                with_app(|app| app.auth_failed("Desafio sem setupToken; recomece o cadastro."));
                render_now();
                return;
            }
            if !skip_mfa && setup_code.trim().is_empty() {
                with_app(|app| {
                    app.auth_failed(
                        "Informe o código do autenticador ou marque a opção de concluir sem MFA.",
                    )
                });
                render_now();
                return;
            }
            render_now();
            spawn_setup_verify(
                setup_token,
                if skip_mfa { None } else { Some(setup_code) },
                skip_mfa,
            );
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
            with_app(|app| app.begin_auth_submit());
            render_now();
            spawn_reset(token, new_password);
        }
        _ => {}
    }
}

fn submit_credential(form: &Element) {
    let gate = with_app(|app| app.admin_gate());
    if gate != AdminGate::Allowed {
        with_app(|app| {
            app.credential_failed(
                "Sem sessão administrativa: nada foi enviado ao servidor. Entre como administrador.",
            )
        });
        render_preserving_focus();
        return;
    }
    let pfx_field = textarea_value(form, "textarea[name=\"pfx\"]");
    let password = input_value(form, "input[name=\"password\"]");
    let totp_raw = textarea_value(form, "textarea[name=\"totp\"]");
    let pending = PENDING_PFX.with(|cell| cell.borrow().clone());
    let pfx_base64 = if pfx_field.trim().is_empty() {
        pending.map(|(_, encoded)| encoded).unwrap_or_default()
    } else {
        pfx_field
    };
    let totp_trimmed = totp_raw.trim();
    let (totp_secret, otpauth_uri) = if totp_trimmed.to_ascii_lowercase().starts_with("otpauth://")
    {
        (String::new(), totp_trimmed.to_string())
    } else {
        (totp_trimmed.to_string(), String::new())
    };
    let secrets = CredentialSecrets {
        pfx_base64,
        password,
        totp_secret,
        otpauth_uri,
    };
    let (draft, csrf) = with_app(|app| (app.credential_draft.clone(), app.csrf_token.clone()));
    match build_credential_payload(&draft, &secrets) {
        Ok(payload) => {
            PENDING_PFX.with(|cell| *cell.borrow_mut() = None);
            with_app(|app| app.begin_credential_submit());
            render_preserving_focus();
            spawn_save_credential(payload, csrf);
        }
        Err(message) => {
            with_app(|app| app.credential_failed(message));
            render_preserving_focus();
        }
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
            render_now();
            focus_page_title();
            announce(&format!("Tela {} aberta.", screen.label()));
            let should_load_credentials = screen == Screen::Credenciais
                && with_app(|app| {
                    matches!(app.credentials, CredentialsState::NotLoaded)
                        && app.admin_gate() == AdminGate::Allowed
                });
            if should_load_credentials {
                spawn_credentials_load();
            }
        }
        "open-publication" => {
            let selected = with_app(|app| app.select_publication(&id));
            if selected {
                with_app(|app| app.navigate(Screen::Publicacoes));
                render_now();
                focus_page_title();
                announce("Publicação aberta.");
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
            let theme = with_app(|app| {
                app.toggle_theme();
                app.theme
            });
            persist_theme(theme);
            render_preserving_focus();
            announce(if theme == Theme::Dark {
                "Tema escuro ativado."
            } else {
                "Tema claro ativado."
            });
        }
        "select-process" => {
            let changed = with_app(|app| app.select_process(&id));
            if changed {
                render_preserving_focus();
                announce("Processo selecionado.");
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
                with_app(|app| app.publication_filter = filter);
                render_preserving_focus();
            }
        }
        "pub-read" => {
            with_app(|app| app.set_read(&id, true));
            render_preserving_focus();
            announce("Publicação marcada como lida nesta visualização.");
        }
        "pub-unread" => {
            with_app(|app| app.set_read(&id, false));
            render_preserving_focus();
            announce("Publicação marcada como não lida nesta visualização.");
        }
        "pub-treatment" => {
            if let Some(treatment) = parse_treatment(&value) {
                with_app(|app| app.set_treatment(&id, treatment));
                render_preserving_focus();
                announce(&format!(
                    "Tratamento definido como {} nesta visualização.",
                    treatment.label()
                ));
            }
        }
        "task-mode" => {
            if let Some(mode) = parse_task_mode(&value) {
                with_app(|app| app.set_task_mode(mode));
                render_preserving_focus();
                announce(match mode {
                    TaskViewMode::List => "Tarefas em lista.",
                    TaskViewMode::Kanban => "Tarefas em Kanban.",
                });
            }
        }
        "task-move" => {
            if let Some(status) = parse_task_status(&value) {
                with_app(|app| app.move_task(&id, status));
                render_now();
                focus_page_title();
                announce(&format!("Tarefa movida para {}.", status.label()));
            }
        }
        "contact-role" => {
            if let Some(role) = parse_contact_role(&value) {
                with_app(|app| app.contact_role = role);
                render_preserving_focus();
            }
        }
        "refresh-api" => {
            spawn_api_probe();
        }
        "simulate-conflict" => {
            with_app(|app| {
                app.report_conflict(
                    "Pré-visualização local de conflito 409 (demonstração): revisão local \
                     desatualizada em relação ao servidor.",
                );
            });
            render_preserving_focus();
            announce("Pré-visualização de conflito 409 exibida.");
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
            let (token, demo_preview, expired) = with_app(|app| {
                let demo = app.is_setup_demo_preview();
                let expired = app.setup_challenge_expired(now_ms());
                let token = app
                    .setup_challenge
                    .as_ref()
                    .map(|challenge| challenge.setup_token.clone())
                    .unwrap_or_default();
                app.auth_form.skip_mfa = true;
                app.begin_auth_submit();
                (token, demo, expired)
            });
            if demo_preview {
                with_app(|app| {
                    app.auth_failed(
                        "Pré-visualização (demonstração): nenhum cadastro foi enviado ao servidor.",
                    )
                });
                render_now();
                return;
            }
            if expired {
                with_app(|app| {
                    app.auth_setup_expired(
                        "O desafio de configuração expirou. Recomece o cadastro para gerar um novo.",
                    )
                });
                render_now();
                return;
            }
            if token.trim().is_empty() {
                with_app(|app| app.auth_failed("Desafio sem setupToken; recomece o cadastro."));
                render_now();
                return;
            }
            render_now();
            spawn_setup_verify(token, None, true);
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
            spawn_delete_credential(id);
        }
        "dismiss-credential-feedback" => {
            with_app(|app| app.dismiss_credential_feedback());
            render_preserving_focus();
        }
        // O clique no botão de submit é tratado pelo evento `submit` do formulário.
        "calculate" | "auth-submit" | "credential-submit" => {}
        _ => {}
    }
}

fn install_listeners(doc: Document) -> Result<(), JsValue> {
    let click = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        let Ok(Some(action_element)) = target.closest("[data-action]") else {
            return;
        };
        let action = action_element
            .get_attribute("data-action")
            .unwrap_or_default();
        handle_action(&action_element, &action);
    });
    listen(&doc, "click", click)?;

    let input = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
        let Some(target) = event
            .target()
            .and_then(|target| target.dyn_into::<Element>().ok())
        else {
            return;
        };
        let Ok(Some(field)) = target.closest("[data-input]") else {
            return;
        };
        let Some(key) = field.get_attribute("data-input") else {
            return;
        };
        let Ok(input) = field.dyn_into::<HtmlInputElement>() else {
            return;
        };
        let value = input.value();
        let checked = input.checked();
        let needs_render = with_app(|app| match key.as_str() {
            "process-query" => {
                app.process_query = value;
                true
            }
            "publication-query" => {
                app.publication_query = value;
                true
            }
            "task-query" => {
                app.task_query = value;
                true
            }
            "agenda-query" => {
                app.agenda_query = value;
                true
            }
            "contact-query" => {
                app.contact_query = value;
                true
            }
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
            "auth-skip-mfa" => {
                app.auth_form.skip_mfa = checked;
                false
            }
            "credential-label" => {
                app.credential_draft.label = value;
                false
            }
            "credential-oab" => {
                app.credential_draft.oab = value;
                false
            }
            "credential-oab-uf" => {
                app.credential_draft.oab_uf = value;
                false
            }
            _ => false,
        });
        if needs_render {
            render_preserving_focus();
        }
    });
    listen(&doc, "input", input)?;

    let change = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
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
        if let Ok(Some(select)) = target.closest("[data-change=\"credential-portal\"]") {
            if let Ok(select) = select.dyn_into::<HtmlSelectElement>() {
                with_app(|app| app.credential_draft.portal = select.value());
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
            with_app(|app| app.move_task(&id, status));
            render_preserving_focus();
            announce(&format!("Tarefa movida para {}.", status.label()));
        }
    });
    listen(&doc, "change", change)?;

    let submit = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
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
            _ => {}
        }
    });
    listen(&doc, "submit", submit)?;

    let keydown = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
        let Some(key_event) = event.dyn_ref::<web_sys::KeyboardEvent>() else {
            return;
        };
        let open = with_app(|app| app.sidebar_open);
        if key_event.key() == "Escape" && open {
            with_app(|app| app.close_sidebar());
            render_now();
            if let Some(current) = document() {
                focus_id(&current, "menuToggle");
            }
            announce("Navegação fechada.");
            return;
        }
        if key_event.key() == "Tab" && open {
            trap_sidebar_focus(key_event);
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
    let Some(doc) = document() else { return };
    let Ok(Some(sidebar)) = doc.query_selector("#sidebar") else {
        return;
    };
    let Ok(list) = sidebar.query_selector_all(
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
        Err(detail) => {
            with_app(|app| {
                app.api_fallback_demo(format!("Backend não respondeu em /api/health: {detail}"))
            });
            return;
        }
    };
    if !(200..300).contains(&outcome.status) {
        if outcome.status == 404 || outcome.status == 405 {
            with_app(|app| {
                app.api_fallback_demo(format!(
                    "Backend não encontrado em /api/health (HTTP {}); \
                     exibindo dados sintéticos de demonstração.",
                    outcome.status
                ))
            });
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
        with_app(|app| {
            app.api_health_recorded(false);
            app.api_health_details(health.store_status.clone(), health.store_integrity.clone());
            app.report_error(&detail);
        });
        return;
    }
    with_app(|app| {
        app.api_health_recorded(true);
        app.api_health_details(health.store_status.clone(), health.store_integrity.clone());
    });

    // 2. /api/auth/status
    let outcome = match http_request("GET", AUTH_STATUS_PATH, None, None).await {
        Ok(outcome) => outcome,
        Err(detail) => {
            with_app(|app| {
                app.report_error(&format!(
                    "Backend saudável, mas /api/auth/status não respondeu: {detail}"
                ))
            });
            return;
        }
    };
    if !(200..300).contains(&outcome.status) {
        apply_http_failure(
            outcome.status,
            &outcome.body,
            outcome.retry_after.as_deref(),
        );
        with_app(|app| {
            app.auth_status_failed(format!(
                "/api/auth/status respondeu HTTP {}; a sessão não foi presumida.",
                outcome.status
            ))
        });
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
    with_app(|app| app.apply_auth_status(auth));
    if !authenticated {
        with_app(|app| {
            app.api_unauthenticated(
                "O backend está ativo, mas /api/auth/status informou sessão não autenticada. \
                 Entre para acessar /api/state.",
            )
        });
        return;
    }
    with_app(|app| app.api_authenticated());

    // 3. /api/state (somente leitura; projeção autorizada pelo servidor)
    load_state().await;
}

fn spawn_api_probe() {
    with_app(|app| app.begin_api_check());
    render_preserving_focus();
    wasm_bindgen_futures::spawn_local(async {
        probe_api().await;
        render_preserving_focus();
    });
}

/// Ponto de entrada chamado pelo carregador wasm-bindgen ao iniciar a página.
#[wasm_bindgen(start)]
pub fn start() -> Result<(), JsValue> {
    let doc = document().ok_or_else(|| JsValue::from_str("documento indisponível"))?;
    let theme = Theme::from_str_or_light(read_theme_preference().as_deref());
    with_app(|app| app.theme = theme);
    apply_document_chrome(&doc);
    render_now();
    install_listeners(doc)?;
    spawn_api_probe();
    Ok(())
}
