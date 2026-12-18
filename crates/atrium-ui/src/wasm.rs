//! Entrada WebAssembly: monta o HTML puro de `render`, delega eventos por
//! atributos `data-*`, aplica tema/densidade locais e sonda o backend via
//! `fetch` em `/api/health`, `/api/auth/status` e `/api/state`.
//!
//! Nenhuma regra de permissão, prazo ou persistência é duplicada aqui: as
//! sondagens são somente leitura (GET) e falhas/409/401 nunca viram sucesso.
//! O backend é a autoridade.

use std::cell::RefCell;

use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    Document, Element, Event, HtmlElement, HtmlInputElement, HtmlSelectElement, Request,
    RequestCache, RequestCredentials, RequestInit, RequestMode, Response, Window,
};

use crate::api::{map_status, parse_auth_status, parse_health, parse_state_summary};
use crate::render::{
    parse_contact_role, parse_publication_filter, parse_screen_key, parse_task_mode,
    parse_task_status, parse_treatment, render_app,
};
use crate::state::{App, Screen, TaskViewMode, Theme};

type EventListener = Closure<dyn FnMut(Event)>;

thread_local! {
    static APP: RefCell<App> = RefCell::new(App::default());
    static LISTENERS: RefCell<Vec<EventListener>> = RefCell::new(Vec::new());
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
            announce("Publicação marcada como lida na demonstração.");
        }
        "pub-unread" => {
            with_app(|app| app.set_read(&id, false));
            render_preserving_focus();
            announce("Publicação marcada como não lida na demonstração.");
        }
        "pub-treatment" => {
            if let Some(treatment) = parse_treatment(&value) {
                with_app(|app| app.set_treatment(&id, treatment));
                render_preserving_focus();
                announce(&format!(
                    "Tratamento definido como {} na demonstração.",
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
        // O clique no botão de submit é tratado pelo evento `submit` do formulário.
        "calculate" => {}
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
        let is_calc = form.get_attribute("data-form").as_deref() == Some("calculation");
        if !is_calc {
            return;
        }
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

fn fetch_text(url: &str) -> impl std::future::Future<Output = Result<(u16, String), String>> {
    let url = url.to_string();
    async move {
        let win = window().ok_or_else(|| "window indisponível".to_string())?;
        let init = RequestInit::new();
        init.set_method("GET");
        init.set_mode(RequestMode::SameOrigin);
        init.set_cache(RequestCache::NoStore);
        init.set_credentials(RequestCredentials::SameOrigin);
        let request = Request::new_with_str_and_init(&url, &init).map_err(js_error_text)?;
        let promise = win.fetch_with_request(&request);
        let value = JsFuture::from(promise)
            .await
            .map_err(|error| format!("fetch recusado ({})", js_error_text(error)))?;
        let response: Response = value
            .dyn_into()
            .map_err(|_| "resposta HTTP inválida".to_string())?;
        let status = response.status();
        let text_promise = response.text().map_err(js_error_text)?;
        let text_value = JsFuture::from(text_promise).await.map_err(js_error_text)?;
        let body = text_value.as_string().unwrap_or_default();
        Ok((status, body))
    }
}

fn apply_http_failure(status: u16, body: &str) {
    let Some(error) = map_status(status, body) else {
        return;
    };
    with_app(|app| app.apply_api_error(&error));
}

async fn probe_api() {
    // 1. /api/health
    let (status, body) = match fetch_text("/api/health").await {
        Ok(result) => result,
        Err(detail) => {
            with_app(|app| {
                app.api_fallback_demo(format!("Backend não respondeu em /api/health: {detail}"))
            });
            return;
        }
    };
    if !(200..300).contains(&status) {
        if status == 404 || status == 405 {
            with_app(|app| {
                app.api_fallback_demo(format!(
                    "Backend não encontrado em /api/health (HTTP {status}); \
                     exibindo dados sintéticos de demonstração."
                ))
            });
            return;
        }
        with_app(|app| app.api_health_recorded(false));
        apply_http_failure(status, &body);
        return;
    }
    let health = match parse_health(&body) {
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
    let (status, body) = match fetch_text("/api/auth/status").await {
        Ok(result) => result,
        Err(detail) => {
            with_app(|app| {
                app.report_error(&format!(
                    "Backend saudável, mas /api/auth/status não respondeu: {detail}"
                ))
            });
            return;
        }
    };
    if !(200..300).contains(&status) {
        apply_http_failure(status, &body);
        return;
    }
    let auth = match parse_auth_status(&body) {
        Ok(auth) => auth,
        Err(error) => {
            with_app(|app| app.apply_api_error(&error));
            return;
        }
    };
    if !auth.authenticated {
        with_app(|app| {
            app.api_unauthenticated(
                "O backend está ativo, mas /api/auth/status informou sessão não autenticada. \
                 Faça login no backend para acessar /api/state.",
            )
        });
        return;
    }
    with_app(|app| app.api_authenticated());

    // 3. /api/state (somente leitura; projeção autorizada pelo servidor)
    let (status, body) = match fetch_text("/api/state").await {
        Ok(result) => result,
        Err(detail) => {
            with_app(|app| {
                app.report_error(&format!(
                    "Backend autenticado, mas /api/state não respondeu: {detail}"
                ))
            });
            return;
        }
    };
    if !(200..300).contains(&status) {
        apply_http_failure(status, &body);
        return;
    }
    match parse_state_summary(&body) {
        Ok(summary) => with_app(|app| app.api_state_loaded(summary)),
        Err(error) => with_app(|app| app.apply_api_error(&error)),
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
