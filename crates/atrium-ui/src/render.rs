//! Renderização pura: `App` -> HTML (testável no host, sem DOM).
//!
//! A camada wasm apenas injeta esta string no documento e delega eventos
//! por `data-action`/`data-input`/`data-change`/`data-form`. Todo texto
//! dinâmico passa por `escape_html`. Ícones são SVG próprio (sprite em
//! `index.html` e `assets/icons.svg`), sem bibliotecas externas e sem emojis.
//!
//! Campos sensíveis (senha, PFX, segredo TOTP) nunca são re-renderizados no
//! HTML: o formulário os lê do DOM no envio e os limpa em seguida.

use crate::api::{
    format_datetime_local, format_file_size, format_when, invite_status_label, role_display_label,
    summarize_cnis_link, user_status_label, ADMIN_ASSIGNABLE_ROLES, ADMIN_USER_STATUSES,
    CALCULATION_KINDS, CREDENTIAL_PORTALS, DIAGNOSE_PORTALS,
};
use crate::cadastros::{
    contact_link_count, finance_delete_effect, process_delete_effect, status_label,
    unreadable_finance_count, FinanceFilter, FinanceKind,
};
use crate::model::{
    format_brl, format_date_br, month_name_pt, ContactRole, Priority, TaskStatus, Treatment,
};
use crate::qr::render_qr_svg;
use crate::state::{
    AccountTab, AdminGate, App, AuthMode, CalcMemorialState, CalcRunState, CnisImportState,
    CredentialAuditState, CredentialsState, CredentialsTab, DataSource, DiagnoseState,
    GlobalSearchState, IntegrationsTab, LoadState, ProcessesTab, PublicationFilter,
    PublicationsTab, QrInspectState, RemoteListState, Screen, SystemUpdateLoadState, TaskUrgency,
    TaskViewMode, Theme,
};
use atrium_core::item_ids::same_id;

pub use crate::model::{parse_calc_form, parse_percent_hundredths, parse_reais_to_cents};

use std::fmt::Write as _;

/// Escapa texto diretamente em um buffer existente (zero alocação extra quando
/// não há caracteres especiais de HTML).
pub fn push_escaped(out: &mut String, value: &str) {
    if !value
        .bytes()
        .any(|b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    {
        out.push_str(value);
        return;
    }
    out.reserve(value.len() + 8);
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

/// Escapa texto para conteúdo HTML e valores de atributo.
pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_escaped(&mut out, value);
    out
}

/// Número com largura estável e rolagem de odômetro (somente UI alternativa
/// Beta). O valor completo fica em `.sr-only`; os dígitos são decorativos e
/// usam `--d`/`--from`/`--to` para animar sem trocar a largura da coluna.
fn beta_odometer(key: &str, value: &str) -> String {
    let mut digits = String::new();
    for ch in value.chars() {
        if let Some(digit) = ch.to_digit(10) {
            let _ = write!(
                digits,
                "<span class=\"ui-odometer-digit\" style=\"--d:{digit}\"></span>"
            );
        } else if ch == ' ' {
            digits.push_str("<span class=\"ui-odometer-sep\">&nbsp;</span>");
        } else {
            let _ = write!(
                digits,
                "<span class=\"ui-odometer-sep\">{}</span>",
                escape_html(&ch.to_string())
            );
        }
    }
    let key = escape_html(key);
    let value = escape_html(value);
    format!(
        "<span class=\"ui-odometer\" data-odometer=\"{key}\" data-value=\"{value}\">\
         <span class=\"sr-only\">{value}</span>\
         <span class=\"ui-odometer-digits\" aria-hidden=\"true\">{digits}</span></span>"
    )
}

/// `aria-busy` em botões de ação somente na UI alternativa Beta.
fn beta_busy_attr(app: &App, busy: bool) -> &'static str {
    if app.ui_beta && busy {
        " aria-busy=\"true\""
    } else {
        ""
    }
}

/// "Mostrar mais" só existe quando ainda há itens ocultos; a contagem fica
/// disponível apenas para leitores de tela.
fn push_pagination_bar(out: &mut String, region: &str, shown: usize, total: usize) {
    if shown >= total {
        return;
    }
    let _ = write!(
        out,
        "<div class=\"list-pagination\" data-pagination-region=\"{region}\">\
         <span class=\"sr-only list-pagination-count\">Exibindo {shown} de {total}</span>\
         <button type=\"button\" id=\"load-more-{region}\" \
         class=\"button button-secondary\" data-action=\"load-more\" \
         data-value=\"{region}\">Mostrar mais</button></div>"
    );
}

fn icon(name: &str) -> String {
    format!(
        "<svg class=\"atrium-icon\" aria-hidden=\"true\" focusable=\"false\" \
         viewBox=\"0 0 24 24\"><use href=\"#atrium-icon-{name}\"></use></svg>"
    )
}

fn screen_key(screen: Screen) -> &'static str {
    screen.slug()
}

fn screen_from_key(key: &str) -> Option<Screen> {
    Screen::from_slug(key)
}

/// Converte a chave usada em `data-screen` para a tela correspondente.
pub fn parse_screen_key(key: &str) -> Option<Screen> {
    screen_from_key(key)
}

/// Chave usada em `data-screen` para a tela (usada também nos testes).
pub fn screen_data_key(screen: Screen) -> &'static str {
    screen_key(screen)
}

fn is_booting(app: &App) -> bool {
    matches!(app.load, LoadState::CheckingApi) && !app.auth_checked
}

/// Servidor conectado e nenhuma sessão: só o acesso pode ser exibido.
fn is_auth_locked(app: &App) -> bool {
    app.api.connected() && !app.is_authenticated() && !is_booting(app)
}

fn nav_button(app: &App, screen: Screen, badge: Option<usize>) -> String {
    let active = if screen == Screen::Acesso {
        app.screen == Screen::Acesso && app.account_tab == AccountTab::Account
    } else {
        app.screen == screen
    };
    let current = if active { " aria-current=\"page\"" } else { "" };
    let disabled = if is_booting(app) { " disabled" } else { "" };
    let badge_html = match badge {
        Some(count) if count > 0 => {
            format!(
                "<span class=\"nav-badge\" aria-label=\"{count} {}\">{count}</span>",
                if count == 1 { "pendente" } else { "pendentes" }
            )
        }
        _ => String::new(),
    };
    format!(
        "<button type=\"button\" id=\"nav-{key}\" class=\"nav-item{active}\" data-action=\"navigate\" \
         data-screen=\"{key}\" {current}{disabled}>{icon}<span>{label}</span>{badge_html}</button>",
        active = if active { " is-active" } else { "" },
        key = screen_key(screen),
        icon = icon(screen.icon()),
        label = escape_html(screen.label()),
    )
}

fn sidebar(app: &App) -> String {
    let untreated = app.untreated_count();
    let open_class = if app.sidebar_open { " open" } else { "" };
    let dialog_attrs = if app.sidebar_open {
        " role=\"dialog\" aria-modal=\"true\""
    } else {
        ""
    };
    let brand = format!(
        "<div class=\"brand\">\
          <span class=\"brand-mark\" aria-hidden=\"true\">{emblem}</span>\
          <span class=\"brand-text\"><strong>ATRIUM</strong></span>\
          <button type=\"button\" id=\"sidebar-close\" class=\"icon-button sidebar-close\" \
            data-action=\"menu\" aria-label=\"Fechar navegação\">{close_icon}</button>\
        </div>",
        emblem = icon("emblem"),
        close_icon = icon("close"),
    );
    if is_auth_locked(app) {
        return format!(
            "<aside id=\"sidebar\" class=\"sidebar{open_class}\" aria-label=\"ATRIUM\"{dialog_attrs}>\
             {brand}</aside>"
        );
    }
    let credentials_nav = if app.admin_gate() == AdminGate::Denied {
        String::new()
    } else {
        nav_button(app, Screen::Credenciais, None)
    };
    let admin_nav = if app.is_admin() {
        let admin_active = app.screen == Screen::Acesso && app.account_tab == AccountTab::Admin;
        let backups_active = app.screen == Screen::Acesso && app.account_tab == AccountTab::Backups;
        let item = |id: &str, tab: &str, label: &str, icon_name: &str, active: bool| {
            format!(
                "<button type=\"button\" id=\"{id}\" class=\"nav-item{cls}\" \
                 data-action=\"open-account-tab\" data-value=\"{tab}\"{current}>{icon}\
                 <span>{label}</span></button>",
                cls = if active { " is-active" } else { "" },
                current = if active { " aria-current=\"page\"" } else { "" },
                icon = icon(icon_name),
            )
        };
        format!(
            "{}{}",
            item(
                "nav-administracao",
                "admin",
                "Administração",
                "contacts",
                admin_active
            ),
            item(
                "nav-backups",
                "backups",
                "Backups",
                "source-database",
                backups_active
            ),
        )
    } else {
        String::new()
    };
    format!(
        "<aside id=\"sidebar\" class=\"sidebar{open_class}\" aria-label=\"Navegação principal\"{dialog_attrs}>\
        {brand}\
        <nav class=\"side-nav\" aria-label=\"Áreas do escritório\">\
          <div class=\"nav-group\">{dashboard}</div>\
          <div class=\"nav-group\">{processes}{publications}{tasks}{agenda}</div>\
          <div class=\"nav-group\">{contacts}{finance}{calculations}</div>\
          <div class=\"nav-group\">{integrations}{credentials}{admin_nav}{access}</div>\
        </nav>\
        <div class=\"sidebar-user\"><p><strong>{user}</strong></p>{oab}</div>\
        </aside>",
        dashboard = nav_button(app, Screen::Dashboard, None),
        processes = nav_button(app, Screen::Processos, None),
        publications = nav_button(app, Screen::Publicacoes, Some(untreated)),
        tasks = nav_button(app, Screen::Tarefas, None),
        agenda = nav_button(app, Screen::Agenda, None),
        contacts = nav_button(app, Screen::Contatos, None),
        finance = nav_button(app, Screen::Financeiro, None),
        calculations = nav_button(app, Screen::Calculos, None),
        integrations = nav_button(app, Screen::Integracoes, None),
        credentials = credentials_nav,
        access = nav_button(app, Screen::Acesso, None),
        user = escape_html(&app.displayed_user_name()),
        oab = app
            .displayed_oab()
            .map(|oab| format!("<p>{}</p>", escape_html(&oab)))
            .unwrap_or_default(),
    )
}

fn topbar(app: &App) -> String {
    let (theme_icon, theme_label) = match app.theme {
        Theme::Light => ("theme-dark", "Ativar tema escuro"),
        Theme::Dark => ("theme-light", "Ativar tema claro"),
    };
    let session_control = match &app.auth_user {
        Some(_) => format!(
            "<button type=\"button\" id=\"logout\" class=\"icon-button\" data-action=\"logout\" \
             aria-label=\"Sair da sessão\" title=\"Sair da sessão\">{icon}</button>",
            icon = icon("logout"),
        ),
        None => format!(
            "<button type=\"button\" id=\"go-access\" class=\"button button-secondary\" \
             data-action=\"navigate\" data-screen=\"acesso\">{icon} Entrar</button>",
            icon = icon("login"),
        ),
    };
    let theme_toggle = format!(
        "<button type=\"button\" id=\"theme-toggle\" class=\"icon-button\" data-action=\"toggle-theme\" \
         aria-label=\"{theme_label}\" title=\"{theme_label}\">{icon}</button>",
        icon = icon(theme_icon),
    );
    let beta_toggle = if app.ui_beta {
        format!(
            "<button type=\"button\" id=\"ui-beta-toggle\" \
             class=\"button button-ghost button-small ui-beta-toggle\" \
             data-action=\"toggle-ui-beta\" aria-label=\"Voltar ao padrão\" \
             title=\"Desativar UI Beta e voltar à interface padrão\">{icon}\
             <span class=\"ui-beta-toggle-label\">Voltar ao padrão</span></button>",
            icon = icon("refresh"),
        )
    } else {
        String::new()
    };
    if is_auth_locked(app) {
        return format!(
            "<header class=\"topbar\"><span class=\"topbar-spacer\"></span>\
             {beta_toggle}{session_control}{theme_toggle}</header>"
        );
    }
    let workspace_chip = if app.is_authenticated() {
        match app.active_workspace() {
            Some(ws) => format!(
                "<span id=\"workspace-chip\" class=\"workspace-chip\" title=\"Escritório\">{name}</span>",
                name = escape_html(&ws.label()),
            ),
            None => String::new(),
        }
    } else {
        String::new()
    };
    let booting = is_booting(app);
    let boot_disabled = if booting { " disabled" } else { "" };
    let search_open_cls = if app.mobile_search_open {
        " is-search-open"
    } else {
        ""
    };
    let search_toggle_label = if app.mobile_search_open {
        "Fechar busca"
    } else {
        "Abrir busca"
    };
    let search_shortcut = if app.ui_beta {
        " aria-keyshortcuts=\"Control+K Meta+K /\""
    } else {
        ""
    };
    let search_bar = format!(
        "<form class=\"topbar-search\" data-form=\"global-search\" role=\"search\" novalidate>\
         <label for=\"global-search-input\" class=\"sr-only\">Buscar no escritório</label>\
         <input id=\"global-search-input\" name=\"q\" type=\"search\" \
         data-input=\"global-search-query\" value=\"{query}\" \
         placeholder=\"Buscar no escritório\" autocomplete=\"off\" spellcheck=\"false\"\
         {search_shortcut}{boot_disabled}>\
         <button type=\"submit\" id=\"global-search-submit\" class=\"button button-secondary\" \
         data-action=\"global-search-submit\"{boot_disabled}>Buscar</button></form>",
        query = escape_html(&app.global_search_query),
    );
    format!(
        "<header class=\"topbar{search_open_cls}\">\
        <button type=\"button\" id=\"menuToggle\" class=\"icon-button topbar-menu\" \
          data-action=\"menu\" aria-label=\"{menu_label}\" \
          aria-expanded=\"{expanded}\" aria-controls=\"sidebar\"{boot_disabled}>{menu}</button>\
        {search_bar}\
        <span class=\"topbar-spacer\"></span>\
        <button type=\"button\" id=\"mobile-search-toggle\" class=\"icon-button topbar-search-toggle\" \
          data-action=\"toggle-mobile-search\" aria-label=\"{search_toggle_label}\" \
          aria-expanded=\"{search_expanded}\"{boot_disabled}>{search_icon}</button>\
        {workspace_chip}\
        {beta_toggle}\
        {session_control}\
        {theme_toggle}\
        </header>",
        expanded = app.sidebar_open,
        search_expanded = app.mobile_search_open,
        search_icon = icon("search"),
        menu_label = if app.sidebar_open {
            "Fechar navegação"
        } else {
            "Abrir navegação"
        },
        menu = icon("menu"),
    )
}

/// Código e detalhe do erro, recolhidos.
fn error_details(id: &str, detail: &str) -> String {
    if detail.trim().is_empty() {
        return String::new();
    }
    format!(
        "<details class=\"error-details\" id=\"{id}\"><summary>Detalhes</summary>\
         <p>{}</p></details>",
        escape_html(detail)
    )
}

fn banners(app: &App) -> String {
    let mut html = String::new();
    if is_booting(app) {
        return html;
    }
    if app.source == DataSource::Demo && !is_auth_locked(app) {
        html.push_str(
            "<div class=\"banner is-demo\" role=\"status\"><span>\
             <strong>Modo demonstração.</strong> Dados sintéticos para avaliação local.\
             </span></div>",
        );
    }
    let reload = "<div class=\"banner-actions\"><button type=\"button\" id=\"reload-state\" \
                  class=\"button button-secondary button-small\" data-action=\"reload-state\">\
                  Recarregar dados</button></div>";
    match &app.load {
        LoadState::CheckingApi => {
            html.push_str(
                "<div class=\"banner is-info\" role=\"status\" aria-busy=\"true\"><span>\
                 Verificando conexão com o escritório…</span></div>",
            );
        }
        LoadState::ApiReady => {}
        LoadState::Error(detail) => {
            html.push_str(&format!(
                "<div class=\"banner is-error\" role=\"alert\"><div><span><strong>Não foi \
                 possível carregar os dados do escritório.</strong> Os registros atuais não foram \
                 alterados.</span>{details}</div>{reload}</div>",
                details = error_details("load-error-details", detail),
                reload = if app.source == DataSource::Api {
                    reload
                } else {
                    ""
                },
            ));
        }
        LoadState::Conflict(detail) => {
            html.push_str(&format!(
                "<div class=\"banner is-error is-toast\" role=\"alert\"><div><span><strong>Outra pessoa \
                 salvou antes de você.</strong> Sua alteração não foi gravada.</span>\
                 {details}</div>{reload}</div>",
                details = error_details("load-error-details", detail),
            ));
        }
        // No próprio acesso, o formulário já pede a entrada e mostra o motivo.
        LoadState::Unauthorized(detail)
            if app.screen == Screen::Acesso
                && (detail.trim().is_empty()
                    || app.auth_notice.as_ref() == Some(detail)
                    || app.auth_error.as_ref() == Some(detail)) => {}
        LoadState::Unauthorized(detail) => {
            html.push_str(&format!(
                "<div class=\"banner is-warning\" role=\"alert\"><div><span><strong>Entre na sua \
                 conta para acessar os dados do escritório.</strong></span>{details}</div></div>",
                details = error_details("load-error-details", detail),
            ));
        }
        LoadState::Throttled(detail) => {
            html.push_str(&format!(
                "<div class=\"banner is-error\" role=\"alert\"><div><span><strong>Muitas \
                 tentativas em pouco tempo.</strong> Aguarde alguns instantes antes de tentar \
                 novamente.</span>{details}</div></div>",
                details = error_details("load-error-details", detail),
            ));
        }
        LoadState::DemoReady => {
            if app.source != DataSource::Demo && app.api.detail.is_some() {
                html.push_str(
                    "<div class=\"banner is-notice\" role=\"status\"><span>Não foi possível \
                     falar com o servidor.</span></div>",
                );
            }
        }
    }
    if app.screen != Screen::Acesso {
        if let Some(error) = &app.auth_error {
            html.push_str(&format!(
                "<div class=\"banner is-error\" role=\"alert\"><span>{}</span></div>",
                escape_html(error)
            ));
        }
        if let Some(notice) = &app.auth_notice {
            html.push_str(&format!(
                "<div class=\"banner is-notice\" role=\"status\"><span>{}</span></div>",
                escape_html(notice)
            ));
        }
    }
    if let Some(error) = &app.cadastro_form_error {
        html.push_str(&format!(
            "<div class=\"banner is-error is-toast\" id=\"cadastro-form-error\" role=\"alert\">\
             <span>{}</span><button type=\"button\" id=\"cadastro-error-dismiss\" class=\"banner-dismiss\" \
             data-action=\"cadastro-error-dismiss\" aria-label=\"Dispensar aviso\">{}</button></div>",
            escape_html(&error.message),
            icon("close")
        ));
    } else if let Some(notice) = &app.notice {
        html.push_str(&format!(
            "<div class=\"banner is-notice is-toast\" role=\"status\"><span>{}</span>\
             <button type=\"button\" id=\"dismiss-notice\" class=\"banner-dismiss\" data-action=\"dismiss-notice\" \
             aria-label=\"Dispensar aviso\">{}</button></div>",
            escape_html(notice),
            icon("close")
        ));
    }
    html
}

fn mobile_nav(app: &App) -> String {
    let disabled = if is_booting(app) { " disabled" } else { "" };
    let item = |screen: Screen, label: &str| {
        let current = if app.screen == screen {
            " aria-current=\"page\""
        } else {
            ""
        };
        let active_class = if app.screen == screen {
            " is-active"
        } else {
            ""
        };
        format!(
            "<button type=\"button\" id=\"mobile-nav-{key}\" class=\"mobile-nav-item{active_class}\" \
             data-action=\"navigate\" data-screen=\"{key}\"{current}{disabled}>{icon}<span>{label}</span></button>",
            key = screen_key(screen),
            icon = icon(screen.icon()),
            label = escape_html(label),
        )
    };
    let more_active = matches!(
        app.screen,
        Screen::Processos
            | Screen::Contatos
            | Screen::Financeiro
            | Screen::Calculos
            | Screen::Integracoes
            | Screen::Acesso
            | Screen::Credenciais
    );
    let more_current = if more_active {
        " aria-current=\"page\""
    } else {
        ""
    };
    let more_class = if more_active { " is-active" } else { "" };
    let inert = if app.sidebar_open || app.step_up_modal_open {
        " inert"
    } else {
        ""
    };
    format!(
        "<nav class=\"mobile-nav\" aria-label=\"Navegação rápida\"{inert}>\
         {today}{tasks}{publications}{agenda}\
         <button type=\"button\" id=\"mobile-nav-more\" class=\"mobile-nav-item{more_class}\" \
           data-action=\"menu\" aria-label=\"Mais áreas\" aria-expanded=\"{expanded}\" \
           aria-controls=\"sidebar\"{more_current}>{more}<span>Mais</span></button>\
         </nav>",
        inert = inert,
        today = item(Screen::Dashboard, "Visão geral"),
        tasks = item(Screen::Tarefas, "Tarefas"),
        publications = item(Screen::Publicacoes, "Publicações"),
        agenda = item(Screen::Agenda, "Agenda"),
        more_class = more_class,
        expanded = app.sidebar_open,
        more = icon("more"),
        more_current = more_current,
    )
}

fn page_head(title: &str) -> String {
    format!(
        "<div class=\"page-head\"><h1 id=\"page-title\" tabindex=\"-1\">{}</h1></div>",
        escape_html(title)
    )
}

/// Registro que não pôde ser lido nunca some em silêncio da tela.
fn unreadable_notice(app: &App) -> String {
    let unreadable = &app.data.unreadable;
    let count = match app.screen {
        Screen::Processos => unreadable.processes,
        Screen::Publicacoes => unreadable.publications,
        Screen::Tarefas => unreadable.tasks,
        Screen::Agenda => unreadable.agenda,
        Screen::Contatos => unreadable.contacts,
        Screen::Calculos => unreadable.calculations,
        Screen::Integracoes => unreadable.sources,
        Screen::Financeiro => app.raw_state.as_ref().map_or(0, unreadable_finance_count),
        _ => 0,
    };
    let text = match count {
        0 => return String::new(),
        1 => "1 registro não pôde ser lido e não aparece aqui. Nada foi apagado.".to_string(),
        _ => format!(
            "{count} registros não puderam ser lidos e não aparecem aqui. Nada foi apagado."
        ),
    };
    format!("<p class=\"banner is-warning\" role=\"status\">{text}</p>")
}

fn empty_state(message: &str) -> String {
    format!("<p class=\"empty-state\">{}</p>", escape_html(message))
}

/// Esqueleto único de carregamento, com a altura das linhas da lista final.
fn list_skeleton(rows: usize) -> String {
    let mut html = String::from(
        "<div class=\"list-skeleton\" role=\"status\" aria-busy=\"true\">\
         <span class=\"sr-only\">Carregando…</span>",
    );
    for _ in 0..rows {
        html.push_str("<span class=\"list-skeleton-row\" aria-hidden=\"true\"></span>");
    }
    html.push_str("</div>");
    html
}

/// Data e hora locais de um carimbo do servidor; vazio quando ausente ou ilegível.
fn when_cell(raw: &str) -> String {
    escape_html(&format_when(raw))
}

/// Atributo `title` escapado; vazio quando não há texto.
fn title_attr(text: &str) -> String {
    if text.trim().is_empty() {
        String::new()
    } else {
        format!(" title=\"{}\"", escape_html(text))
    }
}

/// Convite para entrar, no lugar de um painel que depende de sessão.
fn sign_in_prompt(message: &str) -> String {
    format!(
        "<div class=\"sign-in-prompt\"><p>{}</p>\
         <button type=\"button\" class=\"button button-secondary\" data-action=\"navigate\" \
         data-screen=\"acesso\">Entrar</button></div>",
        escape_html(message)
    )
}

/// Aviso de erro ou de informação dentro de um painel.
fn feedback(error: Option<&str>, notice: Option<&str>) -> String {
    let mut html = String::new();
    if let Some(text) = notice {
        html.push_str(&format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(text)
        ));
    }
    if let Some(text) = error {
        html.push_str(&format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(text)
        ));
    }
    html
}

/// Lista remota: um único esqueleto até a resposta, depois falha, vazio ou itens.
fn remote_list<T>(
    state: &RemoteListState<T>,
    skeleton_rows: usize,
    empty: &str,
    render: impl Fn(&[T]) -> String,
) -> String {
    match state {
        RemoteListState::NotLoaded | RemoteListState::Loading => list_skeleton(skeleton_rows),
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) | RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(items) if items.is_empty() => empty_state(empty),
        RemoteListState::Loaded(items) => render(items),
    }
}

/// Célula de tabela; o rótulo da coluna reaparece quando a linha vira bloco.
fn cell(label: &str, html: &str) -> String {
    format!("<td data-label=\"{label}\">{html}</td>")
}

/// Campo de detalhe; ausente quando não há valor.
fn push_fact(out: &mut String, label: &str, value: &str) {
    if value.trim().is_empty() {
        return;
    }
    let _ = write!(
        out,
        "<div class=\"fact\"><dt>{label}</dt><dd>{}</dd></div>",
        escape_html(value)
    );
}

fn table(label: &str, headers: &[&str], rows: &str) -> String {
    let head: String = headers
        .iter()
        .map(|header| {
            if header.is_empty() {
                "<th scope=\"col\"><span class=\"sr-only\">Ações</span></th>".to_string()
            } else {
                format!("<th scope=\"col\">{header}</th>")
            }
        })
        .collect();
    format!(
        "<div class=\"table-wrap\" role=\"region\" aria-label=\"{label}\" tabindex=\"0\">\
         <table class=\"data-table\"><thead><tr>{head}</tr></thead>\
         <tbody>{rows}</tbody></table></div>"
    )
}

fn search_field(input_key: &str, label: &str, value: &str, placeholder: &str) -> String {
    format!(
        "<div class=\"field field-search\"><label for=\"{input_key}\">{label}</label>\
         <input id=\"{input_key}\" type=\"search\" data-input=\"{input_key}\" value=\"{value}\" \
         placeholder=\"{placeholder}\" autocomplete=\"off\" autocapitalize=\"off\" \
         spellcheck=\"false\"></div>",
        input_key = escape_html(input_key),
        label = escape_html(label),
        value = escape_html(value),
        placeholder = escape_html(placeholder),
    )
}

fn unread_badge(read: bool) -> String {
    if read {
        return String::new();
    }
    "<span class=\"badge is-unread\">Não lida</span>".to_string()
}

fn privacy_badges(particular: bool, secrecy: bool) -> String {
    let mut html = String::new();
    if particular {
        html.push_str(&format!(
            "<span class=\"badge is-info\" title=\"Só você vê esta publicação.\">{icon}\
             <span>Particular</span></span>",
            icon = icon("lock")
        ));
    }
    if secrecy {
        html.push_str(&format!(
            "<span class=\"badge is-warning\">{icon}<span>Segredo de justiça</span></span>",
            icon = icon("lock")
        ));
    }
    html
}

fn deadline_badge(deadline: Option<&str>) -> String {
    match deadline {
        Some(value) if !value.trim().is_empty() => format!(
            "<span class=\"badge is-warning\">Prazo {}</span>",
            escape_html(&format_date_br(value)),
        ),
        _ => String::new(),
    }
}

/// Itens exibidos de cada tipo em "Precisa de atenção".
const ATTENTION_LIMIT: usize = 5;

fn dashboard(app: &App) -> String {
    let untreated = app.untreated_count();
    let open_tasks = app.open_task_count();
    let next_agenda = app
        .next_agenda_item()
        .map(|item| format_date_br(&item.date))
        .unwrap_or_else(|| "Sem compromissos futuros".to_string());
    let mut html = page_head("Visão geral");
    html.push_str("<section class=\"card\" aria-labelledby=\"attention-title\">");
    html.push_str("<h2 id=\"attention-title\">Precisa de atenção</h2>");
    let mut fatal: Vec<&crate::model::Task> = app
        .data
        .tasks
        .iter()
        .filter(|task| task.fatal && task.is_open())
        .collect();
    fatal.sort_by(|a, b| {
        (a.due_on.trim().is_empty(), a.due_on.trim())
            .cmp(&(b.due_on.trim().is_empty(), b.due_on.trim()))
    });
    let mut items = String::new();
    for task in fatal.iter().take(ATTENTION_LIMIT) {
        let due = if task.due_on.trim().is_empty() {
            String::new()
        } else {
            format!(" {}", format_date_br(&task.due_on))
        };
        items.push_str(&format!(
            "<li><button type=\"button\" id=\"attention-task-{id}\" class=\"row-link\" \
             data-action=\"open-task\" data-id=\"{id}\"><span class=\"row-link-title\">{title}</span>\
             <span class=\"badge is-danger\">Prazo fatal{due}</span></button></li>",
            id = escape_html(&task.id),
            title = escape_html(&task.title),
            due = escape_html(&due),
        ));
    }
    for pub_item in app
        .visible_publications()
        .iter()
        .filter(|item| item.treatment == Treatment::Untreated)
        .take(ATTENTION_LIMIT)
    {
        items.push_str(&format!(
            "<li><button type=\"button\" id=\"attention-publication-{id}\" class=\"row-link\" \
             data-action=\"open-publication\" data-id=\"{id}\">\
             <span class=\"row-link-title\">{summary}</span>\
             <span class=\"record-meta\"><span>{court}</span><span>{date}</span></span></button></li>",
            id = escape_html(&pub_item.id),
            summary = escape_html(&pub_item.summary),
            court = escape_html(&pub_item.court),
            date = escape_html(&format_date_br(&pub_item.published_on)),
        ));
    }
    if items.is_empty() {
        html.push_str(&empty_state("Nada pendente."));
    } else {
        html.push_str(&format!("<ul class=\"attention-list\">{items}</ul>"));
        let mut more = String::new();
        if fatal.len() > ATTENTION_LIMIT {
            more.push_str(
                "<button type=\"button\" class=\"button button-secondary\" \
                 data-action=\"navigate\" data-screen=\"tarefas\">Ver tarefas</button>",
            );
        }
        if untreated > ATTENTION_LIMIT {
            more.push_str(
                "<button type=\"button\" class=\"button button-secondary\" \
                 data-action=\"navigate\" data-screen=\"publicacoes\">Ver publicações</button>",
            );
        }
        if !more.is_empty() {
            html.push_str(&format!("<div class=\"button-row\">{more}</div>"));
        }
    }
    html.push_str("</section>");
    let metric = |screen: Screen, label: &str, value: &str, cls: &str| {
        let value_html =
            if app.ui_beta && !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                beta_odometer(&format!("metric-{}", screen_key(screen)), value)
            } else {
                escape_html(value)
            };
        format!(
            "<button type=\"button\" class=\"metric-card\" data-action=\"navigate\" \
             data-screen=\"{key}\"><span class=\"metric-label\">{label}</span>\
             <span class=\"metric-value{cls}\">{value_html}</span></button>",
            key = screen_key(screen),
        )
    };
    html.push_str(&format!(
        "<section class=\"metric-grid\" aria-label=\"Resumo\">{a}{b}{c}</section>",
        a = metric(
            Screen::Publicacoes,
            "Publicações não tratadas",
            &untreated.to_string(),
            ""
        ),
        b = metric(
            Screen::Tarefas,
            "Tarefas abertas",
            &open_tasks.to_string(),
            ""
        ),
        c = metric(
            Screen::Agenda,
            "Próximo compromisso",
            &next_agenda,
            " metric-date"
        ),
    ));
    html
}

fn processes_tabs_bar(app: &App) -> String {
    let tab_btn = |tab: ProcessesTab, label: &str| {
        let active = app.processes_tab == tab;
        format!(
            "<button type=\"button\" id=\"processes-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"open-processes-tab\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = tab.key(),
            cls = if active { " is-active" } else { "" },
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de processos\">{a}{b}</div></div>",
        a = tab_btn(ProcessesTab::Processes, "Processos"),
        b = tab_btn(ProcessesTab::Documents, "Documentos"),
    )
}

fn documents_panel(app: &App) -> String {
    if !app.is_authenticated() {
        return format!(
            "<section id=\"documents-panel\" class=\"card\" aria-labelledby=\"documents-title\">\
             <h2 id=\"documents-title\">Documentos</h2>{}</section>",
            sign_in_prompt("Entre para ver os documentos.")
        );
    }
    let file_status = match &app.document_upload_name {
        Some(name) => match app.document_upload_size {
            Some(size) => escape_html(&format!("{name}, {}", format_file_size(size as u64))),
            None => escape_html(name),
        },
        None => String::new(),
    };
    let mut process_options = String::from("<option value=\"\">Nenhum</option>");
    for proc_item in &app.data.processes {
        let selected = if same_id(&app.document_upload_process_id, &proc_item.id) {
            " selected"
        } else {
            ""
        };
        process_options.push_str(&format!(
            "<option value=\"{id}\"{selected}>{label}</option>",
            id = escape_html(&proc_item.id),
            label = escape_html(&proc_item.display_number()),
        ));
    }
    let disabled = if app.document_busy { " disabled" } else { "" };
    let list_html = remote_list(&app.documents, 4, "Nenhum documento.", |items| {
        let rows: String = items
            .iter()
            .map(|doc| {
                let not_encrypted = if doc.encrypted == Some(false) {
                    " <span class=\"badge is-warning\">Não cifrado</span>"
                } else {
                    ""
                };
                let process_number = doc
                    .process_id
                    .as_deref()
                    .and_then(|id| app.data.processes.iter().find(|item| same_id(&item.id, id)))
                    .map(|item| item.display_number())
                    .unwrap_or_default();
                let id = escape_html(&doc.id);
                let actions = if app.document_pending_delete.as_deref() == Some(doc.id.as_str()) {
                    format!(
                        "<span class=\"button-row\">\
                         <button type=\"button\" class=\"button button-danger button-small\" \
                         data-action=\"document-delete\" data-id=\"{id}\"{disabled}>Confirmar remoção</button>\
                         <button type=\"button\" class=\"button button-ghost button-small\" \
                         data-action=\"document-cancel-delete\">Cancelar</button></span>",
                    )
                } else {
                    format!(
                        "<button type=\"button\" id=\"document-remove-{id}\" \
                         class=\"button button-ghost button-small\" \
                         data-action=\"document-request-delete\" data-id=\"{id}\"{disabled}>Remover</button>",
                    )
                };
                format!(
                    "<tr>{name}{process}{created}{actions}</tr>",
                    name = cell(
                        "Documento",
                        &format!(
                            "<span{size}>{name}</span>{not_encrypted}",
                            size = title_attr(&format_file_size(doc.size_bytes)),
                            name = escape_html(&doc.name),
                        )
                    ),
                    process = cell("Processo", &escape_html(&process_number)),
                    created = cell("Adicionado em", &when_cell(&doc.created_at)),
                    actions = cell("", &actions),
                )
            })
            .collect();
        table(
            "Documentos",
            &["Documento", "Processo", "Adicionado em", ""],
            &rows,
        )
    });
    let clear_file_btn = if app.document_upload_name.is_some() {
        format!(
            "<button type=\"button\" id=\"document-clear-file\" class=\"button button-ghost\" \
             data-action=\"document-clear-file\"{disabled}>Remover arquivo</button>"
        )
    } else {
        String::new()
    };
    format!(
        "<section id=\"documents-panel\" class=\"card\" aria-labelledby=\"documents-title\">\
         <div class=\"card-head\"><h2 id=\"documents-title\">Documentos</h2>\
         <button type=\"button\" id=\"documents-refresh\" class=\"button button-secondary\" \
         data-action=\"documents-refresh\">{refresh_icon} Atualizar</button></div>\
         {messages}\
         <form class=\"auth-form\" data-form=\"document-upload\" novalidate>\
         <div class=\"form-grid is-2col\">\
           <div class=\"field\"><label for=\"document-file\">Arquivo (até 5 MiB)</label>\
             <input id=\"document-file\" name=\"document-file\" type=\"file\" data-file=\"document-upload\">\
             <p id=\"document-file-status\" class=\"file-status\" role=\"status\">{file_status}</p></div>\
           <div class=\"field\"><label for=\"document-process-id\">Processo</label>\
             <select id=\"document-process-id\" name=\"process-id\" data-change=\"document-process-id\">\
             {process_options}</select></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"document-upload-submit\" class=\"button button-primary\" \
           data-action=\"document-upload-submit\"{disabled}>Adicionar documento</button>\
           {clear_file_btn}\
         </div></form>{list_html}</section>",
        refresh_icon = icon("refresh"),
        messages = feedback(
            app.document_error.as_deref(),
            app.document_notice.as_deref()
        ),
    )
}

fn processes_list_region(app: &App) -> String {
    let filtered = app.filtered_processes();
    if filtered.is_empty() {
        return empty_state("Nenhum processo encontrado.");
    }
    let total = filtered.len();
    let shown = total.min(app.process_limit);
    let mut html = String::with_capacity(shown * 420 + 1024);
    html.push_str("<div class=\"split-layout\"><div class=\"list-column\"><div class=\"table-wrap\" role=\"region\" aria-label=\"Tabela de processos\" tabindex=\"0\">");
    html.push_str(
        "<table class=\"data-table is-clickable\"><caption class=\"sr-only\">Processos</caption>\
         <thead><tr><th scope=\"col\">Número</th><th scope=\"col\">Cliente</th><th scope=\"col\">Órgão</th>\
         <th scope=\"col\">Área</th><th scope=\"col\">Último andamento</th></tr></thead><tbody>",
    );
    for item in &filtered[..shown] {
        let selected = app.selected_process.as_deref() == Some(item.id.as_str());
        html.push_str(if selected {
            "<tr class=\"is-selected\" data-action=\"select-process\" data-id=\""
        } else {
            "<tr data-action=\"select-process\" data-id=\""
        });
        push_escaped(&mut html, &item.id);
        html.push_str("\"><td data-label=\"Número\"><button type=\"button\" id=\"process-row-");
        push_escaped(&mut html, &item.id);
        html.push_str("\" class=\"table-link\" data-action=\"select-process\" data-id=\"");
        push_escaped(&mut html, &item.id);
        html.push_str("\" aria-pressed=\"");
        html.push_str(if selected { "true" } else { "false" });
        html.push_str("\">");
        push_escaped(&mut html, &item.display_number());
        html.push_str("</button></td><td data-label=\"Cliente\">");
        push_escaped(&mut html, &item.display_client());
        html.push_str("</td><td data-label=\"Órgão\">");
        push_escaped(&mut html, &item.court);
        html.push_str("</td><td class=\"cell-nowrap\" data-label=\"Área\">");
        push_escaped(&mut html, &item.area);
        html.push_str("</td><td class=\"cell-go\" data-label=\"Último andamento\">");
        push_escaped(&mut html, &item.last_movement);
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    push_pagination_bar(&mut html, "processes", shown, total);
    html.push_str("</div>");
    if let Some(selected) = app.selected_process_item() {
        let movements: String = selected
            .movements
            .iter()
            .map(|movement| format!("<li>{}</li>", escape_html(movement)))
            .collect();
        let movements_html = if movements.is_empty() {
            String::new()
        } else {
            format!("<h3>Andamentos</h3><ul class=\"movement-list\">{movements}</ul>")
        };
        let mut facts = String::new();
        let (opposing, notes) = if selected.secrecy {
            ("", "")
        } else {
            (selected.opposing.as_str(), selected.notes.as_str())
        };
        for (label, value) in [
            ("Cliente", selected.display_client().as_str()),
            ("Parte contrária", opposing),
            ("Órgão", selected.court.as_str()),
            ("Área", selected.area.as_str()),
            ("Tipo de ação", selected.action_type.as_str()),
            ("Anotações", notes),
        ] {
            push_fact(&mut facts, label, value);
        }
        let actions = cadastro_detail_actions(app, "process", &selected.id);
        let _ = write!(
            html,
            "<aside class=\"detail-panel\" aria-labelledby=\"process-detail-title\">\
            <h2 id=\"process-detail-title\" class=\"tabular\" tabindex=\"-1\">{number}</h2>\
            <dl class=\"facts\">{facts}</dl>{movements_html}{actions}</aside>",
            number = escape_html(&selected.display_number()),
        );
    }
    html.push_str("</div>");
    html
}

fn processes(app: &App) -> String {
    let mut html = page_head("Processos");
    html.push_str(&unreadable_notice(app));
    html.push_str(&processes_tabs_bar(app));
    if app.processes_tab == ProcessesTab::Documents {
        html.push_str(&documents_panel(app));
        return html;
    }
    if app.process_form_open {
        html.push_str(&process_form(app));
    }
    let create = if app.process_form_open || app.pending_delete.is_some() {
        String::new()
    } else {
        "<button type=\"button\" id=\"process-create\" class=\"button button-primary\" \
         data-action=\"process-create\">Cadastrar processo</button>"
            .to_string()
    };
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}{create}</div>\
         <div id=\"list-region\" data-list-region=\"processes\">{region}</div>",
        search = search_field(
            "process-query",
            "Buscar em processos",
            &app.process_query,
            "Cliente, órgão, área ou número",
        ),
        region = processes_list_region(app),
    );
    html
}

fn publications_tabs_bar(app: &App) -> String {
    let tab_btn = |tab: PublicationsTab, label: &str| {
        let active = app.publications_tab == tab;
        format!(
            "<button type=\"button\" id=\"publications-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"open-publications-tab\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = tab.key(),
            cls = if active { " is-active" } else { "" },
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de publicações\">{a}{b}</div></div>",
        a = tab_btn(PublicationsTab::Publications, "Publicações"),
        b = tab_btn(PublicationsTab::Communications, "Comunicações"),
    )
}

fn communications_panel(app: &App) -> String {
    if !app.is_authenticated() {
        return format!(
            "<section id=\"communications-panel\" class=\"card\" \
             aria-labelledby=\"communications-title\">\
             <h2 id=\"communications-title\">Comunicações</h2>{}</section>",
            sign_in_prompt("Entre para ver as comunicações.")
        );
    }
    let list_html = remote_list(&app.communications, 4, "Nenhuma comunicação.", |items| {
        let rows: String = items
            .iter()
            .map(|comm| {
                let status = if comm.status.trim().is_empty() {
                    ""
                } else {
                    Treatment::from_senda_str(&comm.status).label()
                };
                let cnj = crate::model::format_cnj(&comm.process_cnj);
                format!(
                    "<tr>{}{}{}{}{}{}{}</tr>",
                    cell("Comunicação", &escape_html(&comm.summary)),
                    cell(
                        "Processo",
                        &escape_html(if cnj.is_empty() {
                            &comm.process_cnj
                        } else {
                            &cnj
                        })
                    ),
                    cell("Órgão", &escape_html(&comm.court)),
                    cell("Tipo", &escape_html(&comm.kind)),
                    cell("Destinatário", &escape_html(&comm.recipient)),
                    cell("Data", &when_cell(&comm.published_at)),
                    cell("Tratamento", status),
                )
            })
            .collect();
        table(
            "Comunicações",
            &[
                "Comunicação",
                "Processo",
                "Órgão",
                "Tipo",
                "Destinatário",
                "Data",
                "Tratamento",
            ],
            &rows,
        )
    });
    format!(
        "<section id=\"communications-panel\" class=\"card\" aria-labelledby=\"communications-title\">\
         <div class=\"card-head\"><h2 id=\"communications-title\">Comunicações</h2>\
         <button type=\"button\" id=\"communications-refresh\" class=\"button button-secondary\" \
         data-action=\"communications-refresh\">{refresh_icon} Atualizar</button></div>\
         {list_html}</section>",
        refresh_icon = icon("refresh"),
    )
}

fn publications_list_region(app: &App) -> String {
    let filtered = app.filtered_publications();
    if filtered.is_empty() {
        return empty_state("Nenhuma publicação encontrada.");
    }
    let total = filtered.len();
    let shown = total.min(app.publication_limit);
    let mut html = String::with_capacity(shown * 420 + 1024);
    html.push_str(
        "<div class=\"split-layout\"><div class=\"list-column\"><ul class=\"record-list\">",
    );
    for item in &filtered[..shown] {
        let selected = app.selected_publication.as_deref() == Some(item.id.as_str());
        html.push_str("<li><button type=\"button\" id=\"pub-record-");
        push_escaped(&mut html, &item.id);
        html.push_str("\" class=\"record-card");
        if selected {
            html.push_str(" is-selected");
        }
        html.push_str("\" data-action=\"select-publication\" data-id=\"");
        push_escaped(&mut html, &item.id);
        html.push_str("\" aria-pressed=\"");
        html.push_str(if selected { "true" } else { "false" });
        html.push_str("\"><span class=\"record-title\">");
        push_escaped(&mut html, &item.summary);
        html.push_str("</span><span class=\"record-meta\">");
        for part in [
            item.court.as_str(),
            &format_date_br(&item.published_on),
            &item.display_client(),
            item.treatment.label(),
        ] {
            if !part.trim().is_empty() {
                html.push_str("<span>");
                push_escaped(&mut html, part);
                html.push_str("</span>");
            }
        }
        html.push_str("</span><span class=\"record-badges\">");
        html.push_str(&unread_badge(item.read));
        html.push_str(&privacy_badges(item.particular, item.secrecy));
        html.push_str(&deadline_badge(item.declared_deadline()));
        html.push_str("</span></button></li>");
    }
    html.push_str("</ul>");
    push_pagination_bar(&mut html, "publications", shown, total);
    html.push_str("</div>");
    if let Some(selected) = app.selected_publication_item() {
        let disabled = if app.state_save_busy { " disabled" } else { "" };
        let id = escape_html(&selected.id);
        let (read_action, read_label) = if selected.read {
            ("pub-unread", "Marcar como não lida")
        } else {
            ("pub-read", "Marcar como lida")
        };
        let treatment_button = |value: &str, treatment: Treatment| {
            let pressed = selected.treatment == treatment;
            let (tone, label) = if treatment == Treatment::Treated && !pressed {
                ("button-primary", "Marcar como tratada")
            } else {
                ("button-secondary", treatment.label())
            };
            format!(
                "<button type=\"button\" id=\"pub-treatment-{value}\" class=\"button {tone}\" data-action=\"pub-treatment\" \
                 data-id=\"{id}\" data-value=\"{value}\" aria-pressed=\"{pressed}\"{disabled}>{label}</button>",
            )
        };
        let mut facts = String::new();
        push_fact(&mut facts, "Processo", &selected.format_process());
        push_fact(&mut facts, "Cliente", &selected.display_client());
        let _ = write!(
            html,
            "<aside class=\"detail-panel\" aria-labelledby=\"pub-detail-title\">\
            <h2 id=\"pub-detail-title\" class=\"record-heading\" tabindex=\"-1\">\
            <span>{court}</span> <span>{date}</span></h2>\
            <p>{summary}</p>\
            <div class=\"record-badges\">{privacy}{deadline}</div>\
            <dl class=\"facts\">{facts}</dl>\
            <div class=\"button-row\"><button type=\"button\" id=\"pub-read-toggle\" \
            class=\"button button-secondary\" data-action=\"{read_action}\" \
            data-id=\"{id}\"{disabled}>{read_label}</button></div>\
            <p id=\"pub-treatment-note\" class=\"sr-only\">Não registra ciência no tribunal.</p>\
            <div class=\"button-row\" role=\"group\" aria-label=\"Tratamento\" \
            aria-describedby=\"pub-treatment-note\" title=\"Não registra ciência no tribunal.\">\
            {untreated}{in_review}{treated}{discarded}\
            </div></aside>",
            summary = escape_html(&selected.summary),
            privacy = privacy_badges(selected.particular, selected.secrecy),
            deadline = deadline_badge(selected.declared_deadline()),
            court = escape_html(&selected.court),
            date = escape_html(&format_date_br(&selected.published_on)),
            untreated = treatment_button("untreated", Treatment::Untreated),
            in_review = treatment_button("in-review", Treatment::InReview),
            treated = treatment_button("treated", Treatment::Treated),
            discarded = treatment_button("discarded", Treatment::Discarded),
        );
    }
    html.push_str("</div>");
    html
}

fn publications(app: &App) -> String {
    let mut html = page_head("Publicações");
    html.push_str(&unreadable_notice(app));
    html.push_str(&publications_tabs_bar(app));
    if app.publications_tab == PublicationsTab::Communications {
        html.push_str(&communications_panel(app));
        return html;
    }
    let filter_buttons: String = PublicationFilter::ALL
        .iter()
        .map(|filter| {
            let active = app.publication_filter == *filter;
            format!(
                "<button type=\"button\" id=\"pub-filter-{value}\" class=\"chip{cls}\" data-action=\"pub-filter\" \
                 data-value=\"{value}\" aria-pressed=\"{active}\">{label}</button>",
                cls = if active { " is-active" } else { "" },
                value = filter.key(),
                label = escape_html(filter.label()),
            )
        })
        .collect();
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar publicações\">{filter_buttons}</div></div>\
         <div id=\"list-region\" data-list-region=\"publications\">{region}</div>",
        search = search_field(
            "publication-query",
            "Buscar em publicações",
            &app.publication_query,
            "Resumo, órgão ou cliente",
        ),
        region = publications_list_region(app),
    );
    html
}

fn task_status_value(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Pending => "pending",
        TaskStatus::InProgress => "in-progress",
        TaskStatus::Review => "review",
        TaskStatus::Done => "done",
        TaskStatus::Archived => "archived",
    }
}

fn priority_value(priority: Priority) -> &'static str {
    match priority {
        Priority::Low => "low",
        Priority::Normal => "normal",
        Priority::High => "high",
    }
}

fn task_card(
    task: &crate::model::Task,
    mode: TaskViewMode,
    busy: bool,
    urgency: TaskUrgency,
) -> String {
    let disabled = if busy { " disabled" } else { "" };
    let mut tags = String::new();
    match urgency {
        TaskUrgency::Overdue => {
            tags.push_str("<span class=\"badge is-danger\">Vencida</span>");
        }
        TaskUrgency::DueToday => {
            tags.push_str("<span class=\"badge is-warning\">Vence hoje</span>");
        }
        _ => {}
    }
    if task.fatal {
        tags.push_str("<span class=\"badge is-danger\">Prazo fatal</span>");
    }
    let badges = if tags.is_empty() {
        String::new()
    } else {
        format!("<div class=\"task-badges\">{tags}</div>")
    };
    let id = escape_html(&task.id);
    let toggle_button = if mode == TaskViewMode::Kanban {
        String::new()
    } else {
        let (value, label) = if task.is_open() {
            ("done", "Concluir")
        } else {
            ("pending", "Reabrir")
        };
        format!(
            "<button type=\"button\" id=\"task-toggle-{id}\" \
             class=\"button button-secondary button-small\" data-action=\"task-toggle\" \
             data-id=\"{id}\" data-value=\"{value}\"{disabled}>{label}</button>",
        )
    };
    let options: String = TaskStatus::all()
        .iter()
        .map(|status| {
            let selected = if *status == task.status {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{value}\"{selected}>{label}</option>",
                value = task_status_value(*status),
                label = escape_html(status.label()),
            )
        })
        .collect();
    let mut meta = String::new();
    if !task.display_client().trim().is_empty() {
        let _ = write!(meta, "<span>{}</span>", escape_html(&task.display_client()));
    }
    if !task.due_on.trim().is_empty() {
        let _ = write!(
            meta,
            "<span>Vencimento {}</span>",
            escape_html(&format_date_br(&task.due_on))
        );
    }
    if task.priority == Priority::High {
        meta.push_str("<span>Prioridade alta</span>");
    }
    format!(
        "<article class=\"task-card\" id=\"task-card-{id}\" tabindex=\"-1\"><h3>{title}</h3>\
         <p class=\"record-meta\">{meta}</p>{badges}\
         <div class=\"button-row\">{toggle_button}<label class=\"field-inline\">Situação \
         <select id=\"task-status-{id}\" data-change=\"task-status\" data-id=\"{id}\" \
         aria-label=\"Situação de {title}\"{disabled}>{options}</select></label></div></article>",
        title = escape_html(&task.title),
    )
}

fn task_add_form(app: &App) -> String {
    let draft = &app.task_draft;
    let priority_options: String = [Priority::Low, Priority::Normal, Priority::High]
        .iter()
        .map(|priority| {
            let selected = if draft.priority == *priority {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{value}\"{selected}>{label}</option>",
                value = priority_value(*priority),
                label = escape_html(priority.label()),
            )
        })
        .collect();
    let disabled = if app.state_save_busy { " disabled" } else { "" };
    let busy = if app.state_save_busy {
        "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Salvando…</span>"
    } else {
        ""
    };
    let open_attr = if app.task_form_error.is_some() || !draft.title.trim().is_empty() {
        " open"
    } else {
        ""
    };
    let busy_attr = beta_busy_attr(app, app.state_save_busy);
    format!(
        "<details id=\"task-add-details\" class=\"card task-add-details\"{open_attr}>\
         <summary class=\"task-add-summary\">Nova tarefa</summary>\
         <form class=\"task-add-form\" data-form=\"task-add\" novalidate>{error}\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"task-new-title\">Título</label>\
             <input id=\"task-new-title\" name=\"title\" type=\"text\" data-input=\"task-new-title\" \
             value=\"{title}\" placeholder=\"Revisar petição inicial\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"task-new-client\">Cliente ou processo</label>\
             <input id=\"task-new-client\" name=\"client\" type=\"text\" data-input=\"task-new-client\" \
             value=\"{client}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"task-new-due\">Vencimento</label>\
             <input id=\"task-new-due\" name=\"due\" type=\"date\" data-input=\"task-new-due\" \
             value=\"{due}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"task-new-priority\">Prioridade</label>\
             <select id=\"task-new-priority\" name=\"priority\" data-change=\"task-new-priority\">\
             {priority_options}</select></div>\
           <label class=\"field-check\"><input type=\"checkbox\" id=\"task-new-fatal\" \
             name=\"fatal\" data-input=\"task-new-fatal\"{fatal_checked}> Prazo fatal</label>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"task-add-submit\" class=\"button button-primary\" \
           data-action=\"task-add-submit\"{disabled}{busy_attr}>Criar tarefa</button>{busy}\
         </div></form></details>",
        error = feedback(app.task_form_error.as_deref(), None),
        title = escape_html(&draft.title),
        client = escape_html(&draft.client),
        due = escape_html(&draft.due_on),
        fatal_checked = if draft.fatal { " checked" } else { "" },
    )
}

/// "Mostrar mais" de um grupo de tarefas (coluna do Kanban ou concluídas).
fn push_more_tasks(out: &mut String, group: &str, shown: usize, total: usize) {
    let _ = write!(
        out,
        "<div class=\"list-pagination\">\
         <span class=\"sr-only\">Exibindo {shown} de {total}</span>\
         <button type=\"button\" id=\"load-more-tasks-{group}\" class=\"button button-secondary\" \
         data-action=\"load-more\" data-value=\"tasks\">Mostrar mais</button></div>"
    );
}

fn tasks_list_region(app: &App) -> String {
    let filtered = app.filtered_tasks();
    if filtered.is_empty() {
        return empty_state("Nenhuma tarefa encontrada.");
    }
    let total = filtered.len();
    match app.task_mode {
        TaskViewMode::List => {
            let (open, closed): (Vec<_>, Vec<_>) =
                filtered.into_iter().partition(|task| task.is_open());
            let mut html =
                String::with_capacity(total.min(app.task_limit.saturating_mul(2)) * 520 + 256);
            let push_cards = |html: &mut String, tasks: &[&crate::model::Task]| {
                html.push_str("<div class=\"task-list\">");
                for task in tasks {
                    html.push_str(&task_card(
                        task,
                        TaskViewMode::List,
                        app.state_save_busy,
                        app.task_urgency(task),
                    ));
                }
                html.push_str("</div>");
            };
            let shown = open.len().min(app.task_limit);
            if open.is_empty() {
                html.push_str(&empty_state("Nenhuma tarefa aberta."));
            } else {
                push_cards(&mut html, &open[..shown]);
                push_pagination_bar(&mut html, "tasks", shown, open.len());
            }
            if !closed.is_empty() {
                let closed_shown = closed.len().min(app.task_limit);
                let open_attr = if open.is_empty() && !app.task_query.trim().is_empty() {
                    " open"
                } else {
                    ""
                };
                let _ = write!(
                    html,
                    "<details id=\"tasks-closed\" class=\"tasks-closed\"{open_attr}>\
                     <summary>Mostrar concluídas</summary>"
                );
                push_cards(&mut html, &closed[..closed_shown]);
                if closed_shown < closed.len() {
                    push_more_tasks(&mut html, "closed", closed_shown, closed.len());
                }
                html.push_str("</details>");
            }
            html
        }
        TaskViewMode::Kanban => {
            // Particiona em uma única passada O(N), preservando a ordenação de `filtered`.
            let statuses = TaskStatus::all();
            let mut columns: [Vec<&crate::model::Task>; 5] =
                [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
            for task in &filtered {
                let idx = match task.status {
                    TaskStatus::Pending => 0,
                    TaskStatus::InProgress => 1,
                    TaskStatus::Review => 2,
                    TaskStatus::Done => 3,
                    TaskStatus::Archived => 4,
                };
                columns[idx].push(task);
            }
            let mut html = String::with_capacity(total.min(app.task_limit * 5) * 520 + 1024);
            html.push_str(
                "<div class=\"kanban\" role=\"region\" aria-label=\"Quadro Kanban de tarefas\" tabindex=\"0\">",
            );
            for (column_tasks, status) in columns.iter().zip(statuses) {
                let col_total = column_tasks.len();
                let col_shown = col_total.min(app.task_limit);
                let value = task_status_value(status);
                let _ = write!(
                    html,
                    "<section class=\"kanban-column\" aria-labelledby=\"col-{value}\">\
                     <h2 id=\"col-{value}\">{label} <span class=\"count-chip\">{col_total}</span></h2>",
                    label = escape_html(status.column_label()),
                );
                for task in &column_tasks[..col_shown] {
                    html.push_str(&task_card(
                        task,
                        TaskViewMode::Kanban,
                        app.state_save_busy,
                        app.task_urgency(task),
                    ));
                }
                if col_shown < col_total {
                    push_more_tasks(&mut html, value, col_shown, col_total);
                }
                html.push_str("</section>");
            }
            html.push_str("</div>");
            html
        }
    }
}

fn tasks(app: &App) -> String {
    let mut html = page_head("Tarefas");
    html.push_str(&unreadable_notice(app));
    html.push_str(&task_add_form(app));
    let list_active = app.task_mode == TaskViewMode::List;
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}\
         <div class=\"segmented\" role=\"group\" aria-label=\"Modo de exibição\">\
         <button type=\"button\" id=\"task-mode-list\" class=\"segmented-button{list_cls}\" data-action=\"task-mode\" \
          data-value=\"list\" aria-pressed=\"{list_pressed}\">{list_icon} Lista</button>\
         <button type=\"button\" id=\"task-mode-kanban\" class=\"segmented-button{kanban_cls}\" data-action=\"task-mode\" \
          data-value=\"kanban\" aria-pressed=\"{kanban_pressed}\">{kanban_icon} Kanban</button>\
         </div></div>\
         <div id=\"list-region\" data-list-region=\"tasks\">{region}</div>",
        search = search_field(
            "task-query",
            "Buscar em tarefas",
            &app.task_query,
            "Título ou cliente",
        ),
        list_cls = if list_active { " is-active" } else { "" },
        list_pressed = list_active,
        kanban_cls = if list_active { "" } else { " is-active" },
        kanban_pressed = !list_active,
        list_icon = icon("list"),
        kanban_icon = icon("kanban"),
        region = tasks_list_region(app),
    );
    html
}

fn agenda_date_parts(date: &str) -> (String, String) {
    let parts: Vec<&str> = date.split('-').collect();
    if parts.len() >= 3 {
        let month = month_name_pt(parts[1]);
        if !month.is_empty() {
            let short: String = month.chars().take(3).collect();
            return (parts[2].to_string(), format!("{short} {}", parts[0]));
        }
    }
    ("—".to_string(), date.to_string())
}

fn agenda_list_region(app: &App) -> String {
    let filtered = app.filtered_agenda();
    if filtered.is_empty() {
        return empty_state("Nenhum compromisso encontrado.");
    }
    let total = filtered.len();
    let shown = total.min(app.agenda_limit);
    let mut html = String::with_capacity(shown * 240 + 256);
    html.push_str("<ol class=\"agenda-list\">");
    for item in &filtered[..shown] {
        let (day, month_year) = agenda_date_parts(&item.date);
        let today = crate::model::date_only(&item.date) == app.today_iso.trim();
        html.push_str("<li class=\"agenda-item\"><div class=\"agenda-date");
        if today {
            html.push_str(" is-today");
        }
        html.push_str("\"><strong>");
        push_escaped(&mut html, &day);
        html.push_str("</strong> <span>");
        push_escaped(&mut html, &month_year);
        html.push_str("</span></div><div><h2>");
        push_escaped(&mut html, &item.display_title());
        html.push_str("</h2>");
        let meta = [item.time.as_str(), item.kind.as_str()];
        if meta.iter().any(|part| !part.trim().is_empty()) {
            html.push_str("<p class=\"record-meta\">");
            for part in meta.iter().filter(|part| !part.trim().is_empty()) {
                html.push_str("<span>");
                push_escaped(&mut html, part);
                html.push_str("</span>");
            }
            html.push_str("</p>");
        }
        let detail = item.display_detail();
        if !detail.trim().is_empty() && !item.secrecy {
            html.push_str("<p>");
            push_escaped(&mut html, &detail);
            html.push_str("</p>");
        }
        html.push_str("</div></li>");
    }
    html.push_str("</ol>");
    push_pagination_bar(&mut html, "agenda", shown, total);
    html
}

fn agenda(app: &App) -> String {
    let mut html = page_head("Agenda");
    html.push_str(&unreadable_notice(app));
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}</div>\
         <div id=\"list-region\" data-list-region=\"agenda\">{region}</div>",
        search = search_field(
            "agenda-query",
            "Buscar na agenda",
            &app.agenda_query,
            "Título, tipo ou detalhe",
        ),
        region = agenda_list_region(app),
    );
    html
}

fn contacts_list_region(app: &App) -> String {
    let filtered = app.filtered_contacts();
    if filtered.is_empty() {
        return empty_state("Nenhum contato encontrado.");
    }
    let total = filtered.len();
    let shown = total.min(app.contact_limit);
    let mut html = String::with_capacity(shown * 320 + 256);
    html.push_str(
        "<div class=\"split-layout\"><div class=\"list-column\"><ul class=\"contact-grid\">",
    );
    for item in &filtered[..shown] {
        let selected = app.selected_contact.as_deref() == Some(item.id.as_str());
        html.push_str(if selected {
            "<li class=\"contact-card is-selected\">"
        } else {
            "<li class=\"contact-card\">"
        });
        html.push_str("<button type=\"button\" id=\"contact-row-");
        push_escaped(&mut html, &item.id);
        html.push_str("\" class=\"contact-open\" data-action=\"select-contact\" data-id=\"");
        push_escaped(&mut html, &item.id);
        html.push_str("\" aria-pressed=\"");
        html.push_str(if selected { "true" } else { "false" });
        html.push_str("\"><span class=\"record-title\">");
        push_escaped(&mut html, &item.display_name());
        html.push_str("</span><span class=\"muted\">");
        push_escaped(&mut html, item.role.label());
        html.push_str("</span>");
        if !item.secrecy {
            let email = item.display_email();
            if !email.trim().is_empty() {
                html.push_str("<span>");
                push_escaped(&mut html, &email);
                html.push_str("</span>");
            }
            let phone = item.display_phone();
            if !phone.trim().is_empty() {
                html.push_str("<span>");
                push_escaped(&mut html, &phone);
                html.push_str("</span>");
            }
        }
        html.push_str("</button></li>");
    }
    html.push_str("</ul>");
    push_pagination_bar(&mut html, "contacts", shown, total);
    html.push_str("</div>");
    if let Some(selected) = app.selected_contact_item() {
        html.push_str(&contact_detail(app, selected));
    }
    html.push_str("</div>");
    html
}

fn contacts(app: &App) -> String {
    let mut html = page_head("Contatos");
    html.push_str(&unreadable_notice(app));
    if app.contact_form_open {
        html.push_str(&contact_form(app));
    }
    let chip = |role: Option<ContactRole>, value: &str, label: &str| {
        let active = app.contact_role == role;
        format!(
            "<button type=\"button\" id=\"contact-role-{value}\" class=\"chip{cls}\" data-action=\"contact-role\" \
             data-value=\"{value}\" aria-pressed=\"{active}\">{label}</button>",
            cls = if active { " is-active" } else { "" },
        )
    };
    let mut chips = chip(None, "all", "Todos");
    for role in ContactRole::ALL {
        let present = app.data.contacts.iter().any(|contact| contact.role == role);
        if present || app.contact_role == Some(role) {
            chips.push_str(&chip(Some(role), role.key(), role.plural_label()));
        }
    }
    let create = if app.contact_form_open || app.pending_delete.is_some() {
        String::new()
    } else {
        "<button type=\"button\" id=\"contact-create\" class=\"button button-primary\" \
         data-action=\"contact-create\">Novo contato</button>"
            .to_string()
    };
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}{create}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar contatos por papel\">{chips}</div></div>\
         <div id=\"list-region\" data-list-region=\"contacts\">{region}</div>",
        search = search_field(
            "contact-query",
            "Buscar em contatos",
            &app.contact_query,
            "Nome, e-mail ou telefone",
        ),
        region = contacts_list_region(app),
    );
    html
}

fn contact_detail(app: &App, selected: &crate::model::Contact) -> String {
    let mut facts = String::new();
    push_fact(&mut facts, "Papel", selected.role.label());
    if !selected.secrecy {
        push_fact(&mut facts, "E-mail", &selected.display_email());
        push_fact(&mut facts, "Telefone", &selected.display_phone());
        push_fact(&mut facts, "Anotações", &selected.display_note());
    }
    let actions = cadastro_detail_actions(app, "contact", &selected.id);
    format!(
        "<aside class=\"detail-panel\" aria-labelledby=\"contact-detail-title\">\
         <h2 id=\"contact-detail-title\" class=\"record-heading\" tabindex=\"-1\">{name}</h2>\
         <dl class=\"facts\">{facts}</dl>{actions}</aside>",
        name = escape_html(&selected.display_name()),
    )
}

fn cadastro_detail_actions(app: &App, kind: &str, id: &str) -> String {
    if app.cadastro_form_open() {
        return String::new();
    }
    if app.pending_delete.as_ref() == Some(&(kind.to_string(), id.to_string())) {
        return delete_confirm(app, kind, id);
    }
    let disabled = if app.state_save_busy { " disabled" } else { "" };
    let (edit_label, delete_label) = if kind == "process" {
        ("Editar processo", "Excluir processo")
    } else if contact_link_count(&app.cadastro_state(), id) > 0 {
        ("Editar contato", "Arquivar contato")
    } else {
        ("Editar contato", "Excluir contato")
    };
    format!(
        "<div class=\"button-row\">\
         <button type=\"button\" id=\"cadastro-edit\" class=\"button button-secondary\" \
         data-action=\"cadastro-edit\" data-kind=\"{kind}\" data-id=\"{id_html}\"{disabled}>{edit_label}</button>\
         <button type=\"button\" id=\"cadastro-delete\" class=\"button button-secondary\" \
         data-action=\"cadastro-delete\" data-kind=\"{kind}\" data-id=\"{id_html}\"{disabled}>{delete_label}</button>\
         </div>",
        id_html = escape_html(id),
    )
}

/// Confirmação de exclusão dos três cadastros: diz o que sai antes de sair.
fn delete_confirm(app: &App, kind: &str, id: &str) -> String {
    let state = app.cadastro_state();
    let (effect, confirm) = match kind {
        "process" => (process_delete_effect(&state, id), "Excluir processo"),
        "finance" => (finance_delete_effect(&state, id), "Excluir lançamento"),
        _ => match contact_link_count(&state, id) {
            0 => (
                Ok("Nenhum registro vinculado.".to_string()),
                "Excluir contato",
            ),
            1 => (
                Ok("Este contato tem 1 registro vinculado. Ele será arquivado e o vínculo continua.".to_string()),
                "Arquivar contato",
            ),
            count => (
                Ok(format!("Este contato tem {count} registros vinculados. Ele será arquivado e os vínculos continuam.")),
                "Arquivar contato",
            ),
        },
    };
    let (text, button, cancel) = match effect {
        Ok(text) => {
            let disabled = if app.state_save_busy { " disabled" } else { "" };
            let button = format!(
                "<button type=\"button\" id=\"cadastro-delete-confirm\" class=\"button button-primary\" \
                 data-action=\"cadastro-delete-confirm\"{disabled}>{confirm}</button>"
            );
            (text, button, "Cancelar")
        }
        Err(reason) => (reason, String::new(), "Voltar"),
    };
    format!(
        "<div class=\"delete-confirm\"><p role=\"alert\">{text}</p>\
         <div class=\"button-row\">{button}\
         <button type=\"button\" id=\"cadastro-delete-cancel\" class=\"button button-secondary\" \
         data-action=\"cadastro-delete-cancel\">{cancel}</button></div></div>",
        text = escape_html(&text),
    )
}

/// Classe e atributos do campo: só o que está errado é marcado.
fn cadastro_field_state(app: &App, id: &str) -> (&'static str, &'static str) {
    if app
        .cadastro_form_error
        .as_ref()
        .is_some_and(|error| error.field == id)
    {
        (
            "field is-invalid",
            " aria-invalid=\"true\" aria-describedby=\"cadastro-form-error\"",
        )
    } else {
        ("field", "")
    }
}

fn cadastro_input(app: &App, id: &str, label: &str, value: &str, input_type: &str) -> String {
    let (class, aria) = cadastro_field_state(app, id);
    format!(
        "<div class=\"{class}\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{id}\" type=\"{input_type}\" data-cadastro=\"{id}\" \
         value=\"{value}\" autocomplete=\"off\"{aria}></div>",
        value = escape_html(value),
    )
}

fn cadastro_textarea(app: &App, id: &str, label: &str, value: &str) -> String {
    let (class, aria) = cadastro_field_state(app, id);
    // A primeira quebra de linha depois da abertura é descartada pelo navegador.
    format!(
        "<div class=\"{class}\"><label for=\"{id}\">{label}</label>\
         <textarea id=\"{id}\" name=\"{id}\" rows=\"3\" data-cadastro=\"{id}\"{aria}>\n{value}</textarea></div>",
        value = escape_html(value),
    )
}

fn cadastro_select(app: &App, id: &str, label: &str, options: &str) -> String {
    let (class, aria) = cadastro_field_state(app, id);
    format!(
        "<div class=\"{class}\"><label for=\"{id}\">{label}</label>\
         <select id=\"{id}\" name=\"{id}\" data-cadastro=\"{id}\"{aria}>{options}</select></div>"
    )
}

fn cadastro_check(id: &str, label: &str, checked: bool, locked: bool) -> String {
    let checked = if checked { " checked" } else { "" };
    let locked = if locked { " disabled" } else { "" };
    format!(
        "<label class=\"field-check\"><input type=\"checkbox\" id=\"{id}\" \
         data-cadastro=\"{id}\"{checked}{locked}> {label}</label>"
    )
}

fn select_option(value: &str, label: &str, selected: bool) -> String {
    format!(
        "<option value=\"{value}\"{selected}>{label}</option>",
        value = escape_html(value),
        selected = if selected { " selected" } else { "" },
        label = escape_html(label),
    )
}

/// Campos que as duas pessoas mudaram, com os dois valores e a escolha.
fn cadastro_conflicts(app: &App) -> String {
    let choices: String = app
        .cadastro_conflicts
        .iter()
        .map(|item| {
            let option = |keep: bool, title: &str, value: &str| {
                let key = if keep { "mine" } else { "theirs" };
                let checked = if item.keep_mine == Some(keep) {
                    " checked"
                } else {
                    ""
                };
                let value = if value.trim().is_empty() {
                    "Em branco"
                } else {
                    value
                };
                format!(
                    "<label class=\"field-check\"><input type=\"radio\" id=\"conflict-{field}-{key}\" \
                     name=\"conflict-{field}\" value=\"{key}\" data-conflict=\"{field}\"{checked}>\
                     <span>{title}: <strong>{value}</strong></span></label>",
                    field = item.field,
                    value = escape_html(value),
                )
            };
            format!(
                "<fieldset class=\"conflict-choice\"><legend>{label}</legend>{mine}{theirs}</fieldset>",
                label = item.label,
                mine = option(true, "O que você digitou", &item.mine_shown),
                theirs = option(false, "O que a outra pessoa salvou", &item.theirs_shown),
            )
        })
        .collect();
    if choices.is_empty() {
        return String::new();
    }
    format!("<div class=\"conflict-list\">{choices}</div>")
}

/// Moldura comum dos três formulários. `kind` é o prefixo dos campos.
fn cadastro_form(app: &App, kind: &str, noun: &str, title: &str, fields: &str) -> String {
    let editing = match kind {
        "finance" => app.finance_draft.id.as_deref(),
        _ => None,
    };
    let confirming = editing.filter(|id| {
        app.pending_delete
            .as_ref()
            .is_some_and(|(pending, pending_id)| pending == kind && pending_id == id)
    });
    let buttons = if let Some(id) = confirming {
        delete_confirm(app, kind, id)
    } else {
        let disabled = if app.state_save_busy { " disabled" } else { "" };
        // Contato e processo são excluídos no painel de detalhe.
        let delete = editing.map_or_else(String::new, |id| {
            format!(
                "<button type=\"button\" id=\"{kind}-delete\" class=\"button button-secondary\" \
                 data-action=\"cadastro-delete\" data-kind=\"{kind}\" data-id=\"{id}\"{disabled}>\
                 Excluir {noun}</button>",
                id = escape_html(id),
            )
        });
        format!(
            "<div class=\"button-row\">\
             <button type=\"submit\" id=\"{kind}-save\" class=\"button button-primary\"{disabled}>\
             Salvar {noun}</button>{delete}\
             <button type=\"button\" id=\"{kind}-cancel\" class=\"button button-secondary\" \
             data-action=\"cadastro-cancel\">Cancelar</button></div>"
        )
    };
    format!(
        "<section class=\"card cadastro-card\" aria-labelledby=\"{kind}-form-title\">\
         <h2 id=\"{kind}-form-title\">{title}</h2>\
         <form class=\"cadastro-form\" data-form=\"{kind}-save\" novalidate>\
         <div class=\"form-grid\">{fields}</div>{conflicts}{buttons}</form></section>",
        conflicts = cadastro_conflicts(app),
    )
}

fn contact_form(app: &App) -> String {
    let draft = &app.contact_draft;
    let title = if draft.id.is_some() {
        "Editar contato"
    } else {
        "Novo contato"
    };
    let roles: String = ContactRole::ALL
        .iter()
        .map(|role| select_option(role.key(), role.label(), draft.role == *role))
        .collect();
    let input = |id, label, value: &str| cadastro_input(app, id, label, value, "text");
    let fields = [
        input("contact-name", "Nome", &draft.name),
        input("contact-document", "CPF ou CNPJ", &draft.document),
        cadastro_input(app, "contact-email", "E-mail", &draft.email, "email"),
        input("contact-phone", "Telefone", &draft.phone),
        input("contact-city", "Cidade", &draft.city),
        input("contact-state", "UF", &draft.state),
        input("contact-address", "Endereço", &draft.address),
        cadastro_select(app, "contact-role-draft", "Papel", &roles),
        cadastro_textarea(app, "contact-notes", "Anotações", &draft.notes),
        cadastro_check(
            "contact-private",
            "Só eu vejo este contato",
            draft.private_scope,
            draft.id.is_some(),
        ),
    ];
    cadastro_form(app, "contact", "contato", title, &fields.concat())
}

fn process_form(app: &App) -> String {
    let draft = &app.process_draft;
    let title = if draft.id.is_some() {
        "Editar processo"
    } else {
        "Cadastrar processo"
    };
    let mut contacts = select_option("", "Sem contato vinculado", draft.contact_id.is_empty());
    let mut listed = draft.contact_id.is_empty();
    for contact in &app.data.contacts {
        let selected = same_id(&draft.contact_id, &contact.id);
        listed |= selected;
        contacts.push_str(&select_option(
            &contact.id,
            &contact.display_name(),
            selected,
        ));
    }
    if !listed {
        contacts.push_str(&select_option(&draft.contact_id, &draft.client, true));
    }
    let input = |id, label, value: &str| cadastro_input(app, id, label, value, "text");
    let fields = [
        input("process-number", "Número", &draft.number),
        input(
            "process-no-number-reason",
            "Motivo se ainda não houver número",
            &draft.no_number_reason,
        ),
        cadastro_select(app, "process-contact", "Contato", &contacts),
        input("process-client", "Cliente", &draft.client),
        input("process-opposing", "Parte contrária", &draft.opposing),
        input("process-court", "Órgão", &draft.court),
        input("process-area", "Área", &draft.area),
        input("process-action-type", "Tipo de ação", &draft.action_type),
        cadastro_textarea(app, "process-notes", "Anotações", &draft.notes),
        cadastro_check(
            "process-secrecy",
            "Segredo de justiça",
            draft.secrecy,
            false,
        ),
        cadastro_check(
            "process-private",
            "Só eu vejo este processo",
            draft.private_scope,
            draft.id.is_some(),
        ),
    ];
    cadastro_form(app, "process", "processo", title, &fields.concat())
}

fn finance_list_region(app: &App) -> String {
    if !app.can_read_finance() {
        return empty_state("Você não tem acesso ao financeiro.");
    }
    let filtered = app.filtered_finance_entries();
    if filtered.is_empty() {
        return empty_state("Nenhum lançamento encontrado.");
    }
    let total = filtered.len();
    let shown = total.min(app.finance_limit);
    let mut html = String::with_capacity(shown * 360 + 512);
    html.push_str(
        "<div class=\"table-wrap\" role=\"region\" aria-label=\"Tabela de lançamentos\" tabindex=\"0\">\
         <table class=\"data-table is-clickable\"><caption class=\"sr-only\">Lançamentos</caption>\
         <thead><tr><th scope=\"col\">Descrição</th><th scope=\"col\">Tipo</th>\
         <th scope=\"col\">Vínculo</th><th scope=\"col\">Valor</th>\
         <th scope=\"col\">Situação</th><th scope=\"col\">Data</th></tr></thead><tbody>",
    );
    let can_write = app.can_write_finance();
    for item in &filtered[..shown] {
        if can_write {
            html.push_str("<tr data-action=\"finance-edit\" data-id=\"");
            push_escaped(&mut html, &item.id);
            html.push_str("\">");
        } else {
            html.push_str("<tr>");
        }
        html.push_str("<td data-label=\"Descrição\">");
        if can_write {
            html.push_str("<button type=\"button\" id=\"finance-row-");
            push_escaped(&mut html, &item.id);
            html.push_str("\" class=\"table-link\" data-action=\"finance-edit\" data-id=\"");
            push_escaped(&mut html, &item.id);
            html.push_str("\">");
            push_escaped(&mut html, &item.description);
            html.push_str("</button>");
        } else {
            push_escaped(&mut html, &item.description);
        }
        html.push_str("</td><td data-label=\"Tipo\">");
        push_escaped(&mut html, item.kind.label());
        html.push_str("</td><td data-label=\"Vínculo\">");
        push_escaped(&mut html, &item.owner_label);
        html.push_str("</td><td class=\"cell-nowrap\" data-label=\"Valor\">");
        push_escaped(&mut html, &item.amount_label());
        html.push_str("</td><td data-label=\"Situação\">");
        push_escaped(&mut html, &status_label(&item.status));
        html.push_str("</td><td class=\"cell-go\" data-label=\"Data\">");
        push_escaped(&mut html, &format_date_br(&item.date));
        html.push_str("</td></tr>");
    }
    html.push_str("</tbody></table></div>");
    push_pagination_bar(&mut html, "finance", shown, total);
    html
}

fn financeiro(app: &App) -> String {
    let mut html = page_head("Financeiro");
    if !app.can_read_finance() {
        html.push_str(&empty_state("Você não tem acesso ao financeiro."));
        return html;
    }
    html.push_str(&unreadable_notice(app));
    if app.finance_form_open && app.can_write_finance() {
        html.push_str(&finance_form(app));
    }
    let filter_buttons: String = [
        FinanceFilter::All,
        FinanceFilter::Despesa,
        FinanceFilter::Parcela,
        FinanceFilter::Recebimento,
    ]
    .iter()
    .map(|filter| {
        let active = app.finance_filter == *filter;
        format!(
            "<button type=\"button\" id=\"finance-filter-{value}\" class=\"chip{cls}\" \
             data-action=\"finance-filter\" data-value=\"{value}\" aria-pressed=\"{active}\">{label}</button>",
            cls = if active { " is-active" } else { "" },
            value = filter.key(),
            label = escape_html(filter.label()),
        )
    })
    .collect();
    let create = if app.can_write_finance() && !app.finance_form_open {
        "<button type=\"button\" id=\"finance-create\" class=\"button button-primary\" \
         data-action=\"finance-create\">Novo lançamento</button>"
            .to_string()
    } else {
        String::new()
    };
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}{create}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar lançamentos\">{filter_buttons}</div></div>\
         <div id=\"list-region\" data-list-region=\"finance\">{region}</div>",
        search = search_field(
            "finance-query",
            "Buscar em lançamentos",
            &app.finance_query,
            "Descrição, vínculo ou tipo",
        ),
        region = finance_list_region(app),
    );
    html
}

fn finance_form(app: &App) -> String {
    let draft = &app.finance_draft;
    let title = if draft.id.is_some() {
        "Editar lançamento"
    } else {
        "Novo lançamento"
    };
    let kinds: String = FinanceKind::ALL
        .iter()
        .map(|kind| select_option(kind.key(), kind.label(), draft.kind == *kind))
        .collect();
    let mut statuses: String = draft
        .kind
        .statuses()
        .iter()
        .map(|status| select_option(status, &status_label(status), draft.status == *status))
        .collect();
    if !draft.kind.statuses().contains(&draft.status.as_str()) {
        statuses.push_str(&select_option(
            &draft.status,
            &status_label(&draft.status),
            true,
        ));
    }
    let mut owners = select_option("office", "Escritório", draft.owner == "office");
    let mut listed = draft.owner == "office";
    let processes = app.data.processes.iter().map(|process| {
        let label = format!("{} {}", process.display_number(), process.display_client());
        (process.id.clone(), label)
    });
    let contacts = app
        .data
        .contacts
        .iter()
        .map(|contact| (format!("contact:{}", contact.id), contact.display_name()));
    for (value, label) in processes.chain(contacts) {
        let selected = draft.owner == value;
        listed |= selected;
        owners.push_str(&select_option(&value, &label, selected));
    }
    if !listed {
        owners.push_str(&select_option(&draft.owner, "Vínculo atual", true));
    }
    let amount = if draft.amount_text.is_empty() && !draft.amount_original.is_empty() {
        let (class, aria) = cadastro_field_state(app, "finance-amount");
        format!(
            "<div class=\"{class}\"><label for=\"finance-amount\">Valor</label>\
             <input id=\"finance-amount\" name=\"finance-amount\" type=\"text\" \
             data-cadastro=\"finance-amount\" value=\"\" autocomplete=\"off\"{aria}>\
             <p class=\"field-hint\">Valor gravado: {original}. Digite o valor correto.</p></div>",
            original = escape_html(&draft.amount_original),
        )
    } else {
        cadastro_input(app, "finance-amount", "Valor", &draft.amount_text, "text")
    };
    // O seletor de data só aceita o dia; o horário gravado fica como está.
    let day = draft.date.get(..10).unwrap_or(&draft.date);
    let date_label = if draft.kind == FinanceKind::Parcela {
        "Vencimento"
    } else {
        "Data"
    };
    let fields = [
        cadastro_select(app, "finance-kind", "Tipo", &kinds),
        cadastro_select(app, "finance-owner", "Vínculo", &owners),
        amount,
        cadastro_input(
            app,
            "finance-description",
            "Descrição",
            &draft.description,
            "text",
        ),
        cadastro_input(app, "finance-date", date_label, day, "date"),
        cadastro_select(app, "finance-status", "Situação", &statuses),
        cadastro_textarea(app, "finance-notes", "Observações", &draft.notes),
        cadastro_check(
            "finance-private",
            "Só eu vejo este lançamento",
            draft.private_scope,
            draft.id.is_some(),
        ),
    ];
    cadastro_form(app, "finance", "lançamento", title, &fields.concat())
}

/// Renderiza apenas o conteúdo interno da região `#list-region` da tela ativa,
/// permitindo atualização parcial do DOM durante busca/paginação sem recriar o `<input>`.
pub fn render_list_region(app: &App) -> Option<String> {
    if app.api.connected() && !app.is_authenticated() {
        return None;
    }
    match app.screen {
        Screen::Processos if app.processes_tab == ProcessesTab::Processes => {
            Some(processes_list_region(app))
        }
        Screen::Publicacoes if app.publications_tab == PublicationsTab::Publications => {
            Some(publications_list_region(app))
        }
        Screen::Tarefas => Some(tasks_list_region(app)),
        Screen::Agenda => Some(agenda_list_region(app)),
        Screen::Contatos => Some(contacts_list_region(app)),
        Screen::Financeiro => Some(finance_list_region(app)),
        _ => None,
    }
}

fn calc_field(id: &str, label: &str, value: &str, example: &str, rule: &str) -> String {
    format!(
        "<div class=\"field\"><label for=\"calc-{id}\">{label}</label>\
         <input id=\"calc-{id}\" name=\"{id}\" type=\"text\" inputmode=\"decimal\" \
         data-input=\"calc-{id}\" value=\"{value}\" placeholder=\"{example}\"{rule} \
         autocomplete=\"off\"></div>",
        label = escape_html(label),
        value = escape_html(value),
        example = escape_html(example),
        rule = title_attr(rule),
    )
}

fn saved_calculations(app: &App) -> String {
    if app.data.calculations.is_empty() {
        return String::new();
    }
    let items: String = app
        .data
        .calculations
        .iter()
        .map(|item| {
            // O tipo já é o título quando o cálculo não tem nome próprio.
            let kind = if item.title.trim().is_empty() {
                ""
            } else if CALCULATION_KINDS.contains(&item.kind.trim()) {
                calc_kind_label(item.kind.trim())
            } else {
                item.kind.as_str()
            };
            let date = format_when(&item.created_at);
            let meta: String = [kind, date.as_str(), item.status.as_str()]
                .iter()
                .filter(|value| !value.trim().is_empty())
                .map(|value| format!("<span>{}</span>", escape_html(value)))
                .collect();
            let meta = if meta.is_empty() {
                meta
            } else {
                format!("<p class=\"record-meta\">{meta}</p>")
            };
            let summary = if item.summary.trim().is_empty() {
                String::new()
            } else {
                format!("<p class=\"muted\">{}</p>", escape_html(&item.summary))
            };
            format!(
                "<li class=\"saved-calc\"><strong>{label}</strong>{meta}{summary}</li>",
                label = escape_html(&item.label()),
            )
        })
        .collect();
    format!(
        "<section class=\"card\" aria-labelledby=\"saved-calculations-title\">\
         <h2 id=\"saved-calculations-title\">Cálculos salvos</h2>\
         <ul class=\"saved-calc-list\">{items}</ul></section>"
    )
}

fn calculations(app: &App) -> String {
    let mut html = page_head("Cálculos");
    html.push_str(&unreadable_notice(app));
    let form = &app.calc_form;
    html.push_str(&format!(
        "<form class=\"card calc-form\" data-form=\"calculation\" novalidate>\
        <h2>Juros, multa e honorários</h2>\
        <div class=\"form-grid\">\
        {principal}{months}{rate}{fine}{fees}\
        </div>\
        <div class=\"button-row\"><button type=\"submit\" class=\"button button-primary\" \
         data-action=\"calculate\">Calcular</button></div>\
        </form>",
        principal = calc_field(
            "principal",
            "Valor principal (R$)",
            &form.principal,
            "10.000,00",
            "",
        ),
        months = calc_field(
            "months",
            "Prazo (meses)",
            &form.months,
            "12",
            "De 1 a 600 meses."
        ),
        rate = calc_field(
            "rate",
            "Juros de mora ao mês (%)",
            &form.monthly_rate,
            "1,00",
            "Juros simples.",
        ),
        fine = calc_field("fine", "Multa (%)", &form.fine, "2,00", ""),
        fees = calc_field(
            "fees",
            "Honorários sucumbenciais (%)",
            &form.fees,
            "10,00",
            "",
        ),
    ));
    if let Some(result) = &app.calc_result {
        match result {
            Ok(result) => {
                let lines: String = result
                    .lines
                    .iter()
                    .map(|line| {
                        format!(
                            "<tr><td>{label}</td><td class=\"num tabular\">{value}</td></tr>",
                            label = escape_html(line.label),
                            value = escape_html(&format_brl(line.cents)),
                        )
                    })
                    .collect();
                html.push_str(&format!(
                    "<section id=\"calc-result\" class=\"card\" role=\"status\" tabindex=\"-1\" \
                     aria-label=\"Resultado do cálculo\">\
                    <h2>Memória de cálculo</h2>\
                    <table class=\"data-table is-compact\"><tbody>{lines}\
                    <tr class=\"total-row\"><td><strong>Total</strong></td>\
                    <td class=\"num tabular\"><strong>{total}</strong></td></tr></tbody></table>\
                    <p class=\"muted\">Simulação com juros simples. Não inclui correção monetária \
                    oficial.</p></section>",
                    total = escape_html(&format_brl(result.total_cents)),
                ));
            }
            Err(error) => {
                html.push_str(&format!(
                    "<div id=\"calc-result\" class=\"banner is-error\" role=\"alert\" \
                     tabindex=\"-1\"><span>{message}</span></div>",
                    message = escape_html(error.0),
                ));
            }
        }
    }
    html.push_str(&cnis_import_panel(app));
    html.push_str(&calc_run_panel(app));
    html.push_str(&saved_calculations(app));
    html
}

fn cnis_import_panel(app: &App) -> String {
    let file_status = app.cnis_file_name.as_deref().unwrap_or_default();
    let busy = matches!(app.cnis_state, CnisImportState::Loading);
    let disabled = if busy || !app.is_authenticated() {
        " disabled"
    } else {
        ""
    };
    let busy_attr = beta_busy_attr(app, busy);
    let sign_in = if app.is_authenticated() {
        String::new()
    } else {
        sign_in_prompt("Entre para importar o extrato.")
    };
    let result_html = match &app.cnis_state {
        CnisImportState::Idle => String::new(),
        CnisImportState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Importando…</p>".to_string()
        }
        CnisImportState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        CnisImportState::Error(msg) => feedback(Some(msg), None),
        CnisImportState::Loaded(resp) => {
            let warnings_html = if resp.warnings.is_empty() {
                String::new()
            } else {
                let items: String = resp
                    .warnings
                    .iter()
                    .map(|w| format!("<li>{}</li>", escape_html(w)))
                    .collect();
                format!(
                    "<div class=\"banner is-warning\" role=\"status\">\
                     <ul class=\"diagnose-list\">{items}</ul></div>"
                )
            };
            let links_html = if resp.links.is_empty() {
                empty_state("Nenhum vínculo encontrado.")
            } else {
                let rows: String = resp
                    .links
                    .iter()
                    .map(|raw| {
                        let summary = summarize_cnis_link(raw);
                        format!(
                            "<tr>{}{}{}{}{}</tr>",
                            cell("Empregador", &escape_html(&summary.employer)),
                            cell("CNPJ", &escape_html(&summary.cnpj)),
                            cell("Período", &escape_html(&summary.period)),
                            cell("Competências", &escape_html(&summary.competencies)),
                            cell("Indicadores", &escape_html(&summary.indicators)),
                        )
                    })
                    .collect();
                table(
                    "Vínculos do CNIS",
                    &[
                        "Empregador",
                        "CNPJ",
                        "Período",
                        "Competências",
                        "Indicadores",
                    ],
                    &rows,
                )
            };
            format!(
                "<section id=\"cnis-import-result\" class=\"diagnose-result\" role=\"status\" \
                 aria-labelledby=\"cnis-result-title\">\
                 <h3 id=\"cnis-result-title\">Vínculos</h3>{warnings_html}{links_html}</section>",
            )
        }
    };
    format!(
        "<section class=\"card calc-form\" aria-labelledby=\"cnis-import-title\">\
         <h2 id=\"cnis-import-title\">Importar CNIS</h2>{sign_in}\
         <form class=\"cnis-form\" data-form=\"cnis-import\" novalidate>\
         <div class=\"form-grid is-2col\">\
           <div class=\"field\"><label for=\"cnis-file\">Extrato CNIS</label>\
             <input id=\"cnis-file\" name=\"cnis-file\" type=\"file\" \
             accept=\".xlsx,.pdf,.csv,.txt\" data-file=\"cnis-upload\" \
             title=\"XLSX, PDF, CSV ou TXT de até 10 MiB.\">\
             <p id=\"cnis-file-status\" class=\"file-status\" role=\"status\">{file_status}</p></div>\
           <div class=\"field\"><label for=\"cnis-text\">Ou cole o texto</label>\
             <textarea id=\"cnis-text\" name=\"cnis-text\" rows=\"3\" autocomplete=\"off\" \
             spellcheck=\"false\"></textarea></div>\
         </div>\
         <div class=\"button-row\"><button type=\"submit\" id=\"cnis-import-submit\" \
         class=\"button button-secondary\" data-action=\"cnis-import-submit\"{disabled}{busy_attr}>\
         Importar CNIS</button></div></form>{result_html}</section>",
        file_status = escape_html(file_status),
    )
}

/// Nome do tipo de cálculo; a chave enviada ao servidor não muda.
fn calc_kind_label(kind: &str) -> &'static str {
    match kind {
        "previdenciario" => "Previdenciário",
        "lc142" => "LC 142 (pessoa com deficiência)",
        "tempo_contribuicao" => "Tempo de contribuição",
        "civel" => "Cível",
        "trabalhista" => "Trabalhista",
        "cnis" => "CNIS",
        _ => "Outro",
    }
}

fn calc_run_panel(app: &App) -> String {
    let sign_in = if app.is_authenticated() {
        String::new()
    } else {
        sign_in_prompt("Entre para calcular.")
    };
    let kind_options: String = CALCULATION_KINDS
        .iter()
        .map(|kind| {
            let selected = if app.calc_run_kind == *kind {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{k}\"{selected}>{label}</option>",
                k = escape_html(kind),
                label = calc_kind_label(kind),
            )
        })
        .collect();
    let busy = matches!(app.calc_run_state, CalcRunState::Running);
    let disabled = if busy || !app.is_authenticated() {
        " disabled"
    } else {
        ""
    };
    let busy_attr = beta_busy_attr(app, busy);
    let memorial_busy = matches!(app.calc_memorial_state, CalcMemorialState::Generating);
    let memorial_disabled = if memorial_busy || !app.is_authenticated() {
        " disabled"
    } else {
        ""
    };
    let memorial_busy_attr = beta_busy_attr(app, memorial_busy);
    let result_html = match &app.calc_run_state {
        CalcRunState::Idle => String::new(),
        CalcRunState::Running => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Calculando…</p>".to_string()
        }
        CalcRunState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        CalcRunState::Error(msg) => feedback(Some(msg), None),
        CalcRunState::Ready(resp) => {
            let rows: String = resp
                .summary_rows()
                .iter()
                .map(|(label, value)| {
                    format!(
                        "<tr><td>{}</td><td class=\"num tabular\">{}</td></tr>",
                        escape_html(label),
                        escape_html(value)
                    )
                })
                .collect();
            let summary = if rows.is_empty() {
                String::new()
            } else {
                format!("<table class=\"data-table is-compact\"><tbody>{rows}</tbody></table>")
            };
            format!(
                "<section id=\"calc-run-result\" class=\"diagnose-result\" role=\"status\" \
                 aria-labelledby=\"calc-run-result-title\">\
                 <h3 id=\"calc-run-result-title\">Resultado</h3>{summary}\
                 <details id=\"calc-run-json\"><summary>Dados avançados</summary>\
                 <pre class=\"recovery-codes\">{json}</pre></details></section>",
                json = escape_html(&resp.pretty_result()),
            )
        }
    };
    format!(
        "<section class=\"card calc-form\" aria-labelledby=\"calc-run-title\">\
         <h2 id=\"calc-run-title\">Calcular benefício ou verba</h2>{sign_in}\
         <form class=\"calc-run-form\" data-form=\"calc-run\" novalidate>\
         <div class=\"form-grid is-2col\">\
           <div class=\"field\"><label for=\"calc-run-kind\">Tipo de cálculo</label>\
             <select id=\"calc-run-kind\" name=\"kind\" data-change=\"calc-run-kind\" \
             title=\"Para LC 142, use Previdenciário com modo LC 142 ou gere o memorial.\">\
             {kind_options}</select></div>\
           <div class=\"field\"><label for=\"memorial-titulo\">Título do memorial</label>\
             <input id=\"memorial-titulo\" name=\"memorial-titulo\" type=\"text\" \
             data-input=\"memorial-titulo\" value=\"{memorial_titulo}\" autocomplete=\"off\" \
             spellcheck=\"false\"></div>\
           <div class=\"field\"><label for=\"memorial-processo\">Número do processo</label>\
             <input id=\"memorial-processo\" name=\"memorial-processo\" type=\"text\" \
             data-input=\"memorial-processo\" value=\"{memorial_processo}\" autocomplete=\"off\" \
             spellcheck=\"false\"></div>\
           <div class=\"field\"><label for=\"memorial-interessado\">Interessado</label>\
             <input id=\"memorial-interessado\" name=\"memorial-interessado\" type=\"text\" \
             data-input=\"memorial-interessado\" value=\"{memorial_interessado}\" autocomplete=\"off\" \
             spellcheck=\"false\"></div>\
         </div>\
         <details id=\"calc-advanced\"><summary>Dados avançados</summary>\
           <div class=\"field\"><label for=\"calc-run-payload\">Dados do cálculo</label>\
             <textarea id=\"calc-run-payload\" name=\"payload\" rows=\"5\" \
             data-input=\"calc-run-payload\" autocomplete=\"off\" \
             spellcheck=\"false\">{payload}</textarea></div></details>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"calc-run-submit\" class=\"button button-secondary\" \
             data-action=\"calc-run-submit\"{disabled}{busy_attr}>Calcular benefício ou verba</button>\
           <button type=\"button\" id=\"calc-memorial-generate\" class=\"button button-secondary\" \
             data-action=\"calc-memorial-generate\"{memorial_disabled}{memorial_busy_attr}>Gerar memorial</button>\
         </div></form>{result_html}{memorial_html}</section>",
        payload = escape_html(&app.calc_run_payload),
        memorial_titulo = escape_html(&app.calc_memorial_titulo),
        memorial_processo = escape_html(&app.calc_memorial_processo),
        memorial_interessado = escape_html(&app.calc_memorial_interessado),
        memorial_html = calc_memorial_result_panel(app),
    )
}

fn calc_memorial_result_panel(app: &App) -> String {
    match &app.calc_memorial_state {
        CalcMemorialState::Idle => String::new(),
        CalcMemorialState::Generating => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Gerando memorial…</p>"
                .to_string()
        }
        CalcMemorialState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        CalcMemorialState::Error(msg) => feedback(Some(msg), None),
        CalcMemorialState::Ready(resp) => {
            let short_hash = resp.short_sha256();
            let hash_title = if short_hash.is_empty() {
                String::new()
            } else {
                format!("SHA-256 {short_hash}")
            };
            let totals = resp.totals();
            let totals_html = if totals.is_empty() {
                String::new()
            } else {
                let rows: String = totals
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "<tr><td>{}</td><td class=\"num tabular\">{}</td></tr>",
                            escape_html(k),
                            escape_html(v)
                        )
                    })
                    .collect();
                format!("<table class=\"data-table is-compact\"><tbody>{rows}</tbody></table>")
            };
            let warnings = resp.warnings();
            let warnings_html = if warnings.is_empty() {
                String::new()
            } else {
                let items: String = warnings
                    .iter()
                    .map(|w| format!("<li>{}</li>", escape_html(w)))
                    .collect();
                format!(
                    "<div class=\"banner is-warning\" role=\"status\">\
                     <ul class=\"diagnose-list\">{items}</ul></div>"
                )
            };
            // O conteúdo `resp.html` nunca é injetado no DOM: fica em memória apenas para download.
            format!(
                "<section id=\"calc-memorial-result\" class=\"diagnose-result memorial-summary\" \
                 role=\"status\" aria-labelledby=\"calc-memorial-result-title\">\
                 <h3 id=\"calc-memorial-result-title\">Memorial</h3>\
                 <p>{filename}</p>{totals_html}{warnings_html}\
                 <div class=\"button-row\">\
                   <button type=\"button\" id=\"calc-memorial-download\" \
                     class=\"button button-secondary\" data-action=\"calc-memorial-download\"{hash}>\
                     Baixar memorial</button>\
                   <button type=\"button\" id=\"calc-memorial-clear\" \
                     class=\"button button-ghost\" data-action=\"calc-memorial-clear\">\
                     Remover memorial</button>\
                 </div></section>",
                filename = escape_html(&resp.safe_filename()),
                hash = title_attr(&hash_title),
            )
        }
    }
}

fn integrations_tabs_bar(app: &App) -> String {
    let tab_btn = |tab: IntegrationsTab, label: &str| {
        let active = app.integrations_tab == tab;
        format!(
            "<button type=\"button\" id=\"integrations-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"open-integrations-tab\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = tab.key(),
            cls = if active { " is-active" } else { "" },
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de integrações\">{a}{b}</div></div>",
        a = tab_btn(IntegrationsTab::Sources, "Fontes"),
        b = tab_btn(IntegrationsTab::Jobs, "Coletas"),
    )
}

fn judicial_jobs_panel(app: &App) -> String {
    if !app.is_authenticated() {
        return format!(
            "<section id=\"judicial-jobs-panel\" class=\"card\" \
             aria-labelledby=\"judicial-jobs-title\">\
             <h2 id=\"judicial-jobs-title\">Coletas</h2>{}</section>",
            sign_in_prompt("Entre para ver as coletas.")
        );
    }
    let disabled = if app.judicial_job_busy {
        " disabled"
    } else {
        ""
    };
    let create_busy_attr = beta_busy_attr(app, app.judicial_job_busy);
    let list_html = remote_list(&app.judicial_jobs, 4, "Nenhuma coleta.", |jobs| {
        let rows: String = jobs
            .iter()
            .map(|job| {
                let status = escape_html(&job.status_label());
                let status_html = match job.status.trim().to_ascii_lowercase().as_str() {
                    "failed" | "failed_permanent" | "error" | "falhou" => {
                        format!("<span class=\"badge is-danger\">{status}</span>")
                    }
                    "retry" | "retrying" => {
                        format!("<span class=\"badge is-warning\">{status}</span>")
                    }
                    _ => status,
                };
                let running_this = app.judicial_job_running_id.as_deref() == Some(job.id.as_str());
                let run_disabled = if running_this || job.is_running() {
                    " disabled"
                } else {
                    ""
                };
                let run_busy_attr = beta_busy_attr(app, running_this);
                format!(
                    "<tr>{}{}{}{}{}{}</tr>",
                    cell("Portal", portal_label(&job.portal.to_ascii_lowercase())),
                    cell("Modo", &escape_html(job.mode_label())),
                    cell("Situação", &status_html),
                    cell("Tentativas", &escape_html(&job.attempts_label())),
                    cell("Erro", &escape_html(&job.last_error)),
                    cell(
                        "",
                        &format!(
                            "<button type=\"button\" id=\"job-run-{id}\" \
                             class=\"button button-secondary button-small\" \
                             data-action=\"judicial-job-run\" data-id=\"{id}\"{run_disabled}{run_busy_attr}>{label}</button>",
                            id = escape_html(&job.id),
                            label = if running_this { "Iniciando…" } else { "Coletar agora" },
                        )
                    ),
                )
            })
            .collect();
        table(
            "Coletas",
            &["Portal", "Modo", "Situação", "Tentativas", "Erro", ""],
            &rows,
        )
    });
    format!(
        "<section id=\"judicial-jobs-panel\" class=\"card\" aria-labelledby=\"judicial-jobs-title\">\
         <div class=\"card-head\"><h2 id=\"judicial-jobs-title\">Coletas</h2>\
         <button type=\"button\" id=\"judicial-jobs-refresh\" class=\"button button-secondary\" \
         data-action=\"judicial-jobs-refresh\">{refresh_icon} Atualizar</button></div>\
         {messages}\
         <form class=\"auth-form\" data-form=\"judicial-job-create\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"job-portal\">Portal</label>\
             <select id=\"job-portal\" name=\"portal\" data-change=\"job-portal\">\
             {portal_options}</select></div>\
           <div class=\"field\"><label for=\"job-oab-number\">Número da OAB</label>\
             <input id=\"job-oab-number\" name=\"oab-number\" type=\"text\" \
             data-input=\"job-oab-number\" value=\"{oab}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"job-oab-uf\">UF da OAB</label>\
             <input id=\"job-oab-uf\" name=\"oab-uf\" type=\"text\" maxlength=\"2\" \
             data-input=\"job-oab-uf\" value=\"{uf}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"job-cnj\">Número do processo</label>\
             <input id=\"job-cnj\" name=\"cnj\" type=\"text\" \
             data-input=\"job-cnj\" value=\"{cnj}\" autocomplete=\"off\"></div>\
         </div>\
         <label class=\"field-check\" title=\"Não consulta o portal.\">\
         <input type=\"checkbox\" id=\"job-dry-run\" \
         name=\"dry-run\" data-input=\"job-dry-run\"{dry_checked}> Simular\
         <span class=\"sr-only\">. Não consulta o portal.</span></label>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"job-create-submit\" class=\"button button-primary\" \
           data-action=\"job-create-submit\"{disabled}{create_busy_attr}>Agendar coleta</button>\
         </div></form>{list_html}</section>",
        refresh_icon = icon("refresh"),
        messages = feedback(
            app.judicial_job_error.as_deref(),
            app.judicial_job_notice.as_deref()
        ),
        portal_options = portal_options(DIAGNOSE_PORTALS, &app.judicial_job_draft.portal),
        oab = escape_html(&app.judicial_job_draft.oab_number),
        uf = escape_html(&app.judicial_job_draft.oab_uf),
        cnj = escape_html(&app.judicial_job_draft.cnj),
        dry_checked = if app.judicial_job_draft.dry_run {
            " checked"
        } else {
            ""
        },
    )
}

fn system_updates_card(app: &App) -> String {
    if !app.is_admin() {
        return String::new();
    }
    let server_in_progress = matches!(
        &app.system_updates,
        SystemUpdateLoadState::Loaded(st) if st.update_in_progress
    );
    let busy = app.system_updates_busy || server_in_progress;
    let disabled = if busy { " disabled" } else { "" };
    let mut body = feedback(None, app.system_updates_notice.as_deref());
    let push_error = |body: &mut String, id: &str, title: &str, detail: &str| {
        let _ = write!(
            body,
            "<div class=\"banner is-error\" role=\"alert\"><div><span>{title}</span>{}</div></div>",
            error_details(id, detail)
        );
    };
    if let Some(err) = &app.system_updates_error {
        push_error(
            &mut body,
            "updates-error-details",
            "Não foi possível concluir a atualização.",
            err,
        );
    }

    match &app.system_updates {
        SystemUpdateLoadState::NotLoaded | SystemUpdateLoadState::Loading => {
            body.push_str(&list_skeleton(2));
        }
        SystemUpdateLoadState::Failed(detail) => {
            push_error(
                &mut body,
                "updates-load-error-details",
                "Não foi possível verificar as atualizações.",
                detail,
            );
            let _ = write!(
                body,
                "<div class=\"button-row\">\
                 <button type=\"button\" id=\"updates-refresh\" class=\"button button-secondary\" \
                 data-action=\"system-updates-refresh\"{disabled}>Tentar novamente</button></div>",
            );
        }
        SystemUpdateLoadState::Loaded(status) => {
            let new_version = match &status.available_version {
                Some(version) if !status.restart_required => format!(
                    " <span class=\"badge is-info\">Nova versão {}</span>",
                    escape_html(version)
                ),
                _ => String::new(),
            };
            if !status.current_version.is_empty() || !new_version.is_empty() {
                let current = if status.current_version.is_empty() {
                    String::new()
                } else {
                    format!("Versão {}", escape_html(&status.current_version))
                };
                let _ = write!(
                    body,
                    "<p class=\"updates-summary\"><span{plat}>{current}</span>{new_version}</p>",
                    plat = title_attr(&status.platform_label()),
                );
            }
            if status.restart_required {
                body.push_str(
                    "<p class=\"banner is-warning\" role=\"status\">\
                     Reinicie o aplicativo para usar a nova versão.</p>",
                );
            }
            if let Some(notes) = status
                .release_notes
                .as_deref()
                .filter(|s| !s.trim().is_empty() && status.available_version.is_some())
            {
                let _ = write!(body, "<p class=\"muted\">{}</p>", escape_html(notes));
            }
            if let Some(last_err) = &status.last_error {
                if app.system_updates_error.is_none() {
                    push_error(
                        &mut body,
                        "updates-last-error-details",
                        "A última tentativa de atualização encontrou um problema.",
                        last_err,
                    );
                }
            }

            if !status.feed_configured {
                body.push_str(
                    "<p id=\"updates-feed-missing\" class=\"banner is-warning\" role=\"status\">\
                     Esta instalação não tem um endereço de atualizações. \
                     Reinstale pelo instalador oficial para verificar atualizações.</p>",
                );
            }
            if !status.keys_configured {
                body.push_str(
                    "<p id=\"updates-keys-missing\" class=\"banner is-warning\" role=\"status\">\
                     Faltam as chaves de verificação das atualizações. \
                     Reinstale pelo instalador oficial.</p>",
                );
            }

            if !status.managed_install {
                let _ = write!(
                    body,
                    "<p>Atualize pelo instalador oficial.</p>\
                     <div class=\"button-row\">\
                     <button type=\"button\" id=\"updates-refresh\" class=\"button button-secondary\" \
                     data-action=\"system-updates-refresh\"{disabled}>Verificar atualizações</button></div>",
                );
            } else {
                let auto_checked = if app.update_draft_auto {
                    " checked"
                } else {
                    ""
                };
                let selected = |active: bool| if active { " selected" } else { "" };
                let interval = app.update_draft_interval;
                let custom_opt = if matches!(interval, 360 | 1440 | 10080) {
                    String::new()
                } else {
                    format!(
                        "<option value=\"{interval}\" selected>A cada {interval} minutos</option>"
                    )
                };
                let beta = app.update_draft_channel == "beta";
                let check_disabled = if busy || !status.feed_configured || !status.keys_configured {
                    " disabled"
                } else {
                    ""
                };
                let _ = write!(
                    body,
                    "<div class=\"updates-settings-grid\">\
                     <label class=\"field-check\">\
                     <input type=\"checkbox\" id=\"update-auto-enabled\" \
                     data-input=\"update-auto-enabled\"{auto_checked}{disabled}> \
                     Atualizar automaticamente</label>\
                     <label class=\"field\"><span>Frequência</span>\
                     <select id=\"update-interval\" data-change=\"update-interval\"{disabled}>\
                     <option value=\"360\"{sel_360}>A cada 6 horas</option>\
                     <option value=\"1440\"{sel_1440}>Diariamente</option>\
                     <option value=\"10080\"{sel_10080}>Semanalmente</option>\
                     {custom_opt}</select></label>\
                     <label class=\"field\"><span>Canal</span>\
                     <select id=\"update-channel\" data-change=\"update-channel\"{disabled}>\
                     <option value=\"stable\"{sel_stable}>Estável</option>\
                     <option value=\"beta\"{sel_beta}>Beta</option>\
                     </select></label></div>\
                     <div class=\"button-row\">",
                    sel_360 = selected(interval == 360),
                    sel_1440 = selected(interval == 1440),
                    sel_10080 = selected(interval == 10080),
                    sel_stable = selected(!beta),
                    sel_beta = selected(beta),
                );
                if let Some(avail) = &status.available_version {
                    let _ = write!(
                        body,
                        "<button type=\"button\" id=\"updates-apply\" class=\"button button-primary\" \
                         data-action=\"system-updates-apply\"{disabled}>Atualizar para v{}</button>",
                        escape_html(avail)
                    );
                }
                let _ = write!(
                    body,
                    "<button type=\"button\" id=\"updates-check\" class=\"button button-secondary\" \
                     data-action=\"system-updates-check\"{check_disabled}>Verificar atualizações</button>\
                     <button type=\"button\" id=\"updates-save-settings\" class=\"button button-secondary\" \
                     data-action=\"system-updates-save-settings\"{disabled}>Salvar preferências</button>",
                );
                if let Some(prev) = &status.previous_version {
                    let _ = write!(
                        body,
                        "<button type=\"button\" id=\"updates-rollback\" class=\"button button-ghost\" \
                         data-action=\"system-updates-rollback\"{disabled}>Voltar para v{}</button>",
                        escape_html(prev)
                    );
                }
                body.push_str("</div>");
            }
        }
    }

    format!(
        "<section class=\"card updates-card\" aria-labelledby=\"updates-title\">\
         <h2 id=\"updates-title\">Atualizações do aplicativo</h2>{body}</section>"
    )
}

fn integrations(app: &App) -> String {
    let mut html = page_head("Integrações e fontes");
    html.push_str(&unreadable_notice(app));
    html.push_str(&integrations_tabs_bar(app));
    if app.integrations_tab == IntegrationsTab::Jobs {
        html.push_str(&judicial_jobs_panel(app));
        return html;
    }
    let api_status = match &app.load {
        LoadState::CheckingApi => "Verificando conexão…",
        LoadState::DemoReady => "Sem conexão",
        LoadState::ApiReady
            if app
                .api
                .state
                .as_ref()
                .is_some_and(|summary| summary.is_new_install()) =>
        {
            "Conectado, instalação nova"
        }
        LoadState::ApiReady | LoadState::Conflict(_) => "Conectado",
        LoadState::Error(_) => "Falha ao carregar os dados",
        LoadState::Unauthorized(_) => "Entre para continuar",
        LoadState::Throttled(_) => "Muitas tentativas",
    };
    html.push_str(&format!(
        "<section class=\"card api-card\"><h2>Conexão com o escritório</h2>\
         <p id=\"api-status\">{api_status}</p>\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"refresh-api\" class=\"button button-secondary\" data-action=\"refresh-api\">\
         {icon} Verificar conexão</button></div></section>",
        icon = icon("refresh"),
    ));
    html.push_str(&system_updates_card(app));
    if app.source == DataSource::Api && app.data.sources.is_empty() {
        html.push_str(&empty_state("Nenhuma fonte."));
        return html;
    }
    html.push_str("<ul class=\"source-grid\">");
    for source in &app.data.sources {
        if source.id == "src-api" {
            continue;
        }
        let source_icon = match source.id.as_str() {
            "src-djen" | "djen-cnj" => "source-mailbox",
            "src-datajud" | "datajud-cnj" => "source-database",
            _ => "integrations",
        };
        let badge = if source.is_unavailable() {
            "<span class=\"badge is-warning\">Indisponível</span>"
        } else {
            ""
        };
        let detail = if source.detail.trim().is_empty() {
            String::new()
        } else {
            format!("<p class=\"muted\">{}</p>", escape_html(&source.detail))
        };
        html.push_str(&format!(
            "<li class=\"card source-card\">{icon}<div><h2>{name}</h2>\
             <p class=\"muted\">{kind}</p>{badge}{detail}</div></li>",
            icon = icon(source_icon),
            name = escape_html(&source.name),
            kind = escape_html(&source.kind),
        ));
    }
    html.push_str("</ul>");
    html
}

// ---------------------------------------------------------------------------
// Acesso (login, setup, TOTP, recuperação)
// ---------------------------------------------------------------------------

fn field_text(
    id: &str,
    label: &str,
    input_type: &str,
    value: &str,
    autocomplete: &str,
    example: &str,
    rule: &str,
) -> String {
    let placeholder = if example.is_empty() {
        String::new()
    } else {
        format!(" placeholder=\"{}\"", escape_html(example))
    };
    format!(
        "<div class=\"field\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{name}\" type=\"{input_type}\" data-input=\"{id}\" \
         value=\"{value}\" autocomplete=\"{autocomplete}\" autocapitalize=\"off\" \
         spellcheck=\"false\"{placeholder}{rule}></div>",
        label = escape_html(label),
        name = escape_html(id.trim_start_matches("auth-")),
        value = escape_html(value),
        rule = title_attr(rule),
    )
}

fn field_secret(id: &str, label: &str, input_type: &str, autocomplete: &str, rule: &str) -> String {
    format!(
        "<div class=\"field\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{name}\" type=\"{input_type}\" data-input=\"{id}\" \
         value=\"\" autocomplete=\"{autocomplete}\" spellcheck=\"false\"{rule}></div>",
        label = escape_html(label),
        name = escape_html(id.trim_start_matches("auth-")),
        rule = title_attr(rule),
    )
}

fn auth_mode_tabs(app: &App) -> String {
    let tab = |mode: AuthMode, active: bool| {
        format!(
            "<button type=\"button\" id=\"auth-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"auth-mode\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = mode.key(),
            cls = if active { " is-active" } else { "" },
            label = escape_html(mode.label()),
        )
    };
    let setup = matches!(app.auth_mode, AuthMode::Setup | AuthMode::SetupVerify);
    let invite = app.auth_mode == AuthMode::InviteAccept;
    let mut buttons = tab(AuthMode::Login, !setup && !invite);
    buttons.push_str(&tab(AuthMode::InviteAccept, invite));
    if app.auth_configured != Some(true) {
        buttons.push_str(&tab(AuthMode::Setup, setup));
    }
    format!(
        "<div id=\"authTabs\" class=\"segmented auth-tabs\" role=\"group\" aria-label=\"Modos de acesso\">\
         {buttons}</div>"
    )
}

fn auth_links(app: &App) -> String {
    let link = |value: &str, label: &str| {
        format!(
            "<button type=\"button\" class=\"button button-ghost\" data-action=\"auth-mode\" \
             data-value=\"{value}\">{label}</button>",
        )
    };
    let links = match app.auth_mode {
        AuthMode::Login | AuthMode::InviteAccept => String::new(),
        AuthMode::Totp | AuthMode::Reset => link("login", "Voltar"),
        AuthMode::Setup if !app.api.connected() => {
            "<button type=\"button\" class=\"button button-ghost\" data-action=\"setup-preview\">\
             Pré-visualizar verificação em duas etapas</button>"
                .to_string()
        }
        AuthMode::Setup => String::new(),
        AuthMode::SetupVerify => {
            "<button type=\"button\" class=\"button button-ghost\" data-action=\"setup-restart\">\
             Recomeçar cadastro</button>"
                .to_string()
        }
        AuthMode::Forgot => format!(
            "{}{}",
            link("login", "Voltar"),
            link("reset", "Já tenho um código")
        ),
    };
    if links.is_empty() {
        return links;
    }
    format!("<div class=\"button-row auth-links\">{links}</div>")
}

/// Regras de campo repetidas nos formulários de acesso.
const USERNAME_RULE: &str = "3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado.";
const PASSWORD_RULE: &str = "10 a 128 caracteres, com ao menos três grupos de caracteres.";

fn auth_form(app: &App) -> String {
    let mode = app.auth_mode;
    let form = &app.auth_form;
    let mut fields = String::new();
    let mut extra = String::new();
    let password_pair = || {
        format!(
            "{}{}",
            field_secret(
                "auth-password",
                "Senha",
                "password",
                "new-password",
                PASSWORD_RULE
            ),
            field_secret(
                "auth-confirm-password",
                "Confirmar senha",
                "password",
                "new-password",
                ""
            ),
        )
    };
    match mode {
        AuthMode::Login | AuthMode::Totp => {
            fields.push_str(&field_text(
                "auth-username",
                "Usuário",
                "text",
                &form.username,
                "username",
                "",
                "",
            ));
            fields.push_str(&field_secret(
                "auth-password",
                "Senha",
                "password",
                "current-password",
                "",
            ));
            if mode == AuthMode::Totp || app.auth_mfa_required {
                fields.push_str(&field_secret(
                    "auth-totp",
                    "Código do autenticador",
                    "text",
                    "one-time-code",
                    "6 dígitos.",
                ));
            }
            extra.push_str(&format!(
                "<div class=\"auth-options\"><label class=\"field-check\" \
                 title=\"A senha continua obrigatória. Sair encerra a confiança.\">\
                 <input type=\"checkbox\" id=\"auth-trust-browser\" name=\"trust-browser\" \
                 data-input=\"auth-trust-browser\"{checked}> Confiar neste navegador por 30 dias\
                 <span class=\"sr-only\">. A senha continua obrigatória. Sair encerra a confiança.\
                 </span></label>{forgot}</div>",
                checked = if form.trust_browser { " checked" } else { "" },
                forgot = if mode == AuthMode::Login {
                    "<button type=\"button\" id=\"auth-forgot\" class=\"button button-ghost\" \
                     data-action=\"auth-mode\" data-value=\"forgot\">Esqueci a senha</button>"
                } else {
                    ""
                },
            ));
        }
        AuthMode::Setup => {
            fields.push_str(&field_text(
                "auth-display-name",
                "Nome completo do responsável",
                "text",
                &form.display_name,
                "name",
                "",
                "",
            ));
            fields.push_str(&field_text(
                "auth-username",
                "Usuário",
                "text",
                &form.username,
                "username",
                "maria.silva",
                USERNAME_RULE,
            ));
            fields.push_str(&field_text(
                "auth-email",
                "E-mail",
                "email",
                &form.email,
                "email",
                "",
                "",
            ));
            fields.push_str(&field_text(
                "auth-oab",
                "Número da OAB",
                "text",
                &form.oab,
                "off",
                "123456",
                "Opcional. Informe a UF junto.",
            ));
            fields.push_str(&field_text(
                "auth-oab-uf",
                "UF da OAB",
                "text",
                &form.oab_uf,
                "off",
                "RS",
                "",
            ));
            fields.push_str(&password_pair());
            fields.push_str(&field_secret(
                "auth-bootstrap-token",
                "Código de instalação",
                "password",
                "off",
                "Definido em SETUP_BOOTSTRAP_TOKEN no servidor.",
            ));
            extra.push_str(&format!(
                "<label class=\"field-check\" title=\"Exige número e UF da OAB.\">\
                 <input type=\"checkbox\" id=\"auth-enable-monitoring\" \
                 data-input=\"auth-enable-monitoring\"{checked}> \
                 Monitorar publicações automaticamente</label>",
                checked = if form.enable_monitoring {
                    " checked"
                } else {
                    ""
                },
            ));
        }
        AuthMode::SetupVerify => {
            fields.push_str(&field_secret(
                "auth-setup-code",
                "Código do autenticador",
                "text",
                "one-time-code",
                "6 dígitos.",
            ));
        }
        AuthMode::Forgot => {
            fields.push_str(&field_text(
                "auth-identifier",
                "Usuário ou e-mail",
                "text",
                &form.identifier,
                "username",
                "",
                "",
            ));
        }
        AuthMode::Reset => {
            fields.push_str(&field_secret(
                "auth-reset-token",
                "Código de redefinição",
                "text",
                "off",
                "Recebido por e-mail.",
            ));
            fields.push_str(&field_secret(
                "auth-new-password",
                "Nova senha",
                "password",
                "new-password",
                PASSWORD_RULE,
            ));
        }
        AuthMode::InviteAccept => {
            fields.push_str(&field_secret(
                "auth-invite-token",
                "Código de convite",
                "password",
                "off",
                "Recebido do administrador.",
            ));
            fields.push_str(&field_text(
                "auth-display-name",
                "Nome completo",
                "text",
                &form.display_name,
                "name",
                "",
                "",
            ));
            fields.push_str(&field_text(
                "auth-username",
                "Usuário",
                "text",
                &form.username,
                "username",
                "maria.silva",
                USERNAME_RULE,
            ));
            fields.push_str(&field_text(
                "auth-email",
                "E-mail",
                "email",
                &form.email,
                "email",
                "",
                "Opcional. Deve ser o e-mail do convite.",
            ));
            fields.push_str(&password_pair());
        }
    }
    let submit_label = match mode {
        AuthMode::Login => "Entrar",
        AuthMode::Setup => "Criar primeiro acesso",
        AuthMode::SetupVerify | AuthMode::Totp => "Confirmar código",
        AuthMode::Forgot => "Solicitar redefinição",
        AuthMode::Reset => "Definir senha",
        AuthMode::InviteAccept => "Aceitar convite",
    };
    let secondary_action = if mode == AuthMode::SetupVerify {
        "<button type=\"button\" id=\"setup-skip-mfa\" class=\"button button-secondary\" \
         data-action=\"setup-skip-mfa\">Continuar sem verificação em duas etapas</button>"
    } else {
        ""
    };
    let busy_attr = beta_busy_attr(app, app.auth_busy);
    format!(
        "<form class=\"auth-form\" data-form=\"auth\" data-mode=\"{mode}\" novalidate>\
         <div class=\"form-grid is-2col\">{fields}</div>{extra}\
         <div class=\"button-row\"><button type=\"submit\" class=\"button button-primary\" \
         data-action=\"auth-submit\"{busy_attr}>{submit_label}</button>{secondary_action}\
         {busy}</div></form>",
        mode = mode.key(),
        busy = if app.auth_busy {
            "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Enviando…</span>"
        } else {
            ""
        },
    )
}

/// QR, chave manual e validade de uma ativação de autenticador.
fn authenticator_enrollment(
    prefix: &str,
    manual_secret: &str,
    otpauth_url: &str,
    qr_data_url: Option<&str>,
    expires: Option<String>,
) -> String {
    let otpauth = otpauth_url.trim();
    let svg = if otpauth.is_empty() {
        None
    } else {
        render_qr_svg(otpauth).ok()
    };
    let image = match svg {
        Some(svg) => Some(format!(
            "<div class=\"credential-qr setup-qr-box\" id=\"{prefix}-qr-svg-wrap\">{svg}</div>"
        )),
        None => qr_data_url
            .and_then(crate::api::sanitize_qr_data_url)
            .map(|src| {
                format!(
                    "<div class=\"credential-qr setup-qr-box\"><img src=\"{}\" \
                     alt=\"QR Code do autenticador\" width=\"220\" height=\"220\"></div>",
                    escape_html(&src)
                )
            }),
    };
    let has_image = image.is_some();
    let mut html = match image {
        Some(image) => format!("<p>Leia o QR Code no aplicativo autenticador.</p>{image}"),
        None => String::new(),
    };
    let mut manual = String::new();
    if !manual_secret.trim().is_empty() {
        manual.push_str(&format!(
            "<p>Código manual</p><code class=\"secret-once\" id=\"{prefix}-manual-secret\">{}</code>",
            escape_html(manual_secret)
        ));
    }
    if !otpauth.is_empty() {
        manual.push_str(&format!(
            "<p>Endereço para o autenticador</p>\
             <code class=\"secret-once\" id=\"{prefix}-otpauth-url\">{}</code>",
            escape_html(otpauth)
        ));
    }
    if !manual.is_empty() {
        html.push_str(&format!(
            "<details id=\"{prefix}-manual-details\" class=\"setup-manual-details\"{open}>\
             <summary>Não consigo ler o QR Code</summary>\
             <div class=\"setup-manual-body\">{manual}</div></details>",
            open = if has_image { "" } else { " open" },
        ));
    }
    if let Some(label) = expires {
        html.push_str(&format!("<p class=\"muted\">{}</p>", escape_html(&label)));
    }
    html
}

fn setup_challenge_panel(app: &App) -> String {
    if app.auth_mode != AuthMode::SetupVerify {
        return String::new();
    }
    let Some(challenge) = &app.setup_challenge else {
        return String::new();
    };
    let preview = if challenge.demo_preview {
        "<p class=\"banner is-warning\" role=\"status\"><span><strong>Pré-visualização.</strong> \
         Nada é enviado ao servidor.</span></p>"
    } else {
        ""
    };
    format!(
        "<div class=\"auth-challenge\">\
         <h3 id=\"setup-challenge-title\">Ative a verificação em duas etapas</h3>\
         {preview}{enrollment}</div>",
        enrollment = authenticator_enrollment(
            "setup",
            &challenge.manual_secret,
            &challenge.otpauth_url,
            challenge.qr_data_url.as_deref(),
            challenge.expires_label(),
        ),
    )
}

fn recovery_codes_panel(app: &App) -> String {
    if app.recovery_codes.is_empty() {
        return String::new();
    }
    let codes: Vec<String> = app
        .recovery_codes
        .iter()
        .map(|code| escape_html(code))
        .collect();
    format!(
        "<section class=\"card auth-recovery\" role=\"status\">\
         <h2>Códigos de recuperação</h2>\
         <p>Guarde estes códigos. Eles aparecem uma única vez.</p>\
         <pre class=\"recovery-codes\">{codes}</pre>\
         <button type=\"button\" class=\"button button-secondary\" data-action=\"dismiss-recovery\">\
         Já guardei</button></section>",
        codes = codes.join("\n"),
    )
}

fn session_card(app: &App) -> String {
    let Some(user) = &app.auth_user else {
        return String::new();
    };
    let mut facts = String::new();
    push_fact(&mut facts, "Nome", &user.label());
    push_fact(&mut facts, "Usuário", &user.username);
    push_fact(&mut facts, "Papel", &user.role_label());
    push_fact(&mut facts, "E-mail", &user.email);
    if let Some(oab) = user.oab_label() {
        push_fact(&mut facts, "OAB", &oab);
    }
    if let Some(ws) = app.active_workspace() {
        let _ = write!(
            facts,
            "<div class=\"fact\"><dt>Escritório</dt><dd id=\"active-workspace-value\">{}</dd></div>",
            escape_html(&ws.label())
        );
    }
    let revoke_button = if app.auth_trusted_device {
        let (disabled, label) = if app.auth_revoke_busy {
            (" disabled", "Revogando…")
        } else {
            ("", "Deixar de confiar neste navegador")
        };
        let busy_attr = beta_busy_attr(app, app.auth_revoke_busy);
        format!(
            "<button type=\"button\" id=\"revoke-trusted-device\" class=\"button button-secondary\" \
             data-action=\"revoke-trusted-device\"{disabled}{busy_attr}>{label}</button>"
        )
    } else {
        String::new()
    };
    format!(
        "<section class=\"card session-card\" aria-labelledby=\"session-title\">\
         <h2 id=\"session-title\">Sua conta</h2>\
         <dl class=\"facts is-inline\">{facts}</dl>\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"logout-session\" class=\"button button-secondary\" \
         data-action=\"logout\">Sair</button>{revoke_button}</div></section>",
    )
}

/// Dispositivos confiáveis da conta autenticada.
fn trusted_devices_card(app: &App) -> String {
    if !app.is_authenticated() {
        return String::new();
    }
    let disabled = if app.trusted_devices_busy {
        " disabled"
    } else {
        ""
    };
    let list = remote_list(
        &app.trusted_devices,
        2,
        "Nenhum dispositivo confiável.",
        |items| {
            let rows: String = items
                .iter()
                .map(|item| {
                    let current = if item.is_current {
                        " <span class=\"badge is-info\">Este navegador</span>"
                    } else {
                        ""
                    };
                    let last_used = item
                        .last_used_at_ms
                        .map(format_datetime_local)
                        .unwrap_or_default();
                    let label = escape_html(&item.label);
                    format!(
                        "<tr>{}{}{}{}</tr>",
                        cell("Navegador", &format!("{label}{current}")),
                        cell("Último uso", &escape_html(&last_used)),
                        cell(
                            "Expira em",
                            &escape_html(&format_datetime_local(item.expires_at_ms))
                        ),
                        cell(
                            "",
                            &format!(
                                "<button type=\"button\" class=\"button button-ghost button-small\" \
                                 data-action=\"trusted-devices-revoke\" data-value=\"{id}\" \
                                 aria-label=\"Revogar {label}\"{disabled}>Revogar</button>",
                                id = escape_html(&item.id),
                            )
                        ),
                    )
                })
                .collect();
            table(
                "Dispositivos confiáveis",
                &["Navegador", "Último uso", "Expira em", ""],
                &rows,
            )
        },
    );
    let count = app.trusted_devices.items().len();
    let limit = if count >= 5 {
        "<p class=\"banner is-warning\" role=\"status\">Limite de 5 atingido. O próximo \
         substitui o mais antigo.</p>"
    } else {
        ""
    };
    let revoke_all = if count == 0 {
        String::new()
    } else {
        format!(
            "<div class=\"button-row\"><button type=\"button\" id=\"trusted-devices-revoke-all\" \
             class=\"button button-secondary\" \
             data-action=\"trusted-devices-revoke-all\"{disabled}>Revogar todos</button></div>"
        )
    };
    format!(
        "<section class=\"card\" id=\"trusted-devices\" aria-labelledby=\"trusted-devices-title\">\
         <div class=\"card-head\"><h2 id=\"trusted-devices-title\">Dispositivos confiáveis</h2>\
         <button type=\"button\" id=\"trusted-devices-refresh\" class=\"button button-secondary\" \
         data-action=\"trusted-devices-refresh\"{disabled}>{refresh_icon} Atualizar</button></div>\
         {messages}{limit}{list}{revoke_all}</section>",
        refresh_icon = icon("refresh"),
        messages = feedback(
            app.trusted_devices_error.as_deref(),
            app.trusted_devices_notice.as_deref()
        ),
    )
}

fn step_up_modal(app: &App) -> String {
    if !app.step_up_modal_open {
        return String::new();
    }
    let disabled = if app.step_up_busy { " disabled" } else { "" };
    let busy_attr = beta_busy_attr(app, app.step_up_busy);
    let prompt = app
        .step_up_modal_prompt
        .as_deref()
        .map(|text| format!("<p>{}</p>", escape_html(text)))
        .unwrap_or_default();
    format!(
        "<div class=\"modal-backdrop\" role=\"presentation\">\
         <section id=\"step-up-modal\" class=\"modal-dialog\" role=\"dialog\" \
         aria-modal=\"true\" aria-labelledby=\"step-up-modal-title\">\
         <h2 id=\"step-up-modal-title\">Confirme sua identidade</h2>{prompt}{error}\
         <form class=\"auth-form\" data-form=\"step-up\" novalidate>\
         <input type=\"hidden\" id=\"step-up-scope\" name=\"scope\" value=\"{scope}\">\
         <div class=\"form-grid is-1col\">\
           <div class=\"field\"><label for=\"step-up-password\">Senha</label>\
             <input id=\"step-up-password\" name=\"password\" type=\"password\" value=\"\" \
             autocomplete=\"current-password\"></div>\
           <div class=\"field\"><label for=\"step-up-code\">Código do autenticador</label>\
             <input id=\"step-up-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
             value=\"\" autocomplete=\"one-time-code\" \
             title=\"Obrigatório com a verificação em duas etapas ativa.\"></div>\
         </div>\
         <details id=\"step-up-recovery-details\"><summary>Usar código de recuperação</summary>\
           <div class=\"field\"><label for=\"step-up-recovery\">Código de recuperação</label>\
             <input id=\"step-up-recovery\" name=\"recovery-code\" type=\"text\" value=\"\" \
             autocomplete=\"off\"></div></details>\
         <div class=\"button-row modal-actions\">\
           <button type=\"button\" id=\"step-up-cancel\" class=\"button button-ghost\" \
           data-action=\"close-step-up\">Cancelar</button>\
           <button type=\"submit\" id=\"step-up-submit\" class=\"button button-primary\" \
           data-action=\"step-up-submit\"{disabled}{busy_attr}>Confirmar identidade</button>\
         </div></form></section></div>",
        error = feedback(app.step_up_error.as_deref(), None),
        scope = escape_html(&app.step_up_modal_scope),
    )
}

fn mfa_management_card(app: &App) -> String {
    let disabled = if app.mfa_busy { " disabled" } else { "" };
    let enabled = app.auth_user.as_ref().and_then(|user| user.mfa_enabled);
    let badge = if enabled == Some(false) {
        " <span class=\"badge is-warning\">Desativada</span>"
    } else {
        ""
    };
    let challenge_panel = match &app.mfa_enroll_challenge {
        Some(challenge) => format!(
            "<div class=\"auth-challenge\">{enrollment}\
             <form class=\"auth-form\" data-form=\"mfa-verify\" novalidate>\
             <div class=\"form-grid is-2col\">\
               <div class=\"field\"><label for=\"mfa-verify-code\">Código do autenticador</label>\
                 <input id=\"mfa-verify-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
                 value=\"\" autocomplete=\"one-time-code\"></div>\
             </div>\
             <div class=\"button-row\">\
               <button type=\"submit\" id=\"mfa-verify-submit\" class=\"button button-primary\" \
               data-action=\"mfa-verify-submit\"{disabled}>Confirmar código</button>\
               <button type=\"button\" class=\"button button-ghost\" \
               data-action=\"mfa-cancel-challenge\">Cancelar</button>\
             </div></form></div>",
            enrollment = authenticator_enrollment(
                "mfa",
                &challenge.manual_secret,
                &challenge.otpauth_url,
                challenge.qr_data_url.as_deref(),
                challenge.expires_label(),
            ),
        ),
        None => String::new(),
    };
    let mut actions = String::new();
    if enabled != Some(true) {
        let _ = write!(
            actions,
            "<button type=\"button\" id=\"mfa-enroll-start\" class=\"button button-secondary\" \
             data-action=\"mfa-enroll\"{disabled}>Ativar</button>"
        );
    }
    if enabled != Some(false) {
        let _ = write!(
            actions,
            "<button type=\"button\" id=\"mfa-rotate-codes\" class=\"button button-secondary\" \
             data-action=\"mfa-rotate-codes\"{disabled}>Gerar novos códigos</button>\
             <button type=\"button\" id=\"mfa-rotate-start\" class=\"button button-secondary\" \
             data-action=\"mfa-rotate-start\"{disabled}>Trocar autenticador</button>"
        );
    }
    let forms = if enabled == Some(false) {
        String::new()
    } else {
        format!(
            "<details id=\"mfa-disable-details\"><summary>Desativar</summary>\
             <form class=\"auth-form\" data-form=\"mfa-disable\" novalidate>\
             <div class=\"form-grid\">\
               <div class=\"field\"><label for=\"mfa-disable-password\">Senha</label>\
                 <input id=\"mfa-disable-password\" name=\"password\" type=\"password\" value=\"\" \
                 autocomplete=\"current-password\"></div>\
               <div class=\"field\"><label for=\"mfa-disable-code\">Código do autenticador</label>\
                 <input id=\"mfa-disable-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
                 value=\"\" autocomplete=\"one-time-code\"></div>\
               <div class=\"field\"><label for=\"mfa-disable-recovery\">Ou código de recuperação</label>\
                 <input id=\"mfa-disable-recovery\" name=\"recovery-code\" type=\"text\" value=\"\" \
                 autocomplete=\"off\"></div>\
             </div>\
             <div class=\"button-row\">\
               <button type=\"submit\" id=\"mfa-disable-submit\" class=\"button button-danger\" \
               data-action=\"mfa-disable-submit\"{disabled}>Desativar verificação</button>\
             </div></form></details>"
        )
    };
    format!(
        "<section class=\"card auth-card\" aria-labelledby=\"mfa-manage-title\">\
         <h2 id=\"mfa-manage-title\">Verificação em duas etapas{badge}</h2>\
         {messages}{step_up_notice}\
         <div class=\"button-row\">{actions}</div>{challenge_panel}{forms}</section>",
        messages = feedback(app.mfa_error.as_deref(), app.mfa_notice.as_deref()),
        step_up_notice = feedback(None, app.step_up_notice.as_deref()),
    )
}

fn password_change_card(app: &App) -> String {
    let disabled = if app.password_change_busy {
        " disabled"
    } else {
        ""
    };
    let busy_attr = beta_busy_attr(app, app.password_change_busy);
    // Um único botão preenchido por tela: durante a ativação do autenticador,
    // o principal é "Confirmar código".
    let tone = if app.mfa_enroll_challenge.is_some() {
        "button-secondary"
    } else {
        "button-primary"
    };
    format!(
        "<section class=\"card auth-card\" aria-labelledby=\"password-change-title\">\
         <h2 id=\"password-change-title\">Senha</h2>{messages}\
         <form class=\"auth-form\" data-form=\"password-change\" novalidate>\
         <div class=\"form-grid is-2col\">\
           <div class=\"field\"><label for=\"pwd-current\">Senha atual</label>\
             <input id=\"pwd-current\" name=\"current-password\" type=\"password\" value=\"\" \
             autocomplete=\"current-password\"></div>\
           <div class=\"field\"><label for=\"pwd-new\">Nova senha</label>\
             <input id=\"pwd-new\" name=\"new-password\" type=\"password\" value=\"\" \
             autocomplete=\"new-password\" title=\"{PASSWORD_RULE}\"></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"pwd-change-submit\" class=\"button {tone}\" \
           data-action=\"password-change-submit\"{disabled}{busy_attr}>Alterar senha</button>\
         </div></form></section>",
        messages = feedback(
            app.password_change_error.as_deref(),
            app.password_change_notice.as_deref()
        ),
    )
}

fn account_tabs_bar(app: &App) -> String {
    if !app.is_admin() {
        return String::new();
    }
    let tab_btn = |tab: AccountTab, label: &str| {
        let active = app.account_tab == tab;
        format!(
            "<button type=\"button\" id=\"account-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"open-account-tab\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = tab.key(),
            cls = if active { " is-active" } else { "" },
            label = escape_html(label),
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções da conta e administração\">{a}{b}{c}</div></div>",
        a = tab_btn(AccountTab::Account, "Conta"),
        b = tab_btn(AccountTab::Admin, "Administração"),
        c = tab_btn(AccountTab::Backups, "Backups"),
    )
}

fn access(app: &App) -> String {
    let mut html = page_head("Acesso");
    let messages = feedback(app.auth_error.as_deref(), app.auth_notice.as_deref());
    if app.auth_user.is_some() {
        html.push_str(&messages);
        html.push_str(&account_tabs_bar(app));
        match app.account_tab {
            AccountTab::Account => {
                html.push_str(&session_card(app));
                html.push_str(&recovery_codes_panel(app));
                html.push_str(&mfa_management_card(app));
                html.push_str(&trusted_devices_card(app));
                html.push_str(&password_change_card(app));
            }
            AccountTab::Admin => {
                html.push_str(&administration_sections(app));
            }
            AccountTab::Backups => {
                html.push_str(&backups_sections(app));
            }
        }
        return html;
    }
    // A aba selecionada já diz o nome da etapa; o título fica só para leitores de tela.
    let title_cls = match app.auth_mode {
        AuthMode::Totp | AuthMode::Forgot | AuthMode::Reset => "",
        _ => " class=\"sr-only\"",
    };
    html.push_str(&format!(
        "<section class=\"card auth-card\" aria-labelledby=\"auth-form-title\">\
         {tabs}<h2 id=\"auth-form-title\"{title_cls}>{title}</h2>\
         {messages}{challenge}{form}{links}{recovery}</section>",
        tabs = auth_mode_tabs(app),
        title = escape_html(app.auth_mode_label()),
        challenge = setup_challenge_panel(app),
        form = auth_form(app),
        links = auth_links(app),
        recovery = recovery_codes_panel(app),
    ));
    html
}

// ---------------------------------------------------------------------------
// Credenciais judiciais (administrativo)
// ---------------------------------------------------------------------------

fn credentials_tabs_bar(app: &App) -> String {
    let tab_btn = |tab: CredentialsTab, label: &str| {
        let active = app.credentials_tab == tab;
        format!(
            "<button type=\"button\" id=\"credentials-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"open-credentials-tab\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = tab.key(),
            cls = if active { " is-active" } else { "" },
            label = escape_html(label),
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de credenciais judiciais\">{a}{b}{c}{d}</div></div>",
        a = tab_btn(CredentialsTab::Vault, "Credenciais"),
        b = tab_btn(CredentialsTab::Create, "Cadastrar"),
        c = tab_btn(CredentialsTab::Diagnose, "Diagnóstico"),
        d = tab_btn(CredentialsTab::Audit, "Histórico"),
    )
}

/// Marcação de erro de um campo do cadastro de credencial.
struct FieldState {
    wrap_cls: &'static str,
    input_attrs: String,
    error_html: String,
}

fn credential_field_state(app: &App, id: &str) -> FieldState {
    let message = if app.credential_invalid_field == Some(id) {
        app.credential_error.as_deref()
    } else {
        None
    };
    match message {
        Some(message) => FieldState {
            wrap_cls: "field is-invalid",
            input_attrs: format!(
                " class=\"is-invalid\" aria-invalid=\"true\" aria-describedby=\"{id}-error\""
            ),
            error_html: format!(
                "<p class=\"field-error\" id=\"{id}-error\" role=\"alert\">{}</p>",
                escape_html(message)
            ),
        },
        None => FieldState {
            wrap_cls: "field",
            input_attrs: String::new(),
            error_html: String::new(),
        },
    }
}

fn credential_field(app: &App, id: &str, label: &str, value: &str, example: &str) -> String {
    let state = credential_field_state(app, id);
    let placeholder = if example.is_empty() {
        String::new()
    } else {
        format!(" placeholder=\"{}\"", escape_html(example))
    };
    format!(
        "<div class=\"{wrap_cls}\" id=\"{id}-wrap\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{name}\" type=\"text\" data-input=\"{id}\" \
         value=\"{value}\" autocomplete=\"off\" spellcheck=\"false\"{placeholder}{attrs}>\
         {error}</div>",
        wrap_cls = state.wrap_cls,
        label = escape_html(label),
        value = escape_html(value),
        name = escape_html(id.trim_start_matches("credential-")),
        attrs = state.input_attrs,
        error = state.error_html,
    )
}

fn portal_label(portal: &str) -> &'static str {
    match crate::api::portal_label(portal) {
        "" => "Portal judicial",
        label => label,
    }
}

/// Nome completo do portal, para o `title` da opção.
fn portal_full_name(portal: &str) -> &'static str {
    match portal {
        "tjrs" => "Tribunal de Justiça do RS",
        "eproc" => "Processo eletrônico",
        "pje" => "Processo Judicial Eletrônico",
        "domicilio" => "Domicílio Judicial Eletrônico",
        "djen" => "Diário de Justiça Eletrônico Nacional",
        "datajud" => "Base pública do CNJ",
        _ => "",
    }
}

fn portal_options(portals: &[&str], current: &str) -> String {
    portals
        .iter()
        .map(|portal| {
            format!(
                "<option value=\"{value}\"{selected}{title}>{label}</option>",
                value = escape_html(portal),
                selected = if current == *portal { " selected" } else { "" },
                title = title_attr(portal_full_name(portal)),
                label = portal_label(portal),
            )
        })
        .collect()
}

fn credential_form(app: &App) -> String {
    let portal = credential_field_state(app, "credential-portal");
    let pfx = credential_field_state(app, "credential-pfx");
    let password = credential_field_state(app, "credential-password");
    let totp = credential_field_state(app, "credential-totp");
    let draft = &app.credential_draft;

    let pfx_status = if draft.pfx_file_name.is_empty() {
        "<div id=\"credential-pfx-status\" class=\"file-status\" role=\"status\"></div>".to_string()
    } else {
        let size = app
            .credential_pfx_size_bytes
            .map(|bytes| format!(", {}", format_file_size(bytes as u64)))
            .unwrap_or_default();
        format!(
            "<div id=\"credential-pfx-status\" class=\"file-status\" role=\"status\">\
             <span>{name}{size}</span>\
             <button type=\"button\" id=\"credential-pfx-clear\" \
             class=\"button button-ghost button-small\" \
             data-action=\"credential-pfx-clear\">Remover</button></div>",
            name = escape_html(&draft.pfx_file_name),
            size = escape_html(&size),
        )
    };
    let qr_status = if let Some(err) = &app.credential_qr_error {
        format!(
            "<p id=\"credential-qr-status\" class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(err)
        )
    } else if let Some(msg) = &app.credential_qr_status {
        format!(
            "<p id=\"credential-qr-status\" class=\"file-status\" role=\"status\">{}</p>",
            escape_html(msg)
        )
    } else {
        "<p id=\"credential-qr-status\" class=\"file-status\" role=\"status\"></p>".to_string()
    };
    let submit_error = app
        .credential_error
        .as_deref()
        .map(|msg| {
            format!(
                "<p class=\"banner is-error credential-submit-error\" id=\"credential-submit-error\" \
                 role=\"alert\">{}</p>",
                escape_html(msg)
            )
        })
        .unwrap_or_default();

    format!(
        "<form class=\"card credential-form\" data-form=\"credential\" novalidate>\
         <h2>Nova credencial</h2>\
         <fieldset class=\"cred-step\"><legend>Identificação</legend>\
         <div class=\"form-grid\">{label}\
         <div class=\"{portal_wrap}\" id=\"credential-portal-wrap\">\
         <label for=\"credential-portal\">Portal</label>\
         <select id=\"credential-portal\" data-change=\"credential-portal\"{portal_attrs}>{portals}</select>\
         {portal_error}</div>{holder}{oab}{uf}</div></fieldset>\
         <fieldset class=\"cred-step\"><legend>Certificado A1</legend>\
         <div class=\"form-grid\">\
         <div class=\"{pfx_wrap}\" id=\"credential-pfx-file-wrap\">\
         <label for=\"credential-pfx-file\">Arquivo .pfx ou .p12</label>\
         <input id=\"credential-pfx-file\" name=\"pfx-file\" type=\"file\" accept=\".pfx,.p12\" \
         data-file=\"credential-pfx\">{pfx_status}</div>\
         <div class=\"{pfx_wrap}\" id=\"credential-pfx-wrap\">\
         <label for=\"credential-pfx\">Ou cole o certificado em base64</label>\
         <textarea id=\"credential-pfx\" name=\"pfx\" rows=\"2\" data-input=\"credential-pfx\" \
         autocomplete=\"off\" spellcheck=\"false\"{pfx_attrs}></textarea>{pfx_error}</div>\
         <div class=\"{password_wrap}\" id=\"credential-password-wrap\">\
         <label for=\"credential-password\">Senha do certificado</label>\
         <input id=\"credential-password\" name=\"password\" type=\"password\" \
         data-input=\"credential-password\" value=\"\" autocomplete=\"new-password\"\
         {password_attrs}>{password_error}</div>\
         </div></fieldset>\
         <fieldset class=\"cred-step\"><legend>Autenticador</legend>\
         <div class=\"form-grid is-2col\">\
         <div class=\"field\"><label for=\"credential-qr-file\">Imagem do QR Code</label>\
         <input id=\"credential-qr-file\" name=\"qr-image\" type=\"file\" \
         accept=\"image/png,image/jpeg,image/webp\" data-file=\"credential-qr-image\">\
         <div id=\"credential-qr-paste\" class=\"qr-paste-zone\" tabindex=\"0\" \
         data-paste=\"credential-qr-image\" role=\"region\" aria-label=\"Colar imagem do QR Code\">\
         Cole a imagem aqui (Ctrl+V)</div>{qr_status}</div>\
         <div class=\"{totp_wrap}\" id=\"credential-totp-wrap\">\
         <label for=\"credential-totp\">Código do autenticador</label>\
         <textarea id=\"credential-totp\" name=\"totp\" rows=\"3\" data-input=\"credential-totp\" \
         autocomplete=\"off\" spellcheck=\"false\" placeholder=\"otpauth://… ou chave\"\
         {totp_attrs}></textarea>{totp_error}\
         <div class=\"button-row qr-action-row\">\
           <button type=\"button\" id=\"credential-qr-inspect\" class=\"button button-secondary\" \
             data-action=\"credential-qr-inspect\"{inspect_disabled}{inspect_busy_attr}>Ler código</button>\
           <button type=\"button\" id=\"credential-qr-clear-btn\" class=\"button button-ghost\" \
             data-action=\"credential-qr-clear\">Remover código</button>\
         </div>\
         <div id=\"credential-qr-inspect-result\">{qr_inspect_html}</div></div>\
         </div></fieldset>\
         {submit_error}\
         <div class=\"button-row\"><button type=\"submit\" id=\"credential-submit\" class=\"button button-primary\" \
         data-action=\"credential-submit\"{busy_attr}>Salvar credencial</button>\
         <button type=\"button\" class=\"button button-ghost\" \
         data-action=\"open-credentials-tab\" data-value=\"vault\">Cancelar</button>\
         {busy}</div></form>",
        label = credential_field(
            app,
            "credential-label",
            "Rótulo",
            &draft.label,
            "TJRS 1º grau",
        ),
        portal_wrap = portal.wrap_cls,
        portal_attrs = portal.input_attrs,
        portal_error = portal.error_html,
        portals = portal_options(CREDENTIAL_PORTALS, &draft.portal),
        holder = credential_field(
            app,
            "credential-holder-name",
            "Titular do certificado",
            &draft.holder_name,
            "",
        ),
        oab = credential_field(app, "credential-oab", "Número da OAB", &draft.oab, "123456"),
        uf = credential_field(app, "credential-oab-uf", "UF da OAB", &draft.oab_uf, "RS"),
        pfx_wrap = pfx.wrap_cls,
        pfx_attrs = pfx.input_attrs,
        pfx_error = pfx.error_html,
        password_wrap = password.wrap_cls,
        password_attrs = password.input_attrs,
        password_error = password.error_html,
        totp_wrap = totp.wrap_cls,
        totp_attrs = totp.input_attrs,
        totp_error = totp.error_html,
        inspect_disabled = if matches!(app.qr_inspect_state, QrInspectState::Inspecting) {
            " disabled"
        } else {
            ""
        },
        inspect_busy_attr = beta_busy_attr(
            app,
            matches!(app.qr_inspect_state, QrInspectState::Inspecting),
        ),
        qr_inspect_html = qr_inspect_panel(app),
        busy = if app.credential_busy {
            "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Salvando…</span>"
        } else {
            ""
        },
        busy_attr = beta_busy_attr(app, app.credential_busy),
    )
}

fn qr_inspect_panel(app: &App) -> String {
    match &app.qr_inspect_state {
        QrInspectState::Idle => String::new(),
        QrInspectState::Inspecting => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Lendo código…</p>".to_string()
        }
        QrInspectState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        QrInspectState::Error(msg) => feedback(Some(msg), None),
        QrInspectState::Ready(resp) if resp.accounts.is_empty() => {
            empty_state("Nenhuma conta encontrada no QR Code.")
        }
        QrInspectState::Ready(resp) => {
            let items: String = resp
                .accounts
                .iter()
                .map(|acc| {
                    let checked = if app.selected_qr_account_index == Some(acc.index) {
                        " checked"
                    } else {
                        ""
                    };
                    let (cls, disabled, badge) = if acc.totp_compatible {
                        ("", "", "")
                    } else {
                        (
                            " is-disabled",
                            " disabled",
                            "<span class=\"badge is-danger\">Incompatível</span>",
                        )
                    };
                    let account = if acc.account_masked.trim().is_empty() {
                        acc.label_masked.as_str()
                    } else {
                        acc.account_masked.as_str()
                    };
                    let issuer = if acc.issuer.trim().is_empty() {
                        "Sem emissor"
                    } else {
                        acc.issuer.as_str()
                    };
                    format!(
                        "<label class=\"qr-account-item{cls}\" for=\"qr-account-{idx}\">\
                         <input type=\"radio\" id=\"qr-account-{idx}\" name=\"qr-account-select\" \
                           value=\"{idx}\" data-change=\"credential-qr-select\" \
                           data-value=\"{idx}\"{checked}{disabled}>\
                         <span class=\"qr-account-meta\"><strong>{issuer}</strong> \
                         <span class=\"muted\">{account}</span></span>{badge}</label>",
                        idx = acc.index,
                        issuer = escape_html(issuer),
                        account = escape_html(account),
                    )
                })
                .collect();
            format!(
                "<fieldset class=\"qr-account-list\" role=\"status\"><legend>Escolha a conta</legend>\
                 {items}</fieldset>"
            )
        }
    }
}

fn credential_audit_panel(app: &App) -> String {
    if app.admin_gate() == AdminGate::DemoPreview
        && matches!(app.credential_audit, CredentialAuditState::NotLoaded)
    {
        return format!(
            "<section id=\"credential-audit-panel\" class=\"card\" \
             aria-labelledby=\"credential-audit-title\">\
             <h2 id=\"credential-audit-title\">Histórico</h2>{}</section>",
            sign_in_prompt("Entre como administrador para ver o histórico.")
        );
    }
    let loading = matches!(app.credential_audit, CredentialAuditState::Loading);
    let refresh_disabled = if loading { " disabled" } else { "" };
    let credential_name = |id: &str| {
        app.credentials
            .items()
            .iter()
            .find(|item| item.id == id)
            .map(|item| item.label_with_portal())
            .unwrap_or_default()
    };
    let body_html = match &app.credential_audit {
        CredentialAuditState::NotLoaded | CredentialAuditState::Loading => list_skeleton(4),
        CredentialAuditState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        CredentialAuditState::Forbidden(msg) | CredentialAuditState::Error(msg) => {
            feedback(Some(msg), None)
        }
        CredentialAuditState::Loaded(resp) if resp.entries.is_empty() => {
            empty_state("Nenhum evento.")
        }
        CredentialAuditState::Loaded(resp) => {
            let rows: String = resp
                .entries
                .iter()
                .map(|entry| {
                    let outcome = entry.outcome_label();
                    let outcome_html = if entry.is_failure() {
                        format!("<span class=\"badge is-danger\">{outcome}</span>")
                    } else {
                        outcome.to_string()
                    };
                    format!(
                        "<tr>{}{}{}{}{}{}{}</tr>",
                        cell("Data", &when_cell(&entry.timestamp)),
                        cell("Ação", entry.action_label()),
                        cell("Resultado", &outcome_html),
                        cell(
                            "Portal",
                            if entry.portal.trim().is_empty() {
                                ""
                            } else {
                                portal_label(&entry.portal.trim().to_ascii_lowercase())
                            }
                        ),
                        cell(
                            "Credencial",
                            &escape_html(&credential_name(&entry.credential_id))
                        ),
                        cell("Usuário", &escape_html(&entry.actor)),
                        cell("Detalhe", &escape_html(&entry.detail)),
                    )
                })
                .collect();
            let truncated = if resp.truncated {
                "<p class=\"muted\">Só os eventos mais recentes são exibidos.</p>"
            } else {
                ""
            };
            format!(
                "{}{truncated}",
                table(
                    "Histórico",
                    &[
                        "Data",
                        "Ação",
                        "Resultado",
                        "Portal",
                        "Credencial",
                        "Usuário",
                        "Detalhe"
                    ],
                    &rows,
                )
            )
        }
    };
    let option = |value: &str, label: &str, current: &str| {
        format!(
            "<option value=\"{v}\"{s}>{l}</option>",
            v = escape_html(value),
            s = if value == current { " selected" } else { "" },
            l = escape_html(label),
        )
    };
    let action_options: String = std::iter::once(("", "Todas"))
        .chain(crate::api::CREDENTIAL_AUDIT_ACTIONS.iter().copied())
        .map(|(value, label)| option(value, label, &app.credential_audit_filter_action))
        .collect();
    let current_credential = app.credential_audit_filter_credential_id.as_str();
    let mut credential_options = option("", "Todas", current_credential);
    for item in app.credentials.items() {
        credential_options.push_str(&option(
            &item.id,
            &item.label_with_portal(),
            current_credential,
        ));
    }
    format!(
        "<section id=\"credential-audit-panel\" class=\"card\" aria-labelledby=\"credential-audit-title\">\
         <div class=\"card-head\"><h2 id=\"credential-audit-title\">Histórico</h2>\
         <button type=\"button\" id=\"credential-audit-refresh\" class=\"button button-secondary\" \
         data-action=\"credential-audit-refresh\"{refresh_disabled}>{icon} Atualizar</button></div>\
         <div class=\"form-grid is-2col audit-filters\">\
           <div class=\"field\"><label for=\"audit-filter-action\">Ação</label>\
             <select id=\"audit-filter-action\" data-change=\"audit-filter-action\">{action_options}</select></div>\
           <div class=\"field\"><label for=\"audit-filter-credential-id\">Credencial</label>\
             <select id=\"audit-filter-credential-id\" data-change=\"audit-filter-credential-id\">\
             {credential_options}</select></div>\
         </div>{body_html}</section>",
        icon = icon("refresh"),
    )
}

fn credential_feedback(app: &App) -> String {
    let mut html = String::new();
    // No cadastro o erro já aparece no campo e junto ao botão.
    if app.credentials_tab != CredentialsTab::Create {
        if let Some(error) = &app.credential_error {
            html.push_str(&format!(
                "<p id=\"credential-feedback-error\" class=\"banner is-error\" role=\"alert\">{}</p>",
                escape_html(error)
            ));
        }
    }
    html.push_str(&feedback(None, app.credential_notice.as_deref()));
    html.push_str(&feedback(
        app.credential_totp_error.as_deref(),
        app.credential_totp_notice.as_deref(),
    ));
    let close = "<button type=\"button\" class=\"button button-secondary\" \
                 data-action=\"dismiss-credential-feedback\">Fechar</button>";
    if let Some(qr) = app
        .credential_qr
        .as_deref()
        .and_then(crate::api::sanitize_qr_data_url)
    {
        html.push_str(&format!(
            "<section class=\"card credential-qr\" aria-labelledby=\"credential-qr-title\">\
             <h2 id=\"credential-qr-title\">Leia no autenticador</h2>\
             <img src=\"{qr}\" alt=\"QR Code do autenticador\" width=\"220\" height=\"220\">\
             <p>Aparece uma única vez.</p>{close}</section>",
            qr = escape_html(&qr),
        ));
    }
    if let Some(uri) = &app.credential_otpauth {
        html.push_str(&format!(
            "<section class=\"card credential-qr\" aria-labelledby=\"credential-uri-title\">\
             <h2 id=\"credential-uri-title\">Código para o autenticador</h2>\
             <p>Aparece uma única vez.</p>\
             <code class=\"secret-once\">{uri}</code>{close}</section>",
            uri = escape_html(uri),
        ));
    }
    html
}

fn credential_item(app: &App, item: &crate::api::CredentialMetadata) -> String {
    let id = escape_html(&item.id);
    let mut meta = String::new();
    let mut push_meta = |value: &str| {
        if !value.trim().is_empty() {
            let _ = write!(meta, "<span>{}</span>", escape_html(value));
        }
    };
    if !item.portal.trim().is_empty() {
        push_meta(portal_label(&item.portal.trim().to_ascii_lowercase()));
    }
    push_meta(&item.factors_label());
    push_meta(item.holder_name.as_deref().unwrap_or_default());
    if !item.oab.trim().is_empty() {
        push_meta(&format!("OAB {}/{}", item.oab, item.oab_uf));
    }
    let totp_action = if !item.has_totp {
        String::new()
    } else if app.credential_pending_totp_verify.as_deref() == Some(item.id.as_str()) {
        let disabled = if app.credential_totp_busy {
            " disabled"
        } else {
            ""
        };
        let busy_attr = beta_busy_attr(app, app.credential_totp_busy);
        format!(
            "<form class=\"totp-verify-form\" data-form=\"credential-totp-verify\" \
             data-id=\"{id}\" novalidate>\
             <label class=\"field-inline\">Código do autenticador \
             <input id=\"totp-verify-code-{id}\" name=\"code\" type=\"text\" \
             inputmode=\"numeric\" value=\"\" autocomplete=\"one-time-code\" \
             placeholder=\"000000\"></label>\
             <button type=\"submit\" class=\"button button-secondary button-small\"{disabled}{busy_attr}>\
             Verificar código</button>\
             <button type=\"button\" class=\"button button-ghost button-small\" \
             data-action=\"credential-cancel-totp-verify\">Cancelar</button></form>",
        )
    } else {
        format!(
            "<button type=\"button\" class=\"button button-ghost button-small\" \
             data-action=\"credential-request-totp-verify\" data-id=\"{id}\">\
             Testar autenticador</button>",
        )
    };
    let remove = if app.credential_pending_delete.as_deref() == Some(item.id.as_str()) {
        format!(
            "<button type=\"button\" id=\"credential-delete-{id}\" class=\"button button-danger button-small\" \
             data-action=\"credential-delete\" data-id=\"{id}\">Confirmar remoção</button>\
             <button type=\"button\" class=\"button button-ghost button-small\" \
             data-action=\"credential-cancel-delete\">Cancelar</button>",
        )
    } else {
        format!(
            "<button type=\"button\" id=\"credential-remove-{id}\" class=\"button button-ghost button-small\" \
             data-action=\"credential-request-delete\" data-id=\"{id}\">Remover</button>",
        )
    };
    format!(
        "<li class=\"credential-item\"><div><strong>{label}</strong>\
         <p class=\"record-meta\">{meta}</p></div>\
         <div class=\"button-row\">{totp_action}{remove}</div></li>",
        label = escape_html(&item.display_label()),
    )
}

fn credential_list(app: &App) -> String {
    let banner = |tone: &str, role: &str, lead: &str, message: &str| {
        format!(
            "<p class=\"banner {tone}\" role=\"{role}\"><span>{lead}{}</span></p>",
            escape_html(message)
        )
    };
    let items_html = match &app.credentials {
        CredentialsState::NotLoaded if app.admin_gate() == AdminGate::DemoPreview => {
            sign_in_prompt("Entre como administrador para ver as credenciais.")
        }
        CredentialsState::NotLoaded | CredentialsState::Loading => list_skeleton(3),
        CredentialsState::Loaded(items) if items.is_empty() => empty_state("Nenhuma credencial."),
        CredentialsState::Loaded(items) => {
            let rows: String = items
                .iter()
                .map(|item| credential_item(app, item))
                .collect();
            format!("<ul class=\"credential-list\">{rows}</ul>")
        }
        CredentialsState::Unavailable(message) => banner("is-warning", "status", "", message),
        CredentialsState::Forbidden(message) | CredentialsState::Error(message) => {
            banner("is-error", "alert", "", message)
        }
        CredentialsState::Conflict(_) => banner(
            "is-error",
            "alert",
            "",
            "Outra pessoa alterou esta credencial (409). Atualize a lista.",
        ),
        CredentialsState::Throttled(message) => banner("is-error", "alert", "", message),
    };
    format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"credential-vault-title\">\
         <div class=\"card-head\"><h2 id=\"credential-vault-title\">Credenciais</h2>\
         <div class=\"button-row\"><button type=\"button\" id=\"credentials-refresh\" \
         class=\"button button-secondary\" data-action=\"credentials-refresh\">{icon} Atualizar</button>\
         <button type=\"button\" id=\"credentials-go-create\" class=\"button button-primary\" \
         data-action=\"open-credentials-tab\" data-value=\"create\">Nova credencial</button></div></div>\
         {items_html}</section>",
        icon = icon("refresh"),
    )
}

fn diagnose_result_panel(app: &App) -> String {
    let result = match &app.diagnose_state {
        DiagnoseState::NotRun => return String::new(),
        DiagnoseState::Running => {
            return "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Verificando…</p>"
                .to_string()
        }
        DiagnoseState::Unavailable(message) => {
            return format!(
                "<p class=\"banner is-warning\" role=\"status\">{}</p>",
                escape_html(message)
            )
        }
        DiagnoseState::Error(message) => return feedback(Some(message), None),
        DiagnoseState::Ready(result) => result,
    };
    let geo_blocked = result.status.trim().eq_ignore_ascii_case("geo_blocked");
    let headline = if result.ok {
        "<p>Conexão funcionando</p>"
    } else {
        "<p><span class=\"badge is-danger\">Falha na conexão</span></p>"
    };
    let geo = if geo_blocked {
        "<p class=\"banner is-warning\" role=\"status\">O portal bloqueou o acesso a partir \
         deste servidor. Use um servidor no Brasil.</p>"
    } else {
        ""
    };
    let not_read_only = if result.read_only == Some(false) {
        "<p class=\"banner is-error\" role=\"alert\">Atenção: a consulta não foi só de leitura. \
         Fale com o administrador.</p>"
    } else {
        ""
    };
    let mut facts = String::new();
    push_fact(&mut facts, "Resumo", &result.summary);
    if let Some(count) = result.items_found {
        push_fact(&mut facts, "Itens encontrados", &count.to_string());
    }
    push_fact(
        &mut facts,
        "Credencial",
        result.credential_summary.as_deref().unwrap_or_default(),
    );
    let steps: String = result
        .diagnostics
        .iter()
        .filter(|entry| !entry.message.trim().is_empty())
        .map(|entry| {
            let badge = if entry.is_failure() {
                "<span class=\"badge is-danger\">Falha</span> "
            } else {
                ""
            };
            format!("<li>{badge}{}</li>", escape_html(&entry.message))
        })
        .collect();
    let steps = if steps.is_empty() {
        steps
    } else {
        format!("<ul class=\"diagnose-list\">{steps}</ul>")
    };
    format!(
        "<section class=\"diagnose-result\" role=\"status\" \
         aria-labelledby=\"diagnose-result-title\">\
         <h3 id=\"diagnose-result-title\">Resultado</h3>\
         {headline}{geo}{not_read_only}<dl class=\"facts\">{facts}</dl>{steps}</section>",
    )
}

fn collector_diagnose_panel(app: &App) -> String {
    let draft = &app.diagnose_draft;
    let mut credential_options = String::from("<option value=\"\">Nenhuma</option>");
    for item in app.credentials.items() {
        let selected = if draft.credential_id == item.id {
            " selected"
        } else {
            ""
        };
        credential_options.push_str(&format!(
            "<option value=\"{id}\"{selected}>{label}</option>",
            id = escape_html(&item.id),
            label = escape_html(&item.label_with_portal()),
        ));
    }
    let running = matches!(app.diagnose_state, DiagnoseState::Running);
    let disabled = if running { " disabled" } else { "" };
    let busy_attr = beta_busy_attr(app, running);
    let mode = |id: &str, value: &str, label: &str, active: bool| {
        format!(
            "<label class=\"diagnose-mode-card{cls}\" for=\"{id}\">\
             <input type=\"radio\" id=\"{id}\" name=\"diagnose-mode\" value=\"{value}\" \
             data-change=\"diagnose-mode\"{checked}><span>{label}</span></label>",
            cls = if active { " is-selected" } else { "" },
            checked = if active { " checked" } else { "" },
        )
    };
    let (submit_label, submit_title) = if draft.dry_run {
        ("Simular diagnóstico", "Não consulta o portal.")
    } else {
        (
            "Executar diagnóstico ao vivo",
            "Só leitura. Não registra ciência nem peticiona.",
        )
    };
    format!(
        "<section class=\"card diagnose-panel\" aria-labelledby=\"diagnose-title\">\
         <h2 id=\"diagnose-title\">Diagnóstico da conexão</h2>\
         <form class=\"diagnose-form\" data-form=\"collector-diagnose\" novalidate>\
         <fieldset class=\"diagnose-mode-fieldset\"><legend class=\"sr-only\">Modo</legend>\
         <div class=\"diagnose-mode-grid\">{dry}{live}</div></fieldset>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"diagnose-portal\">Portal</label>\
             <select id=\"diagnose-portal\" name=\"portal\" data-change=\"diagnose-portal\">\
             {portals}</select></div>\
           <div class=\"field\"><label for=\"diagnose-credential-id\">Credencial</label>\
             <select id=\"diagnose-credential-id\" name=\"credential-id\" \
             data-change=\"diagnose-credential-id\">{credential_options}</select></div>\
           <div class=\"field\"><label for=\"diagnose-oab-number\">Número da OAB</label>\
             <input id=\"diagnose-oab-number\" name=\"oab-number\" type=\"text\" \
             data-input=\"diagnose-oab-number\" value=\"{oab}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-oab-uf\">UF da OAB</label>\
             <input id=\"diagnose-oab-uf\" name=\"oab-uf\" type=\"text\" \
             data-input=\"diagnose-oab-uf\" value=\"{uf}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-cnj\">Número do processo</label>\
             <input id=\"diagnose-cnj\" name=\"cnj\" type=\"text\" \
             data-input=\"diagnose-cnj\" value=\"{cnj}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-access-key\">Chave de acesso</label>\
             <input id=\"diagnose-access-key\" name=\"access-key\" type=\"password\" \
             value=\"\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-totp-code\">Código do autenticador</label>\
             <input id=\"diagnose-totp-code\" name=\"totp-code\" type=\"text\" \
             inputmode=\"numeric\" value=\"\" autocomplete=\"one-time-code\"></div>\
         </div>\
         <p id=\"diagnose-mode-summary\" class=\"sr-only\" role=\"status\">{submit_title}</p>\
         <div class=\"button-row\"><button type=\"submit\" id=\"diagnose-submit\" \
         class=\"button button-primary\" data-action=\"diagnose-submit\" \
         aria-describedby=\"diagnose-mode-summary\"{title}{disabled}{busy_attr}>\
         {submit_label}</button></div></form>{result}</section>",
        dry = mode(
            "diagnose-mode-dry-run",
            "dry-run",
            "Simulação",
            draft.dry_run
        ),
        live = mode("diagnose-mode-live", "live", "Ao vivo", !draft.dry_run),
        portals = portal_options(DIAGNOSE_PORTALS, &draft.portal),
        oab = escape_html(&draft.oab_number),
        uf = escape_html(&draft.oab_uf),
        cnj = escape_html(&draft.cnj),
        title = title_attr(submit_title),
        result = diagnose_result_panel(app),
    )
}

fn admin_only_notice() -> String {
    "<div class=\"banner is-error\" role=\"alert\"><span>Acesso restrito a administradores.\
     </span></div>"
        .to_string()
}

fn admin_user_row(app: &App, user: &crate::api::AdminUserItem) -> String {
    let disabled = if app.admin_busy { " disabled" } else { "" };
    let option = |value: &str, label: &str, selected: bool| {
        format!(
            "<option value=\"{value}\"{s}>{label}</option>",
            s = if selected { " selected" } else { "" },
            label = escape_html(label),
        )
    };
    let controls = if user.is_principal_or_master() {
        "Titular (protegido)".to_string()
    } else {
        let status_known = ADMIN_USER_STATUSES
            .iter()
            .any(|s| user.status.eq_ignore_ascii_case(s));
        let mut statuses = String::new();
        if !status_known {
            let _ = write!(
                statuses,
                "<option value=\"\" selected disabled>{}</option>",
                escape_html(&user_status_label(&user.status))
            );
        }
        for status in ADMIN_USER_STATUSES {
            statuses.push_str(&option(
                status,
                &user_status_label(status),
                user.status.eq_ignore_ascii_case(status),
            ));
        }
        let effective_role = user.effective_role();
        let roles: String = ADMIN_ASSIGNABLE_ROLES
            .iter()
            .map(|role| {
                option(
                    role,
                    &role_display_label(role),
                    effective_role.eq_ignore_ascii_case(role),
                )
            })
            .collect();
        format!(
            "<div class=\"inline-controls\">\
             <select id=\"user-role-{id}\" data-change=\"admin-user-role\" \
             data-id=\"{id}\" aria-label=\"Papel de {name}\"{disabled}>{roles}</select>\
             <select id=\"user-status-{id}\" data-change=\"admin-user-status\" \
             data-id=\"{id}\" aria-label=\"Situação de {name}\"{disabled}>{statuses}</select>\
             </div>",
            id = escape_html(&user.id),
            name = escape_html(&user.label()),
        )
    };
    let mfa = if user.mfa_enabled {
        ""
    } else {
        " <span class=\"badge is-warning\">Sem verificação em duas etapas</span>"
    };
    format!(
        "<tr>{}{}{}{}</tr>",
        cell("Nome", &format!("{}{mfa}", escape_html(&user.label()))),
        cell("Usuário", &escape_html(&user.username)),
        cell("E-mail", &escape_html(&user.email)),
        cell("Papel e situação", &controls),
    )
}

fn credentials(app: &App) -> String {
    let mut html = page_head("Credenciais judiciais");
    match app.admin_gate() {
        AdminGate::Denied => {
            html.push_str(&admin_only_notice());
            return html;
        }
        AdminGate::DemoPreview => {
            html.push_str(
                "<div class=\"banner is-warning\" role=\"status\"><span><strong>Pré-visualização.\
                 </strong> Entre como administrador para salvar credenciais.</span></div>",
            );
        }
        AdminGate::Allowed => {}
    }
    html.push_str(&credentials_tabs_bar(app));
    html.push_str(&credential_feedback(app));
    match app.credentials_tab {
        CredentialsTab::Vault => html.push_str(&credential_list(app)),
        CredentialsTab::Create => html.push_str(&credential_form(app)),
        CredentialsTab::Diagnose => html.push_str(&collector_diagnose_panel(app)),
        CredentialsTab::Audit => html.push_str(&credential_audit_panel(app)),
    }
    html
}

// ---------------------------------------------------------------------------
// Administração de usuários, convites, papéis e titularidade (admin only)
// ---------------------------------------------------------------------------

fn administration_sections(app: &App) -> String {
    if !app.is_admin() {
        return admin_only_notice();
    }
    let disabled = if app.admin_busy { " disabled" } else { "" };
    let mut html = feedback(app.admin_error.as_deref(), app.admin_notice.as_deref());
    html.push_str(&feedback(None, app.step_up_notice.as_deref()));
    if let Some(token) = &app.pending_invite_token {
        html.push_str(&format!(
            "<section class=\"card auth-recovery\" role=\"status\" aria-labelledby=\"invite-token-title\">\
             <h2 id=\"invite-token-title\">Código de convite</h2>\
             <p>Envie a <strong>{email}</strong>. O código aparece uma única vez.</p>\
             <code class=\"secret-once\" id=\"invite-token-once\">{token}</code>\
             <button type=\"button\" id=\"dismiss-invite-token\" class=\"button button-secondary\" \
             data-action=\"dismiss-invite-token\">Já copiei</button></section>",
            email = escape_html(
                app.pending_invite_email
                    .as_deref()
                    .unwrap_or("quem foi convidado")
            ),
            token = escape_html(token),
        ));
    }

    let users_body = remote_list(&app.admin_users, 4, "Nenhum usuário.", |users| {
        let rows: String = users.iter().map(|user| admin_user_row(app, user)).collect();
        table(
            "Usuários",
            &["Nome", "Usuário", "E-mail", "Papel e situação"],
            &rows,
        )
    });
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"admin-users-title\">\
         <div class=\"card-head\"><h2 id=\"admin-users-title\">Usuários</h2>\
         <button type=\"button\" id=\"admin-refresh\" \
         class=\"button button-secondary\" data-action=\"admin-refresh\">{icon} Atualizar</button></div>\
         {users_body}</section>",
        icon = icon("refresh"),
    ));

    let invite_role_options: String = ADMIN_ASSIGNABLE_ROLES
        .iter()
        .map(|role| {
            format!(
                "<option value=\"{role}\"{selected}>{label}</option>",
                selected = if app.invite_draft_role == *role {
                    " selected"
                } else {
                    ""
                },
                label = escape_html(&role_display_label(role)),
            )
        })
        .collect();
    let invites_list = remote_list(&app.admin_invites, 2, "Nenhum convite.", |invites| {
        let rows: String = invites
            .iter()
            .map(|inv| {
                let closed = inv.status.eq_ignore_ascii_case("revoked")
                    || inv.status.eq_ignore_ascii_case("accepted");
                let revoke = if closed {
                    String::new()
                } else {
                    format!(
                        "<button type=\"button\" class=\"button button-danger button-small\" \
                         data-action=\"admin-invite-revoke\" data-id=\"{id}\"{disabled}>\
                         Revogar</button>",
                        id = escape_html(&inv.id),
                    )
                };
                let expires = if closed || inv.expires_at.trim().is_empty() {
                    String::new()
                } else {
                    format!("<span>Expira em {}</span>", when_cell(&inv.expires_at))
                };
                format!(
                    "<li class=\"credential-item\"><div><strong>{email}</strong>\
                     <p class=\"record-meta\"><span>{role}</span><span>{status}</span>{expires}</p></div>\
                     <div class=\"button-row\">{revoke}</div></li>",
                    email = escape_html(&inv.email),
                    role = escape_html(&role_display_label(inv.effective_role())),
                    status = escape_html(&invite_status_label(&inv.status)),
                )
            })
            .collect();
        format!("<ul class=\"credential-list\">{rows}</ul>")
    });
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"admin-invites-title\">\
         <h2 id=\"admin-invites-title\">Convites</h2>\
         <form class=\"auth-form\" data-form=\"admin-invite-create\" novalidate>\
         <div class=\"form-grid is-2col\">\
           <div class=\"field\"><label for=\"invite-email\">E-mail</label>\
             <input id=\"invite-email\" name=\"email\" type=\"email\" \
             data-input=\"invite-email\" value=\"{email}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"invite-role\">Papel</label>\
             <select id=\"invite-role\" name=\"role\" data-change=\"invite-role\">\
             {invite_role_options}</select></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"invite-create-submit\" class=\"button button-primary\" \
           data-action=\"invite-create-submit\"{disabled}>Criar convite</button>\
         </div></form>{invites_list}</section>",
        email = escape_html(&app.invite_draft_email),
    ));

    let ownership_body = match &app.pending_ownership_target {
        Some(target_id) => format!(
            "<div class=\"auth-challenge\" role=\"alert\">\
             <p>Transferir a titularidade para <strong>{target}</strong>?</p>\
             <div class=\"button-row\">\
               <button type=\"button\" id=\"ownership-confirm\" class=\"button button-danger\" \
               data-action=\"ownership-confirm\"{disabled}>Transferir titularidade</button>\
               <button type=\"button\" class=\"button button-ghost\" \
               data-action=\"ownership-cancel\">Cancelar</button>\
             </div></div>",
            target = escape_html(&app.admin_user_name(target_id)),
        ),
        None => {
            let current_id = app
                .auth_user
                .as_ref()
                .map(|u| u.id.as_str())
                .unwrap_or_default();
            let mut target_options = String::from("<option value=\"\">Selecione</option>");
            for user in app.admin_users.items() {
                if !user.id.is_empty() && user.id != current_id {
                    target_options.push_str(&format!(
                        "<option value=\"{id}\"{selected}>{label} ({role})</option>",
                        id = escape_html(&user.id),
                        selected = if app.ownership_target_select == user.id {
                            " selected"
                        } else {
                            ""
                        },
                        label = escape_html(&user.label()),
                        role = escape_html(&role_display_label(user.effective_role())),
                    ));
                }
            }
            format!(
                "<div class=\"form-grid is-2col\">\
                 <div class=\"field\"><label for=\"ownership-target\">Novo titular</label>\
                 <select id=\"ownership-target\" name=\"target\" data-change=\"ownership-target\">\
                 {target_options}</select></div></div>\
                 <div class=\"button-row\">\
                 <button type=\"button\" id=\"ownership-request\" class=\"button button-secondary\" \
                 data-action=\"ownership-request\"{disabled}>Transferir titularidade</button></div>"
            )
        }
    };
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"ownership-title\">\
         <h2 id=\"ownership-title\">Titularidade</h2>{ownership_body}</section>"
    ));
    html
}

// ---------------------------------------------------------------------------
// Backups e restauração (admin only)
// ---------------------------------------------------------------------------

fn backups_sections(app: &App) -> String {
    if !app.is_admin() {
        return admin_only_notice();
    }
    let disabled = if app.backups_busy { " disabled" } else { "" };
    let list_html = remote_list(&app.backups, 4, "Nenhum backup.", |items| {
        let rows: String = items
            .iter()
            .map(|entry| {
                let name = escape_html(&entry.name);
                format!(
                    "<tr>{}{}{}{}</tr>",
                    cell("Backup", &format!("<code>{name}</code>")),
                    cell("Criado em", &when_cell(&entry.created_at)),
                    cell("Tamanho", &escape_html(&entry.size_label())),
                    cell(
                        "",
                        &format!(
                            "<button type=\"button\" id=\"backup-restore-{name}\" \
                             class=\"button button-secondary button-small\" \
                             data-action=\"backup-request-restore\" data-value=\"{name}\"{disabled}>\
                             Restaurar</button>"
                        )
                    ),
                )
            })
            .collect();
        table("Backups", &["Backup", "Criado em", "Tamanho", ""], &rows)
    });
    let restore_panel = match &app.backup_pending_restore {
        Some(name) => format!(
            "<section class=\"auth-challenge\" role=\"alert\" \
             aria-labelledby=\"backup-restore-title\">\
             <h3 id=\"backup-restore-title\">Restaurar backup</h3>\
             <p><code>{name}</code></p>\
             <label class=\"field-check\"><input type=\"checkbox\" id=\"backup-restore-confirm\" \
             data-input=\"backup-restore-confirm\"{checked}> Confirmo a substituição dos dados \
             atuais por este backup</label>\
             <div class=\"button-row\">\
               <button type=\"button\" id=\"backup-restore-execute\" class=\"button button-danger\" \
               data-action=\"backup-restore-execute\"{exec_disabled}>Restaurar backup</button>\
               <button type=\"button\" class=\"button button-ghost\" \
               data-action=\"backup-restore-cancel\">Cancelar</button>\
             </div></section>",
            name = escape_html(name),
            checked = if app.backup_restore_confirmed {
                " checked"
            } else {
                ""
            },
            exec_disabled = if app.backups_busy || !app.backup_restore_confirmed {
                " disabled"
            } else {
                ""
            },
        ),
        None => String::new(),
    };
    format!(
        "{messages}{step_up_notice}\
         <section class=\"card credential-vault\" aria-labelledby=\"backups-title\">\
         <div class=\"card-head\"><h2 id=\"backups-title\">Backups</h2>\
         <div class=\"button-row\">\
           <button type=\"button\" id=\"backups-refresh\" class=\"button button-secondary\" \
           data-action=\"backups-refresh\">{icon} Atualizar</button>\
           <button type=\"button\" id=\"backup-create\" class=\"button button-primary\" \
           data-action=\"backup-create\"{disabled}>Criar backup</button>\
         </div></div>{restore_panel}{list_html}</section>",
        messages = feedback(app.backups_error.as_deref(), app.backups_notice.as_deref()),
        step_up_notice = feedback(None, app.step_up_notice.as_deref()),
        icon = icon("refresh"),
    )
}

fn screen_content(app: &App) -> String {
    match app.screen {
        Screen::Dashboard => dashboard(app),
        Screen::Processos => processes(app),
        Screen::Publicacoes => publications(app),
        Screen::Tarefas => tasks(app),
        Screen::Agenda => agenda(app),
        Screen::Contatos => contacts(app),
        Screen::Financeiro => financeiro(app),
        Screen::Calculos => calculations(app),
        Screen::Integracoes => integrations(app),
        Screen::Acesso => access(app),
        Screen::Credenciais => credentials(app),
    }
}

fn global_search_panel(app: &App) -> String {
    if !app.global_search_open {
        return String::new();
    }
    let mut query = app.global_search_query.as_str();
    let body = match &app.global_search_state {
        GlobalSearchState::Idle => String::new(),
        GlobalSearchState::Loading => list_skeleton(4),
        GlobalSearchState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        GlobalSearchState::Error(msg) => feedback(Some(msg), None),
        GlobalSearchState::Loaded(resp) => {
            if !resp.query.is_empty() {
                query = &resp.query;
            }
            if resp.items.is_empty() {
                "<p class=\"empty-state\" role=\"status\">Nenhum resultado encontrado.</p>"
                    .to_string()
            } else {
                let items: String = resp
                    .items
                    .iter()
                    .map(|item| {
                        let subtitle = if item.subtitle.trim().is_empty() {
                            String::new()
                        } else {
                            format!("<span>{}</span>", escape_html(&item.subtitle))
                        };
                        format!(
                            "<li><button type=\"button\" class=\"row-link\" \
                             data-action=\"open-search-result\" data-value=\"{kind}\" data-id=\"{id}\">\
                             <span class=\"row-link-title\">{title}</span>\
                             <span class=\"record-meta\"><span>{kind_label}</span>{subtitle}</span></button></li>",
                            kind = escape_html(&item.kind),
                            id = escape_html(&item.id),
                            kind_label = escape_html(item.kind_label()),
                            title = escape_html(&item.title),
                        )
                    })
                    .collect();
                format!(
                    "<p class=\"sr-only\" role=\"status\">{total} resultados</p>\
                     <ul class=\"attention-list\">{items}</ul>",
                    total = resp.total,
                )
            }
        }
    };
    let title = if query.trim().is_empty() {
        "Resultados".to_string()
    } else {
        format!("Resultados para &ldquo;{}&rdquo;", escape_html(query))
    };
    format!(
        "<section id=\"global-search-panel\" class=\"card search-results-panel\" \
         aria-labelledby=\"global-search-title\">\
         <div class=\"card-head\"><h2 id=\"global-search-title\">{title}</h2>\
         <button type=\"button\" id=\"global-search-close\" class=\"button button-ghost\" \
         data-action=\"global-search-close\">Fechar busca</button></div>{body}</section>"
    )
}

/// Renderiza o documento completo da aplicação (shell + tela ativa).
pub fn render_app(app: &App) -> String {
    let scrim = if app.sidebar_open {
        "<button type=\"button\" class=\"sidebar-scrim\" data-action=\"menu\" \
         aria-label=\"Fechar navegação\"></button>"
    } else {
        ""
    };
    let main_inert = if app.sidebar_open { " inert" } else { "" };
    let shell_inert = if app.step_up_modal_open { " inert" } else { "" };
    let auth_locked = is_auth_locked(app);
    let mobile_nav_html = if auth_locked {
        String::new()
    } else {
        mobile_nav(app)
    };
    let effective_screen = if auth_locked {
        Screen::Acesso
    } else {
        app.screen
    };
    let content = if is_booting(app) {
        format!(
            "<div class=\"page-head\">\
             <h1 id=\"page-title\" tabindex=\"-1\">Verificando conexão com o escritório…</h1></div>{}",
            list_skeleton(6)
        )
    } else if auth_locked {
        access(app)
    } else {
        screen_content(app)
    };
    let search_panel = if auth_locked {
        String::new()
    } else {
        global_search_panel(app)
    };
    let variant_attr = if app.ui_beta {
        " data-ui-variant=\"beta\""
    } else {
        ""
    };
    format!(
        "<div class=\"atrium-app theme-{theme}\" data-theme=\"{theme}\" data-density=\"{density}\"{variant_attr}>\
        <a class=\"skip-link\" href=\"#appMain\">Pular para o conteúdo principal</a>\
        <div class=\"app-shell\"{shell_inert}>{sidebar}{scrim}\
        <div class=\"shell-main\"{main_inert}>{topbar}{banners}{search_panel}\
        <main id=\"appMain\" class=\"app-main\" data-screen=\"{screen_key}\" tabindex=\"-1\">{content}</main>\
        </div></div>{mobile_nav_html}{step_up_modal}</div>",
        theme = app.theme.as_str(),
        density = if app.density_basic { "basic" } else { "pro" },
        screen_key = screen_key(effective_screen),
        sidebar = sidebar(app),
        topbar = topbar(app),
        banners = banners(app),
        step_up_modal = step_up_modal(app),
    )
}

/// Valor de `data-value` de filtro de publicação para o enum.
pub fn parse_publication_filter(value: &str) -> Option<PublicationFilter> {
    PublicationFilter::from_key(value)
}

/// Valor de `data-value` de tratamento para o enum.
pub fn parse_treatment(value: &str) -> Option<Treatment> {
    match value {
        "untreated" => Some(Treatment::Untreated),
        "in-review" => Some(Treatment::InReview),
        "treated" => Some(Treatment::Treated),
        "discarded" => Some(Treatment::Discarded),
        _ => None,
    }
}

/// Valor de `data-value` de situação de tarefa para o enum.
pub fn parse_task_status(value: &str) -> Option<TaskStatus> {
    match value {
        "pending" => Some(TaskStatus::Pending),
        "in-progress" => Some(TaskStatus::InProgress),
        "review" => Some(TaskStatus::Review),
        "done" => Some(TaskStatus::Done),
        "archived" => Some(TaskStatus::Archived),
        _ => None,
    }
}

/// Valor de prioridade no formulário de nova tarefa.
pub fn parse_priority(value: &str) -> Option<Priority> {
    match value {
        "low" => Some(Priority::Low),
        "normal" => Some(Priority::Normal),
        "high" => Some(Priority::High),
        _ => None,
    }
}

/// Valor de `data-value` de papel de contato para o enum.
/// `None` interno representa "todos" e é tratado à parte pelo chamador.
pub fn parse_contact_role(value: &str) -> Option<Option<ContactRole>> {
    if value == "all" {
        return Some(None);
    }
    ContactRole::from_key(value).map(Some)
}

/// Valor de `data-value` do modo de tarefas.
pub fn parse_task_mode(value: &str) -> Option<TaskViewMode> {
    TaskViewMode::from_key(value)
}

/// Valor de `data-value` da etapa de acesso.
pub fn parse_auth_mode(value: &str) -> Option<AuthMode> {
    match value {
        "login" => Some(AuthMode::Login),
        "setup" => Some(AuthMode::Setup),
        "setup-verify" => Some(AuthMode::SetupVerify),
        "totp" => Some(AuthMode::Totp),
        "forgot" => Some(AuthMode::Forgot),
        "reset" => Some(AuthMode::Reset),
        "invite-accept" | "invite" => Some(AuthMode::InviteAccept),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Screen;

    #[test]
    fn escapa_html() {
        assert_eq!(escape_html("<script>\"'"), "&lt;script&gt;&quot;&#39;");
        assert_eq!(escape_html("a & b"), "a &amp; b");
    }

    #[test]
    fn parseia_reais_e_percentuais() {
        assert_eq!(parse_reais_to_cents("10.000,00"), Some(1_000_000));
        assert_eq!(parse_reais_to_cents("1234.56"), Some(123_456));
        assert_eq!(parse_reais_to_cents("100"), Some(10_000));
        assert_eq!(parse_percent_hundredths("1,00"), Some(100));
        assert_eq!(parse_percent_hundredths("1,5"), Some(150));
        assert_eq!(parse_reais_to_cents(""), None);
        let parsed =
            parse_calc_form("10.000,00", "12", "1,00", "2,00", "10,00").expect("formulário válido");
        assert_eq!(parsed.principal_cents, 1_000_000);
    }

    #[test]
    fn todas_as_telas_renderizam_sem_panico_e_com_marcadores() {
        for screen in Screen::all() {
            let mut app = App::default();
            app.navigate(screen);
            let html = render_app(&app);
            assert!(html.contains("atrium-app"), "shell em {screen:?}");
            assert!(html.contains(screen.label()), "título em {screen:?}");
            assert!(
                html.contains("#appMain") || html.contains("appMain"),
                "main em {screen:?}"
            );
            assert!(html.contains("aria-current=\"page\""), "nav em {screen:?}");
            assert!(
                !html.contains("pub-4"),
                "particular alheia não vaza em {screen:?}"
            );
            assert!(
                !html.contains("Outra Pessoa Teste"),
                "cliente particular alheio não vaza em {screen:?}"
            );
        }
    }

    #[test]
    fn cada_tela_tem_marcador_proprio() {
        let cases = [
            (Screen::Dashboard, "metric-grid"),
            (Screen::Processos, "Tabela de processos"),
            (Screen::Publicacoes, "Filtrar publicações"),
            (Screen::Tarefas, "Modo de exibição"),
            (Screen::Agenda, "agenda-list"),
            (Screen::Contatos, "contact-grid"),
            (Screen::Financeiro, "Filtrar lançamentos"),
            (Screen::Calculos, "data-form=\"calculation\""),
            (Screen::Integracoes, "Conexão com o escritório"),
            (Screen::Acesso, "data-form=\"auth\""),
            (Screen::Credenciais, "credentials-tab-vault"),
        ];
        for (screen, marker) in cases {
            let mut app = App::default();
            app.navigate(screen);
            let html = render_app(&app);
            assert!(
                html.contains(marker),
                "marcador {marker} ausente em {screen:?}"
            );
        }
    }

    #[test]
    fn shell_tem_skip_link_densidade_e_tema() {
        let app = App::default();
        let html = render_app(&app);
        assert!(html.contains("skip-link"));
        assert!(!html.contains("brand-density-chip"));
        assert!(html.contains("data-theme=\"light\""));
        assert!(html.contains("Advogada Teste"));
        assert!(html.contains("OAB/RS 000000"));
        assert!(!html.contains("🔥"));
    }

    #[test]
    fn segredo_aparece_mascarado_em_processos_e_publicacoes() {
        let mut app = App::default();
        app.navigate(Screen::Processos);
        app.selected_process = Some("proc-3".to_string());
        let html = render_app(&app);
        assert!(html.contains("Segredo de justiça"));
        assert!(!html.contains("Nome Protegido"));

        let mut app = App::default();
        app.navigate(Screen::Publicacoes);
        app.selected_publication = Some("pub-5".to_string());
        app.publication_filter = PublicationFilter::Treated;
        let html = render_app(&app);
        assert!(html.contains("Segredo de justiça"));
        assert!(html.contains("Decisão de demonstração sob segredo"));
        assert!(!html.contains("Nome Protegido"));
    }

    #[test]
    fn publicacoes_distinguem_leitura_tratamento_e_privacidade() {
        let mut app = App::default();
        app.navigate(Screen::Publicacoes);
        let html = render_app(&app);
        assert!(html.contains("Não lida"));
        assert!(!html.contains("badge is-read"), "lida é o caso padrão");
        assert!(html.contains(">Marcar como lida</button>"));
        assert!(html.contains("Particular"));
        assert!(html.contains("Não tratada"));
        assert!(html.contains("Em revisão"));
        assert!(html.contains("data-action=\"pub-filter\" data-value=\"unread\""));
        assert!(!html.contains("pub-4"));
    }

    #[test]
    fn filtros_de_publicacao_alteram_lista() {
        let mut app = App::default();
        app.navigate(Screen::Publicacoes);
        app.publication_filter = PublicationFilter::Unread;
        let html = render_app(&app);
        assert!(html.contains("Intimação de demonstração"));
        assert!(!html.contains("Notificação de demonstração"));
        let mut app = App::default();
        app.navigate(Screen::Publicacoes);
        app.publication_query = "inexistente-xyz".to_string();
        let html = render_app(&app);
        assert!(html.contains("Nenhuma publicação encontrada."));
    }

    #[test]
    fn tarefas_lista_e_kanban_renderizam() {
        let mut app = App::default();
        app.navigate(Screen::Tarefas);
        let html = render_app(&app);
        assert!(html.contains("task-list"));
        assert!(html.contains("data-change=\"task-status\""));
        app.set_task_mode(TaskViewMode::Kanban);
        let html = render_app(&app);
        assert!(html.contains("kanban"));
        assert!(html.contains("Quadro Kanban de tarefas"));
        assert!(html.contains("data-change=\"task-status\""));
        app.task_query = "inexistente".to_string();
        assert!(render_app(&app).contains("Nenhuma tarefa encontrada."));
    }

    #[test]
    fn erro_e_conflito_renderizam_alertas() {
        let mut app = App::default();
        app.report_conflict("revisão esperada 3, servidor em 4");
        let html = render_app(&app);
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains("Outra pessoa salvou antes de você."));
        assert!(html.contains("error-details"));
        assert!(html.contains("revisão esperada 3"));
        let mut app = App::default();
        app.report_error("tempo esgotado");
        assert!(render_app(&app).contains("tempo esgotado"));
        let mut app = App::default();
        app.api_unauthenticated("faça login");
        assert!(render_app(&app).contains("Entre na sua conta para acessar os dados"));
        let mut app = App::default();
        app.report_throttled("aguarde 30 segundos");
        let html = render_app(&app);
        assert!(html.contains("Muitas tentativas"));
        assert!(html.contains("aguarde 30 segundos"));
    }

    #[test]
    fn calculo_mostra_resultado_ou_erro_de_validacao() {
        let mut app = App::default();
        app.navigate(Screen::Calculos);
        app.calc_form.principal = "abc".to_string();
        app.submit_current_calc_form();
        let html = render_app(&app);
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains("value=\"abc\""));
        app.submit_calculation("10.000,00", "12", "1,00", "2,00", "10,00");
        let html = render_app(&app);
        assert!(html.contains("Memória de cálculo"));
        assert!(html.contains("Total"));
        assert!(html.contains("R$"));
    }

    #[test]
    fn integracoes_mostram_estado_honesto_da_api() {
        let mut app = App::default();
        app.navigate(Screen::Integracoes);
        let html = render_app(&app);
        assert!(html.contains("Conexão com o escritório"));
        assert!(html.contains("Verificar conexão"));
        app.begin_api_check();
        let boot_html = render_app(&app);
        assert!(boot_html.contains("Verificando conexão com o escritório"));
        assert!(
            !boot_html.contains("Modo demonstração"),
            "boot em CheckingApi não pode piscar Modo demonstração"
        );
        app.api_health_recorded(true);
        app.api_health_details(Some("READY".to_string()), Some("ok".to_string()));
        app.auth_signed_in(
            crate::api::AuthUser {
                username: "admin".to_string(),
                role: "admin".to_string(),
                ..crate::api::AuthUser::default()
            },
            Some("csrf-integracoes".to_string()),
        );
        app.api_state_loaded(crate::api::StateSummary {
            state_status: Some("READY".to_string()),
            revision: Some("9".to_string()),
            schema_version: Some(12),
            processes: 2,
            publications: 3,
            tasks: 1,
            agenda: 2,
            contacts: 4,
            ..crate::api::StateSummary::default()
        });
        let html = render_app(&app);
        assert!(html.contains("Conectado"));
        for internal in ["stateStatus", "storeStatus", "revisão 9", "processo(s)"] {
            assert!(
                !html.contains(internal),
                "detalhe interno na tela: {internal}"
            );
        }
        assert!(!html.contains("If-Match"));
        assert!(!html.contains("X-CSRF-Token"));
        assert!(!html.contains("/api/state"));

        let mut app = App::default();
        app.navigate(Screen::Integracoes);
        app.api_health_recorded(false);
        app.api_health_details(
            Some("RECOVERY_REQUIRED".to_string()),
            Some("degraded".to_string()),
        );
        app.api_authenticated();
        app.api_state_loaded(crate::api::StateSummary {
            state_status: Some("RECOVERY_REQUIRED".to_string()),
            message: Some("O ATRIUM encontrou um problema ao abrir os dados.".to_string()),
            ..crate::api::StateSummary::default()
        });
        let html = render_app(&app);
        for internal in ["RECOVERY_REQUIRED", "storeIntegrity", "degraded"] {
            assert!(
                !html.contains(internal),
                "detalhe interno na tela: {internal}"
            );
        }
        assert!(html.contains("encontrou um problema"));
        assert!(html.contains("role=\"alert\""));

        let mut app = App::default();
        app.navigate(Screen::Integracoes);
        app.api_health_recorded(true);
        app.auth_signed_in(
            crate::api::AuthUser {
                username: "admin".to_string(),
                role: "admin".to_string(),
                ..crate::api::AuthUser::default()
            },
            Some("csrf-new-install".to_string()),
        );
        app.api_state_loaded(crate::api::StateSummary {
            state_status: Some("NEW_INSTALL".to_string()),
            schema_version: Some(12),
            ..crate::api::StateSummary::default()
        });
        let html = render_app(&app);
        assert!(html.contains("Conectado, instalação nova"));
        assert!(!html.contains("NEW_INSTALL"));
        assert!(!html.contains("role=\"alert\""));
    }

    #[test]
    fn menu_movel_e_mais_indicam_secao_ativa() {
        let mut app = App::default();
        app.navigate(Screen::Processos);
        app.toggle_sidebar();
        let html = render_app(&app);
        assert!(html.contains("class=\"sidebar open\""));
        assert!(html.contains("sidebar-scrim"));
        assert!(html.contains("aria-expanded=\"true\""));
        assert!(html.contains("role=\"dialog\""));
        assert!(html.contains("aria-modal=\"true\""));
        assert!(html.contains("class=\"shell-main\" inert"));
        assert!(html.contains("class=\"mobile-nav\" aria-label=\"Navegação rápida\" inert"));
        let more_pos = html.find("aria-label=\"Mais áreas\"").expect("botão Mais");
        let more_slice = &html[more_pos..];
        assert!(more_slice.contains("aria-current=\"page\""));
    }

    #[test]
    fn rotas_e_chaves_parseiam() {
        assert_eq!(parse_screen_key("publicacoes"), Some(Screen::Publicacoes));
        assert_eq!(parse_screen_key("acesso"), Some(Screen::Acesso));
        assert_eq!(parse_screen_key("credenciais"), Some(Screen::Credenciais));
        assert_eq!(parse_screen_key("inexistente"), None);
        assert_eq!(
            parse_publication_filter("unread"),
            Some(PublicationFilter::Unread)
        );
        assert_eq!(parse_treatment("treated"), Some(Treatment::Treated));
        assert_eq!(parse_task_status("done"), Some(TaskStatus::Done));
        assert_eq!(parse_task_mode("kanban"), Some(TaskViewMode::Kanban));
        assert_eq!(parse_contact_role("all"), Some(None));
        assert_eq!(
            parse_contact_role("perito"),
            Some(Some(ContactRole::Perito))
        );
        assert_eq!(parse_auth_mode("setup"), Some(AuthMode::Setup));
        assert_eq!(parse_auth_mode("setup-verify"), Some(AuthMode::SetupVerify));
        assert_eq!(parse_auth_mode("x"), None);
    }

    #[test]
    fn card_de_dispositivos_confiaveis_so_com_sessao_e_com_escape() {
        let mut app = App::default();
        app.navigate(Screen::Acesso);
        assert!(!render_app(&app).contains("trusted-devices"));

        app.auth_signed_in(
            crate::api::AuthUser::default(),
            Some("csrf-sintetico".to_string()),
        );
        app.navigate(Screen::Acesso);
        app.trusted_devices_loaded(vec![crate::api::TrustedDeviceItem {
            id: "id\"><b>".to_string(),
            label: "<img src=x onerror=alert(1)>".to_string(),
            is_current: true,
            ..crate::api::TrustedDeviceItem::default()
        }]);
        let html = render_app(&app);
        assert!(html.contains("Dispositivos confiáveis"));
        assert!(html.contains("Este navegador"));
        assert!(html.contains("data-action=\"trusted-devices-revoke-all\""));
        assert!(html.contains("&lt;img src=x"));
        assert!(!html.contains("<img src=x") && !html.contains("id\"><b>"));

        app.session_expired("Sessão expirada (401).");
        let html = render_app(&app);
        assert!(!html.contains("trusted-devices") && !html.contains("img src=x"));
    }

    #[test]
    fn acesso_renderiza_formularios_por_etapa_sem_reexibir_segredos() {
        let mut app = App::default();
        app.navigate(Screen::Acesso);
        let html = render_app(&app);
        assert!(html.contains("data-form=\"auth\""));
        assert!(html.contains("data-mode=\"login\""));
        assert!(html.contains("auth-password"));
        assert!(!html.contains("value=\"senha"));

        app.set_auth_mode(AuthMode::Setup);
        app.auth_form.password = "senha-sintetica-nao-renderizar".to_string();
        let html = render_app(&app);
        assert!(html.contains("data-mode=\"setup\""));
        assert!(html.contains("auth-confirm-password"));
        assert!(!html.contains("senha-sintetica-nao-renderizar"));

        app.set_auth_mode(AuthMode::Totp);
        let html = render_app(&app);
        assert!(html.contains("data-mode=\"totp\""));
        assert!(html.contains("auth-totp"));

        app.set_auth_mode(AuthMode::Forgot);
        assert!(render_app(&app).contains("auth-identifier"));
        app.set_auth_mode(AuthMode::Reset);
        let html = render_app(&app);
        assert!(html.contains("auth-reset-token"));
        assert!(html.contains("auth-new-password"));
    }

    #[test]
    fn setup_em_duas_etapas_renderiza_desafio_codigo_skip_e_qr_seguro() {
        let mut app = App::default();
        app.navigate(Screen::Acesso);
        app.set_auth_mode(AuthMode::Setup);
        app.auth_form.bootstrap_token = "BOOTSTRAP-NAO-RENDERIZAR".to_string();
        let html = render_app(&app);
        assert!(html.contains("auth-bootstrap-token"));
        assert!(html.contains("Código de instalação"));
        assert!(html.contains("title=\"Definido em SETUP_BOOTSTRAP_TOKEN no servidor.\""));
        assert!(!html.contains("ATRIUM_BOOT_TOKEN"));
        assert!(!html.contains("BOOTSTRAP-NAO-RENDERIZAR"));
        assert!(html.contains("value=\"\""));
        assert!(html.contains("data-action=\"setup-preview\""));

        app.auth_form.password = "senha-sintetica".to_string();
        app.auth_setup_challenge(crate::api::SetupChallenge {
            setup_token: "SETUP-TOKEN-NAO-RENDERIZAR".to_string(),
            manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
            otpauth_url: "otpauth://totp/ATRIUM:ana?secret=JBSWY3DPEHPK3PXP".to_string(),
            expires_at_ms: Some(1_700_000_000_000),
            qr_data_url: Some("data:image/png;base64,QUJD".to_string()),
            demo_preview: false,
        });
        let html = render_app(&app);
        assert!(html.contains("data-mode=\"setup-verify\""));
        assert!(html.contains("Ative a verificação em duas etapas"));
        assert!(html.contains("id=\"setup-qr-svg-wrap\""));
        assert!(html.contains("class=\"qr-svg\""));
        assert!(html.contains("<details id=\"setup-manual-details\""));
        assert!(html.contains("id=\"setup-manual-secret\""));
        assert!(html.contains("JBSWY3DPEHPK3PXP"));
        assert!(html.contains("otpauth://totp/ATRIUM:ana"));
        assert!(html.contains("14/11/2023 22:13"));
        assert!(html.contains("auth-setup-code"));
        assert!(!html.contains("id=\"auth-skip-mfa\""));
        assert!(html.contains("id=\"setup-skip-mfa\""));
        assert!(html.contains("Continuar sem verificação em duas etapas"));
        assert!(html.contains("data-action=\"setup-skip-mfa\""));
        assert!(html.contains("data-action=\"setup-restart\""));
        assert!(!html.contains("SETUP-TOKEN-NAO-RENDERIZAR"));
        assert!(!html.contains("BOOTSTRAP-NAO-RENDERIZAR"));
        assert!(!html.contains("senha-sintetica"));

        // QR ausente/inválido não vira tag img.
        app.setup_challenge = Some(crate::api::SetupChallenge {
            setup_token: "tok".to_string(),
            manual_secret: String::new(),
            otpauth_url: String::new(),
            expires_at_ms: None,
            qr_data_url: None,
            demo_preview: false,
        });
        let html = render_app(&app);
        assert!(!html.contains("<img"));
        assert!(html.contains("auth-setup-code"));
        assert!(!html.contains("Válido até"));
        app.setup_challenge = Some(crate::api::SetupChallenge {
            setup_token: "tok".to_string(),
            manual_secret: "SEG".to_string(),
            otpauth_url: "otpauth://totp/X?secret=SEG".to_string(),
            expires_at_ms: None,
            qr_data_url: Some("data:text/html,<script>alert(1)</script>".to_string()),
            demo_preview: false,
        });
        let html = render_app(&app);
        assert!(!html.contains("<img"));
        assert!(!html.contains("<script>alert(1)</script>"));

        // Após autenticar, segredo/setupToken somem e recoveryCodes aparecem uma vez.
        app.auth_signed_in(
            crate::api::AuthUser {
                username: "ana".to_string(),
                display_name: "Ana Teste".to_string(),
                role: "master_admin".to_string(),
                ..crate::api::AuthUser::default()
            },
            Some("csrf-sintetico".to_string()),
        );
        app.set_recovery_codes(vec!["11111-22222".to_string()]);
        let html = render_app(&app);
        assert!(html.contains("Sua conta"));
        assert!(html.contains("Códigos de recuperação"));
        assert!(html.contains("11111-22222"));
        assert!(!html.contains("data-mode=\"setup-verify\""));
        assert!(!html.contains("setup-manual-secret"));
        assert!(!html.contains("csrf-sintetico"));
        app.dismiss_recovery_codes();
        let html = render_app(&app);
        assert!(!html.contains("11111-22222"));
        assert!(!html.contains("Códigos de recuperação"));
    }

    #[test]
    fn pre_visualizacao_demo_do_setup_e_rotulada_sem_fingir_servidor() {
        let mut app = App::default();
        app.navigate(Screen::Acesso);
        let html = render_app(&app);
        assert!(html.contains("Criar primeiro acesso"));
        app.set_auth_mode(AuthMode::Setup);
        let html = render_app(&app);
        assert!(html.contains("data-action=\"setup-preview\""));
        app.preview_setup_challenge();
        let html = render_app(&app);
        assert!(html.contains("Pré-visualização"));
        assert!(html.contains("demonstração"));
        assert!(html.contains("data-mode=\"setup-verify\""));
        assert!(html.contains("DEMO-NAO-USAR"));
        assert!(html.contains("auth-setup-code"));
        assert!(!html.contains("Sua conta"));
    }

    #[test]
    fn sessao_autenticada_mostra_perfil_e_saida_sem_token() {
        let mut app = App::default();
        app.navigate(Screen::Acesso);
        app.auth_signed_in(
            crate::api::AuthUser {
                username: "ana".to_string(),
                display_name: "Ana Teste".to_string(),
                email: "ana@example.test".to_string(),
                role: "admin".to_string(),
                oab: Some("123456".to_string()),
                oab_uf: Some("RS".to_string()),
                ..crate::api::AuthUser::default()
            },
            Some("csrf-nao-renderizar".to_string()),
        );
        let html = render_app(&app);
        assert!(html.contains("Sua conta"));
        assert!(html.contains("Ana Teste"));
        assert!(html.contains("OAB/RS 123456"));
        assert!(html.contains("data-action=\"logout\""));
        assert!(!html.contains("csrf-nao-renderizar"));
        assert!(!html.contains("data-form=\"auth\""));
    }

    #[test]
    fn credenciais_negam_sem_papel_e_mostram_formulario_em_preview() {
        let mut app = App::default();
        app.open_credentials_tab(CredentialsTab::Create);
        let html = render_app(&app);
        assert!(html.contains("Pré-visualização"));
        assert!(html.contains("data-form=\"credential\""));
        assert!(html.contains("credential-password"));
        assert!(html.contains("type=\"password\""));
        assert!(html.contains("credential-pfx-file"));
        assert!(!html.contains("/api/judicial/credentials"));
        assert!(!html.contains("X-CSRF-Token"));

        app.auth_signed_in(
            crate::api::AuthUser {
                username: "comum".to_string(),
                role: "associate".to_string(),
                ..crate::api::AuthUser::default()
            },
            None,
        );
        let html = render_app(&app);
        assert!(html.contains("Acesso restrito a administradores"));
        assert!(!html.contains("data-form=\"credential\""));
    }

    #[test]
    fn credenciais_listam_metadados_e_remocao_em_duas_etapas() {
        let mut app = App::default();
        app.navigate(Screen::Credenciais);
        app.credentials_loaded(vec![crate::api::CredentialMetadata {
            id: "cred-1".to_string(),
            label: "TJRS".to_string(),
            portal: "tjrs".to_string(),
            oab: "123456".to_string(),
            oab_uf: "RS".to_string(),
            has_pfx: true,
            has_totp: true,
            ..crate::api::CredentialMetadata::default()
        }]);
        app.request_credential_delete("cred-1");
        let html = render_app(&app);
        assert!(html.contains("<strong>TJRS</strong>"));
        assert!(html.contains("Certificado e autenticador"));
        assert!(html.contains("Confirmar remoção"));
        assert!(html.contains("Cancelar"));
    }

    #[test]
    fn campos_de_credencial_escapam_html_no_value() {
        let payload = "x\"><img src=x onerror=alert(1)><input value=\"";
        let mut app = App::default();
        app.open_credentials_tab(CredentialsTab::Create);
        app.credential_draft.label = payload.to_string();
        app.credential_draft.oab = payload.to_string();
        app.credential_draft.oab_uf = payload.to_string();
        let html = render_app(&app);
        assert!(
            !html.contains("<img"),
            "payload de credencial não pode virar tag"
        );
        assert!(html.contains("&quot;&gt;&lt;img"));
        assert!(!html.contains("value=\"x\">"));
    }

    #[test]
    fn id_de_credencial_malicioso_e_escapado_na_lista() {
        let mut app = App::default();
        app.navigate(Screen::Credenciais);
        app.credentials_loaded(vec![crate::api::CredentialMetadata {
            id: "c\"><img src=x onerror=alert(1)>".to_string(),
            label: "TJRS".to_string(),
            portal: "tjrs".to_string(),
            ..crate::api::CredentialMetadata::default()
        }]);
        let html = render_app(&app);
        assert!(!html.contains("<img"), "id do backend não pode virar tag");
        assert!(html.contains("&quot;&gt;&lt;img"));
    }

    #[test]
    fn qr_e_uri_da_api_sao_exibidos_uma_vez_e_escapados() {
        let mut app = App::default();
        app.navigate(Screen::Credenciais);
        app.credential_submitted(None, Some("data:image/png;base64,QUJD".to_string()), None);
        let html = render_app(&app);
        assert!(html.contains("src=\"data:image/png;base64,QUJD\""));
        assert!(html.contains("Leia no autenticador"));
        app.credential_submitted(None, None, Some("otpauth://totp/X?secret=ABC".to_string()));
        let html = render_app(&app);
        assert!(html.contains("Código para o autenticador"));
        assert!(html.contains("otpauth://totp/X?secret=ABC"));
        app.dismiss_credential_feedback();
        assert!(!render_app(&app).contains("otpauth://totp/X"));
    }

    #[test]
    fn b1_next_agenda_payload_html_css_e_escapado_no_dashboard() {
        let payload = "0<style>body{display:none}</style><button data-action=\"logout\">x</button>";
        let dto: crate::api::StateDto = serde_json::from_value(serde_json::json!({
            "agenda": [
                {
                    "id": "ag-xss",
                    "title": "Compromisso malicioso",
                    "date": payload,
                    "status": "Audiência"
                }
            ]
        }))
        .expect("StateDto");
        let mut app = App {
            data: dto.to_view_data(),
            ..App::default()
        };
        app.navigate(Screen::Dashboard);
        let html = render_app(&app);
        assert!(
            !html.contains("<style>body{display:none}</style>"),
            "payload <style> não pode aparecer sem escape no Dashboard"
        );
        assert!(
            !html.contains("<button data-action=\"logout\">x</button>"),
            "payload data-action não pode aparecer sem escape no Dashboard"
        );
        assert!(html.contains("&lt;style&gt;body{display:none}&lt;/style&gt;"));
        assert!(html.contains("&lt;button data-action=&quot;logout&quot;&gt;x&lt;/button&gt;"));
    }

    #[test]
    fn b2_sigilo_oficial_e_propagacao_mascaram_html_e_busca() {
        let dto: crate::api::StateDto = serde_json::from_value(serde_json::json!({
            "processes": [
                {
                    "id": "proc-segredo-1",
                    "number": "5001234-56.2025.8.21.0001",
                    "client": "Cliente Ultra Confidencial Alpha",
                    "opposing": "Parte Adversa Secreta Alpha",
                    "court": "TJRS",
                    "segredoJustica": true
                },
                {
                    "id": "proc-sigilo-num",
                    "number": "5009999-11.2025.8.21.0001",
                    "client": "Cliente Nivel Um Beta",
                    "opposing": "Parte Nivel Um Beta",
                    "court": "TJRS",
                    "nivelSigilo": 1
                },
                {
                    "id": "proc-sigilo-str",
                    "number": "5008888-22.2025.8.21.0001",
                    "client": "Cliente Nivel Dois Gama",
                    "opposing": "Parte Nivel Dois Gama",
                    "court": "TJRS",
                    "nivelSigilo": "2"
                },
                {
                    "id": "proc-domicilio",
                    "number": "5007777-33.2025.8.21.0001",
                    "client": "Cliente Domicilio Delta",
                    "opposing": "Parte Domicilio Delta",
                    "court": "TJRS",
                    "domicilioMeta": { "segredoJustica": true }
                }
            ],
            "intimations": [
                {
                    "id": "pub-prop-cnj",
                    "processNumber": "50012345620258210001",
                    "client": "Cliente Ultra Confidencial Alpha",
                    "description": "Intimação vinculada ao CNJ",
                    "court": "TJRS"
                },
                {
                    "id": "pub-domicilio-nivel",
                    "processNumber": "5006666-44.2025.8.21.0001",
                    "client": "Cliente Domicilio Nivel Epsilon",
                    "description": "Intimação com domicilioMeta.nivelSigilo",
                    "court": "TJRS",
                    "domicilioMeta": { "nivelSigilo": "3" }
                }
            ],
            "tasks": [
                {
                    "id": "task-prop-id",
                    "title": "Petição urgente",
                    "processId": "proc-segredo-1",
                    "client": "Cliente Ultra Confidencial Alpha"
                },
                {
                    "id": "task-prop-cnj",
                    "title": "Revisar despacho",
                    "process": "5009999-11.2025.8.21.0001",
                    "client": "Cliente Nivel Um Beta"
                },
                {
                    "id": "task-direct-secret",
                    "title": "Conferir sigilo",
                    "client": "Cliente Direto Zeta",
                    "isSecret": true
                }
            ]
        }))
        .expect("StateDto");

        let mut app = App {
            data: dto.to_view_data(),
            ..App::default()
        };

        // Todos os processos, publicações e tarefas devem estar sob sigilo.
        assert!(app.data.processes.iter().all(|p| p.secrecy));
        assert!(app.data.publications.iter().all(|p| p.secrecy));
        assert!(app.data.tasks.iter().all(|t| t.secrecy));

        let forbidden_names = [
            "Cliente Ultra Confidencial Alpha",
            "Parte Adversa Secreta Alpha",
            "Cliente Nivel Um Beta",
            "Parte Nivel Um Beta",
            "Cliente Nivel Dois Gama",
            "Parte Nivel Dois Gama",
            "Cliente Domicilio Delta",
            "Parte Domicilio Delta",
            "Cliente Domicilio Nivel Epsilon",
            "Cliente Direto Zeta",
        ];

        // Nenhum nome pode vazar nas telas de Processos, Publicações ou Tarefas.
        for screen in [Screen::Processos, Screen::Publicacoes, Screen::Tarefas] {
            app.navigate(screen);
            let html = render_app(&app);
            for name in &forbidden_names {
                assert!(
                    !html.contains(name),
                    "nome sigiloso '{name}' vazou na tela {screen:?}"
                );
            }
            assert!(html.contains(crate::model::SECRET_LABEL));
        }

        // Busca client-side não pode encontrar nenhum registro pelo nome real.
        app.process_query = "Ultra Confidencial".to_string();
        assert!(app.filtered_processes().is_empty());
        app.publication_query = "Domicilio Nivel Epsilon".to_string();
        assert!(app.filtered_publications().is_empty());
        app.task_query = "Cliente Direto Zeta".to_string();
        assert!(app.filtered_tasks().is_empty());
    }

    #[test]
    fn r2_b1_sigilo_em_agenda_e_contatos_direto_e_propagado() {
        let dto: crate::api::StateDto = serde_json::from_value(serde_json::json!({
            "processes": [
                {
                    "id": "proc-ag-1",
                    "number": "5001111-11.2025.8.21.0001",
                    "client": "Cliente Agenda Propagado ID",
                    "court": "TJRS",
                    "segredoJustica": true
                },
                {
                    "id": "proc-ag-2",
                    "number": "5002222-22.2025.8.21.0001",
                    "client": "Cliente Agenda Propagado CNJ",
                    "court": "TJRS",
                    "nivelSigilo": 2
                }
            ],
            "agenda": [
                {
                    "id": "ag-direct-flag",
                    "title": "Audiência com Cliente Direto Agenda",
                    "date": "2026-12-21",
                    "status": "Audiência",
                    "client": "Cliente Direto Agenda",
                    "segredoJustica": true
                },
                {
                    "id": "ag-direct-nivel",
                    "title": "Reunião Sigilo Nivel",
                    "date": "2026-12-22",
                    "status": "Reunião",
                    "notes": "Detalhe Nivel Agenda",
                    "nivelSigilo": 1
                },
                {
                    "id": "ag-direct-domicilio",
                    "title": "Atendimento Domicilio Agenda",
                    "date": "2026-12-23",
                    "status": "Atendimento",
                    "client": "Cliente Domicilio Agenda",
                    "domicilioMeta": { "segredoJustica": true }
                },
                {
                    "id": "ag-prop-id",
                    "title": "Despacho Processo ID",
                    "date": "2026-12-24",
                    "status": "Compromisso",
                    "processId": "proc-ag-1",
                    "client": "Cliente Agenda Propagado ID"
                },
                {
                    "id": "ag-prop-cnj",
                    "title": "Sustentação Processo CNJ",
                    "date": "2026-12-25",
                    "status": "Sustentação",
                    "process": "50022222220258210001",
                    "client": "Cliente Agenda Propagado CNJ"
                }
            ],
            "contacts": [
                {
                    "id": "ct-direct-flag",
                    "name": "Contato Sigiloso Direto",
                    "email": "sigilo.direto@example.test",
                    "phone": "(51) 98888-1111",
                    "type": "cliente",
                    "notes": "Nota Confidencial Direta",
                    "segredoJustica": true
                },
                {
                    "id": "ct-direct-nivel",
                    "name": "Contato Nivel Sigilo",
                    "email": "sigilo.nivel@example.test",
                    "phone": "(51) 98888-2222",
                    "type": "testemunha",
                    "nivelSigilo": "3"
                },
                {
                    "id": "ct-prop-cnj",
                    "name": "Contato Propagado CNJ",
                    "email": "sigilo.cnj@example.test",
                    "phone": "(51) 98888-3333",
                    "type": "cliente",
                    "relatedProcessNumbers": ["5001111-11.2025.8.21.0001"]
                }
            ]
        }))
        .expect("StateDto");

        let mut app = App {
            data: dto.to_view_data(),
            ..App::default()
        };

        assert!(app.data.agenda.iter().all(|a| a.secrecy));
        assert!(app.data.contacts.iter().all(|c| c.secrecy));

        let forbidden_agenda = [
            "Cliente Direto Agenda",
            "Detalhe Nivel Agenda",
            "Cliente Domicilio Agenda",
            "Cliente Agenda Propagado ID",
            "Cliente Agenda Propagado CNJ",
            "Audiência com Cliente Direto Agenda",
            "Reunião Sigilo Nivel",
            "Atendimento Domicilio Agenda",
            "Despacho Processo ID",
            "Sustentação Processo CNJ",
        ];
        for screen in [Screen::Dashboard, Screen::Agenda] {
            app.navigate(screen);
            let html = render_app(&app);
            for secret in &forbidden_agenda {
                assert!(
                    !html.contains(secret),
                    "dado sigiloso de agenda '{secret}' vazou na tela {screen:?}"
                );
            }
            if screen == Screen::Agenda {
                assert!(html.contains(crate::model::SECRET_LABEL));
            }
        }

        let forbidden_contacts = [
            "Contato Sigiloso Direto",
            "sigilo.direto@example.test",
            "98888-1111",
            "Nota Confidencial Direta",
            "Contato Nivel Sigilo",
            "sigilo.nivel@example.test",
            "98888-2222",
            "Contato Propagado CNJ",
            "sigilo.cnj@example.test",
            "98888-3333",
        ];
        app.navigate(Screen::Contatos);
        let contacts_html = render_app(&app);
        for secret in &forbidden_contacts {
            assert!(
                !contacts_html.contains(secret),
                "dado sigiloso de contato '{secret}' vazou na tela Contatos"
            );
        }
        assert!(contacts_html.contains(crate::model::SECRET_LABEL));

        // Busca client-side nunca casa texto real sob sigilo.
        for q in [
            "Cliente Direto Agenda",
            "Detalhe Nivel Agenda",
            "Cliente Agenda Propagado ID",
            "Cliente Agenda Propagado CNJ",
        ] {
            app.agenda_query = q.to_string();
            assert!(
                app.filtered_agenda().is_empty(),
                "filtered_agenda não deve casar '{q}'"
            );
        }
        for q in [
            "Contato Sigiloso Direto",
            "sigilo.direto@example.test",
            "98888-1111",
            "Contato Nivel Sigilo",
            "sigilo.cnj@example.test",
        ] {
            app.contact_query = q.to_string();
            assert!(
                app.filtered_contacts().is_empty(),
                "filtered_contacts não deve casar '{q}'"
            );
        }
    }

    #[test]
    fn atualizacoes_sem_feed_explicam_o_motivo_na_tela_de_integracoes() {
        let mut app = App::default();
        app.navigate(Screen::Integracoes);
        app.auth_signed_in(
            crate::api::AuthUser {
                username: "admin".to_string(),
                role: "admin".to_string(),
                ..crate::api::AuthUser::default()
            },
            Some("csrf-updates".to_string()),
        );
        app.system_updates_loaded(crate::api::SystemUpdateStatus {
            current_version: "0.1.0-beta.2".to_string(),
            platform: "windows-x64".to_string(),
            managed_install: true,
            channel: "beta".to_string(),
            auto_update_enabled: true,
            check_interval_minutes: 360,
            feed_configured: false,
            keys_configured: true,
            ..crate::api::SystemUpdateStatus::default()
        });
        let html = render_app(&app);
        assert!(html.contains("Atualizações do aplicativo"));
        assert!(
            html.contains("não tem um endereço de atualizações"),
            "a tela deve explicar por que a verificação está indisponível: {html}"
        );
        assert!(
            html.contains("Reinstale pelo instalador oficial"),
            "a orientação deve dizer como resolver"
        );
    }

    #[test]
    fn classe7_render_app_conectado_sem_sessao_renderiza_apenas_acesso_sem_vazar_dados() {
        let mut app = App::default();
        app.api_health_recorded(true);
        app.auth_checked = true;
        app.auth_signed_in(
            crate::api::AuthUser {
                username: "adv.teste".to_string(),
                display_name: "Dra. Teste".to_string(),
                role: "admin".to_string(),
                ..crate::api::AuthUser::default()
            },
            Some("csrf-teste".to_string()),
        );
        let loaded = crate::api::parse_state(
            r#"{
                "stateStatus": "READY",
                "revision": "rev-1",
                "schemaVersion": 12,
                "state": {
                    "schemaVersion": 12,
                    "processes": [{"id": "p1", "number": "00011112220268210001", "client": "Cliente Confidencial Omega", "court": "TJRS"}],
                    "intimations": [{"id": "i1", "title": "Publicação Confidencial Omega", "unread": true, "treatmentStatus": "untreated"}],
                    "tasks": [{"id": "t1", "title": "Tarefa Confidencial Omega", "client": "Cliente Confidencial Omega", "status": "pendente"}],
                    "agenda": [{"id": "a1", "date": "2026-09-01", "title": "Audiência Confidencial Omega"}],
                    "contacts": [{"id": "c1", "name": "Contato Confidencial Omega", "email": "omega@cliente.test"}]
                }
            }"#,
        )
        .expect("estado");
        app.api_loaded_state(loaded);
        app.navigate(Screen::Processos);
        let authed_html = render_app(&app);
        assert!(authed_html.contains("Cliente Confidencial Omega"));

        // Expiração 401: nenhum dado do usuário pode permanecer no DOM #app.
        app.session_expired("Sessão expirada (401).");
        for screen in [
            Screen::Dashboard,
            Screen::Processos,
            Screen::Publicacoes,
            Screen::Tarefas,
            Screen::Agenda,
            Screen::Contatos,
            Screen::Calculos,
        ] {
            app.navigate(screen);
            let html = render_app(&app);
            assert!(
                html.contains("data-screen=\"acesso\""),
                "conectado sem sessão deve renderizar tela acesso mesmo após navigate({screen:?})"
            );
            assert!(html.contains("data-form=\"auth\""));
            for forbidden in [
                "Cliente Confidencial Omega",
                "Publicação Confidencial Omega",
                "Tarefa Confidencial Omega",
                "Audiência Confidencial Omega",
                "Contato Confidencial Omega",
                "omega@cliente.test",
            ] {
                assert!(
                    !html.contains(forbidden),
                    "dado sensível '{forbidden}' vazou no HTML após session_expired em {screen:?}"
                );
            }
            assert!(
                render_list_region(&app).is_none(),
                "render_list_region deve retornar None quando conectado e não autenticado"
            );
        }
    }
}
