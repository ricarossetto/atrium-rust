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
    format_file_size, format_timestamp_ms_utc, invite_status_label, role_display_label,
    step_up_scope_label, summarize_cnis_link, user_status_label, StateSummary,
    ADMIN_ASSIGNABLE_ROLES, ADMIN_USER_STATUSES, CALCULATION_KINDS, CREDENTIAL_PORTALS,
    DIAGNOSE_PORTALS, MEMORIAL_CALCULATION_KINDS, STEP_UP_SCOPES,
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

fn push_pagination_bar(out: &mut String, region: &str, shown: usize, total: usize) {
    if total == 0 {
        return;
    }
    let _ = write!(
        out,
        "<div class=\"list-pagination\" data-pagination-region=\"{region}\">\
         <span class=\"muted list-pagination-count\">Exibindo {shown} de {total}</span>"
    );
    if shown < total {
        let _ = write!(
            out,
            "<button type=\"button\" id=\"load-more-{region}\" \
             class=\"button button-secondary button-small\" data-action=\"load-more\" \
             data-value=\"{region}\">Carregar mais 50</button>"
        );
    }
    out.push_str("</div>");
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
                "<span class=\"nav-badge\" aria-label=\"{} pendente(s)\">{count}</span>",
                escape_html(screen.label())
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
    let density_chip = if app.density_basic {
        "<span class=\"brand-density-chip\" aria-hidden=\"true\">Basic</span>"
    } else {
        ""
    };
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
        <div class=\"brand\">\
          <span class=\"brand-mark\" aria-hidden=\"true\">{emblem}</span>\
          <span class=\"brand-text\"><strong>ATRIUM</strong><small>escritório jurídico</small></span>\
          {density_chip}\
          <button type=\"button\" id=\"sidebar-close\" class=\"icon-button sidebar-close\" \
            data-action=\"menu\" aria-label=\"Fechar navegação\">{close_icon}</button>\
        </div>\
        <nav class=\"side-nav\" aria-label=\"Áreas do escritório\">\
          <p class=\"nav-group-title\">Visão geral</p>\
          {dashboard}\
          <p class=\"nav-group-title\">Trabalho</p>\
          {processes}{publications}{tasks}{agenda}\
          <p class=\"nav-group-title\">Relacionamento e gestão</p>\
          {contacts}{calculations}\
          <p class=\"nav-group-title\">Sistema</p>\
          {integrations}{credentials}{admin_nav}{access}\
        </nav>\
        <div class=\"sidebar-user\">\
          <p><strong>{user}</strong></p><p>{oab}</p><p>{email}</p>\
          <p class=\"sidebar-source\">{source}</p>\
        </div>\
        </aside>",
        open_class = open_class,
        dialog_attrs = dialog_attrs,
        emblem = icon("emblem"),
        close_icon = icon("close"),
        density_chip = density_chip,
        dashboard = nav_button(app, Screen::Dashboard, None),
        processes = nav_button(app, Screen::Processos, None),
        publications = nav_button(app, Screen::Publicacoes, Some(untreated)),
        tasks = nav_button(app, Screen::Tarefas, Some(app.open_task_count())),
        agenda = nav_button(app, Screen::Agenda, None),
        contacts = nav_button(app, Screen::Contatos, None),
        calculations = nav_button(app, Screen::Calculos, None),
        integrations = nav_button(app, Screen::Integracoes, None),
        credentials = credentials_nav,
        admin_nav = admin_nav,
        access = nav_button(app, Screen::Acesso, None),
        user = escape_html(&app.displayed_user_name()),
        oab = escape_html(&app.displayed_oab()),
        email = escape_html(&app.displayed_email()),
        source = escape_html(app.source.label()),
    )
}

fn topbar(app: &App) -> String {
    let (theme_icon, theme_label) = match app.theme {
        Theme::Light => ("theme-dark", "Ativar tema escuro"),
        Theme::Dark => ("theme-light", "Ativar tema claro"),
    };
    let density_chip = if app.density_basic {
        "<span class=\"density-chip\"><span aria-hidden=\"true\">Basic</span>\
          <span class=\"sr-only\">densidade Basic em uso</span></span>"
    } else {
        ""
    };
    let session_control = match &app.auth_user {
        Some(user) => format!(
            "<span class=\"session-chip\"><strong>{name}</strong><span class=\"muted\">{role}</span></span>\
             <button type=\"button\" id=\"logout\" class=\"icon-button\" data-action=\"logout\" \
             aria-label=\"Sair da sessão\" title=\"Sair da sessão\">{icon}</button>",
            name = escape_html(&user.label()),
            role = escape_html(&user.role_label()),
            icon = icon("logout"),
        ),
        None => format!(
            "<button type=\"button\" id=\"go-access\" class=\"button button-secondary button-small\" \
             data-action=\"navigate\" data-screen=\"acesso\">{icon} Entrar</button>",
            icon = icon("login"),
        ),
    };
    let workspace_chip = if app.is_authenticated() {
        match app.active_workspace() {
            Some(ws) => format!(
                "<span id=\"workspace-chip\" class=\"workspace-chip\" title=\"Workspace ativo\">{name}</span>",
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
        "Fechar busca global"
    } else {
        "Abrir busca global"
    };
    let search_bar = format!(
        "<form class=\"topbar-search\" data-form=\"global-search\" role=\"search\" novalidate>\
         <label for=\"global-search-input\" class=\"sr-only\">Busca global no escritório</label>\
         <input id=\"global-search-input\" name=\"q\" type=\"search\" \
         data-input=\"global-search-query\" value=\"{query}\" \
         placeholder=\"Buscar no escritório…\" autocomplete=\"off\" spellcheck=\"false\"{boot_disabled}>\
         <button type=\"submit\" id=\"global-search-submit\" class=\"button button-secondary button-small\" \
         data-action=\"global-search-submit\"{boot_disabled}>Buscar</button></form>",
        query = escape_html(&app.global_search_query),
    );
    format!(
        "<header class=\"topbar{search_open_cls}\">\
        <button type=\"button\" id=\"menuToggle\" class=\"icon-button topbar-menu\" \
          data-action=\"menu\" aria-label=\"{menu_label}\" \
          aria-expanded=\"{expanded}\" aria-controls=\"sidebar\"{boot_disabled}>{menu}</button>\
        <p class=\"topbar-title\">{title}</p>\
        {density_chip}\
        {search_bar}\
        <span class=\"topbar-spacer\"></span>\
        <button type=\"button\" id=\"mobile-search-toggle\" class=\"icon-button topbar-search-toggle\" \
          data-action=\"toggle-mobile-search\" aria-label=\"{search_toggle_label}\" \
          aria-expanded=\"{search_expanded}\"{boot_disabled}>{search_icon}</button>\
        {workspace_chip}\
        <span class=\"source-badge\" role=\"status\">{source}</span>\
        {session_control}\
        <button type=\"button\" id=\"theme-toggle\" class=\"icon-button\" data-action=\"toggle-theme\" \
          aria-label=\"{theme_label}\" title=\"{theme_label}\">{icon}</button>\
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
        title = escape_html(app.screen.label()),
        density_chip = density_chip,
        search_bar = search_bar,
        workspace_chip = workspace_chip,
        source = escape_html(app.source.label()),
        session_control = session_control,
        theme_label = theme_label,
        icon = icon(theme_icon),
    )
}

fn banners(app: &App) -> String {
    let mut html = String::new();
    if is_booting(app) {
        return html;
    }
    if app.source == DataSource::Demo {
        html.push_str(
            "<section class=\"banner is-demo\" role=\"status\"><span>\
             <strong>Modo demonstração.</strong> Dados sintéticos para avaliação local; nenhuma \
             consulta externa ou gravação no servidor é realizada pelas telas.</span></section>",
        );
    }
    match &app.load {
        LoadState::CheckingApi => {
            html.push_str(
                "<section class=\"banner is-info\" role=\"status\" aria-busy=\"true\"><span>\
                 Verificando conexão com o escritório…</span></section>",
            );
        }
        LoadState::ApiReady => {
            // Indicador discreto na barra lateral já informa a conexão ativa;
            // metadados técnicos ficam recolhidos em Integrações → Detalhes técnicos.
        }
        LoadState::Error(detail) => {
            let reload = if app.source == DataSource::Api {
                "<div class=\"banner-actions\"><button type=\"button\" id=\"reload-state\" \
                 class=\"button button-secondary button-small\" data-action=\"reload-state\">\
                 Recarregar dados</button></div>"
            } else {
                ""
            };
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><div><span><strong>Não foi \
                 possível carregar os dados do escritório.</strong> Os registros atuais não foram \
                 alterados.</span><details class=\"error-details\"><summary>Detalhes técnicos\
                 </summary><p>{detail}</p></details></div>{reload}</section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Conflict(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><div><span><strong>Conflito de \
                 atualização.</strong> Outra alteração foi salva antes da sua; nada foi \
                 sobrescrito. Recarregue os dados antes de continuar.</span>\
                 <details class=\"error-details\"><summary>Detalhes técnicos</summary>\
                 <p>{detail}</p></details></div>\
                 <div class=\"banner-actions\"><button type=\"button\" id=\"reload-state\" \
                 class=\"button button-secondary button-small\" data-action=\"reload-state\">\
                 Recarregar dados</button></div></section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Unauthorized(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-warning\" role=\"alert\"><div><span><strong>Sessão \
                 não autenticada.</strong> Entre na sua conta para acessar e salvar os dados do \
                 escritório.</span><details class=\"error-details\"><summary>Detalhes técnicos\
                 </summary><p>{detail}</p></details></div></section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Throttled(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><div><span><strong>Muitas \
                 tentativas em pouco tempo.</strong> Aguarde alguns instantes antes de tentar \
                 novamente; nada foi confirmado.</span><details class=\"error-details\">\
                 <summary>Detalhes técnicos</summary><p>{detail}</p></details></div></section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::DemoReady => {
            if let Some(detail) = &app.api.detail {
                html.push_str(&format!(
                    "<section class=\"banner is-notice\" role=\"status\"><span><strong>Sondagem do \
                     backend:</strong> {}</span></section>",
                    escape_html(detail)
                ));
            }
        }
    }
    if app.screen != Screen::Acesso {
        if let Some(error) = &app.auth_error {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Acesso:</strong> \
                 {}</span></section>",
                escape_html(error)
            ));
        }
    }
    if let Some(notice) = &app.auth_notice {
        html.push_str(&format!(
            "<section class=\"banner is-notice\" role=\"status\"><span>{}</span></section>",
            escape_html(notice)
        ));
    }
    if let Some(notice) = &app.notice {
        html.push_str(&format!(
            "<section class=\"banner is-notice\" role=\"status\"><span>{}</span>\
             <button type=\"button\" id=\"dismiss-notice\" class=\"banner-dismiss\" data-action=\"dismiss-notice\" \
             aria-label=\"Dispensar aviso\">{}</button></section>",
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
    let inert = if app.sidebar_open { " inert" } else { "" };
    format!(
        "<nav class=\"mobile-nav\" aria-label=\"Navegação rápida\"{inert}>\
         {today}{tasks}{publications}{agenda}\
         <button type=\"button\" id=\"mobile-nav-more\" class=\"mobile-nav-item{more_class}\" \
           data-action=\"menu\" aria-label=\"Mais áreas\" aria-expanded=\"{expanded}\" \
           aria-controls=\"sidebar\"{more_current}>{more}<span>Mais</span></button>\
         </nav>",
        inert = inert,
        today = item(Screen::Dashboard, "Hoje"),
        tasks = item(Screen::Tarefas, "Tarefas"),
        publications = item(Screen::Publicacoes, "Diário"),
        agenda = item(Screen::Agenda, "Agenda"),
        more_class = more_class,
        expanded = app.sidebar_open,
        more = icon("more"),
        more_current = more_current,
    )
}

fn page_head(app: &App, kicker: &str, title: &str, description: &str) -> String {
    format!(
        "<div class=\"page-head\"><div><p class=\"kicker\">{kicker}</p>\
         <h1 id=\"page-title\" tabindex=\"-1\">{title}</h1>\
         <p class=\"page-description\">{description}</p></div>\
         <p class=\"page-path\">{path}</p></div>",
        kicker = escape_html(kicker),
        title = escape_html(title),
        description = escape_html(description),
        path = escape_html(app.screen.path()),
    )
}

fn empty_state(title: &str, message: &str) -> String {
    format!(
        "<div class=\"empty-state\">{icon}<div><strong>{title}</strong><p>{message}</p></div></div>",
        icon = icon("info"),
        title = escape_html(title),
        message = escape_html(message),
    )
}

/// Texto de origem para mensagens de vazio (nunca chama dados reais de demo).
fn origin_label(app: &App) -> &'static str {
    match app.source {
        DataSource::Demo => "nos dados sintéticos",
        DataSource::Api => "nos dados recebidos do backend",
    }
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

fn treatment_icon(treatment: Treatment) -> &'static str {
    match treatment {
        Treatment::Untreated => "status-untreated",
        Treatment::InReview => "status-in-review",
        Treatment::Treated => "status-treated",
        Treatment::Discarded => "status-discarded",
    }
}

fn treatment_badge(treatment: Treatment) -> String {
    let tone = match treatment {
        Treatment::Untreated => "warning",
        Treatment::InReview => "info",
        Treatment::Treated => "success",
        Treatment::Discarded => "neutral",
    };
    format!(
        "<span class=\"badge is-{tone}\">{icon}<span>{label}</span></span>",
        icon = icon(treatment_icon(treatment)),
        label = escape_html(treatment.label()),
    )
}

fn read_badge(read: bool) -> String {
    if read {
        format!(
            "<span class=\"badge is-read\">{icon}<span>Lida</span></span>",
            icon = icon("eye")
        )
    } else {
        format!(
            "<span class=\"badge is-unread\">{icon}<span>Não lida</span></span>",
            icon = icon("eye-off")
        )
    }
}

fn privacy_badges(particular: bool, secrecy: bool) -> String {
    let mut html = String::new();
    if particular {
        html.push_str(&format!(
            "<span class=\"badge is-info\">{icon}<span>Particular</span></span>",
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
            "<span class=\"badge is-warning\">{icon}<span>Prazo declarado: {}</span></span>",
            escape_html(&format_date_br(value)),
            icon = icon("warning")
        ),
        _ => String::new(),
    }
}

fn schema_label(summary: &StateSummary) -> String {
    summary
        .schema_version
        .map(|value| value.to_string())
        .unwrap_or_else(|| "n/d".to_string())
}

/// Texto honesto do envelope `/api/state`: distingue estado pronto,
/// instalação nova e estados de recuperação/versão incompatível.
pub fn state_summary_label(summary: &StateSummary) -> String {
    let status = summary
        .normalized_status()
        .unwrap_or_else(|| "sem stateStatus".to_string());
    if summary.is_new_install() {
        return format!(
            "stateStatus={status} (instalação nova; nenhum estado persistido) · schema {}",
            schema_label(summary)
        );
    }
    if summary.is_unavailable_status() {
        return format!(
            "stateStatus={status} · {}",
            summary
                .message
                .clone()
                .unwrap_or_else(|| "sem mensagem detalhada".to_string())
        );
    }
    format!(
        "stateStatus={status} · schema {} · revisão {} · {}",
        schema_label(summary),
        summary
            .revision
            .clone()
            .unwrap_or_else(|| "n/d".to_string()),
        summary.counts_label()
    )
}

fn health_status_label(app: &App) -> String {
    let store_status = app
        .api
        .store_status
        .as_deref()
        .map(|value| format!(" · storeStatus={value}"))
        .unwrap_or_default();
    let store_integrity = app
        .api
        .store_integrity
        .as_deref()
        .map(|value| format!(" · storeIntegrity={value}"))
        .unwrap_or_default();
    match app.api.health_ok {
        Some(true)
            if app
                .api
                .store_status
                .as_deref()
                .is_some_and(|status| status.trim().eq_ignore_ascii_case("NEW_INSTALL")) =>
        {
            format!("ok=true (instalação nova){store_status}{store_integrity}")
        }
        Some(true) if app.api.store_status.is_some() => {
            format!("ok=true (operacional){store_status}{store_integrity}")
        }
        Some(true) => "ok=true (storeStatus não informado)".to_string(),
        Some(false) => format!("resposta degradada/falha{store_status}{store_integrity}"),
        None => "não confirmada".to_string(),
    }
}

fn dashboard(app: &App) -> String {
    let untreated = app.untreated_count();
    let unread = app.unread_count();
    let open_tasks = app.open_task_count();
    let fatal = app.fatal_open_task_count();
    let next_agenda = app
        .next_agenda_item()
        .map(|item| format_date_br(&item.date))
        .unwrap_or_else(|| "Sem compromissos futuros".to_string());
    let total_tasks = app.data.tasks.len();
    let done_tasks = total_tasks.saturating_sub(open_tasks);
    let done_pct = (done_tasks * 100).checked_div(total_tasks).unwrap_or(0);
    let mut html = page_head(
        app,
        "Visão geral",
        "Dashboard",
        "O que exige atenção hoje, com estado verdadeiro e visível.",
    );
    html.push_str(&format!(
        "<section class=\"metric-grid\" aria-label=\"Indicadores\">\
        <article class=\"metric-card\">{icon_pub}<p class=\"metric-label\">Publicações não tratadas</p>\
        <p class=\"metric-value\">{untreated}</p>\
        <button type=\"button\" class=\"button button-secondary\" data-action=\"navigate\" \
         data-screen=\"publicacoes\">Ver publicações</button></article>\
        <article class=\"metric-card\">{icon_eye}<p class=\"metric-label\">Não lidas no ATRIUM</p>\
        <p class=\"metric-value\">{unread}</p>\
        <p class=\"metric-hint\">Leitura é distinta de tratamento e de ciência judicial.</p></article>\
        <article class=\"metric-card\">{icon_tasks}<p class=\"metric-label\">Tarefas abertas</p>\
        <p class=\"metric-value\">{open_tasks}</p><p class=\"metric-hint\">{fatal} com prazo fatal declarado</p>\
        <div class=\"v2-progress\" role=\"progressbar\" aria-label=\"Progresso das tarefas\" aria-valuenow=\"{done_pct}\" aria-valuemin=\"0\" aria-valuemax=\"100\">\
        <span class=\"v2-progress-fill\" style=\"width:{done_pct}%\"></span></div>\
        <button type=\"button\" class=\"button button-secondary\" data-action=\"navigate\" \
         data-screen=\"tarefas\">Ver tarefas</button></article>\
        <article class=\"metric-card\">{icon_agenda}<p class=\"metric-label\">Próximo compromisso</p>\
        <p class=\"metric-value metric-date\">{next_agenda}</p>\
        <button type=\"button\" class=\"button button-secondary\" data-action=\"navigate\" \
         data-screen=\"agenda\">Ver agenda</button></article>\
        </section>",
        icon_pub = icon("publications"),
        icon_eye = icon("eye"),
        icon_tasks = icon("tasks"),
        icon_agenda = icon("agenda"),
        next_agenda = escape_html(&next_agenda),
    ));
    html.push_str("<section class=\"card\" aria-labelledby=\"attention-title\">");
    html.push_str("<h2 id=\"attention-title\">Precisa de atenção</h2>");
    let mut items = String::new();
    for pub_item in app
        .visible_publications()
        .iter()
        .filter(|item| item.treatment == Treatment::Untreated)
        .take(3)
    {
        items.push_str(&format!(
            "<li><button type=\"button\" class=\"list-link\" data-action=\"open-publication\" \
             data-id=\"{id}\">{summary}</button> <span class=\"muted\">{court} · {date}</span></li>",
            id = escape_html(&pub_item.id),
            summary = escape_html(&pub_item.summary),
            court = escape_html(&pub_item.court),
            date = escape_html(&format_date_br(&pub_item.published_on)),
        ));
    }
    for task in app
        .data
        .tasks
        .iter()
        .filter(|task| task.fatal && task.is_open())
    {
        items.push_str(&format!(
            "<li><strong>Prazo fatal declarado:</strong> {title} \
             <span class=\"muted\">vence em {due} (data declarada, sem inferência)</span></li>",
            title = escape_html(&task.title),
            due = escape_html(&format_date_br(&task.due_on)),
        ));
    }
    if items.is_empty() {
        html.push_str(&empty_state(
            "Nada pendente",
            "Nenhuma publicação não tratada nem prazo fatal declarado nos dados atuais.",
        ));
    } else {
        html.push_str(&format!(
            "<ul class=\"attention-list v2-hairline-list\">{items}</ul>"
        ));
    }
    html.push_str("</section>");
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
            label = escape_html(label),
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de processos\">{a}{b}</div></div>",
        a = tab_btn(ProcessesTab::Processes, "Processos"),
        b = tab_btn(ProcessesTab::Documents, "Documentos cifrados"),
    )
}

fn documents_panel(app: &App) -> String {
    let demo_banner = if !app.is_authenticated() {
        "<p class=\"banner is-warning\" role=\"status\"><strong>Sem sessão autenticada.</strong> \
         Entre em Acesso para listar, enviar ou remover documentos cifrados.</p>"
    } else {
        ""
    };
    let error_html = match &app.document_error {
        Some(err) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ),
        None => String::new(),
    };
    let notice_html = match &app.document_notice {
        Some(note) => format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(note)
        ),
        None => String::new(),
    };
    let file_hint = match &app.document_upload_name {
        Some(name) => format!(
            "Arquivo carregado em memória: {} ({})",
            escape_html(name),
            escape_html(if app.document_upload_mime.is_empty() {
                "application/octet-stream"
            } else {
                &app.document_upload_mime
            })
        ),
        None => {
            "Máximo de 5 MiB. O conteúdo fica apenas em memória e é limpo após o envio.".to_string()
        }
    };
    let mut process_options = String::from("<option value=\"\">Sem vínculo</option>");
    for proc_item in &app.data.processes {
        let selected = if app.document_upload_process_id == proc_item.id {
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
    let disabled = if app.document_busy || !app.is_authenticated() {
        " disabled"
    } else {
        ""
    };
    let list_html = match &app.documents {
        RemoteListState::NotLoaded => empty_state(
            "Documentos ainda não carregados",
            "Clique em \"Atualizar documentos\" para consultar GET /api/documents?limit=50.",
        ),
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Carregando documentos cifrados…</p>"
                .to_string()
        }
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(items) if items.is_empty() => empty_state(
            "Nenhum documento armazenado",
            "Envie um documento acima para armazená-lo no cofre de documentos do workspace.",
        ),
        RemoteListState::Loaded(items) => {
            let rows: String = items
                .iter()
                .map(|doc| {
                    let enc_badge = match doc.encrypted {
                        Some(true) => "<span class=\"badge is-success\">Cifrado</span>",
                        Some(false) => "<span class=\"badge is-warning\">Não cifrado</span>",
                        None => "<span class=\"badge is-neutral\">Armazenado</span>",
                    };
                    let process_text = doc
                        .process_id
                        .as_deref()
                        .filter(|v| !v.is_empty())
                        .unwrap_or("—");
                    let pending_del =
                        app.document_pending_delete.as_deref() == Some(doc.id.as_str());
                    let actions = if pending_del {
                        format!(
                            "<span class=\"button-row\">\
                             <button type=\"button\" class=\"button button-danger button-small\" \
                             data-action=\"document-delete\" data-id=\"{id}\"{disabled}>Confirmar remoção</button>\
                             <button type=\"button\" class=\"button button-ghost button-small\" \
                             data-action=\"document-cancel-delete\">Cancelar</button></span>",
                            id = escape_html(&doc.id),
                        )
                    } else {
                        format!(
                            "<button type=\"button\" class=\"button button-ghost button-small\" \
                             data-action=\"document-request-delete\" data-id=\"{id}\"{disabled}>Remover</button>",
                            id = escape_html(&doc.id),
                        )
                    };
                    format!(
                        "<tr><td><strong>{name}</strong><br><span class=\"muted\">{id}</span></td>\
                         <td>{mime}</td><td class=\"tabular\">{size}</td><td>{proc_id}</td>\
                         <td>{enc_badge}</td><td class=\"tabular\">{created}</td>\
                         <td>{actions}</td></tr>",
                        name = escape_html(&doc.name),
                        id = escape_html(&doc.id),
                        mime = escape_html(if doc.mime_type.is_empty() {
                            "application/octet-stream"
                        } else {
                            &doc.mime_type
                        }),
                        size = escape_html(&format_file_size(doc.size_bytes)),
                        proc_id = escape_html(process_text),
                        created = escape_html(if doc.created_at.is_empty() {
                            "—"
                        } else {
                            &doc.created_at
                        }),
                    )
                })
                .collect();
            format!(
                "<div class=\"table-wrap\" role=\"region\" aria-label=\"Lista de documentos cifrados\" tabindex=\"0\">\
                 <table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Documento</th><th scope=\"col\">Tipo</th>\
                 <th scope=\"col\">Tamanho</th><th scope=\"col\">Processo</th>\
                 <th scope=\"col\">Estado</th><th scope=\"col\">Enviado em</th>\
                 <th scope=\"col\">Ações</th></tr></thead><tbody>{rows}</tbody></table></div>"
            )
        }
    };
    let clear_file_btn = if app.document_upload_name.is_some() {
        format!(
            "<button type=\"button\" id=\"document-clear-file\" class=\"button button-ghost\" \
             data-action=\"document-clear-file\"{disabled}>Limpar arquivo</button>"
        )
    } else {
        String::new()
    };
    format!(
        "<section id=\"documents-panel\" class=\"card\" aria-labelledby=\"documents-title\">\
         <div class=\"toolbar\"><h2 id=\"documents-title\">Documentos cifrados</h2>\
         <button type=\"button\" id=\"documents-refresh\" class=\"button button-secondary button-small\" \
         data-action=\"documents-refresh\">{refresh_icon} Atualizar documentos</button></div>\
         <p class=\"muted\">Os documentos são enviados com criptografia ao servidor do escritório. \
         Nenhum arquivo fica gravado no navegador.</p>\
         {demo_banner}{notice_html}{error_html}\
         <form class=\"auth-form\" data-form=\"document-upload\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"document-file\">Arquivo (máx. 5 MiB)</label>\
             <input id=\"document-file\" name=\"document-file\" type=\"file\" data-file=\"document-upload\">\
             <p id=\"document-file-status\" class=\"field-hint\" role=\"status\">{file_hint}</p></div>\
           <div class=\"field\"><label for=\"document-process-id\">Processo vinculado (opcional)</label>\
             <select id=\"document-process-id\" name=\"process-id\" data-change=\"document-process-id\">\
             {process_options}</select></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"document-upload-submit\" class=\"button button-primary\" \
           data-action=\"document-upload-submit\"{disabled}>Enviar documento</button>\
           {clear_file_btn}\
         </div></form>{list_html}</section>",
        refresh_icon = icon("refresh"),
    )
}

fn processes_list_region(app: &App) -> String {
    let filtered = app.filtered_processes();
    if filtered.is_empty() {
        return empty_state(
            "Nenhum processo neste filtro",
            &format!(
                "A busca não encontrou autos {}. Limpe a busca para ver todos.",
                origin_label(app)
            ),
        );
    }
    let total = filtered.len();
    let shown = total.min(app.process_limit);
    let mut html = String::with_capacity(shown * 240 + 1024);
    html.push_str("<div class=\"split-layout\"><div class=\"list-column\"><div class=\"table-wrap\" role=\"region\" aria-label=\"Tabela de processos\" tabindex=\"0\">");
    let caption = match app.source {
        DataSource::Demo => "Processos de demonstração",
        DataSource::Api => "Processos recebidos do backend",
    };
    let _ = write!(
        html,
        "<table class=\"data-table\"><caption class=\"sr-only\">{caption}</caption>\
         <thead><tr><th scope=\"col\">Número</th><th scope=\"col\">Cliente</th><th scope=\"col\">Órgão</th>\
         <th scope=\"col\">Área</th><th scope=\"col\">Último movimento</th></tr></thead><tbody>"
    );
    for item in &filtered[..shown] {
        let selected = app.selected_process.as_deref() == Some(item.id.as_str());
        if selected {
            html.push_str(
                "<tr class=\"is-selected\"><td><button type=\"button\" id=\"process-row-",
            );
        } else {
            html.push_str("<tr><td><button type=\"button\" id=\"process-row-");
        }
        push_escaped(&mut html, &item.id);
        html.push_str("\" class=\"table-link\" data-action=\"select-process\" data-id=\"");
        push_escaped(&mut html, &item.id);
        html.push_str("\" aria-pressed=\"");
        html.push_str(if selected { "true" } else { "false" });
        html.push_str("\">");
        push_escaped(&mut html, &item.display_number());
        html.push_str("</button></td><td>");
        push_escaped(&mut html, &item.display_client());
        html.push_str("</td><td>");
        push_escaped(&mut html, &item.court);
        html.push_str("</td><td class=\"cell-nowrap\">");
        push_escaped(&mut html, &item.area);
        html.push_str("</td><td>");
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
            "<p class=\"muted\">Nenhum movimento declarado no registro.</p>".to_string()
        } else {
            format!("<ul class=\"movement-list\">{movements}</ul>")
        };
        let _ = write!(
            html,
            "<aside class=\"detail-panel\" aria-labelledby=\"process-detail-title\">\
            <h2 id=\"process-detail-title\" tabindex=\"-1\">Detalhe do processo</h2>\
            <div class=\"v2-facts-wrap\"><dl class=\"v2-facts-grid is-2col\">\
            <div class=\"v2-fact\"><dt>Número</dt><dd class=\"tabular\">{number}</dd></div>\
            <div class=\"v2-fact\"><dt>Cliente</dt><dd>{client}</dd></div>\
            <div class=\"v2-fact\"><dt>Parte contrária</dt><dd>{opposing}</dd></div>\
            <div class=\"v2-fact\"><dt>Órgão</dt><dd>{court}</dd></div>\
            <div class=\"v2-fact\"><dt>Área</dt><dd>{area}</dd></div>\
            </dl></div>\
            {secret_note}\
            <h3>Movimentos declarados</h3>{movements_html}</aside>",
            number = escape_html(&selected.display_number()),
            client = escape_html(&selected.display_client()),
            opposing = if selected.secrecy {
                "Segredo de justiça".to_string()
            } else if selected.opposing.trim().is_empty() {
                "não informada".to_string()
            } else {
                escape_html(&selected.opposing)
            },
            court = escape_html(&selected.court),
            area = escape_html(&selected.area),
            secret_note = if selected.secrecy {
                "<p class=\"badge is-warning\">Segredo de justiça: nomes mascarados.</p>"
            } else {
                ""
            },
        );
    }
    html.push_str("</div>");
    html
}

fn processes(app: &App) -> String {
    let mut html = page_head(
        app,
        "Trabalho",
        "Processos",
        "Tabela de autos com detalhe ao selecionar. Segredo de justiça mascara nomes.",
    );
    html.push_str(&processes_tabs_bar(app));
    if app.processes_tab == ProcessesTab::Documents {
        html.push_str(&documents_panel(app));
        return html;
    }
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}</div>\
         <div id=\"list-region\" data-list-region=\"processes\">{region}</div>",
        search = search_field(
            "process-query",
            "Buscar em processos",
            &app.process_query,
            "Cliente, órgão, área ou número…",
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
            label = escape_html(label),
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de publicações\">{a}{b}</div></div>",
        a = tab_btn(PublicationsTab::Publications, "Publicações"),
        b = tab_btn(PublicationsTab::Communications, "Comunicações capturadas"),
    )
}

fn communications_panel(app: &App) -> String {
    let demo_banner = if !app.is_authenticated() {
        "<p class=\"banner is-warning\" role=\"status\"><strong>Sem sessão autenticada.</strong> \
         Entre em Acesso para consultar comunicações capturadas no servidor.</p>"
    } else {
        ""
    };
    let list_html = match &app.communications {
        RemoteListState::NotLoaded => empty_state(
            "Comunicações ainda não carregadas",
            "Clique em \"Atualizar comunicações\" para consultar GET /api/communications?limit=50.",
        ),
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Carregando comunicações capturadas…</p>"
                .to_string()
        }
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(items) if items.is_empty() => empty_state(
            "Nenhuma comunicação capturada",
            "O backend ainda não registrou comunicações para este workspace.",
        ),
        RemoteListState::Loaded(items) => {
            let rows: String = items
                .iter()
                .map(|comm| {
                    format!(
                        "<tr><td><strong>{summary}</strong><br><span class=\"muted\">{id}</span></td>\
                         <td class=\"tabular\">{cnj}</td><td>{court}</td><td>{kind}</td>\
                         <td>{recipient}</td><td class=\"tabular\">{date}</td><td>{status}</td></tr>",
                        summary = escape_html(if comm.summary.is_empty() {
                            "Sem resumo"
                        } else {
                            &comm.summary
                        }),
                        id = escape_html(&comm.id),
                        cnj = escape_html(if comm.process_cnj.is_empty() {
                            "—"
                        } else {
                            &comm.process_cnj
                        }),
                        court = escape_html(if comm.court.is_empty() {
                            "—"
                        } else {
                            &comm.court
                        }),
                        kind = escape_html(if comm.kind.is_empty() {
                            "—"
                        } else {
                            &comm.kind
                        }),
                        recipient = escape_html(if comm.recipient.is_empty() {
                            "—"
                        } else {
                            &comm.recipient
                        }),
                        date = escape_html(if comm.published_at.is_empty() {
                            "—"
                        } else {
                            &comm.published_at
                        }),
                        status = escape_html(if comm.status.is_empty() {
                            "—"
                        } else {
                            &comm.status
                        }),
                    )
                })
                .collect();
            format!(
                "<div class=\"table-wrap\" role=\"region\" aria-label=\"Comunicações capturadas\" tabindex=\"0\">\
                 <table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Comunicação</th><th scope=\"col\">Processo</th>\
                 <th scope=\"col\">Órgão</th><th scope=\"col\">Tipo</th>\
                 <th scope=\"col\">Destinatário</th><th scope=\"col\">Data</th>\
                 <th scope=\"col\">Status</th></tr></thead><tbody>{rows}</tbody></table></div>"
            )
        }
    };
    format!(
        "<section id=\"communications-panel\" class=\"card\" aria-labelledby=\"communications-title\">\
         <div class=\"toolbar\"><h2 id=\"communications-title\">Comunicações capturadas</h2>\
         <button type=\"button\" id=\"communications-refresh\" class=\"button button-secondary button-small\" \
         data-action=\"communications-refresh\">{refresh_icon} Atualizar comunicações</button></div>\
         <p class=\"muted\">Consulta somente leitura em <code>GET /api/communications?limit=50</code>.</p>\
         {demo_banner}{list_html}</section>",
        refresh_icon = icon("refresh"),
    )
}

fn publications_list_region(app: &App) -> String {
    let filtered = app.filtered_publications();
    if filtered.is_empty() {
        return empty_state(
            "Nenhuma publicação neste recorte",
            &format!(
                "Não há publicações visíveis com este filtro e busca {}.",
                origin_label(app)
            ),
        );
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
        push_escaped(&mut html, &item.court);
        html.push_str(" · ");
        push_escaped(&mut html, &format_date_br(&item.published_on));
        html.push_str(" · ");
        push_escaped(&mut html, &item.display_client());
        html.push_str("</span><span class=\"record-badges\">");
        html.push_str(&read_badge(item.read));
        html.push_str(&treatment_badge(item.treatment));
        html.push_str(&privacy_badges(item.particular, item.secrecy));
        html.push_str(&deadline_badge(item.declared_deadline()));
        html.push_str("</span></button></li>");
    }
    html.push_str("</ul>");
    push_pagination_bar(&mut html, "publications", shown, total);
    html.push_str("</div>");
    if let Some(selected) = app.selected_publication_item() {
        let disabled = if app.state_save_busy { " disabled" } else { "" };
        let read_action = if selected.read {
            format!(
                "<button type=\"button\" id=\"pub-read-toggle\" class=\"button button-secondary\" data-action=\"pub-unread\" \
                 data-id=\"{id}\"{disabled}>Marcar como não lida</button>",
                id = escape_html(&selected.id)
            )
        } else {
            format!(
                "<button type=\"button\" id=\"pub-read-toggle\" class=\"button button-secondary\" data-action=\"pub-read\" \
                 data-id=\"{id}\"{disabled}>Marcar como lida</button>",
                id = escape_html(&selected.id)
            )
        };
        let treatment_button = |value: &str, label: &str, current: Treatment, tone: &str| {
            format!(
                "<button type=\"button\" id=\"pub-treatment-{value}\" class=\"button {tone}\" data-action=\"pub-treatment\" \
                 data-id=\"{id}\" data-value=\"{value}\" aria-pressed=\"{pressed}\"{disabled}>{label}</button>",
                tone = tone,
                id = escape_html(&selected.id),
                value = value,
                pressed = selected.treatment == current,
                label = label,
            )
        };
        let privacy_note = if selected.particular {
            if app.source == DataSource::Api {
                "<p class=\"muted\">Publicação particular: o backend já aplicou o escopo de acesso; \
                 a interface apenas exibe o que foi autorizado.</p>"
            } else {
                "<p class=\"muted\">Publicação particular: visível somente à pessoa dona; nunca vira \
                 pendência para terceiros.</p>"
            }
        } else if selected.secrecy {
            "<p class=\"muted\">Segredo de justiça: nomes de partes mascarados na exibição.</p>"
        } else {
            ""
        };
        let deadline_row = match selected.declared_deadline() {
            Some(value) => format!(
                "<div class=\"v2-fact\"><dt>Prazo declarado</dt><dd>{} <span class=\"muted\">(declarado pela fonte ou por \
                 pessoa; nunca inferido do texto)</span></dd></div>",
                escape_html(&format_date_br(value))
            ),
            None => String::new(),
        };
        let _ = write!(
            html,
            "<aside class=\"detail-panel\" aria-labelledby=\"pub-detail-title\">\
            <h2 id=\"pub-detail-title\" tabindex=\"-1\">Detalhe da publicação</h2>\
            <p>{summary}</p>\
            <div class=\"record-badges v2-tag-group\">{read}{treatment}{privacy}{deadline}</div>\
            <div class=\"v2-facts-wrap\"><dl class=\"v2-facts-grid is-2col\">\
            <div class=\"v2-fact\"><dt>Órgão</dt><dd>{court}</dd></div>\
            <div class=\"v2-fact\"><dt>Processo</dt><dd class=\"tabular\">{process}</dd></div>\
            <div class=\"v2-fact\"><dt>Cliente</dt><dd>{client}</dd></div>\
            <div class=\"v2-fact\"><dt>Disponibilizada em</dt><dd>{date}</dd></div>\
            <div class=\"v2-fact\"><dt>Leitura no ATRIUM</dt><dd>{read_label}</dd></div>\
            <div class=\"v2-fact\"><dt>Tratamento</dt><dd>{treatment_label}</dd></div>{deadline_row}</dl></div>\
            {privacy_note}\
            <p class=\"muted\">A data é a declarada pela fonte; nenhum prazo é inferido do texto. \
            Tratar aqui não equivale a ciência judicial.</p>\
            <div class=\"button-row\">\
            {read_action}\
            {untreated}{in_review}{treated}{discarded}\
            </div></aside>",
            summary = escape_html(&selected.summary),
            read = read_badge(selected.read),
            treatment = treatment_badge(selected.treatment),
            privacy = privacy_badges(selected.particular, selected.secrecy),
            deadline = deadline_badge(selected.declared_deadline()),
            court = escape_html(&selected.court),
            process = escape_html(&selected.format_process()),
            client = escape_html(&selected.display_client()),
            date = escape_html(&format_date_br(&selected.published_on)),
            read_label = if selected.read { "Lida" } else { "Não lida" },
            treatment_label = escape_html(selected.treatment.label()),
            deadline_row = deadline_row,
            privacy_note = privacy_note,
            read_action = read_action,
            untreated = treatment_button(
                "untreated",
                "Não tratada",
                Treatment::Untreated,
                "button-ghost"
            ),
            in_review = treatment_button(
                "in-review",
                "Em revisão",
                Treatment::InReview,
                "button-ghost"
            ),
            treated = treatment_button("treated", "Tratada", Treatment::Treated, "button-primary"),
            discarded = treatment_button(
                "discarded",
                "Descartada",
                Treatment::Discarded,
                "button-ghost"
            ),
        );
    }
    html.push_str("</div>");
    html
}

fn publications(app: &App) -> String {
    let mut html = page_head(
        app,
        "Trabalho",
        "Publicações",
        "Leitura e tratamento são estados distintos. Tratar no ATRIUM não é ciência judicial.",
    );
    html.push_str(&publications_tabs_bar(app));
    if app.publications_tab == PublicationsTab::Communications {
        html.push_str(&communications_panel(app));
        return html;
    }
    let filters = [
        PublicationFilter::All,
        PublicationFilter::Untreated,
        PublicationFilter::InReview,
        PublicationFilter::Treated,
        PublicationFilter::Discarded,
        PublicationFilter::Unread,
    ];
    let filter_buttons: String = filters
        .iter()
        .map(|filter| {
            let active = app.publication_filter == *filter;
            format!(
                "<button type=\"button\" id=\"pub-filter-{value}\" class=\"chip{cls}\" data-action=\"pub-filter\" \
                 data-value=\"{value}\" aria-pressed=\"{active}\">{label}</button>",
                cls = if active { " is-active" } else { "" },
                value = match filter {
                    PublicationFilter::All => "all",
                    PublicationFilter::Untreated => "untreated",
                    PublicationFilter::InReview => "in-review",
                    PublicationFilter::Treated => "treated",
                    PublicationFilter::Discarded => "discarded",
                    PublicationFilter::Unread => "unread",
                },
                label = escape_html(filter.label()),
            )
        })
        .collect();
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar por tratamento ou leitura\">{filter_buttons}</div></div>\
         <div id=\"list-region\" data-list-region=\"publications\">{region}</div>",
        filter_buttons = filter_buttons,
        search = search_field(
            "publication-query",
            "Buscar em publicações",
            &app.publication_query,
            "Resumo, órgão ou cliente…",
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
        tags.push_str("<span class=\"badge is-danger\">Prazo fatal declarado</span>");
    }
    let fatal_badge = if tags.is_empty() {
        String::new()
    } else {
        format!("<div class=\"task-badges v2-tag-group\">{tags}</div>")
    };
    let card_urgency_cls = match urgency {
        TaskUrgency::Overdue => " is-overdue",
        TaskUrgency::DueToday => " is-due-today",
        _ => "",
    };
    let toggle_button = if task.status == TaskStatus::Done {
        format!(
            "<button type=\"button\" id=\"task-toggle-{id}\" \
             class=\"button button-secondary button-small\" data-action=\"task-toggle\" \
             data-id=\"{id}\" data-value=\"pending\"{disabled}>Reabrir</button>",
            id = escape_html(&task.id),
        )
    } else {
        format!(
            "<button type=\"button\" id=\"task-toggle-{id}\" \
             class=\"button button-secondary button-small\" data-action=\"task-toggle\" \
             data-id=\"{id}\" data-value=\"done\"{disabled}>Concluir</button>",
            id = escape_html(&task.id),
        )
    };
    let move_buttons = if mode == TaskViewMode::Kanban {
        let mut buttons = String::new();
        for status in TaskStatus::all() {
            if status != task.status {
                buttons.push_str(&format!(
                    "<button type=\"button\" id=\"task-move-{id}-{value}\" \
                     class=\"button button-ghost button-small\" data-action=\"task-move\" \
                     data-id=\"{id}\" data-value=\"{value}\"{disabled}>Mover para {label}</button>",
                    id = escape_html(&task.id),
                    value = task_status_value(status),
                    label = escape_html(status.label()),
                ));
            }
        }
        format!("<div class=\"button-row kanban-moves\">{toggle_button}{buttons}</div>")
    } else {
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
        format!(
            "<div class=\"button-row\">{toggle_button}<label class=\"field-inline\">Situação \
             <select id=\"task-status-{id}\" data-change=\"task-status\" data-id=\"{id}\" \
             aria-label=\"Situação de {title}\"{disabled}>{options}</select></label></div>",
            id = escape_html(&task.id),
            title = escape_html(&task.title),
        )
    };
    let due = if task.due_on.trim().is_empty() {
        "sem data declarada".to_string()
    } else {
        format!("vence em {}", format_date_br(&task.due_on))
    };
    format!(
        "<article class=\"task-card{card_urgency_cls}\"><h3>{title}</h3>\
         <p class=\"record-meta\">{client} · {due} · prioridade {priority}</p>\
         {fatal}{moves}</article>",
        title = escape_html(&task.title),
        client = escape_html(&task.display_client()),
        due = escape_html(&due),
        priority = escape_html(task.priority.label()),
        fatal = fatal_badge,
        moves = move_buttons,
    )
}

fn task_add_form(app: &App) -> String {
    let draft = &app.task_draft;
    let error = match &app.task_form_error {
        Some(message) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(message)
        ),
        None => String::new(),
    };
    let mode_hint = match app.source {
        DataSource::Demo => "Modo demonstração: salva apenas em memória local.",
        DataSource::Api => "Alterações salvas automaticamente no escritório.",
    };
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
        "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Salvando no servidor…</span>"
    } else {
        ""
    };
    let open_attr = if app.task_form_error.is_some() || !draft.title.trim().is_empty() {
        " open"
    } else {
        ""
    };
    format!(
        "<details class=\"card task-add-details\"{open_attr}>\
         <summary class=\"task-add-summary\">+ Nova tarefa rápida</summary>\
         <form class=\"task-add-form\" data-form=\"task-add\" novalidate>\
         <p class=\"muted\">{mode_hint}</p>{error}\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"task-new-title\">Título</label>\
             <input id=\"task-new-title\" name=\"title\" type=\"text\" data-input=\"task-new-title\" \
             value=\"{title}\" placeholder=\"Ex.: Revisar petição inicial\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"task-new-client\">Cliente ou processo (opcional)</label>\
             <input id=\"task-new-client\" name=\"client\" type=\"text\" data-input=\"task-new-client\" \
             value=\"{client}\" placeholder=\"Ex.: Cliente Teste\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"task-new-due\">Vencimento (opcional, AAAA-MM-DD)</label>\
             <input id=\"task-new-due\" name=\"due\" type=\"text\" data-input=\"task-new-due\" \
             value=\"{due}\" placeholder=\"2026-07-15\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"task-new-priority\">Prioridade</label>\
             <select id=\"task-new-priority\" name=\"priority\" data-change=\"task-new-priority\">\
             {priority_options}</select></div>\
           <label class=\"field-check\"><input type=\"checkbox\" id=\"task-new-fatal\" \
             name=\"fatal\" data-input=\"task-new-fatal\"{fatal_checked}> Marcar como prazo fatal \
             declarado</label>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"task-add-submit\" class=\"button button-primary\" \
           data-action=\"task-add-submit\"{disabled}>Adicionar tarefa</button>{busy}\
         </div></form></details>",
        title = escape_html(&draft.title),
        client = escape_html(&draft.client),
        due = escape_html(&draft.due_on),
        fatal_checked = if draft.fatal { " checked" } else { "" },
    )
}

fn tasks_list_region(app: &App) -> String {
    let filtered = app.filtered_tasks();
    if filtered.is_empty() {
        return empty_state(
            "Nenhuma tarefa neste filtro",
            &format!("A busca não encontrou tarefas {}.", origin_label(app)),
        );
    }
    let total = filtered.len();
    match app.task_mode {
        TaskViewMode::List => {
            let shown = total.min(app.task_limit);
            let mut html = String::with_capacity(shown * 520 + 256);
            html.push_str("<div class=\"task-list task-list-grid\">");
            for task in &filtered[..shown] {
                html.push_str(&task_card(
                    task,
                    TaskViewMode::List,
                    app.state_save_busy,
                    app.task_urgency(task),
                ));
            }
            html.push_str("</div>");
            push_pagination_bar(&mut html, "tasks", shown, total);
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
            let mut html = String::with_capacity(total.min(app.task_limit * 5) * 320 + 1024);
            html.push_str(
                "<div class=\"kanban\" role=\"region\" aria-label=\"Quadro Kanban de tarefas\" tabindex=\"0\">",
            );
            let mut any_truncated = false;
            let mut total_shown = 0usize;
            for (idx, status) in statuses.iter().copied().enumerate() {
                let column_tasks = &columns[idx];
                let col_total = column_tasks.len();
                let col_shown = col_total.min(app.task_limit);
                total_shown += col_shown;
                if col_shown < col_total {
                    any_truncated = true;
                }
                let _ = write!(
                    html,
                    "<section class=\"kanban-column\" aria-labelledby=\"col-{value}\">\
                     <h2 id=\"col-{value}\">{label} <span class=\"count-chip\">{col_total}</span></h2>",
                    value = task_status_value(status),
                    label = escape_html(status.label()),
                );
                if column_tasks.is_empty() {
                    html.push_str("<p class=\"muted\">Sem tarefas nesta coluna.</p>");
                } else {
                    for task in &column_tasks[..col_shown] {
                        html.push_str(&task_card(
                            task,
                            TaskViewMode::Kanban,
                            app.state_save_busy,
                            app.task_urgency(task),
                        ));
                    }
                    if col_shown < col_total {
                        let _ = write!(
                            html,
                            "<div class=\"kanban-col-more\">\
                             <span class=\"muted\">Exibindo {col_shown} de {col_total}</span>\
                             <button type=\"button\" class=\"button button-secondary button-small\" \
                             data-action=\"load-more\" data-value=\"tasks\">Carregar mais 50</button>\
                             </div>"
                        );
                    }
                }
                html.push_str("</section>");
            }
            html.push_str("</div>");
            if any_truncated || total > 0 {
                push_pagination_bar(&mut html, "tasks", total_shown, total);
            }
            html
        }
    }
}

fn tasks(app: &App) -> String {
    let mut html = page_head(
        app,
        "Trabalho",
        "Tarefas",
        "Lista e Kanban sobre os mesmos dados. Mover por botões ou seleção é alternativa acessível ao arraste.",
    );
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
            "Título ou cliente…",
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
            return (parts[2].to_string(), format!("{month} de {}", parts[0]));
        }
    }
    ("—".to_string(), date.to_string())
}

fn agenda_list_region(app: &App) -> String {
    let filtered = app.filtered_agenda();
    if filtered.is_empty() {
        return empty_state(
            "Nenhum compromisso neste filtro",
            &format!("A busca não encontrou compromissos {}.", origin_label(app)),
        );
    }
    let total = filtered.len();
    let shown = total.min(app.agenda_limit);
    let mut html = String::with_capacity(shown * 240 + 256);
    html.push_str("<ol class=\"agenda-list\">");
    for item in &filtered[..shown] {
        let (day, month_year) = agenda_date_parts(&item.date);
        html.push_str(
            "<li class=\"agenda-item\"><div class=\"agenda-date\" aria-hidden=\"true\"><strong>",
        );
        push_escaped(&mut html, &day);
        html.push_str("</strong><span>");
        push_escaped(&mut html, &month_year);
        html.push_str("</span></div><div><h2>");
        push_escaped(&mut html, &item.display_title());
        html.push_str("</h2><p class=\"record-meta\">");
        push_escaped(
            &mut html,
            if item.time.trim().is_empty() {
                "horário não informado"
            } else {
                item.time.as_str()
            },
        );
        html.push_str(" · ");
        push_escaped(&mut html, &item.kind);
        html.push_str(" · ");
        push_escaped(&mut html, &format_date_br(&item.date));
        html.push_str("</p><p>");
        push_escaped(&mut html, &item.display_detail());
        html.push_str("</p></div></li>");
    }
    html.push_str("</ol>");
    push_pagination_bar(&mut html, "agenda", shown, total);
    html
}

fn agenda(app: &App) -> String {
    let mut html = page_head(
        app,
        "Trabalho",
        "Agenda",
        "Compromissos com data declarada. Nenhum prazo é inferido de publicação.",
    );
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}</div>\
         <div id=\"list-region\" data-list-region=\"agenda\">{region}</div>",
        search = search_field(
            "agenda-query",
            "Buscar na agenda",
            &app.agenda_query,
            "Título, tipo ou detalhe…",
        ),
        region = agenda_list_region(app),
    );
    html
}

fn contacts_list_region(app: &App) -> String {
    let filtered = app.filtered_contacts();
    if filtered.is_empty() {
        return empty_state(
            "Nenhum contato neste recorte",
            &format!(
                "Ajuste o papel ou a busca. O acervo {} não foi apagado.",
                origin_label(app)
            ),
        );
    }
    let total = filtered.len();
    let shown = total.min(app.contact_limit);
    let mut html = String::with_capacity(shown * 320 + 256);
    html.push_str("<ul class=\"contact-grid\">");
    for item in &filtered[..shown] {
        let display_name = item.display_name();
        let display_email = item.display_email();
        let display_phone = item.display_phone();
        let display_note = item.display_note();
        let initials: String = display_name
            .split_whitespace()
            .filter_map(|w| w.chars().next())
            .take(2)
            .collect::<String>()
            .to_uppercase();
        let avatar_label = if initials.is_empty() {
            "AT"
        } else {
            initials.as_str()
        };
        html.push_str("<li class=\"contact-card\"><span class=\"v2-avatar-stack\" aria-hidden=\"true\"><span class=\"v2-avatar\">");
        push_escaped(&mut html, avatar_label);
        html.push_str("</span></span><div><h2>");
        push_escaped(&mut html, &display_name);
        html.push_str("</h2><p><span class=\"badge is-info\">");
        push_escaped(&mut html, item.role.label());
        html.push_str("</span></p>");
        if item.secrecy {
            html.push_str("<p class=\"muted\">");
            push_escaped(&mut html, crate::model::SECRET_LABEL);
            html.push_str("</p><p class=\"muted\">");
            push_escaped(&mut html, crate::model::SECRET_LABEL);
            html.push_str("</p>");
        } else {
            if display_email.trim().is_empty() {
                html.push_str("<p class=\"muted\">E-mail não informado.</p>");
            } else {
                html.push_str("<p><a href=\"mailto:");
                push_escaped(&mut html, &display_email);
                html.push_str("\">");
                push_escaped(&mut html, &display_email);
                html.push_str("</a></p>");
            }
            if display_phone.trim().is_empty() {
                html.push_str("<p class=\"muted\">Telefone não informado.</p>");
            } else {
                let phone_href = display_phone.replace(' ', "");
                html.push_str("<p><a href=\"tel:");
                push_escaped(&mut html, &phone_href);
                html.push_str("\">");
                push_escaped(&mut html, &display_phone);
                html.push_str("</a></p>");
            }
        }
        html.push_str("<p class=\"muted\">");
        push_escaped(&mut html, &display_note);
        html.push_str("</p></div></li>");
    }
    html.push_str("</ul>");
    push_pagination_bar(&mut html, "contacts", shown, total);
    html
}

fn contacts(app: &App) -> String {
    let mut html = page_head(
        app,
        "Relacionamento",
        "Contatos",
        match app.source {
            DataSource::Demo => "Papéis e busca sobre contatos sintéticos (.test).",
            DataSource::Api => "Papéis e busca sobre os contatos recebidos do backend.",
        },
    );
    let roles: [(Option<ContactRole>, &str, &str); 8] = [
        (None, "all", "Todos"),
        (Some(ContactRole::Cliente), "cliente", "Clientes"),
        (Some(ContactRole::Testemunha), "testemunha", "Testemunhas"),
        (Some(ContactRole::Perito), "perito", "Peritos"),
        (Some(ContactRole::Adverso), "adverso", "Adversos"),
        (
            Some(ContactRole::Correspondente),
            "correspondente",
            "Correspondentes",
        ),
        (Some(ContactRole::Preposto), "preposto", "Prepostos"),
        (Some(ContactRole::Outro), "outro", "Outros"),
    ];
    let chips: String = roles
        .iter()
        .map(|(role, value, label)| {
            let active = app.contact_role == *role;
            let count = match role {
                None => app.data.contacts.len(),
                Some(wanted) => app
                    .data
                    .contacts
                    .iter()
                    .filter(|contact| contact.role == *wanted)
                    .count(),
            };
            format!(
                "<button type=\"button\" id=\"contact-role-{value}\" class=\"chip{cls}\" data-action=\"contact-role\" \
                 data-value=\"{value}\" aria-pressed=\"{active}\">{label} <span class=\"count-chip\">{count}</span></button>",
                cls = if active { " is-active" } else { "" },
                value = value,
                label = escape_html(label),
            )
        })
        .collect();
    let _ = write!(
        html,
        "<div class=\"toolbar\">{search}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar contatos por papel\">{chips}</div></div>\
         <div id=\"list-region\" data-list-region=\"contacts\">{region}</div>",
        search = search_field(
            "contact-query",
            "Buscar em contatos",
            &app.contact_query,
            "Nome, e-mail ou telefone…",
        ),
        region = contacts_list_region(app),
    );
    html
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
        _ => None,
    }
}

fn calc_field(id: &str, label: &str, value: &str, hint: &str) -> String {
    format!(
        "<div class=\"field\"><label for=\"calc-{id}\">{label}</label>\
         <input id=\"calc-{id}\" name=\"{id}\" type=\"text\" inputmode=\"decimal\" \
         data-input=\"calc-{id}\" value=\"{value}\" aria-describedby=\"calc-{id}-hint\" \
         autocomplete=\"off\">\
         <p class=\"field-hint\" id=\"calc-{id}-hint\">{hint}</p></div>",
        label = escape_html(label),
        value = escape_html(value),
        hint = escape_html(hint),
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
            let status = if item.status.trim().is_empty() {
                String::new()
            } else {
                format!(
                    "<span class=\"badge is-info\">{}</span>",
                    escape_html(&item.status)
                )
            };
            let summary = if item.summary.trim().is_empty() {
                String::new()
            } else {
                format!("<p class=\"muted\">{}</p>", escape_html(&item.summary))
            };
            format!(
                "<li class=\"saved-calc\"><div><strong>{label}</strong>{status}{summary}</div></li>",
                label = escape_html(&item.label()),
            )
        })
        .collect();
    format!(
        "<section class=\"card\" aria-labelledby=\"saved-calculations-title\">\
         <h2 id=\"saved-calculations-title\">Cálculos salvos no escritório</h2>\
         <p class=\"muted\">Somente leitura: os registros salvos no servidor não são \
         recalculados nem alterados nesta interface.</p><ul class=\"saved-calc-list\">{items}</ul></section>"
    )
}

fn calculations(app: &App) -> String {
    let mut html = page_head(
        app,
        "Gestão",
        "Cálculos",
        "Formulário declaratório com memória de cálculo. Simulação demonstrativa, sem índices oficiais.",
    );
    html.push_str(&saved_calculations(app));
    let form = &app.calc_form;
    html.push_str(&format!(
        "<form class=\"card calc-form\" data-form=\"calculation\" novalidate>\
        <h2>Simulação demonstrativa</h2>\
        <p class=\"muted\">Todos os valores são declarados por você. O resultado não substitui \
        cálculo oficial, índices ou conferência profissional; nenhum prazo é inferido.</p>\
        <div class=\"form-grid\">\
        {principal}{months}{rate}{fine}{fees}\
        </div>\
        <div class=\"button-row\"><button type=\"submit\" class=\"button button-primary\" \
         data-action=\"calculate\">{icon} Calcular</button></div>\
        </form>",
        principal = calc_field(
            "principal",
            "Valor principal (R$)",
            &form.principal,
            "Ex.: 10.000,00",
        ),
        months = calc_field("months", "Prazo (meses)", &form.months, "Entre 1 e 600"),
        rate = calc_field(
            "rate",
            "Juros de mora ao mês (%)",
            &form.monthly_rate,
            "Ex.: 1,00 = 1% ao mês, simples",
        ),
        fine = calc_field("fine", "Multa (%)", &form.fine, "Ex.: 2,00"),
        fees = calc_field(
            "fees",
            "Honorários sucumbenciais (%)",
            &form.fees,
            "Ex.: 10,00",
        ),
        icon = icon("calculations"),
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
                    <h2>Memória de cálculo (resumo)</h2>\
                    <table class=\"data-table\"><tbody>{lines}\
                    <tr class=\"total-row\"><td><strong>Total simulado</strong></td>\
                    <td class=\"num tabular\"><strong>{total}</strong></td></tr></tbody></table>\
                    <p class=\"muted\">Simulação demonstrativa com juros simples sobre o principal \
                    declarado. Não afirma correção monetária oficial.</p></section>",
                    total = escape_html(&format_brl(result.total_cents)),
                ));
            }
            Err(error) => {
                html.push_str(&format!(
                    "<section id=\"calc-result\" class=\"banner is-error\" role=\"alert\" \
                     tabindex=\"-1\"><strong>Verifique o formulário.</strong> {message}</section>",
                    message = escape_html(error.0),
                ));
            }
        }
    }
    html.push_str(&cnis_import_panel(app));
    html.push_str(&calc_run_panel(app));
    html
}

fn cnis_import_panel(app: &App) -> String {
    let demo_banner = if !app.is_authenticated() {
        "<p class=\"banner is-warning\" role=\"status\">Modo demonstração / sem sessão: entre em \
         <strong>Acesso e conta</strong> para importar extratos CNIS no servidor. Nenhuma \
         requisição é enviada sem sessão autenticada.</p>"
    } else {
        ""
    };
    let file_status = match (&app.cnis_file_name, &app.cnis_file_format) {
        (Some(name), Some(fmt)) => format!(
            "Arquivo selecionado: {name} (formato {fmt}). O conteúdo fica apenas em memória até \
             o envio."
        ),
        _ => "Nenhum arquivo selecionado. Limite: 10 MiB (.xlsx, .pdf, .csv ou .txt).".to_string(),
    };
    let busy = matches!(app.cnis_state, CnisImportState::Loading);
    let disabled = if busy { " disabled" } else { "" };
    let result_html = match &app.cnis_state {
        CnisImportState::Idle => String::new(),
        CnisImportState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Enviando extrato CNIS ao \
             servidor…</p>"
                .to_string()
        }
        CnisImportState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Importação CNIS indisponível \
             neste servidor.</strong> {}</p>",
            escape_html(msg)
        ),
        CnisImportState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha na importação CNIS.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        CnisImportState::Loaded(resp) => {
            let source_label = if resp.source.trim().is_empty() {
                "não informada".to_string()
            } else {
                resp.source.clone()
            };
            let warnings_html = if resp.warnings.is_empty() {
                String::new()
            } else {
                let items: String = resp
                    .warnings
                    .iter()
                    .map(|w| format!("<li>{}</li>", escape_html(w)))
                    .collect();
                format!(
                    "<div class=\"banner is-warning\" role=\"status\"><div><strong>Avisos da \
                     importação</strong><ul class=\"diagnose-list\">{items}</ul></div></div>"
                )
            };
            let links_html = if resp.links.is_empty() {
                "<p class=\"muted\">Nenhum vínculo retornado em <code>links[]</code>.</p>"
                    .to_string()
            } else {
                let rows: String = resp
                    .links
                    .iter()
                    .map(|raw| {
                        let summary = summarize_cnis_link(raw);
                        format!(
                            "<tr><td>{}</td><td class=\"tabular\">{}</td><td>{}</td>\
                             <td>{}</td><td>{}</td></tr>",
                            escape_html(&summary.employer),
                            escape_html(&summary.cnpj),
                            escape_html(&summary.period),
                            escape_html(&summary.competencies),
                            escape_html(&summary.indicators),
                        )
                    })
                    .collect();
                format!(
                    "<div class=\"table-wrap\" role=\"region\" aria-label=\"Vínculos CNIS importados\" \
                     tabindex=\"0\"><table class=\"data-table\"><thead><tr>\
                     <th scope=\"col\">Empregador / vínculo</th><th scope=\"col\">CNPJ / doc.</th>\
                     <th scope=\"col\">Período</th><th scope=\"col\">Competências</th>\
                     <th scope=\"col\">Indicadores</th></tr></thead><tbody>{rows}</tbody></table></div>"
                )
            };
            format!(
                "<section id=\"cnis-import-result\" class=\"diagnose-result\" role=\"status\" \
                 aria-labelledby=\"cnis-result-title\">\
                 <h3 id=\"cnis-result-title\">Resultado da importação CNIS</h3>\
                 <p class=\"record-meta\">Origem: <strong>{source}</strong> · \
                 {count} vínculo(s) encontrado(s)</p>{warnings_html}{links_html}</section>",
                source = escape_html(&source_label),
                count = resp.links.len(),
            )
        }
    };
    format!(
        "<section class=\"card calc-form\" aria-labelledby=\"cnis-import-title\">\
         <h2 id=\"cnis-import-title\">Importação CNIS (XLSX, PDF, CSV ou texto)</h2>\
         <p class=\"muted\">Lê o arquivo apenas em memória (máx. 10 MiB) e envia ao motor de \
         cálculos do escritório. O arquivo e o texto são limpos após o envio e nunca ficam \
         gravados no navegador.</p>{demo_banner}\
         <form class=\"cnis-form\" data-form=\"cnis-import\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"cnis-file\">Arquivo CNIS (.xlsx, .pdf, .csv ou .txt)</label>\
             <input id=\"cnis-file\" name=\"cnis-file\" type=\"file\" \
             accept=\".xlsx,.pdf,.csv,.txt\" data-file=\"cnis-upload\">\
             <p id=\"cnis-file-status\" class=\"field-hint\" role=\"status\">{file_status}</p></div>\
           <div class=\"field\"><label for=\"cnis-text\">ou cole o texto do extrato CNIS</label>\
             <textarea id=\"cnis-text\" name=\"cnis-text\" rows=\"4\" autocomplete=\"off\" \
             spellcheck=\"false\"></textarea>\
             <p class=\"field-hint\">Usado como <code>format: &quot;text&quot;</code> quando \
             nenhum arquivo estiver anexado; limpo após o envio.</p></div>\
         </div>\
         <div class=\"button-row\"><button type=\"submit\" id=\"cnis-import-submit\" \
         class=\"button button-primary\" data-action=\"cnis-import-submit\"{disabled}>\
         Importar CNIS</button></div></form>{result_html}</section>",
        file_status = escape_html(&file_status),
    )
}

fn calc_run_panel(app: &App) -> String {
    let demo_banner = if !app.is_authenticated() {
        "<p class=\"banner is-warning\" role=\"status\">Modo demonstração / sem sessão: a \
         execução no servidor exige sessão autenticada.</p>"
    } else {
        ""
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
                "<option value=\"{k}\"{selected}>{k}</option>",
                k = escape_html(kind)
            )
        })
        .collect();
    let busy = matches!(app.calc_run_state, CalcRunState::Running);
    let disabled = if busy { " disabled" } else { "" };
    let memorial_busy = matches!(app.calc_memorial_state, CalcMemorialState::Generating);
    let memorial_disabled = if memorial_busy { " disabled" } else { "" };
    let result_html = match &app.calc_run_state {
        CalcRunState::Idle => String::new(),
        CalcRunState::Running => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Executando cálculo no \
             servidor…</p>"
                .to_string()
        }
        CalcRunState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Cálculo no servidor \
             indisponível.</strong> {}</p>",
            escape_html(msg)
        ),
        CalcRunState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha ao executar cálculo.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        CalcRunState::Ready(resp) => format!(
            "<section id=\"calc-run-result\" class=\"diagnose-result\" role=\"status\" \
             aria-labelledby=\"calc-run-result-title\">\
             <h3 id=\"calc-run-result-title\">Resultado do servidor ({kind})</h3>\
             <pre class=\"recovery-codes\">{json}</pre></section>",
            kind = escape_html(&resp.kind),
            json = escape_html(&resp.pretty_result()),
        ),
    };
    let memorial_html = calc_memorial_result_panel(app);
    let memorial_kinds_hint = MEMORIAL_CALCULATION_KINDS.join(", ");
    format!(
        "<section class=\"card calc-form\" aria-labelledby=\"calc-run-title\">\
         <h2 id=\"calc-run-title\">Executar cálculo no servidor</h2>\
         <p class=\"muted\">Envia os parâmetros abaixo ao motor de cálculo do escritório. Quando \
         um CNIS é importado, o campo abaixo é preenchido automaticamente com os vínculos.</p>{demo_banner}\
         <form class=\"calc-run-form\" data-form=\"calc-run\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"calc-run-kind\">Tipo de cálculo</label>\
             <select id=\"calc-run-kind\" name=\"kind\" data-change=\"calc-run-kind\">\
             {kind_options}</select>\
             <p class=\"field-hint\">Para LC 142, use previdenciário com modo LC 142 ou gere o \
             memorial diretamente ({memorial_kinds_hint}).</p></div>\
           <div class=\"field\"><label for=\"calc-run-payload\">Parâmetros do cálculo</label>\
             <textarea id=\"calc-run-payload\" name=\"payload\" rows=\"5\" \
             data-input=\"calc-run-payload\" autocomplete=\"off\" \
             spellcheck=\"false\">{payload}</textarea>\
             <p class=\"field-hint\">Dados estruturados enviados ao motor de cálculo do servidor.</p></div>\
           <div class=\"field\"><label for=\"memorial-titulo\">Título do memorial (opcional)</label>\
             <input id=\"memorial-titulo\" name=\"memorial-titulo\" type=\"text\" \
             data-input=\"memorial-titulo\" value=\"{memorial_titulo}\" autocomplete=\"off\" \
             spellcheck=\"false\"></div>\
           <div class=\"field\"><label for=\"memorial-processo\">Número do processo (opcional)</label>\
             <input id=\"memorial-processo\" name=\"memorial-processo\" type=\"text\" \
             data-input=\"memorial-processo\" value=\"{memorial_processo}\" autocomplete=\"off\" \
             spellcheck=\"false\"></div>\
           <div class=\"field\"><label for=\"memorial-interessado\">Interessado (opcional)</label>\
             <input id=\"memorial-interessado\" name=\"memorial-interessado\" type=\"text\" \
             data-input=\"memorial-interessado\" value=\"{memorial_interessado}\" autocomplete=\"off\" \
             spellcheck=\"false\">\
             <p class=\"field-hint\">Metadados usados apenas na geração do memorial em memória; \
             limpos no logout e em “Limpar memorial”.</p></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"calc-run-submit\" class=\"button button-secondary\" \
             data-action=\"calc-run-submit\"{disabled}>Executar cálculo</button>\
           <button type=\"button\" id=\"calc-memorial-generate\" class=\"button button-primary\" \
             data-action=\"calc-memorial-generate\"{memorial_disabled}>Gerar Memorial (HTML)</button>\
         </div></form>{result_html}{memorial_html}</section>",
        payload = escape_html(&app.calc_run_payload),
        memorial_titulo = escape_html(&app.calc_memorial_titulo),
        memorial_processo = escape_html(&app.calc_memorial_processo),
        memorial_interessado = escape_html(&app.calc_memorial_interessado),
        memorial_kinds_hint = escape_html(&memorial_kinds_hint),
    )
}

fn calc_memorial_result_panel(app: &App) -> String {
    match &app.calc_memorial_state {
        CalcMemorialState::Idle => String::new(),
        CalcMemorialState::Generating => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Gerando memorial HTML no \
             servidor…</p>"
                .to_string()
        }
        CalcMemorialState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Memorial HTML \
             indisponível.</strong> {}</p>",
            escape_html(msg)
        ),
        CalcMemorialState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha ao gerar memorial.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        CalcMemorialState::Ready(resp) => {
            let safe_name = resp.safe_filename();
            let short_hash = resp.short_sha256();
            let hash_label = if short_hash.is_empty() {
                "não informado".to_string()
            } else {
                short_hash
            };
            let totals_html = {
                let totals = resp.totals();
                if totals.is_empty() {
                    String::new()
                } else {
                    let rows: String = totals
                        .iter()
                        .map(|(k, v)| {
                            format!(
                                "<tr><td>{}</td><td class=\"tabular\">{}</td></tr>",
                                escape_html(k),
                                escape_html(v)
                            )
                        })
                        .collect();
                    format!(
                        "<div class=\"table-wrap\"><table class=\"data-table\"><thead><tr>\
                         <th scope=\"col\">Indicador</th><th scope=\"col\">Valor</th></tr></thead>\
                         <tbody>{rows}</tbody></table></div>"
                    )
                }
            };
            let warnings_html = {
                let warnings = resp.warnings();
                if warnings.is_empty() {
                    String::new()
                } else {
                    let items: String = warnings
                        .iter()
                        .map(|w| format!("<li>{}</li>", escape_html(w)))
                        .collect();
                    format!(
                        "<div class=\"banner is-warning\" role=\"status\"><div><strong>Avisos do \
                         memorial</strong><ul class=\"diagnose-list\">{items}</ul></div></div>"
                    )
                }
            };
            // O conteúdo `resp.html` nunca é injetado no DOM: fica em memória apenas para download.
            format!(
                "<section id=\"calc-memorial-result\" class=\"diagnose-result memorial-summary\" \
                 role=\"status\" aria-labelledby=\"calc-memorial-result-title\">\
                 <h3 id=\"calc-memorial-result-title\">Memorial de cálculo pronto</h3>\
                 <p class=\"record-meta\">Tipo: <strong>{kind}</strong> · Arquivo: \
                 <code>{filename}</code> · SHA-256: <code class=\"tabular\">{sha}</code> · \
                 {bytes} bytes</p>\
                 <p class=\"muted\">Por segurança, o HTML do memorial não é renderizado dentro da \
                 aplicação; use o download seguro abaixo.</p>\
                 {totals_html}{warnings_html}\
                 <div class=\"button-row\">\
                   <button type=\"button\" id=\"calc-memorial-download\" \
                     class=\"button button-primary\" data-action=\"calc-memorial-download\">\
                     Baixar Memorial (.html)</button>\
                   <button type=\"button\" id=\"calc-memorial-clear\" \
                     class=\"button button-ghost\" data-action=\"calc-memorial-clear\">\
                     Limpar memorial</button>\
                 </div></section>",
                kind = escape_html(&resp.kind),
                filename = escape_html(&safe_name),
                sha = escape_html(&hash_label),
                bytes = resp.html.len(),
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
            label = escape_html(label),
        )
    };
    format!(
        "<div class=\"toolbar\"><div class=\"segmented\" role=\"group\" \
         aria-label=\"Seções de integrações e operação\">{a}{b}</div></div>",
        a = tab_btn(IntegrationsTab::Sources, "Fontes e API"),
        b = tab_btn(IntegrationsTab::Jobs, "Fila de coleta"),
    )
}

fn judicial_jobs_panel(app: &App) -> String {
    let demo_banner = if !app.is_authenticated() {
        "<p class=\"banner is-warning\" role=\"status\"><strong>Sem sessão autenticada.</strong> \
         Entre em Acesso para consultar, agendar ou disparar jobs de coleta.</p>"
    } else {
        ""
    };
    let error_html = match &app.judicial_job_error {
        Some(err) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ),
        None => String::new(),
    };
    let notice_html = match &app.judicial_job_notice {
        Some(note) => format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(note)
        ),
        None => String::new(),
    };
    let portal_options: String = DIAGNOSE_PORTALS
        .iter()
        .map(|portal| {
            let selected = if app.judicial_job_draft.portal == *portal {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{p}\"{selected}>{label}</option>",
                p = escape_html(portal),
                label = escape_html(&portal.to_ascii_uppercase()),
            )
        })
        .collect();
    let disabled = if app.judicial_job_busy || !app.is_authenticated() {
        " disabled"
    } else {
        ""
    };
    let list_html = match &app.judicial_jobs {
        RemoteListState::NotLoaded => empty_state(
            "Fila ainda não carregada",
            "Clique em \"Atualizar fila\" para consultar GET /api/judicial/jobs.",
        ),
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Carregando fila de coleta…</p>"
                .to_string()
        }
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(jobs) if jobs.is_empty() => empty_state(
            "Nenhum job na fila",
            "Agende uma coleta somente leitura (dry-run) ou ao vivo no formulário acima.",
        ),
        RemoteListState::Loaded(jobs) => {
            let rows: String = jobs
                .iter()
                .map(|job| {
                    let badge_cls = match job.status.trim().to_ascii_lowercase().as_str() {
                        "succeeded" | "completed" | "done" | "ok" | "concluido" => "is-success",
                        "failed" | "failed_permanent" | "error" | "falhou" => "is-danger",
                        "running" | "in_progress" | "executando" => "is-info",
                        _ => "is-warning",
                    };
                    let running_this =
                        app.judicial_job_running_id.as_deref() == Some(job.id.as_str());
                    let run_disabled = if running_this
                        || job.is_running()
                        || !app.is_authenticated()
                    {
                        " disabled"
                    } else {
                        ""
                    };
                    let run_label = if running_this {
                        "Executando…"
                    } else {
                        "Executar agora"
                    };
                    let error_cell = if job.last_error.is_empty() {
                        "—".to_string()
                    } else {
                        format!(
                            "<span class=\"muted\">{}</span>",
                            escape_html(&job.last_error)
                        )
                    };
                    format!(
                        "<tr><td><strong>{id}</strong><br><span class=\"muted\">{kind}</span></td>\
                         <td>{portal}</td><td>{mode}</td>\
                         <td><span class=\"badge {badge_cls}\">{status}</span></td>\
                         <td class=\"tabular\">{attempts}</td><td>{error_cell}</td>\
                         <td class=\"tabular\">{updated}</td>\
                         <td><button type=\"button\" class=\"button button-secondary button-small\" \
                         data-action=\"judicial-job-run\" data-id=\"{id}\"{run_disabled}>\
                         {run_label}</button></td></tr>",
                        id = escape_html(&job.id),
                        kind = escape_html(if job.kind.is_empty() {
                            "collect"
                        } else {
                            &job.kind
                        }),
                        portal = escape_html(&job.portal.to_ascii_uppercase()),
                        mode = escape_html(job.mode_label()),
                        status = escape_html(&job.status_label()),
                        attempts = escape_html(&job.attempts_label()),
                        updated = escape_html(if !job.updated_at.is_empty() {
                            &job.updated_at
                        } else if !job.created_at.is_empty() {
                            &job.created_at
                        } else {
                            "—"
                        }),
                    )
                })
                .collect();
            format!(
                "<div class=\"table-wrap\" role=\"region\" aria-label=\"Fila de jobs de coleta\" tabindex=\"0\">\
                 <table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Job</th><th scope=\"col\">Portal</th>\
                 <th scope=\"col\">Modo</th><th scope=\"col\">Status</th>\
                 <th scope=\"col\">Tentativas</th><th scope=\"col\">Erro (redigido)</th>\
                 <th scope=\"col\">Atualizado</th><th scope=\"col\">Ação</th>\
                 </tr></thead><tbody>{rows}</tbody></table></div>"
            )
        }
    };
    format!(
        "<section id=\"judicial-jobs-panel\" class=\"card\" aria-labelledby=\"judicial-jobs-title\">\
         <div class=\"toolbar\"><h2 id=\"judicial-jobs-title\">Fila de coleta judicial</h2>\
         <button type=\"button\" id=\"judicial-jobs-refresh\" class=\"button button-secondary button-small\" \
         data-action=\"judicial-jobs-refresh\">{refresh_icon} Atualizar fila</button></div>\
         <p class=\"muted\">Agende e execute consultas somente leitura na fila de coleta do \
         escritório.</p>\
         {demo_banner}{notice_html}{error_html}\
         <form class=\"auth-form\" data-form=\"judicial-job-create\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"job-portal\">Portal / fonte</label>\
             <select id=\"job-portal\" name=\"portal\" data-change=\"job-portal\">\
             {portal_options}</select></div>\
           <div class=\"field\"><label for=\"job-oab-number\">OAB (opcional)</label>\
             <input id=\"job-oab-number\" name=\"oab-number\" type=\"text\" \
             data-input=\"job-oab-number\" value=\"{oab}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"job-oab-uf\">UF (opcional)</label>\
             <input id=\"job-oab-uf\" name=\"oab-uf\" type=\"text\" maxlength=\"2\" \
             data-input=\"job-oab-uf\" value=\"{uf}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"job-cnj\">CNJ (opcional)</label>\
             <input id=\"job-cnj\" name=\"cnj\" type=\"text\" \
             data-input=\"job-cnj\" value=\"{cnj}\" autocomplete=\"off\"></div>\
         </div>\
         <label class=\"field-check\"><input type=\"checkbox\" id=\"job-dry-run\" \
         name=\"dry-run\" data-input=\"job-dry-run\"{dry_checked}> \
         Executar como simulação local (sem consulta externa)</label>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"job-create-submit\" class=\"button button-primary\" \
           data-action=\"job-create-submit\"{disabled}>Agendar coleta</button>\
         </div></form>{list_html}</section>",
        refresh_icon = icon("refresh"),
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
    if !app.is_authenticated() {
        return String::new();
    }
    if !app.is_admin() {
        return "<section class=\"card updates-card\" aria-labelledby=\"updates-title\">\
                <h2 id=\"updates-title\">Atualizações do aplicativo</h2>\
                <p class=\"muted\">Apenas administradores podem verificar ou configurar \
                atualizações do aplicativo.</p></section>"
            .to_string();
    }
    let server_in_progress = matches!(
        &app.system_updates,
        SystemUpdateLoadState::Loaded(st) if st.update_in_progress
    );
    let busy = app.system_updates_busy || server_in_progress;
    let disabled = if busy { " disabled" } else { "" };
    let mut body = String::new();
    if let Some(notice) = &app.system_updates_notice {
        let _ = write!(
            body,
            "<p class=\"banner is-success\" role=\"status\">{}</p>",
            escape_html(notice)
        );
    }
    if let Some(err) = &app.system_updates_error {
        let _ = write!(
            body,
            "<div class=\"banner is-error\" role=\"alert\">\
             <strong>Não foi possível concluir a atualização.</strong>\
             <details class=\"error-details\"><summary>Detalhes técnicos</summary>\
             <p>{}</p></details></div>",
            escape_html(err)
        );
    }

    match &app.system_updates {
        SystemUpdateLoadState::NotLoaded => {
            body.push_str(
                "<p class=\"muted\">Consulte o estado das atualizações desta instalação.</p>\
                 <div class=\"button-row\">\
                 <button type=\"button\" id=\"updates-refresh\" class=\"button button-secondary\" \
                 data-action=\"system-updates-refresh\">Verificar status</button></div>",
            );
        }
        SystemUpdateLoadState::Loading => {
            body.push_str(
                "<p class=\"muted\" role=\"status\" aria-busy=\"true\">\
                 Consultando estado das atualizações…</p>",
            );
        }
        SystemUpdateLoadState::Failed(detail) => {
            let _ = write!(
                body,
                "<div class=\"banner is-error\" role=\"alert\">\
                 <strong>Não foi possível consultar o estado das atualizações.</strong>\
                 <details class=\"error-details\"><summary>Detalhes técnicos</summary>\
                 <p>{}</p></details></div>\
                 <div class=\"button-row\">\
                 <button type=\"button\" id=\"updates-refresh\" class=\"button button-secondary\" \
                 data-action=\"system-updates-refresh\"{disabled}>Tentar novamente</button></div>",
                escape_html(detail)
            );
        }
        SystemUpdateLoadState::Loaded(status) => {
            let badge = if status.restart_required {
                "<span class=\"badge is-warning\">Reinicie o aplicativo para concluir</span>"
            } else if !status.managed_install {
                "<span class=\"badge is-info\">Instalação manual</span>"
            } else if status.available_version.is_some() {
                "<span class=\"badge is-info\">Nova versão disponível</span>"
            } else {
                "<span class=\"badge is-success\">Atualizado</span>"
            };
            let version_text = if status.current_version.is_empty() {
                "v0.1.0".to_string()
            } else {
                format!("v{}", status.current_version)
            };
            let _ = write!(
                body,
                "<p class=\"updates-summary\"><strong>Versão instalada:</strong> {ver} · {plat} {badge}</p>",
                ver = escape_html(&version_text),
                plat = escape_html(&status.platform_label()),
                badge = badge,
            );
            if let Some(checked) = &status.last_checked_at {
                let _ = write!(
                    body,
                    "<p class=\"muted\">Última verificação: {}</p>",
                    escape_html(checked)
                );
            }
            if status.restart_required {
                body.push_str(
                    "<p class=\"banner is-warning\" role=\"status\">\
                     Uma atualização foi instalada em segundo plano. Reinicie o aplicativo \
                     para usar a nova versão.</p>",
                );
            }
            if let Some(avail) = &status.available_version {
                let notes = status
                    .release_notes
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| format!("<p class=\"muted\">{}</p>", escape_html(s)))
                    .unwrap_or_default();
                let _ = write!(
                    body,
                    "<div class=\"banner is-info\" role=\"status\">\
                     <strong>Nova versão disponível: v{ver}</strong>{notes}</div>",
                    ver = escape_html(avail),
                    notes = notes
                );
            }
            if let Some(last_err) = &status.last_error {
                if app.system_updates_error.is_none() {
                    let _ = write!(
                        body,
                        "<div class=\"banner is-error\" role=\"alert\">\
                         <strong>A última tentativa de atualização encontrou um problema.</strong>\
                         <details class=\"error-details\"><summary>Detalhes técnicos</summary>\
                         <p>{}</p></details></div>",
                        escape_html(last_err)
                    );
                }
            }

            if !status.managed_install {
                body.push_str(
                    "<p class=\"muted\">Instalação manual / sem atualizador configurado. \
                     Use o instalador oficial para habilitar atualizações automáticas.</p>\
                     <div class=\"button-row\">\
                     <button type=\"button\" id=\"updates-refresh\" class=\"button button-secondary\" \
                     data-action=\"system-updates-refresh\"{disabled}>Atualizar status</button></div>",
                );
            } else {
                let auto_checked = if app.update_draft_auto {
                    " checked"
                } else {
                    ""
                };
                let sel_360 = if app.update_draft_interval == 360 {
                    " selected"
                } else {
                    ""
                };
                let sel_1440 = if app.update_draft_interval == 1440 {
                    " selected"
                } else {
                    ""
                };
                let sel_10080 = if app.update_draft_interval == 10080 {
                    " selected"
                } else {
                    ""
                };
                let custom_opt = if !matches!(app.update_draft_interval, 360 | 1440 | 10080) {
                    format!(
                        "<option value=\"{}\" selected>A cada {} min</option>",
                        app.update_draft_interval, app.update_draft_interval
                    )
                } else {
                    String::new()
                };
                let sel_stable = if app.update_draft_channel != "beta" {
                    " selected"
                } else {
                    ""
                };
                let sel_beta = if app.update_draft_channel == "beta" {
                    " selected"
                } else {
                    ""
                };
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
                     <div class=\"button-row\">\
                     <button type=\"button\" id=\"updates-check\" class=\"button button-secondary\" \
                     data-action=\"system-updates-check\"{check_disabled}>Verificar agora</button>\
                     <button type=\"button\" id=\"updates-save-settings\" class=\"button button-ghost\" \
                     data-action=\"system-updates-save-settings\"{disabled}>Salvar preferências</button>"
                );
                if let Some(avail) = &status.available_version {
                    let _ = write!(
                        body,
                        "<button type=\"button\" id=\"updates-apply\" class=\"button button-primary\" \
                         data-action=\"system-updates-apply\"{disabled}>Atualizar para v{}</button>",
                        escape_html(avail)
                    );
                }
                if let Some(prev) = &status.previous_version {
                    let _ = write!(
                        body,
                        "<button type=\"button\" id=\"updates-rollback\" class=\"button button-ghost\" \
                         data-action=\"system-updates-rollback\"{disabled}>Voltar para versão anterior (v{})</button>",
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
    let mut html = page_head(
        app,
        "Sistema",
        "Integrações e fontes",
        "Fontes somente leitura. Nenhuma escrita, ciência ou peticionamento é feito pela interface.",
    );
    html.push_str(&integrations_tabs_bar(app));
    if app.integrations_tab == IntegrationsTab::Jobs {
        html.push_str(&judicial_jobs_panel(app));
        return html;
    }
    let api_status = match &app.load {
        LoadState::CheckingApi => "Verificando conexão com o servidor do escritório…".to_string(),
        LoadState::DemoReady => app.api.detail.clone().unwrap_or_else(|| {
            "Modo demonstração: servidor não verificado ou indisponível.".to_string()
        }),
        LoadState::ApiReady => "Conectado e autenticado no servidor do escritório.".to_string(),
        LoadState::Error(detail) => format!("Falha ao consultar o servidor: {detail}"),
        LoadState::Conflict(detail) => format!("Conflito de atualização pendente: {detail}"),
        LoadState::Unauthorized(detail) => {
            format!("Servidor ativo, porém sem sessão autenticada: {detail}")
        }
        LoadState::Throttled(detail) => format!("Limite de tentativas atingido: {detail}"),
    };
    let health_label = health_status_label(app);
    let auth_label = match (&app.auth_user, app.api.authenticated) {
        (Some(user), _) => format!("sessão autenticada como {}", user.label()),
        (None, Some(false)) => "sem sessão autenticada".to_string(),
        (None, Some(true)) => "sessão autenticada (perfil não carregado)".to_string(),
        (None, None) => "sessão não verificada".to_string(),
    };
    let state_label = match &app.api.state {
        Some(summary) => state_summary_label(summary),
        None => "estado do backend não carregado nesta sessão".to_string(),
    };
    let data_label = match app.source {
        DataSource::Demo => format!(
            "Demonstração sintética · {} registro(s) exibido(s)",
            app.data.processes.len()
                + app.data.publications.len()
                + app.data.tasks.len()
                + app.data.agenda.len()
                + app.data.contacts.len()
        ),
        DataSource::Api => format!(
            "Backend (API) · {} processo(s), {} publicação(ões), {} tarefa(s), {} compromisso(s), \
             {} contato(s), {} cálculo(s), {} fonte(s)",
            app.data.processes.len(),
            app.data.publications.len(),
            app.data.tasks.len(),
            app.data.agenda.len(),
            app.data.contacts.len(),
            app.data.calculations.len(),
            app.data.sources.len(),
        ),
    };
    html.push_str(&format!(
        "<section class=\"card api-card\"><h2>Conexão com o escritório</h2><p id=\"api-status\">{api_status}</p>\
         <p class=\"muted\">Alterações salvas automaticamente no escritório, com verificação de \
         sessão e proteção contra sobrescrita simultânea.</p>\
         <details class=\"contract-details\"><summary>Detalhes técnicos da conexão</summary>\
         <dl class=\"api-facts\"><dt>Saúde do servidor</dt><dd>{health_label}</dd>\
         <dt>Sessão</dt><dd>{auth_label}</dd>\
         <dt>Estado sincronizado</dt><dd>{state_label}</dd>\
         <dt>Origem das telas</dt><dd>{data_label}</dd></dl></details>\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"refresh-api\" class=\"button button-secondary\" data-action=\"refresh-api\">\
         {icon} Verificar conexão</button>\
         <button type=\"button\" id=\"simulate-conflict\" class=\"button button-ghost\" data-action=\"simulate-conflict\">\
         Pré-visualizar conflito (demonstração)</button>\
         <button type=\"button\" class=\"button button-ghost\" data-action=\"navigate\" data-screen=\"acesso\">\
         Abrir acesso</button>\
         <button type=\"button\" class=\"button button-ghost\" data-action=\"navigate\" data-screen=\"credenciais\">\
         Credenciais judiciais</button></div></section>",
        api_status = escape_html(&api_status),
        health_label = escape_html(&health_label),
        auth_label = escape_html(&auth_label),
        state_label = escape_html(&state_label),
        data_label = escape_html(&data_label),
        icon = icon("refresh"),
    ));
    html.push_str(&system_updates_card(app));
    if app.source == DataSource::Api && app.data.sources.is_empty() {
        html.push_str(&empty_state(
            "Nenhuma fonte cadastrada no backend",
            "O estado recebido não trouxe fontes/integrações. A lista é somente leitura.",
        ));
        return html;
    }
    html.push_str("<div class=\"source-grid\">");
    for source in &app.data.sources {
        if source.id == "src-api" {
            continue;
        }
        let source_icon = match source.id.as_str() {
            "src-djen" | "djen-cnj" => "source-mailbox",
            "src-datajud" | "datajud-cnj" => "source-database",
            _ => "integrations",
        };
        let health = if source.healthy {
            "<span class=\"badge is-success\">Disponível</span>"
        } else {
            "<span class=\"badge is-info\">Somente leitura</span>"
        };
        html.push_str(&format!(
            "<article class=\"card source-card\">{icon}<h2>{name}</h2>\
             <p class=\"record-meta\">{kind}</p>\
             <p>{health}</p><p class=\"muted\">{status}</p><p>{detail}</p></article>",
            icon = icon(source_icon),
            name = escape_html(&source.name),
            kind = escape_html(&source.kind),
            health = health,
            status = escape_html(&source.status_label),
            detail = escape_html(&source.detail),
        ));
    }
    html.push_str("</div>");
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
    hint: Option<&str>,
) -> String {
    let hint_html = match hint {
        Some(hint) => format!(
            "<p class=\"field-hint\" id=\"{id}-hint\">{}</p>",
            escape_html(hint)
        ),
        None => String::new(),
    };
    let described = if hint.is_some() {
        format!(" aria-describedby=\"{id}-hint\"")
    } else {
        String::new()
    };
    format!(
        "<div class=\"field\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{name}\" type=\"{input_type}\" data-input=\"{id}\" \
         value=\"{value}\" autocomplete=\"{autocomplete}\" autocapitalize=\"off\" \
         spellcheck=\"false\"{described}>{hint_html}</div>",
        label = escape_html(label),
        name = escape_html(id.trim_start_matches("auth-")),
        value = escape_html(value),
    )
}

/// Campo sensível: o valor nunca é re-renderizado no HTML.
fn field_secret(
    id: &str,
    label: &str,
    input_type: &str,
    autocomplete: &str,
    hint: Option<&str>,
) -> String {
    let hint_html = match hint {
        Some(hint) => format!(
            "<p class=\"field-hint\" id=\"{id}-hint\">{}</p>",
            escape_html(hint)
        ),
        None => String::new(),
    };
    let described = if hint.is_some() {
        format!(" aria-describedby=\"{id}-hint\"")
    } else {
        String::new()
    };
    format!(
        "<div class=\"field\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{name}\" type=\"{input_type}\" data-input=\"{id}\" \
         value=\"\" autocomplete=\"{autocomplete}\" spellcheck=\"false\"{described}>{hint_html}</div>",
        label = escape_html(label),
        name = escape_html(id.trim_start_matches("auth-")),
    )
}

fn auth_mode_tabs(app: &App) -> String {
    let tab = |mode: AuthMode, label: &str| {
        let active = app.auth_mode == mode;
        format!(
            "<button type=\"button\" id=\"auth-tab-{key}\" class=\"segmented-button{cls}\" \
             data-action=\"auth-mode\" data-value=\"{key}\" aria-pressed=\"{active}\">\
             {label}</button>",
            key = mode.key(),
            cls = if active { " is-active" } else { "" },
            label = escape_html(label),
        )
    };
    let mut buttons = String::new();
    buttons.push_str(&tab(AuthMode::Login, "Entrar"));
    buttons.push_str(&tab(AuthMode::InviteAccept, "Aceitar convite"));
    buttons.push_str(&tab(AuthMode::Forgot, "Esqueci a senha"));
    buttons.push_str(&tab(AuthMode::Reset, "Redefinir senha"));
    if app.auth_configured != Some(true) {
        buttons.push_str(&tab(AuthMode::Setup, "Primeiro acesso"));
    }
    format!(
        "<div id=\"authTabs\" class=\"segmented auth-tabs\" role=\"group\" aria-label=\"Modos de acesso\">\
         {buttons}</div>"
    )
}

fn auth_links(app: &App) -> String {
    let mut links = String::new();
    let link = |value: &str, label: &str| {
        format!(
            "<button type=\"button\" class=\"button button-ghost\" data-action=\"auth-mode\" \
             data-value=\"{value}\">{label}</button>",
            label = escape_html(label)
        )
    };
    match app.auth_mode {
        AuthMode::Login => {
            links.push_str(&link("forgot", "Esqueci a senha"));
            links.push_str(&link("invite-accept", "Aceitar convite"));
            if app.auth_configured != Some(true) {
                links.push_str(&link("setup", "Criar o primeiro acesso"));
            }
        }
        AuthMode::Totp => links.push_str(&link("login", "Voltar ao login")),
        AuthMode::Setup => {
            links.push_str(&link("login", "Já tenho acesso"));
            if !app.api.connected() {
                links.push_str(
                    r#"<button type="button" class="button button-ghost" data-action="setup-preview">Pré-visualizar desafio (demonstração)</button>"#,
                );
            }
        }
        AuthMode::SetupVerify => {
            links.push_str(
                r#"<button type="button" class="button button-ghost" data-action="setup-restart">Recomeçar cadastro</button>"#,
            );
            links.push_str(&link("login", "Já tenho acesso"));
        }
        AuthMode::Forgot => {
            links.push_str(&link("login", "Voltar ao login"));
            links.push_str(&link("reset", "Já tenho um token de redefinição"));
        }
        AuthMode::Reset => links.push_str(&link("login", "Voltar ao login")),
        AuthMode::InviteAccept => links.push_str(&link("login", "Voltar ao login")),
    }
    format!("<div class=\"button-row auth-links\">{links}</div>")
}

fn auth_form(app: &App) -> String {
    let mode = app.auth_mode;
    let mut fields = String::new();
    match mode {
        AuthMode::Login | AuthMode::Totp => {
            fields.push_str(&field_text(
                "auth-username",
                "Usuário",
                "text",
                &app.auth_form.username,
                "username",
                None,
            ));
            fields.push_str(&field_secret(
                "auth-password",
                "Senha",
                "password",
                "current-password",
                Some("A senha fica apenas em memória e nunca é gravada no navegador."),
            ));
            if mode == AuthMode::Totp || app.auth_mfa_required {
                fields.push_str(&field_secret(
                    "auth-totp",
                    "Código TOTP (6 dígitos)",
                    "text",
                    "one-time-code",
                    Some("Informe o código atual do aplicativo autenticador."),
                ));
            }
            fields.push_str(&format!(
                "<label class=\"field-check\"><input type=\"checkbox\" id=\"auth-trust-browser\" \
                 name=\"trust-browser\" data-input=\"auth-trust-browser\"{checked}> Não pedir o \
                 segundo fator (2FA/MFA) neste navegador por 30 dias. A senha continua \
                 obrigatória.</label>",
                checked = if app.auth_form.trust_browser {
                    " checked"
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
                &app.auth_form.display_name,
                "name",
                None,
            ));
            fields.push_str(&field_text(
                "auth-username",
                "Usuário",
                "text",
                &app.auth_form.username,
                "username",
                Some("3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado."),
            ));
            fields.push_str(&field_text(
                "auth-email",
                "E-mail",
                "email",
                &app.auth_form.email,
                "email",
                None,
            ));
            fields.push_str(&field_text(
                "auth-oab",
                "OAB (número)",
                "text",
                &app.auth_form.oab,
                "off",
                Some("Opcional; informe a UF junto."),
            ));
            fields.push_str(&field_text(
                "auth-oab-uf",
                "UF da OAB",
                "text",
                &app.auth_form.oab_uf,
                "off",
                Some("Duas letras, ex.: RS."),
            ));
            fields.push_str(&field_secret(
                "auth-password",
                "Senha",
                "password",
                "new-password",
                Some("10 a 128 caracteres, com ao menos três grupos de caracteres."),
            ));
            fields.push_str(&field_secret(
                "auth-confirm-password",
                "Confirmar senha",
                "password",
                "new-password",
                None,
            ));
            fields.push_str(&format!(
                "<label class=\"field-check\"><input type=\"checkbox\" id=\"auth-enable-monitoring\" \
                 data-input=\"auth-enable-monitoring\"{checked}> Ativar monitoramento judicial \
                 automático (exige OAB/UF)</label>",
                checked = if app.auth_form.enable_monitoring {
                    " checked"
                } else {
                    ""
                },
            ));
            fields.push_str(&field_secret(
                "auth-bootstrap-token",
                "Token de bootstrap (opcional)",
                "password",
                "off",
                Some(
                    "Enviado como bootstrapToken quando o servidor exige \
                     SETUP_BOOTSTRAP_TOKEN/ATRIUM_SETUP_BOOTSTRAP_TOKEN. O bootToken do \
                     desktop (ATRIUM_BOOT_TOKEN em /api/health) é outro valor e não deve ser \
                     colado aqui. O valor fica apenas em memória.",
                ),
            ));
        }
        AuthMode::SetupVerify => {
            fields.push_str(&field_secret(
                "auth-setup-code",
                "Código do autenticador (6 dígitos)",
                "text",
                "one-time-code",
                Some(
                    "Digite o código de 6 dígitos gerado pelo aplicativo autenticador, ou clique \
                     em “Continuar sem 2FA” abaixo para ativar depois.",
                ),
            ));
        }
        AuthMode::Forgot => {
            fields.push_str(&field_text(
                "auth-identifier",
                "Usuário ou e-mail",
                "text",
                &app.auth_form.identifier,
                "username",
                Some("Se este identificador existir, o servidor enviará um link de redefinição."),
            ));
        }
        AuthMode::Reset => {
            fields.push_str(&field_secret(
                "auth-reset-token",
                "Token de redefinição",
                "text",
                "off",
                Some("Token recebido por e-mail."),
            ));
            fields.push_str(&field_secret(
                "auth-new-password",
                "Nova senha",
                "password",
                "new-password",
                Some("10 a 128 caracteres, com ao menos três grupos de caracteres."),
            ));
        }
        AuthMode::InviteAccept => {
            fields.push_str(&field_secret(
                "auth-invite-token",
                "Token de convite",
                "password",
                "off",
                Some("Token recebido do administrador; fica apenas em memória e é limpo após o envio."),
            ));
            fields.push_str(&field_text(
                "auth-display-name",
                "Nome completo",
                "text",
                &app.auth_form.display_name,
                "name",
                None,
            ));
            fields.push_str(&field_text(
                "auth-username",
                "Usuário",
                "text",
                &app.auth_form.username,
                "username",
                Some("3 a 32 caracteres: letras, números, ponto, hífen ou sublinhado."),
            ));
            fields.push_str(&field_text(
                "auth-email",
                "E-mail (opcional)",
                "email",
                &app.auth_form.email,
                "email",
                Some("Se informado, deve coincidir com o e-mail do convite."),
            ));
            fields.push_str(&field_secret(
                "auth-password",
                "Senha",
                "password",
                "new-password",
                Some("10 a 128 caracteres, com ao menos três grupos de caracteres."),
            ));
            fields.push_str(&field_secret(
                "auth-confirm-password",
                "Confirmar senha",
                "password",
                "new-password",
                None,
            ));
        }
    }
    let submit_label = match mode {
        AuthMode::Login => "Entrar",
        AuthMode::Setup => "Criar acesso",
        AuthMode::SetupVerify => "Confirmar configuração",
        AuthMode::Totp => "Confirmar código",
        AuthMode::Forgot => "Solicitar redefinição",
        AuthMode::Reset => "Definir senha",
        AuthMode::InviteAccept => "Aceitar convite",
    };
    let secondary_action = if mode == AuthMode::SetupVerify {
        "<button type=\"button\" id=\"setup-skip-mfa\" class=\"button button-secondary\" \
         data-action=\"setup-skip-mfa\">Continuar sem 2FA</button>"
    } else {
        ""
    };
    format!(
        "<form class=\"auth-form\" data-form=\"auth\" data-mode=\"{mode}\" novalidate>\
         <div class=\"form-grid\">{fields}</div>\
         <div class=\"button-row\"><button type=\"submit\" class=\"button button-primary\" \
         data-action=\"auth-submit\">{icon} {label}</button>{secondary_action}\
         {busy}</div></form>",
        mode = mode.key(),
        icon = icon(if app.auth_busy { "refresh" } else { "login" }),
        label = escape_html(submit_label),
        secondary_action = secondary_action,
        busy = if app.auth_busy {
            "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Enviando… aguarde a resposta do servidor.</span>"
        } else {
            ""
        },
    )
}

fn setup_challenge_panel(app: &App) -> String {
    if app.auth_mode != AuthMode::SetupVerify {
        return String::new();
    }
    let Some(challenge) = &app.setup_challenge else {
        return String::new();
    };
    let preview = if challenge.demo_preview {
        "<p class=\"banner is-warning\" role=\"status\"><strong>Pré-visualização \
         (demonstração).</strong> Nenhum desafio real foi emitido pelo servidor e a confirmação \
         não é enviada. Com o backend em execução, o servidor devolve este desafio em duas \
         etapas.</p>"
    } else {
        ""
    };
    let secret = if challenge.manual_secret.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"record-meta\"><strong>Segredo manual (use se não puder ler o QR):</strong></p>\
             <code class=\"secret-once\" id=\"setup-manual-secret\">{}</code>",
            escape_html(&challenge.manual_secret)
        )
    };
    let uri = if challenge.otpauth_url.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"record-meta\"><strong>URI otpauth:</strong></p>\
             <code class=\"secret-once\" id=\"setup-otpauth-url\">{}</code>",
            escape_html(&challenge.otpauth_url)
        )
    };
    let otpauth_trimmed = challenge.otpauth_url.trim();
    let qr_svg = if otpauth_trimmed.is_empty() {
        None
    } else {
        render_qr_svg(otpauth_trimmed).ok()
    };
    let qr = if let Some(svg) = qr_svg {
        format!(
            "<div class=\"credential-qr setup-qr-box\" id=\"setup-qr-svg-wrap\">\
             {svg}\
             <p class=\"field-hint\">Escaneie este QR Code com seu aplicativo autenticador \
             (Google Authenticator, Authy, 1Password ou compatível).</p>\
             </div>"
        )
    } else {
        match challenge
            .qr_data_url
            .as_deref()
            .and_then(crate::api::sanitize_qr_data_url)
        {
            Some(qr) => format!(
                "<div class=\"credential-qr setup-qr-box\"><img src=\"{}\" \
                 alt=\"QR do autenticador para o desafio de configuração\" width=\"220\" height=\"220\">\
                 </div>",
                escape_html(&qr)
            ),
            None => String::new(),
        }
    };
    let manual_details =
        if !challenge.manual_secret.trim().is_empty() || !otpauth_trimmed.is_empty() {
            format!(
                "<details class=\"setup-manual-details\">\
             <summary>Não consegue ler o QR? Mostrar chave manual e URI</summary>\
             <div class=\"setup-manual-body\">{secret}{uri}</div>\
             </details>"
            )
        } else {
            String::new()
        };
    let expiry = match challenge.expires_label() {
        Some(label) => format!("<p class=\"record-meta\">{}</p>", escape_html(&label)),
        None => "<p class=\"record-meta\">O servidor não informou a validade deste desafio.</p>"
            .to_string(),
    };
    format!(
        "<section class=\"card auth-challenge\" aria-labelledby=\"setup-challenge-title\">\
         <h3 id=\"setup-challenge-title\">Desafio de configuração em duas etapas</h3>\
         <p class=\"record-meta\">Escaneie o QR Code no aplicativo autenticador e informe o código \
         de 6 dígitos abaixo, ou clique em <strong>Continuar sem 2FA</strong> para concluir em um \
         clique. O setupToken, o segredo e o código ficam apenas em memória.</p>\
         {preview}{qr}{manual_details}{expiry}",
        preview = preview,
        qr = qr,
        manual_details = manual_details,
        expiry = expiry,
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
         <p>Guarde estes códigos em local seguro. Eles são exibidos uma única vez e cada um \
         funciona uma vez só.</p>\
         <pre class=\"recovery-codes\">{codes}</pre>\
         <button type=\"button\" class=\"button button-secondary\" data-action=\"dismiss-recovery\">\
         Já guardei os códigos</button></section>",
        codes = codes.join("\n"),
    )
}

fn session_card(app: &App) -> String {
    let Some(user) = &app.auth_user else {
        return String::new();
    };
    let oab = user
        .oab_label()
        .map(|label| format!("<dt>OAB</dt><dd>{}</dd>", escape_html(&label)))
        .unwrap_or_default();
    let trusted_row = if app.auth_trusted_device {
        "<dt>Dispositivo confiável</dt><dd><span class=\"badge is-info\">Segundo fator (2FA/MFA) \
         dispensado por até 30 dias; a senha continua obrigatória</span></dd>"
    } else {
        ""
    };
    let revoke_button = if app.auth_trusted_device {
        let disabled = if app.auth_revoke_busy {
            " disabled"
        } else {
            ""
        };
        let label = if app.auth_revoke_busy {
            "Revogando…"
        } else {
            "Revogar dispositivo confiável"
        };
        format!(
            "<button type=\"button\" id=\"revoke-trusted-device\" class=\"button button-secondary\" \
             data-action=\"revoke-trusted-device\"{disabled}>{label}</button>"
        )
    } else {
        String::new()
    };
    let mfa_badge = match user.mfa_enabled {
        Some(true) => "<span class=\"badge is-success\">MFA ativo</span>",
        Some(false) => "<span class=\"badge is-warning\">MFA inativo</span>",
        None => "<span class=\"badge is-neutral\">MFA não informado</span>",
    };
    let step_up_row = match &app.step_up_grant {
        Some(grant) => {
            let expires = grant
                .expires_label()
                .map(|e| format!(" · até {e}"))
                .unwrap_or_default();
            format!(
                "<dt>Step-up em memória</dt><dd><span class=\"badge is-info\">{}</span>{}</dd>",
                escape_html(step_up_scope_label(&grant.scope)),
                escape_html(&expires),
            )
        }
        None => String::new(),
    };
    let clear_step_up = if app.step_up_grant.is_some() {
        "<button type=\"button\" id=\"clear-step-up\" class=\"button button-ghost button-small\" \
         data-action=\"clear-step-up\">Limpar token step-up</button>"
    } else {
        ""
    };
    let admin_link = if user.is_admin() {
        "<button type=\"button\" class=\"button button-secondary\" data-action=\"navigate\" \
         data-screen=\"credenciais\">Credenciais judiciais</button>\
         <button type=\"button\" class=\"button button-secondary\" data-action=\"open-account-tab\" \
         data-value=\"admin\">Administração</button>\
         <button type=\"button\" class=\"button button-secondary\" data-action=\"open-account-tab\" \
         data-value=\"backups\">Backups</button>"
    } else {
        ""
    };
    let workspace_dd = match &app.workspaces {
        RemoteListState::Loaded(_) => match app.active_workspace() {
            Some(ws) => format!(
                "{} <span class=\"muted\">({})</span>",
                escape_html(&ws.label()),
                escape_html(&ws.id)
            ),
            None => "nenhum workspace ativo retornado".to_string(),
        },
        RemoteListState::Loading => "carregando…".to_string(),
        RemoteListState::Unavailable(_) => "indisponível neste servidor".to_string(),
        RemoteListState::Forbidden(_) => "acesso negado".to_string(),
        RemoteListState::Error(msg) => escape_html(msg),
        RemoteListState::NotLoaded => "não carregado".to_string(),
    };
    format!(
        "<section class=\"card session-card\" aria-labelledby=\"session-title\">\
         <h2 id=\"session-title\">Sessão ativa</h2>\
         <dl><dt>Nome</dt><dd>{name}</dd><dt>Usuário</dt><dd>{username}</dd>\
         <dt>Papel</dt><dd>{role}</dd><dt>E-mail</dt><dd>{email}</dd>{oab}\
         <dt>Workspace ativo</dt><dd id=\"active-workspace-value\">{workspace_dd}</dd>\
         <dt>Segundo fator</dt><dd>{mfa_badge}</dd>{trusted_row}{step_up_row}</dl>\
         <p class=\"muted\">O token CSRF, o stepUpToken e a sessão ficam apenas em memória; o \
         cookie de sessão é <code>HttpOnly</code> e pertence ao servidor.</p>\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"workspaces-refresh\" class=\"button button-ghost button-small\" \
         data-action=\"workspaces-refresh\">Atualizar workspace</button>\
         <button type=\"button\" id=\"open-step-up\" class=\"button button-secondary\" \
         data-action=\"open-step-up\" data-value=\"account:mfa\">Reautenticar (step-up)</button>\
         {clear_step_up}\
         <button type=\"button\" id=\"logout-session\" class=\"button button-secondary\" \
         data-action=\"logout\">{logout_icon} Sair</button>{revoke_button}{admin_link}</div></section>",
        name = escape_html(&user.label()),
        username = escape_html(&user.username),
        role = escape_html(&user.role_label()),
        email = escape_html(if user.email.trim().is_empty() {
            "não informado"
        } else {
            user.email.as_str()
        }),
        oab = oab,
        mfa_badge = mfa_badge,
        trusted_row = trusted_row,
        step_up_row = step_up_row,
        clear_step_up = clear_step_up,
        logout_icon = icon("logout"),
        revoke_button = revoke_button,
        admin_link = admin_link,
    )
}

/// Card "Dispositivos Confiáveis (2FA)" da conta autenticada.
fn trusted_devices_card(app: &App) -> String {
    if !app.is_authenticated() {
        return String::new();
    }
    let disabled = if app.trusted_devices_busy {
        " disabled"
    } else {
        ""
    };
    let list = match &app.trusted_devices {
        RemoteListState::NotLoaded => {
            "<p class=\"muted\">Lista ainda não carregada.</p>".to_string()
        }
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\">Carregando dispositivos…</p>".to_string()
        }
        RemoteListState::Unavailable(message)
        | RemoteListState::Forbidden(message)
        | RemoteListState::Error(message) => format!(
            "<p class=\"form-error\" role=\"alert\">{}</p>",
            escape_html(message)
        ),
        RemoteListState::Loaded(items) if items.is_empty() => {
            "<p class=\"muted\">Nenhum dispositivo confiável nesta conta.</p>".to_string()
        }
        RemoteListState::Loaded(items) => {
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
                        .map(format_timestamp_ms_utc)
                        .unwrap_or_else(|| "não informado".to_string());
                    format!(
                        "<tr><td>{label}{current}</td><td>{last_used}</td><td>{expires}</td>\
                         <td><button type=\"button\" class=\"button button-ghost button-small\" \
                         data-action=\"trusted-devices-revoke\" data-value=\"{id}\" \
                         aria-label=\"Revogar {label}\"{disabled}>Revogar</button></td></tr>",
                        label = escape_html(&item.label),
                        last_used = escape_html(&last_used),
                        expires = escape_html(&format_timestamp_ms_utc(item.expires_at_ms)),
                        id = escape_html(&item.id),
                    )
                })
                .collect();
            format!(
                "<div class=\"table-wrap\"><table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Navegador</th><th scope=\"col\">Último uso</th>\
                 <th scope=\"col\">Expira em</th><th scope=\"col\">Ação</th></tr></thead>\
                 <tbody>{rows}</tbody></table></div>"
            )
        }
    };
    let revoke_all = if app.trusted_devices.items().is_empty() {
        String::new()
    } else {
        format!(
            "<button type=\"button\" id=\"trusted-devices-revoke-all\" \
             class=\"button button-secondary button-small\" \
             data-action=\"trusted-devices-revoke-all\"{disabled}>Revogar todos</button>"
        )
    };
    let error = app
        .trusted_devices_error
        .as_deref()
        .map(|message| {
            format!(
                "<p class=\"form-error\" role=\"alert\">{}</p>",
                escape_html(message)
            )
        })
        .unwrap_or_default();
    let notice = app
        .trusted_devices_notice
        .as_deref()
        .map(|message| {
            format!(
                "<p class=\"muted\" role=\"status\">{}</p>",
                escape_html(message)
            )
        })
        .unwrap_or_default();
    format!(
        "<section class=\"card\" id=\"trusted-devices\" aria-labelledby=\"trusted-devices-title\">\
         <h2 id=\"trusted-devices-title\">Dispositivos Confiáveis (2FA)</h2>\
         <p class=\"muted\">Dispensam o segundo fator por até 30 dias; a senha continua \
         obrigatória. Limite de 5 por conta: o sexto substitui o mais antigo.</p>\
         {error}{notice}{list}\
         <div class=\"button-row\"><button type=\"button\" id=\"trusted-devices-refresh\" \
         class=\"button button-ghost button-small\" \
         data-action=\"trusted-devices-refresh\"{disabled}>Atualizar lista</button>\
         {revoke_all}</div></section>"
    )
}

fn step_up_modal(app: &App) -> String {
    if !app.step_up_modal_open {
        return String::new();
    }
    let scope_options: String = STEP_UP_SCOPES
        .iter()
        .map(|scope| {
            let selected = if app.step_up_modal_scope == *scope {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{s}\"{selected}>{label}</option>",
                s = escape_html(scope),
                label = escape_html(step_up_scope_label(scope)),
            )
        })
        .collect();
    let error = match &app.step_up_error {
        Some(err) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ),
        None => String::new(),
    };
    let disabled = if app.step_up_busy { " disabled" } else { "" };
    let subtitle = app
        .step_up_modal_prompt
        .as_deref()
        .unwrap_or("Esta ação sensível exige uma confirmação recente da sua identidade.");
    format!(
        "<div class=\"modal-backdrop\" role=\"presentation\">\
         <section id=\"step-up-modal\" class=\"card modal-dialog\" role=\"dialog\" \
         aria-modal=\"true\" aria-labelledby=\"step-up-modal-title\">\
         <div class=\"v2-sheet-header\"><div><h2 id=\"step-up-modal-title\">Confirme sua identidade</h2>\
         <p class=\"muted\">{subtitle} A confirmação vale apenas uma vez e é limpa após o uso ou ao sair.</p>\
         </div></div>{error}\
         <form class=\"auth-form\" data-form=\"step-up\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"step-up-scope\">Ação protegida</label>\
             <select id=\"step-up-scope\" name=\"scope\" data-change=\"step-up-scope\">\
             {scope_options}</select></div>\
           <div class=\"field\"><label for=\"step-up-password\">Senha atual (obrigatória)</label>\
             <input id=\"step-up-password\" name=\"password\" type=\"password\" value=\"\" \
             autocomplete=\"current-password\">\
             <p class=\"field-hint\">Se a autenticação em dois fatores estiver ativa, informe também o código do autenticador ou um código de recuperação.</p></div>\
           <div class=\"field\"><label for=\"step-up-code\">Código do autenticador (6 dígitos)</label>\
             <input id=\"step-up-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
             value=\"\" autocomplete=\"one-time-code\"></div>\
           <div class=\"field\"><label for=\"step-up-recovery\">Código de recuperação (opcional)</label>\
             <input id=\"step-up-recovery\" name=\"recovery-code\" type=\"text\" value=\"\" \
             autocomplete=\"off\"></div>\
         </div>\
         <div class=\"button-row v2-sheet-footer\">\
           <button type=\"button\" id=\"step-up-cancel\" class=\"button button-ghost\" \
           data-action=\"close-step-up\">Cancelar</button>\
           <button type=\"submit\" id=\"step-up-submit\" class=\"button button-primary\" \
           data-action=\"step-up-submit\"{disabled}>Confirmar identidade</button>\
         </div></form></section></div>",
        subtitle = escape_html(subtitle),
    )
}

fn mfa_management_card(app: &App) -> String {
    let error = match &app.mfa_error {
        Some(err) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ),
        None => String::new(),
    };
    let notice = match &app.mfa_notice {
        Some(msg) => format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        None => String::new(),
    };
    let step_up_notice = match &app.step_up_notice {
        Some(msg) => format!(
            "<p class=\"banner is-info\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        None => String::new(),
    };
    let disabled = if app.mfa_busy { " disabled" } else { "" };
    let challenge_panel = if let Some(challenge) = &app.mfa_enroll_challenge {
        let secret = if challenge.manual_secret.trim().is_empty() {
            String::new()
        } else {
            format!(
                "<p class=\"record-meta\"><strong>Segredo manual:</strong></p>\
                 <code class=\"secret-once\" id=\"mfa-manual-secret\">{}</code>",
                escape_html(&challenge.manual_secret)
            )
        };
        let uri = if challenge.otpauth_url.trim().is_empty() {
            String::new()
        } else {
            format!(
                "<p class=\"record-meta\"><strong>URI otpauth:</strong></p>\
                 <code class=\"secret-once\" id=\"mfa-otpauth-url\">{}</code>",
                escape_html(&challenge.otpauth_url)
            )
        };
        let otpauth_trimmed = challenge.otpauth_url.trim();
        let qr_svg = if otpauth_trimmed.is_empty() {
            None
        } else {
            render_qr_svg(otpauth_trimmed).ok()
        };
        let qr = if let Some(svg) = qr_svg {
            format!(
                "<div class=\"credential-qr setup-qr-box\" id=\"mfa-qr-svg-wrap\">\
                 {svg}\
                 <p class=\"field-hint\">Escaneie este QR Code com seu aplicativo autenticador.</p>\
                 </div>"
            )
        } else {
            match challenge
                .qr_data_url
                .as_deref()
                .and_then(crate::api::sanitize_qr_data_url)
            {
                Some(qr) => format!(
                    "<div class=\"credential-qr setup-qr-box\"><img src=\"{}\" \
                     alt=\"QR do autenticador para ativação de MFA\" width=\"220\" height=\"220\"></div>",
                    escape_html(&qr)
                ),
                None => String::new(),
            }
        };
        let expiry = challenge
            .expires_label()
            .map(|l| format!("<p class=\"record-meta\">{}</p>", escape_html(&l)))
            .unwrap_or_default();
        let form_name = "mfa-verify";
        let heading = if challenge.is_rotation {
            "Confirmar rotação de MFA"
        } else {
            "Confirmar ativação de MFA"
        };
        format!(
            "<div class=\"auth-challenge card\">\
             <h3>{heading}</h3>{secret}{uri}{qr}{expiry}\
             <form class=\"auth-form\" data-form=\"{form_name}\" novalidate>\
             <div class=\"form-grid\">\
               <div class=\"field\"><label for=\"mfa-verify-code\">Código do autenticador (6 dígitos)</label>\
                 <input id=\"mfa-verify-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
                 value=\"\" autocomplete=\"one-time-code\"></div>\
             </div>\
             <div class=\"button-row\">\
               <button type=\"submit\" id=\"mfa-verify-submit\" class=\"button button-primary\" \
               data-action=\"mfa-verify-submit\"{disabled}>Confirmar código</button>\
               <button type=\"button\" class=\"button button-ghost\" \
               data-action=\"mfa-cancel-challenge\">Cancelar</button>\
             </div></form></div>"
        )
    } else {
        String::new()
    };
    format!(
        "<section class=\"card auth-card\" aria-labelledby=\"mfa-manage-title\">\
         <h2 id=\"mfa-manage-title\">Segundo fator (MFA / TOTP)</h2>\
         <p class=\"muted\">Ative, confirme, rotacione ou desative o segundo fator da sua conta. \
         A rotação exige <code>X-Step-Up-Token</code> no escopo <code>account:mfa</code>.</p>\
         {notice}{error}{step_up_notice}\
         <div class=\"button-row\">\
           <button type=\"button\" id=\"mfa-enroll-start\" class=\"button button-primary\" \
           data-action=\"mfa-enroll\"{disabled}>Ativar MFA</button>\
           <button type=\"button\" id=\"mfa-step-up\" class=\"button button-secondary\" \
           data-action=\"open-step-up\" data-value=\"account:mfa\">Reautenticar (account:mfa)</button>\
           <button type=\"button\" id=\"mfa-rotate-codes\" class=\"button button-ghost\" \
           data-action=\"mfa-rotate-codes\"{disabled}>Regenerar códigos de recuperação</button>\
         </div>\
         {challenge_panel}\
         <hr class=\"section-divider\">\
         <h3>Rotacionar segredo TOTP</h3>\
         <p class=\"muted\">Exige <code>X-Step-Up-Token</code> (<code>account:mfa</code>) e o \
         segundo fator atual (<code>code</code> ou <code>recoveryCode</code>). A confirmação do \
         novo segredo é enviada para <code>POST /api/auth/mfa/verify</code>.</p>\
         <form class=\"auth-form\" data-form=\"mfa-rotate-start\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"mfa-rotate-current-code\">Código TOTP atual (6 dígitos)</label>\
             <input id=\"mfa-rotate-current-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
             value=\"\" autocomplete=\"one-time-code\"></div>\
           <div class=\"field\"><label for=\"mfa-rotate-current-recovery\">ou código de recuperação atual</label>\
             <input id=\"mfa-rotate-current-recovery\" name=\"recovery-code\" type=\"text\" value=\"\" \
             autocomplete=\"off\"></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"mfa-rotate-start\" class=\"button button-secondary\" \
           data-action=\"mfa-rotate-start-submit\"{disabled}>Rotacionar segredo TOTP</button>\
         </div></form>\
         <hr class=\"section-divider\">\
         <h3>Desativar MFA</h3>\
         <form class=\"auth-form\" data-form=\"mfa-disable\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"mfa-disable-password\">Senha atual</label>\
             <input id=\"mfa-disable-password\" name=\"password\" type=\"password\" value=\"\" \
             autocomplete=\"current-password\"></div>\
           <div class=\"field\"><label for=\"mfa-disable-code\">Código TOTP (opcional)</label>\
             <input id=\"mfa-disable-code\" name=\"code\" type=\"text\" inputmode=\"numeric\" \
             value=\"\" autocomplete=\"one-time-code\"></div>\
           <div class=\"field\"><label for=\"mfa-disable-recovery\">ou código de recuperação</label>\
             <input id=\"mfa-disable-recovery\" name=\"recovery-code\" type=\"text\" value=\"\" \
             autocomplete=\"off\"></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"mfa-disable-submit\" class=\"button button-danger\" \
           data-action=\"mfa-disable-submit\"{disabled}>Desativar MFA</button>\
         </div></form></section>"
    )
}

fn password_change_card(app: &App) -> String {
    let error = match &app.password_change_error {
        Some(err) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ),
        None => String::new(),
    };
    let notice = match &app.password_change_notice {
        Some(msg) => format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        None => String::new(),
    };
    let disabled = if app.password_change_busy {
        " disabled"
    } else {
        ""
    };
    format!(
        "<section class=\"card auth-card\" aria-labelledby=\"password-change-title\">\
         <h2 id=\"password-change-title\">Trocar senha</h2>\
         <p class=\"muted\">Os campos de senha nascem vazios, nunca são re-renderizados \
         e são limpos imediatamente após o envio seguro ao servidor.</p>{notice}{error}\
         <form class=\"auth-form\" data-form=\"password-change\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"pwd-current\">Senha atual</label>\
             <input id=\"pwd-current\" name=\"current-password\" type=\"password\" value=\"\" \
             autocomplete=\"current-password\"></div>\
           <div class=\"field\"><label for=\"pwd-new\">Nova senha</label>\
             <input id=\"pwd-new\" name=\"new-password\" type=\"password\" value=\"\" \
             autocomplete=\"new-password\"></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"pwd-change-submit\" class=\"button button-primary\" \
           data-action=\"password-change-submit\"{disabled}>Alterar senha</button>\
         </div></form></section>"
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
        a = tab_btn(AccountTab::Account, "Conta e MFA"),
        b = tab_btn(AccountTab::Admin, "Administração"),
        c = tab_btn(AccountTab::Backups, "Backups"),
    )
}

fn access(app: &App) -> String {
    let mut html = page_head(
        app,
        "Sessão",
        "Acesso",
        "Entre com a conta do escritório. Senhas, códigos e tokens ficam apenas em memória e \
         nunca são gravados no navegador.",
    );
    if app.auth_user.is_some() {
        if let Some(error) = &app.auth_error {
            html.push_str(&format!(
                "<p class=\"banner is-error\" role=\"alert\">{}</p>",
                escape_html(error)
            ));
        }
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
    let status = if !app.auth_checked {
        "Sessão ainda não verificada neste carregamento.".to_string()
    } else {
        match app.auth_configured {
            Some(false) => "Instalação nova: crie o primeiro acesso do responsável.".to_string(),
            Some(true) => "Instalação configurada: entre com usuário e senha.".to_string(),
            None => "Status de configuração não informado pelo backend.".to_string(),
        }
    };
    html.push_str(&format!(
        "<section class=\"card auth-card\" aria-labelledby=\"auth-form-title\">\
         {tabs}\
         <h2 id=\"auth-form-title\">{title}</h2>\
         <p class=\"record-meta\">{status}</p>{notice}{error}{challenge}{form}{links}{recovery}</section>",
        tabs = auth_mode_tabs(app),
        title = escape_html(app.auth_mode_label()),
        status = escape_html(&status),
        notice = match &app.auth_notice {
            Some(notice) => format!(
                "<p class=\"banner is-notice\" role=\"status\">{}</p>",
                escape_html(notice)
            ),
            None => String::new(),
        },
        error = match &app.auth_error {
            Some(error) => format!(
                "<p class=\"banner is-error\" role=\"alert\">{}</p>",
                escape_html(error)
            ),
            None => String::new(),
        },
        challenge = setup_challenge_panel(app),
        form = auth_form(app),
        links = auth_links(app),
        recovery = recovery_codes_panel(app),
    ));
    html.push_str(
        "<section class=\"card\"><h2>Segurança da sessão</h2>\
         <ul class=\"plain-list\">\
         <li>A sessão usa cookies seguros do mesmo endereço e proteção contra envio indevido \
         em toda alteração autenticada.</li>\
         <li>Erros de acesso, permissão ou conflito são sempre exibidos de forma clara, nunca \
         tratados como sucesso.</li>\
         <li>Senhas, tokens e códigos nunca são gravados no navegador nem exibidos em registros.</li>\
         </ul></section>",
    );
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
        a = tab_btn(CredentialsTab::Vault, "Cofre"),
        b = tab_btn(CredentialsTab::Create, "Cadastrar"),
        c = tab_btn(CredentialsTab::Diagnose, "Diagnóstico"),
        d = tab_btn(CredentialsTab::Audit, "Auditoria"),
    )
}

fn credential_invalid_message<'a>(app: &'a App, field_id: &str) -> Option<&'a str> {
    if app.credential_invalid_field == Some(field_id) {
        app.credential_error.as_deref()
    } else {
        None
    }
}

fn credential_field(
    id: &str,
    label: &str,
    input_type: &str,
    value: &str,
    autocomplete: &str,
    hint: Option<&str>,
    invalid_msg: Option<&str>,
) -> String {
    let hint_html = match hint {
        Some(hint) => format!(
            "<p class=\"field-hint\" id=\"{id}-hint\">{}</p>",
            escape_html(hint)
        ),
        None => String::new(),
    };
    let error_html = match invalid_msg {
        Some(msg) => format!(
            "<p class=\"field-error\" id=\"{id}-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        None => String::new(),
    };
    let mut described_ids = Vec::new();
    if invalid_msg.is_some() {
        described_ids.push(format!("{id}-error"));
    }
    if hint.is_some() {
        described_ids.push(format!("{id}-hint"));
    }
    let described = if described_ids.is_empty() {
        String::new()
    } else {
        format!(" aria-describedby=\"{}\"", described_ids.join(" "))
    };
    let (wrap_cls, input_cls, invalid_attr) = if invalid_msg.is_some() {
        (
            "field is-invalid",
            " class=\"is-invalid\"",
            " aria-invalid=\"true\"",
        )
    } else {
        ("field", "", "")
    };
    format!(
        "<div class=\"{wrap_cls}\" id=\"{id}-wrap\"><label for=\"{id}\">{label}</label>\
         <input id=\"{id}\" name=\"{name}\" type=\"{input_type}\" data-input=\"{id}\" \
         value=\"{value}\" autocomplete=\"{autocomplete}\" spellcheck=\"false\"\
         {input_cls}{invalid_attr}{described}>\
         {error_html}{hint_html}</div>",
        label = escape_html(label),
        value = escape_html(value),
        name = escape_html(id.trim_start_matches("credential-")),
    )
}

fn portal_label(portal: &str) -> &'static str {
    match portal {
        "tjrs" => "TJRS — Tribunal de Justiça do RS",
        "eproc" => "eproc — Processo eletrônico",
        "pje" => "PJe — Portal unificado",
        "domicilio" => "Domicílio Judicial Eletrônico",
        "djen" => "DJEN — Diário de Justiça Eletrônico Nacional",
        "datajud" => "DataJud — Base pública CNJ",
        _ => "Portal judicial",
    }
}

fn credential_form(app: &App) -> String {
    let gate = app.admin_gate();
    let is_preview = gate == AdminGate::DemoPreview;
    let pfx_invalid = credential_invalid_message(app, "credential-pfx");
    let portal_invalid = credential_invalid_message(app, "credential-portal");
    let password_invalid = credential_invalid_message(app, "credential-password");
    let totp_invalid = credential_invalid_message(app, "credential-totp");

    let pfx_status = if app.credential_draft.pfx_file_name.is_empty() {
        "<p id=\"credential-pfx-status\" class=\"field-hint\" role=\"status\">\
         Nenhum arquivo .pfx/.p12 carregado.</p>"
            .to_string()
    } else {
        let size_meta = app
            .credential_pfx_size_bytes
            .map(|bytes| {
                format!(
                    " · <span class=\"tabular\">{}</span>",
                    escape_html(&format_file_size(bytes as u64))
                )
            })
            .unwrap_or_default();
        format!(
            "<div id=\"credential-pfx-status\" class=\"pfx-loaded-badge\" role=\"status\">\
             <span class=\"badge is-ok\">Certificado A1 carregado em memória</span>\
             <span class=\"pfx-file-meta\"><strong>{name}</strong>{size_meta}</span>\
             <button type=\"button\" id=\"credential-pfx-clear\" \
             class=\"button button-ghost button-small\" \
             data-action=\"credential-pfx-clear\">Remover / trocar .pfx</button>\
             </div>",
            name = escape_html(&app.credential_draft.pfx_file_name),
        )
    };
    let portal_error_html = portal_invalid
        .map(|msg| {
            format!(
                "<p class=\"field-error\" id=\"credential-portal-error\" role=\"alert\">{}</p>",
                escape_html(msg)
            )
        })
        .unwrap_or_default();
    let (portal_wrap_cls, portal_cls, portal_invalid_attr) = if portal_invalid.is_some() {
        (
            "field is-invalid",
            " class=\"is-invalid\"",
            " aria-invalid=\"true\" aria-describedby=\"credential-portal-error\"",
        )
    } else {
        ("field", "", "")
    };
    let portal_field = format!(
        "<div class=\"{portal_wrap_cls}\" id=\"credential-portal-wrap\">\
         <label for=\"credential-portal\">Portal/fonte</label>\
         <select id=\"credential-portal\" data-change=\"credential-portal\"{portal_cls}{portal_invalid_attr}>{options}</select>\
         {portal_error_html}\
         <p class=\"field-hint\">Portais aceitos: tjrs, eproc, pje e domicilio.</p></div>",
        options = CREDENTIAL_PORTALS
            .iter()
            .map(|value| format!(
                "<option value=\"{value}\"{selected}>{label}</option>",
                selected = if app.credential_draft.portal == *value {
                    " selected"
                } else {
                    ""
                },
                label = portal_label(value),
            ))
            .collect::<String>(),
    );
    let pfx_error_html = pfx_invalid
        .map(|msg| {
            format!(
                "<p class=\"field-error\" id=\"credential-pfx-error\" role=\"alert\">{}</p>",
                escape_html(msg)
            )
        })
        .unwrap_or_default();
    let (pfx_wrap_cls, pfx_cls, pfx_invalid_attr) = if pfx_invalid.is_some() {
        (
            "field is-invalid",
            " class=\"is-invalid\"",
            " aria-invalid=\"true\" aria-describedby=\"credential-pfx-error credential-pfx-hint\"",
        )
    } else {
        ("field", "", " aria-describedby=\"credential-pfx-hint\"")
    };
    let pfx_file_wrap_cls = if pfx_invalid.is_some() {
        "field is-invalid"
    } else {
        "field"
    };
    let password_error_html = password_invalid
        .map(|msg| {
            format!(
                "<p class=\"field-error\" id=\"credential-password-error\" role=\"alert\">{}</p>",
                escape_html(msg)
            )
        })
        .unwrap_or_default();
    let (password_wrap_cls, password_cls, password_invalid_attr) = if password_invalid.is_some() {
        (
            "field is-invalid",
            " class=\"is-invalid\"",
            " aria-invalid=\"true\" aria-describedby=\"credential-password-error\"",
        )
    } else {
        ("field", "", "")
    };
    let totp_error_html = totp_invalid
        .map(|msg| {
            format!(
                "<p class=\"field-error\" id=\"credential-totp-error\" role=\"alert\">{}</p>",
                escape_html(msg)
            )
        })
        .unwrap_or_default();
    let (totp_wrap_cls, totp_cls, totp_invalid_attr) = if totp_invalid.is_some() {
        (
            "field is-invalid",
            " class=\"is-invalid\"",
            " aria-invalid=\"true\" aria-describedby=\"credential-totp-error credential-totp-hint\"",
        )
    } else {
        ("field", "", " aria-describedby=\"credential-totp-hint\"")
    };
    let submit_error_html = app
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
         <h2>Novo cadastro de credencial judicial</h2>\
         <p class=\"muted\">Preencha as etapas abaixo. Somente dados sintéticos nesta demonstração; \
         use PFX e segredo TOTP de teste.</p>\
         {preview}\
         <fieldset class=\"cred-step\"><legend>1. Identificação, portal e OAB</legend>\
         <div class=\"form-grid\">{label}{portal}{holder}{oab}{uf}</div>\
         </fieldset>\
         <fieldset class=\"cred-step\"><legend>2. Certificado A1 (.pfx / .p12) e senha</legend>\
         <div class=\"form-grid\">\
         <div class=\"{pfx_file_wrap_cls}\" id=\"credential-pfx-file-wrap\">\
         <label for=\"credential-pfx-file\">Certificado A1/PFX (arquivo)</label>\
         <input id=\"credential-pfx-file\" name=\"pfx-file\" type=\"file\" accept=\".pfx,.p12\" \
         data-file=\"credential-pfx\">\
         <p class=\"field-hint\">O arquivo fica carregado apenas em memória até o envio ou limpeza.</p>\
         {pfx_status}</div>\
         <div class=\"{pfx_wrap_cls}\" id=\"credential-pfx-wrap\">\
         <label for=\"credential-pfx\">ou cole o PFX em base64</label>\
         <textarea id=\"credential-pfx\" name=\"pfx\" rows=\"3\" data-input=\"credential-pfx\" \
         autocomplete=\"off\" spellcheck=\"false\"{pfx_cls}{pfx_invalid_attr}></textarea>\
         {pfx_error_html}\
         <p class=\"field-hint\" id=\"credential-pfx-hint\">O valor é lido no envio e limpo da tela; \
         nunca é exibido de volta.</p></div>\
         <div class=\"{password_wrap_cls}\" id=\"credential-password-wrap\">\
         <label for=\"credential-password\">Senha do certificado</label>\
         <input id=\"credential-password\" name=\"password\" type=\"password\" \
         data-input=\"credential-password\" value=\"\" autocomplete=\"new-password\"\
         {password_cls}{password_invalid_attr}>\
         {password_error_html}\
         <p class=\"field-hint\">Enviada apenas no corpo da requisição; nunca é registrada.</p></div>\
         </div></fieldset>\
         <fieldset class=\"cred-step\"><legend>3. Segundo fator TOTP (QR Code ou URI)</legend>\
         <div class=\"form-grid\">\
         <div class=\"field\"><label for=\"credential-qr-file\">Ler imagem QR TOTP (PNG/JPEG/WebP, local no navegador)</label>\
         <input id=\"credential-qr-file\" name=\"qr-image\" type=\"file\" \
         accept=\"image/png,image/jpeg,image/webp\" data-file=\"credential-qr-image\">\
         <div id=\"credential-qr-paste\" class=\"qr-paste-zone\" tabindex=\"0\" \
         data-paste=\"credential-qr-image\" role=\"region\" aria-label=\"Área para colar imagem QR TOTP\">\
         Selecione um arquivo acima ou cole aqui (Ctrl+V) uma imagem PNG/JPEG/WebP do QR code. \
         A leitura é feita 100% localmente em WebAssembly (funciona em Chrome, Edge, Firefox e Safari, \
         sem enviar a imagem ao servidor).</div>\
         {qr_read_status}\
         </div>\
         <div class=\"{totp_wrap_cls}\" id=\"credential-totp-wrap\">\
         <label for=\"credential-totp\">Segredo TOTP ou URI otpauth (cole o conteúdo do QR)</label>\
         <textarea id=\"credential-totp\" name=\"totp\" rows=\"3\" data-input=\"credential-totp\" \
         autocomplete=\"off\" spellcheck=\"false\"{totp_cls}{totp_invalid_attr}></textarea>\
         {totp_error_html}\
         <p class=\"field-hint\" id=\"credential-totp-hint\">Ex.: otpauth://totp/TJRS?secret=..., \
         otpauth-migration://offline?data=... ou o segredo base32. O valor não é reexibido.</p>\
         <div class=\"button-row qr-action-row\">\
           <button type=\"button\" id=\"credential-qr-inspect\" class=\"button button-secondary button-small\" \
             data-action=\"credential-qr-inspect\"{inspect_disabled}>Inspecionar QR</button>\
           <button type=\"button\" id=\"credential-qr-clear-btn\" class=\"button button-ghost button-small\" \
             data-action=\"credential-qr-clear\">Limpar</button>\
         </div>\
         <div id=\"credential-qr-inspect-result\">{qr_inspect_html}</div></div>\
         </div></fieldset>\
         <div class=\"banner is-warning\" role=\"note\"><span><strong>Aviso de segurança.</strong> \
         Certificado, senha e segredo TOTP são enviados por HTTPS ao backend, que é a autoridade do \
         cofre. Esta interface não os grava no navegador nem em log. Campos são limpos após o envio.</span></div>\
         {submit_error_html}\
         <div class=\"button-row\"><button type=\"submit\" class=\"button button-primary\" \
         data-action=\"credential-submit\">{icon} Cadastrar no cofre</button>\
         <button type=\"button\" class=\"button button-ghost\" \
         data-action=\"open-credentials-tab\" data-value=\"vault\">Voltar ao cofre</button>\
         {busy}</div></form>",
        preview = if is_preview {
            "<p class=\"banner is-warning\" role=\"status\">Pré-visualização sem sessão: entre como \
             administrador para enviar ao cofre. O formulário não grava nada neste modo.</p>"
        } else {
            ""
        },
        label = credential_field(
            "credential-label",
            "Rótulo",
            "text",
            &app.credential_draft.label,
            "off",
            Some("Ex.: TJRS 1º grau."),
            credential_invalid_message(app, "credential-label"),
        ),
        portal = portal_field,
        holder = credential_field(
            "credential-holder-name",
            "Titular (opcional)",
            "text",
            &app.credential_draft.holder_name,
            "off",
            Some("Nome da pessoa titular do certificado."),
            credential_invalid_message(app, "credential-holder-name"),
        ),
        oab = credential_field(
            "credential-oab",
            "OAB (número)",
            "text",
            &app.credential_draft.oab,
            "off",
            None,
            credential_invalid_message(app, "credential-oab"),
        ),
        uf = credential_field(
            "credential-oab-uf",
            "UF da OAB",
            "text",
            &app.credential_draft.oab_uf,
            "off",
            Some("Ex.: RS."),
            credential_invalid_message(app, "credential-oab-uf"),
        ),
        qr_read_status = if let Some(err) = &app.credential_qr_error {
            format!(
                "<p id=\"credential-qr-status\" class=\"banner is-warning\" role=\"status\">{}</p>",
                escape_html(err)
            )
        } else if let Some(msg) = &app.credential_qr_status {
            let clear_btn = if app.credential_qr_loaded_kind.is_some() {
                " <button type=\"button\" class=\"button button-ghost button-small\" \
                 data-action=\"credential-qr-clear\">Limpar QR em memória</button>"
            } else {
                ""
            };
            format!(
                "<p id=\"credential-qr-status\" class=\"field-hint\" role=\"status\">{} {clear_btn}</p>",
                escape_html(msg)
            )
        } else {
            "<p id=\"credential-qr-status\" class=\"field-hint\" role=\"status\">Nenhuma imagem QR \
             lida.</p>"
                .to_string()
        },
        icon = icon("shield"),
        inspect_disabled = if matches!(app.qr_inspect_state, QrInspectState::Inspecting) {
            " disabled"
        } else {
            ""
        },
        qr_inspect_html = qr_inspect_panel(app),
        busy = if app.credential_busy {
            "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Enviando ao cofre…</span>"
        } else {
            ""
        },
    )
}

fn qr_inspect_panel(app: &App) -> String {
    match &app.qr_inspect_state {
        QrInspectState::Idle => String::new(),
        QrInspectState::Inspecting => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Inspecionando QR no \
             servidor…</p>"
                .to_string()
        }
        QrInspectState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Inspeção QR \
             indisponível.</strong> {}</p>",
            escape_html(msg)
        ),
        QrInspectState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha ao inspecionar QR.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        QrInspectState::Ready(resp) => {
            let mut meta = format!(
                "Formato: <strong>{}</strong> · {} conta(s)",
                escape_html(&resp.format),
                resp.count
            );
            if let Some(version) = resp.version {
                meta.push_str(&format!(" · v{version}"));
            }
            if let (Some(idx), Some(size)) = (resp.batch_index, resp.batch_size) {
                meta.push_str(&format!(" · lote {}/{size}", idx.saturating_add(1)));
            }
            let body_html = if resp.accounts.is_empty() {
                "<p class=\"muted\">Nenhuma conta foi retornada pelo QR code.</p>".to_string()
            } else {
                let items: String = resp
                    .accounts
                    .iter()
                    .map(|acc| {
                        let checked = if app.selected_qr_account_index == Some(acc.index) {
                            " checked"
                        } else {
                            ""
                        };
                        let disabled = if acc.totp_compatible {
                            ""
                        } else {
                            " disabled"
                        };
                        let badge = if acc.totp_compatible {
                            "<span class=\"badge is-ok\">Compatível</span>"
                        } else {
                            "<span class=\"badge is-danger\">Incompatível</span>"
                        };
                        let account_label = if acc.account_masked.trim().is_empty() {
                            acc.label_masked.as_str()
                        } else {
                            acc.account_masked.as_str()
                        };
                        format!(
                            "<label class=\"qr-account-item{incompat}\" for=\"qr-account-{idx}\">\
                             <input type=\"radio\" id=\"qr-account-{idx}\" name=\"qr-account-select\" \
                               value=\"{idx}\" data-change=\"credential-qr-select\" \
                               data-value=\"{idx}\"{checked}{disabled}>\
                             <span class=\"qr-account-meta\">\
                               <strong>#{idx} · {issuer}</strong> \
                               <span class=\"muted\">{account}</span> \
                               <span class=\"record-meta\">{alg} · {digits} dígitos · {otp_type}</span>\
                             </span>{badge}</label>",
                            idx = acc.index,
                            incompat = if acc.totp_compatible {
                                ""
                            } else {
                                " is-disabled"
                            },
                            issuer = escape_html(if acc.issuer.trim().is_empty() {
                                "Sem emissor"
                            } else {
                                &acc.issuer
                            }),
                            account = escape_html(account_label),
                            alg = escape_html(&acc.algorithm),
                            digits = acc.digits,
                            otp_type = escape_html(&acc.otp_type),
                        )
                    })
                    .collect();
                format!(
                    "<fieldset class=\"qr-account-list\"><legend>Selecione a conta TOTP</legend>\
                     {items}</fieldset>"
                )
            };
            format!(
                "<div class=\"diagnose-result qr-inspect-panel\" role=\"status\">\
                 <p class=\"record-meta\">{meta}</p>{body_html}</div>"
            )
        }
    }
}

fn credential_audit_panel(app: &App) -> String {
    let preview_note = if app.admin_gate() == AdminGate::DemoPreview {
        "<p class=\"banner is-warning\" role=\"status\">Pré-visualização sem sessão: entre como \
         administrador para consultar a trilha de auditoria do cofre.</p>"
    } else {
        ""
    };
    let loading = matches!(app.credential_audit, CredentialAuditState::Loading);
    let refresh_disabled = if loading { " disabled" } else { "" };
    let body_html = match &app.credential_audit {
        CredentialAuditState::NotLoaded => {
            "<p class=\"muted\">Trilha ainda não carregada. Clique em “Atualizar trilha” para \
             consultar os eventos recentes do cofre.</p>"
                .to_string()
        }
        CredentialAuditState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Consultando trilha de auditoria…</p>"
                .to_string()
        }
        CredentialAuditState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Acesso negado.</strong> {}</p>",
            escape_html(msg)
        ),
        CredentialAuditState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Auditoria indisponível.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        CredentialAuditState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha ao carregar trilha.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        CredentialAuditState::Loaded(resp) if resp.entries.is_empty() => empty_state(
            "Nenhum evento de auditoria",
            "Não há registros para os filtros informados nesta área de trabalho.",
        ),
        CredentialAuditState::Loaded(resp) => {
            let truncated = if resp.truncated {
                " · exibição truncada"
            } else {
                ""
            };
            let workspace = if resp.workspace_id.trim().is_empty() {
                "padrão".to_string()
            } else {
                resp.workspace_id.clone()
            };
            let rows: String = resp
                .entries
                .iter()
                .map(|entry| {
                    let badge_cls = entry.outcome_badge_class();
                    format!(
                        "<tr><td class=\"tabular\">{ts}</td><td>{action}</td><td>{portal}</td>\
                         <td class=\"tabular\">{cred}</td><td>{actor}</td>\
                         <td><span class=\"badge {badge_cls}\">{outcome}</span></td>\
                         <td>{detail}</td></tr>",
                        ts = escape_html(&entry.timestamp),
                        action = escape_html(&entry.action),
                        portal = escape_html(&entry.portal),
                        cred = escape_html(&entry.credential_id),
                        actor = escape_html(&entry.actor),
                        outcome = escape_html(&entry.outcome),
                        detail = escape_html(&entry.detail),
                    )
                })
                .collect();
            format!(
                "<p class=\"record-meta\">Workspace: <strong>{workspace}</strong> · \
                 {total} evento(s){truncated}</p>\
                 <div class=\"table-wrap\" role=\"region\" aria-label=\"Eventos da trilha de auditoria do cofre\" tabindex=\"0\">\
                 <table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Data/hora</th><th scope=\"col\">Ação</th>\
                 <th scope=\"col\">Portal</th><th scope=\"col\">Credencial</th>\
                 <th scope=\"col\">Ator</th><th scope=\"col\">Resultado</th>\
                 <th scope=\"col\">Detalhe</th></tr></thead><tbody>{rows}</tbody></table></div>",
                workspace = escape_html(&workspace),
                total = resp.total,
            )
        }
    };
    format!(
        "<section id=\"credential-audit-panel\" class=\"card\" aria-labelledby=\"credential-audit-title\">\
         <h2 id=\"credential-audit-title\">Trilha de Auditoria do Cofre</h2>\
         <p class=\"muted\">Eventos recentes registrados em <code>GET /api/judicial/credentials/audit</code>.</p>\
         {preview_note}\
         <div class=\"form-grid audit-filters\">\
           <div class=\"field\"><label for=\"audit-filter-action\">Filtrar por ação (opcional)</label>\
             <input id=\"audit-filter-action\" type=\"text\" data-input=\"audit-filter-action\" \
               value=\"{action_val}\" autocomplete=\"off\" spellcheck=\"false\" \
               placeholder=\"Ex.: credential_created\"></div>\
           <div class=\"field\"><label for=\"audit-filter-credential-id\">Filtrar por ID de credencial (opcional)</label>\
             <input id=\"audit-filter-credential-id\" type=\"text\" data-input=\"audit-filter-credential-id\" \
               value=\"{cred_val}\" autocomplete=\"off\" spellcheck=\"false\" \
               placeholder=\"Ex.: cred-123\"></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"button\" id=\"credential-audit-refresh\" class=\"button button-secondary\" \
             data-action=\"credential-audit-refresh\"{refresh_disabled}>Atualizar trilha</button>\
         </div>{body_html}</section>",
        action_val = escape_html(&app.credential_audit_filter_action),
        cred_val = escape_html(&app.credential_audit_filter_credential_id),
    )
}

fn credential_feedback(app: &App) -> String {
    let mut html = String::new();
    if let Some(error) = &app.credential_error {
        html.push_str(&format!(
            "<p id=\"credential-feedback-error\" class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(error)
        ));
    }
    if let Some(notice) = &app.credential_notice {
        html.push_str(&format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(notice)
        ));
    }
    if let Some(error) = &app.credential_totp_error {
        html.push_str(&format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(error)
        ));
    }
    if let Some(notice) = &app.credential_totp_notice {
        html.push_str(&format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(notice)
        ));
    }
    if let Some(qr) = app
        .credential_qr
        .as_deref()
        .and_then(crate::api::sanitize_qr_data_url)
    {
        html.push_str(&format!(
            "<section class=\"card credential-qr\" aria-labelledby=\"credential-qr-title\">\
             <h2 id=\"credential-qr-title\">QR TOTP gerado pela API</h2>\
             <img src=\"{qr}\" alt=\"QR code para configurar o segundo fator TOTP\" width=\"220\" height=\"220\">\
             <p class=\"muted\">Este QR contém um segredo. Ele é exibido uma vez e não é gravado \
             no navegador.</p>\
             <button type=\"button\" class=\"button button-secondary\" \
             data-action=\"dismiss-credential-feedback\">Fechar</button></section>",
            qr = escape_html(&qr),
        ));
    }
    if let Some(uri) = &app.credential_otpauth {
        html.push_str(&format!(
            "<section class=\"card credential-qr\" aria-labelledby=\"credential-uri-title\">\
             <h2 id=\"credential-uri-title\">URI otpauth devolvida pela API</h2>\
             <p class=\"muted\">Configure o autenticador com esta URI e feche o painel; ela contém \
             um segredo e não é gravada no navegador.</p>\
             <code class=\"secret-once\">{uri}</code>\
             <button type=\"button\" class=\"button button-secondary\" \
             data-action=\"dismiss-credential-feedback\">Fechar</button></section>",
            uri = escape_html(uri),
        ));
    }
    html
}

fn credential_list(app: &App) -> String {
    let items_html = match &app.credentials {
        CredentialsState::NotLoaded => {
            "<p class=\"muted\">Cofre ainda não consultado. Use “Consultar cofre” para ler os \
             metadados do servidor (sem segredos).</p>"
                .to_string()
        }
        CredentialsState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Consultando o cofre…</p>"
                .to_string()
        }
        CredentialsState::Loaded(items) if items.is_empty() => empty_state(
            "Nenhuma credencial no cofre",
            "O servidor respondeu sem credenciais judiciais cadastradas.",
        ),
        CredentialsState::Loaded(items) => {
            let rows: String = items
                .iter()
                .map(|item| {
                    let holder = item
                        .holder_name
                        .as_deref()
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                        .map(|name| format!("<span class=\"record-meta\">Titular: {}</span>", escape_html(name)))
                        .unwrap_or_default();
                    let oab = if item.oab.trim().is_empty() {
                        String::new()
                    } else {
                        format!(
                            "<span class=\"record-meta\">OAB {}/{}</span>",
                            escape_html(&item.oab),
                            escape_html(&item.oab_uf)
                        )
                    };
                    let totp_pending =
                        app.credential_pending_totp_verify.as_deref() == Some(item.id.as_str());
                    let totp_action = if !item.has_totp {
                        String::new()
                    } else if totp_pending {
                        let busy_disabled = if app.credential_totp_busy {
                            " disabled"
                        } else {
                            ""
                        };
                        format!(
                            "<form class=\"totp-verify-form\" data-form=\"credential-totp-verify\" \
                             data-id=\"{id}\" novalidate>\
                             <label class=\"field-inline\">Código TOTP \
                             <input id=\"totp-verify-code-{id}\" name=\"code\" type=\"text\" \
                             inputmode=\"numeric\" value=\"\" autocomplete=\"one-time-code\" \
                             placeholder=\"000000\"></label>\
                             <button type=\"submit\" class=\"button button-secondary button-small\"{busy_disabled}>\
                             Verificar</button>\
                             <button type=\"button\" class=\"button button-ghost button-small\" \
                             data-action=\"credential-cancel-totp-verify\">Cancelar</button></form>",
                            id = escape_html(&item.id)
                        )
                    } else {
                        format!(
                            "<button type=\"button\" class=\"button button-ghost button-small\" \
                             data-action=\"credential-request-totp-verify\" data-id=\"{id}\">\
                             Testar TOTP</button>",
                            id = escape_html(&item.id)
                        )
                    };
                    let pending = app.credential_pending_delete.as_deref() == Some(item.id.as_str());
                    let remove = if pending {
                        format!(
                            "<span class=\"button-row\"><button type=\"button\" \
                             class=\"button button-danger button-small\" data-action=\"credential-delete\" \
                             data-id=\"{id}\">Confirmar remoção</button>\
                             <button type=\"button\" class=\"button button-ghost button-small\" \
                             data-action=\"credential-cancel-delete\">Cancelar</button></span>",
                            id = escape_html(&item.id)
                        )
                    } else {
                        format!(
                            "<button type=\"button\" class=\"button button-ghost button-small\" \
                             data-action=\"credential-request-delete\" data-id=\"{id}\">Remover</button>",
                            id = escape_html(&item.id)
                        )
                    };
                    format!(
                        "<li class=\"credential-item\"><div><strong>{label}</strong>\
                         <span class=\"record-meta\">{factors}</span> {holder}{oab}{totp_action}{remove}</div></li>",
                        label = escape_html(&item.label_with_portal()),
                        factors = escape_html(&item.factors_label()),
                    )
                })
                .collect();
            format!("<ul class=\"credential-list\">{rows}</ul>")
        }
        CredentialsState::Unavailable(message) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Cofre não disponível neste \
             servidor.</strong> {}</p>",
            escape_html(message)
        ),
        CredentialsState::Forbidden(message) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Acesso restrito.</strong> {}</p>",
            escape_html(message)
        ),
        CredentialsState::Conflict(message) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Conflito (409).</strong> {}</p>",
            escape_html(message)
        ),
        CredentialsState::Throttled(message) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Limite de tentativas (429).</strong> \
             {}</p>",
            escape_html(message)
        ),
        CredentialsState::Error(message) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha ao consultar o cofre.</strong> \
             {}</p>",
            escape_html(message)
        ),
    };
    format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"credential-vault-title\">\
         <h2 id=\"credential-vault-title\">Credenciais no cofre</h2>\
         <p class=\"muted\">Metadados públicos apenas (rótulo, portal, OAB e fatores). O servidor \
         nunca devolve senha, PFX, segredo TOTP ou QR nesta listagem.</p>\
         {items_html}\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"credentials-go-create\" class=\"button button-primary\" \
         data-action=\"open-credentials-tab\" data-value=\"create\">+ Nova credencial</button>\
         <button type=\"button\" id=\"credentials-refresh\" \
         class=\"button button-secondary\" data-action=\"credentials-refresh\">{icon} Consultar \
         cofre</button></div></section>",
        icon = icon("refresh"),
    )
}

fn diagnose_result_panel(app: &App) -> String {
    match &app.diagnose_state {
        DiagnoseState::NotRun => String::new(),
        DiagnoseState::Running => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Executando diagnóstico somente \
             leitura…</p>"
                .to_string()
        }
        DiagnoseState::Unavailable(message) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Diagnóstico indisponível \
             neste servidor.</strong> {}</p>",
            escape_html(message)
        ),
        DiagnoseState::Error(message) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Falha no diagnóstico.</strong> \
             {}</p>",
            escape_html(message)
        ),
        DiagnoseState::Ready(result) => {
            let ok_badge = if result.ok {
                "<span class=\"badge is-success\">ok=true</span>"
            } else {
                "<span class=\"badge is-danger\">ok=false</span>"
            };
            let ro_badge = match result.read_only {
                Some(true) => {
                    "<span class=\"badge is-info\">Somente leitura (readOnly=true)</span>"
                }
                Some(false) => "<span class=\"badge is-warning\">Atenção: readOnly=false</span>",
                None => "<span class=\"badge is-neutral\">readOnly não informado</span>",
            };
            let checked = result
                .checked_at
                .as_deref()
                .map(|value| format!("<dt>Verificado em</dt><dd>{}</dd>", escape_html(value)))
                .unwrap_or_default();
            let items = result
                .items_found
                .map(|count| {
                    format!("<dt>Itens encontrados</dt><dd class=\"tabular\">{count}</dd>")
                })
                .unwrap_or_default();
            let cred_summary = result
                .credential_summary
                .as_deref()
                .map(|value| format!("<dt>Credencial usada</dt><dd>{}</dd>", escape_html(value)))
                .unwrap_or_default();
            let summary = if result.summary.trim().is_empty() {
                "Sem resumo informado pelo servidor.".to_string()
            } else {
                escape_html(&result.summary)
            };
            let diagnostics_html = if result.diagnostics.is_empty() {
                "<p class=\"muted\">Nenhum detalhe adicional em <code>diagnostics[]</code>.</p>"
                    .to_string()
            } else {
                let rows: String = result
                    .diagnostics
                    .iter()
                    .map(|entry| {
                        let step = if entry.step.trim().is_empty() {
                            String::new()
                        } else {
                            format!("<strong>{}</strong> ", escape_html(&entry.step))
                        };
                        let status = if entry.status.trim().is_empty() {
                            String::new()
                        } else {
                            format!(
                                "<span class=\"badge is-neutral\">{}</span> ",
                                escape_html(&entry.status)
                            )
                        };
                        format!("<li>{step}{status}{}</li>", escape_html(&entry.message))
                    })
                    .collect();
                format!("<ul class=\"diagnose-list\">{rows}</ul>")
            };
            let geo_blocked = result.status.trim().eq_ignore_ascii_case("geo_blocked");
            let status_badge = if geo_blocked {
                "<span class=\"badge is-warning\">Bloqueio geográfico (GeoIP)</span>".to_string()
            } else {
                format!(
                    "<span class=\"badge is-neutral\">status: {}</span>",
                    escape_html(&result.status)
                )
            };
            let geo_guidance = if geo_blocked {
                "<p class=\"banner is-warning\" role=\"status\"><strong>Acesso bloqueado por região \
                 (GeoIP).</strong> O portal do tribunal bloqueou o IP atual do servidor (HTTP 403 \
                 CloudFront/WAF). Execute a consulta a partir de um IP brasileiro ou configure um \
                 proxy de egresso BR.</p>"
            } else {
                ""
            };
            format!(
                "<section class=\"diagnose-result\" role=\"status\" \
                 aria-labelledby=\"diagnose-result-title\">\
                 <h3 id=\"diagnose-result-title\">Resultado do diagnóstico</h3>\
                 <div class=\"record-badges\">{ok_badge}{ro_badge}{status_badge}</div>\
                 {geo_guidance}\
                 <dl><dt>Resumo</dt><dd>{summary}</dd>{checked}{items}{cred_summary}</dl>\
                 {diagnostics_html}</section>",
            )
        }
    }
}

fn collector_diagnose_panel(app: &App) -> String {
    let draft = &app.diagnose_draft;
    let is_preview = app.admin_gate() == AdminGate::DemoPreview;
    let portal_options: String = DIAGNOSE_PORTALS
        .iter()
        .map(|value| {
            format!(
                "<option value=\"{value}\"{selected}>{label}</option>",
                selected = if draft.portal == *value {
                    " selected"
                } else {
                    ""
                },
                label = portal_label(value),
            )
        })
        .collect();
    let mut credential_options =
        String::from("<option value=\"\">Nenhuma (apenas parâmetros)</option>");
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
    let dry_selected_cls = if draft.dry_run { " is-selected" } else { "" };
    let live_selected_cls = if !draft.dry_run { " is-selected" } else { "" };
    let dry_checked = if draft.dry_run { " checked" } else { "" };
    let live_checked = if !draft.dry_run { " checked" } else { "" };
    let submit_label = if draft.dry_run {
        "Executar simulação local"
    } else {
        "Executar diagnóstico ao vivo (somente leitura)"
    };
    let mode_summary = if draft.dry_run {
        "<p id=\"diagnose-mode-summary\" class=\"banner is-notice\" role=\"status\">\
         <strong>Modo selecionado: Simulação local (sem consulta externa).</strong> \
         Valida A1, TOTP e parâmetros localmente, sem conectar ao tribunal.</p>"
    } else {
        "<p id=\"diagnose-mode-summary\" class=\"banner is-warning\" role=\"status\">\
         <strong>Modo selecionado: Diagnóstico ao vivo (somente leitura).</strong> \
         Conecta ao portal oficial (TJRS/DJEN/DataJud) somente para leitura, sem ciência ou peticionamento.</p>"
    };
    format!(
        "<section class=\"card diagnose-panel\" aria-labelledby=\"diagnose-title\">\
         <h2 id=\"diagnose-title\">Diagnóstico somente leitura dos coletores</h2>\
         <p class=\"muted\">Testa parâmetros ou conectividade somente leitura com os portais \
         judiciais. Chave de acesso e código TOTP ficam apenas em memória e nunca são gravados \
         no navegador.</p>{preview}\
         <form class=\"diagnose-form\" data-form=\"collector-diagnose\" novalidate>\
         <fieldset class=\"diagnose-mode-fieldset\">\
           <legend>Modo de execução</legend>\
           <div class=\"diagnose-mode-grid\">\
             <label class=\"diagnose-mode-card{dry_selected_cls}\" for=\"diagnose-mode-dry-run\">\
               <input type=\"radio\" id=\"diagnose-mode-dry-run\" name=\"diagnose-mode\" \
                 value=\"dry-run\" data-change=\"diagnose-mode\"{dry_checked}>\
               <span class=\"diagnose-mode-body\">\
                 <span class=\"diagnose-mode-head\"><strong>Simulação local (sem consulta externa)</strong>\
                 <span class=\"badge is-info\">Sem rede externa</span></span>\
                 <span class=\"field-hint\">Valida A1/TOTP/parâmetros localmente, sem conectar ao tribunal.</span>\
               </span>\
             </label>\
             <label class=\"diagnose-mode-card{live_selected_cls}\" for=\"diagnose-mode-live\">\
               <input type=\"radio\" id=\"diagnose-mode-live\" name=\"diagnose-mode\" \
                 value=\"live\" data-change=\"diagnose-mode\"{live_checked}>\
               <span class=\"diagnose-mode-body\">\
                 <span class=\"diagnose-mode-head\"><strong>Diagnóstico ao vivo (somente leitura)</strong>\
                 <span class=\"badge is-warn\">Somente leitura ao vivo</span></span>\
                 <span class=\"field-hint\">Conecta ao portal oficial (TJRS/DJEN/DataJud) somente para leitura, sem ciência ou peticionamento.</span>\
               </span>\
             </label>\
           </div>\
         </fieldset>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"diagnose-portal\">Portal/fonte</label>\
             <select id=\"diagnose-portal\" name=\"portal\" data-change=\"diagnose-portal\">\
             {portal_options}</select></div>\
           <div class=\"field\"><label for=\"diagnose-credential-id\">Credencial do cofre (opcional)</label>\
             <select id=\"diagnose-credential-id\" name=\"credential-id\" \
             data-change=\"diagnose-credential-id\">{credential_options}</select></div>\
           <div class=\"field\"><label for=\"diagnose-oab-number\">OAB (número, opcional)</label>\
             <input id=\"diagnose-oab-number\" name=\"oab-number\" type=\"text\" \
             data-input=\"diagnose-oab-number\" value=\"{oab}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-oab-uf\">UF da OAB (opcional)</label>\
             <input id=\"diagnose-oab-uf\" name=\"oab-uf\" type=\"text\" \
             data-input=\"diagnose-oab-uf\" value=\"{uf}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-cnj\">Número CNJ (opcional)</label>\
             <input id=\"diagnose-cnj\" name=\"cnj\" type=\"text\" \
             data-input=\"diagnose-cnj\" value=\"{cnj}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-access-key\">Chave de acesso (opcional)</label>\
             <input id=\"diagnose-access-key\" name=\"access-key\" type=\"password\" \
             value=\"\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"diagnose-totp-code\">Código TOTP (opcional, 6 dígitos)</label>\
             <input id=\"diagnose-totp-code\" name=\"totp-code\" type=\"text\" \
             inputmode=\"numeric\" value=\"\" autocomplete=\"one-time-code\"></div>\
         </div>\
         {mode_summary}\
         <div class=\"button-row\"><button type=\"submit\" id=\"diagnose-submit\" \
         class=\"button button-primary\" data-action=\"diagnose-submit\"{disabled}>\
         {submit_label}</button></div></form>{result}</section>",
        preview = if is_preview {
            "<p class=\"banner is-warning\" role=\"status\">Pré-visualização sem sessão: entre como \
             administrador para executar o diagnóstico no servidor.</p>"
        } else {
            ""
        },
        oab = escape_html(&draft.oab_number),
        uf = escape_html(&draft.oab_uf),
        cnj = escape_html(&draft.cnj),
        result = diagnose_result_panel(app),
    )
}

fn credentials(app: &App) -> String {
    let gate = app.admin_gate();
    let mut html = page_head(
        app,
        "Sistema",
        "Credenciais judiciais",
        "Cofre administrativo de A1, conta do portal e segundo fator. Somente leitura de \
         metadados; nenhum segredo volta para a tela.",
    );
    match gate {
        AdminGate::Denied => {
            html.push_str(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Acesso restrito a \
                 administradores.</strong> Sua sessão não tem papel administrativo para ver ou \
                 alterar o cofre judicial. O backend é a autoridade da permissão; nenhuma \
                 requisição foi feita.</span></section>",
            );
            return html;
        }
        AdminGate::DemoPreview => {
            html.push_str(
                "<section class=\"banner is-warning\" role=\"status\"><span><strong>Pré-visualização \
                 (demonstração).</strong> Sem sessão administrativa, o formulário apenas \
                 demonstra os campos; nenhum envio é feito ao servidor.</span></section>",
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
    html.push_str(
        "<details class=\"card contract-details\"><summary>Contrato de API usado</summary>\
         <ul class=\"plain-list\">\
         <li><code>GET /api/judicial/credentials</code> → metadados sem segredos \
         (<code>{id,label,portal,oab|oabNumber,oabUf,holderName?,hasPfx|hasCertificate,hasTotp,createdAt,updatedAt}</code>).</li>\
         <li><code>POST /api/judicial/credentials/inspect-qr</code> → inspeciona \
         <code>otpauth-migration://</code> / <code>otpauth://</code> e retorna contas mascaradas.</li>\
         <li><code>POST /api/judicial/credentials</code> → JSON com \
         <code>label, portal, oab, oabUf, holderName?, pfxBase64, pfxFileName, password, totpSecret|otpauthUri, qrAccountIndex?</code>.</li>\
         <li><code>POST /api/judicial/credentials/{id}/totp/verify</code> → testa código TOTP de 6 dígitos.</li>\
         <li><code>DELETE /api/judicial/credentials/{id}</code> → remove a credencial.</li>\
         <li><code>GET /api/judicial/credentials/audit?limit=50</code> → trilha de auditoria administrativa do cofre.</li>\
         <li><code>POST /api/judicial/collectors/diagnose</code> → diagnóstico somente leitura \
         (<code>portal, credentialId?, oabNumber?, oabUf?, cnj?, accessKey?, totpCode?, dryRun</code>).</li>\
         <li>Toda mutação/diagnóstico exige <code>X-CSRF-Token</code> da sessão; 401/403/404/409/422/423/429 são \
         exibidos como falha, nunca como sucesso. Se o servidor ainda não tiver as rotas (404), \
         a tela informa que o módulo ainda não está habilitado neste servidor.</li>\
         </ul></details>",
    );
    html
}

// ---------------------------------------------------------------------------
// Administração de usuários, convites, papéis e titularidade (admin only)
// ---------------------------------------------------------------------------

fn administration_sections(app: &App) -> String {
    let mut html = String::new();
    if !app.is_admin() {
        let message = if app.is_authenticated() {
            "Sua sessão não tem papel administrativo para acessar usuários, convites ou \
             titularidade. O backend é a autoridade da permissão."
        } else {
            "Entre como administrador em Acesso e conta para gerenciar usuários, convites e \
             titularidade. Nenhuma requisição foi feita."
        };
        html.push_str(&format!(
            "<section class=\"banner is-error\" role=\"alert\"><span><strong>Acesso restrito a \
             administradores.</strong> {message}</span></section>"
        ));
        return html;
    }
    if let Some(err) = &app.admin_error {
        html.push_str(&format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ));
    }
    if let Some(msg) = &app.admin_notice {
        html.push_str(&format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(msg)
        ));
    }
    if let Some(msg) = &app.step_up_notice {
        html.push_str(&format!(
            "<p class=\"banner is-info\" role=\"status\">{}</p>",
            escape_html(msg)
        ));
    }
    if let Some(token) = &app.pending_invite_token {
        let email = app
            .pending_invite_email
            .as_deref()
            .unwrap_or("destinatário");
        html.push_str(&format!(
            "<section class=\"card auth-recovery\" role=\"status\" aria-labelledby=\"invite-token-title\">\
             <h2 id=\"invite-token-title\">Token de convite (exibição única)</h2>\
             <p>Convite criado para <strong>{email}</strong>. Copie e entregue este token por canal \
             seguro; ele não será exibido novamente.</p>\
             <code class=\"secret-once\" id=\"invite-token-once\">{token}</code>\
             <button type=\"button\" id=\"dismiss-invite-token\" class=\"button button-secondary\" \
             data-action=\"dismiss-invite-token\">Já copiei o token</button></section>",
            email = escape_html(email),
            token = escape_html(token),
        ));
    }

    // Usuários
    let users_body = match &app.admin_users {
        RemoteListState::NotLoaded => {
            "<p class=\"muted\">Lista de usuários ainda não consultada.</p>".to_string()
        }
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Consultando usuários…</p>"
                .to_string()
        }
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Usuários indisponíveis neste \
             servidor.</strong> {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Acesso negado.</strong> {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Erro ao consultar usuários.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(users) if users.is_empty() => empty_state(
            "Nenhum usuário listado",
            "O servidor respondeu com a lista de usuários vazia.",
        ),
        RemoteListState::Loaded(users) => {
            let disabled = if app.admin_busy { " disabled" } else { "" };
            let rows: String = users
                .iter()
                .map(|user| {
                    let mfa_badge = if user.mfa_enabled {
                        "<span class=\"badge is-success\">Ativo</span>"
                    } else {
                        "<span class=\"badge is-warning\">Inativo</span>"
                    };
                    let status_known = ADMIN_USER_STATUSES
                        .iter()
                        .any(|s| user.status.eq_ignore_ascii_case(s));
                    let pending_option = if status_known {
                        String::new()
                    } else {
                        format!(
                            "<option value=\"\" selected disabled>{}</option>",
                            escape_html(&user_status_label(&user.status))
                        )
                    };
                    let status_options: String = std::iter::once(pending_option)
                        .chain(ADMIN_USER_STATUSES.iter().map(|s| {
                            let selected = if user.status.eq_ignore_ascii_case(s) {
                                " selected"
                            } else {
                                ""
                            };
                            format!(
                                "<option value=\"{s}\"{selected}>{label}</option>",
                                label = escape_html(&user_status_label(s)),
                            )
                        }))
                        .collect();
                    let effective_role = user.effective_role();
                    let role_options: String = ADMIN_ASSIGNABLE_ROLES
                        .iter()
                        .map(|r| {
                            let selected = if effective_role.eq_ignore_ascii_case(r) {
                                " selected"
                            } else {
                                ""
                            };
                            format!(
                                "<option value=\"{r}\"{selected}>{label}</option>",
                                label = escape_html(&role_display_label(r)),
                            )
                        })
                        .collect();
                    let controls = if user.is_principal_or_master() {
                        "<span class=\"muted\">Titular (protegido)</span>".to_string()
                    } else {
                        format!(
                            "<div class=\"inline-controls\">\
                             <select id=\"user-status-{id}\" data-change=\"admin-user-status\" \
                             data-id=\"{id}\" aria-label=\"Status de {name}\"{disabled}>{status_options}</select>\
                             <select id=\"user-role-{id}\" data-change=\"admin-user-role\" \
                             data-id=\"{id}\" aria-label=\"Papel de {name}\"{disabled}>{role_options}</select>\
                             </div>",
                            id = escape_html(&user.id),
                            name = escape_html(&user.label()),
                        )
                    };
                    format!(
                        "<tr><td><strong>{name}</strong><br><span class=\"muted\">{username}</span></td>\
                         <td>{email}</td><td>{role}</td><td>{status}</td><td>{mfa_badge}</td>\
                         <td>{controls}</td></tr>",
                        name = escape_html(&user.label()),
                        username = escape_html(&user.username),
                        email = escape_html(&user.email),
                        role = escape_html(&role_display_label(effective_role)),
                        status = escape_html(&user_status_label(&user.status)),
                    )
                })
                .collect();
            format!(
                "<div class=\"table-wrap\" role=\"region\" aria-label=\"Lista de usuários\" tabindex=\"0\">\
                 <table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Usuário</th><th scope=\"col\">E-mail</th>\
                 <th scope=\"col\">Papel</th><th scope=\"col\">Status</th>\
                 <th scope=\"col\">MFA</th><th scope=\"col\">Ações</th>\
                 </tr></thead><tbody>{rows}</tbody></table></div>"
            )
        }
    };
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"admin-users-title\">\
         <h2 id=\"admin-users-title\">Usuários do escritório</h2>\
         {users_body}\
         <div class=\"button-row\"><button type=\"button\" id=\"admin-refresh\" \
         class=\"button button-secondary\" data-action=\"admin-refresh\">{icon} Atualizar usuários e \
         convites</button></div></section>",
        icon = icon("refresh"),
    ));

    // Convites
    let invite_role_options: String = ADMIN_ASSIGNABLE_ROLES
        .iter()
        .map(|r| {
            let selected = if app.invite_draft_role == *r {
                " selected"
            } else {
                ""
            };
            format!(
                "<option value=\"{r}\"{selected}>{label}</option>",
                label = escape_html(&role_display_label(r)),
            )
        })
        .collect();
    let invites_list = match &app.admin_invites {
        RemoteListState::NotLoaded => {
            "<p class=\"muted\">Lista de convites ainda não consultada.</p>".to_string()
        }
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Consultando convites…</p>"
                .to_string()
        }
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Convites indisponíveis neste \
             servidor.</strong> {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Acesso negado.</strong> {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Erro ao consultar convites.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(invites) if invites.is_empty() => empty_state(
            "Nenhum convite registrado",
            "Não há convites pendentes ou recentes no servidor.",
        ),
        RemoteListState::Loaded(invites) => {
            let disabled = if app.admin_busy { " disabled" } else { "" };
            let rows: String = invites
                .iter()
                .map(|inv| {
                    let revoke = if inv.status.eq_ignore_ascii_case("revoked")
                        || inv.status.eq_ignore_ascii_case("accepted")
                    {
                        String::new()
                    } else {
                        format!(
                            "<button type=\"button\" class=\"button button-danger button-small\" \
                             data-action=\"admin-invite-revoke\" data-id=\"{id}\"{disabled}>\
                             Revogar</button>",
                            id = escape_html(&inv.id),
                        )
                    };
                    format!(
                        "<li class=\"credential-item\"><div><strong>{email}</strong>\
                         <span class=\"badge is-info\">{role}</span>\
                         <span class=\"badge is-neutral\">{status}</span>\
                         <span class=\"record-meta\">Expira: {expires}</span>{revoke}</div></li>",
                        email = escape_html(&inv.email),
                        role = escape_html(&role_display_label(inv.effective_role())),
                        status = escape_html(&invite_status_label(&inv.status)),
                        expires = escape_html(if inv.expires_at.trim().is_empty() {
                            "n/d"
                        } else {
                            inv.expires_at.as_str()
                        }),
                    )
                })
                .collect();
            format!("<ul class=\"credential-list\">{rows}</ul>")
        }
    };
    let disabled = if app.admin_busy { " disabled" } else { "" };
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"admin-invites-title\">\
         <h2 id=\"admin-invites-title\">Convites</h2>\
         <form class=\"auth-form\" data-form=\"admin-invite-create\" novalidate>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"invite-email\">E-mail do convidado</label>\
             <input id=\"invite-email\" name=\"email\" type=\"email\" \
             data-input=\"invite-email\" value=\"{email}\" autocomplete=\"off\"></div>\
           <div class=\"field\"><label for=\"invite-role\">Papel inicial</label>\
             <select id=\"invite-role\" name=\"role\" data-change=\"invite-role\">\
             {invite_role_options}</select></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"submit\" id=\"invite-create-submit\" class=\"button button-primary\" \
           data-action=\"invite-create-submit\"{disabled}>Criar convite</button>\
         </div></form>{invites_list}</section>",
        email = escape_html(&app.invite_draft_email),
    ));

    // Transferência de titularidade
    let current_id = app
        .auth_user
        .as_ref()
        .map(|u| u.id.as_str())
        .unwrap_or_default();
    let mut target_options = String::from("<option value=\"\">Selecione um usuário…</option>");
    for user in app.admin_users.items() {
        if !user.id.is_empty() && user.id != current_id {
            let selected = if app.ownership_target_select == user.id {
                " selected"
            } else {
                ""
            };
            target_options.push_str(&format!(
                "<option value=\"{id}\"{selected}>{label} ({role})</option>",
                id = escape_html(&user.id),
                label = escape_html(&user.label()),
                role = escape_html(&role_display_label(user.effective_role())),
            ));
        }
    }
    let confirm_panel = match &app.pending_ownership_target {
        Some(target_id) => format!(
            "<div class=\"banner is-warning\" role=\"alert\"><span><strong>Confirmação explícita:</strong> \
             transferir a titularidade do escritório para <code>{target}</code> exige \
             <code>X-Step-Up-Token</code> (escopo <code>office:ownership</code>).</span>\
             <div class=\"banner-actions\">\
               <button type=\"button\" id=\"ownership-confirm\" class=\"button button-danger button-small\" \
               data-action=\"ownership-confirm\"{disabled}>Confirmar transferência</button>\
               <button type=\"button\" class=\"button button-ghost button-small\" \
               data-action=\"ownership-cancel\">Cancelar</button>\
             </div></div>",
            target = escape_html(target_id),
        ),
        None => String::new(),
    };
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"ownership-title\">\
         <h2 id=\"ownership-title\">Transferência de titularidade</h2>\
         <p class=\"muted\">Ação crítica protegida por <code>X-Step-Up-Token</code> no escopo \
         <code>office:ownership</code> e confirmação explícita.</p>\
         <div class=\"form-grid\">\
           <div class=\"field\"><label for=\"ownership-target\">Novo titular</label>\
             <select id=\"ownership-target\" name=\"target\" data-change=\"ownership-target\">\
             {target_options}</select></div>\
         </div>\
         <div class=\"button-row\">\
           <button type=\"button\" id=\"ownership-step-up\" class=\"button button-secondary\" \
           data-action=\"open-step-up\" data-value=\"office:ownership\">Reautenticar (office:ownership)</button>\
           <button type=\"button\" id=\"ownership-request\" class=\"button button-danger\" \
           data-action=\"ownership-request\"{disabled}>Solicitar transferência</button>\
         </div>{confirm_panel}</section>"
    ));
    html
}

// ---------------------------------------------------------------------------
// Backups e restauração (admin only)
// ---------------------------------------------------------------------------

fn backups_sections(app: &App) -> String {
    let mut html = String::new();
    if !app.is_admin() {
        let message = if app.is_authenticated() {
            "Sua sessão não tem papel administrativo para consultar, criar ou restaurar backups."
        } else {
            "Entre como administrador em Acesso e conta para gerenciar backups. Nenhuma requisição \
             foi feita."
        };
        html.push_str(&format!(
            "<section class=\"banner is-error\" role=\"alert\"><span><strong>Acesso restrito a \
             administradores.</strong> {message}</span></section>"
        ));
        return html;
    }
    if let Some(err) = &app.backups_error {
        html.push_str(&format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(err)
        ));
    }
    if let Some(msg) = &app.backups_notice {
        html.push_str(&format!(
            "<p class=\"banner is-notice\" role=\"status\">{}</p>",
            escape_html(msg)
        ));
    }
    if let Some(msg) = &app.step_up_notice {
        html.push_str(&format!(
            "<p class=\"banner is-info\" role=\"status\">{}</p>",
            escape_html(msg)
        ));
    }
    let disabled = if app.backups_busy { " disabled" } else { "" };
    let list_html = match &app.backups {
        RemoteListState::NotLoaded => {
            "<p class=\"muted\">Lista de backups ainda não consultada.</p>".to_string()
        }
        RemoteListState::Loading => {
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Consultando backups…</p>"
                .to_string()
        }
        RemoteListState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\"><strong>Backups indisponíveis neste \
             servidor.</strong> {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Forbidden(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Acesso negado.</strong> {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\"><strong>Erro ao consultar backups.</strong> \
             {}</p>",
            escape_html(msg)
        ),
        RemoteListState::Loaded(items) if items.is_empty() => empty_state(
            "Nenhum backup disponível",
            "Crie um backup para gerar um ponto de restauração.",
        ),
        RemoteListState::Loaded(items) => {
            let rows: String = items
                .iter()
                .map(|entry| {
                    format!(
                        "<tr><td><code>{name}</code></td><td class=\"tabular\">{size}</td>\
                         <td>{created}</td><td><button type=\"button\" \
                         class=\"button button-danger button-small\" \
                         data-action=\"backup-request-restore\" data-value=\"{name}\"{disabled}>\
                         Restaurar</button></td></tr>",
                        name = escape_html(&entry.name),
                        size = escape_html(&entry.size_label()),
                        created = escape_html(if entry.created_at.trim().is_empty() {
                            "n/d"
                        } else {
                            entry.created_at.as_str()
                        }),
                    )
                })
                .collect();
            format!(
                "<div class=\"table-wrap\" role=\"region\" aria-label=\"Lista de backups\" tabindex=\"0\">\
                 <table class=\"data-table\"><thead><tr>\
                 <th scope=\"col\">Arquivo</th><th scope=\"col\">Tamanho</th>\
                 <th scope=\"col\">Criado em</th><th scope=\"col\">Ação</th>\
                 </tr></thead><tbody>{rows}</tbody></table></div>"
            )
        }
    };
    let restore_panel = match &app.backup_pending_restore {
        Some(name) => {
            let checked = if app.backup_restore_confirmed {
                " checked"
            } else {
                ""
            };
            let exec_disabled = if app.backups_busy || !app.backup_restore_confirmed {
                " disabled"
            } else {
                ""
            };
            format!(
                "<section class=\"card auth-challenge\" role=\"alert\" \
                 aria-labelledby=\"backup-restore-title\">\
                 <h3 id=\"backup-restore-title\">Confirmação dupla de restauração</h3>\
                 <p>Backup selecionado: <code>{name}</code>. Esta operação exige \
                 confirmação de sessão e reautenticação recente (escopo \
                 <code>backup:restore</code>).</p>\
                 <label class=\"field-check\"><input type=\"checkbox\" id=\"backup-restore-confirm\" \
                 data-input=\"backup-restore-confirm\"{checked}> Confirmo que desejo restaurar \
                 este backup e substituir os dados atuais no servidor.</label>\
                 <div class=\"button-row\">\
                   <button type=\"button\" id=\"backup-step-up\" class=\"button button-secondary\" \
                   data-action=\"open-step-up\" data-value=\"backup:restore\">Reautenticar (backup:restore)</button>\
                   <button type=\"button\" id=\"backup-restore-execute\" class=\"button button-danger\" \
                   data-action=\"backup-restore-execute\"{exec_disabled}>Confirmar restauração</button>\
                   <button type=\"button\" class=\"button button-ghost\" \
                   data-action=\"backup-restore-cancel\">Cancelar</button>\
                 </div></section>",
                name = escape_html(name),
            )
        }
        None => String::new(),
    };
    html.push_str(&format!(
        "<section class=\"card credential-vault\" aria-labelledby=\"backups-title\">\
         <h2 id=\"backups-title\">Backups no servidor</h2>\
         <div class=\"button-row\">\
           <button type=\"button\" id=\"backups-refresh\" class=\"button button-secondary\" \
           data-action=\"backups-refresh\">{icon} Atualizar lista</button>\
           <button type=\"button\" id=\"backup-create\" class=\"button button-primary\" \
           data-action=\"backup-create\"{disabled}>Criar backup</button>\
         </div>\
         {list_html}{restore_panel}</section>",
        icon = icon("refresh"),
    ));
    html
}

fn screen_content(app: &App) -> String {
    match app.screen {
        Screen::Dashboard => dashboard(app),
        Screen::Processos => processes(app),
        Screen::Publicacoes => publications(app),
        Screen::Tarefas => tasks(app),
        Screen::Agenda => agenda(app),
        Screen::Contatos => contacts(app),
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
    let body = match &app.global_search_state {
        GlobalSearchState::Idle => String::new(),
        GlobalSearchState::Loading => format!(
            "<p class=\"muted\" role=\"status\" aria-busy=\"true\">Buscando por &ldquo;{}&rdquo;…</p>",
            escape_html(&app.global_search_query)
        ),
        GlobalSearchState::Unavailable(msg) => format!(
            "<p class=\"banner is-warning\" role=\"status\">{}</p>",
            escape_html(msg)
        ),
        GlobalSearchState::Error(msg) => format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
            escape_html(msg)
        ),
        GlobalSearchState::Loaded(resp) if resp.items.is_empty() => format!(
            "<p class=\"muted\" role=\"status\">Nenhum resultado encontrado para &ldquo;{}&rdquo;.</p>",
            escape_html(if resp.query.is_empty() {
                &app.global_search_query
            } else {
                &resp.query
            })
        ),
        GlobalSearchState::Loaded(resp) => {
            let items: String = resp
                .items
                .iter()
                .map(|item| {
                    let meta_parts = [
                        item.subtitle.as_str(),
                        item.matched_field.as_str(),
                        item.updated_at.as_str(),
                    ];
                    let meta = meta_parts
                        .into_iter()
                        .filter(|s| !s.trim().is_empty())
                        .collect::<Vec<_>>()
                        .join(" · ");
                    format!(
                        "<li><button type=\"button\" class=\"record-card\" \
                         data-action=\"open-search-result\" data-value=\"{kind}\" data-id=\"{id}\">\
                         <span class=\"record-badges\"><span class=\"badge is-info\">{kind_label}</span></span>\
                         <span class=\"record-title\">{title}</span>\
                         <span class=\"record-meta\">{meta}</span></button></li>",
                        kind = escape_html(&item.kind),
                        id = escape_html(&item.id),
                        kind_label = escape_html(item.kind_label()),
                        title = escape_html(&item.title),
                        meta = escape_html(&meta),
                    )
                })
                .collect();
            format!(
                "<p class=\"record-meta\" role=\"status\">{total} resultado(s) para &ldquo;{query}&rdquo;.</p>\
                 <ul class=\"record-list\">{items}</ul>",
                total = resp.total,
                query = escape_html(if resp.query.is_empty() {
                    &app.global_search_query
                } else {
                    &resp.query
                }),
            )
        }
    };
    format!(
        "<section id=\"global-search-panel\" class=\"card search-results-panel\" \
         aria-labelledby=\"global-search-title\">\
         <div class=\"toolbar\"><h2 id=\"global-search-title\">Resultados da busca global</h2>\
         <button type=\"button\" id=\"global-search-close\" class=\"button button-ghost button-small\" \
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
    let mobile_nav_raw = mobile_nav(app);
    let mobile_nav_html = if app.step_up_modal_open && !mobile_nav_raw.contains(" inert>") {
        mobile_nav_raw.replacen(
            "aria-label=\"Navegação rápida\">",
            "aria-label=\"Navegação rápida\" inert>",
            1,
        )
    } else {
        mobile_nav_raw
    };
    let auth_locked = app.api.connected() && !app.is_authenticated() && !is_booting(app);
    let effective_screen = if auth_locked {
        Screen::Acesso
    } else {
        app.screen
    };
    let main_wide = if !auth_locked
        && matches!(
            effective_screen,
            Screen::Processos | Screen::Publicacoes | Screen::Tarefas | Screen::Contatos
        ) {
        " app-main-wide"
    } else {
        ""
    };
    let content = if is_booting(app) {
        "<section class=\"card boot-state-card\" role=\"status\" aria-busy=\"true\">\
         <h1 id=\"page-title\" tabindex=\"-1\">Verificando conexão com o escritório…</h1>\
         <p class=\"muted\">Aguarde enquanto confirmamos sua sessão e carregamos os dados.</p>\
         </section>"
            .to_string()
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
    format!(
        "<div class=\"atrium-app theme-{theme}\" data-theme=\"{theme_str}\" data-density=\"{density}\">\
        <a class=\"skip-link\" href=\"#appMain\">Pular para o conteúdo principal</a>\
        <div class=\"app-shell\"{shell_inert}>{sidebar}{scrim}\
        <div class=\"shell-main\"{main_inert}>{topbar}{banners}{search_panel}\
        <main id=\"appMain\" class=\"app-main{main_wide}\" data-screen=\"{screen_key}\" tabindex=\"-1\">{content}</main>\
        </div></div>{mobile_nav}{step_up_modal}</div>",
        theme = app.theme.as_str(),
        theme_str = app.theme.as_str(),
        density = if app.density_basic { "basic" } else { "pro" },
        screen_key = screen_key(effective_screen),
        sidebar = sidebar(app),
        scrim = scrim,
        shell_inert = shell_inert,
        main_inert = main_inert,
        topbar = topbar(app),
        banners = banners(app),
        search_panel = search_panel,
        content = content,
        mobile_nav = mobile_nav_html,
        step_up_modal = step_up_modal(app),
    )
}

/// Valor de `data-value` de filtro de publicação para o enum.
pub fn parse_publication_filter(value: &str) -> Option<PublicationFilter> {
    match value {
        "all" => Some(PublicationFilter::All),
        "untreated" => Some(PublicationFilter::Untreated),
        "in-review" => Some(PublicationFilter::InReview),
        "treated" => Some(PublicationFilter::Treated),
        "discarded" => Some(PublicationFilter::Discarded),
        "unread" => Some(PublicationFilter::Unread),
        _ => None,
    }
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
    match value {
        "all" => Some(None),
        "cliente" => Some(Some(ContactRole::Cliente)),
        "testemunha" => Some(Some(ContactRole::Testemunha)),
        "perito" => Some(Some(ContactRole::Perito)),
        "adverso" => Some(Some(ContactRole::Adverso)),
        "correspondente" => Some(Some(ContactRole::Correspondente)),
        "preposto" => Some(Some(ContactRole::Preposto)),
        "outro" => Some(Some(ContactRole::Outro)),
        _ => None,
    }
}

/// Valor de `data-value` do modo de tarefas.
pub fn parse_task_mode(value: &str) -> Option<TaskViewMode> {
    match value {
        "list" => Some(TaskViewMode::List),
        "kanban" => Some(TaskViewMode::Kanban),
        _ => None,
    }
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
            (Screen::Publicacoes, "Filtrar por tratamento ou leitura"),
            (Screen::Tarefas, "Modo de exibição"),
            (Screen::Agenda, "agenda-list"),
            (Screen::Contatos, "contact-grid"),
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
        assert!(html.contains("brand-density-chip"));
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
        assert!(html.contains("Lida"));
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
        assert!(html.contains("Nenhuma publicação neste recorte"));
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
        assert!(html.contains("data-action=\"task-move\""));
        app.task_query = "inexistente".to_string();
        assert!(render_app(&app).contains("Nenhuma tarefa neste filtro"));
    }

    #[test]
    fn erro_e_conflito_renderizam_alertas() {
        let mut app = App::default();
        app.report_conflict("revisão esperada 3, servidor em 4");
        let html = render_app(&app);
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains("Conflito de atualização"));
        assert!(html.contains("error-details"));
        assert!(html.contains("revisão esperada 3"));
        let mut app = App::default();
        app.report_error("tempo esgotado");
        assert!(render_app(&app).contains("tempo esgotado"));
        let mut app = App::default();
        app.api_unauthenticated("faça login");
        assert!(render_app(&app).contains("Sessão não autenticada"));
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
        assert!(html.contains("Verifique o formulário"));
        assert!(html.contains("value=\"abc\""));
        app.submit_calculation("10.000,00", "12", "1,00", "2,00", "10,00");
        let html = render_app(&app);
        assert!(html.contains("Memória de cálculo"));
        assert!(html.contains("Total simulado"));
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
        assert!(html.contains("Conectado e autenticado"));
        assert!(html.contains("stateStatus=READY"));
        assert!(html.contains("revisão 9"));
        assert!(html.contains("2 processo(s)"));
        assert!(html.contains("storeStatus=READY"));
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
        assert!(html.contains("stateStatus=RECOVERY_REQUIRED"));
        assert!(html.contains("storeStatus=RECOVERY_REQUIRED"));
        assert!(html.contains("storeIntegrity=degraded"));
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
        assert!(html.contains("stateStatus=NEW_INSTALL (instalação nova"));
        assert!(html.contains("nenhum estado persistido"));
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
        assert!(html.contains("Dispositivos Confiáveis (2FA)"));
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
        assert!(html.contains("Token de bootstrap"));
        assert!(html.contains("SETUP_BOOTSTRAP_TOKEN"));
        assert!(html.contains("ATRIUM_BOOT_TOKEN"));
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
        assert!(html.contains("Desafio de configuração em duas etapas"));
        assert!(html.contains("id=\"setup-qr-svg-wrap\""));
        assert!(html.contains("class=\"qr-svg\""));
        assert!(html.contains("<details class=\"setup-manual-details\">"));
        assert!(html.contains("id=\"setup-manual-secret\""));
        assert!(html.contains("JBSWY3DPEHPK3PXP"));
        assert!(html.contains("otpauth://totp/ATRIUM:ana"));
        assert!(html.contains("2023-11-14T22:13:20Z"));
        assert!(html.contains("auth-setup-code"));
        assert!(!html.contains("id=\"auth-skip-mfa\""));
        assert!(html.contains("id=\"setup-skip-mfa\""));
        assert!(html.contains("Continuar sem 2FA"));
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
        assert!(html.contains("não informou a validade"));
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
        assert!(html.contains("Sessão ativa"));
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
        assert!(html.contains("Criar o primeiro acesso"));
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
        assert!(!html.contains("Sessão ativa"));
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
        assert!(html.contains("Sessão ativa"));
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
        assert!(html.contains("GET /api/judicial/credentials"));
        assert!(html.contains("X-CSRF-Token"));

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
        assert!(html.contains("TJRS · TJRS"));
        assert!(html.contains("A1 + TOTP"));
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
        assert!(html.contains("QR TOTP gerado pela API"));
        app.credential_submitted(None, None, Some("otpauth://totp/X?secret=ABC".to_string()));
        let html = render_app(&app);
        assert!(html.contains("URI otpauth devolvida pela API"));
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
