//! Renderização pura: `App` -> HTML (testável no host, sem DOM).
//!
//! A camada wasm apenas injeta esta string no documento e delega eventos
//! por `data-action`/`data-input`/`data-change`/`data-form`. Todo texto
//! dinâmico passa por `escape_html`. Ícones são SVG próprio (sprite em
//! `index.html` e `assets/icons.svg`), sem bibliotecas externas e sem emojis.
//!
//! Campos sensíveis (senha, PFX, segredo TOTP) nunca são re-renderizados no
//! HTML: o formulário os lê do DOM no envio e os limpa em seguida.

use crate::api::{StateSummary, CREDENTIAL_PORTALS, DIAGNOSE_PORTALS};
use crate::model::{
    format_brl, format_date_br, month_name_pt, ContactRole, Priority, TaskStatus, Treatment,
};
use crate::state::{
    AdminGate, App, AuthMode, CredentialsState, DataSource, DiagnoseState, LoadState,
    PublicationFilter, Screen, TaskViewMode, Theme,
};

pub use crate::model::{parse_calc_form, parse_percent_hundredths, parse_reais_to_cents};

/// Escapa texto para conteúdo HTML e valores de atributo.
pub fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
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
    out
}

fn icon(name: &str) -> String {
    format!(
        "<svg class=\"atrium-icon\" aria-hidden=\"true\" focusable=\"false\" \
         viewBox=\"0 0 24 24\"><use href=\"#atrium-icon-{name}\"></use></svg>"
    )
}

fn screen_key(screen: Screen) -> &'static str {
    match screen {
        Screen::Dashboard => "dashboard",
        Screen::Processos => "processos",
        Screen::Publicacoes => "publicacoes",
        Screen::Tarefas => "tarefas",
        Screen::Agenda => "agenda",
        Screen::Contatos => "contatos",
        Screen::Calculos => "calculos",
        Screen::Integracoes => "integracoes",
        Screen::Acesso => "acesso",
        Screen::Credenciais => "credenciais",
    }
}

fn screen_from_key(key: &str) -> Option<Screen> {
    Screen::all()
        .into_iter()
        .chain(Screen::extras())
        .find(|screen| screen_key(*screen) == key)
}

/// Converte a chave usada em `data-screen` para a tela correspondente.
pub fn parse_screen_key(key: &str) -> Option<Screen> {
    screen_from_key(key)
}

/// Chave usada em `data-screen` para a tela (usada também nos testes).
pub fn screen_data_key(screen: Screen) -> &'static str {
    screen_key(screen)
}

fn nav_button(app: &App, screen: Screen, badge: Option<usize>) -> String {
    let active = app.screen == screen;
    let current = if active { " aria-current=\"page\"" } else { "" };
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
         data-screen=\"{key}\" {current}>{icon}<span>{label}</span>{badge_html}</button>",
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
    format!(
        "<aside id=\"sidebar\" class=\"sidebar{open_class}\" aria-label=\"Navegação principal\"{dialog_attrs}>\
        <div class=\"brand\">\
          <span class=\"brand-mark\" aria-hidden=\"true\">{emblem}</span>\
          <span class=\"brand-text\"><strong>ATRIUM</strong><small>escritório jurídico</small></span>\
          {density_chip}\
        </div>\
        <nav class=\"side-nav\" aria-label=\"Áreas do escritório\">\
          <p class=\"nav-group-title\">Visão geral</p>\
          {dashboard}\
          <p class=\"nav-group-title\">Trabalho</p>\
          {processes}{publications}{tasks}{agenda}\
          <p class=\"nav-group-title\">Relacionamento e gestão</p>\
          {contacts}{calculations}\
          <p class=\"nav-group-title\">Sistema</p>\
          {integrations}{credentials}{access}\
        </nav>\
        <div class=\"sidebar-user\">\
          <p><strong>{user}</strong></p><p>{oab}</p><p>{email}</p>\
          <p class=\"sidebar-source\">{source}</p>\
        </div>\
        </aside>",
        open_class = open_class,
        dialog_attrs = dialog_attrs,
        emblem = icon("emblem"),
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
    format!(
        "<header class=\"topbar\">\
        <button type=\"button\" id=\"menuToggle\" class=\"icon-button topbar-menu\" \
          data-action=\"menu\" aria-label=\"{menu_label}\" \
          aria-expanded=\"{expanded}\" aria-controls=\"sidebar\">{menu}</button>\
        <p class=\"topbar-title\">{title}</p>\
        {density_chip}\
        <span class=\"topbar-spacer\"></span>\
        <span class=\"source-badge\" role=\"status\">{source}</span>\
        {session_control}\
        <button type=\"button\" id=\"theme-toggle\" class=\"icon-button\" data-action=\"toggle-theme\" \
          aria-label=\"{theme_label}\" title=\"{theme_label}\">{icon}</button>\
        </header>",
        expanded = app.sidebar_open,
        menu_label = if app.sidebar_open {
            "Fechar navegação"
        } else {
            "Abrir navegação"
        },
        menu = icon("menu"),
        title = escape_html(app.screen.label()),
        density_chip = density_chip,
        source = escape_html(app.source.label()),
        session_control = session_control,
        theme_label = theme_label,
        icon = icon(theme_icon),
    )
}

fn banners(app: &App) -> String {
    let mut html = String::new();
    if app.source == DataSource::Demo {
        html.push_str(
            "<section class=\"banner is-demo\" role=\"status\"><span>\
             <strong>Modo demonstração.</strong> Dados sintéticos de teste; nenhuma consulta \
             externa ou gravação no servidor é feita pelas telas. Com o backend em execução, \
             saúde, sessão e estado são sondados em <code>/api/health</code>, \
             <code>/api/auth/status</code> e <code>/api/state</code>.</span></section>",
        );
    }
    match &app.load {
        LoadState::CheckingApi => {
            html.push_str(
                "<section class=\"banner is-info\" role=\"status\" aria-busy=\"true\"><span>\
                 Verificando a API do backend em <code>/api/health</code>…</span></section>",
            );
        }
        LoadState::ApiReady => {
            let summary = match &app.api.state {
                Some(state) => state_summary_label(state),
                None => "estado ainda não resumido".to_string(),
            };
            let tail = if app.source == DataSource::Api {
                "As telas exibem os dados recebidos de <code>/api/state</code>; alterações de \
                 publicações e tarefas são enviadas com <code>If-Match</code>/ETag e \
                 <code>X-CSRF-Token</code>."
            } else {
                "As telas operacionais desta entrega continuam exibindo dados sintéticos de \
                 demonstração; nenhuma gravação é feita pela interface."
            };
            html.push_str(&format!(
                "<section class=\"banner is-info\" role=\"status\"><span><strong>Backend conectado e \
                 autenticado.</strong> <code>/api/health</code>, <code>/api/auth/status</code> e \
                 <code>/api/state</code> responderam ({summary}). {tail}</span></section>",
                summary = escape_html(&summary),
            ));
        }
        LoadState::Error(detail) => {
            let reload = if app.source == DataSource::Api {
                "<div class=\"banner-actions\"><button type=\"button\" id=\"reload-state\" \
                 class=\"button button-secondary button-small\" data-action=\"reload-state\">\
                 Recarregar estado atual</button></div>"
            } else {
                ""
            };
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Não foi possível \
                 carregar os dados do backend.</strong> {detail} Os dados atuais, se houver, \
                 não foram alterados.</span>{reload}</section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Conflict(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Conflito de revisão \
                 (409).</strong> {detail} Nada foi sobrescrito. Recarregue os dados do \
                 backend antes de continuar; nenhuma confirmação foi presumida.</span>\
                 <div class=\"banner-actions\"><button type=\"button\" id=\"reload-state\" \
                 class=\"button button-secondary button-small\" data-action=\"reload-state\">\
                 Recarregar estado atual</button></div></section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Unauthorized(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-warning\" role=\"alert\"><span><strong>Sessão não \
                 autenticada.</strong> {detail} A interface não tenta gravar nem contornar o \
                 login; os dados sintéticos de demonstração permanecem visíveis.</span></section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Throttled(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Limite de \
                 tentativas (429).</strong> {detail} Aguarde antes de tentar novamente; nada foi \
                 confirmado.</span></section>",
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
             data-action=\"navigate\" data-screen=\"{key}\"{current}>{icon}<span>{label}</span></button>",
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
        publications = item(Screen::Publicacoes, "Publicações"),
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
        .unwrap_or_else(|| "Livre".to_string());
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
        html.push_str(&format!("<ul class=\"attention-list\">{items}</ul>"));
    }
    html.push_str("</section>");
    html
}

fn processes(app: &App) -> String {
    let filtered = app.filtered_processes();
    let mut html = page_head(
        app,
        "Trabalho",
        "Processos",
        "Tabela de autos com detalhe ao selecionar. Segredo de justiça mascara nomes.",
    );
    html.push_str(&format!(
        "<div class=\"toolbar\">{search}</div>",
        search = search_field(
            "process-query",
            "Buscar em processos",
            &app.process_query,
            "Cliente, órgão, área ou número…",
        ),
    ));
    if filtered.is_empty() {
        html.push_str(&empty_state(
            "Nenhum processo neste filtro",
            &format!(
                "A busca não encontrou autos {}. Limpe a busca para ver todos.",
                origin_label(app)
            ),
        ));
        return html;
    }
    html.push_str("<div class=\"split-layout\"><div class=\"table-wrap\" role=\"region\" aria-label=\"Tabela de processos\" tabindex=\"0\">");
    html.push_str(&format!(
        "<table class=\"data-table\"><caption class=\"sr-only\">{caption}</caption>\
         <thead><tr><th scope=\"col\">Número</th><th scope=\"col\">Cliente</th><th scope=\"col\">Órgão</th>\
         <th scope=\"col\">Área</th><th scope=\"col\">Último movimento</th></tr></thead><tbody>",
        caption = match app.source {
            DataSource::Demo => "Processos de demonstração",
            DataSource::Api => "Processos recebidos do backend",
        },
    ));
    for item in &filtered {
        let selected = app.selected_process.as_deref() == Some(item.id.as_str());
        html.push_str(&format!(
            "<tr{cls}><td><button type=\"button\" id=\"process-row-{id}\" class=\"table-link\" data-action=\"select-process\" \
             data-id=\"{id}\" aria-pressed=\"{pressed}\">{number}</button></td>\
             <td>{client}</td><td>{court}</td><td>{area}</td><td>{movement}</td></tr>",
            cls = if selected { " class=\"is-selected\"" } else { "" },
            id = escape_html(&item.id),
            pressed = selected,
            number = escape_html(&item.display_number()),
            client = escape_html(&item.display_client()),
            court = escape_html(&item.court),
            area = escape_html(&item.area),
            movement = escape_html(&item.last_movement),
        ));
    }
    html.push_str("</tbody></table></div>");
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
        html.push_str(&format!(
            "<aside class=\"detail-panel\" aria-labelledby=\"process-detail-title\">\
            <h2 id=\"process-detail-title\" tabindex=\"-1\">Detalhe do processo</h2>\
            <dl><dt>Número</dt><dd class=\"tabular\">{number}</dd><dt>Cliente</dt><dd>{client}</dd>\
            <dt>Parte contrária</dt><dd>{opposing}</dd><dt>Órgão</dt><dd>{court}</dd>\
            <dt>Área</dt><dd>{area}</dd></dl>\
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
        ));
    }
    html.push_str("</div>");
    html
}

fn publications(app: &App) -> String {
    let filtered = app.filtered_publications();
    let mut html = page_head(
        app,
        "Trabalho",
        "Publicações",
        "Leitura e tratamento são estados distintos. Tratar no ATRIUM não é ciência judicial.",
    );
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
    html.push_str(&format!(
        "<div class=\"toolbar\">{search}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar por tratamento ou leitura\">{filter_buttons}</div></div>",
        filter_buttons = filter_buttons,
        search = search_field(
            "publication-query",
            "Buscar em publicações",
            &app.publication_query,
            "Resumo, órgão ou cliente…",
        ),
    ));
    if filtered.is_empty() {
        html.push_str(&empty_state(
            "Nenhuma publicação neste recorte",
            &format!(
                "Não há publicações visíveis com este filtro e busca {}.",
                origin_label(app)
            ),
        ));
        return html;
    }
    html.push_str("<div class=\"split-layout\"><div><ul class=\"record-list\">");
    for item in &filtered {
        let selected = app.selected_publication.as_deref() == Some(item.id.as_str());
        html.push_str(&format!(
            "<li><button type=\"button\" id=\"pub-record-{id}\" class=\"record-card{cls}\" data-action=\"select-publication\" \
             data-id=\"{id}\" aria-pressed=\"{pressed}\">\
             <span class=\"record-title\">{summary}</span>\
             <span class=\"record-meta\">{court} · {date} · {client}</span>\
             <span class=\"record-badges\">{read}{treatment}{privacy}{deadline}</span></button></li>",
            cls = if selected { " is-selected" } else { "" },
            id = escape_html(&item.id),
            pressed = selected,
            summary = escape_html(&item.summary),
            court = escape_html(&item.court),
            date = escape_html(&format_date_br(&item.published_on)),
            client = escape_html(&item.display_client()),
            read = read_badge(item.read),
            treatment = treatment_badge(item.treatment),
            privacy = privacy_badges(item.particular, item.secrecy),
            deadline = deadline_badge(item.declared_deadline()),
        ));
    }
    html.push_str("</ul></div>");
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
                "<dt>Prazo declarado</dt><dd>{} <span class=\"muted\">(declarado pela fonte ou por \
                 pessoa; nunca inferido do texto)</span></dd>",
                escape_html(&format_date_br(value))
            ),
            None => String::new(),
        };
        html.push_str(&format!(
            "<aside class=\"detail-panel\" aria-labelledby=\"pub-detail-title\">\
            <h2 id=\"pub-detail-title\" tabindex=\"-1\">Detalhe da publicação</h2>\
            <p>{summary}</p>\
            <div class=\"record-badges\">{read}{treatment}{privacy}{deadline}</div>\
            <dl><dt>Órgão</dt><dd>{court}</dd><dt>Processo</dt><dd class=\"tabular\">{process}</dd>\
            <dt>Cliente</dt><dd>{client}</dd><dt>Disponibilizada em</dt><dd>{date}</dd>\
            <dt>Leitura no ATRIUM</dt><dd>{read_label}</dd>\
            <dt>Tratamento</dt><dd>{treatment_label}</dd>{deadline_row}</dl>\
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
        ));
    }
    html.push_str("</div>");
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

fn task_card(task: &crate::model::Task, mode: TaskViewMode, busy: bool) -> String {
    let disabled = if busy { " disabled" } else { "" };
    let fatal_badge = if task.fatal {
        "<p class=\"task-badges\"><span class=\"badge is-danger\">Prazo fatal declarado</span></p>"
    } else {
        ""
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
        "<article class=\"task-card\"><h3>{title}</h3>\
         <p class=\"record-meta\">{client} · {due} · prioridade {priority}</p>\
         {fatal}{moves}</article>",
        title = escape_html(&task.title),
        client = escape_html(&task.client),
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
        DataSource::Api => "Enviada via POST /api/state com If-Match/ETag e X-CSRF-Token.",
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
    format!(
        "<form class=\"card task-add-form\" data-form=\"task-add\" novalidate>\
         <h2>Nova tarefa rápida</h2>\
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
         </div></form>",
        title = escape_html(&draft.title),
        client = escape_html(&draft.client),
        due = escape_html(&draft.due_on),
        fatal_checked = if draft.fatal { " checked" } else { "" },
    )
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
    html.push_str(&format!(
        "<div class=\"toolbar\">{search}\
         <div class=\"segmented\" role=\"group\" aria-label=\"Modo de exibição\">\
         <button type=\"button\" id=\"task-mode-list\" class=\"segmented-button{list_cls}\" data-action=\"task-mode\" \
          data-value=\"list\" aria-pressed=\"{list_pressed}\">{list_icon} Lista</button>\
         <button type=\"button\" id=\"task-mode-kanban\" class=\"segmented-button{kanban_cls}\" data-action=\"task-mode\" \
          data-value=\"kanban\" aria-pressed=\"{kanban_pressed}\">{kanban_icon} Kanban</button>\
         </div></div>",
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
    ));
    let filtered = app.filtered_tasks();
    if filtered.is_empty() {
        html.push_str(&empty_state(
            "Nenhuma tarefa neste filtro",
            &format!("A busca não encontrou tarefas {}.", origin_label(app)),
        ));
        return html;
    }
    match app.task_mode {
        TaskViewMode::List => {
            html.push_str("<div class=\"task-list\">");
            for task in &filtered {
                html.push_str(&task_card(task, TaskViewMode::List, app.state_save_busy));
            }
            html.push_str("</div>");
        }
        TaskViewMode::Kanban => {
            html.push_str(
                "<div class=\"kanban\" role=\"region\" aria-label=\"Quadro Kanban de tarefas\" tabindex=\"0\">",
            );
            for status in TaskStatus::all() {
                let column_tasks = app.tasks_by_status(status);
                html.push_str(&format!(
                    "<section class=\"kanban-column\" aria-labelledby=\"col-{value}\">\
                     <h2 id=\"col-{value}\">{label} <span class=\"count-chip\">{count}</span></h2>",
                    value = task_status_value(status),
                    label = escape_html(status.label()),
                    count = column_tasks.len(),
                ));
                if column_tasks.is_empty() {
                    html.push_str("<p class=\"muted\">Sem tarefas nesta coluna.</p>");
                } else {
                    for task in &column_tasks {
                        html.push_str(&task_card(task, TaskViewMode::Kanban, app.state_save_busy));
                    }
                }
                html.push_str("</section>");
            }
            html.push_str("</div>");
        }
    }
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

fn agenda(app: &App) -> String {
    let mut html = page_head(
        app,
        "Trabalho",
        "Agenda",
        "Compromissos com data declarada. Nenhum prazo é inferido de publicação.",
    );
    html.push_str(&format!(
        "<div class=\"toolbar\">{search}</div>",
        search = search_field(
            "agenda-query",
            "Buscar na agenda",
            &app.agenda_query,
            "Título, tipo ou detalhe…",
        ),
    ));
    let filtered = app.filtered_agenda();
    if filtered.is_empty() {
        html.push_str(&empty_state(
            "Nenhum compromisso neste filtro",
            &format!("A busca não encontrou compromissos {}.", origin_label(app)),
        ));
        return html;
    }
    html.push_str("<ol class=\"agenda-list\">");
    for item in &filtered {
        let (day, month_year) = agenda_date_parts(&item.date);
        html.push_str(&format!(
            "<li class=\"agenda-item\"><div class=\"agenda-date\" aria-hidden=\"true\"><strong>{day}</strong>\
             <span>{month_year}</span></div><div><h2>{title}</h2>\
             <p class=\"record-meta\">{time} · {kind} · {full_date}</p><p>{detail}</p></div></li>",
            day = escape_html(&day),
            month_year = escape_html(&month_year),
            title = escape_html(&item.title),
            time = escape_html(if item.time.trim().is_empty() {
                "horário não informado"
            } else {
                item.time.as_str()
            }),
            kind = escape_html(&item.kind),
            full_date = escape_html(&format_date_br(&item.date)),
            detail = escape_html(&item.detail),
        ));
    }
    html.push_str("</ol>");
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
    html.push_str(&format!(
        "<div class=\"toolbar\">{search}<div class=\"chip-row\" role=\"group\" \
         aria-label=\"Filtrar contatos por papel\">{chips}</div></div>",
        search = search_field(
            "contact-query",
            "Buscar em contatos",
            &app.contact_query,
            "Nome, e-mail ou telefone…",
        ),
    ));
    let filtered = app.filtered_contacts();
    if filtered.is_empty() {
        html.push_str(&empty_state(
            "Nenhum contato neste recorte",
            &format!(
                "Ajuste o papel ou a busca. O acervo {} não foi apagado.",
                origin_label(app)
            ),
        ));
        return html;
    }
    html.push_str("<ul class=\"contact-grid\">");
    for item in &filtered {
        let email_link = if item.email.trim().is_empty() {
            "<p class=\"muted\">E-mail não informado.</p>".to_string()
        } else {
            format!(
                "<p><a href=\"mailto:{email}\">{email}</a></p>",
                email = escape_html(&item.email)
            )
        };
        let phone_link = if item.phone.trim().is_empty() {
            "<p class=\"muted\">Telefone não informado.</p>".to_string()
        } else {
            format!(
                "<p><a href=\"tel:{phone_link}\">{phone}</a></p>",
                phone_link = escape_html(&item.phone.replace(' ', "")),
                phone = escape_html(&item.phone),
            )
        };
        html.push_str(&format!(
            "<li class=\"contact-card\">{icon}<div><h2>{name}</h2>\
             <p><span class=\"badge is-info\">{role_label}</span></p>\
             {email_link}{phone_link}\
             <p class=\"muted\">{note}</p></div></li>",
            icon = icon("contacts"),
            name = escape_html(&item.name),
            role_label = escape_html(item.role.label()),
            note = escape_html(&item.note),
        ));
    }
    html.push_str("</ul>");
    html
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
         <h2 id=\"saved-calculations-title\">Cálculos salvos no backend</h2>\
         <p class=\"muted\">Somente leitura: os registros vêm de <code>/api/state</code> e não são \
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
    html
}

fn integrations(app: &App) -> String {
    let mut html = page_head(
        app,
        "Sistema",
        "Integrações e fontes",
        "Fontes somente leitura. Nenhuma escrita, ciência ou peticionamento é feito pela interface.",
    );
    let api_status = match &app.load {
        LoadState::CheckingApi => "Verificando /api/health…".to_string(),
        LoadState::DemoReady => app.api.detail.clone().unwrap_or_else(|| {
            "Modo demonstração: backend não verificado ou indisponível.".to_string()
        }),
        LoadState::ApiReady => {
            "Backend conectado e autenticado em /api/health, /api/auth/status e /api/state."
                .to_string()
        }
        LoadState::Error(detail) => format!("Falha ao consultar o backend: {detail}"),
        LoadState::Conflict(detail) => format!("Conflito de revisão (409) pendente: {detail}"),
        LoadState::Unauthorized(detail) => {
            format!("Backend ativo, porém sem sessão autenticada: {detail}")
        }
        LoadState::Throttled(detail) => format!("Limite de tentativas (429): {detail}"),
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
        "<section class=\"card api-card\"><h2>API do ATRIUM</h2><p id=\"api-status\">{api_status}</p>\
         <dl class=\"api-facts\"><dt>Saúde (/api/health)</dt><dd>{health_label}</dd>\
         <dt>Sessão (/api/auth/status)</dt><dd>{auth_label}</dd>\
         <dt>Estado (/api/state)</dt><dd>{state_label}</dd>\
         <dt>Origem das telas</dt><dd>{data_label}</dd></dl>\
         <p class=\"muted\">O backend é a autoridade para sessão, papel, CSRF e revisão. \
         Falhas são exibidas, nunca convertidas em sucesso; mutações de publicações e tarefas \
         usam <code>If-Match</code>/ETag e <code>X-CSRF-Token</code>.</p>\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"refresh-api\" class=\"button button-secondary\" data-action=\"refresh-api\">\
         {icon} Verificar API novamente</button>\
         <button type=\"button\" id=\"simulate-conflict\" class=\"button button-ghost\" data-action=\"simulate-conflict\">\
         Pré-visualizar conflito 409 (demonstração)</button>\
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
                 name=\"trust-browser\" data-input=\"auth-trust-browser\"{checked}> Confiar neste \
                 navegador (cookie <code>HttpOnly</code> emitido pelo servidor)</label>",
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
                    "Digite o código gerado pelo aplicativo autenticador a partir do segredo \
                     exibido acima. Se o desafio expirar, recomece o cadastro.",
                ),
            ));
            fields.push_str(&format!(
                "<label class=\"field-check\"><input type=\"checkbox\" id=\"auth-skip-mfa\" \
                 data-input=\"auth-skip-mfa\"{checked}> Concluir sem ativar segundo fator \
                 (<code>skipMfa: true</code>)</label>",
                checked = if app.auth_form.skip_mfa {
                    " checked"
                } else {
                    ""
                },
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
    }
    let submit_label = match mode {
        AuthMode::Login => "Entrar",
        AuthMode::Setup => "Criar acesso",
        AuthMode::SetupVerify => "Confirmar configuração",
        AuthMode::Totp => "Confirmar código",
        AuthMode::Forgot => "Solicitar redefinição",
        AuthMode::Reset => "Definir senha",
    };
    let secondary_action = if mode == AuthMode::SetupVerify {
        "<button type=\"button\" class=\"button button-secondary\" \
         data-action=\"setup-skip-mfa\">Concluir sem MFA</button>"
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
    let qr = match challenge
        .qr_data_url
        .as_deref()
        .and_then(crate::api::sanitize_qr_data_url)
    {
        Some(qr) => format!(
            "<div class=\"credential-qr\"><img src=\"{}\" \
             alt=\"QR do autenticador para o desafio de configuração\" width=\"220\" height=\"220\">\
             </div>",
            escape_html(&qr)
        ),
        None => String::new(),
    };
    let expiry = match challenge.expires_label() {
        Some(label) => format!("<p class=\"record-meta\">{}</p>", escape_html(&label)),
        None => "<p class=\"record-meta\">O servidor não informou a validade deste desafio.</p>"
            .to_string(),
    };
    format!(
        "<section class=\"card auth-challenge\" aria-labelledby=\"setup-challenge-title\">\
         <h3 id=\"setup-challenge-title\">Desafio de configuração em duas etapas</h3>\
         <p class=\"record-meta\">Adicione a conta ao autenticador usando o segredo ou a URI \
         abaixo, informe o código de 6 dígitos (ou conclua sem MFA). O segredo é exibido uma \
         única vez; o setupToken, o segredo e o código ficam apenas em memória.</p>\
         {preview}{secret}{uri}{qr}{expiry}",
        preview = preview,
        secret = secret,
        uri = uri,
        qr = qr,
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
        "<dt>Dispositivo confiável</dt><dd><span class=\"badge is-info\">Navegador confiável \
         ativo</span></dd>"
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
    let admin_link = if user.is_admin() {
        "<button type=\"button\" class=\"button button-secondary\" data-action=\"navigate\" \
         data-screen=\"credenciais\">Abrir credenciais judiciais</button>"
    } else {
        ""
    };
    format!(
        "<section class=\"card session-card\" aria-labelledby=\"session-title\">\
         <h2 id=\"session-title\">Sessão ativa</h2>\
         <dl><dt>Nome</dt><dd>{name}</dd><dt>Usuário</dt><dd>{username}</dd>\
         <dt>Papel</dt><dd>{role}</dd><dt>E-mail</dt><dd>{email}</dd>{oab}{trusted_row}</dl>\
         <p class=\"muted\">O token CSRF e a sessão ficam apenas em memória; o cookie de sessão é \
         <code>HttpOnly</code> e pertence ao servidor.</p>\
         <div class=\"button-row\">\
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
        trusted_row = trusted_row,
        logout_icon = icon("logout"),
        revoke_button = revoke_button,
        admin_link = admin_link,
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
        html.push_str(&session_card(app));
        html.push_str(&recovery_codes_panel(app));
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
         <h2 id=\"auth-form-title\">{title}</h2>\
         <p class=\"record-meta\">{status}</p>{notice}{error}{challenge}{form}{links}{recovery}</section>",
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
        "<section class=\"card\"><h2>O que este acesso faz</h2>\
         <ul class=\"plain-list\">\
         <li>Envia cookies de sessão com <code>credentials: same-origin</code> e o cabeçalho \
         <code>X-CSRF-Token</code> em toda mutação autenticada.</li>\
         <li>Exibe 401, 403, 404, 409 e 429 como falha durável, nunca como sucesso.</li>\
         <li>Não guarda senha, token CSRF ou código em <code>localStorage</code>, log ou console.</li>\
         </ul></section>",
    );
    html
}

// ---------------------------------------------------------------------------
// Credenciais judiciais (administrativo)
// ---------------------------------------------------------------------------

fn credential_field(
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
         value=\"{value}\" autocomplete=\"{autocomplete}\" spellcheck=\"false\"{described}>\
         {hint_html}</div>",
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
    let pfx_status = if app.credential_draft.pfx_file_name.is_empty() {
        "Nenhum arquivo selecionado.".to_string()
    } else {
        format!(
            "Arquivo lido localmente: {}. O conteúdo não é exibido.",
            app.credential_draft.pfx_file_name
        )
    };
    let portal_field = format!(
        "<div class=\"field\"><label for=\"credential-portal\">Portal/fonte</label>\
         <select id=\"credential-portal\" data-change=\"credential-portal\">{options}</select>\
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
    format!(
        "<form class=\"card credential-form\" data-form=\"credential\" novalidate>\
         <h2>Cadastrar credencial judicial</h2>\
         <p class=\"muted\">Somente dados sintéticos nesta demonstração. Use um PFX de teste e um \
         segredo TOTP de teste; nunca informe certificado, senha ou QR reais.</p>\
         {preview}\
         <div class=\"form-grid\">\
         {label}{portal}{holder}{oab}{uf}\
         <div class=\"field\"><label for=\"credential-pfx-file\">Certificado A1/PFX (arquivo)</label>\
         <input id=\"credential-pfx-file\" name=\"pfx-file\" type=\"file\" accept=\".pfx,.p12\" \
         data-file=\"credential-pfx\"><p id=\"credential-pfx-status\" class=\"field-hint\" role=\"status\">{pfx_status}</p></div>\
         <div class=\"field\"><label for=\"credential-pfx\">ou cole o PFX em base64</label>\
         <textarea id=\"credential-pfx\" name=\"pfx\" rows=\"3\" data-input=\"credential-pfx\" \
         autocomplete=\"off\" spellcheck=\"false\" \
         aria-describedby=\"credential-pfx-hint\"></textarea>\
         <p class=\"field-hint\" id=\"credential-pfx-hint\">O valor é lido no envio e limpo da tela; \
         nunca é exibido de volta.</p></div>\
         <div class=\"field\"><label for=\"credential-password\">Senha do certificado</label>\
         <input id=\"credential-password\" name=\"password\" type=\"password\" \
         data-input=\"credential-password\" value=\"\" autocomplete=\"new-password\">\
         <p class=\"field-hint\">Enviada apenas no corpo da requisição; nunca é registrada.</p></div>\
         <div class=\"field\"><label for=\"credential-totp\">Segredo TOTP ou URI otpauth (cole o conteúdo do QR)</label>\
         <textarea id=\"credential-totp\" name=\"totp\" rows=\"3\" data-input=\"credential-totp\" \
         autocomplete=\"off\" spellcheck=\"false\" aria-describedby=\"credential-totp-hint\"></textarea>\
         <p class=\"field-hint\" id=\"credential-totp-hint\">Ex.: otpauth://totp/TJRS?secret=... ou o \
         segredo base32. O valor não é reexibido.</p></div>\
         </div>\
         <div class=\"banner is-warning\" role=\"note\"><span><strong>Aviso de segurança.</strong> \
         Certificado, senha e segredo TOTP são enviados por HTTPS ao backend, que é a autoridade do \
         cofre. Esta interface não os grava no navegador nem em log. Campos são limpos após o envio.</span></div>\
         <div class=\"button-row\"><button type=\"submit\" class=\"button button-primary\" \
         data-action=\"credential-submit\">{icon} Cadastrar no cofre</button>\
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
        ),
        portal = portal_field,
        holder = credential_field(
            "credential-holder-name",
            "Titular (opcional)",
            "text",
            &app.credential_draft.holder_name,
            "off",
            Some("Nome da pessoa titular do certificado."),
        ),
        oab = credential_field(
            "credential-oab",
            "OAB (número)",
            "text",
            &app.credential_draft.oab,
            "off",
            None,
        ),
        uf = credential_field(
            "credential-oab-uf",
            "UF da OAB",
            "text",
            &app.credential_draft.oab_uf,
            "off",
            Some("Ex.: RS."),
        ),
        pfx_status = escape_html(&pfx_status),
        icon = icon("shield"),
        busy = if app.credential_busy {
            "<span class=\"muted\" role=\"status\" aria-busy=\"true\">Enviando ao cofre…</span>"
        } else {
            ""
        },
    )
}

fn credential_feedback(app: &App) -> String {
    let mut html = String::new();
    if let Some(error) = &app.credential_error {
        html.push_str(&format!(
            "<p class=\"banner is-error\" role=\"alert\">{}</p>",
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
         <div class=\"button-row\"><button type=\"button\" id=\"credentials-refresh\" \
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
            format!(
                "<section class=\"diagnose-result\" role=\"status\" \
                 aria-labelledby=\"diagnose-result-title\">\
                 <h3 id=\"diagnose-result-title\">Resultado do diagnóstico</h3>\
                 <div class=\"record-badges\">{ok_badge}{ro_badge}\
                 <span class=\"badge is-neutral\">status: {status}</span></div>\
                 <dl><dt>Resumo</dt><dd>{summary}</dd>{checked}{items}{cred_summary}</dl>\
                 {diagnostics_html}</section>",
                status = escape_html(&result.status),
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
    format!(
        "<section class=\"card diagnose-panel\" aria-labelledby=\"diagnose-title\">\
         <h2 id=\"diagnose-title\">Diagnóstico somente leitura dos coletores</h2>\
         <p class=\"muted\">Testa conectividade e leitura via \
         <code>POST /api/judicial/collectors/diagnose</code> com <code>X-CSRF-Token</code>. \
         <code>accessKey</code> e <code>totpCode</code> ficam somente em memória e nunca são \
         gravados no navegador.</p>{preview}\
         <form class=\"diagnose-form\" data-form=\"collector-diagnose\" novalidate>\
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
           <label class=\"field-check\"><input type=\"checkbox\" id=\"diagnose-dry-run\" \
             name=\"dry-run\" data-input=\"diagnose-dry-run\"{dry_checked}> Executar em modo \
             simulação (<code>dryRun: true</code>)</label>\
         </div>\
         <div class=\"button-row\"><button type=\"submit\" id=\"diagnose-submit\" \
         class=\"button button-secondary\" data-action=\"diagnose-submit\"{disabled}>\
         Executar diagnóstico</button></div></form>{result}</section>",
        preview = if is_preview {
            "<p class=\"banner is-warning\" role=\"status\">Pré-visualização sem sessão: entre como \
             administrador para executar o diagnóstico no servidor.</p>"
        } else {
            ""
        },
        oab = escape_html(&draft.oab_number),
        uf = escape_html(&draft.oab_uf),
        cnj = escape_html(&draft.cnj),
        dry_checked = if draft.dry_run { " checked" } else { "" },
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
    html.push_str(&credential_feedback(app));
    html.push_str(&credential_form(app));
    html.push_str(&credential_list(app));
    html.push_str(&collector_diagnose_panel(app));
    html.push_str(
        "<section class=\"card\"><h2>Contrato de API usado</h2>\
         <ul class=\"plain-list\">\
         <li><code>GET /api/judicial/credentials</code> → metadados sem segredos \
         (<code>{id,label,portal,oab|oabNumber,oabUf,holderName?,hasPfx|hasCertificate,hasTotp,createdAt,updatedAt}</code>).</li>\
         <li><code>POST /api/judicial/credentials</code> → JSON com \
         <code>label, portal, oab, oabUf, holderName?, pfxBase64, pfxFileName, password, totpSecret|otpauthUri</code>.</li>\
         <li><code>POST /api/judicial/credentials/{id}/totp/verify</code> → testa código TOTP de 6 dígitos.</li>\
         <li><code>DELETE /api/judicial/credentials/{id}</code> → remove a credencial.</li>\
         <li><code>POST /api/judicial/collectors/diagnose</code> → diagnóstico somente leitura \
         (<code>portal, credentialId?, oabNumber?, oabUf?, cnj?, accessKey?, totpCode?, dryRun</code>).</li>\
         <li>Toda mutação/diagnóstico exige <code>X-CSRF-Token</code> da sessão; 401/403/404/409/422/423/429 são \
         exibidos como falha, nunca como sucesso. Se o servidor ainda não tiver as rotas (404), \
         a tela informa que o módulo ainda não está habilitado neste servidor.</li>\
         </ul></section>",
    );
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

/// Renderiza o documento completo da aplicação (shell + tela ativa).
pub fn render_app(app: &App) -> String {
    let scrim = if app.sidebar_open {
        "<button type=\"button\" class=\"sidebar-scrim\" data-action=\"menu\" \
         aria-label=\"Fechar navegação\"></button>"
    } else {
        ""
    };
    let main_inert = if app.sidebar_open { " inert" } else { "" };
    format!(
        "<div class=\"atrium-app theme-{theme}\" data-theme=\"{theme_str}\" data-density=\"{density}\">\
        <a class=\"skip-link\" href=\"#appMain\">Pular para o conteúdo principal</a>\
        <div class=\"app-shell\">{sidebar}{scrim}\
        <div class=\"shell-main\"{main_inert}>{topbar}{banners}\
        <main id=\"appMain\" class=\"app-main\" tabindex=\"-1\">{content}</main>\
        </div></div>{mobile_nav}<div id=\"announcer\" class=\"sr-only\" \
        aria-live=\"polite\" role=\"status\"></div></div>",
        theme = app.theme.as_str(),
        theme_str = app.theme.as_str(),
        density = if app.density_basic { "basic" } else { "pro" },
        sidebar = sidebar(app),
        scrim = scrim,
        main_inert = main_inert,
        topbar = topbar(app),
        banners = banners(app),
        content = screen_content(app),
        mobile_nav = mobile_nav(app),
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
            (Screen::Integracoes, "API do ATRIUM"),
            (Screen::Acesso, "data-form=\"auth\""),
            (Screen::Credenciais, "data-form=\"credential\""),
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
        assert!(html.contains("409"));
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
        assert!(html.contains("429"));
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
        assert!(html.contains("API do ATRIUM"));
        assert!(html.contains("/api/health"));
        assert!(html.contains("Verificar API novamente"));
        app.begin_api_check();
        assert!(render_app(&app).contains("Verificando /api/health"));
        app.api_health_recorded(true);
        app.api_health_details(Some("READY".to_string()), Some("ok".to_string()));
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
        assert!(html.contains("Backend conectado e autenticado"));
        assert!(html.contains("stateStatus=READY"));
        assert!(html.contains("revisão 9"));
        assert!(html.contains("2 processo(s)"));
        assert!(html.contains("storeStatus=READY"));
        assert!(html.contains("dados sintéticos de demonstração"));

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
        assert!(html.contains("id=\"setup-manual-secret\""));
        assert!(html.contains("JBSWY3DPEHPK3PXP"));
        assert!(html.contains("otpauth://totp/ATRIUM:ana"));
        assert!(html.contains("src=\"data:image/png;base64,QUJD\""));
        assert!(html.contains("2023-11-14T22:13:20Z"));
        assert!(html.contains("auth-setup-code"));
        assert!(html.contains("auth-skip-mfa"));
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
        app.navigate(Screen::Credenciais);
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
        app.navigate(Screen::Credenciais);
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
}
