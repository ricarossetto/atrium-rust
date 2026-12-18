//! Renderização pura: `App` -> HTML (testável no host, sem DOM).
//!
//! A camada wasm apenas injeta esta string no documento e delega eventos
//! por `data-action`/`data-input`/`data-change`. Todo texto dinâmico passa
//! por `escape_html`. Ícones são SVG próprio (sprite em `index.html` e
//! `assets/icons.svg`), sem bibliotecas externas e sem emojis.

use crate::api::StateSummary;
use crate::model::{
    format_brl, format_date_br, month_name_pt, ContactRole, TaskStatus, Treatment, DEMO_OAB,
    DEMO_USER_NAME,
};
use crate::state::{App, DataSource, LoadState, PublicationFilter, Screen, TaskViewMode, Theme};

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
    }
}

fn screen_from_key(key: &str) -> Option<Screen> {
    Screen::all()
        .into_iter()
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
          {integrations}\
        </nav>\
        <div class=\"sidebar-user\">\
          <p><strong>{user}</strong></p><p>{oab}</p><p>teste@example.test</p>\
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
        user = escape_html(DEMO_USER_NAME),
        oab = escape_html(DEMO_OAB),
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
    format!(
        "<header class=\"topbar\">\
        <button type=\"button\" id=\"menuToggle\" class=\"icon-button topbar-menu\" \
          data-action=\"menu\" aria-label=\"{menu_label}\" \
          aria-expanded=\"{expanded}\" aria-controls=\"sidebar\">{menu}</button>\
        <p class=\"topbar-title\">{title}</p>\
        {density_chip}\
        <span class=\"topbar-spacer\"></span>\
        <span class=\"source-badge\" role=\"status\">{source}</span>\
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
            html.push_str(&format!(
                "<section class=\"banner is-info\" role=\"status\"><span><strong>Backend conectado e \
                 autenticado.</strong> <code>/api/health</code>, <code>/api/auth/status</code> e \
                 <code>/api/state</code> responderam ({summary}). As telas operacionais desta \
                 entrega continuam exibindo dados sintéticos de demonstração; nenhuma gravação \
                 é feita pela interface.</span></section>",
                summary = escape_html(&summary),
            ));
        }
        LoadState::Error(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Não foi possível \
                 carregar os dados do backend.</strong> {detail} Os dados atuais, se houver, \
                 não foram alterados.</span></section>",
                detail = escape_html(detail),
            ));
        }
        LoadState::Conflict(detail) => {
            html.push_str(&format!(
                "<section class=\"banner is-error\" role=\"alert\"><span><strong>Conflito de revisão \
                 (409).</strong> {detail} Nada foi sobrescrito. Recarregue os dados do \
                 backend antes de continuar; nenhuma confirmação foi presumida.</span></section>",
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
        Screen::Processos | Screen::Contatos | Screen::Calculos | Screen::Integracoes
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
        .map(|item| format_date_br(item.date))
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
            id = escape_html(pub_item.id),
            summary = escape_html(pub_item.summary),
            court = escape_html(pub_item.court),
            date = escape_html(format_date_br(pub_item.published_on).as_str()),
        ));
    }
    for task in app.data.tasks.iter().filter(|task| {
        task.fatal && task.status != TaskStatus::Done && task.status != TaskStatus::Archived
    }) {
        items.push_str(&format!(
            "<li><strong>Prazo fatal declarado:</strong> {title} \
             <span class=\"muted\">vence em {due} (data declarada, sem inferência)</span></li>",
            title = escape_html(task.title),
            due = escape_html(format_date_br(task.due_on).as_str()),
        ));
    }
    if items.is_empty() {
        html.push_str(&empty_state(
            "Nada pendente nesta demonstração",
            "Nenhuma publicação não tratada nem prazo fatal declarado nos dados sintéticos atuais.",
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
            "A busca não encontrou autos nos dados sintéticos. Limpe a busca para ver todos.",
        ));
        return html;
    }
    html.push_str("<div class=\"split-layout\"><div class=\"table-wrap\" role=\"region\" aria-label=\"Tabela de processos\" tabindex=\"0\">");
    html.push_str(
        "<table class=\"data-table\"><caption class=\"sr-only\">Processos de demonstração</caption>\
         <thead><tr><th scope=\"col\">Número</th><th scope=\"col\">Cliente</th><th scope=\"col\">Órgão</th>\
         <th scope=\"col\">Área</th><th scope=\"col\">Último movimento</th></tr></thead><tbody>",
    );
    for item in &filtered {
        let selected = app.selected_process == Some(item.id);
        html.push_str(&format!(
            "<tr{cls}><td><button type=\"button\" id=\"process-row-{id}\" class=\"table-link\" data-action=\"select-process\" \
             data-id=\"{id}\" aria-pressed=\"{pressed}\">{number}</button></td>\
             <td>{client}</td><td>{court}</td><td>{area}</td><td>{movement}</td></tr>",
            cls = if selected { " class=\"is-selected\"" } else { "" },
            id = escape_html(item.id),
            pressed = selected,
            number = escape_html(&item.display_number()),
            client = escape_html(item.display_client()),
            court = escape_html(item.court),
            area = escape_html(item.area),
            movement = escape_html(item.last_movement),
        ));
    }
    html.push_str("</tbody></table></div>");
    if let Some(selected) = app.selected_process_item() {
        let movements: String = selected
            .movements
            .iter()
            .map(|movement| format!("<li>{}</li>", escape_html(movement)))
            .collect();
        html.push_str(&format!(
            "<aside class=\"detail-panel\" aria-labelledby=\"process-detail-title\">\
            <h2 id=\"process-detail-title\" tabindex=\"-1\">Detalhe do processo</h2>\
            <dl><dt>Número</dt><dd class=\"tabular\">{number}</dd><dt>Cliente</dt><dd>{client}</dd>\
            <dt>Parte contrária</dt><dd>{opposing}</dd><dt>Órgão</dt><dd>{court}</dd>\
            <dt>Área</dt><dd>{area}</dd></dl>\
            {secret_note}\
            <h3>Movimentos declarados</h3><ul class=\"movement-list\">{movements}</ul></aside>",
            number = escape_html(&selected.display_number()),
            client = escape_html(selected.display_client()),
            opposing = if selected.secrecy {
                "Segredo de justiça".to_string()
            } else {
                escape_html(selected.opposing)
            },
            court = escape_html(selected.court),
            area = escape_html(selected.area),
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
            "Não há publicações visíveis com este filtro e busca nos dados sintéticos.",
        ));
        return html;
    }
    html.push_str("<div class=\"split-layout\"><div><ul class=\"record-list\">");
    for item in &filtered {
        let selected = app.selected_publication == Some(item.id);
        html.push_str(&format!(
            "<li><button type=\"button\" id=\"pub-record-{id}\" class=\"record-card{cls}\" data-action=\"select-publication\" \
             data-id=\"{id}\" aria-pressed=\"{pressed}\">\
             <span class=\"record-title\">{summary}</span>\
             <span class=\"record-meta\">{court} · {date} · {client}</span>\
             <span class=\"record-badges\">{read}{treatment}{privacy}</span></button></li>",
            cls = if selected { " is-selected" } else { "" },
            id = escape_html(item.id),
            pressed = selected,
            summary = escape_html(item.summary),
            court = escape_html(item.court),
            date = escape_html(format_date_br(item.published_on).as_str()),
            client = escape_html(item.display_client()),
            read = read_badge(item.read),
            treatment = treatment_badge(item.treatment),
            privacy = privacy_badges(item.particular, item.secrecy),
        ));
    }
    html.push_str("</ul></div>");
    if let Some(selected) = app.selected_publication_item() {
        let read_action = if selected.read {
            format!(
                "<button type=\"button\" id=\"pub-read-toggle\" class=\"button button-secondary\" data-action=\"pub-unread\" \
                 data-id=\"{id}\">Marcar como não lida</button>",
                id = escape_html(selected.id)
            )
        } else {
            format!(
                "<button type=\"button\" id=\"pub-read-toggle\" class=\"button button-secondary\" data-action=\"pub-read\" \
                 data-id=\"{id}\">Marcar como lida</button>",
                id = escape_html(selected.id)
            )
        };
        let treatment_button = |value: &str, label: &str, current: Treatment, tone: &str| {
            format!(
                "<button type=\"button\" id=\"pub-treatment-{value}\" class=\"button {tone}\" data-action=\"pub-treatment\" \
                 data-id=\"{id}\" data-value=\"{value}\" aria-pressed=\"{pressed}\">{label}</button>",
                tone = tone,
                id = escape_html(selected.id),
                value = value,
                pressed = selected.treatment == current,
                label = label,
            )
        };
        let privacy_note = if selected.particular {
            "<p class=\"muted\">Publicação particular: visível somente à pessoa dona; nunca vira \
             pendência para terceiros.</p>"
        } else if selected.secrecy {
            "<p class=\"muted\">Segredo de justiça: nomes de partes mascarados na exibição.</p>"
        } else {
            ""
        };
        html.push_str(&format!(
            "<aside class=\"detail-panel\" aria-labelledby=\"pub-detail-title\">\
            <h2 id=\"pub-detail-title\" tabindex=\"-1\">Detalhe da publicação</h2>\
            <p>{summary}</p>\
            <div class=\"record-badges\">{read}{treatment}{privacy}</div>\
            <dl><dt>Órgão</dt><dd>{court}</dd><dt>Processo</dt><dd class=\"tabular\">{process}</dd>\
            <dt>Cliente</dt><dd>{client}</dd><dt>Disponibilizada em</dt><dd>{date}</dd>\
            <dt>Leitura no ATRIUM</dt><dd>{read_label}</dd>\
            <dt>Tratamento</dt><dd>{treatment_label}</dd></dl>\
            {privacy_note}\
            <p class=\"muted\">A data é a declarada pela fonte; nenhum prazo é inferido do texto. \
            Tratar aqui não equivale a ciência judicial.</p>\
            <div class=\"button-row\">\
            {read_action}\
            {untreated}{in_review}{treated}{discarded}\
            </div></aside>",
            summary = escape_html(selected.summary),
            read = read_badge(selected.read),
            treatment = treatment_badge(selected.treatment),
            privacy = privacy_badges(selected.particular, selected.secrecy),
            court = escape_html(selected.court),
            process = escape_html(&selected.format_process()),
            client = escape_html(selected.display_client()),
            date = escape_html(format_date_br(selected.published_on).as_str()),
            read_label = if selected.read { "Lida" } else { "Não lida" },
            treatment_label = escape_html(selected.treatment.label()),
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

fn task_card(task: &crate::model::Task, mode: TaskViewMode) -> String {
    let fatal_badge = if task.fatal {
        "<p class=\"task-badges\"><span class=\"badge is-danger\">Prazo fatal declarado</span></p>"
    } else {
        ""
    };
    let move_buttons = if mode == TaskViewMode::Kanban {
        let mut buttons = String::new();
        for status in TaskStatus::all() {
            if status != task.status {
                buttons.push_str(&format!(
                    "<button type=\"button\" id=\"task-move-{id}-{value}\" \
                     class=\"button button-ghost button-small\" data-action=\"task-move\" \
                     data-id=\"{id}\" data-value=\"{value}\">Mover para {label}</button>",
                    id = escape_html(task.id),
                    value = task_status_value(status),
                    label = escape_html(status.label()),
                ));
            }
        }
        format!("<div class=\"button-row kanban-moves\">{buttons}</div>")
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
            "<label class=\"field-inline\">Situação \
             <select id=\"task-status-{id}\" data-change=\"task-status\" data-id=\"{id}\" \
             aria-label=\"Situação de {title}\">{options}</select></label>",
            id = escape_html(task.id),
            title = escape_html(task.title),
        )
    };
    format!(
        "<article class=\"task-card\"><h3>{title}</h3>\
         <p class=\"record-meta\">{client} · vence em {due} · prioridade {priority}</p>\
         {fatal}{moves}</article>",
        title = escape_html(task.title),
        client = escape_html(task.client),
        due = escape_html(format_date_br(task.due_on).as_str()),
        priority = escape_html(task.priority.label()),
        fatal = fatal_badge,
        moves = move_buttons,
    )
}

fn tasks(app: &App) -> String {
    let mut html = page_head(
        app,
        "Trabalho",
        "Tarefas",
        "Lista e Kanban sobre os mesmos dados. Mover por botões ou seleção é alternativa acessível ao arraste.",
    );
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
            "A busca não encontrou tarefas nos dados sintéticos atuais.",
        ));
        return html;
    }
    match app.task_mode {
        TaskViewMode::List => {
            html.push_str("<div class=\"task-list\">");
            for task in &filtered {
                html.push_str(&task_card(task, TaskViewMode::List));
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
                        html.push_str(&task_card(task, TaskViewMode::Kanban));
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
            "A busca não encontrou compromissos nos dados sintéticos atuais.",
        ));
        return html;
    }
    html.push_str("<ol class=\"agenda-list\">");
    for item in &filtered {
        let (day, month_year) = agenda_date_parts(item.date);
        html.push_str(&format!(
            "<li class=\"agenda-item\"><div class=\"agenda-date\" aria-hidden=\"true\"><strong>{day}</strong>\
             <span>{month_year}</span></div><div><h2>{title}</h2>\
             <p class=\"record-meta\">{time} · {kind} · {full_date}</p><p>{detail}</p></div></li>",
            day = escape_html(&day),
            month_year = escape_html(&month_year),
            title = escape_html(item.title),
            time = escape_html(item.time),
            kind = escape_html(item.kind),
            full_date = escape_html(format_date_br(item.date).as_str()),
            detail = escape_html(item.detail),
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
        "Papéis e busca sobre contatos sintéticos (.test).",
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
            "Ajuste o papel ou a busca. O acervo sintético não foi apagado.",
        ));
        return html;
    }
    html.push_str("<ul class=\"contact-grid\">");
    for item in &filtered {
        html.push_str(&format!(
            "<li class=\"contact-card\">{icon}<div><h2>{name}</h2>\
             <p><span class=\"badge is-info\">{role_label}</span></p>\
             <p><a href=\"mailto:{email}\">{email}</a></p>\
             <p><a href=\"tel:{phone_link}\">{phone}</a></p>\
             <p class=\"muted\">{note}</p></div></li>",
            icon = icon("contacts"),
            name = escape_html(item.name),
            role_label = escape_html(item.role.label()),
            email = escape_html(item.email),
            phone_link = escape_html(&item.phone.replace(' ', "")),
            phone = escape_html(item.phone),
            note = escape_html(item.note),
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

fn calculations(app: &App) -> String {
    let mut html = page_head(
        app,
        "Gestão",
        "Cálculos",
        "Formulário declaratório com memória de cálculo. Simulação demonstrativa, sem índices oficiais.",
    );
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
        "Fontes somente leitura. Nenhuma escrita, ciência ou peticionamento é feita pela interface.",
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
    };
    let health_label = health_status_label(app);
    let auth_label = match app.api.authenticated {
        Some(true) => "sessão autenticada",
        Some(false) => "sem sessão autenticada",
        None => "sessão não verificada",
    };
    let state_label = match &app.api.state {
        Some(summary) => state_summary_label(summary),
        None => "estado do backend não carregado nesta sessão".to_string(),
    };
    html.push_str(&format!(
        "<section class=\"card api-card\"><h2>API do ATRIUM</h2><p id=\"api-status\">{api_status}</p>\
         <dl class=\"api-facts\"><dt>Saúde (/api/health)</dt><dd>{health_label}</dd>\
         <dt>Sessão (/api/auth/status)</dt><dd>{auth_label}</dd>\
         <dt>Estado (/api/state)</dt><dd>{state_label}</dd></dl>\
         <p class=\"muted\">O backend é a autoridade para sessão, papel, CSRF e revisão. \
         Falhas são exibidas, nunca convertidas em sucesso; esta interface não grava dados.</p>\
         <div class=\"button-row\">\
         <button type=\"button\" id=\"refresh-api\" class=\"button button-secondary\" data-action=\"refresh-api\">\
         {icon} Verificar API novamente</button>\
         <button type=\"button\" id=\"simulate-conflict\" class=\"button button-ghost\" data-action=\"simulate-conflict\">\
         Pré-visualizar conflito 409 (demonstração)</button></div></section>",
        api_status = escape_html(&api_status),
        health_label = escape_html(&health_label),
        auth_label = escape_html(auth_label),
        state_label = escape_html(&state_label),
        icon = icon("refresh"),
    ));
    html.push_str("<div class=\"source-grid\">");
    for source in &app.data.sources {
        if source.id == "src-api" {
            continue;
        }
        let source_icon = match source.id {
            "src-djen" => "source-mailbox",
            "src-datajud" => "source-database",
            _ => "integrations",
        };
        html.push_str(&format!(
            "<article class=\"card source-card\">{icon}<h2>{name}</h2>\
             <p class=\"record-meta\">{kind}</p>\
             <p><span class=\"badge is-info\">{status}</span></p><p>{detail}</p></article>",
            icon = icon(source_icon),
            name = escape_html(source.name),
            kind = escape_html(source.kind),
            status = escape_html(source.status_label),
            detail = escape_html(source.detail),
        ));
    }
    html.push_str("</div>");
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
            assert!(html.contains("#appMain"), "main em {screen:?}");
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
        app.selected_process = Some("proc-3");
        let html = render_app(&app);
        assert!(html.contains("Segredo de justiça"));
        assert!(!html.contains("Nome Protegido"));

        let mut app = App::default();
        app.navigate(Screen::Publicacoes);
        app.selected_publication = Some("pub-5");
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
        let _ = crate::model::Priority::High;
    }
}
