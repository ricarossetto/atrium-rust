//! Testes de integração do escopo Basic no host (sem DOM).
//! Cobrem navegação nas 8 telas, renderização, filtros, privacidade,
//! estados de erro/409, cálculo e integridade dos assets do crate.

use atrium_ui::api::{parse_state_summary, ApiError};
use atrium_ui::model::{format_brl, DemoData, Treatment, DEMO_USER};
use atrium_ui::render::{
    parse_contact_role, parse_publication_filter, parse_screen_key, parse_task_mode,
    parse_task_status, parse_treatment, render_app,
};
use atrium_ui::state::{App, LoadState, PublicationFilter, Screen, TaskViewMode, Theme};

const ICONES_USADOS: &[&str] = &[
    "emblem",
    "dashboard",
    "processes",
    "publications",
    "tasks",
    "agenda",
    "contacts",
    "calculations",
    "integrations",
    "menu",
    "theme-light",
    "theme-dark",
    "close",
    "info",
    "eye",
    "eye-off",
    "lock",
    "more",
    "list",
    "kanban",
    "refresh",
    "status-untreated",
    "status-in-review",
    "status-treated",
    "status-discarded",
    "source-mailbox",
    "source-database",
];

#[test]
fn navega_por_todas_as_telas_e_renderiza_um_h1_cada() {
    let mut app = App::default();
    for screen in Screen::all() {
        app.navigate(screen);
        assert_eq!(app.screen, screen);
        let html = render_app(&app);
        assert_eq!(
            html.matches("<h1").count(),
            1,
            "deve haver exatamente um h1 em {:?}",
            screen
        );
        assert!(
            html.contains("id=\"page-title\""),
            "título focável em {screen:?}"
        );
        assert!(html.contains(screen.label()), "label da tela em {screen:?}");
        assert!(
            html.contains(&format!("data-screen=\"{}\"", screen.key_for_test())),
            "nav ativa em {screen:?}"
        );
        assert!(html.contains("skip-link"), "atalho de pulo em {screen:?}");
        assert!(html.contains("id=\"appMain\""), "main em {screen:?}");
    }
}

#[test]
fn rotas_e_chaves_correspondem_ao_senda() {
    assert_eq!(parse_screen_key("dashboard"), Some(Screen::Dashboard));
    assert_eq!(parse_screen_key("processos"), Some(Screen::Processos));
    assert_eq!(parse_screen_key("publicacoes"), Some(Screen::Publicacoes));
    assert_eq!(parse_screen_key("tarefas"), Some(Screen::Tarefas));
    assert_eq!(parse_screen_key("agenda"), Some(Screen::Agenda));
    assert_eq!(parse_screen_key("contatos"), Some(Screen::Contatos));
    assert_eq!(parse_screen_key("calculos"), Some(Screen::Calculos));
    assert_eq!(parse_screen_key("integracoes"), Some(Screen::Integracoes));
    assert_eq!(parse_screen_key("desconhecida"), None);
    assert_eq!(Screen::Publicacoes.path(), "/trabalho/publicacoes");
    assert_eq!(Screen::Dashboard.path(), "/visao-geral");
    assert_eq!(
        parse_publication_filter("in-review"),
        Some(PublicationFilter::InReview)
    );
    assert_eq!(parse_treatment("discarded"), Some(Treatment::Discarded));
    assert_eq!(
        parse_task_status("archived"),
        Some(atrium_ui::model::TaskStatus::Archived)
    );
    assert_eq!(parse_task_mode("kanban"), Some(TaskViewMode::Kanban));
    assert_eq!(
        parse_contact_role("correspondente")
            .flatten()
            .map(|r| r.label()),
        Some("Correspondente")
    );
}

#[test]
fn filtros_busca_e_mudanca_de_modo_funcionam() {
    let mut app = App::default();
    app.navigate(Screen::Processos);
    app.process_query = "trabalhista".to_string();
    assert_eq!(app.filtered_processes().len(), 1);
    assert_eq!(app.selected_process_item().map(|p| p.id), Some("proc-1"));
    app.selected_process = None;
    assert!(render_app(&app).contains("1009876-54.2026.8.21.0502"));

    app.process_query = "0001234-56".to_string();
    assert_eq!(app.filtered_processes().len(), 1);

    app.process_query = "sem-resultado-xyz".to_string();
    assert!(render_app(&app).contains("Nenhum processo neste filtro"));

    let mut app = App::default();
    app.navigate(Screen::Tarefas);
    app.set_task_mode(TaskViewMode::Kanban);
    app.task_query = "audiência".to_string();
    let html = render_app(&app);
    assert!(html.contains("Preparar audiência"));
    assert!(!html.contains("Arquivar correspondência"));
}

#[test]
fn privacidade_publica_coerente_com_demonstracao() {
    let app = App::default();
    assert!(app
        .data
        .publications
        .iter()
        .any(|p| p.id == "pub-4" && p.particular));
    let visible = app.visible_publications();
    assert!(!visible.iter().any(|p| p.id == "pub-4"));
    assert!(visible
        .iter()
        .any(|p| p.id == "pub-3" && p.particular && p.owner == DEMO_USER));

    let mut app = App::default();
    app.navigate(Screen::Publicacoes);
    app.selected_publication = Some("pub-5");
    app.publication_filter = PublicationFilter::All;
    let html = render_app(&app);
    assert!(html.contains("Segredo de justiça"));
    assert!(html.contains("Decisão de demonstração sob segredo"));
    assert!(!html.contains("Nome Protegido"));
    assert!(!html.contains("pub-4"));
}

#[test]
fn leitura_tratamento_e_acoes_locais_nao_viram_sucesso_de_servidor() {
    let mut app = App::default();
    app.navigate(Screen::Publicacoes);
    app.mark_read("pub-1");
    assert!(app.notice.as_ref().expect("aviso").contains("demonstração"));
    app.set_treatment("pub-1", Treatment::InReview);
    assert!(app
        .notice
        .as_ref()
        .expect("aviso")
        .contains("Nenhuma gravação"));
    let item = app
        .data
        .publications
        .iter()
        .find(|p| p.id == "pub-1")
        .expect("fixture");
    assert!(item.read);
    assert_eq!(item.treatment, Treatment::InReview);
    let html = render_app(&app);
    assert!(html.contains("Em revisão"));
    assert!(html.contains("Marcar como não lida"));
    assert!(html.contains("Dispensar aviso"));
}

#[test]
fn erro_e_409_ficam_visiveis_e_duram_entre_telas() {
    let mut app = App::default();
    app.report_conflict("revisão 7 recebida, servidor em 8");
    app.navigate(Screen::Integracoes);
    let html = render_app(&app);
    assert!(html.contains("Conflito de revisão (409)"));
    assert!(html.contains("revisão 7 recebida, servidor em 8"));
    assert!(html.contains("role=\"alert\""));
    assert!(matches!(app.load, LoadState::Conflict(_)));

    let mut app = App::default();
    app.report_error("HTTP 503");
    let html = render_app(&app);
    assert!(html.contains("HTTP 503"));
    assert!(html.contains("não foram alterados"));

    let mut app = App::default();
    app.api_unauthenticated("sessão ausente em /api/auth/status");
    let html = render_app(&app);
    assert!(html.contains("Sessão não autenticada"));
    assert!(html.contains("dados sintéticos de demonstração"));
}

#[test]
fn calculo_preserva_entrada_invalida_e_exibe_resultado() {
    let mut app = App::default();
    app.navigate(Screen::Calculos);
    app.calc_form.principal = "valor inválido".to_string();
    app.submit_current_calc_form();
    let html = render_app(&app);
    assert!(html.contains("Verifique o formulário"));
    assert!(html.contains("value=\"valor inválido\""));
    assert!(!html.contains("Total simulado"));

    app.submit_calculation("10.000,00", "12", "1,00", "2,00", "10,00");
    let html = render_app(&app);
    assert!(html.contains("Memória de cálculo (resumo)"));
    assert!(html.contains("Valor principal"));
    assert!(html.contains("R$ 10.000,00"));
    assert!(html.contains("Total simulado"));
    let result = app
        .calc_result
        .as_ref()
        .expect("resultado")
        .as_ref()
        .expect("ok");
    assert!(result.total_cents > result.lines[0].cents);
    assert_eq!(
        format_brl(result.total_cents),
        format_brl(result.total_cents)
    );
}

#[test]
fn sondagem_api_percorre_estados_sem_fingir_dados_do_servidor() {
    let mut app = App::default();
    app.navigate(Screen::Integracoes);
    assert!(render_app(&app).contains("Modo demonstração"));
    app.begin_api_check();
    let html = render_app(&app);
    assert!(html.contains("Verificando /api/health"));
    assert!(html.contains("aria-busy=\"true\""));

    app.api_fallback_demo("fetch recusado em /api/health");
    let html = render_app(&app);
    assert!(html.contains("fetch recusado em /api/health"));
    assert!(html.contains("Modo demonstração"));
    assert_eq!(app.source, atrium_ui::state::DataSource::Demo);

    let mut app = App::default();
    app.api_health_recorded(true);
    app.api_authenticated();
    let summary = parse_state_summary(
        r#"{"revision":"12","state":{"schemaVersion":12,"processes":[{},{}],"intimations":[{}],"tasks":[],"agenda":[{}],"contacts":[{}]}}"#,
    )
    .expect("resumo");
    assert_eq!(summary.schema_version, Some(12));
    app.api_state_loaded(summary);
    let html = render_app(&app);
    assert!(html.contains("Backend conectado e autenticado"));
    assert!(html.contains("revisão 12"));
    assert!(html.contains("2 processo(s)"));
    assert!(
        html.contains("As telas operacionais desta entrega continuam exibindo dados sintéticos")
    );

    app.apply_api_error(&ApiError::Forbidden);
    assert!(matches!(app.load, LoadState::Error(_)));
    assert!(render_app(&app).contains("403"));
}

#[test]
fn tema_densidade_e_dados_sinteticos_identificados() {
    let mut app = App::default();
    assert_eq!(app.theme, Theme::Light);
    assert!(app.density_basic);
    app.toggle_theme();
    let html = render_app(&app);
    assert!(html.contains("data-theme=\"dark\""));
    assert!(html.contains("brand-density-chip"));
    assert!(html.contains("Advogada Teste"));
    assert!(html.contains("OAB/RS 000000"));
    assert!(html.contains("teste@example.test"));
    assert!(html.contains("Dados sintéticos de teste"));
    assert!(!html.contains("🔥"));
}

#[test]
fn texto_do_usuario_e_escapado_no_html() {
    let mut app = App::default();
    app.navigate(Screen::Processos);
    app.process_query = "\"><script>alert(1)</script>".to_string();
    let html = render_app(&app);
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    // O fixture sintético continua restrito a dados de teste.
    let data: &DemoData = &app.data;
    assert!(data
        .contacts
        .iter()
        .all(|contact| contact.email.ends_with(".test")));
}

#[test]
fn html_gerado_tem_ids_unicos_e_texto_valido() {
    for screen in Screen::all() {
        let mut app = App::default();
        app.navigate(screen);
        let html = render_app(&app);
        let mut ids = std::collections::BTreeSet::new();
        let mut rest = html.as_str();
        while let Some(pos) = rest.find(" id=\"") {
            let after = &rest[pos + 5..];
            let Some(end) = after.find('"') else { break };
            let id = &after[..end];
            assert!(
                ids.insert(id.to_string()),
                "id duplicado em {screen:?}: {id}"
            );
            rest = &after[end + 1..];
        }
        assert!(!html.contains("undefined"), "valor undefined em {screen:?}");
        assert!(!html.contains("NaN"), "valor NaN em {screen:?}");
        assert!(
            !html.contains("<script>"),
            "script inline inesperado em {screen:?}"
        );
    }
}

#[test]
fn css_tem_tokens_dos_dois_temas_e_chaves_balanceadas() {
    let styles = include_str!("../styles.css");
    let opens = styles.matches('{').count();
    let closes = styles.matches('}').count();
    assert_eq!(opens, closes, "chaves CSS desbalanceadas");
    assert!(styles.contains("html[data-ui=\"v2\"][data-theme=\"light\"]"));
    assert!(styles.contains(".atrium-app[data-theme=\"light\"]"));
    assert!(styles.contains("--v2-color-danger-soft"));
}

#[test]
fn assets_do_crate_tem_sprite_completo_e_configuracao_wasm() {
    let index = include_str!("../index.html");
    let icons = include_str!("../assets/icons.svg");
    let styles = include_str!("../styles.css");
    let readme = include_str!("../README.md");
    let cargo = include_str!("../Cargo.toml");

    assert!(index.contains("lang=\"pt-BR\""));
    assert!(index.contains("name=\"viewport\""));
    assert!(index.contains("data-trunk rel=\"rust\""));
    assert!(index.contains("id=\"app\""));
    assert!(!index.contains("https://fonts"));
    assert!(!index.contains("<script src="));

    for name in ICONES_USADOS {
        let symbol = format!("id=\"atrium-icon-{name}\"");
        assert!(index.contains(&symbol), "index.html sem símbolo {name}");
        assert!(
            icons.contains(&symbol),
            "assets/icons.svg sem símbolo {name}"
        );
    }

    assert!(styles.contains("--v2-color-background"));
    assert!(styles.contains("--v2-color-foreground"));
    assert!(styles.contains("prefers-reduced-motion"));
    assert!(styles.contains("max-width: 860px"));
    assert!(styles.contains("focus-visible"));
    assert!(styles.contains("min-height: 44px"));

    assert!(readme.contains("cargo test -p atrium-ui"));
    assert!(readme.contains("cargo check -p atrium-ui --target wasm32-unknown-unknown"));
    assert!(readme.contains("trunk build --release"));
    assert!(cargo.contains("wasm-bindgen"));
    assert!(cargo.contains("crate-type = [\"cdylib\", \"rlib\"]"));
}

trait ScreenKeyTest {
    fn key_for_test(self) -> &'static str;
}

impl ScreenKeyTest for Screen {
    fn key_for_test(self) -> &'static str {
        match self {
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
}
