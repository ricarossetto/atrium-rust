//! Testes de integração do escopo Basic no host (sem DOM).
//! Cobrem navegação nas 8 telas, renderização, filtros, privacidade,
//! estados de erro/409, cálculo e integridade dos assets do crate.

use atrium_ui::api::{parse_health, parse_state_summary, should_use_demo, ApiError};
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
    "login",
    "logout",
    "shield",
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
    assert_eq!(parse_screen_key("financeiro"), Some(Screen::Financeiro));
    assert_eq!(parse_screen_key("calculos"), Some(Screen::Calculos));
    assert_eq!(parse_screen_key("integracoes"), Some(Screen::Integracoes));
    assert_eq!(parse_screen_key("desconhecida"), None);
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
    assert_eq!(
        app.selected_process_item().map(|p| p.id.as_str()),
        Some("proc-1")
    );
    app.selected_process = None;
    assert!(render_app(&app).contains("1009876-54.2026.8.21.0502"));

    app.process_query = "0001234-56".to_string();
    assert_eq!(app.filtered_processes().len(), 1);

    app.process_query = "sem-resultado-xyz".to_string();
    assert!(render_app(&app).contains("Nenhum processo encontrado."));

    let mut app = App::default();
    app.navigate(Screen::Tarefas);
    app.set_task_mode(TaskViewMode::Kanban);
    app.task_query = "audiência".to_string();
    let html = render_app(&app);
    assert!(html.contains("Preparar audiência"));
    assert!(!html.contains("Arquivar correspondência"));
}

#[test]
fn busca_de_processos_respeita_segredo_de_justica() {
    let mut app = App::default();
    app.navigate(Screen::Processos);
    app.process_query = "Nome Protegido".to_string();
    assert!(app.filtered_processes().is_empty());
    let html = render_app(&app);
    assert!(html.contains("Nenhum processo encontrado."));
    assert!(!html.contains("2005555-55.2026.8.21.8000"));

    app.process_query = "nome".to_string();
    assert!(app.filtered_processes().is_empty());

    app.process_query = "Segredo de justiça".to_string();
    let found = app.filtered_processes();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "proc-3");
    let html = render_app(&app);
    assert!(html.contains("2005555-55.2026.8.21.8000"));
    assert!(html.contains("Segredo de justiça"));
    assert!(!html.contains("Nome Protegido"));

    app.process_query = "Família".to_string();
    assert_eq!(app.filtered_processes().len(), 1);
    app.process_query = "2005555".to_string();
    assert_eq!(app.filtered_processes().len(), 1);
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
    app.selected_publication = Some("pub-5".to_string());
    app.publication_filter = PublicationFilter::All;
    let html = render_app(&app);
    assert!(html.contains("Segredo de justiça"));
    assert!(html.contains("Decisão de demonstração sob segredo"));
    assert!(!html.contains("Nome Protegido"));
    assert!(!html.contains("pub-4"));
}

#[test]
fn dashboard_ignora_filtro_de_busca_da_agenda() {
    let app = App {
        agenda_query: "Reunião".to_string(),
        ..App::default()
    };
    assert_eq!(app.filtered_agenda().len(), 1);
    let html = render_app(&app);
    assert!(html.contains("Próximo compromisso"));
    assert!(html.contains("18/06/2026"));
    assert_eq!(
        app.next_agenda_item().map(|item| item.id.as_str()),
        Some("ag-1")
    );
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
    assert!(html.contains("Outra pessoa salvou antes de você."));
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
    assert!(html.contains("Entre na sua conta para acessar os dados"));
    assert!(html.contains("Modo demonstração"));
}

#[test]
fn falha_5xx_fica_duravel_e_nao_vira_sucesso() {
    let mut app = App::default();
    app.navigate(Screen::Integracoes);
    app.apply_api_error(&ApiError::Server(500, "falha interna".to_string()));
    let html = render_app(&app);
    assert!(html.contains("500"));
    assert!(
        !html.contains("falha interna"),
        "detalhe interno do servidor fica fora da tela"
    );
    assert!(html.contains("role=\"alert\""));
    assert!(html.contains("Modo demonstração"));
    assert!(matches!(app.load, LoadState::Error(_)));
}

#[test]
fn calculo_preserva_entrada_invalida_e_exibe_resultado() {
    let mut app = App::default();
    app.navigate(Screen::Calculos);
    app.calc_form.principal = "valor inválido".to_string();
    app.submit_current_calc_form();
    let html = render_app(&app);
    assert!(html.contains("role=\"alert\""));
    assert!(html.contains("value=\"valor inválido\""));
    assert!(!html.contains("class=\"total-row\""));

    app.submit_calculation("10.000,00", "12", "1,00", "2,00", "10,00");
    let html = render_app(&app);
    assert!(html.contains("Memória de cálculo"));
    assert!(html.contains("Valor principal"));
    assert!(html.contains("R$ 10.000,00"));
    assert!(html.contains("class=\"total-row\""));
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
    assert!(html.contains("Verificando conexão com o escritório"));
    assert!(html.contains("aria-busy=\"true\""));

    app.api_fallback_demo("fetch recusado em /api/health");
    let html = render_app(&app);
    assert!(!html.contains("/api/health"));
    assert!(html.contains("Modo demonstração"));
    assert!(html.contains("Sem conexão"));
    assert_eq!(app.source, atrium_ui::state::DataSource::Demo);

    let mut app = App::default();
    app.navigate(Screen::Integracoes);
    app.api_health_recorded(true);
    app.auth_signed_in(
        atrium_ui::api::AuthUser {
            username: "admin".to_string(),
            role: "admin".to_string(),
            ..atrium_ui::api::AuthUser::default()
        },
        Some("csrf-test".to_string()),
    );
    app.api_authenticated();
    let summary = parse_state_summary(
        r#"{"revision":"12","state":{"schemaVersion":12,"processes":[{},{}],"intimations":[{}],"tasks":[],"agenda":[{}],"contacts":[{}]}}"#,
    )
    .expect("resumo");
    assert_eq!(summary.schema_version, Some(12));
    app.api_state_loaded(summary);
    let html = render_app(&app);
    assert!(html.contains("Conectado"));
    assert!(!html.contains("revisão 12"));
    assert!(!html.contains("processo(s)"));
    assert!(html.contains("Modo demonstração"));

    app.apply_api_error(&ApiError::Forbidden { detail: None });
    assert!(matches!(app.load, LoadState::Error(_)));
    assert!(render_app(&app).contains("403"));
}

#[test]
fn api_exibe_state_status_e_store_status_honestos() {
    let new_install = parse_state_summary(
        r#"{"stateStatus":"NEW_INSTALL","state":null,"schemaVersion":12,"dataVersion":12}"#,
    )
    .expect("NEW_INSTALL");
    let mut app = App::default();
    app.navigate(Screen::Integracoes);
    app.api_health_recorded(true);
    app.api_health_details(Some("READY".to_string()), Some("ok".to_string()));
    app.auth_signed_in(
        atrium_ui::api::AuthUser {
            username: "admin".to_string(),
            role: "admin".to_string(),
            ..atrium_ui::api::AuthUser::default()
        },
        Some("csrf-test".to_string()),
    );
    app.api_state_loaded(new_install);
    let html = render_app(&app);
    assert!(html.contains("Conectado, instalação nova"));
    assert!(!html.contains("NEW_INSTALL"));
    assert!(!html.contains("storeStatus"));
    assert!(!html.contains("role=\"alert\""));

    let recovery = parse_state_summary(
        r#"{"stateStatus":"RECOVERY_REQUIRED","state":null,"recoveryDetails":{"message":"backup íntegro disponível"},"message":"Problema ao abrir os dados"}"#,
    )
    .expect("RECOVERY_REQUIRED");
    let mut app = App::default();
    app.navigate(Screen::Integracoes);
    app.api_health_recorded(false);
    app.api_health_details(
        Some("RECOVERY_REQUIRED".to_string()),
        Some("degraded".to_string()),
    );
    app.api_state_loaded(recovery);
    let html = render_app(&app);
    assert!(!html.contains("RECOVERY_REQUIRED"));
    assert!(html.contains("Problema ao abrir os dados"));
    assert!(!html.contains("storeIntegrity"));
    assert!(html.contains("role=\"alert\""));

    let future = parse_state_summary(
        r#"{"stateStatus":"FUTURE_SCHEMA_ERROR","state":null,"recoveryDetails":{"message":"schema futuro"}}"#,
    )
    .expect("FUTURE_SCHEMA_ERROR");
    assert!(future.is_unavailable_status());
    assert!(future
        .message
        .as_deref()
        .expect("msg")
        .contains("schema futuro"));
}

#[test]
fn instalacao_nova_no_health_e_sucesso_sem_banner_de_erro() {
    let health = parse_health(
        r#"{"ok":true,"service":"atrium-api","storeStatus":"NEW_INSTALL","storeIntegrity":"ok"}"#,
    )
    .expect("JSON válido");
    assert!(health.is_operational());
    assert!(health.is_new_install());
    assert!(health.degradation_detail().is_none());
    assert!(!should_use_demo(Some(&health)));

    let summary = parse_state_summary(
        r#"{"stateStatus":"NEW_INSTALL","state":null,"revision":null,"schemaVersion":12,"dataVersion":12}"#,
    )
    .expect("NEW_INSTALL válido");
    let mut app = App::default();
    app.navigate(Screen::Integracoes);
    app.api_health_recorded(health.is_operational());
    app.api_health_details(health.store_status.clone(), health.store_integrity.clone());
    app.auth_signed_in(
        atrium_ui::api::AuthUser {
            username: "admin".to_string(),
            role: "admin".to_string(),
            ..atrium_ui::api::AuthUser::default()
        },
        Some("csrf-test".to_string()),
    );
    app.api_authenticated();
    app.api_state_loaded(summary);
    assert_eq!(app.load, LoadState::ApiReady);
    assert!(app.api.connected());
    let html = render_app(&app);
    assert!(html.contains("Conectado, instalação nova"));
    for internal in [
        "NEW_INSTALL",
        "stateStatus",
        "storeStatus",
        "storeIntegrity",
        "ok=true",
    ] {
        assert!(
            !html.contains(internal),
            "detalhe interno na tela: {internal}"
        );
    }
    assert!(!html.contains("Não foi possível carregar os dados do escritório"));
    assert!(!html.contains("saúde degradada"));
    assert!(!html.contains("role=\"alert\""));

    // Continua sendo erro: ok=false, recuperação/versão incompatível e integridade ruim.
    for payload in [
        r#"{"ok":false,"storeStatus":"NEW_INSTALL","storeIntegrity":"ok"}"#,
        r#"{"ok":true,"storeStatus":"RECOVERY_REQUIRED","storeIntegrity":"ok"}"#,
        r#"{"ok":true,"storeStatus":"RECOVERY","storeIntegrity":"ok"}"#,
        r#"{"ok":true,"storeStatus":"FUTURE_SCHEMA_ERROR","storeIntegrity":"ok"}"#,
        r#"{"ok":true,"storeStatus":"NEW_INSTALL","storeIntegrity":"degraded"}"#,
    ] {
        let health = parse_health(payload).expect("JSON válido");
        assert!(
            !health.is_operational(),
            "payload deveria falhar: {payload}"
        );
        assert!(
            !health.is_new_install(),
            "payload não é instalação nova válida: {payload}"
        );
        assert!(health.degradation_detail().is_some());
        let mut app = App::default();
        app.navigate(Screen::Integracoes);
        app.api_health_recorded(false);
        app.api_health_details(health.store_status.clone(), health.store_integrity.clone());
        app.report_error(
            &health
                .degradation_detail()
                .expect("detalhe de falha de saúde"),
        );
        let html = render_app(&app);
        assert!(html.contains("Não foi possível carregar os dados do escritório"));
        assert!(html.contains("role=\"alert\""));
    }
}

#[test]
fn tema_densidade_e_dados_sinteticos_identificados() {
    let mut app = App::default();
    assert_eq!(app.theme, Theme::Light);
    assert!(app.density_basic);
    app.toggle_theme();
    let html = render_app(&app);
    assert!(html.contains("data-theme=\"dark\""));
    assert!(!html.contains("brand-density-chip"));
    assert!(html.contains("Advogada Teste"));
    assert!(html.contains("OAB/RS 000000"));
    assert!(!html.contains("teste@example.test"));
    assert!(html.contains("Dados sintéticos para avaliação local"));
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
    assert!(styles.contains(".icon-sprite"));
    let mobile_table = styles
        .find(".table-link {\n    display: inline-flex;")
        .is_some();
    assert!(mobile_table, "alvo de toque mobile de .table-link ausente");
}

#[test]
fn assets_do_crate_tem_sprite_completo_e_configuracao_wasm() {
    let index = include_str!("../index.html");
    let icons = include_str!("../assets/icons.svg");
    let styles = include_str!("../styles.css");
    let readme = include_str!("../README.md");
    let cargo = include_str!("../Cargo.toml");
    let build_script = include_str!("../build-wasm.sh");
    let wasm_source = include_str!("../src/wasm.rs");
    let notice = include_str!("../NOTICE.md");
    let ofl_inter = include_str!("../assets/fonts/OFL-Inter.txt");
    let ofl_playfair = include_str!("../assets/fonts/OFL-PlayfairDisplay.txt");
    let favicon_svg = include_str!("../assets/favicon.svg");
    let favicon_ico = include_bytes!("../assets/favicon.ico");

    assert!(index.contains("lang=\"pt-BR\""));
    assert!(index.contains("name=\"viewport\""));
    assert!(index.contains("data-trunk rel=\"rust\""));
    assert!(index.contains("id=\"app\""));
    assert!(!index.contains("https://fonts"));
    assert!(!index.contains("<script"));
    assert!(!index.contains("onclick="));
    assert!(!index.contains("style=\"position:absolute"));
    assert!(index.contains("rel=\"icon\" href=\"assets/favicon.svg\""));
    assert!(index.contains("href=\"assets/favicon.ico\""));
    assert!(index.contains("data-trunk rel=\"copy-file\" href=\"assets/favicon.ico\""));
    assert!(favicon_svg.contains("<svg"));
    assert!(!favicon_ico.is_empty());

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
    assert!(readme.contains("OFL-Inter.txt"));
    assert!(readme.contains("NOTICE.md"));
    assert!(cargo.contains("wasm-bindgen"));
    assert!(cargo.contains("crate-type = [\"cdylib\", \"rlib\"]"));
    assert!(cargo.contains("RequestCache"));
    assert!(cargo.contains("NodeList"));

    // Build alternativo sem script inline (CSP script-src 'self') e sem \n literal.
    assert!(build_script.contains("bootstrap.js"));
    assert!(build_script.contains("--version"));
    assert!(build_script.contains("locked_wasm_bindgen_version"));
    assert!(build_script.contains("favicon.ico"));
    assert!(build_script.contains("/data-trunk rel=\"copy-file\"/d"));
    assert!(!build_script.contains("<script type=\"module\">import init"));
    assert!(!build_script.contains("</script>\\n"));
    assert!(!build_script.contains("import init from \"./atrium_ui.js\"; init();</script>"));

    assert!(notice.contains("SIL Open Font License"));
    assert!(notice.contains("atrium-ui-icons.svg"));
    assert!(ofl_inter.contains("SIL OPEN FONT LICENSE Version 1.1"));
    assert!(ofl_inter.contains("Copyright 2020 The Inter Project Authors"));
    assert!(ofl_playfair.contains("SIL OPEN FONT LICENSE Version 1.1"));
    assert!(ofl_playfair.contains("Copyright 2017 The Playfair Display Project Authors"));
    assert!(ofl_playfair.contains("Reserved Font Name \"Playfair Display\""));

    // wasm: saúde honesta (storeStatus), cache no-store, trap de foco e sem unwrap.
    assert!(wasm_source.contains("health.degradation_detail()"));
    assert!(wasm_source.contains("RequestCache::NoStore"));
    assert!(wasm_source.contains("trap_sidebar_focus"));
    assert!(wasm_source.contains("AUTH_SETUP_VERIFY_PATH"));
    assert!(wasm_source.contains("AUTH_TRUSTED_DEVICE_REVOKE_PATH"));
    assert!(wasm_source.contains("JUDICIAL_COLLECTORS_DIAGNOSE_PATH"));
    assert!(wasm_source.contains("credential_totp_verify_path"));
    assert!(wasm_source.contains("If-Match"));
    assert!(wasm_source.contains("run_save_state"));
    assert!(wasm_source.contains("parse_setup_response"));
    assert!(wasm_source.contains("bootstrap_token"));
    assert!(wasm_source.contains("skip_mfa"));
    assert!(wasm_source.contains("auth-setup-code"));
    assert!(wasm_source.contains("auth-bootstrap-token"));
    assert!(wasm_source.contains("setup-preview"));
    assert!(readme.contains("/api/auth/setup/verify"));
    assert!(readme.contains("/api/auth/trusted-device/revoke"));
    assert!(readme.contains("/api/judicial/collectors/diagnose"));
    assert!(readme.contains("If-Match"));
    assert!(readme.contains("bootstrapToken"));
    assert!(readme.contains("SETUP_BOOTSTRAP_TOKEN"));
    assert!(readme.contains("ATRIUM_BOOT_TOKEN"));
    assert!(!wasm_source.contains(".unwrap()"));
    assert!(!wasm_source.contains(".expect("));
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
            Screen::Financeiro => "financeiro",
            Screen::Calculos => "calculos",
            Screen::Integracoes => "integracoes",
            Screen::Acesso => "acesso",
            Screen::Credenciais => "credenciais",
        }
    }
}
