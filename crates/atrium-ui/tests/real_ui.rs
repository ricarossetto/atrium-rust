//! Testes de integração da etapa "UI real": coleções de `/api/state`,
//! sessão/CSRF, credenciais judiciais e fallback honesto de demonstração.
//!
//! Sem DOM: exercitam o store e a renderização pura no host, com JSON
//! sintético no formato do schema 12.

use atrium_ui::api::{
    parse_auth_status, parse_credentials, parse_state, ApiError, AuthUser, CredentialMetadata,
    LoadedState,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{
    AdminGate, App, AuthMode, CredentialsState, DataSource, LoadState, Screen, Theme,
};

const RICH_STATE: &str = r#"{
    "revision": "rev-ui-real-1",
    "schemaVersion": 12,
    "state": {
        "schemaVersion": 12,
        "dataVersion": 12,
        "processes": [
            {
                "id": "p-real-1",
                "number": "0001234-56.2026.8.21.0001",
                "client": "Cliente Real Sintético",
                "court": "TJRS",
                "area": "Cível",
                "opposingParty": "Parte Real Sintética",
                "lastMovement": "Despacho sintético",
                "movements": [{"date": "2026-06-12", "description": "Juntada sintética"}]
            },
            {
                "id": "p-real-2",
                "number": "20055555520268218000",
                "client": "Nome Sob Sigilo",
                "court": "TJRS",
                "secrecy": true
            }
        ],
        "intimations": [
            {
                "id": "i-real-1",
                "title": "Intimação real sintética",
                "process": "00012345620268210001",
                "client": "Cliente Real Sintético",
                "type": "djen",
                "disponibilizadoEm": "2026-06-16T08:00:00.000Z",
                "treatmentStatus": "untreated",
                "unread": true,
                "scope": "private",
                "privateOwnerUserId": "outra.pessoa.teste",
                "restricted": true,
                "deadline": "2026-07-01"
            }
        ],
        "tasks": [
            {"id": "t-real-1", "title": "Tarefa real sintética", "status": "pendente", "priority": "alta", "deadline": "2026-06-20"}
        ],
        "agenda": [
            {"id": "a-real-1", "title": "Audiência real sintética", "date": "2026-06-18T14:00:00.000Z", "status": "agendado"}
        ],
        "contacts": [
            {"id": "c-real-1", "name": "Contato Real Sintético", "email": "contato@example.test", "type": "cliente"}
        ],
        "calculations": [
            {"id": "calc-real-1", "tipo": "civel", "titulo": "Cálculo real sintético", "status": "rascunho", "createdAt": "2026-06-10T10:00:00.000Z"}
        ],
        "sources": [
            {"id": "src-real-1", "name": "DJEN Sintético", "method": "API pública", "status": "ok", "detail": "Somente leitura"}
        ]
    }
}"#;

fn real_app() -> App {
    let loaded = parse_state(RICH_STATE).expect("estado rico sintético");
    let mut app = App::default();
    app.api_loaded_state(loaded);
    app
}

#[test]
fn estado_real_alimenta_as_oito_telas_e_nao_esconde_item_devolvido_pelo_backend() {
    let mut app = real_app();
    assert_eq!(app.source, DataSource::Api);
    assert_eq!(app.load, LoadState::ApiReady);
    // A UI não replica ACL: exibe o que o backend devolveu. O atrium-server de
    // referência ainda não projeta o estado por principal (lacuna documentada).
    assert_eq!(app.visible_publications().len(), 1);
    assert_eq!(app.visible_publications()[0].id, "i-real-1");
    // Processo em segredo continua com número visível e nome mascarado.
    let secret = app
        .data
        .processes
        .iter()
        .find(|item| item.id == "p-real-2")
        .expect("processo sob sigilo");
    assert_eq!(secret.display_client(), "Segredo de justiça");
    assert_eq!(secret.display_number(), "2005555-55.2026.8.21.8000");

    for screen in Screen::all().into_iter().chain(Screen::extras()) {
        for theme in [Theme::Light, Theme::Dark] {
            app.navigate(screen);
            app.theme = theme;
            let html = render_app(&app);
            assert_eq!(html.matches("<h1").count(), 1, "um h1 em {screen:?}");
            assert!(
                !html.contains("<script>"),
                "sem script inline em {screen:?}"
            );
            assert!(!html.contains("undefined"), "sem undefined em {screen:?}");
            assert!(!html.contains("NaN"), "sem NaN em {screen:?}");
            assert!(html.contains("data-theme=\""), "tema em {screen:?}");
        }
    }

    app.navigate(Screen::Processos);
    let html = render_app(&app);
    assert!(html.contains("Cliente Real Sintético"));
    assert!(!html.contains("Intimação de demonstração"));
    app.navigate(Screen::Publicacoes);
    let html = render_app(&app);
    assert!(html.contains("Intimação real sintética"));
    assert!(html.contains("Prazo declarado"));
    app.navigate(Screen::Calculos);
    let html = render_app(&app);
    assert!(html.contains("Cálculos salvos no backend"));
    assert!(html.contains("Cálculo real sintético"));
}

#[test]
fn acesso_mapeia_status_setup_sessao_e_csrf_sem_vazar_segredo() {
    let mut app = App::default();
    let status =
        parse_auth_status(r#"{"configured":false,"authenticated":false,"mfaRequired":false}"#)
            .expect("status");
    app.apply_auth_status(status);
    assert_eq!(app.auth_mode, AuthMode::Setup);

    app.auth_form.password = "senha-sintetica-nao-vazar".to_string();
    let html = render_app(&app);
    assert!(!html.contains("senha-sintetica-nao-vazar"));

    app.auth_signed_in(
        AuthUser {
            id: "u-1".to_string(),
            username: "admin.teste".to_string(),
            display_name: "Admin Teste".to_string(),
            email: "admin@example.test".to_string(),
            role: "master_admin".to_string(),
            ..AuthUser::default()
        },
        Some("csrf-sintetico-nao-vazar".to_string()),
    );
    assert!(app.is_admin());
    assert_eq!(app.csrf_token.as_deref(), Some("csrf-sintetico-nao-vazar"));
    app.navigate(Screen::Acesso);
    let html = render_app(&app);
    assert!(html.contains("Sessão ativa"));
    assert!(html.contains("Admin Teste"));
    assert!(!html.contains("csrf-sintetico-nao-vazar"));
    assert!(!html.contains("senha-sintetica-nao-vazar"));

    app.auth_signed_out(Some("Sessão encerrada.".to_string()));
    assert!(!app.is_authenticated());
    assert!(app.csrf_token.is_none());
    assert_eq!(app.admin_gate(), AdminGate::DemoPreview);
}

#[test]
fn credenciais_respeitam_papel_e_mapeiam_404_sem_sucesso_ficticio() {
    let mut app = App::default();
    app.navigate(Screen::Credenciais);
    let html = render_app(&app);
    assert!(html.contains("Pré-visualização"));
    assert!(html.contains("data-form=\"credential\""));
    assert!(html.contains("type=\"password\""));
    assert!(html.contains("Certificado A1/PFX"));

    app.auth_signed_in(
        AuthUser {
            username: "comum".to_string(),
            role: "associate".to_string(),
            ..AuthUser::default()
        },
        None,
    );
    let html = render_app(&app);
    assert!(html.contains("Acesso restrito a administradores"));
    assert!(!html.contains("data-form=\"credential\""));

    app.auth_signed_in(
        AuthUser {
            username: "admin".to_string(),
            role: "admin".to_string(),
            ..AuthUser::default()
        },
        Some("csrf".to_string()),
    );
    app.credentials_loaded(vec![CredentialMetadata {
        id: "cred-1".to_string(),
        label: "TJRS".to_string(),
        portal: "tjrs".to_string(),
        oab: "123456".to_string(),
        oab_uf: "RS".to_string(),
        has_pfx: true,
        has_totp: true,
        ..CredentialMetadata::default()
    }]);
    let html = render_app(&app);
    assert!(html.contains("TJRS · TJRS"));
    assert!(html.contains("A1 + TOTP"));

    app.credentials_failed(&ApiError::NotFound("Rota não encontrada.".to_string()));
    assert!(matches!(app.credentials, CredentialsState::Unavailable(_)));
    let html = render_app(&app);
    assert!(html.contains("Disponível quando o servidor integrar o cofre"));
    assert!(html.contains("Cofre não disponível neste servidor"));

    app.credentials_failed(&ApiError::Throttled {
        retry_after: Some("30".to_string()),
        detail: "limite".to_string(),
    });
    assert!(render_app(&app).contains("429"));
}

#[test]
fn falhas_401_403_404_409_429_viram_estado_duravel_com_fallback_identificado() {
    let cases = [
        (ApiError::Unauthorized { detail: None }, "401"),
        (ApiError::Forbidden { detail: None }, "403"),
        (ApiError::NotFound("rota".to_string()), "404"),
        (ApiError::Conflict("revisão 1 x 2".to_string()), "409"),
        (
            ApiError::Throttled {
                retry_after: Some("15".to_string()),
                detail: "muitas tentativas".to_string(),
            },
            "429",
        ),
    ];
    for (error, marker) in cases {
        let mut app = App::default();
        app.state_load_failed(&error);
        assert_eq!(app.source, DataSource::Demo, "fallback em {marker}");
        assert!(app.load.is_failure(), "falha durável em {marker}");
        let html = render_app(&app);
        assert!(html.contains("Modo demonstração"), "demo em {marker}");
        assert!(html.contains(marker), "status em {marker}");
        assert!(
            html.contains("dados sintéticos") || html.contains("demonstração"),
            "fallback identificado em {marker}"
        );
    }
}

#[test]
fn detalhe_do_backend_aparece_em_401_e_403() {
    let mut app = App::default();
    app.state_load_failed(&ApiError::Unauthorized {
        detail: Some("Usuário ou senha inválido.".to_string()),
    });
    let html = render_app(&app);
    assert!(html.contains("Usuário ou senha inválido."));
    assert!(html.contains("401"));

    let mut app = App::default();
    app.state_load_failed(&ApiError::Forbidden {
        detail: Some("Validação de segurança da sessão ausente ou inválida.".to_string()),
    });
    let html = render_app(&app);
    assert!(html.contains("Validação de segurança da sessão ausente ou inválida."));
    assert!(html.contains("403"));
}

#[test]
fn instalacao_nova_nao_inventa_registros() {
    let mut app = App::default();
    app.api_loaded_state(LoadedState {
        summary: atrium_ui::api::parse_state_summary(
            r#"{"stateStatus":"NEW_INSTALL","state":null,"schemaVersion":12}"#,
        )
        .expect("NEW_INSTALL"),
        data: Default::default(),
        state_present: false,
    });
    assert_eq!(app.source, DataSource::Api);
    assert!(app.data.processes.is_empty());
    assert!(app.selected_process.is_none());
    let html = render_app(&app);
    assert!(!html.contains("Modo demonstração"));
    assert!(html.contains("instalação nova"));
}

#[test]
fn lista_de_credenciais_aceita_array_e_envelope_sem_segredos() {
    let items = parse_credentials(
        r#"{"ok":true,"credentials":[{"id":"c1","label":"TJRS","portal":"tjrs","hasPfx":true}]}"#,
    )
    .expect("envelope");
    assert_eq!(items.len(), 1);
    assert!(!format!("{items:?}").contains("password"));
    let empty = parse_credentials(r#"[]"#).expect("array vazio");
    assert!(empty.is_empty());
}

#[test]
fn css_e_sprite_cobrem_os_novos_componentes_e_alvos_mobile() {
    let styles = include_str!("../styles.css");
    assert_eq!(styles.matches('{').count(), styles.matches('}').count());
    for marker in [
        ".auth-form",
        ".auth-recovery",
        ".recovery-codes",
        ".session-chip",
        ".credential-form",
        ".credential-vault",
        ".credential-qr",
        ".saved-calc",
        ".plain-list",
        ".button-danger",
        ".secret-once",
    ] {
        assert!(styles.contains(marker), "CSS sem {marker}");
    }
    assert!(styles.contains("focus-visible"));
    assert!(styles.contains("prefers-reduced-motion"));
    assert!(styles.contains("min-height: 44px"));
    assert!(styles.contains(".topbar .session-chip"));

    let index = include_str!("../index.html");
    for name in ["login", "logout", "shield"] {
        assert!(
            index.contains(&format!("atrium-icon-{name}")),
            "sprite sem {name}"
        );
    }
}
