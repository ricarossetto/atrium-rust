//! Testes de integração da etapa "UI real": coleções de `/api/state`,
//! sessão/CSRF, credenciais judiciais e fallback honesto de demonstração.
//!
//! Sem DOM: exercitam o store e a renderização pura no host, com JSON
//! sintético no formato do schema 12.

use atrium_ui::api::{
    error_code, map_status_with_retry_after, parse_auth_session, parse_auth_status,
    parse_credentials, parse_setup_response, parse_state, ApiError, AuthUser, CredentialMetadata,
    LoadedState, SetupRequest, SetupResponse, SetupVerifyRequest,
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
    assert!(html.contains("Prazo"));
    app.navigate(Screen::Calculos);
    let html = render_app(&app);
    assert!(html.contains("Cálculos salvos"));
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
    assert!(html.contains("Sua conta"));
    assert!(html.contains("Admin Teste"));
    assert!(!html.contains("csrf-sintetico-nao-vazar"));
    assert!(!html.contains("senha-sintetica-nao-vazar"));

    app.auth_signed_out(Some("Sessão encerrada.".to_string()));
    assert!(!app.is_authenticated());
    assert!(app.csrf_token.is_none());
    assert_eq!(app.admin_gate(), AdminGate::DemoPreview);
}

#[test]
fn setup_em_duas_etapas_com_bootstrap_e_recovery_codes_uma_unica_vez() {
    let mut app = App::default();
    let status =
        parse_auth_status(r#"{"configured":false,"authenticated":false,"mfaRequired":false}"#)
            .expect("status não configurado");
    app.apply_auth_status(status);
    assert_eq!(app.auth_mode, AuthMode::Setup);

    // Corpo real da primeira etapa: bootstrapToken opcional e redigido.
    let setup_request = SetupRequest {
        username: "advogada.teste".to_string(),
        display_name: "Advogada Teste".to_string(),
        email: "advogada@example.test".to_string(),
        password: "Senha-Sintetica-2026!".to_string(),
        confirm_password: Some("Senha-Sintetica-2026!".to_string()),
        oab: Some("123456".to_string()),
        oab_uf: Some("RS".to_string()),
        enable_monitoring: true,
        bootstrap_token: None,
    }
    .with_bootstrap_token(Some("bootstrap-sintetico"));
    let setup_json = serde_json::to_string(&setup_request).expect("json do setup");
    assert!(setup_json.contains(r#""bootstrapToken":"bootstrap-sintetico""#));
    assert!(!format!("{setup_request:?}").contains("bootstrap-sintetico"));
    assert!(!format!("{setup_request:?}").contains("Senha-Sintetica-2026!"));

    // Desafio do servidor real (sem cookie/sessão).
    let challenge_body = r#"{
        "setupToken": "setup-token-sintetico",
        "manualSecret": "JBSWY3DPEHPK3PXP",
        "otpauthUrl": "otpauth://totp/ATRIUM:advogada.teste?secret=JBSWY3DPEHPK3PXP&issuer=ATRIUM",
        "expiresAt": 1700000000000,
        "qrDataUrl": "data:image/png;base64,QUJD"
    }"#;
    let challenge = match parse_setup_response(challenge_body).expect("desafio") {
        SetupResponse::Challenge(challenge) => challenge,
        SetupResponse::Session(_) => panic!("servidor real não deve abrir sessão na 1ª etapa"),
    };
    assert_eq!(challenge.setup_token, "setup-token-sintetico");
    assert_eq!(challenge.expires_at_ms, Some(1_700_000_000_000));
    app.auth_form.password = "Senha-Sintetica-2026!".to_string();
    app.auth_form.bootstrap_token = "bootstrap-sintetico".to_string();
    app.auth_setup_challenge(challenge.clone());
    assert_eq!(app.auth_mode, AuthMode::SetupVerify);
    assert!(app.auth_form.password.is_empty());
    assert!(app.auth_form.bootstrap_token.is_empty());
    assert!(!app.setup_challenge_expired(1_699_999_999_999));
    assert!(app.setup_challenge_expired(1_700_000_000_000));
    app.navigate(Screen::Acesso);
    let html = render_app(&app);
    assert!(html.contains("data-mode=\"setup-verify\""));
    assert!(html.contains("JBSWY3DPEHPK3PXP"));
    assert!(html.contains("otpauth://totp/ATRIUM:advogada.teste"));
    assert!(html.contains("id=\"setup-qr-svg-wrap\""));
    assert!(html.contains("<svg "));
    assert!(html.contains("class=\"qr-svg\""));
    assert!(html.contains("auth-setup-code"));
    assert!(html.contains("Continuar sem verificação em duas etapas"));
    assert!(html.contains("data-action=\"setup-skip-mfa\""));
    assert!(!html.contains("bootstrap-sintetico"));
    assert!(!html.contains("setup-token-sintetico"));

    // Segunda etapa: código TOTP -> corpo `{setupToken, code}`; skipMfa -> `{setupToken, skipMfa:true}`.
    let verify_code = SetupVerifyRequest::with_code(&challenge.setup_token, "123456");
    let verify_json = serde_json::to_string(&verify_code).expect("json verify");
    assert_eq!(
        verify_json,
        r#"{"setupToken":"setup-token-sintetico","code":"123456"}"#
    );
    assert!(!format!("{verify_code:?}").contains("setup-token-sintetico"));
    assert!(!format!("{verify_code:?}").contains("123456"));
    let skip = SetupVerifyRequest::skip_mfa(&challenge.setup_token);
    assert_eq!(
        serde_json::to_string(&skip).expect("json skip"),
        r#"{"setupToken":"setup-token-sintetico","skipMfa":true}"#
    );

    // Resposta real de sucesso do verify: sessão + recoveryCodes uma única vez.
    let verify_response = r#"{
        "authenticated": true,
        "csrfToken": "csrf-setup-sintetico",
        "mfaRequired": false,
        "trustedDevice": false,
        "user": {"id":"usr-master-1","username":"advogada.teste",
                 "displayName":"Advogada Teste","email":"advogada@example.test",
                 "role":"master_admin","oab":"123456","oabUf":"RS",
                 "judicialMonitoringEnabled":true},
        "recoveryCodes": ["11111-22222", "33333-44444"]
    }"#;
    let session = parse_auth_session(verify_response).expect("sessão do verify");
    assert_eq!(session.recovery_codes.len(), 2);
    let recovery = session.recovery_codes.clone();
    app.auth_signed_in(
        session.user.expect("usuário público do verify"),
        session.csrf_token.clone(),
    );
    app.set_recovery_codes(recovery);
    assert!(app.is_authenticated());
    assert!(app.setup_challenge.is_none());
    assert!(app.is_admin());
    assert_eq!(app.csrf_token.as_deref(), Some("csrf-setup-sintetico"));
    let html = render_app(&app);
    assert!(html.contains("Sua conta"));
    assert!(html.contains("Advogada Teste"));
    assert_eq!(html.matches("11111-22222").count(), 1);
    assert_eq!(html.matches("33333-44444").count(), 1);
    assert!(!html.contains("csrf-setup-sintetico"));
    assert!(!html.contains("setup-token-sintetico"));
    assert!(!html.contains("JBSWY3DPEHPK3PXP"));
    app.dismiss_recovery_codes();
    let html = render_app(&app);
    assert!(!html.contains("11111-22222"));
    assert!(!html.contains("Códigos de recuperação"));
}

#[test]
fn erros_do_setup_sao_honestos_e_expiracao_permite_reenvio() {
    for (status, body, expected_detail) in [
        (
            400,
            r#"{"message":"Informe o código do autenticador para concluir a configuração inicial."}"#,
            "Informe o código do autenticador",
        ),
        (
            401,
            r#"{"message":"A configuração expirou. Recomece o cadastro."}"#,
            "A configuração expirou. Recomece o cadastro (401).",
        ),
        (
            409,
            r#"{"message":"A instalação já foi configurada. Faça login com a conta do responsável.","code":"ALREADY_CONFIGURED"}"#,
            "A instalação já foi configurada",
        ),
        (
            422,
            r#"{"message":"Dados recusados pelo domínio."}"#,
            "Dados recusados",
        ),
        (
            429,
            r#"{"message":"Recomece a configuração para gerar um novo código de configuração."}"#,
            "Muitas tentativas (429). Tente novamente em 30 s.",
        ),
        (
            500,
            r#"{"message":"Erro interno do servidor. Tente novamente em instantes."}"#,
            "O servidor falhou (500). Tente novamente.",
        ),
    ] {
        let error = map_status_with_retry_after(status, body, Some("30")).expect("erro mapeado");
        if matches!(status, 400 | 422) {
            assert!(matches!(error, ApiError::Validation(_)));
        } else {
            assert_eq!(error.status_code(), Some(status));
        }
        let message = error.message();
        assert!(
            message.contains(expected_detail),
            "status {status}: {message}"
        );
        let mut app = App::default();
        app.navigate(Screen::Acesso);
        app.set_auth_mode(AuthMode::Setup);
        app.auth_failed(message);
        assert!(!app.auth_busy);
        let html = render_app(&app);
        assert!(html.contains("role=\"alert\""));
        assert!(html.contains(expected_detail));
        assert_eq!(app.auth_mode, AuthMode::Setup);
        assert!(!app.is_authenticated());
    }
    assert_eq!(
        error_code(r#"{"code":"ALREADY_CONFIGURED","message":"x"}"#).as_deref(),
        Some("ALREADY_CONFIGURED")
    );
    assert_eq!(
        error_code(r#"{"code":"BOOTSTRAP_TOKEN_REQUIRED","message":"x"}"#).as_deref(),
        Some("BOOTSTRAP_TOKEN_REQUIRED")
    );

    // 403 de bootstrap mantém a mensagem segura do backend e permite corrigir o token.
    let forbidden = map_status_with_retry_after(
        403,
        r#"{"message":"Token de bootstrap obrigatório para configurar esta instalação.","code":"BOOTSTRAP_TOKEN_REQUIRED"}"#,
        None,
    )
    .expect("403");
    let mut app = App::default();
    app.navigate(Screen::Acesso);
    app.set_auth_mode(AuthMode::Setup);
    app.auth_form.bootstrap_token = "tentativa-sintetica".to_string();
    app.auth_failed(forbidden.message());
    let html = render_app(&app);
    assert!(html.contains("Token de bootstrap obrigatório"));
    assert!(html.contains("role=\"alert\""));
    assert!(html.contains("auth-bootstrap-token"));
    assert!(!html.contains("tentativa-sintetica"));

    // Expiração: preserva mensagem e volta ao formulário para reenviar o cadastro.
    let mut app = App::default();
    app.navigate(Screen::Acesso);
    app.set_auth_mode(AuthMode::Setup);
    app.auth_form.username = "advogada.teste".to_string();
    app.auth_setup_challenge(atrium_ui::api::SetupChallenge {
        setup_token: "setup-token".to_string(),
        manual_secret: "SEG".to_string(),
        otpauth_url: "otpauth://totp/X?secret=SEG".to_string(),
        expires_at_ms: Some(10),
        qr_data_url: None,
        demo_preview: false,
    });
    app.auth_setup_expired("A configuração expirou. Recomece o cadastro.");
    assert_eq!(app.auth_mode, AuthMode::Setup);
    assert!(app.setup_challenge.is_none());
    let html = render_app(&app);
    assert!(html.contains("A configuração expirou. Recomece o cadastro."));
    assert!(html.contains("data-mode=\"setup\""));
    assert!(html.contains("auth-bootstrap-token"));
    assert!(html.contains("value=\"advogada.teste\""));
}

#[test]
fn credenciais_respeitam_papel_e_mapeiam_404_sem_sucesso_ficticio() {
    let mut app = App::default();
    app.open_credentials_tab(atrium_ui::state::CredentialsTab::Create);
    let html = render_app(&app);
    assert!(html.contains("Pré-visualização"));
    assert!(html.contains("data-form=\"credential\""));
    assert!(html.contains("type=\"password\""));
    assert!(html.contains("Certificado A1"));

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
    app.open_credentials_tab(atrium_ui::state::CredentialsTab::Vault);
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
    assert!(html.contains("<strong>TJRS</strong>"));
    assert!(html.contains("<span>Certificado e autenticador</span>"));

    app.credentials_failed(&ApiError::NotFound("Rota não encontrada.".to_string()));
    assert!(matches!(app.credentials, CredentialsState::Unavailable(_)));
    let html = render_app(&app);
    assert!(html.contains("As credenciais não estão disponíveis neste servidor (404)."));
    assert!(!html.contains("credential-item"));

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
        assert!(
            html.contains(marker)
                || html.contains("Outra pessoa salvou antes de você.")
                || html.contains("Muitas tentativas"),
            "status em {marker}"
        );
        assert!(
            html.contains("Dados sintéticos") || html.contains("demonstração"),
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
    assert!(html.contains("Usuário ou senha inválido"));
    assert!(html.contains("401"));

    let mut app = App::default();
    app.state_load_failed(&ApiError::Forbidden {
        detail: Some("Validação de segurança da sessão ausente ou inválida.".to_string()),
    });
    let html = render_app(&app);
    assert!(html.contains("Validação de segurança da sessão ausente ou inválida"));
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
        raw_state: None,
        etag: None,
    });
    assert_eq!(app.source, DataSource::Api);
    assert!(app.data.processes.is_empty());
    assert!(app.selected_process.is_none());
    app.navigate(Screen::Integracoes);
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
        ".auth-challenge",
        ".recovery-codes",
        ".credential-form",
        ".credential-vault",
        ".credential-qr",
        ".saved-calc",
        ".button-danger",
        ".secret-once",
    ] {
        assert!(styles.contains(marker), "CSS sem {marker}");
    }
    assert!(styles.contains("focus-visible"));
    assert!(styles.contains("prefers-reduced-motion"));
    assert!(styles.contains("min-height: 44px"));

    let index = include_str!("../index.html");
    for name in ["login", "logout", "shield"] {
        assert!(
            index.contains(&format!("atrium-icon-{name}")),
            "sprite sem {name}"
        );
    }
}

#[test]
fn trusted_device_conflito_recarregar_tarefas_e_diagnostico_renderizam_com_seguranca() {
    let mut app = App::default();
    app.navigate(Screen::Acesso);
    let login_html = render_app(&app);
    assert!(login_html.contains("id=\"auth-trust-browser\""));
    assert!(
        login_html.contains("Confiar neste navegador por 30 dias")
            && login_html.contains("senha continua obrigatória")
    );

    app.auth_signed_in(
        AuthUser {
            username: "admin.teste".to_string(),
            role: "admin".to_string(),
            ..AuthUser::default()
        },
        Some("csrf-segredo".to_string()),
    );
    app.set_trusted_device(true);
    let session_html = render_app(&app);
    assert!(session_html.contains("Deixar de confiar neste navegador"));
    assert!(session_html.contains("id=\"revoke-trusted-device\""));
    app.revoke_trusted_device_failed("Falha 403 ao revogar.");
    let error_html = render_app(&app);
    assert!(error_html.contains("Falha 403 ao revogar."));
    assert!(error_html.contains("role=\"alert\""));

    app.report_conflict("revisão 5 x 6");
    let conflict_html = render_app(&app);
    assert!(conflict_html.contains("id=\"reload-state\""));
    assert!(conflict_html.contains("Recarregar dados"));

    app.navigate(Screen::Tarefas);
    app.api_loaded_state(
        parse_state(
            r#"{
                "stateStatus": "READY",
                "revision": "rev-5",
                "schemaVersion": 12,
                "state": {
                    "schemaVersion": 12,
                    "tasks": [{"id": "t-1", "title": "Tarefa Operacional", "status": "pendente"}]
                }
            }"#,
        )
        .expect("estado tarefas"),
    );
    let tasks_html = render_app(&app);
    assert!(tasks_html.contains("data-form=\"task-add\""));
    assert!(tasks_html.contains("data-action=\"task-toggle\""));

    app.open_credentials_tab(atrium_ui::state::CredentialsTab::Vault);
    app.credentials_loaded(vec![CredentialMetadata {
        id: "cred-tjrs".to_string(),
        label: "TJRS Principal".to_string(),
        portal: "tjrs".to_string(),
        oab: "123456".to_string(),
        oab_uf: "RS".to_string(),
        holder_name: Some("Titular Sintético".to_string()),
        has_pfx: true,
        has_totp: true,
        ..CredentialMetadata::default()
    }]);
    app.request_credential_totp_verify("cred-tjrs");
    let vault_html = render_app(&app);
    assert!(vault_html.contains("data-form=\"credential-totp-verify\""));

    app.open_credentials_tab(atrium_ui::state::CredentialsTab::Create);
    let create_html = render_app(&app);
    for portal in ["tjrs", "eproc", "pje", "domicilio"] {
        assert!(create_html.contains(&format!("value=\"{portal}\"")));
    }
    assert!(create_html.contains("id=\"credential-holder-name\""));

    app.open_credentials_tab(atrium_ui::state::CredentialsTab::Diagnose);
    app.collector_diagnose_completed(atrium_ui::api::CollectorDiagnoseResponse {
        ok: true,
        read_only: Some(true),
        status: "ok".to_string(),
        summary: "<script>alert(1)</script>".to_string(),
        checked_at: Some("2026-12-18T12:00:00Z".to_string()),
        items_found: Some(2),
        credential_summary: Some("TJRS · OAB/RS 123456".to_string()),
        diagnostics: vec![atrium_ui::api::DiagnoseEntry {
            step: "consulta".to_string(),
            status: "ok".to_string(),
            message: "<b>sanitizado</b>".to_string(),
        }],
    });
    let cred_html = render_app(&app);
    assert!(cred_html.contains("data-form=\"collector-diagnose\""));
    assert!(cred_html.contains("id=\"diagnose-access-key\""));
    // Consulta só de leitura é o esperado: só a exceção vira aviso.
    assert!(!cred_html.contains("readOnly"));
    assert!(!cred_html.contains("a consulta não foi só de leitura"));
    assert!(!cred_html.contains("<script>alert(1)</script>"));
    assert!(cred_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!cred_html.contains("<b>sanitizado</b>"));
    assert!(cred_html.contains("&lt;b&gt;sanitizado&lt;/b&gt;"));
    assert!(!cred_html.contains("csrf-segredo"));

    app.collector_diagnose_failed(&ApiError::NotFound("Rota não encontrada".to_string()));
    let unavailable_html = render_app(&app);
    assert!(unavailable_html.contains("não está disponível neste servidor"));
}
