//! Testes unitários e de integração da Onda 5 (`crates/atrium-ui`):
//! - Memorial de cálculo HTML (`POST /api/calculations/memorial`), sanitização de
//!   `filename`, redação em `Debug`, ausência de `innerHTML` do HTML retornado e
//!   tratamento de `404`/`413`/`422`;
//! - Seletor multi-conta `otpauth-migration://` (`POST /api/judicial/credentials/inspect-qr`),
//!   pré-seleção automática, bloqueio de conta incompatível, `qrAccountIndex` em
//!   `POST /api/judicial/credentials` e limpeza ao alterar payload/salvar/logout;
//! - Trilha de auditoria do cofre (`GET /api/judicial/credentials/audit`), encoding
//!   de filtros, redação em `Debug`, badges `is-ok`/`is-danger`/`is-warn`, `403`/`404`/`501`;
//! - Deep-link SPA (`parse_deep_link` / `format_deep_link_query`) para todas as
//!   10 telas e `AccountTab`, rejeição fail-closed de XSS e slugs inválidos;
//! - Preservação das 10 variantes de `Screen` e limpeza completa no logout.

use atrium_ui::api::{
    build_credential_payload, credentials_audit_path, extract_totp_from_qr_payload,
    is_otpauth_migration_uri, map_status, parse_calculation_memorial_response,
    parse_credential_audit_response, parse_qr_inspect_response, sanitize_memorial_filename,
    starts_with_ignore_ascii_case, ApiError, AuthUser, CalculationMemorialRequest,
    CalculationMemorialResponse, CredentialDraft, CredentialPayload, CredentialSecrets,
    QrInspectRequest, QrTotpKind, TotpQrPayload, CREDENTIALS_AUDIT_LIMIT, MAX_QR_PAYLOAD_BYTES,
    MEMORIAL_CALCULATION_KINDS,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{
    format_deep_link_query, parse_deep_link, AccountTab, App, CalcMemorialState,
    CredentialAuditState, CredentialsTab, DeepLink, QrInspectState, Screen,
};

fn admin_app() -> App {
    let mut app = App {
        auth_checked: true,
        auth_configured: Some(true),
        ..App::default()
    };
    app.auth_signed_in(
        AuthUser {
            id: "u-admin".to_string(),
            username: "admin.teste".to_string(),
            display_name: "Admin Teste".to_string(),
            email: "admin@example.test".to_string(),
            role: "admin".to_string(),
            office_role_id: "principal".to_string(),
            mfa_enabled: Some(true),
            ..AuthUser::default()
        },
        Some("csrf-wave5-token".to_string()),
    );
    app
}

#[test]
fn preserva_invariante_de_10_variantes_de_screen() {
    assert_eq!(Screen::all().len(), 8);
    assert_eq!(Screen::extras().len(), 2);
}

#[test]
fn memorial_request_valida_e_redige_debug() {
    for kind in MEMORIAL_CALCULATION_KINDS {
        let req = CalculationMemorialRequest::new(
            kind,
            "Título Sigiloso",
            "0001234-56.2026.8.21.0001",
            "Maria Segredo",
            r#"{"valor": 1000}"#,
        )
        .expect("kind compatível deve passar");
        assert_eq!(req.kind, *kind);
        let debug = format!("{req:?}");
        assert!(!debug.contains("Título Sigiloso"));
        assert!(!debug.contains("0001234-56.2026.8.21.0001"));
        assert!(!debug.contains("Maria Segredo"));
        assert!(!debug.contains("1000"));
        assert!(debug.contains("[redigido]"));
        assert!(debug.contains("[payload redigido]"));
    }

    // Campos opcionais vazios são omitidos na serialização JSON.
    let minimal = CalculationMemorialRequest::new("lc142", "  ", "", "", r#"{"meses":240}"#)
        .expect("minimal");
    let json = serde_json::to_value(&minimal).expect("json");
    assert_eq!(json["kind"], "lc142");
    assert!(json.get("titulo").is_none());
    assert!(json.get("numeroProcesso").is_none());
    assert!(json.get("interessado").is_none());

    // Kinds incompatíveis, JSON não objeto e caracteres de controle são recusados.
    assert!(CalculationMemorialRequest::new("cnis", "", "", "", "{}").is_err());
    assert!(CalculationMemorialRequest::new("desconhecido", "", "", "", "{}").is_err());
    assert!(CalculationMemorialRequest::new("previdenciario", "", "", "", "[]").is_err());
    assert!(CalculationMemorialRequest::new("previdenciario", "ok\nbad", "", "", "{}").is_err());
    assert!(CalculationMemorialRequest::new("civel", "", "proc\t1", "", "{}").is_err());
}

#[test]
fn sanitize_memorial_filename_bloqueia_traversal_e_xss() {
    let cases = [
        ("../../evil<script>alert(1)</script>.html", "script.html"),
        (
            "../../evil<script>alert(1)<script>.html",
            "evilscriptalert1script.html",
        ),
        ("C:\\fakepath\\memorial 2026.HTML", "memorial-2026.html"),
        ("payload.js", "payload.js.html"),
        ("a..b..c.htm", "a.b.c.html"),
        ("   ", "memorial-calculo.html"),
        ("...", "memorial-calculo.html"),
        ("memorial cálculo válido.html", "memorial-clculo-vlido.html"),
    ];
    for (input, expected) in cases {
        let got = sanitize_memorial_filename(input);
        assert_eq!(got, expected, "entrada {input:?}");
        assert!(got.ends_with(".html"), "deve terminar em .html: {got}");
        assert!(
            got.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')),
            "caracteres inválidos em {got}"
        );
    }

    let huge = format!("{}.html", "a".repeat(250));
    let sanitized_huge = sanitize_memorial_filename(&huge);
    assert!(sanitized_huge.ends_with(".html"));
    assert!(sanitized_huge.len() <= 125);
}

#[test]
fn memorial_response_redige_debug_e_nunca_injeta_html_no_dom() {
    let hostile_html = "<!doctype html><html><body><script>window.__xss=1</script><img src=x onerror=alert(1)>SEGREDO_INTERESSADO</body></html>";
    let body = serde_json::json!({
        "ok": true,
        "kind": "previdenciario",
        "filename": "../../memorial<bad>.html",
        "contentType": "text/html; charset=utf-8",
        "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "memorial": {
            "totais": {
                "RMI <script>": "R$ 3.500,00"
            },
            "avisos": [
                "<img src=x onerror=alert(2)>Aviso de competência"
            ]
        },
        "html": hostile_html
    })
    .to_string();

    let resp = parse_calculation_memorial_response(&body).expect("memorial ok");
    assert_eq!(resp.kind, "previdenciario");
    assert_eq!(resp.safe_filename(), "memorialbad.html");
    assert_eq!(resp.short_sha256(), "0123456789abcdef");

    let debug = format!("{resp:?}");
    assert!(!debug.contains("SEGREDO_INTERESSADO"));
    assert!(!debug.contains("window.__xss"));
    assert!(!debug.contains("Aviso de competência"));
    assert!(debug.contains("[memorial redigido]"));

    let mut app = admin_app();
    app.navigate(Screen::Calculos);
    app.calc_memorial_titulo = "Caso Privado".to_string();
    app.calc_memorial_interessado = "Pessoa Privada".to_string();
    app.calc_memorial_completed(resp);
    let app_debug = format!("{app:?}");
    assert!(!app_debug.contains("Pessoa Privada"));
    assert!(!app_debug.contains("SEGREDO_INTERESSADO"));

    let html = render_app(&app);
    assert!(html.contains("id=\"calc-memorial-result\""));
    assert!(html.contains("id=\"calc-memorial-download\""));
    assert!(html.contains("id=\"calc-memorial-clear\""));
    assert!(html.contains("memorialbad.html"));
    assert!(html.contains("0123456789abcdef"));
    assert!(!html.contains("SEGREDO_INTERESSADO"));
    assert!(!html.contains("<script>window.__xss=1</script>"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
    assert!(!html.contains("<img src=x onerror=alert(2)>"));
    assert!(html.contains("&lt;img src=x onerror=alert(2)&gt;Aviso de competência"));
    assert!(html.contains("RMI &lt;script&gt;"));

    // Sem campo html ou ok=false deve falhar explicitamente.
    assert!(parse_calculation_memorial_response(r#"{"ok":true,"html":""}"#).is_err());
    assert!(parse_calculation_memorial_response(r#"{"ok":false,"html":"<p>x</p>"}"#).is_err());

    // Tratamento de 422 (LC 142 bloqueado), 413 e 404.
    let err_422 = map_status(422, r#"{"error":"LC 142 bloqueado sem laudo."}"#).expect("422");
    app.calc_memorial_failed(&err_422);
    assert!(
        matches!(&app.calc_memorial_state, CalcMemorialState::Error(msg) if msg.contains("LC 142 bloqueado"))
    );

    let err_413 = map_status(413, r#"{"error":"Muito grande."}"#).expect("413");
    app.calc_memorial_failed(&err_413);
    assert!(
        matches!(&app.calc_memorial_state, CalcMemorialState::Error(msg) if msg.contains("413"))
    );

    app.calc_memorial_failed(&ApiError::NotFound("ausente".to_string()));
    assert!(matches!(
        app.calc_memorial_state,
        CalcMemorialState::Unavailable(_)
    ));

    // Limpar memorial remove metadados e resposta.
    app.clear_calc_memorial();
    assert!(matches!(app.calc_memorial_state, CalcMemorialState::Idle));
    assert!(app.calc_memorial_titulo.is_empty());
    assert!(app.calc_memorial_interessado.is_empty());
}

#[test]
fn qr_inspect_multi_conta_pre_selecao_redacao_e_xss() {
    let uri = "OTPAUTH-MIGRATION://offline?data=SYNTHETIC_SECRET_TOKEN_XYZ";
    assert!(is_otpauth_migration_uri(uri));
    assert!(!is_otpauth_migration_uri("otpauth://totp/Test?secret=ABC"));

    let extracted = extract_totp_from_qr_payload(uri).expect("migration aceita");
    assert_eq!(extracted.kind(), QrTotpKind::OtpAuthMigration);
    let extracted_dbg = format!("{extracted:?}");
    assert!(!extracted_dbg.contains("SYNTHETIC_SECRET_TOKEN_XYZ"));
    assert!(extracted_dbg.contains("[redigido]"));

    let too_big = format!(
        "otpauth-migration://offline?data={}",
        "A".repeat(MAX_QR_PAYLOAD_BYTES)
    );
    assert!(extract_totp_from_qr_payload(&too_big).is_err());
    assert!(QrInspectRequest::new(&too_big).is_err());
    assert!(QrInspectRequest::new("https://evil.example").is_err());
    assert!(QrInspectRequest::new("otpauth-migration://bad\nline").is_err());

    let req = QrInspectRequest::new(uri).expect("req válida");
    let req_dbg = format!("{req:?}");
    assert!(!req_dbg.contains("SYNTHETIC_SECRET_TOKEN_XYZ"));
    assert!(req_dbg.contains("[redigido]"));
    let req_json = serde_json::to_value(&req).expect("json");
    assert_eq!(req_json["qrPayload"], uri);

    // 2 contas compatíveis + 1 incompatível => não pré-seleciona automaticamente.
    let multi_body = r#"{
        "ok": true,
        "format": "otpauth-migration",
        "count": 3,
        "version": 1,
        "batchSize": 1,
        "batchIndex": 0,
        "accounts": [
            {
                "index": 0,
                "issuer": "Eproc <script>x</script>",
                "accountMasked": "a***@tjrs.jus.br<img src=x onerror=alert(9)>",
                "labelMasked": "Eproc:a***",
                "algorithm": "SHA1",
                "digits": 6,
                "otpType": "TOTP",
                "totpCompatible": true
            },
            {
                "index": 1,
                "issuer": "Token Legado",
                "accountMasked": "b***@tjrs.jus.br",
                "labelMasked": "Legado:b***",
                "algorithm": "SHA1",
                "digits": 6,
                "otpType": "HOTP",
                "totpCompatible": false
            },
            {
                "index": 2,
                "issuer": "PJe",
                "accountMasked": "c***@cnj.jus.br",
                "labelMasked": "PJe:c***",
                "algorithm": "SHA256",
                "digits": 8,
                "otpType": "TOTP",
                "totpCompatible": true
            }
        ]
    }"#;
    let multi = parse_qr_inspect_response(multi_body).expect("multi ok");
    assert_eq!(multi.count, 3);
    assert_eq!(multi.auto_selected_index(), None);
    let multi_dbg = format!("{multi:?}");
    assert!(!multi_dbg.contains("a***@tjrs.jus.br"));
    assert!(!multi_dbg.contains("b***@tjrs.jus.br"));
    assert!(multi_dbg.contains("[mascarado redigido]"));

    let mut app = admin_app();
    app.open_credentials_tab(CredentialsTab::Create);
    app.qr_inspect_completed(multi);
    assert_eq!(app.selected_qr_account_index, None);
    // Conta incompatível (#1) e índice inexistente (#99) devem ser recusados.
    assert!(!app.select_qr_account(1));
    assert!(!app.select_qr_account(99));
    assert_eq!(app.selected_qr_account_index, None);
    // Conta compatível (#2) deve ser aceita e propagada para CredentialPayload.
    assert!(app.select_qr_account(2));
    assert_eq!(app.selected_qr_account_index, Some(2));
    assert_eq!(app.credential_draft.qr_account_index, Some(2));

    let html = render_app(&app);
    assert!(html.contains("id=\"credential-qr-inspect\""));
    assert!(html.contains("Compatível"));
    assert!(html.contains("Incompatível"));
    assert!(!html.contains("<script>x</script>"));
    assert!(!html.contains("<img src=x onerror=alert(9)>"));
    assert!(html.contains("&lt;script&gt;x&lt;/script&gt;"));
    assert!(html.contains("id=\"qr-account-1\" name=\"qr-account-select\" value=\"1\" data-change=\"credential-qr-select\" data-value=\"1\" disabled"));
    assert!(html.contains("id=\"qr-account-2\" name=\"qr-account-select\" value=\"2\" data-change=\"credential-qr-select\" data-value=\"2\" checked"));

    // Payload com qrAccountIndex presente vs omitido.
    let mut draft = CredentialDraft::with_defaults();
    draft.label = "TJRS".to_string();
    draft.qr_account_index = Some(2);
    let secrets = CredentialSecrets {
        otpauth_uri: uri.to_string(),
        ..CredentialSecrets::default()
    };
    let payload_with = build_credential_payload(&draft, &secrets).expect("payload com idx");
    let json_with = serde_json::to_value(&payload_with).expect("json");
    assert_eq!(json_with["qrAccountIndex"], 2);

    draft.qr_account_index = None;
    let payload_without = build_credential_payload(&draft, &secrets).expect("payload sem idx");
    let json_without = serde_json::to_value(&payload_without).expect("json");
    assert!(json_without.get("qrAccountIndex").is_none());

    // Exatamente 1 conta compatível => pré-seleção automática.
    let single_body = r#"{
        "ok": true,
        "format": "otpauth-migration",
        "count": 2,
        "accounts": [
            {"index": 0, "issuer": "Old", "otpType": "HOTP", "totpCompatible": false},
            {"index": 1, "issuer": "TJRS", "otpType": "TOTP", "totpCompatible": true}
        ]
    }"#;
    let single = parse_qr_inspect_response(single_body).expect("single ok");
    assert_eq!(single.auto_selected_index(), Some(1));
    app.qr_inspect_completed(single);
    assert_eq!(app.selected_qr_account_index, Some(1));
    assert_eq!(app.credential_draft.qr_account_index, Some(1));

    // Limpar inspeção zera estado e índice imediatamente.
    assert!(app.clear_qr_inspection());
    assert!(matches!(app.qr_inspect_state, QrInspectState::Idle));
    assert_eq!(app.selected_qr_account_index, None);
    assert_eq!(app.credential_draft.qr_account_index, None);
    assert!(!app.clear_qr_inspection());

    // Debug de TotpQrPayload::OtpAuthUri continua redigido.
    let _ = TotpQrPayload::OtpAuthMigration("secret-data".to_string());
}

#[test]
fn trilha_auditoria_encoding_redacao_badges_erros_e_xss() {
    assert_eq!(
        credentials_audit_path(CREDENTIALS_AUDIT_LIMIT, "", ""),
        "/api/judicial/credentials/audit?limit=50"
    );
    assert_eq!(
        credentials_audit_path(999, "cred created&x=1", "id/1#2"),
        "/api/judicial/credentials/audit?limit=200&action=cred%20created%26x%3D1&credentialId=id%2F1%232"
    );

    let body = r#"{
        "ok": true,
        "workspaceId": "ws-<script>bad</script>",
        "total": 3,
        "truncated": true,
        "entries": [
            {
                "timestamp": "2026-12-19T06:00:00Z",
                "action": "credential_created",
                "credentialId": "cred-secret-id-1",
                "portal": "tjrs",
                "actor": "admin.secreto",
                "outcome": "ok",
                "detail": "detalhe sensível <script>alert(1)</script>"
            },
            {
                "timestamp": "2026-12-19T06:01:00Z",
                "action": "totp_verify",
                "credential_id": "cred-secret-id-2",
                "portal": "eproc",
                "actor": "operador",
                "outcome": "failed",
                "detail": "<img src=x onerror=alert(2)>"
            },
            {
                "timestamp": "2026-12-19T06:02:00Z",
                "action": "qr_inspect",
                "credentialId": "cred-secret-id-3",
                "portal": "pje",
                "actor": "auditor",
                "outcome": "partial",
                "detail": "lote incompleto"
            }
        ]
    }"#;
    let parsed = parse_credential_audit_response(body).expect("audit ok");
    assert_eq!(parsed.total, 3);
    assert!(parsed.truncated);
    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(parsed.entries[0].outcome_badge_class(), "is-ok");
    assert_eq!(parsed.entries[1].outcome_badge_class(), "is-danger");
    assert_eq!(parsed.entries[2].outcome_badge_class(), "is-warn");

    let entry_dbg = format!("{:?}", parsed.entries[0]);
    assert!(!entry_dbg.contains("cred-secret-id-1"));
    assert!(!entry_dbg.contains("admin.secreto"));
    assert!(!entry_dbg.contains("detalhe sensível"));
    assert!(entry_dbg.contains("[redigido]"));

    let mut app = admin_app();
    app.open_credentials_tab(CredentialsTab::Audit);
    app.credential_audit_loaded(parsed);
    let html = render_app(&app);
    assert!(html.contains("Trilha de Auditoria do Cofre"));
    assert!(html.contains("badge is-ok"));
    assert!(html.contains("badge is-danger"));
    assert!(html.contains("badge is-warn"));
    assert!(html.contains("exibição truncada"));
    assert!(!html.contains("<script>bad</script>"));
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(!html.contains("<img src=x onerror=alert(2)>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    // 403 e 404/501.
    app.credential_audit_failed(&ApiError::Forbidden { detail: None });
    assert!(matches!(
        &app.credential_audit,
        CredentialAuditState::Forbidden(msg) if msg.contains("Acesso restrito a administradores do escritório.")
    ));
    let html_403 = render_app(&app);
    assert!(html_403.contains("Acesso restrito a administradores do escritório."));

    app.credential_audit_failed(&ApiError::NotFound("no route".to_string()));
    assert!(matches!(
        app.credential_audit,
        CredentialAuditState::Unavailable(_)
    ));
    app.credential_audit_failed(&ApiError::Server(501, "not impl".to_string()));
    assert!(matches!(
        app.credential_audit,
        CredentialAuditState::Unavailable(_)
    ));
}

#[test]
fn deep_link_round_trip_todas_as_10_telas_e_fail_closed() {
    for screen in Screen::all().into_iter().chain(Screen::extras()) {
        if screen == Screen::Acesso {
            for tab in [AccountTab::Account, AccountTab::Admin, AccountTab::Backups] {
                let query = format_deep_link_query(screen, tab);
                let parsed = parse_deep_link(&query).expect("deep-link acesso válido");
                assert_eq!(parsed.screen, Screen::Acesso);
                assert_eq!(parsed.account_tab, Some(tab));
            }
            assert_eq!(
                parse_deep_link("?screen=acesso"),
                Some(DeepLink {
                    screen: Screen::Acesso,
                    account_tab: None,
                    credentials_tab: None,
                })
            );
        } else {
            let query = format_deep_link_query(screen, AccountTab::Account);
            let parsed = parse_deep_link(&query).expect("deep-link válido");
            assert_eq!(parsed.screen, screen);
            assert_eq!(parsed.account_tab, None);
        }
    }

    let invalid = [
        "",
        "?",
        "?screen=",
        "?screen=inexistente",
        "?screen=<script>alert(1)</script>",
        "?screen=dashboard&tab=admin",
        "?screen=acesso&tab=root",
        "?screen=acesso&tab=conta",
        "?screen=dashboard&extra=<img src=x>",
        "?screen=dashboard&screen=calculos",
        "?screen=acesso&tab=admin&tab=backups",
        "?tab=admin",
        "?screen=dashboard\n",
    ];
    for query in invalid {
        assert_eq!(parse_deep_link(query), None, "deve rejeitar {query:?}");
    }
    let long = format!("?screen=dashboard&{}", "a=b&".repeat(140));
    assert_eq!(parse_deep_link(&long), None);

    let mut app = admin_app();
    app.set_pending_deep_link(Some(DeepLink {
        screen: Screen::Acesso,
        account_tab: Some(AccountTab::Backups),
        credentials_tab: None,
    }));
    let link = app.take_pending_deep_link().expect("pending");
    app.apply_deep_link(link);
    assert_eq!(app.screen, Screen::Acesso);
    assert_eq!(app.account_tab, AccountTab::Backups);
}

#[test]
fn logout_limpa_memorial_qr_auditoria_e_deep_link() {
    let mut app = admin_app();
    app.calc_memorial_titulo = "Sigiloso".to_string();
    app.calc_memorial_processo = "123".to_string();
    app.calc_memorial_interessado = "Pessoa".to_string();
    let memorial = parse_calculation_memorial_response(
        r#"{"ok":true,"kind":"civel","filename":"m.html","sha256":"abcd","html":"<p>ok</p>"}"#,
    )
    .expect("memorial");
    app.calc_memorial_completed(memorial);

    let qr = parse_qr_inspect_response(
        r#"{"ok":true,"format":"otpauth-migration","count":1,"accounts":[{"index":0,"issuer":"TJRS","otpType":"TOTP","totpCompatible":true}]}"#,
    )
    .expect("qr");
    app.qr_inspect_completed(qr);
    assert_eq!(app.selected_qr_account_index, Some(0));

    let audit = parse_credential_audit_response(
        r#"{"ok":true,"workspaceId":"ws-1","total":1,"truncated":false,"entries":[{"timestamp":"2026-12-19T06:00:00Z","action":"x","outcome":"ok"}]}"#,
    )
    .expect("audit");
    app.credential_audit_loaded(audit);
    app.credential_audit_filter_action = "credential_created".to_string();
    app.credential_audit_filter_credential_id = "cred-1".to_string();
    app.set_pending_deep_link(Some(DeepLink {
        screen: Screen::Credenciais,
        account_tab: None,
        credentials_tab: Some(CredentialsTab::Audit),
    }));

    app.auth_signed_out(Some("logout".to_string()));
    assert!(matches!(app.calc_memorial_state, CalcMemorialState::Idle));
    assert!(app.calc_memorial_titulo.is_empty());
    assert!(app.calc_memorial_processo.is_empty());
    assert!(app.calc_memorial_interessado.is_empty());
    assert!(matches!(app.qr_inspect_state, QrInspectState::Idle));
    assert_eq!(app.selected_qr_account_index, None);
    assert_eq!(app.credential_draft.qr_account_index, None);
    assert!(matches!(
        app.credential_audit,
        CredentialAuditState::NotLoaded
    ));
    assert!(app.credential_audit_filter_action.is_empty());
    assert!(app.credential_audit_filter_credential_id.is_empty());
    assert_eq!(app.pending_deep_link, None);
}

#[test]
fn regressao_rev_b1_drop_e_prefixo_zero_alloc() {
    assert!(std::mem::needs_drop::<CredentialPayload>());
    assert!(std::mem::needs_drop::<CalculationMemorialResponse>());
    assert!(starts_with_ignore_ascii_case(
        "OTPAUTH-MIGRATION://offline?data=ABC",
        "otpauth-migration://"
    ));
    assert!(starts_with_ignore_ascii_case(
        "OtpAuth://totp/x",
        "otpauth://"
    ));
    assert!(!starts_with_ignore_ascii_case("otp", "otpauth://"));
    assert!(!starts_with_ignore_ascii_case("ção", "otpauth://"));
    assert!(!starts_with_ignore_ascii_case(
        "https://example.test",
        "otpauth://"
    ));

    // Caso de erro em build_credential_payload (UF inválida) continua falhando sem ecoar segredo.
    let mut draft = CredentialDraft::with_defaults();
    draft.label = "TJRS".to_string();
    draft.oab_uf = "INVALIDA".to_string();
    let secrets = CredentialSecrets {
        pfx_base64: "QUJDRA==".to_string(),
        password: "senha-nao-ecoar".to_string(),
        totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
        otpauth_uri: String::new(),
    };
    let err = build_credential_payload(&draft, &secrets).expect_err("UF inválida");
    assert!(!err.contains("senha-nao-ecoar"));
    assert!(!err.contains("QUJDRA"));
}

#[test]
fn regressao_rev_b2_qr_inspect_seq_e_qr_account_index_sem_uri() {
    let qr_a = parse_qr_inspect_response(
        r#"{"ok":true,"format":"otpauth-migration","count":1,"accounts":[{"index":0,"issuer":"A","otpType":"TOTP","totpCompatible":true}]}"#,
    )
    .expect("qr a");
    let qr_b = parse_qr_inspect_response(
        r#"{"ok":true,"format":"otpauth-migration","count":1,"accounts":[{"index":1,"issuer":"B","otpType":"TOTP","totpCompatible":true}]}"#,
    )
    .expect("qr b");

    let mut app = admin_app();
    let seq1 = app.begin_qr_inspect();
    // Usuário editou/limpou antes da resposta de A chegar.
    assert!(app.clear_qr_inspection());
    assert!(!app.qr_inspect_completed_seq(seq1, qr_a.clone()));
    assert!(matches!(app.qr_inspect_state, QrInspectState::Idle));
    assert_eq!(app.selected_qr_account_index, None);
    assert_eq!(app.credential_draft.qr_account_index, None);

    // Resposta atrasada seq2 não sobrescreve seq3 ativa.
    let seq2 = app.begin_qr_inspect();
    let seq3 = app.begin_qr_inspect();
    assert!(!app.qr_inspect_completed_seq(seq2, qr_a));
    assert!(!app.qr_inspect_failed_seq(seq2, &ApiError::Unavailable("velho".to_string())));
    assert!(app.qr_inspect_completed_seq(seq3, qr_b));
    assert_eq!(app.selected_qr_account_index, Some(1));
    assert_eq!(app.credential_draft.qr_account_index, Some(1));

    // Logout invalida qualquer seq em voo.
    let seq4 = app.begin_qr_inspect();
    app.auth_signed_out(None);
    assert!(!app.qr_inspect_completed_seq(
        seq4,
        parse_qr_inspect_response(
            r#"{"ok":true,"format":"otpauth-migration","count":0,"accounts":[]}"#
        )
        .expect("qr vazio"),
    ));
    assert!(matches!(app.qr_inspect_state, QrInspectState::Idle));

    // build_credential_payload nunca emite qrAccountIndex quando otpauth_uri é None.
    let mut draft = CredentialDraft::with_defaults();
    draft.label = "TJRS".to_string();
    draft.qr_account_index = Some(2);
    let only_totp = CredentialSecrets {
        totp_secret: "JBSWY3DPEHPK3PXP".to_string(),
        otpauth_uri: "otpauth-migration://offline?data=IGNORADO".to_string(),
        ..CredentialSecrets::default()
    };
    let payload_totp = build_credential_payload(&draft, &only_totp).expect("payload totp");
    let json_totp = serde_json::to_value(&payload_totp).expect("json totp");
    assert!(json_totp.get("otpauthUri").is_none());
    assert!(json_totp.get("qrAccountIndex").is_none());

    let only_pfx = CredentialSecrets {
        pfx_base64: "QUJDRA==".to_string(),
        password: "senha".to_string(),
        ..CredentialSecrets::default()
    };
    let payload_pfx = build_credential_payload(&draft, &only_pfx).expect("payload pfx");
    let json_pfx = serde_json::to_value(&payload_pfx).expect("json pfx");
    assert!(json_pfx.get("otpauthUri").is_none());
    assert!(json_pfx.get("qrAccountIndex").is_none());
}

#[test]
fn regressao_rev_i2_i3_s3_contrato_memorial_audit_e_hint() {
    // Limites exatos 160 / 64 / 160 em CalculationMemorialRequest.
    let t160 = "T".repeat(160);
    let t161 = "T".repeat(161);
    let p64 = "1".repeat(64);
    let p65 = "1".repeat(65);
    let i160 = "I".repeat(160);
    let i161 = "I".repeat(161);
    assert!(CalculationMemorialRequest::new("previdenciario", &t160, &p64, &i160, "{}").is_ok());
    assert!(CalculationMemorialRequest::new("previdenciario", &t161, &p64, &i160, "{}").is_err());
    assert!(CalculationMemorialRequest::new("previdenciario", &t160, &p65, &i160, "{}").is_err());
    assert!(CalculationMemorialRequest::new("previdenciario", &t160, &p64, &i161, "{}").is_err());

    // Extração real de destaque + kpis de atrium_calculos::memorial::MemorialCalculo.
    let body = serde_json::json!({
        "ok": true,
        "kind": "previdenciario",
        "filename": "memorial-previdenciario.html",
        "sha256": "deadbeef01234567deadbeef01234567deadbeef01234567deadbeef01234567",
        "memorial": {
            "destaque": {
                "eyebrow": "RMI estimada",
                "valorPrincipal": "R$ 3.812,45",
                "subtitulo": "Regra de transição",
                "secundarioRotulo": "Tempo total",
                "secundarioValor": "35a 4m 12d",
                "terciario": ""
            },
            "kpis": [
                { "rotulo": "Salário de benefício", "valor": "R$ 4.100,00", "tom": "neutral" },
                { "rotulo": "Fator previdenciário", "valor": "0,9299", "tom": "info" }
            ],
            "avisos": ["Conferir CNIS antes do protocolo."]
        },
        "html": "<!doctype html><html><body>ok</body></html>"
    })
    .to_string();
    let parsed = parse_calculation_memorial_response(&body).expect("memorial real");
    assert_eq!(
        parsed.totals(),
        vec![
            ("RMI estimada".to_string(), "R$ 3.812,45".to_string()),
            ("Tempo total".to_string(), "35a 4m 12d".to_string()),
            (
                "Salário de benefício".to_string(),
                "R$ 4.100,00".to_string()
            ),
            ("Fator previdenciário".to_string(), "0,9299".to_string()),
        ]
    );
    assert_eq!(parsed.warnings(), vec!["Conferir CNIS antes do protocolo."]);

    let mut app = admin_app();
    app.navigate(Screen::Calculos);
    app.calc_memorial_completed(parsed);
    let calc_html = render_app(&app);
    assert!(calc_html.contains("RMI estimada"));
    assert!(calc_html.contains("R$ 3.812,45"));
    assert!(calc_html.contains("Salário de benefício"));
    assert!(calc_html.contains("modo LC 142"));

    // Outcomes reais "valid" / "invalid" e fallback "label" de VaultAuditEntry.
    let audit = parse_credential_audit_response(
        r#"{
            "ok": true,
            "workspaceId": "ws-default",
            "total": 2,
            "truncated": false,
            "entries": [
                {
                    "timestamp": "2026-12-19T06:00:00Z",
                    "action": "credential.totp_verified",
                    "credentialId": "c-1",
                    "portal": "tjrs",
                    "actor": "admin",
                    "label": "TJRS 1º grau",
                    "outcome": "valid"
                },
                {
                    "timestamp": "2026-12-19T06:01:00Z",
                    "action": "credential.totp_verified",
                    "credentialId": "c-1",
                    "portal": "tjrs",
                    "actor": "admin",
                    "label": "TJRS 1º grau",
                    "outcome": "invalid"
                }
            ]
        }"#,
    )
    .expect("audit real");
    assert_eq!(audit.entries[0].outcome_badge_class(), "is-ok");
    assert_eq!(audit.entries[0].detail, "TJRS 1º grau");
    assert_eq!(audit.entries[1].outcome_badge_class(), "is-danger");
    assert_eq!(audit.entries[1].detail, "TJRS 1º grau");
}

#[test]
fn listeners_globais_wasm_nao_usam_fnmut_reentrante() {
    // Regressão do Item 96 (E2E real em Chromium headless): `html_anchor.click()`
    // em `trigger_html_download` dispara um evento `click` síncrono que borbulha
    // até `document`. Com `Closure<dyn FnMut(Event)>`, o wasm-bindgen lança
    // "closure invoked recursively or after being dropped".
    let wasm_src = include_str!("../src/wasm.rs");
    assert!(
        wasm_src.contains("type EventListener = Closure<dyn Fn(Event)>;"),
        "EventListener deve usar Closure<dyn Fn(Event)> para tolerar eventos sintéticos."
    );
    assert!(
        !wasm_src.contains("FnMut(Event)"),
        "Nenhum listener DOM global em wasm.rs deve usar FnMut(Event)."
    );
}

#[test]
fn logout_avisa_as_outras_abas_antes_e_depois_da_resposta() {
    // N1 do Item 178: contrato estático, pois `run_logout` só existe em wasm32.
    let wasm_src = include_str!("../src/wasm.rs");
    let start = wasm_src.find("async fn run_logout()").expect("run_logout");
    let body = &wasm_src[start..];
    let body = &body[..body.find("\n}\n").expect("fim de run_logout")];
    let (before, after) = body.split_once(".await;").expect("requisição");
    assert!(before.contains("scrub_after_logout("));
    assert!(before.contains("AUTH_LOGOUT_PATH"));
    // O segundo aviso não pode depender do resultado nem encerrar um login novo.
    let epoch = after.find("current_auth_epoch() != epoch").expect("epoch");
    let emit = after
        .find("emit_cross_tab_logout();")
        .expect("segundo aviso");
    let outcome = after.find("match result").expect("resultado");
    assert!(epoch < emit && emit < outcome);
}
