//! Testes de integração da Onda 3 (`atrium-ui` Item 79):
//! - Gestão de conta, MFA (`enroll`/`verify`/`disable`/`rotate`), step-up e troca de senha;
//! - Administração de usuários, convites, papéis e transferência de titularidade;
//! - Painel de backup e restauração com confirmação dupla;
//! - Importação CNIS (XLSX/PDF/CSV/texto) e execução de cálculos no servidor;
//! - Validação de payload QR TOTP local (`BarcodeDetector`);
//! - Redação estrita de `Debug`, ausência de vazamento em HTML e fallback honesto `404`.

use atrium_ui::api::{
    admin_invite_delete_path, admin_user_role_path, admin_user_status_path,
    classify_cnis_file_name, extract_totp_from_qr_payload, is_supported_qr_image,
    parse_admin_invite_revoke_response, parse_admin_invites, parse_admin_user_mutation_response,
    parse_admin_users, parse_backup_create_response, parse_backup_restore_response,
    parse_backups_list, parse_calculation_run_response, parse_cnis_import_response,
    parse_create_invite_response, parse_mfa_disable_response, parse_mfa_enroll_response,
    parse_mfa_rotate_response, parse_mfa_verify_response, parse_ownership_transfer_response,
    parse_password_change_response, parse_step_up_response, ApiError, AuthUser,
    BackupRestoreRequest, CalculationRunRequest, CnisImportRequest, CreateInviteRequest,
    MfaDisableRequest, MfaRotateRequest, MfaVerifyRequest, OwnershipTransferRequest,
    PasswordChangeRequest, QrTotpKind, StepUpRequest, TotpQrPayload,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{
    AccountTab, App, CalcRunState, CnisImportState, RemoteListState, Screen, StepUpGrant,
};

fn admin_user() -> AuthUser {
    AuthUser {
        id: "u-admin".to_string(),
        username: "titular.teste".to_string(),
        display_name: "Titular Teste".to_string(),
        email: "titular@example.test".to_string(),
        role: "master_admin".to_string(),
        is_principal: true,
        mfa_enabled: Some(false),
        ..AuthUser::default()
    }
}

fn member_user() -> AuthUser {
    AuthUser {
        id: "u-member".to_string(),
        username: "adv.teste".to_string(),
        display_name: "Advogada Teste".to_string(),
        email: "adv@example.test".to_string(),
        role: "associate".to_string(),
        mfa_enabled: Some(true),
        ..AuthUser::default()
    }
}

#[test]
fn debug_redige_todos_os_segredos_novos() {
    let enroll = parse_mfa_enroll_response(
        r#"{
            "enrollToken": "ENROLL-SEGREDO-1",
            "manualSecret": "JBSWY3DPEHPK3PXP",
            "otpauthUrl": "otpauth://totp/ATRIUM:titular?secret=JBSWY3DPEHPK3PXP",
            "expiresAt": 1900000000000,
            "qrDataUrl": "data:image/png;base64,QUJDRA=="
        }"#,
    )
    .expect("enroll válido");
    let enroll_dbg = format!("{enroll:?}");
    for secret in [
        "ENROLL-SEGREDO-1",
        "JBSWY3DPEHPK3PXP",
        "otpauth://totp",
        "QUJDRA==",
    ] {
        assert!(!enroll_dbg.contains(secret), "vazou {secret} em enroll");
    }

    let verify_req = MfaVerifyRequest::new("ENROLL-TOK-X", "123456").expect("verify req");
    assert!(!format!("{verify_req:?}").contains("ENROLL-TOK-X"));
    assert!(!format!("{verify_req:?}").contains("123456"));

    let verify_resp = parse_mfa_verify_response(
        r#"{"ok":true,"mfaEnabled":true,"recoveryCodes":["11111-22222","33333-44444"]}"#,
    )
    .expect("verify resp");
    assert!(!format!("{verify_resp:?}").contains("11111-22222"));

    let disable_req =
        MfaDisableRequest::new("SenhaSuperSecreta1!", "654321", "99999-88888").expect("disable");
    let disable_dbg = format!("{disable_req:?}");
    assert!(!disable_dbg.contains("SenhaSuperSecreta1!"));
    assert!(!disable_dbg.contains("654321"));
    assert!(!disable_dbg.contains("99999-88888"));

    let rotate_req =
        MfaRotateRequest::confirm_rotate("ROT-ENROLL-TOK", "112233").expect("rotate req");
    assert!(!format!("{rotate_req:?}").contains("ROT-ENROLL-TOK"));
    assert!(!format!("{rotate_req:?}").contains("112233"));

    let rotate_resp = parse_mfa_rotate_response(
        r#"{
            "ok": true,
            "recoveryCodes": ["55555-66666"],
            "enrollToken": "ROT-TOK-RESP",
            "manualSecret": "MZXW6YTBOI======",
            "otpauthUrl": "otpauth://totp/ATRIUM:rot?secret=MZXW6YTBOI",
            "qrDataUrl": "data:image/webp;base64,UklGRg=="
        }"#,
    )
    .expect("rotate resp");
    let rotate_dbg = format!("{rotate_resp:?}");
    for secret in [
        "55555-66666",
        "ROT-TOK-RESP",
        "MZXW6YTBOI",
        "otpauth://totp/ATRIUM:rot",
        "UklGRg==",
    ] {
        assert!(!rotate_dbg.contains(secret), "vazou {secret} em rotate");
    }

    let step_up_req =
        StepUpRequest::new("office:ownership", "SenhaStepUp!", "223344", "77777-88888")
            .expect("step-up req");
    let step_up_req_dbg = format!("{step_up_req:?}");
    assert!(!step_up_req_dbg.contains("SenhaStepUp!"));
    assert!(!step_up_req_dbg.contains("223344"));
    assert!(!step_up_req_dbg.contains("77777-88888"));

    let step_up_resp = parse_step_up_response(
        r#"{"stepUpToken":"atrium-step-up-v1.SEGREDO","scope":"office:ownership","expiresAt":1900000000000}"#,
    )
    .expect("step-up resp");
    assert!(!format!("{step_up_resp:?}").contains("atrium-step-up-v1.SEGREDO"));
    let grant = StepUpGrant::from_response(step_up_resp, "office:ownership");
    assert!(!format!("{grant:?}").contains("atrium-step-up-v1.SEGREDO"));

    let pwd_req = PasswordChangeRequest::new("SenhaAntiga1!", "SenhaNova2!").expect("pwd req");
    let pwd_dbg = format!("{pwd_req:?}");
    assert!(!pwd_dbg.contains("SenhaAntiga1!"));
    assert!(!pwd_dbg.contains("SenhaNova2!"));

    let invite_resp = parse_create_invite_response(
        r#"{
            "invite": {"id":"inv-1","email":"novo@example.test","role":"associate","status":"pending","expiresAt":"2026-12-30T00:00:00Z","createdAt":"2026-12-19T00:00:00Z"},
            "inviteToken": "INVITE-SECRET-TOKEN-999"
        }"#,
    )
    .expect("invite resp");
    assert!(!format!("{invite_resp:?}").contains("INVITE-SECRET-TOKEN-999"));

    let cnis_req = CnisImportRequest::from_file("xlsx", "UEsDBBQAAAA=").expect("cnis file");
    assert!(!format!("{cnis_req:?}").contains("UEsDBBQAAAA="));
    let cnis_txt = CnisImportRequest::from_text("CPF 000.000.000-00 Salário 5000,00").expect("txt");
    assert!(!format!("{cnis_txt:?}").contains("000.000.000-00"));

    let run_req = CalculationRunRequest::new("cnis", r#"{"cpf":"000.000.000-00"}"#).expect("run");
    assert!(!format!("{run_req:?}").contains("000.000.000-00"));
    let run_resp =
        parse_calculation_run_response(r#"{"ok":true,"kind":"cnis","result":{"rmi":1234.56}}"#)
            .expect("run resp");
    assert!(!format!("{run_resp:?}").contains("1234.56"));

    let qr_uri = TotpQrPayload::OtpAuthUri("otpauth://totp/ATRIUM?secret=ABC".to_string());
    let qr_b32 = TotpQrPayload::Base32Secret("JBSWY3DPEHPK3PXP".to_string());
    assert!(!format!("{qr_uri:?}").contains("ABC"));
    assert!(!format!("{qr_b32:?}").contains("JBSWY3DPEHPK3PXP"));

    let mut app = App::default();
    app.auth_signed_in(admin_user(), Some("CSRF-APP-SECRET".to_string()));
    app.step_up_grant = Some(grant);
    app.mfa_enroll_challenge = Some(enroll);
    app.pending_invite_token = Some("INVITE-APP-SECRET".to_string());
    let app_dbg = format!("{app:?}");
    for secret in [
        "CSRF-APP-SECRET",
        "atrium-step-up-v1.SEGREDO",
        "ENROLL-SEGREDO-1",
        "JBSWY3DPEHPK3PXP",
        "INVITE-APP-SECRET",
    ] {
        assert!(!app_dbg.contains(secret), "vazou {secret} em App Debug");
    }
}

#[test]
fn contratos_json_e_campos_duplicados_snake_camel() {
    // Rejeita QR SVG/HTML em mfa/enroll e mfa/rotate.
    let svg_enroll = parse_mfa_enroll_response(
        r#"{"enrollToken":"tok","manualSecret":"SEG","otpauthUrl":"otpauth://totp/X?secret=SEG","qrDataUrl":"data:image/svg+xml;base64,PHN2Zz4="}"#,
    )
    .expect("enroll sem qr inválido");
    assert!(svg_enroll.qr_data_url.is_none());

    let disable_resp =
        parse_mfa_disable_response(r#"{"ok":true,"mfaEnabled":false}"#).expect("disable resp");
    assert!(!disable_resp.mfa_enabled);

    let pwd_resp =
        parse_password_change_response(r#"{"ok":true,"sessionsRevoked":3}"#).expect("pwd resp");
    assert_eq!(pwd_resp.sessions_revoked, 3);

    // Aceita ambos camelCase e snake_case sem erro de campo duplicado.
    let users = parse_admin_users(
        r#"{"users":[{
            "id":"u-2","username":"maria","displayName":"Maria Teste","display_name":"Legado",
            "email":"maria@example.test","role":"associate","status":"active",
            "mfaEnabled":true,"createdAt":1700000000000
        }]}"#,
    )
    .expect("users");
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].display_name, "Maria Teste");
    assert!(users[0].mfa_enabled);
    assert_eq!(users[0].created_at, "2023-11-14T22:13:20Z");

    let invites = parse_admin_invites(
        r#"{"invites":[{"id":"inv-1","email":"conv@example.test","role":"paralegal","status":"pending","expiresAt":"2026-12-30T00:00:00Z","createdAt":"2026-12-19T00:00:00Z"}]}"#,
    )
    .expect("invites");
    assert_eq!(invites.len(), 1);

    let revoked =
        parse_admin_invite_revoke_response(r#"{"ok":true,"revoked":true}"#).expect("revoke");
    assert!(revoked.revoked);
    assert_eq!(
        admin_invite_delete_path("inv/1"),
        "/api/admin/invites/inv%2F1"
    );
    assert_eq!(
        admin_user_status_path("u/1"),
        "/api/admin/users/u%2F1/status"
    );
    assert_eq!(admin_user_role_path("u/1"), "/api/admin/users/u%2F1/role");

    let mutated = parse_admin_user_mutation_response(
        r#"{"ok":true,"user":{"id":"u-2","username":"maria","displayName":"Maria","email":"m@example.test","role":"partner","status":"suspended","mfaEnabled":true,"createdAt":"2026-01-01"}}"#,
    )
    .expect("mutation");
    assert_eq!(mutated.user.expect("user").status, "suspended");

    let transfer = parse_ownership_transfer_response(
        r#"{"ok":true,"previousOwnerId":"u-1","newOwnerId":"u-2"}"#,
    )
    .expect("transfer");
    assert_eq!(transfer.new_owner_id, "u-2");

    let backups = parse_backups_list(
        r#"{"backups":[{"name":"backup-2026-12-19.enc","sizeBytes":2048,"createdAt":"2026-12-19T01:00:00Z"}]}"#,
    )
    .expect("backups");
    assert_eq!(backups[0].size_label(), "2 KiB");

    let created = parse_backup_create_response(
        r#"{"ok":true,"backup":{"name":"backup-novo.enc","sizeBytes":1048576,"createdAt":"2026-12-19T02:00:00Z"}}"#,
    )
    .expect("backup created");
    assert_eq!(created.backup.expect("b").size_label(), "1,0 MiB");

    let restored = parse_backup_restore_response(
        r#"{"ok":true,"restoredFrom":"backup-novo.enc","revision":"rev-9"}"#,
    )
    .expect("restored");
    assert_eq!(restored.revision, "rev-9");
    assert!(BackupRestoreRequest::new("../evil").is_err());
    assert!(BackupRestoreRequest::new("a/b").is_err());
    assert!(BackupRestoreRequest::new("backup-ok.enc").is_ok());

    assert!(CreateInviteRequest::new("invalido", "associate").is_err());
    assert!(OwnershipTransferRequest::new("").is_err());
    assert!(PasswordChangeRequest::new("abc", "abc").is_err());
    assert!(StepUpRequest::new("escopo:invalido", "senha", "", "").is_err());
}

#[test]
fn validacao_cnis_e_qr_totp_local() {
    assert_eq!(
        classify_cnis_file_name("pasta/extrato_cnis.XLSX"),
        Some(("extrato_cnis.XLSX".to_string(), "xlsx"))
    );
    assert_eq!(
        classify_cnis_file_name("cnis.pdf"),
        Some(("cnis.pdf".to_string(), "pdf"))
    );
    assert_eq!(
        classify_cnis_file_name("cnis.csv"),
        Some(("cnis.csv".to_string(), "csv"))
    );
    assert_eq!(
        classify_cnis_file_name("cnis.txt"),
        Some(("cnis.txt".to_string(), "text"))
    );
    assert!(classify_cnis_file_name("malicioso.html").is_none());
    assert!(classify_cnis_file_name("script.js").is_none());

    assert!(is_supported_qr_image("image/png", "qr.bin"));
    assert!(is_supported_qr_image("image/jpeg", "qr.jpg"));
    assert!(is_supported_qr_image("image/webp", "qr.webp"));
    assert!(!is_supported_qr_image("image/svg+xml", "qr.svg"));
    assert!(!is_supported_qr_image("text/html", "x.html"));

    assert_eq!(
        extract_totp_from_qr_payload("otpauth://totp/ATRIUM:a?secret=JBSWY3DPEHPK3PXP")
            .expect("uri")
            .kind(),
        QrTotpKind::OtpAuthUri
    );
    assert_eq!(
        extract_totp_from_qr_payload("jbsw y3dp-ehpk 3pxp")
            .expect("base32")
            .kind(),
        QrTotpKind::Base32Secret
    );
    assert!(extract_totp_from_qr_payload("https://evil.test/steal").is_err());
    assert!(extract_totp_from_qr_payload("<script>alert(1)</script>").is_err());
    assert!(extract_totp_from_qr_payload("ABC").is_err());
    assert!(extract_totp_from_qr_payload("otpauth://totp/bad\nline").is_err());
}

#[test]
fn telas_admin_e_backups_respeitam_papel_e_confirmacao_dupla() {
    assert_eq!(AccountTab::from_key("admin"), Some(AccountTab::Admin));
    assert_eq!(AccountTab::from_key("backups"), Some(AccountTab::Backups));

    // Visitante/demo: links ocultos na sidebar.
    let mut app = App::default();
    let html = render_app(&app);
    assert!(!html.contains("id=\"nav-administracao\""));
    assert!(!html.contains("id=\"nav-backups\""));

    // Usuário comum: links ocultos e acesso restrito mesmo se a aba for forçada.
    app.auth_signed_in(member_user(), Some("csrf-m".to_string()));
    assert!(!app.is_admin());
    app.open_account_tab(AccountTab::Admin);
    assert!(render_app(&app).contains("Acesso restrito a administradores"));
    app.open_account_tab(AccountTab::Backups);
    assert!(render_app(&app).contains("Acesso restrito a administradores"));
    app.open_account_tab(AccountTab::Account);
    let member_html = render_app(&app);
    assert!(!member_html.contains("id=\"nav-administracao\""));
    assert!(!member_html.contains("id=\"nav-backups\""));
    assert!(member_html.contains("mfa-enroll-start"));
    assert!(member_html.contains("password-change"));
    assert!(!member_html.contains("csrf-m"));

    // Administrador: links visíveis, inviteToken exibido uma vez e limpo no dismiss/logout.
    app.auth_signed_in(admin_user(), Some("csrf-a".to_string()));
    app.open_account_tab(AccountTab::Admin);
    app.admin_users = RemoteListState::Loaded(vec![atrium_ui::api::AdminUserItem {
        id: "u-2".to_string(),
        username: "maria".to_string(),
        display_name: "Maria Teste".to_string(),
        email: "maria@example.test".to_string(),
        role: "associate".to_string(),
        status: "active".to_string(),
        mfa_enabled: true,
        created_at: "2026-01-01".to_string(),
    }]);
    app.invite_created(
        atrium_ui::api::AdminInviteItem {
            id: "inv-1".to_string(),
            email: "novo@example.test".to_string(),
            role: "associate".to_string(),
            status: "pending".to_string(),
            expires_at: "2026-12-30".to_string(),
            created_at: "2026-12-19".to_string(),
        },
        "INVITE-ONCE-XYZ".to_string(),
    );
    app.request_ownership_transfer("u-2");
    let admin_html = render_app(&app);
    assert!(admin_html.contains("id=\"nav-administracao\""));
    assert!(admin_html.contains("id=\"nav-backups\""));
    assert!(admin_html.contains("INVITE-ONCE-XYZ"));
    assert!(admin_html.contains("ownership-confirm"));
    app.dismiss_invite_token();
    assert!(!render_app(&app).contains("INVITE-ONCE-XYZ"));

    // Backups: confirmação dupla desabilita botão até marcar checkbox.
    app.open_account_tab(AccountTab::Backups);
    app.backups_loaded(vec![atrium_ui::api::BackupEntry {
        name: "bkp-1.enc".to_string(),
        size_bytes: 512,
        created_at: "2026-12-19".to_string(),
    }]);
    app.request_backup_restore("bkp-1.enc");
    let bkp_html = render_app(&app);
    assert!(bkp_html.contains("id=\"backup-restore-execute\""));
    assert!(bkp_html.contains("backup-restore-execute\" class=\"button button-danger\" data-action=\"backup-restore-execute\" disabled"));
    app.set_backup_restore_confirmed(true);
    let bkp_html_ready = render_app(&app);
    assert!(!bkp_html_ready.contains("data-action=\"backup-restore-execute\" disabled"));

    // Step-up token: uso único, respeita escopo e expiração, limpo no logout.
    app.step_up_succeeded(
        atrium_ui::api::StepUpResponse {
            step_up_token: "STEP-UP-SECRET-VALUE".to_string(),
            scope: "backup:restore".to_string(),
            expires_at_ms: Some(1_900_000_000_000),
        },
        "backup:restore",
    );
    let html_with_grant = render_app(&app);
    assert!(!html_with_grant.contains("STEP-UP-SECRET-VALUE"));
    assert!(html_with_grant.contains("backup:restore"));
    assert!(app.take_step_up_token("office:ownership", 1_000).is_none());
    // Divergência de escopo também limpa o token.
    assert!(app.step_up_grant.is_none());

    app.step_up_succeeded(
        atrium_ui::api::StepUpResponse {
            step_up_token: "STEP-UP-SECRET-2".to_string(),
            scope: "backup:restore".to_string(),
            expires_at_ms: Some(500),
        },
        "backup:restore",
    );
    assert!(app.take_step_up_token("backup:restore", 500).is_none());

    app.step_up_succeeded(
        atrium_ui::api::StepUpResponse {
            step_up_token: "STEP-UP-SECRET-3".to_string(),
            scope: "backup:restore".to_string(),
            expires_at_ms: Some(5000),
        },
        "backup:restore",
    );
    assert_eq!(
        app.take_step_up_token("backup:restore", 1000).as_deref(),
        Some("STEP-UP-SECRET-3")
    );
    assert!(app.step_up_grant.is_none());

    // Logout limpa tudo.
    app.pending_invite_token = Some("INV-LEFTOVER".to_string());
    app.set_qr_totp_loaded(QrTotpKind::OtpAuthUri);
    app.auth_signed_out(None);
    assert!(app.pending_invite_token.is_none());
    assert!(app.step_up_grant.is_none());
    assert!(app.credential_qr_loaded_kind.is_none());
    assert!(matches!(app.admin_users, RemoteListState::NotLoaded));
    assert!(matches!(app.backups, RemoteListState::NotLoaded));
    assert!(matches!(app.cnis_state, CnisImportState::Idle));
    assert!(matches!(app.calc_run_state, CalcRunState::Idle));
}

#[test]
fn cnis_import_e_calculo_escapam_xss_e_tratam_404() {
    let mut app = App::default();
    app.navigate(Screen::Calculos);
    app.cnis_import_failed(&ApiError::NotFound("rota ausente".to_string()));
    let html_404 = render_app(&app);
    assert!(html_404.contains("404"));
    assert!(html_404.contains("Importação CNIS indisponível"));

    let imported = parse_cnis_import_response(
        r#"{
            "ok": true,
            "source": "<script>window.__xss=1</script>xlsx",
            "links": [{
                "employer": "<img src=x onerror=alert(1)>Empresa",
                "cnpj": "00.000.000/0001-00",
                "startDate": "2020-01-01",
                "endDate": "2024-12-31",
                "remuneracoes": [{}, {}],
                "indicadores": ["<b>PREC-MENOR-MIN</b>"]
            }],
            "warnings": ["<svg onload=alert(1)>aviso"]
        }"#,
    )
    .expect("cnis");
    app.cnis_import_completed(imported);
    let run = parse_calculation_run_response(
        r#"{"ok":true,"kind":"<script>x</script>cnis","result":{"note":"<script>bad()</script>"}}"#,
    )
    .expect("calc run");
    app.calc_run_completed(run);
    let html = render_app(&app);
    assert!(!html.contains("<script>window.__xss=1</script>"));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
    assert!(!html.contains("<svg onload=alert(1)>"));
    assert!(!html.contains("<script>bad()</script>"));
    assert!(html.contains("&lt;script&gt;window.__xss=1&lt;/script&gt;xlsx"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;Empresa"));
    assert!(html.contains("2 competência(s)"));
}

#[test]
fn qr_local_na_tela_de_credenciais_nao_expoe_segredo() {
    let mut app = App::default();
    app.navigate(Screen::Credenciais);
    app.set_qr_totp_loaded(QrTotpKind::OtpAuthUri);
    let html = render_app(&app);
    assert!(html.contains("credential-qr-file"));
    assert!(html.contains("credential-qr-paste"));
    assert!(html.contains("URI otpauth:// carregada em memória"));
    assert!(html.contains("data-action=\"credential-qr-clear\""));
    app.set_qr_totp_error("BarcodeDetector indisponível; cole manualmente.");
    let html_err = render_app(&app);
    assert!(html_err.contains("BarcodeDetector indisponível"));
}
