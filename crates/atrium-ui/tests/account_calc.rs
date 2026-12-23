//! Testes de integração da Onda 3 (`atrium-ui` Item 79):
//! - Gestão de conta, MFA (`enroll`/`verify`/`disable`/`rotate`), step-up e troca de senha;
//! - Administração de usuários, convites, papéis e transferência de titularidade;
//! - Painel de backup e restauração com confirmação dupla;
//! - Importação CNIS (XLSX/PDF/CSV/texto) e execução de cálculos no servidor;
//! - Validação de payload QR TOTP local (`BarcodeDetector`);
//! - Redação estrita de `Debug`, ausência de vazamento em HTML e fallback honesto `404`.

use atrium_ui::api::{
    admin_invite_delete_path, admin_user_role_path, admin_user_status_path,
    classify_cnis_file_name, extract_totp_from_qr_payload, is_session_expired_401,
    is_supported_qr_image, parse_admin_invite_revoke_response, parse_admin_invites,
    parse_admin_user_mutation_response, parse_admin_users, parse_backup_create_response,
    parse_backup_restore_response, parse_backups_list, parse_calculation_run_response,
    parse_cnis_import_response, parse_create_invite_response, parse_mfa_disable_response,
    parse_mfa_enroll_response, parse_mfa_rotate_response, parse_mfa_verify_response,
    parse_ownership_transfer_response, parse_password_change_response, parse_step_up_response,
    ApiError, AuthUser, BackupRestoreRequest, CalculationRunRequest, CnisImportRequest,
    CreateInviteRequest, MfaDisableRequest, MfaRotateRequest, MfaVerifyRequest,
    OwnershipTransferRequest, PasswordChangeRequest, QrTotpKind, ResetPasswordRequest,
    StepUpRequest, TotpQrPayload, MAX_CNIS_UPLOAD_BYTES,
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

    let rotate_start =
        MfaRotateRequest::start_totp_rotate("654321", "11111-22222").expect("rotate start");
    let rotate_start_dbg = format!("{rotate_start:?}");
    assert!(!rotate_start_dbg.contains("654321"));
    assert!(!rotate_start_dbg.contains("11111-22222"));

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
    assert!(disable_resp.csrf_token.is_none());
    let disable_rotated = parse_mfa_disable_response(
        r#"{"ok":true,"mfaEnabled":false,"csrfToken":"csrf-rotacionado"}"#,
    )
    .expect("disable com csrf");
    assert_eq!(
        disable_rotated.csrf_token.as_deref(),
        Some("csrf-rotacionado")
    );
    assert!(!format!("{disable_rotated:?}").contains("csrf-rotacionado"));

    let pwd_resp =
        parse_password_change_response(r#"{"ok":true,"sessionsRevoked":3}"#).expect("pwd resp");
    assert_eq!(pwd_resp.sessions_revoked, 3);
    assert!(pwd_resp.csrf_token.is_none());
    let pwd_rotated = parse_password_change_response(
        r#"{"ok":true,"sessionsRevoked":0,"csrfToken":"csrf-rotacionado"}"#,
    )
    .expect("pwd com csrf");
    assert_eq!(pwd_rotated.csrf_token.as_deref(), Some("csrf-rotacionado"));
    assert!(!format!("{pwd_rotated:?}").contains("csrf-rotacionado"));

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
    if let Some(user) = app.auth_user.as_mut() {
        user.mfa_enabled = Some(false);
    }
    let without_mfa = render_app(&app);
    assert!(without_mfa.contains("mfa-enroll-start"));
    assert!(!without_mfa.contains("mfa-disable-details"));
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
        office_role_id: "associate".to_string(),
        is_principal: false,
        status: "active".to_string(),
        mfa_enabled: true,
        created_at: "2026-01-01".to_string(),
    }]);
    app.invite_created(
        atrium_ui::api::AdminInviteItem {
            id: "inv-1".to_string(),
            email: "novo@example.test".to_string(),
            role: "associate".to_string(),
            office_role_id: "associate".to_string(),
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
    assert!(html_with_grant.contains("Identidade confirmada."));
    assert!(!html_with_grant.contains("backup:restore"));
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
    assert!(html_404.contains("A importação do CNIS não está disponível neste servidor"));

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
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;Empresa"));
    assert!(html.contains("<td data-label=\"Competências\">2</td>"));
}

#[test]
fn qr_local_na_tela_de_credenciais_nao_expoe_segredo() {
    let mut app = App::default();
    app.open_credentials_tab(atrium_ui::state::CredentialsTab::Create);
    app.set_qr_totp_loaded(QrTotpKind::OtpAuthUri);
    let html = render_app(&app);
    assert!(html.contains("credential-qr-file"));
    assert!(html.contains("credential-qr-paste"));
    assert!(!html.contains("WebAssembly"));
    assert!(html.contains("QR Code lido."));
    assert!(html.contains("data-action=\"credential-qr-clear\""));
    app.set_qr_totp_error("Não foi possível ler o QR; cole manualmente.");
    let html_err = render_app(&app);
    assert!(html_err.contains("Não foi possível ler o QR"));
}

#[test]
fn regressao_rev_b1_rotacao_mfa_alinhada_ao_servidor() {
    assert!(MfaRotateRequest::start_totp_rotate("", "").is_err());
    assert!(MfaRotateRequest::start_totp_rotate("12345", "").is_err());

    let start_code = MfaRotateRequest::start_totp_rotate("123456", "").expect("start com code");
    let start_code_json: serde_json::Value =
        serde_json::to_value(&start_code).expect("json start code");
    assert_eq!(start_code_json["action"], "totp");
    assert_eq!(start_code_json["code"], "123456");
    assert!(start_code_json.get("recoveryCode").is_none());

    let start_rec =
        MfaRotateRequest::start_totp_rotate("", "ABCD-EFGH").expect("start com recovery");
    let start_rec_json: serde_json::Value =
        serde_json::to_value(&start_rec).expect("json start rec");
    assert_eq!(start_rec_json["action"], "totp");
    assert_eq!(start_rec_json["recoveryCode"], "ABCD-EFGH");
    assert!(start_rec_json.get("code").is_none());

    let regen = MfaRotateRequest::regenerate_recovery_codes();
    let regen_json: serde_json::Value = serde_json::to_value(&regen).expect("json regen");
    assert_eq!(regen_json["action"], "recovery_codes");

    let confirm = MfaRotateRequest::confirm_rotate("ROT-TOK", "654321").expect("confirm");
    let confirm_json: serde_json::Value = serde_json::to_value(&confirm).expect("json confirm");
    assert_eq!(confirm_json["action"], "totp");
    assert_eq!(confirm_json["enrollToken"], "ROT-TOK");
    assert_eq!(confirm_json["code"], "654321");

    // A confirmação de identidade `account:mfa` já prova o segundo fator: o
    // início não repete o código, e o desafio usa POST /api/auth/mfa/verify.
    let start: serde_json::Value =
        serde_json::to_value(MfaRotateRequest::start_after_step_up()).expect("json start");
    assert_eq!(start, serde_json::json!({ "action": "totp" }));
    let mut app = App::default();
    app.auth_signed_in(
        AuthUser {
            mfa_enabled: Some(true),
            ..admin_user()
        },
        Some("csrf-rot".to_string()),
    );
    app.open_account_tab(AccountTab::Account);
    let html_start = render_app(&app);
    assert!(html_start.contains(r#"data-action="mfa-rotate-start""#));
    assert!(html_start.contains("Trocar autenticador"));

    let resp = parse_mfa_rotate_response(
        r#"{
            "ok": true,
            "enrollToken": "ROT-ENROLL-SRV",
            "manualSecret": "JBSWY3DPEHPK3PXP",
            "otpauthUrl": "otpauth://totp/ATRIUM:titular?secret=JBSWY3DPEHPK3PXP",
            "expiresAt": 1900000000000
        }"#,
    )
    .expect("rotate challenge");
    let challenge = resp.into_challenge().expect("challenge");
    assert!(challenge.is_rotation);
    app.mfa_enroll_started(challenge);
    let html_confirm = render_app(&app);
    assert!(html_confirm.contains(r#"data-form="mfa-verify""#));
    assert!(!html_confirm.contains(r#"data-form="mfa-rotate-confirm""#));
}

#[test]
fn regressao_rev_i1_office_role_is_principal_e_pending_approval() {
    // Payloads reais do AdminUserDto / AdminInviteDto em rust-server-account (3d782f1).
    let users = parse_admin_users(
        r#"{"users":[
            {
                "id": "u-owner",
                "username": "titular",
                "displayName": "Titular Real",
                "email": "titular@example.test",
                "role": "admin",
                "officeRoleId": "office_principal",
                "status": "active",
                "mfaEnabled": true,
                "isPrincipal": true,
                "createdAt": "2026-12-01T10:00:00Z"
            },
            {
                "id": "u-part",
                "username": "socia",
                "displayName": "Socia Teste",
                "email": "socia@example.test",
                "role": "collaborator",
                "officeRoleId": "partner",
                "status": "pending_approval",
                "mfaEnabled": false,
                "isPrincipal": false,
                "createdAt": "2026-12-10T10:00:00Z"
            }
        ]}"#,
    )
    .expect("admin users real dto");
    assert_eq!(users.len(), 2);
    assert!(users[0].is_principal_or_master());
    assert_eq!(users[0].effective_role(), "office_principal");
    assert!(!users[1].is_principal_or_master());
    assert_eq!(users[1].effective_role(), "partner");

    let invites = parse_admin_invites(
        r#"{"invites":[{
            "id": "inv-real",
            "email": "para@example.test",
            "role": "collaborator",
            "officeRoleId": "paralegal",
            "status": "pending",
            "expiresAt": 1900000000000,
            "createdAt": 1899999000000
        }]}"#,
    )
    .expect("admin invites real dto");
    assert_eq!(invites[0].effective_role(), "paralegal");

    let mut app = App::default();
    app.auth_signed_in(admin_user(), Some("csrf-i1".to_string()));
    app.open_account_tab(AccountTab::Admin);
    app.admin_users_loaded(users);
    app.admin_invites_loaded(invites);
    let html = render_app(&app);
    assert!(html.contains("Titular (protegido)"));
    assert!(html.contains("Sócio(a)"));
    assert!(html.contains("Paralegal"));
    assert!(html.contains(r#"<option value="" selected disabled>Pendente de aprovação</option>"#));
    assert!(html.contains(r#"<option value="partner" selected>Sócio(a)</option>"#));
    assert!(!html.contains(r#"<option value="active" selected>Ativo</option>"#));
}

#[test]
fn regressao_rev_i2_401_trusted_device_e_ownership_revoga_sessao() {
    assert!(is_session_expired_401(
        401,
        r#"{"code":"NOT_AUTHENTICATED","error":"Sessão necessária."}"#,
        true
    ));
    assert!(is_session_expired_401(
        401,
        r#"{"code":"UNAUTHENTICATED","error":"Sessão inválida."}"#,
        true
    ));
    assert!(!is_session_expired_401(
        401,
        r#"{"code":"INVALID_CREDENTIALS","error":"Senha incorreta."}"#,
        true
    ));
    assert!(!is_session_expired_401(
        401,
        r#"{"code":"INVALID_MFA_CODE","error":"Código inválido."}"#,
        true
    ));
    assert!(!is_session_expired_401(
        401,
        r#"{"code":"MFA_REQUIRED","error":"MFA obrigatório."}"#,
        true
    ));
    assert!(!is_session_expired_401(401, "{}", true));
    assert!(is_session_expired_401(401, "{}", false));
    assert!(!is_session_expired_401(
        403,
        r#"{"code":"NOT_AUTHENTICATED"}"#,
        false
    ));

    let mut app = App::default();
    app.auth_signed_in(admin_user(), Some("csrf-i2".to_string()));
    app.auth_trusted_device = true;
    app.password_changed(2);
    assert!(!app.auth_trusted_device);
    assert!(app
        .password_change_notice
        .as_deref()
        .is_some_and(|m| m.contains("sessões foram encerradas")));

    app.auth_trusted_device = true;
    app.ownership_transferred("u-partner");
    assert!(!app.is_authenticated());
    assert!(app.csrf_token.is_none());
    assert!(!app.auth_trusted_device);
    assert_eq!(app.api.authenticated, Some(false));
    assert!(app
        .auth_notice
        .as_deref()
        .is_some_and(|m| m.contains("Entre novamente")));
}

#[test]
fn regressao_rev_i3_e_s1_s2_s3_s4() {
    // I-3: limpar metadados do arquivo CNIS em begin_cnis_import e cnis_import_failed.
    let mut app = App {
        cnis_file_name: Some("extrato.pdf".to_string()),
        cnis_file_format: Some("pdf".to_string()),
        ..Default::default()
    };
    app.begin_cnis_import();
    assert!(app.cnis_file_name.is_none());
    assert!(app.cnis_file_format.is_none());

    app.cnis_file_name = Some("outro.xlsx".to_string());
    app.cnis_file_format = Some("xlsx".to_string());
    app.cnis_import_failed(&ApiError::NotFound("ausente".to_string()));
    assert!(app.cnis_file_name.is_none());
    assert!(app.cnis_file_format.is_none());

    // S-1: Debug de CnisImportResponse redige links.
    let cnis_resp = parse_cnis_import_response(
        r#"{
            "ok": true,
            "source": "pdf",
            "links": [{"employer": "Empregador PII Secreto", "cnpj": "12.345.678/0001-99"}],
            "warnings": ["aviso"]
        }"#,
    )
    .expect("cnis resp");
    let cnis_dbg = format!("{cnis_resp:?}");
    assert!(!cnis_dbg.contains("Empregador PII Secreto"));
    assert!(!cnis_dbg.contains("12.345.678/0001-99"));

    // S-2: MIME tem precedência sobre extensão; limite de base64 no CNIS.
    assert!(!is_supported_qr_image("image/svg+xml", "fake.png"));
    assert!(!is_supported_qr_image("text/html", "fake.jpg"));
    assert!(is_supported_qr_image("", "ok.png"));
    let oversized_b64 = "A".repeat(MAX_CNIS_UPLOAD_BYTES.div_ceil(3) * 4 + 4);
    assert!(CnisImportRequest::from_file("pdf", &oversized_b64).is_err());

    // S-3: modal de step-up deixa shell inert e rotula senha obrigatória.
    app.auth_signed_in(admin_user(), Some("csrf-s3".to_string()));
    app.open_step_up_modal("account:mfa");
    let modal_html = render_app(&app);
    assert!(modal_html.contains(r#"<label for="step-up-password">Senha</label>"#));
    assert!(modal_html.contains(r#"class="app-shell" inert>"#));
    assert!(modal_html.contains(r#"aria-label="Navegação rápida" inert>"#));
    // O escopo vai em campo oculto e nunca aparece como escolha.
    assert!(!modal_html.contains("<select id=\"step-up-scope\""));
    for scope in atrium_ui::api::STEP_UP_SCOPES {
        app.open_step_up_modal_for(scope, "Confirme sua identidade para continuar.");
        assert!(render_app(&app).contains(&format!(
            r#"<input type="hidden" id="step-up-scope" name="scope" value="{scope}">"#
        )));
    }

    // Classe 4: escopos admin:users e backup:create aceitos e prompt natural renderizado.
    assert!(StepUpRequest::new("admin:users", "SenhaForte#1", "", "").is_ok());
    assert!(StepUpRequest::new("backup:create", "SenhaForte#1", "", "").is_ok());
    app.open_step_up_modal_for(
        "admin:users",
        "Confirme sua identidade para alterar o papel do usuário.",
    );
    let prompt_html = render_app(&app);
    assert!(prompt_html.contains("Confirme sua identidade para alterar o papel do usuário."));
    assert!(prompt_html.contains(r#"value="admin:users""#));

    // S-4: ResetPasswordRequest serializa newPassword.
    let reset = ResetPasswordRequest {
        token: "TOK-RESET-SEGREDO".to_string(),
        new_password: "NovaSenhaForte1!".to_string(),
    };
    let reset_json: serde_json::Value = serde_json::to_value(&reset).expect("reset json");
    assert_eq!(reset_json["newPassword"], "NovaSenhaForte1!");
    assert!(reset_json.get("password").is_none());
    let reset_dbg = format!("{reset:?}");
    assert!(!reset_dbg.contains("TOK-RESET-SEGREDO"));
    assert!(!reset_dbg.contains("NovaSenhaForte1!"));
}

#[test]
fn r16_r17_sessao_rotacionada_troca_csrf_e_descarta_step_up_sem_deslogar() {
    let mut app = App::default();
    // Sem sessão local, uma resposta atrasada não pode instalar CSRF.
    app.session_rotated(Some("csrf-tardio".to_string()));
    assert!(app.csrf_token.is_none());

    app.auth_signed_in(admin_user(), Some("csrf-antigo".to_string()));
    let epoch = app.auth_epoch;
    let grant = parse_step_up_response(
        r#"{"stepUpToken":"prova-antiga","scope":"admin:users","expiresAtMs":9999999999999}"#,
    )
    .expect("step-up");
    app.step_up_succeeded(grant, "admin:users");
    assert!(app.has_valid_step_up("admin:users", 1));

    // Servidor antigo, sem rotação: nada muda.
    app.session_rotated(None);
    app.session_rotated(Some("  ".to_string()));
    assert_eq!(app.csrf_token.as_deref(), Some("csrf-antigo"));
    assert!(app.has_valid_step_up("admin:users", 1));

    app.session_rotated(Some("csrf-novo".to_string()));
    assert_eq!(app.csrf_token.as_deref(), Some("csrf-novo"));
    assert!(!app.has_valid_step_up("admin:users", 1));
    assert!(app.is_authenticated());
    assert_eq!(app.auth_epoch, epoch, "a identidade não mudou");
}
