//! Contratos HTTP ponta a ponta em memória (`atrium-server` + DTOs reais de
//! `atrium-ui`) e proptests Wave 3 cobrindo conta, MFA, step-up, rotação sem
//! avançar 30s, troca/esqueci/redefinição de senha, convites, papéis
//! `lawyer` ↔ `staff`, transferência de titularidade (revogando
//! `keller_trusted`), persistência fail-closed de `sessions.enc.json` e zero
//! vazamento de segredos em `Debug`/respostas.
//!
//! Todos os dados são 100% sintéticos.

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use atrium_qa::wave3_fixtures::{synthetic_png_data_url, WAVE3_NOW_MS};
use atrium_security::{base64_decode, base64_encode, generate_totp, totp_counter_at};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router_with_ports, CoreStateValidator, PasswordResetDelivery, PasswordResetMessage,
    SecurityAuthService, ServerConfig, StorageStateRepository, PASSWORD_RESET_PUBLIC_MESSAGE,
    SESSIONS_SNAPSHOT_FILE_NAME,
};
use atrium_ui::api::{
    parse_admin_invite_revoke_response, parse_admin_invites, parse_admin_user_mutation_response,
    parse_admin_users, parse_cnis_import_response, parse_create_invite_response,
    parse_mfa_disable_response, parse_mfa_enroll_response, parse_mfa_rotate_response,
    parse_mfa_verify_response, parse_ownership_transfer_response, parse_password_change_response,
    parse_step_up_response, CnisImportResponse, CreateInviteResponse, MfaDisableRequest,
    MfaEnrollChallenge, MfaRotateRequest, MfaRotateResponse, MfaVerifyRequest, MfaVerifyResponse,
    PasswordChangeRequest, StepUpRequest, StepUpResponse,
};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use proptest::prelude::*;
use serde_json::{json, Value};
use tower::ServiceExt;

const ENC_KEY_A: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const ENC_KEY_B: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const SESSION_SECRET: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const ADMIN_USER: &str = "admin_qa";
const ADMIN_PASS_1: &str = "Senha-Inicial-QA-2026!";
const ADMIN_PASS_2: &str = "Senha-Trocada-QA-2027!";
const ADMIN_PASS_3: &str = "Senha-Reset-A-QA-2028!";
const ADMIN_PASS_4: &str = "Senha-Reset-B-QA-2029!";
const INVITEE_PASS: &str = "Senha-Convidada-QA-2026!";

#[derive(Debug)]
struct ManualClock(AtomicI64);

impl ManualClock {
    fn new(ms: i64) -> Self {
        Self(AtomicI64::new(ms))
    }

    fn advance_ms(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst).max(0) as u64
    }
}

#[derive(Default)]
struct ResetSink(Mutex<Vec<PasswordResetMessage>>);

impl ResetSink {
    fn take_last(&self) -> Option<PasswordResetMessage> {
        self.0.lock().expect("lock sink").pop()
    }
}

impl PasswordResetDelivery for ResetSink {
    fn deliver(&self, message: PasswordResetMessage) {
        self.0.lock().expect("lock sink").push(message);
    }
}

struct HttpResp {
    status: StatusCode,
    cookies: Vec<String>,
    body: String,
    retry_after: Option<String>,
}

impl HttpResp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("JSON válido")
    }

    fn cookie_pair(&self, target: &str) -> Option<String> {
        self.cookies.iter().find_map(|raw| {
            let pair = raw.split(';').next()?.trim();
            let (name, value) = pair.split_once('=')?;
            (name == target && !value.is_empty()).then(|| pair.to_string())
        })
    }

    fn clears_cookie(&self, target: &str) -> bool {
        self.cookies.iter().any(|raw| {
            let lower = raw.to_ascii_lowercase();
            raw.starts_with(&format!("{target}="))
                && (lower.contains("max-age=0") || raw.starts_with(&format!("{target}=;")))
        })
    }
}

async fn send_req(
    router: &Router,
    method: &str,
    uri: &str,
    peer: Option<SocketAddr>,
    headers: &[(&str, &str)],
    body: Option<&Value>,
) -> HttpResp {
    let mut builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).expect("method"))
        .uri(uri);
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        builder = builder.header(*k, *v);
    }
    let bytes = match body {
        Some(v) => {
            if !has_ct {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
            }
            serde_json::to_vec(v).expect("ser json")
        }
        None => Vec::new(),
    };
    let mut req = builder.body(Body::from(bytes)).expect("req");
    if let Some(addr) = peer {
        req.extensions_mut().insert(ConnectInfo(addr));
    }
    let resp = router.clone().oneshot(req).await.expect("resp");
    let status = resp.status();
    let retry_after = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let cookies = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let raw = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("body");
    HttpResp {
        status,
        cookies,
        body: String::from_utf8_lossy(&raw).into_owned(),
        retry_after,
    }
}

fn build_server(
    data_dir: &Path,
    enc_key: &str,
    clock: Arc<ManualClock>,
    sink: Option<Arc<ResetSink>>,
) -> Result<Router, atrium_server::BuildError> {
    let mut cfg = ServerConfig::new(data_dir.to_path_buf(), data_dir.join("ui"));
    cfg.bind_addr = "127.0.0.1:0".parse().expect("bind");
    cfg = cfg.with_encryption_key(enc_key).expect("enc key");
    cfg = cfg
        .with_session_secret(SESSION_SECRET)
        .expect("sess secret");
    let repo = StorageStateRepository::new(
        &cfg.data_dir,
        cfg.encryption_key()?,
        cfg.version.clone(),
        Default::default(),
    )?;
    repo.init()?;
    let mut auth = SecurityAuthService::new(
        &cfg.data_dir,
        cfg.encryption_key()?,
        cfg.session_secret_bytes().expect("session secret").to_vec(),
        clock.clone(),
    )?;
    if let Some(s) = sink {
        auth = auth.with_password_reset_delivery(s);
    }
    Ok(build_router_with_ports(
        cfg,
        Arc::new(repo),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
    ))
}

#[tokio::test]
async fn fluxo_completo_conta_mfa_step_up_rotate_senha_convite_papeis_e_ownership() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir");
    let clock = Arc::new(ManualClock::new(WAVE3_NOW_MS));
    let sink = Arc::new(ResetSink::default());
    let router =
        build_server(&data_dir, ENC_KEY_A, clock.clone(), Some(sink.clone())).expect("router");
    let ua = "AtriumQaWave3/1.0";

    // 1. Setup inicial sem MFA (skipMfa).
    let setup = send_req(
        &router,
        "POST",
        "/api/auth/setup",
        None,
        &[],
        Some(&json!({
            "username": ADMIN_USER,
            "displayName": "Titular Sintética QA",
            "email": "titular@example.test",
            "password": ADMIN_PASS_1,
            "confirmPassword": ADMIN_PASS_1
        })),
    )
    .await;
    assert_eq!(setup.status, StatusCode::OK, "setup: {}", setup.body);
    let setup_token = setup.json()["setupToken"]
        .as_str()
        .expect("setupToken")
        .to_string();
    let verify_setup = send_req(
        &router,
        "POST",
        "/api/auth/setup/verify",
        None,
        &[],
        Some(&json!({ "setupToken": setup_token, "skipMfa": true })),
    )
    .await;
    assert_eq!(verify_setup.status, StatusCode::OK);

    // 2. Login inicial: mfaEnabled == false e emite keller_trusted.
    let login1 = send_req(
        &router,
        "POST",
        "/api/auth/login",
        None,
        &[("user-agent", ua)],
        Some(&json!({
            "username": ADMIN_USER,
            "password": ADMIN_PASS_1,
            "trustBrowser": true
        })),
    )
    .await;
    assert_eq!(login1.status, StatusCode::OK, "login1: {}", login1.body);
    assert_eq!(login1.json()["user"]["mfaEnabled"], false);
    let cookie = login1
        .cookie_pair("atrium_session")
        .expect("session cookie");
    let csrf = login1.json()["csrfToken"]
        .as_str()
        .expect("csrf")
        .to_string();
    let trusted_before = login1
        .cookie_pair("keller_trusted")
        .expect("keller_trusted cookie");

    // 3. mfa/enroll -> parser real atrium-ui!
    let enroll_resp = send_req(
        &router,
        "POST",
        "/api/auth/mfa/enroll",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({})),
    )
    .await;
    assert_eq!(
        enroll_resp.status,
        StatusCode::OK,
        "enroll: {}",
        enroll_resp.body
    );
    let enroll = parse_mfa_enroll_response(&enroll_resp.body).expect("UI parse_mfa_enroll");
    assert!(!enroll.enroll_token.is_empty());
    assert!(!enroll.manual_secret.is_empty());
    let enroll_dbg = format!("{enroll:?}");
    assert!(!enroll_dbg.contains(&enroll.enroll_token));
    assert!(!enroll_dbg.contains(&enroll.manual_secret));

    // 4. mfa/verify -> parser real atrium-ui! Limpa keller_trusted.
    let code1 =
        generate_totp(&enroll.manual_secret, totp_counter_at(clock.now_unix_ms())).expect("totp 1");
    let mfa_verify_resp = send_req(
        &router,
        "POST",
        "/api/auth/mfa/verify",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "enrollToken": enroll.enroll_token,
            "code": code1
        })),
    )
    .await;
    assert_eq!(
        mfa_verify_resp.status,
        StatusCode::OK,
        "mfa/verify: {}",
        mfa_verify_resp.body
    );
    assert!(mfa_verify_resp.clears_cookie("keller_trusted"));
    let mfa_verify = parse_mfa_verify_response(&mfa_verify_resp.body).expect("UI parse_mfa_verify");
    assert!(mfa_verify.mfa_enabled);
    assert_eq!(mfa_verify.recovery_codes.len(), 8);

    // Trusted browser anterior deixou de ser reconhecido.
    let status_old_trusted = send_req(
        &router,
        "GET",
        "/api/auth/status",
        None,
        &[("cookie", &trusted_before), ("user-agent", ua)],
        None,
    )
    .await;
    assert_eq!(status_old_trusted.json()["trustedDevice"], false);

    // Login com MFA agora reporta mfaEnabled == true.
    clock.advance_ms(30_000);
    let login_code = generate_totp(&enroll.manual_secret, totp_counter_at(clock.now_unix_ms()))
        .expect("totp login");
    let login2 = send_req(
        &router,
        "POST",
        "/api/auth/login",
        None,
        &[("user-agent", ua)],
        Some(&json!({
            "username": ADMIN_USER,
            "password": ADMIN_PASS_1,
            "code": login_code,
            "trustBrowser": true
        })),
    )
    .await;
    assert_eq!(login2.status, StatusCode::OK, "login2: {}", login2.body);
    assert_eq!(login2.json()["user"]["mfaEnabled"], true);
    let cookie = login2.cookie_pair("atrium_session").expect("session 2");
    let csrf = login2.json()["csrfToken"]
        .as_str()
        .expect("csrf 2")
        .to_string();
    let trusted_after_mfa = login2
        .cookie_pair("keller_trusted")
        .expect("trusted after mfa");

    // 5. step-up + mfa/rotate SEM avançar 30s!
    clock.advance_ms(30_000);
    let same_step = generate_totp(&enroll.manual_secret, totp_counter_at(clock.now_unix_ms()))
        .expect("totp step-up");
    let su_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "account:mfa",
            "password": ADMIN_PASS_1,
            "code": same_step
        })),
    )
    .await;
    assert_eq!(su_resp.status, StatusCode::OK, "step-up: {}", su_resp.body);
    let step_up = parse_step_up_response(&su_resp.body).expect("UI parse_step_up");
    assert_eq!(step_up.scope, "account:mfa");
    assert!(!format!("{step_up:?}").contains(&step_up.step_up_token));

    // Chama mfa/rotate action="totp" com o MESMO código no MESMO instante (zero avanço de 30s!).
    let rotate_begin_resp = send_req(
        &router,
        "POST",
        "/api/auth/mfa/rotate",
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &step_up.step_up_token),
        ],
        Some(&json!({ "action": "totp", "code": same_step })),
    )
    .await;
    assert_eq!(
        rotate_begin_resp.status,
        StatusCode::OK,
        "rotate sem avançar 30s: {}",
        rotate_begin_resp.body
    );
    let rot_begin =
        parse_mfa_rotate_response(&rotate_begin_resp.body).expect("UI parse_mfa_rotate begin");
    let rot_begin_dbg = format!("{rot_begin:?}");
    let rot_challenge = rot_begin.into_challenge().expect("into_challenge");
    assert!(!rot_challenge.enroll_token.is_empty());
    assert!(!rot_challenge.manual_secret.is_empty());
    assert!(!rot_begin_dbg.contains(&rot_challenge.manual_secret));

    // Avança 1 janela TOTP antes de confirmar o novo segredo para preservar a monotonicidade
    // anti-replay do `TotpReplayGuard` em `confirm_mfa_enroll` (step-up -> rotate acima não avançou 30s).
    clock.advance_ms(30_000);
    let new_secret_code = generate_totp(
        &rot_challenge.manual_secret,
        totp_counter_at(clock.now_unix_ms()),
    )
    .expect("totp novo");
    let rotate_confirm_resp = send_req(
        &router,
        "POST",
        "/api/auth/mfa/rotate",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "action": "confirm",
            "enrollToken": rot_challenge.enroll_token,
            "code": new_secret_code
        })),
    )
    .await;
    assert_eq!(
        rotate_confirm_resp.status,
        StatusCode::OK,
        "rotate confirm: {}",
        rotate_confirm_resp.body
    );
    assert!(rotate_confirm_resp.clears_cookie("keller_trusted"));
    let rot_confirm =
        parse_mfa_rotate_response(&rotate_confirm_resp.body).expect("UI parse_mfa_rotate confirm");
    assert!(rot_confirm.ok);
    assert_eq!(rot_confirm.recovery_codes.len(), 8);
    let active_secret = rot_challenge.manual_secret.clone();

    // 6. password/change (exige step-up account:password) -> parser real atrium-ui!
    clock.advance_ms(30_000);
    let pw_su_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp pw su");
    let pw_su_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "account:password",
            "password": ADMIN_PASS_1,
            "code": pw_su_code
        })),
    )
    .await;
    assert_eq!(pw_su_resp.status, StatusCode::OK, "{}", pw_su_resp.body);
    let pw_su_token = parse_step_up_response(&pw_su_resp.body)
        .expect("parse step-up")
        .step_up_token;
    let pw_change_resp = send_req(
        &router,
        "POST",
        "/api/auth/password/change",
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &pw_su_token),
        ],
        Some(&json!({
            "currentPassword": ADMIN_PASS_1,
            "newPassword": ADMIN_PASS_2
        })),
    )
    .await;
    assert_eq!(
        pw_change_resp.status,
        StatusCode::OK,
        "password/change: {}",
        pw_change_resp.body
    );
    let pw_change =
        parse_password_change_response(&pw_change_resp.body).expect("UI parse_password_change");
    assert!(pw_change.ok);
    let new_csrf = pw_change.csrf_token.expect("csrf da sessão rotacionada");
    assert_ne!(new_csrf, csrf);
    assert_eq!(
        pw_change_resp.json()["csrfToken"].as_str(),
        Some(new_csrf.as_str())
    );

    // 7. password/forgot (anti-enumeração + throttle por IP).
    let peer_a: SocketAddr = "198.51.100.10:40000".parse().expect("peer A");
    let peer_b: SocketAddr = "198.51.100.20:40000".parse().expect("peer B");
    let forgot_existing = send_req(
        &router,
        "POST",
        "/api/auth/password/forgot",
        Some(peer_a),
        &[],
        Some(&json!({ "identifier": "titular@example.test" })),
    )
    .await;
    let forgot_missing = send_req(
        &router,
        "POST",
        "/api/auth/password/forgot",
        Some(peer_a),
        &[],
        Some(&json!({ "identifier": "inexistente@example.test" })),
    )
    .await;
    assert_eq!(forgot_existing.status, StatusCode::OK);
    assert_eq!(forgot_missing.status, StatusCode::OK);
    assert_eq!(forgot_existing.json(), forgot_missing.json());
    assert_eq!(
        forgot_existing.json()["message"],
        PASSWORD_RESET_PUBLIC_MESSAGE
    );
    let token_reset_1 = sink
        .take_last()
        .expect("token reset 1")
        .token
        .expose_secret()
        .to_string();
    assert!(!forgot_existing.body.contains(&token_reset_1));

    // 8. password/reset com "newPassword" e depois com alias "password".
    let reset_a = send_req(
        &router,
        "POST",
        "/api/auth/password/reset",
        None,
        &[],
        Some(&json!({
            "token": token_reset_1,
            "newPassword": ADMIN_PASS_3
        })),
    )
    .await;
    assert_eq!(
        reset_a.status,
        StatusCode::OK,
        "reset newPassword: {}",
        reset_a.body
    );

    // Novo token para validar alias "password".
    let forgot_2 = send_req(
        &router,
        "POST",
        "/api/auth/password/forgot",
        Some(peer_b),
        &[],
        Some(&json!({ "identifier": "titular@example.test" })),
    )
    .await;
    assert_eq!(forgot_2.status, StatusCode::OK);
    let token_reset_2 = sink
        .take_last()
        .expect("token reset 2")
        .token
        .expose_secret()
        .to_string();
    let reset_b = send_req(
        &router,
        "POST",
        "/api/auth/password/reset",
        None,
        &[],
        Some(&json!({
            "token": token_reset_2,
            "password": ADMIN_PASS_4
        })),
    )
    .await;
    assert_eq!(
        reset_b.status,
        StatusCode::OK,
        "reset alias password: {}",
        reset_b.body
    );

    // Uso único: repetir token_reset_2 falha.
    let reset_replay = send_req(
        &router,
        "POST",
        "/api/auth/password/reset",
        None,
        &[],
        Some(&json!({
            "token": token_reset_2,
            "password": ADMIN_PASS_4
        })),
    )
    .await;
    assert_ne!(reset_replay.status, StatusCode::OK);

    // Throttle por IP no forgot: spray do mesmo IP bloqueia com 429 + retry-after.
    let spray_peer: SocketAddr = "198.51.100.99:50000".parse().expect("spray");
    let mut got_429 = false;
    for idx in 0..25 {
        let r = send_req(
            &router,
            "POST",
            "/api/auth/password/forgot",
            Some(spray_peer),
            &[],
            Some(&json!({ "identifier": format!("spray-{idx}@example.test") })),
        )
        .await;
        if r.status == StatusCode::TOO_MANY_REQUESTS {
            assert!(r.retry_after.is_some());
            got_429 = true;
            break;
        }
    }
    assert!(got_429, "forgot deve aplicar throttle por IP (429)");

    // Login com nova senha pós-reset + novo MFA + trusted browser para validar revogação no transfer.
    clock.advance_ms(30_000);
    let post_reset_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let relogin = send_req(
        &router,
        "POST",
        "/api/auth/login",
        None,
        &[("user-agent", ua)],
        Some(&json!({
            "username": ADMIN_USER,
            "password": ADMIN_PASS_4,
            "code": post_reset_code,
            "trustBrowser": true
        })),
    )
    .await;
    assert_eq!(relogin.status, StatusCode::OK, "relogin: {}", relogin.body);
    let cookie = relogin.cookie_pair("atrium_session").expect("session 3");
    let csrf = relogin.json()["csrfToken"]
        .as_str()
        .expect("csrf 3")
        .to_string();
    let trusted_pre_transfer = relogin
        .cookie_pair("keller_trusted")
        .expect("trusted pre transfer");
    // Confirma que o cookie antigo pré-rotação não funciona.
    let old_chk = send_req(
        &router,
        "GET",
        "/api/auth/status",
        None,
        &[("cookie", &trusted_after_mfa), ("user-agent", ua)],
        None,
    )
    .await;
    assert_eq!(old_chk.json()["trustedDevice"], false);

    // 9. Convite + listagem + revogação + aceite (com step-up admin:users e parsers reais atrium-ui).
    clock.advance_ms(30_000);
    let inv1_su_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp inv1 su");
    let inv1_su_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "admin:users",
            "password": ADMIN_PASS_4,
            "code": inv1_su_code
        })),
    )
    .await;
    assert_eq!(inv1_su_resp.status, StatusCode::OK, "{}", inv1_su_resp.body);
    let inv1_su_token = parse_step_up_response(&inv1_su_resp.body)
        .expect("parse step-up")
        .step_up_token;
    let revoke_inv_resp = send_req(
        &router,
        "POST",
        "/api/admin/invites",
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &inv1_su_token),
        ],
        Some(&json!({ "email": "revogar@example.test", "role": "paralegal" })),
    )
    .await;
    assert_eq!(revoke_inv_resp.status, StatusCode::CREATED);
    let revoke_inv = parse_create_invite_response(&revoke_inv_resp.body).expect("parse invite 1");
    let revoked_resp = send_req(
        &router,
        "DELETE",
        &format!("/api/admin/invites/{}", revoke_inv.invite.id),
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        None,
    )
    .await;
    assert_eq!(revoked_resp.status, StatusCode::OK);
    assert!(
        parse_admin_invite_revoke_response(&revoked_resp.body)
            .expect("parse revoke")
            .ok
    );

    clock.advance_ms(30_000);
    let inv2_su_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp inv2 su");
    let inv2_su_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "admin:users",
            "password": ADMIN_PASS_4,
            "code": inv2_su_code
        })),
    )
    .await;
    assert_eq!(inv2_su_resp.status, StatusCode::OK, "{}", inv2_su_resp.body);
    let inv2_su_token = parse_step_up_response(&inv2_su_resp.body)
        .expect("parse step-up")
        .step_up_token;
    let inv_resp = send_req(
        &router,
        "POST",
        "/api/admin/invites",
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &inv2_su_token),
        ],
        Some(&json!({ "email": "advogada@example.test", "role": "associate" })),
    )
    .await;
    assert_eq!(
        inv_resp.status,
        StatusCode::CREATED,
        "invite: {}",
        inv_resp.body
    );
    let created_inv = parse_create_invite_response(&inv_resp.body).expect("UI parse_create_invite");
    assert!(!format!("{created_inv:?}").contains(&created_inv.invite_token));

    let invites_list_resp = send_req(
        &router,
        "GET",
        "/api/admin/invites",
        None,
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(invites_list_resp.status, StatusCode::OK);
    let invites_list =
        parse_admin_invites(&invites_list_resp.body).expect("UI parse_admin_invites");
    assert!(invites_list.iter().any(|i| i.id == created_inv.invite.id));

    let accept_resp = send_req(
        &router,
        "POST",
        "/api/auth/invite/accept",
        None,
        &[],
        Some(&json!({
            "inviteToken": created_inv.invite_token,
            "username": "advogada_qa",
            "displayName": "Advogada Convidada QA",
            "password": INVITEE_PASS
        })),
    )
    .await;
    assert_eq!(
        accept_resp.status,
        StatusCode::CREATED,
        "accept: {}",
        accept_resp.body
    );
    let target_user_id = accept_resp.json()["user"]["id"]
        .as_str()
        .expect("target id")
        .to_string();

    // 10. Troca de papel associate (lawyer) -> paralegal (staff) -> associate (lawyer).
    clock.advance_ms(30_000);
    let role1_su_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp role1");
    let role1_su_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "admin:users",
            "password": ADMIN_PASS_4,
            "code": role1_su_code
        })),
    )
    .await;
    assert_eq!(
        role1_su_resp.status,
        StatusCode::OK,
        "{}",
        role1_su_resp.body
    );
    let role1_su_token = parse_step_up_response(&role1_su_resp.body)
        .expect("parse step-up")
        .step_up_token;
    let to_staff = send_req(
        &router,
        "POST",
        &format!("/api/admin/users/{target_user_id}/role"),
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &role1_su_token),
        ],
        Some(&json!({ "role": "paralegal" })),
    )
    .await;
    assert_eq!(
        to_staff.status,
        StatusCode::OK,
        "to staff: {}",
        to_staff.body
    );
    assert_eq!(to_staff.json()["user"]["role"], "collaborator");
    assert_eq!(to_staff.json()["user"]["officeRoleId"], "paralegal");
    let staff_mut = parse_admin_user_mutation_response(&to_staff.body).expect("parse role staff");
    assert_eq!(staff_mut.user.expect("user").effective_role(), "paralegal");

    clock.advance_ms(30_000);
    let role2_su_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp role2");
    let role2_su_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "admin:users",
            "password": ADMIN_PASS_4,
            "code": role2_su_code
        })),
    )
    .await;
    assert_eq!(
        role2_su_resp.status,
        StatusCode::OK,
        "{}",
        role2_su_resp.body
    );
    let role2_su_token = parse_step_up_response(&role2_su_resp.body)
        .expect("parse step-up")
        .step_up_token;
    let to_lawyer = send_req(
        &router,
        "POST",
        &format!("/api/admin/users/{target_user_id}/role"),
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &role2_su_token),
        ],
        Some(&json!({ "role": "associate" })),
    )
    .await;
    assert_eq!(
        to_lawyer.status,
        StatusCode::OK,
        "to lawyer: {}",
        to_lawyer.body
    );
    assert_eq!(to_lawyer.json()["user"]["role"], "collaborator");
    assert_eq!(to_lawyer.json()["user"]["officeRoleId"], "associate");
    let lawyer_mut =
        parse_admin_user_mutation_response(&to_lawyer.body).expect("parse role lawyer");
    assert_eq!(lawyer_mut.user.expect("user").effective_role(), "associate");

    let users_resp = send_req(
        &router,
        "GET",
        "/api/admin/users",
        None,
        &[("cookie", &cookie)],
        None,
    )
    .await;
    assert_eq!(users_resp.status, StatusCode::OK);
    let users = parse_admin_users(&users_resp.body).expect("UI parse_admin_users");
    assert_eq!(users.len(), 2);

    // 11. ownership/transfer com step-up office:ownership -> revoga keller_trusted!
    clock.advance_ms(30_000);
    let su_owner_code =
        generate_totp(&active_secret, totp_counter_at(clock.now_unix_ms())).expect("totp owner");
    let su_owner_resp = send_req(
        &router,
        "POST",
        "/api/auth/step-up",
        None,
        &[("cookie", &cookie), ("x-csrf-token", &csrf)],
        Some(&json!({
            "scope": "office:ownership",
            "password": ADMIN_PASS_4,
            "code": su_owner_code
        })),
    )
    .await;
    assert_eq!(
        su_owner_resp.status,
        StatusCode::OK,
        "su owner: {}",
        su_owner_resp.body
    );
    let su_owner = parse_step_up_response(&su_owner_resp.body).expect("parse su owner");

    let transfer_resp = send_req(
        &router,
        "POST",
        "/api/admin/ownership/transfer",
        None,
        &[
            ("cookie", &cookie),
            ("x-csrf-token", &csrf),
            ("x-step-up-token", &su_owner.step_up_token),
        ],
        Some(&json!({ "targetUserId": target_user_id })),
    )
    .await;
    assert_eq!(
        transfer_resp.status,
        StatusCode::OK,
        "ownership/transfer: {}",
        transfer_resp.body
    );
    assert!(
        transfer_resp.clears_cookie("keller_trusted"),
        "transfer deve limpar keller_trusted"
    );
    let transferred = parse_ownership_transfer_response(&transfer_resp.body)
        .expect("UI parse_ownership_transfer");
    assert_eq!(transferred.new_owner_id, target_user_id);

    let after_transfer_status = send_req(
        &router,
        "GET",
        "/api/auth/status",
        None,
        &[("cookie", &trusted_pre_transfer), ("user-agent", ua)],
        None,
    )
    .await;
    assert_eq!(after_transfer_status.json()["trustedDevice"], false);
}

#[tokio::test]
async fn sessions_enc_json_persiste_em_reinicio_e_falha_fechado_em_chave_errada_ou_corrupcao() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).expect("mkdir");
    let clock = Arc::new(ManualClock::new(WAVE3_NOW_MS));
    let ua = "AtriumRestartUA/1.0";

    let router1 = build_server(&data_dir, ENC_KEY_A, clock.clone(), None).expect("router1");
    let setup = send_req(
        &router1,
        "POST",
        "/api/auth/setup",
        None,
        &[],
        Some(&json!({
            "username": ADMIN_USER,
            "displayName": "Titular Restart",
            "email": "restart@example.test",
            "password": ADMIN_PASS_1,
            "confirmPassword": ADMIN_PASS_1
        })),
    )
    .await;
    let setup_token = setup.json()["setupToken"]
        .as_str()
        .expect("tok")
        .to_string();
    send_req(
        &router1,
        "POST",
        "/api/auth/setup/verify",
        None,
        &[],
        Some(&json!({ "setupToken": setup_token, "skipMfa": true })),
    )
    .await;
    let login = send_req(
        &router1,
        "POST",
        "/api/auth/login",
        None,
        &[("user-agent", ua)],
        Some(&json!({
            "username": ADMIN_USER,
            "password": ADMIN_PASS_1,
            "trustBrowser": true
        })),
    )
    .await;
    let session_cookie = login.cookie_pair("atrium_session").expect("session");
    let trusted_cookie = login.cookie_pair("keller_trusted").expect("trusted");

    let snap_path = data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME);
    assert!(snap_path.exists());
    let snap_raw = fs::read_to_string(&snap_path).expect("read snap");
    assert!(!snap_raw.contains(ADMIN_PASS_1));
    assert!(!snap_raw.contains(ADMIN_USER));
    assert!(!snap_raw.contains(session_cookie.split_once('=').expect("=").1));
    assert!(!snap_raw.contains(trusted_cookie.split_once('=').expect("=").1));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&snap_path).expect("meta").permissions().mode() & 0o777,
            0o600
        );
    }

    // Reinício com chave correta mantém sessão e dispositivo confiável.
    drop(router1);
    let router2 = build_server(&data_dir, ENC_KEY_A, clock.clone(), None).expect("router2");
    let st_sess = send_req(
        &router2,
        "GET",
        "/api/auth/status",
        None,
        &[("cookie", &session_cookie), ("user-agent", ua)],
        None,
    )
    .await;
    assert_eq!(st_sess.json()["authenticated"], true);
    let st_trust = send_req(
        &router2,
        "GET",
        "/api/auth/status",
        None,
        &[("cookie", &trusted_cookie), ("user-agent", ua)],
        None,
    )
    .await;
    assert_eq!(st_trust.json()["authenticated"], false);
    assert_eq!(st_trust.json()["trustedDevice"], true);
    drop(router2);

    // Chave errada -> fail-closed na inicialização!
    assert!(
        build_server(&data_dir, ENC_KEY_B, clock.clone(), None).is_err(),
        "chave errada em sessions.enc.json deve falhar fechado"
    );

    // Corrupção do snapshot -> fail-closed na inicialização!
    let saved_snap = fs::read(&snap_path).expect("saved");
    fs::write(&snap_path, b"{corrompido").expect("corrupt json");
    assert!(
        build_server(&data_dir, ENC_KEY_A, clock.clone(), None).is_err(),
        "JSON corrompido em sessions.enc.json deve falhar fechado"
    );

    // Bitflip dentro do campo `encrypted.ciphertext` decodificado para garantir
    // falha na autenticação AES-GCM (não no parse JSON/base64).
    let mut env_json: Value = serde_json::from_slice(&saved_snap).expect("envelope json");
    let raw_ct_b64 = env_json["encrypted"]["ciphertext"]
        .as_str()
        .expect("ciphertext base64");
    let mut ct_bytes = base64_decode(raw_ct_b64).expect("decode ciphertext");
    ct_bytes[0] ^= 0x55;
    env_json["encrypted"]["ciphertext"] = json!(base64_encode(&ct_bytes));
    let tampered_bytes = serde_json::to_vec(&env_json).expect("ser tampered envelope");
    fs::write(&snap_path, &tampered_bytes).expect("bitflip ciphertext");
    assert!(
        build_server(&data_dir, ENC_KEY_A, clock.clone(), None).is_err(),
        "bitflip no ciphertext de sessions.enc.json deve falhar fechado na tag AES-GCM"
    );

    // Restaura e valida que o arquivo original não foi destruído.
    fs::write(&snap_path, &saved_snap).expect("restore");
    assert!(build_server(&data_dir, ENC_KEY_A, clock, None).is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn ui_wave3_parsers_nunca_panicam_e_dto_debug_redige_segredos(
        raw in proptest::collection::vec(any::<char>(), 0..=80).prop_map(|c| c.into_iter().collect::<String>()),
        secret_a in "[A-Za-z0-9]{16,28}",
        secret_b in "[A-Za-z0-9]{16,28}",
        totp in "[0-9]{6}",
    ) {
        let _ = parse_mfa_enroll_response(&raw);
        let _ = parse_mfa_verify_response(&raw);
        let _ = parse_mfa_disable_response(&raw);
        let _ = parse_mfa_rotate_response(&raw);
        let _ = parse_step_up_response(&raw);
        let _ = parse_password_change_response(&raw);
        let _ = parse_admin_users(&raw);
        let _ = parse_admin_invites(&raw);
        let _ = parse_create_invite_response(&raw);
        let _ = parse_admin_invite_revoke_response(&raw);
        let _ = parse_admin_user_mutation_response(&raw);
        let _ = parse_ownership_transfer_response(&raw);
        let _ = parse_cnis_import_response(&raw);

        // ok: false deve sempre ser rejeitado fail-closed nos 13 parsers de confirmação,
        // mesmo quando todos os demais campos obrigatórios estão preenchidos.
        let denied = json!({
            "ok": false,
            "enrollToken": secret_a,
            "manualSecret": secret_b,
            "otpauthUrl": "otpauth://totp/QA?secret=JBSWY3DPEHPK3PXP",
            "mfaEnabled": true,
            "recoveryCodes": ["11111-22222"],
            "stepUpToken": secret_a,
            "scope": "account:mfa",
            "sessionsRevoked": 1,
            "users": [{ "id": "u-1", "username": "qa", "role": "collaborator" }],
            "invites": [{ "id": "inv-1", "email": "qa@example.test", "role": "associate" }],
            "invite": { "id": "inv-1", "email": "qa@example.test", "role": "associate" },
            "inviteToken": secret_a,
            "revoked": true,
            "user": { "id": "u-1", "username": "qa", "role": "collaborator" },
            "previousOwnerId": "u-1",
            "newOwnerId": "u-2",
            "source": "cnis_pdf",
            "links": []
        })
        .to_string();
        prop_assert!(parse_mfa_enroll_response(&denied).is_err());
        prop_assert!(parse_mfa_verify_response(&denied).is_err());
        prop_assert!(parse_mfa_disable_response(&denied).is_err());
        prop_assert!(parse_mfa_rotate_response(&denied).is_err());
        prop_assert!(parse_step_up_response(&denied).is_err());
        prop_assert!(parse_password_change_response(&denied).is_err());
        prop_assert!(parse_admin_users(&denied).is_err());
        prop_assert!(parse_admin_invites(&denied).is_err());
        prop_assert!(parse_create_invite_response(&denied).is_err());
        prop_assert!(parse_admin_invite_revoke_response(&denied).is_err());
        prop_assert!(parse_admin_user_mutation_response(&denied).is_err());
        prop_assert!(parse_ownership_transfer_response(&denied).is_err());
        prop_assert!(parse_cnis_import_response(&denied).is_err());

        // Redação em Debug de todos os DTOs sensíveis da UI Wave 3.
        let mfa_ch = MfaEnrollChallenge {
            enroll_token: secret_a.clone(),
            manual_secret: secret_b.clone(),
            otpauth_url: format!("otpauth://totp/QA?secret={secret_b}"),
            expires_at_ms: Some(WAVE3_NOW_MS as u64),
            qr_data_url: Some(synthetic_png_data_url()),
            is_rotation: false,
        };
        let d_ch = format!("{mfa_ch:?}");
        prop_assert!(!d_ch.contains(&secret_a) && !d_ch.contains(&secret_b));

        let mfa_vreq = MfaVerifyRequest {
            enroll_token: secret_a.clone(),
            code: totp.clone(),
        };
        let d_vreq = format!("{mfa_vreq:?}");
        prop_assert!(!d_vreq.contains(&secret_a) && !d_vreq.contains(&totp));

        let mfa_vresp = MfaVerifyResponse {
            ok: true,
            mfa_enabled: true,
            recovery_codes: vec![format!("{secret_a}-01")],
        };
        let d_vresp = format!("{mfa_vresp:?}");
        prop_assert!(!d_vresp.contains(&secret_a));

        let mfa_dreq = MfaDisableRequest {
            password: secret_a.clone(),
            code: Some(totp.clone()),
            recovery_code: Some(secret_b.clone()),
        };
        let d_dreq = format!("{mfa_dreq:?}");
        prop_assert!(!d_dreq.contains(&secret_a) && !d_dreq.contains(&secret_b) && !d_dreq.contains(&totp));

        let mfa_rreq = MfaRotateRequest {
            action: "totp".to_string(),
            code: Some(totp.clone()),
            recovery_code: Some(secret_a.clone()),
            enroll_token: Some(secret_b.clone()),
        };
        let d_rreq = format!("{mfa_rreq:?}");
        prop_assert!(!d_rreq.contains(&secret_a) && !d_rreq.contains(&secret_b) && !d_rreq.contains(&totp));

        let mfa_rresp = MfaRotateResponse {
            ok: true,
            recovery_codes: vec![secret_a.clone()],
            enroll_token: Some(secret_b.clone()),
            manual_secret: Some(format!("MAN-{secret_a}")),
            otpauth_url: Some(format!("otpauth://totp/QA?secret={secret_b}")),
            expires_at_ms: Some(WAVE3_NOW_MS as u64),
            qr_data_url: None,
        };
        let d_rresp = format!("{mfa_rresp:?}");
        prop_assert!(!d_rresp.contains(&secret_a) && !d_rresp.contains(&secret_b));

        let su_req = StepUpRequest {
            scope: "account:mfa".to_string(),
            password: Some(secret_a.clone()),
            code: Some(totp.clone()),
            recovery_code: Some(secret_b.clone()),
        };
        let d_sureq = format!("{su_req:?}");
        prop_assert!(!d_sureq.contains(&secret_a) && !d_sureq.contains(&secret_b) && !d_sureq.contains(&totp));

        let su_resp = StepUpResponse {
            step_up_token: secret_a.clone(),
            scope: "account:mfa".to_string(),
            expires_at_ms: Some(WAVE3_NOW_MS as u64),
        };
        let d_suresp = format!("{su_resp:?}");
        prop_assert!(!d_suresp.contains(&secret_a));

        let pw_req = PasswordChangeRequest {
            current_password: secret_a.clone(),
            new_password: secret_b.clone(),
        };
        let d_pw = format!("{pw_req:?}");
        prop_assert!(!d_pw.contains(&secret_a) && !d_pw.contains(&secret_b));

        let inv_resp = CreateInviteResponse {
            invite: Default::default(),
            invite_token: secret_a.clone(),
        };
        let d_inv = format!("{inv_resp:?}");
        prop_assert!(!d_inv.contains(&secret_a));

        let cnis_resp = CnisImportResponse {
            ok: true,
            source: "cnis_pdf".to_string(),
            links: vec![json!({ "pis": secret_a, "nome": secret_b })],
            warnings: vec![],
        };
        let d_cnis = format!("{cnis_resp:?}");
        prop_assert!(!d_cnis.contains(&secret_a) && !d_cnis.contains(&secret_b));
    }
}
