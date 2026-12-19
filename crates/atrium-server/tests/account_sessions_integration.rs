//! Testes ponta a ponta das rotas HTTP de conta, MFA, step-up, senha,
//! convites/papéis/titularidade e snapshot cifrado persistente de sessões
//! (`sessions.enc.json`, modo 0600).

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use atrium_security::{
    generate_totp, seal_sessions_snapshot_bytes, totp_counter_at, EncryptionKey, SessionStore,
};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router, build_router_with_ports, CoreStateValidator, PasswordResetDelivery,
    PasswordResetMessage, SecurityAuthService, ServerConfig, StorageStateRepository,
    PASSWORD_RESET_PUBLIC_MESSAGE, SESSIONS_SNAPSHOT_FILE_NAME,
};
use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};

use support::{
    assert_security_headers, get, post_json, send, send_with_peer, setup_admin, test_config,
    Session, PASSWORD, TEST_ENCRYPTION_KEY, USERNAME,
};

const NEW_PASSWORD: &str = "Nova-Senha-Forte-2027!";
const THIRD_PASSWORD: &str = "Outra-Senha-Forte-2028!";

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicI64,
}

impl ManualClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(now_ms as i64),
        }
    }

    fn advance_ms(&self, delta_ms: i64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst).max(0) as u64
    }
}

#[derive(Default)]
struct RecordingResetDelivery {
    messages: Mutex<Vec<PasswordResetMessage>>,
}

impl RecordingResetDelivery {
    fn take_all(&self) -> Vec<PasswordResetMessage> {
        let mut guard = self.messages.lock().expect("lock delivery");
        std::mem::take(&mut *guard)
    }
}

impl PasswordResetDelivery for RecordingResetDelivery {
    fn deliver(&self, message: PasswordResetMessage) {
        let mut guard = self.messages.lock().expect("lock delivery");
        guard.push(message);
    }
}

fn build_real_router(
    config: ServerConfig,
    clock: Arc<ManualClock>,
    delivery: Option<Arc<RecordingResetDelivery>>,
) -> Result<Router, atrium_server::BuildError> {
    let repository = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key()?,
        config.version.clone(),
        Default::default(),
    )?;
    repository.init()?;
    let session_secret = config
        .session_secret_bytes()
        .map(Vec::from)
        .unwrap_or_else(|| atrium_security::random_bytes(48));
    let mut auth = SecurityAuthService::new(
        &config.data_dir,
        config.encryption_key()?,
        session_secret,
        clock.clone(),
    )?;
    if let Some(sink) = delivery {
        auth = auth.with_password_reset_delivery(sink);
    }
    Ok(build_router_with_ports(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
    ))
}

fn cookie_value(set_cookies: &[String], target_name: &str) -> Option<String> {
    set_cookies.iter().find_map(|raw| {
        let pair = raw.split(';').next()?.trim();
        let (name, value) = pair.split_once('=')?;
        (name == target_name && !value.is_empty()).then(|| value.to_string())
    })
}

async fn post_json_headers(
    router: &Router,
    uri: &str,
    headers: &[(&str, &str)],
    body: &Value,
) -> support::TestResponse {
    let extra: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    send(
        router,
        "POST",
        uri,
        &extra,
        serde_json::to_vec(body).expect("serializa JSON"),
    )
    .await
}

async fn delete_with_headers(
    router: &Router,
    uri: &str,
    headers: &[(&str, &str)],
) -> support::TestResponse {
    let extra: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect();
    send(router, "DELETE", uri, &extra, Vec::new()).await
}

fn sessions_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(SESSIONS_SNAPSHOT_FILE_NAME)
}

fn security_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("security.json")
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadata").permissions().mode() & 0o777
}

async fn create_invite_and_accept(
    router: &Router,
    admin: &Session,
    email: &str,
    role: &str,
    username: &str,
    display_name: &str,
    password: &str,
) -> (String, String) {
    let created = post_json(
        router,
        "/api/admin/invites",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "email": email, "role": role }),
    )
    .await;
    assert_eq!(
        created.status,
        StatusCode::CREATED,
        "create invite: {}",
        created.text()
    );
    let body = created.json();
    let invite_id = body["invite"]["id"]
        .as_str()
        .expect("invite id")
        .to_string();
    let invite_token = body["inviteToken"]
        .as_str()
        .expect("invite token")
        .to_string();

    let accepted = post_json(
        router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite_token,
            "username": username,
            "displayName": display_name,
            "password": password,
        }),
    )
    .await;
    assert_eq!(
        accepted.status,
        StatusCode::CREATED,
        "accept invite: {}",
        accepted.text()
    );
    let user_id = accepted.json()["user"]["id"]
        .as_str()
        .expect("user id")
        .to_string();
    (invite_id, user_id)
}

#[tokio::test]
async fn sessoes_e_dispositivo_confiavel_sobrevivem_ao_reinicio_e_nao_voltam_apos_logout() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));

    let router1 = build_router(config.clone()).expect("router 1");
    let _initial = setup_admin(&router1).await;

    let login = post_json_headers(
        &router1,
        "/api/auth/login",
        &[("user-agent", "AtriumTestUA/1.0")],
        &json!({
            "username": USERNAME,
            "password": PASSWORD,
            "trustBrowser": true,
        }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "login: {}", login.text());
    let session_cookie = login.session_cookie();
    let csrf = login.json()["csrfToken"]
        .as_str()
        .expect("csrf")
        .to_string();
    let trusted_token =
        cookie_value(&login.set_cookies(), "keller_trusted").expect("keller_trusted cookie");
    let trusted_cookie = format!("keller_trusted={trusted_token}");
    let session_token_raw = session_cookie.split_once('=').expect("pair").1.to_string();

    let snap_path = sessions_path(&data_dir);
    assert!(snap_path.exists(), "sessions.enc.json deve existir");
    #[cfg(unix)]
    assert_eq!(file_mode(&snap_path), 0o600);
    let snap_raw = fs::read_to_string(&snap_path).expect("lê snapshot");
    assert!(!snap_raw.contains(&session_token_raw));
    assert!(!snap_raw.contains(&csrf));
    assert!(!snap_raw.contains(&trusted_token));
    assert!(!snap_raw.contains(PASSWORD));
    drop(router1);

    // Reinício 1: sessão E dispositivo confiável sobrevivem.
    let router2 = build_router(config.clone()).expect("router 2");
    let st_session = get(&router2, "/api/auth/status", Some(&session_cookie)).await;
    assert_eq!(st_session.status, StatusCode::OK);
    assert_eq!(st_session.json()["authenticated"], true);
    assert_eq!(st_session.json()["csrfToken"], csrf);

    let st_trusted = send(
        &router2,
        "GET",
        "/api/auth/status",
        &[
            ("cookie".to_string(), trusted_cookie.clone()),
            ("user-agent".to_string(), "AtriumTestUA/1.0".to_string()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(st_trusted.json()["authenticated"], true);
    assert_eq!(st_trusted.json()["trustedDevice"], true);

    // Revogar dispositivo confiável: sessão sobrevive ao reinício, dispositivo não volta.
    let revoke = post_json_headers(
        &router2,
        "/api/auth/trusted-device/revoke",
        &[
            ("cookie", &format!("{session_cookie}; {trusted_cookie}")),
            ("x-csrf-token", &csrf),
            ("user-agent", "AtriumTestUA/1.0"),
        ],
        &json!({}),
    )
    .await;
    assert_eq!(revoke.status, StatusCode::OK);
    assert_eq!(revoke.json()["revoked"], true);
    drop(router2);

    let router3 = build_router(config.clone()).expect("router 3");
    let st_after_revoke_session = get(&router3, "/api/auth/status", Some(&session_cookie)).await;
    assert_eq!(st_after_revoke_session.json()["authenticated"], true);
    let st_after_revoke_trusted = send(
        &router3,
        "GET",
        "/api/auth/status",
        &[
            ("cookie".to_string(), trusted_cookie.clone()),
            ("user-agent".to_string(), "AtriumTestUA/1.0".to_string()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(st_after_revoke_trusted.json()["authenticated"], false);

    // Logout: após reinício, sessão não volta.
    let logout = post_json(
        &router3,
        "/api/auth/logout",
        Some(&session_cookie),
        Some(&csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    drop(router3);

    let router4 = build_router(config.clone()).expect("router 4");
    let st_after_logout = get(&router4, "/api/auth/status", Some(&session_cookie)).await;
    assert_eq!(st_after_logout.json()["authenticated"], false);
    drop(router4);

    // Falha fechada com chave errada.
    let wrong_key_config = config
        .clone()
        .with_encryption_key("//////////////////////////////////////////8=")
        .expect("chave diferente");
    assert!(build_router(wrong_key_config).is_err());

    // Falha fechada com workspace divergente no snapshot.
    let other_key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("chave");
    let wrong_ws = seal_sessions_snapshot_bytes(
        &other_key,
        "ws-outro",
        &SessionStore::new(),
        &[],
        atrium_security::now_unix_ms(),
    )
    .expect("snapshot ws-outro");
    fs::write(&snap_path, wrong_ws).expect("grava ws-outro");
    assert!(build_router(config.clone()).is_err());

    // Falha fechada com corrupção estrutural.
    fs::write(&snap_path, b"{nao-e-json").expect("corrompe snapshot");
    assert!(build_router(config).is_err());
}

#[tokio::test]
async fn mfa_ciclo_completo_enroll_verify_login_rotate_e_disable() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let router = build_real_router(config.clone(), clock.clone(), None).expect("router");
    let session = setup_admin(&router).await;

    // Guardas básicas em rota mutante autenticada.
    let no_auth = post_json(&router, "/api/auth/mfa/enroll", None, None, &json!({})).await;
    assert_eq!(no_auth.status, StatusCode::UNAUTHORIZED);
    let no_csrf = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&session.cookie),
        None,
        &json!({}),
    )
    .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(no_csrf.json()["code"], "INVALID_CSRF_TOKEN");
    let bad_ct = send(
        &router,
        "POST",
        "/api/auth/mfa/enroll",
        &[
            ("cookie".to_string(), session.cookie.clone()),
            ("x-csrf-token".to_string(), session.csrf.clone()),
            ("content-type".to_string(), "text/plain".to_string()),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(bad_ct.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let bad_origin = post_json_headers(
        &router,
        "/api/auth/mfa/enroll",
        &[
            ("cookie", &session.cookie),
            ("x-csrf-token", &session.csrf),
            ("host", "127.0.0.1:4173"),
            ("origin", "https://malicioso.example"),
        ],
        &json!({}),
    )
    .await;
    assert_eq!(bad_origin.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_origin.json()["code"], "ORIGIN_NOT_ALLOWED");

    // 1. Enroll.
    let enroll = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(enroll.status, StatusCode::OK, "enroll: {}", enroll.text());
    assert_security_headers(&enroll);
    let enroll_body = enroll.json();
    let enroll_token = enroll_body["enrollToken"]
        .as_str()
        .expect("enrollToken")
        .to_string();
    let manual_secret = enroll_body["manualSecret"]
        .as_str()
        .expect("manualSecret")
        .to_string();
    assert!(enroll_body["otpauthUrl"]
        .as_str()
        .is_some_and(|u| u.starts_with("otpauth://totp/")));
    assert!(enroll_body["expiresAt"].as_u64().is_some());

    let sec_pending = fs::read_to_string(security_path(&data_dir)).expect("security.json");
    assert!(!sec_pending.contains(&manual_secret));
    assert!(sec_pending.contains("pendingMfaEnroll"));

    // 2. Verify com código errado -> 401; com válido -> 200 e 8 códigos 1x.
    let bad_verify = post_json(
        &router,
        "/api/auth/mfa/verify",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "enrollToken": enroll_token, "code": "000000" }),
    )
    .await;
    assert_eq!(bad_verify.status, StatusCode::UNAUTHORIZED);

    let first_step = totp_counter_at(clock.now_unix_ms());
    let first_code = generate_totp(&manual_secret, first_step).expect("totp");
    let verify = post_json(
        &router,
        "/api/auth/mfa/verify",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "enrollToken": enroll_token, "code": first_code }),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "verify: {}", verify.text());
    let verify_body = verify.json();
    assert_eq!(verify_body["ok"], true);
    assert_eq!(verify_body["mfaEnabled"], true);
    let recovery_codes: Vec<String> = verify_body["recoveryCodes"]
        .as_array()
        .expect("recoveryCodes")
        .iter()
        .map(|v| v.as_str().expect("código").to_string())
        .collect();
    assert_eq!(recovery_codes.len(), 8);

    // Re-enroll quando já ativo -> 409.
    let double_enroll = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(double_enroll.status, StatusCode::CONFLICT);

    let sec_after_verify = fs::read_to_string(security_path(&data_dir)).expect("security.json");
    assert!(!sec_after_verify.contains(&manual_secret));
    assert!(!sec_after_verify.contains(&recovery_codes[0]));
    assert!(!sec_after_verify.contains("pendingMfaEnroll"));

    // 3. Login com MFA.
    let need_mfa = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(need_mfa.status, StatusCode::UNAUTHORIZED);
    assert_eq!(need_mfa.json()["code"], "MFA_REQUIRED");

    clock.advance_ms(30_000);
    let login_code =
        generate_totp(&manual_secret, totp_counter_at(clock.now_unix_ms())).expect("t");
    let mfa_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD, "code": login_code }),
    )
    .await;
    assert_eq!(mfa_login.status, StatusCode::OK, "{}", mfa_login.text());
    let logged = Session {
        cookie: mfa_login.session_cookie(),
        csrf: mfa_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // 4. Rotate exige step-up account:mfa.
    let rotate_no_stepup = post_json(
        &router,
        "/api/auth/mfa/rotate",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(rotate_no_stepup.status, StatusCode::FORBIDDEN);
    assert_eq!(rotate_no_stepup.json()["code"], "STEP_UP_REQUIRED");

    clock.advance_ms(30_000);
    let su_code = generate_totp(&manual_secret, totp_counter_at(clock.now_unix_ms())).expect("t");
    let su_mfa = post_json(
        &router,
        "/api/auth/step-up",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({ "scope": "account:mfa", "password": PASSWORD, "code": su_code }),
    )
    .await;
    assert_eq!(su_mfa.status, StatusCode::OK, "step-up: {}", su_mfa.text());
    let su_token = su_mfa.json()["stepUpToken"]
        .as_str()
        .expect("stepUpToken")
        .to_string();

    let rotated_codes = post_json_headers(
        &router,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &logged.cookie),
            ("x-csrf-token", &logged.csrf),
            ("x-step-up-token", &su_token),
        ],
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(
        rotated_codes.status,
        StatusCode::OK,
        "rotate recovery: {}",
        rotated_codes.text()
    );
    let new_recovery_codes: Vec<String> = rotated_codes.json()["recoveryCodes"]
        .as_array()
        .expect("new recoveryCodes")
        .iter()
        .map(|v| v.as_str().expect("código").to_string())
        .collect();
    assert_eq!(new_recovery_codes.len(), 8);
    assert_ne!(new_recovery_codes, recovery_codes);

    // Replay do step-up recusado!
    let replay_su = post_json_headers(
        &router,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &logged.cookie),
            ("x-csrf-token", &logged.csrf),
            ("x-step-up-token", &su_token),
        ],
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(replay_su.status, StatusCode::FORBIDDEN);
    assert_eq!(replay_su.json()["code"], "STEP_UP_REQUIRED");

    // Código antigo de recuperação não funciona mais.
    let old_rc = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({
            "username": USERNAME,
            "password": PASSWORD,
            "recoveryCode": recovery_codes[0],
        }),
    )
    .await;
    assert_eq!(old_rc.status, StatusCode::UNAUTHORIZED);

    // Rotação de segredo TOTP (exige step-up account:mfa + segundo fator atual).
    clock.advance_ms(30_000);
    let su2_code = generate_totp(&manual_secret, totp_counter_at(clock.now_unix_ms())).expect("t");
    let su2 = post_json(
        &router,
        "/api/auth/step-up",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({ "scope": "account:mfa", "password": PASSWORD, "code": su2_code }),
    )
    .await;
    assert_eq!(su2.status, StatusCode::OK);
    let su2_token = su2.json()["stepUpToken"].as_str().expect("su2").to_string();

    clock.advance_ms(30_000);
    let cur_code = generate_totp(&manual_secret, totp_counter_at(clock.now_unix_ms())).expect("t");
    let rotate_totp = post_json_headers(
        &router,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &logged.cookie),
            ("x-csrf-token", &logged.csrf),
            ("x-step-up-token", &su2_token),
        ],
        &json!({ "action": "totp", "code": cur_code }),
    )
    .await;
    assert_eq!(
        rotate_totp.status,
        StatusCode::OK,
        "rotate totp: {}",
        rotate_totp.text()
    );
    let rot_body = rotate_totp.json();
    let rot_enroll_token = rot_body["enrollToken"]
        .as_str()
        .expect("rot enrollToken")
        .to_string();
    let new_secret = rot_body["manualSecret"]
        .as_str()
        .expect("new manualSecret")
        .to_string();
    assert_ne!(new_secret, manual_secret);

    clock.advance_ms(30_000);
    let confirm_code =
        generate_totp(&new_secret, totp_counter_at(clock.now_unix_ms())).expect("new totp");
    let confirm = post_json(
        &router,
        "/api/auth/mfa/verify",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({ "enrollToken": rot_enroll_token, "code": confirm_code }),
    )
    .await;
    assert_eq!(
        confirm.status,
        StatusCode::OK,
        "confirm rotate: {}",
        confirm.text()
    );
    assert_eq!(confirm.json()["mfaEnabled"], true);

    // 5. Disable exige senha e segundo fator do NOVO segredo.
    clock.advance_ms(30_000);
    let old_secret_code =
        generate_totp(&manual_secret, totp_counter_at(clock.now_unix_ms())).expect("old totp");
    let disable_wrong_totp = post_json(
        &router,
        "/api/auth/mfa/disable",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({ "password": PASSWORD, "code": old_secret_code }),
    )
    .await;
    assert_eq!(disable_wrong_totp.status, StatusCode::UNAUTHORIZED);

    let new_secret_code =
        generate_totp(&new_secret, totp_counter_at(clock.now_unix_ms())).expect("new totp");
    let disable = post_json(
        &router,
        "/api/auth/mfa/disable",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({ "password": PASSWORD, "code": new_secret_code }),
    )
    .await;
    assert_eq!(
        disable.status,
        StatusCode::OK,
        "disable: {}",
        disable.text()
    );
    assert_eq!(disable.json()["mfaEnabled"], false);

    // Login agora funciona só com senha.
    let login_plain = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(login_plain.status, StatusCode::OK);
    // totpLastUsedStep foi preservado no security.json.
    let final_sec: Value =
        serde_json::from_str(&fs::read_to_string(security_path(&data_dir)).expect("security"))
            .expect("JSON");
    assert!(final_sec["users"][0]["totpLastUsedStep"].as_u64().is_some());
}

#[tokio::test]
async fn step_up_escopo_errado_sessao_errada_replay_persistido_e_throttle() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let router = build_real_router(config.clone(), clock.clone(), None).expect("router");
    let session_a = setup_admin(&router).await;
    let login_b = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    let session_b = Session {
        cookie: login_b.session_cookie(),
        csrf: login_b.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // Sem sessão / sem CSRF / escopo inválido.
    assert_eq!(
        post_json(
            &router,
            "/api/auth/step-up",
            None,
            None,
            &json!({ "scope": "account:mfa", "password": PASSWORD }),
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_json(
            &router,
            "/api/auth/step-up",
            Some(&session_a.cookie),
            None,
            &json!({ "scope": "account:mfa", "password": PASSWORD }),
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_json(
            &router,
            "/api/auth/step-up",
            Some(&session_a.cookie),
            Some(&session_a.csrf),
            &json!({ "scope": "invalido:escopo", "password": PASSWORD }),
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // Ativa MFA para testar consumo no rotate.
    let enroll = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&session_a.cookie),
        Some(&session_a.csrf),
        &json!({}),
    )
    .await
    .json();
    let secret = enroll["manualSecret"].as_str().expect("secret").to_string();
    let code = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let _ = post_json(
        &router,
        "/api/auth/mfa/verify",
        Some(&session_a.cookie),
        Some(&session_a.csrf),
        &json!({ "enrollToken": enroll["enrollToken"], "code": code }),
    )
    .await;

    // Step-up emitido para vault:write falha em account:mfa.
    clock.advance_ms(30_000);
    let code2 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let su_vault = post_json(
        &router,
        "/api/auth/step-up",
        Some(&session_a.cookie),
        Some(&session_a.csrf),
        &json!({ "scope": "vault:write", "password": PASSWORD, "code": code2 }),
    )
    .await;
    assert_eq!(su_vault.status, StatusCode::OK);
    let wrong_scope_tok = su_vault.json()["stepUpToken"]
        .as_str()
        .expect("token")
        .to_string();
    let bad_scope = post_json_headers(
        &router,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &session_a.cookie),
            ("x-csrf-token", &session_a.csrf),
            ("x-step-up-token", &wrong_scope_tok),
        ],
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_scope.json()["code"], "STEP_UP_REQUIRED");

    // Step-up da sessão A falha se enviado com sessão B.
    clock.advance_ms(30_000);
    let code3 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let su_a = post_json(
        &router,
        "/api/auth/step-up",
        Some(&session_a.cookie),
        Some(&session_a.csrf),
        &json!({ "scope": "account:mfa", "password": PASSWORD, "code": code3 }),
    )
    .await;
    assert_eq!(su_a.status, StatusCode::OK);
    let tok_a = su_a.json()["stepUpToken"]
        .as_str()
        .expect("tok_a")
        .to_string();
    let cross_session = post_json_headers(
        &router,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &session_b.cookie),
            ("x-csrf-token", &session_b.csrf),
            ("x-step-up-token", &tok_a),
        ],
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(cross_session.status, StatusCode::FORBIDDEN);
    assert_eq!(cross_session.json()["code"], "STEP_UP_REQUIRED");

    // Consumo válido na sessão A, depois reinício do servidor: replay segue recusado!
    let ok_use = post_json_headers(
        &router,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &session_a.cookie),
            ("x-csrf-token", &session_a.csrf),
            ("x-step-up-token", &tok_a),
        ],
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(ok_use.status, StatusCode::OK);
    drop(router);

    let router2 = build_real_router(config, clock.clone(), None).expect("router 2");
    let replay_after_restart = post_json_headers(
        &router2,
        "/api/auth/mfa/rotate",
        &[
            ("cookie", &session_a.cookie),
            ("x-csrf-token", &session_a.csrf),
            ("x-step-up-token", &tok_a),
        ],
        &json!({ "action": "recovery_codes" }),
    )
    .await;
    assert_eq!(replay_after_restart.status, StatusCode::FORBIDDEN);
    assert_eq!(replay_after_restart.json()["code"], "STEP_UP_REQUIRED");

    // Throttle por IP+conta (5 falhas -> 429).
    let peer: SocketAddr = "127.0.0.1:45123".parse().expect("peer");
    let payload =
        serde_json::to_vec(&json!({ "scope": "account:mfa", "password": "Senha-Errada-999!" }))
            .expect("json");
    for _ in 0..5 {
        let fail = send_with_peer(
            &router2,
            "POST",
            "/api/auth/step-up",
            Some(peer),
            &[
                ("cookie".to_string(), session_a.cookie.clone()),
                ("x-csrf-token".to_string(), session_a.csrf.clone()),
                ("content-type".to_string(), "application/json".to_string()),
            ],
            payload.clone(),
        )
        .await;
        assert_eq!(fail.status, StatusCode::UNAUTHORIZED);
    }
    let blocked = send_with_peer(
        &router2,
        "POST",
        "/api/auth/step-up",
        Some(peer),
        &[
            ("cookie".to_string(), session_a.cookie.clone()),
            ("x-csrf-token".to_string(), session_a.csrf.clone()),
            ("content-type".to_string(), "application/json".to_string()),
        ],
        payload,
    )
    .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(blocked.json()["code"], "TOO_MANY_ATTEMPTS");
    assert!(blocked.header("retry-after").is_some());
}

#[tokio::test]
async fn password_change_forgot_uniforme_e_reset_de_uso_unico() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let sink = Arc::new(RecordingResetDelivery::default());
    let router =
        build_real_router(config.clone(), clock.clone(), Some(sink.clone())).expect("router");
    let session_a = setup_admin(&router).await;

    // Cria usuário suspenso para testar anti-enumeração.
    let (_, suspended_id) = create_invite_and_accept(
        &router,
        &session_a,
        "suspensa@example.test",
        "associate",
        "suspensa",
        "Usuária Suspensa",
        PASSWORD,
    )
    .await;
    let suspend = post_json(
        &router,
        &format!("/api/admin/users/{suspended_id}/status"),
        Some(&session_a.cookie),
        Some(&session_a.csrf),
        &json!({ "status": "suspended" }),
    )
    .await;
    assert_eq!(suspend.status, StatusCode::OK);

    // Segunda sessão do admin para confirmar revogação no password/change.
    let login_b = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    let session_b = Session {
        cookie: login_b.session_cookie(),
        csrf: login_b.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // password/change revoga outra sessão e preserva atual.
    let changed = post_json(
        &router,
        "/api/auth/password/change",
        Some(&session_a.cookie),
        Some(&session_a.csrf),
        &json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(changed.json()["sessionsRevoked"], 1);
    assert_eq!(
        get(&router, "/api/auth/status", Some(&session_a.cookie))
            .await
            .json()["authenticated"],
        true
    );
    assert_eq!(
        get(&router, "/api/auth/status", Some(&session_b.cookie))
            .await
            .json()["authenticated"],
        false
    );
    assert_eq!(
        post_json(
            &router,
            "/api/auth/login",
            None,
            None,
            &json!({ "username": USERNAME, "password": PASSWORD }),
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    // password/forgot: resposta idêntica para existente, inexistente e suspenso; zero token na HTTP!
    let expected_body = json!({
        "ok": true,
        "message": PASSWORD_RESET_PUBLIC_MESSAGE,
    });
    let r_existing = post_json(
        &router,
        "/api/auth/password/forgot",
        None,
        None,
        &json!({ "identifier": "admin@example.test" }),
    )
    .await;
    let r_missing = post_json(
        &router,
        "/api/auth/password/forgot",
        None,
        None,
        &json!({ "identifier": "naoexiste@example.test" }),
    )
    .await;
    let r_suspended = post_json(
        &router,
        "/api/auth/password/forgot",
        None,
        None,
        &json!({ "identifier": "suspensa@example.test" }),
    )
    .await;
    assert_eq!(r_existing.status, StatusCode::OK);
    assert_eq!(r_missing.status, StatusCode::OK);
    assert_eq!(r_suspended.status, StatusCode::OK);
    assert_eq!(r_existing.text(), r_missing.text());
    assert_eq!(r_existing.text(), r_suspended.text());
    assert_eq!(r_existing.json(), expected_body);

    let delivered = sink.take_all();
    assert_eq!(delivered.len(), 1, "somente conta ativa gera entrega");
    let reset_token = delivered[0].token.expose_secret().to_string();
    assert!(!r_existing.text().contains(&reset_token));
    let sec_text = fs::read_to_string(security_path(&data_dir)).expect("security.json");
    assert!(!sec_text.contains(&reset_token));

    // Senha fraca com token válido -> 400 sem queimar o token.
    let weak = post_json(
        &router,
        "/api/auth/password/reset",
        None,
        None,
        &json!({ "token": reset_token, "newPassword": "curta" }),
    )
    .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST);

    // Reset válido consome token e revoga sessões no workspace (inclusive após reinício).
    let reset_ok = post_json(
        &router,
        "/api/auth/password/reset",
        None,
        None,
        &json!({ "token": reset_token, "newPassword": THIRD_PASSWORD }),
    )
    .await;
    assert_eq!(reset_ok.status, StatusCode::OK, "{}", reset_ok.text());
    assert_eq!(reset_ok.json(), json!({ "ok": true }));
    assert_eq!(
        get(&router, "/api/auth/status", Some(&session_a.cookie))
            .await
            .json()["authenticated"],
        false
    );

    // Replay do mesmo token recusado.
    let reuse = post_json(
        &router,
        "/api/auth/password/reset",
        None,
        None,
        &json!({ "token": reset_token, "newPassword": PASSWORD }),
    )
    .await;
    assert_eq!(reuse.status, StatusCode::UNAUTHORIZED);
    assert_eq!(reuse.json()["code"], "INVALID_RESET_TOKEN");

    // Após reinício, sessão antiga continua revogada e nova senha funciona.
    drop(router);
    let router2 = build_real_router(config, clock, Some(sink)).expect("router 2");
    assert_eq!(
        get(&router2, "/api/auth/status", Some(&session_a.cookie))
            .await
            .json()["authenticated"],
        false
    );
    assert_eq!(
        post_json(
            &router2,
            "/api/auth/login",
            None,
            None,
            &json!({ "username": USERNAME, "password": THIRD_PASSWORD }),
        )
        .await
        .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn convites_status_papeis_rbac_e_transferencia_de_titularidade() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let router = build_real_router(config.clone(), clock.clone(), None).expect("router");
    let admin = setup_admin(&router).await;

    // Convite para master_admin/office_principal é recusado.
    let forbidden_invite = post_json(
        &router,
        "/api/admin/invites",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "email": "dono2@example.test", "role": "office_principal" }),
    )
    .await;
    assert_eq!(forbidden_invite.status, StatusCode::CONFLICT);
    assert_eq!(
        forbidden_invite.json()["code"],
        "PRINCIPAL_TRANSFER_REQUIRED"
    );

    // Criar e revogar convite.
    let inv1 = post_json(
        &router,
        "/api/admin/invites",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "email": "revogar@example.test", "role": "associate" }),
    )
    .await;
    assert_eq!(inv1.status, StatusCode::CREATED);
    let inv1_id = inv1.json()["invite"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    let inv1_token = inv1.json()["inviteToken"]
        .as_str()
        .expect("token")
        .to_string();

    // GET /api/admin/invites nunca expõe token/hash.
    let list_inv = get(&router, "/api/admin/invites", Some(&admin.cookie)).await;
    assert_eq!(list_inv.status, StatusCode::OK);
    assert!(!list_inv.text().contains(&inv1_token));
    assert!(!list_inv.text().contains("tokenHash"));
    assert!(!list_inv.text().contains("nonceHash"));

    // security.json não guarda token em claro.
    let sec_text = fs::read_to_string(security_path(&data_dir)).expect("security");
    assert!(!sec_text.contains(&inv1_token));

    // DELETE com Content-Type errado -> 415; sem corpo e com CSRF -> 200.
    let bad_del_ct = send(
        &router,
        "DELETE",
        &format!("/api/admin/invites/{inv1_id}"),
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("content-type".to_string(), "text/plain".to_string()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(bad_del_ct.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let revoked = delete_with_headers(
        &router,
        &format!("/api/admin/invites/{inv1_id}"),
        &[("cookie", &admin.cookie), ("x-csrf-token", &admin.csrf)],
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    assert_eq!(revoked.json(), json!({ "ok": true, "revoked": true }));

    // Convite revogado não pode ser aceito.
    let accept_revoked = post_json(
        &router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": inv1_token,
            "username": "revogado",
            "displayName": "Não Pode Aceitar",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(accept_revoked.status, StatusCode::UNAUTHORIZED);

    // Cria e aceita convite real para "ana" (associate).
    let (_, ana_id) = create_invite_and_accept(
        &router,
        &admin,
        "ana@example.test",
        "associate",
        "ana",
        "Ana Advogada",
        PASSWORD,
    )
    .await;

    // GET /api/admin/users nunca vaza hashes/segredos.
    let users_resp = get(&router, "/api/admin/users", Some(&admin.cookie)).await;
    assert_eq!(users_resp.status, StatusCode::OK);
    let users_text = users_resp.text();
    assert!(!users_text.contains("passwordHash"));
    assert!(!users_text.contains("salt"));
    assert!(!users_text.contains("encryptedTotp"));
    assert!(!users_text.contains("recoveryHashes"));
    assert_eq!(users_resp.json()["users"].as_array().map(Vec::len), Some(2));

    // Login de Ana.
    let ana_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "ana", "password": PASSWORD }),
    )
    .await;
    assert_eq!(ana_login.status, StatusCode::OK);
    let ana = Session {
        cookie: ana_login.session_cookie(),
        csrf: ana_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // Associate não acessa rotas admin nem se auto-escalona.
    assert_eq!(
        get(&router, "/api/admin/users", Some(&ana.cookie))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let self_escalate = post_json(
        &router,
        &format!("/api/admin/users/{ana_id}/role"),
        Some(&ana.cookie),
        Some(&ana.csrf),
        &json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(self_escalate.status, StatusCode::CONFLICT);
    assert_eq!(self_escalate.json()["code"], "ROLE_ESCALATION");

    // Admin também não pode alterar próprio papel nem suspender/rebaixar último master_admin.
    let admin_id = users_resp.json()["users"]
        .as_array()
        .expect("users")
        .iter()
        .find(|u| u["username"] == USERNAME)
        .expect("admin user")["id"]
        .as_str()
        .expect("admin id")
        .to_string();
    let admin_self_role = post_json(
        &router,
        &format!("/api/admin/users/{admin_id}/role"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "role": "associate" }),
    )
    .await;
    assert_eq!(admin_self_role.status, StatusCode::CONFLICT);
    assert_eq!(admin_self_role.json()["code"], "ROLE_ESCALATION");
    let admin_self_suspend = post_json(
        &router,
        &format!("/api/admin/users/{admin_id}/status"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "status": "suspended" }),
    )
    .await;
    assert_eq!(admin_self_suspend.status, StatusCode::CONFLICT);

    // Suspender Ana derruba imediatamente a sessão dela.
    let suspend_ana = post_json(
        &router,
        &format!("/api/admin/users/{ana_id}/status"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "status": "suspended" }),
    )
    .await;
    assert_eq!(suspend_ana.status, StatusCode::OK);
    assert_eq!(suspend_ana.json()["user"]["status"], "suspended");
    assert_eq!(
        get(&router, "/api/auth/status", Some(&ana.cookie))
            .await
            .json()["authenticated"],
        false
    );
    assert_eq!(
        post_json(
            &router,
            "/api/auth/login",
            None,
            None,
            &json!({ "username": "ana", "password": PASSWORD }),
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    // Reativar Ana, testar inactive e reativar novamente.
    let reactivate = post_json(
        &router,
        &format!("/api/admin/users/{ana_id}/status"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "status": "active" }),
    )
    .await;
    assert_eq!(reactivate.status, StatusCode::OK);
    assert_eq!(reactivate.json()["user"]["status"], "active");

    let ana_login2 = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "ana", "password": PASSWORD }),
    )
    .await;
    assert_eq!(ana_login2.status, StatusCode::OK);
    let ana_cookie2 = ana_login2.session_cookie();

    let deactivate = post_json(
        &router,
        &format!("/api/admin/users/{ana_id}/status"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "status": "inactive" }),
    )
    .await;
    assert_eq!(deactivate.status, StatusCode::OK);
    assert_eq!(deactivate.json()["user"]["status"], "inactive");
    assert_eq!(
        get(&router, "/api/auth/status", Some(&ana_cookie2))
            .await
            .json()["authenticated"],
        false
    );

    assert_eq!(
        post_json(
            &router,
            &format!("/api/admin/users/{ana_id}/status"),
            Some(&admin.cookie),
            Some(&admin.csrf),
            &json!({ "status": "active" }),
        )
        .await
        .status,
        StatusCode::OK
    );

    // Alterar papel de Ana para office_manager/admin revoga sessão aberta.
    let ana_login3 = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "ana", "password": PASSWORD }),
    )
    .await;
    let ana_cookie3 = ana_login3.session_cookie();
    let promote = post_json(
        &router,
        &format!("/api/admin/users/{ana_id}/role"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "role": "admin" }),
    )
    .await;
    assert_eq!(promote.status, StatusCode::OK, "{}", promote.text());
    assert_eq!(promote.json()["user"]["role"], "admin");
    assert_eq!(promote.json()["user"]["officeRoleId"], "office_manager");
    assert_eq!(
        get(&router, "/api/auth/status", Some(&ana_cookie3))
            .await
            .json()["authenticated"],
        false
    );

    // Transferência de titularidade exige titular e step-up office:ownership.
    let transfer_no_su = post_json(
        &router,
        "/api/admin/ownership/transfer",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "targetUserId": ana_id }),
    )
    .await;
    assert_eq!(transfer_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(transfer_no_su.json()["code"], "STEP_UP_REQUIRED");

    let su_wrong = post_json(
        &router,
        "/api/auth/step-up",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "scope": "account:mfa", "password": PASSWORD }),
    )
    .await;
    let su_wrong_tok = su_wrong.json()["stepUpToken"]
        .as_str()
        .expect("tok")
        .to_string();
    let transfer_wrong_scope = post_json_headers(
        &router,
        "/api/admin/ownership/transfer",
        &[
            ("cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
            ("x-step-up-token", &su_wrong_tok),
        ],
        &json!({ "targetUserId": ana_id }),
    )
    .await;
    assert_eq!(transfer_wrong_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(transfer_wrong_scope.json()["code"], "STEP_UP_REQUIRED");

    let su_owner = post_json(
        &router,
        "/api/auth/step-up",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "scope": "office:ownership", "password": PASSWORD }),
    )
    .await;
    assert_eq!(su_owner.status, StatusCode::OK);
    let su_owner_tok = su_owner.json()["stepUpToken"]
        .as_str()
        .expect("tok")
        .to_string();

    let transfer = post_json_headers(
        &router,
        "/api/admin/ownership/transfer",
        &[
            ("cookie", &admin.cookie),
            ("x-csrf-token", &admin.csrf),
            ("x-step-up-token", &su_owner_tok),
        ],
        &json!({ "targetUserId": ana_id }),
    )
    .await;
    assert_eq!(transfer.status, StatusCode::OK, "{}", transfer.text());
    assert_eq!(transfer.json()["previousOwnerId"], admin_id);
    assert_eq!(transfer.json()["newOwnerId"], ana_id);

    // Sessão do antigo titular foi revogada; nova titularidade persiste após reinício.
    assert_eq!(
        get(&router, "/api/auth/status", Some(&admin.cookie))
            .await
            .json()["authenticated"],
        false
    );
    drop(router);

    let router2 = build_real_router(config, clock, None).expect("router 2");
    assert_eq!(
        get(&router2, "/api/auth/status", Some(&admin.cookie))
            .await
            .json()["authenticated"],
        false
    );
    let ana_owner_login = post_json(
        &router2,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "ana", "password": PASSWORD }),
    )
    .await;
    assert_eq!(ana_owner_login.status, StatusCode::OK);
    assert_eq!(ana_owner_login.json()["user"]["role"], "master_admin");
    assert_eq!(
        ana_owner_login.json()["user"]["officeRoleId"],
        "office_principal"
    );
    assert_eq!(ana_owner_login.json()["user"]["isPrincipal"], true);
}
