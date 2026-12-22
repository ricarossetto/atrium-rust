//! Regressões da auditoria cruzada Senda R16–R17 (C1, C2, C3 e A1/A2 via HTTP).

mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atrium_security::{generate_totp, totp_counter_at};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router_with_ports, CoreStateValidator, SecurityAuthService, StorageStateRepository,
    SCHEMA_VERSION,
};
use axum::http::StatusCode;
use axum::Router;
use serde_json::{json, Value};

use support::{
    get, post_json, save_state, send, session_from, setup_admin, test_config, Session,
    TestResponse, PASSWORD, USERNAME,
};

const UA: &str = "AtriumR16R17/1.0";
const NEW_PASSWORD: &str = "Nova-Senha-Forte-2026!";

struct StepClock(AtomicU64);

impl StepClock {
    fn ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    /// Avança um passo TOTP e devolve o código válido do segredo.
    fn next_code(&self, secret: &str) -> String {
        self.0.fetch_add(30_000, Ordering::SeqCst);
        generate_totp(secret, totp_counter_at(self.ms())).expect("totp")
    }
}

impl Clock for StepClock {
    fn now_unix(&self) -> i64 {
        (self.ms() / 1_000) as i64
    }
    fn now_unix_ms(&self) -> u64 {
        self.ms()
    }
}

struct Env {
    _temp: tempfile::TempDir,
    data_dir: PathBuf,
    clock: Arc<StepClock>,
    router: Router,
}

fn open_router(data_dir: &Path, clock: &Arc<StepClock>) -> Router {
    let config = test_config(data_dir, &data_dir.join("sem-ui"));
    let repo = StorageStateRepository::new(
        data_dir,
        config.encryption_key().expect("chave"),
        config.version.clone(),
        Default::default(),
    )
    .expect("repo");
    repo.init().expect("init");
    let secret = config
        .session_secret_bytes()
        .map(<[u8]>::to_vec)
        .expect("segredo de sessão");
    let auth = SecurityAuthService::new(
        data_dir,
        config.encryption_key().expect("chave"),
        secret,
        clock.clone(),
    )
    .expect("auth");
    build_router_with_ports(
        config,
        Arc::new(repo),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock.clone(),
    )
}

fn env() -> Env {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data");
    let clock = Arc::new(StepClock(AtomicU64::new(1_780_000_000_000)));
    let router = open_router(&data_dir, &clock);
    Env {
        _temp: temp,
        data_dir,
        clock,
        router,
    }
}

/// Ativa o MFA na conta da sessão e devolve o segredo TOTP.
async fn enable_mfa(env: &Env, session: &Session) -> String {
    let enroll = post_json(
        &env.router,
        "/api/auth/mfa/enroll",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({}),
    )
    .await
    .json();
    let secret = enroll["manualSecret"]
        .as_str()
        .expect("segredo")
        .to_string();
    let verify = post_json(
        &env.router,
        "/api/auth/mfa/verify",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({
            "enrollToken": enroll["enrollToken"],
            "code": env.clock.next_code(&secret),
        }),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    secret
}

async fn login(router: &Router, cookie: Option<&str>, ua: &str, body: Value) -> TestResponse {
    let mut headers = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("user-agent".to_string(), ua.to_string()),
    ];
    if let Some(cookie) = cookie {
        headers.push(("cookie".to_string(), cookie.to_string()));
    }
    let body = serde_json::to_vec(&body).expect("json");
    send(router, "POST", "/api/auth/login", &headers, body).await
}

fn trusted_cookie(response: &TestResponse) -> Option<String> {
    response.set_cookies().into_iter().find_map(|header| {
        let pair = header.split(';').next()?.trim().to_string();
        let value = pair.strip_prefix("keller_trusted=")?;
        (!value.is_empty()).then_some(pair)
    })
}

fn clears(response: &TestResponse, name: &str) -> bool {
    response
        .set_cookies()
        .iter()
        .any(|header| header.starts_with(&format!("{name}=;")) && header.contains("Max-Age=0"))
}

/// Admin com MFA e navegador confiável: `(segredo TOTP, cookie confiável)`.
async fn trusted_admin(env: &Env) -> (Session, String, String) {
    let admin = setup_admin(&env.router).await;
    let secret = enable_mfa(env, &admin).await;
    let response = login(
        &env.router,
        None,
        UA,
        json!({
            "username": USERNAME,
            "password": PASSWORD,
            "code": env.clock.next_code(&secret),
            "trustBrowser": true,
        }),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let trusted = trusted_cookie(&response).expect("cookie confiável");
    (session_from(&response), secret, trusted)
}

fn assert_mfa_required(response: &TestResponse, label: &str) {
    assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{label}");
    assert_eq!(response.json()["code"], "MFA_REQUIRED", "{label}");
}

#[tokio::test]
async fn c1_keller_trusted_sozinho_nao_abre_sessao() {
    let env = env();
    let (_, _, trusted) = trusted_admin(&env).await;
    let headers = [
        ("cookie".to_string(), trusted.clone()),
        ("user-agent".to_string(), UA.to_string()),
    ];
    let snapshot = env.data_dir.join("sessions.enc.json");
    let before = fs::read(&snapshot).expect("sessões");

    let state = send(&env.router, "GET", "/api/state", &headers, Vec::new()).await;
    assert_eq!(state.status, StatusCode::UNAUTHORIZED);
    let status = send(&env.router, "GET", "/api/auth/status", &headers, Vec::new()).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["authenticated"], false);
    assert!(status.json()["csrfToken"].is_null());
    assert!(status.json()["user"].is_null());
    assert!(state.set_cookies().is_empty() && status.set_cookies().is_empty());
    assert_eq!(
        fs::read(&snapshot).expect("sessões"),
        before,
        "nenhuma sessão pode ser criada"
    );
}

#[tokio::test]
async fn c1_senha_correta_com_dispositivo_dispensa_so_o_segundo_fator() {
    let env = env();
    let (full, _, trusted) = trusted_admin(&env).await;
    let good = json!({ "username": USERNAME, "password": PASSWORD });

    // Controle: sem o cookie, e com outro User-Agent, o segundo fator é exigido.
    assert_mfa_required(
        &login(&env.router, None, UA, good.clone()).await,
        "sem cookie",
    );
    assert_mfa_required(
        &login(&env.router, Some(&trusted), "Outro/1.0", good.clone()).await,
        "outro UA",
    );

    // Senha errada falha mesmo com o dispositivo confiável.
    let wrong = login(
        &env.router,
        Some(&trusted),
        UA,
        json!({ "username": USERNAME, "password": "Senha-Errada-2026!" }),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_ne!(wrong.json()["code"], "MFA_REQUIRED");
    assert!(wrong.set_cookies().is_empty());

    // Código informado é validado: o dispositivo não encobre um código errado.
    let bad_code = login(
        &env.router,
        Some(&trusted),
        UA,
        json!({ "username": USERNAME, "password": PASSWORD, "code": "000000" }),
    )
    .await;
    assert_eq!(bad_code.status, StatusCode::UNAUTHORIZED);

    // Senha correta: entra, sem renovar a confiança por mais 30 dias.
    let waived = login(
        &env.router,
        Some(&trusted),
        UA,
        json!({ "username": USERNAME, "password": PASSWORD, "trustBrowser": true }),
    )
    .await;
    assert_eq!(waived.status, StatusCode::OK, "{}", waived.text());
    assert_eq!(waived.json()["trustedDevice"], true);
    assert!(trusted_cookie(&waived).is_none());
    let session = session_from(&waived);
    let state = get(&env.router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(state.status, StatusCode::OK);

    // `mfa_verified: false` só na sessão dispensada; a do login com TOTP é `true`.
    assert_eq!(mfa_verified(&env, &session), Some(false));
    assert_eq!(mfa_verified(&env, &full), Some(true));

    // Rota sensível continua exigindo o segundo fator no step-up.
    let step_up = post_json(
        &env.router,
        "/api/auth/step-up",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "scope": "account:password", "password": PASSWORD }),
    )
    .await;
    assert_mfa_required(&step_up, "step-up");
}

/// Lê `mfaVerified` da sessão no snapshot cifrado em disco.
fn mfa_verified(env: &Env, session: &Session) -> Option<bool> {
    let config = test_config(&env.data_dir, &env.data_dir);
    let sealed = fs::read(env.data_dir.join("sessions.enc.json")).expect("snapshot");
    let opened = atrium_security::open_sessions_snapshot_bytes(
        &sealed,
        &config.encryption_key().expect("chave"),
        "ws-default",
        env.clock.ms(),
    )
    .expect("abre snapshot");
    let token = session.cookie.split_once('=').expect("cookie").1;
    let key = atrium_security::SessionStore::key_for_token(token);
    opened
        .sessions
        .snapshot()
        .into_iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, session)| session.mfa_verified)
}

#[tokio::test]
async fn c1_dispositivo_de_outro_usuario_ou_workspace_nao_dispensa_mfa() {
    let env = env();
    let (admin, secret, trusted) = trusted_admin(&env).await;

    // Outra conta ativa, também com MFA, no mesmo navegador.
    let step_up = support::issue_step_up_with_code(
        &env.router,
        &admin,
        "admin:users",
        &env.clock.next_code(&secret),
    )
    .await;
    let invite = support::post_json_with_step_up(
        &env.router,
        "/api/admin/invites",
        &admin,
        &step_up,
        &json!({ "email": "ana@example.test", "role": "associate" }),
    )
    .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{}", invite.text());
    let accepted = post_json(
        &env.router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite.json()["inviteToken"],
            "username": "ana",
            "displayName": "Ana Sintética",
            "email": "ana@example.test",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());
    let ana_login = json!({ "username": "ana", "password": PASSWORD });
    let ana = login(&env.router, None, UA, ana_login.clone()).await;
    assert_eq!(ana.status, StatusCode::OK, "{}", ana.text());
    enable_mfa(&env, &session_from(&ana)).await;
    assert_mfa_required(
        &login(&env.router, Some(&trusted), UA, ana_login).await,
        "dispositivo de outro usuário",
    );

    // Mesmo usuário, dispositivo gravado para outro workspace.
    let path = env.data_dir.join("security.json");
    let mut security: Value =
        serde_json::from_slice(&fs::read(&path).expect("security")).expect("json");
    let devices = security["trustedDevices"].as_array_mut().expect("lista");
    assert_eq!(devices.len(), 1);
    devices[0]["workspaceId"] = json!("ws-outro");
    fs::write(&path, serde_json::to_vec(&security).expect("json")).expect("grava");
    let reopened = open_router(&env.data_dir, &env.clock);
    let admin_login = json!({ "username": USERNAME, "password": PASSWORD });
    assert_mfa_required(
        &login(&reopened, Some(&trusted), UA, admin_login).await,
        "dispositivo de outro workspace",
    );
}

/// Token antigo recusado; cookie e CSRF novos aceitos de imediato.
async fn assert_rotated(router: &Router, old: &[&Session], response: &TestResponse) -> Session {
    let fresh = session_from(response);
    for session in old {
        assert_ne!(session.cookie, fresh.cookie);
        assert_ne!(session.csrf, fresh.csrf);
        let state = get(router, "/api/state", Some(&session.cookie)).await;
        assert_eq!(state.status, StatusCode::UNAUTHORIZED, "token antigo");
    }
    assert!(clears(response, "keller_session"), "cookie legado");
    assert!(clears(response, "keller_trusted"));

    let state = get(router, "/api/state", Some(&fresh.cookie)).await;
    assert_eq!(state.status, StatusCode::OK);
    // O CSRF antigo não serve na sessão nova; o novo serve.
    let mutate = |csrf: String| {
        let cookie = fresh.cookie.clone();
        async move {
            post_json(
                router,
                "/api/auth/trusted-device/revoke",
                Some(&cookie),
                Some(&csrf),
                &json!({}),
            )
            .await
            .status
        }
    };
    assert_eq!(mutate(old[0].csrf.clone()).await, StatusCode::FORBIDDEN);
    assert_eq!(mutate(fresh.csrf.clone()).await, StatusCode::OK);
    fresh
}

#[tokio::test]
async fn c2_mfa_disable_rotaciona_sessao_e_csrf() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    let secret = enable_mfa(&env, &admin).await;
    let other = login(
        &env.router,
        None,
        UA,
        json!({
            "username": USERNAME,
            "password": PASSWORD,
            "code": env.clock.next_code(&secret),
        }),
    )
    .await;
    let other = session_from(&other);

    let disabled = post_json(
        &env.router,
        "/api/auth/mfa/disable",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "password": PASSWORD, "code": env.clock.next_code(&secret) }),
    )
    .await;
    assert_eq!(disabled.status, StatusCode::OK, "{}", disabled.text());
    assert_eq!(disabled.json()["mfaEnabled"], false);
    let fresh = assert_rotated(&env.router, &[&admin, &other], &disabled).await;
    assert_eq!(mfa_verified(&env, &fresh), Some(false));

    // A rotação foi persistida: vale também após reiniciar o servidor.
    let reopened = open_router(&env.data_dir, &env.clock);
    for (session, expected) in [
        (&admin, StatusCode::UNAUTHORIZED),
        (&other, StatusCode::UNAUTHORIZED),
        (&fresh, StatusCode::OK),
    ] {
        let state = get(&reopened, "/api/state", Some(&session.cookie)).await;
        assert_eq!(state.status, expected);
    }
}

#[tokio::test]
async fn c3_password_change_rotaciona_sessao_e_csrf() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    let secret = enable_mfa(&env, &admin).await;
    let step_up = support::issue_step_up_with_code(
        &env.router,
        &admin,
        "account:password",
        &env.clock.next_code(&secret),
    )
    .await;
    let changed = support::post_json_with_step_up(
        &env.router,
        "/api/auth/password/change",
        &admin,
        &step_up,
        &json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert_eq!(
        changed.json()["sessionsRevoked"],
        0,
        "a sessão atual foi substituída, não encerrada"
    );
    let fresh = assert_rotated(&env.router, &[&admin], &changed).await;
    assert_eq!(
        mfa_verified(&env, &fresh),
        Some(true),
        "o segundo fator já conferido segue valendo"
    );
}

#[tokio::test]
async fn a1_a2_http_protege_parcelas_do_contato_e_rpv_de_base_migrada() {
    let env = env();
    let admin = setup_admin(&env.router).await;

    // Base v3 real passando pela migração, que mantém `rpvAmount` no processo.
    let migrated = atrium_storage::run_state_migrations(
        &json!({
            "schemaVersion": 3,
            "processes": [{
                "id": "proc-1",
                "number": "0000101-90.2024.8.21.0001",
                "client": "Cliente Teste",
                "rpvAmount": 987654
            }],
            "contacts": [{ "id": "ct-1", "name": "Cliente Teste" }]
        }),
        "0.1.0-teste",
        "2026-01-01T00:00:00.000Z",
    )
    .expect("migração")
    .state;
    assert_eq!(migrated["processes"][0]["rpvAmount"], 987654);
    assert_eq!(migrated["schemaVersion"], SCHEMA_VERSION);
    let mut state = migrated;
    state["contacts"][0]["feeInstallments"] = json!([{ "id": "p1", "amount": 987654 }]);
    let saved = save_state(&env.router, &admin, state, None).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());

    for (username, role) in [("sec", "paralegal"), ("assoc", "associate")] {
        let email = format!("{username}@example.test");
        let invite = support::post_json_step_up(
            &env.router,
            "/api/admin/invites",
            &admin,
            "admin:users",
            &json!({ "email": email, "role": role }),
        )
        .await;
        assert_eq!(invite.status, StatusCode::CREATED, "{}", invite.text());
        let accepted = post_json(
            &env.router,
            "/api/auth/invite/accept",
            None,
            None,
            &json!({
                "inviteToken": invite.json()["inviteToken"],
                "username": format!("{username}.teste"),
                "displayName": "Pessoa Sintética",
                "email": email,
                "password": PASSWORD,
            }),
        )
        .await;
        assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());
    }
    // Papel restrito `secretary` não é convidável: vem de instalações legadas.
    let path = env.data_dir.join("security.json");
    let mut security: Value =
        serde_json::from_slice(&fs::read(&path).expect("security")).expect("json");
    for user in security["users"].as_array_mut().expect("usuários") {
        if user["username"] == "sec.teste" {
            user["role"] = json!("secretary");
            user["officeRoleId"] = json!("secretary");
        }
    }
    fs::write(&path, serde_json::to_vec(&security).expect("json")).expect("grava");
    let router = open_router(&env.data_dir, &env.clock);

    for role in ["sec", "assoc"] {
        let credentials = json!({ "username": format!("{role}.teste"), "password": PASSWORD });
        let member = session_from(&login(&router, None, UA, credentials).await);

        let read = get(&router, "/api/state", Some(&member.cookie)).await;
        assert_eq!(read.status, StatusCode::OK);
        assert!(!read.text().contains("987654"), "{role}: valor vazou");
        assert!(!read.text().contains("rpvAmount"), "{role}");
        assert!(!read.text().contains("feeInstallments"), "{role}");

        let body = read.json();
        let revision = body["revision"].as_str().map(str::to_string);
        let mut incoming = body["state"].clone();
        let new_contact = json!({ "id": "ct-9", "name": "Novo", "feeInstallments": [] });
        match incoming["contacts"].as_array_mut() {
            Some(contacts) => contacts.push(new_contact),
            None => incoming["contacts"] = json!([new_contact]),
        }
        let denied = save_state(&router, &member, incoming, revision.as_deref()).await;
        assert_eq!(
            denied.status,
            StatusCode::FORBIDDEN,
            "{role}: {}",
            denied.text()
        );
    }

    let after = get(&router, "/api/state", Some(&admin.cookie)).await.json();
    assert_eq!(after["state"]["processes"][0]["rpvAmount"], 987654);
    assert_eq!(
        after["state"]["contacts"][0]["feeInstallments"][0]["amount"],
        987654
    );
}
