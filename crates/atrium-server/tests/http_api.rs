mod support;

use std::fs;
use std::sync::Arc;

use atrium_server::ports::{SchemaVersionValidator, StateRepositoryError};
use atrium_server::{
    build_router, build_router_with_ports, FileStateRepository, InMemoryStateRepository,
    ReferenceAuthService, StateRepository, SystemClock, APP_STATE_FILE_NAME, SCHEMA_VERSION,
};
use axum::http::StatusCode;
use serde_json::{json, Value};

use support::{
    assert_api_headers, assert_security_headers, env_without_static, get, get_with_headers,
    post_json, post_raw, save_state, send, setup_admin, setup_payload, test_config, TestResponse,
    EMAIL, PASSWORD, USERNAME,
};

async fn post_state_with_if_match(
    router: &axum::Router,
    session: &support::Session,
    body: &Value,
    if_match: Option<&str>,
) -> TestResponse {
    let mut headers = vec![
        ("cookie".to_string(), session.cookie.clone()),
        ("x-csrf-token".to_string(), session.csrf.clone()),
    ];
    if let Some(value) = if_match {
        headers.push(("if-match".to_string(), value.to_string()));
    }
    send(
        router,
        "POST",
        "/api/state",
        &headers,
        serde_json::to_vec(body).expect("serializa corpo de estado"),
    )
    .await
}

fn sample_state(office_name: &str) -> Value {
    json!({
        "schemaVersion": SCHEMA_VERSION,
        "settings": { "officeName": office_name },
        "tasks": [],
    })
}

#[tokio::test]
async fn health_version_headers_e_401_sem_sessao() {
    let env = env_without_static();

    let health = get(&env.router, "/api/health", None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_security_headers(&health);
    assert_api_headers(&health);
    let cache = health.header("cache-control").unwrap_or_default();
    assert!(cache.contains("no-store"));
    let body = health.json();
    assert_eq!(body["ok"], true);
    assert_eq!(body["service"], "atrium-api");
    assert_eq!(body["status"], "ok");
    assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["appVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(body["commitSha"], "commit-sintetico");
    assert_eq!(body["gitSha"], "commit-sintetico");
    assert_eq!(body["schemaVersion"], SCHEMA_VERSION);
    assert!(body["uptime"].as_u64().is_some());
    assert_eq!(body["storeStatus"], "NEW_INSTALL");
    assert_eq!(body["storeIntegrity"], "ok");
    assert_eq!(body["environment"], "local");
    assert!(body["timestamp"]
        .as_str()
        .is_some_and(|value| value.ends_with('Z')));

    let version = get(&env.router, "/api/version", None).await;
    assert_eq!(version.status, StatusCode::OK);
    assert_security_headers(&version);
    assert_api_headers(&version);
    let version_body = version.json();
    assert_eq!(version_body["service"], "atrium-api");
    assert_eq!(version_body["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(version_body["version"], env!("CARGO_PKG_VERSION"));

    let head = send(&env.router, "HEAD", "/api/health", &[], Vec::new()).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_security_headers(&head);

    let unauth_state = get(&env.router, "/api/state", None).await;
    assert_eq!(unauth_state.status, StatusCode::UNAUTHORIZED);
    assert!(unauth_state.is_json());
    assert_security_headers(&unauth_state);
    assert_api_headers(&unauth_state);
    let error = unauth_state.json();
    assert_eq!(error["code"], "NOT_AUTHENTICATED");
    assert!(error["message"]
        .as_str()
        .is_some_and(|message| message.contains("login")));

    let unauth_post = post_json(
        &env.router,
        "/api/state",
        None,
        None,
        &json!({ "state": sample_state("Sem sessão") }),
    )
    .await;
    assert_eq!(unauth_post.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_post.json()["code"], "NOT_AUTHENTICATED");

    let metadata = get(&env.router, "/api/system/api-metadata", None).await;
    assert_eq!(metadata.status, StatusCode::UNAUTHORIZED);
    assert_eq!(metadata.json()["code"], "NOT_AUTHENTICATED");

    let invalid_session = get(
        &env.router,
        "/api/state",
        Some("atrium_session=token-inexistente"),
    )
    .await;
    assert_eq!(invalid_session.status, StatusCode::UNAUTHORIZED);

    let versioned_unauth = get(&env.router, "/api/v999/state", None).await;
    assert_eq!(versioned_unauth.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn setup_validacao_status_login_logout_e_arquivo_de_auth() {
    let env = env_without_static();

    let initial = get(&env.router, "/api/auth/status", None).await;
    assert_eq!(initial.status, StatusCode::OK);
    assert_security_headers(&initial);
    assert_api_headers(&initial);
    let initial_body = initial.json();
    assert_eq!(initial_body["configured"], false);
    assert_eq!(initial_body["authenticated"], false);
    assert_eq!(initial_body["user"], Value::Null);
    assert_eq!(initial_body["csrfToken"], Value::Null);
    assert_eq!(initial_body["mfaRequired"], false);
    assert_eq!(initial_body["trustedDevice"], false);

    let mut short_password = setup_payload();
    short_password["password"] = json!("Curta-1");
    short_password["confirmPassword"] = json!("Curta-1");
    let rejected = post_json(&env.router, "/api/auth/setup", None, None, &short_password).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(rejected.is_json());
    assert!(rejected.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("senha")));

    let mut weak_password = setup_payload();
    weak_password["password"] = json!("abcdefghijkl");
    weak_password["confirmPassword"] = json!("abcdefghijkl");
    let rejected = post_json(&env.router, "/api/auth/setup", None, None, &weak_password).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(rejected.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("grupos")));

    let mut invalid_email = setup_payload();
    invalid_email["email"] = json!("email-invalido");
    let rejected = post_json(&env.router, "/api/auth/setup", None, None, &invalid_email).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(rejected.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("e-mail")));

    let mut missing_name = setup_payload();
    missing_name["displayName"] = json!("");
    let rejected = post_json(&env.router, "/api/auth/setup", None, None, &missing_name).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);

    let mut mismatch = setup_payload();
    mismatch["confirmPassword"] = json!("Outra-Senha-2026!");
    let rejected = post_json(&env.router, "/api/auth/setup", None, None, &mismatch).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(rejected.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("senhas")));

    let mut oab_without_uf = setup_payload();
    oab_without_uf["oab"] = json!("000400");
    let rejected = post_json(&env.router, "/api/auth/setup", None, None, &oab_without_uf).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);

    let mut monitoring_without_oab = setup_payload();
    monitoring_without_oab["enableMonitoring"] = json!(true);
    let rejected = post_json(
        &env.router,
        "/api/auth/setup",
        None,
        None,
        &monitoring_without_oab,
    )
    .await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
    assert!(rejected.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("OAB")));

    let still_unconfigured = get(&env.router, "/api/auth/status", None).await.json();
    assert_eq!(still_unconfigured["configured"], false);

    let mut payload = setup_payload();
    payload["oab"] = json!("000400");
    payload["oabUf"] = json!("RS");
    payload["enableMonitoring"] = json!(true);
    let setup = post_json(&env.router, "/api/auth/setup", None, None, &payload).await;
    assert_eq!(setup.status, StatusCode::OK, "setup: {}", setup.text());
    assert_security_headers(&setup);
    assert_api_headers(&setup);
    let challenge = setup.json();
    assert_eq!(challenge["authenticated"], Value::Null);
    let setup_token = challenge["setupToken"]
        .as_str()
        .expect("setupToken no desafio")
        .to_string();
    assert!(!setup_token.is_empty());
    let manual_secret = challenge["manualSecret"]
        .as_str()
        .expect("manualSecret no desafio");
    assert_eq!(manual_secret.len(), 32);
    assert!(challenge["otpauthUrl"]
        .as_str()
        .is_some_and(|value| value.starts_with("otpauth://totp/ATRIUM:admin?")));
    assert!(challenge["expiresAt"].as_u64().is_some());
    assert!(setup.set_cookies().is_empty());
    let serialized = setup.text();
    assert!(!serialized.contains(PASSWORD));
    assert!(!serialized.contains("password_hash"));
    assert!(!serialized.contains("salt"));

    let verify = post_json(
        &env.router,
        "/api/auth/setup/verify",
        None,
        None,
        &json!({ "setupToken": setup_token, "skipMfa": true }),
    )
    .await;
    assert_eq!(
        verify.status,
        StatusCode::OK,
        "setup/verify: {}",
        verify.text()
    );
    assert_security_headers(&verify);
    assert_api_headers(&verify);
    let setup_body = verify.json();
    assert_eq!(setup_body["authenticated"], true);
    assert_eq!(setup_body["mfaRequired"], false);
    assert_eq!(setup_body["user"]["username"], USERNAME);
    assert_eq!(setup_body["user"]["displayName"], support::DISPLAY_NAME);
    assert_eq!(setup_body["user"]["email"], EMAIL);
    assert_eq!(setup_body["user"]["role"], "master_admin");
    assert_eq!(setup_body["user"]["officeRoleId"], "office_principal");
    assert_eq!(setup_body["user"]["workspaceId"], "ws-default");
    assert_eq!(setup_body["user"]["isPrincipal"], true);
    assert!(setup_body["user"]["permissions"]
        .as_array()
        .is_some_and(|items| !items.is_empty()));
    assert_eq!(setup_body["user"]["oab"], "000400");
    assert_eq!(setup_body["user"]["oabUf"], "RS");
    assert_eq!(setup_body["user"]["judicialMonitoringEnabled"], true);
    let csrf = setup_body["csrfToken"].as_str().expect("csrf no setup");
    assert!(csrf.len() >= 16);
    let serialized = verify.text();
    assert!(!serialized.contains(PASSWORD));
    assert!(!serialized.contains("password_hash"));
    assert!(!serialized.contains("salt"));
    let set_cookies = verify.set_cookies();
    assert!(!set_cookies.is_empty());
    let cookie_header = set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("atrium_session="))
        .expect("cookie de sessão novo");
    assert!(cookie_header.contains("atrium_session="));
    assert!(cookie_header.contains("HttpOnly"));
    assert!(cookie_header.contains("SameSite=Strict"));
    assert!(cookie_header.contains("Path=/"));
    assert!(cookie_header.contains("Max-Age=28800"));
    assert!(!cookie_header.contains("Secure"));
    let session = support::Session {
        cookie: verify.session_cookie(),
        csrf: csrf.to_string(),
    };

    let duplicate = post_json(&env.router, "/api/auth/setup", None, None, &setup_payload()).await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.json()["code"], "ALREADY_CONFIGURED");

    let status = get(&env.router, "/api/auth/status", Some(&session.cookie)).await;
    assert_eq!(status.status, StatusCode::OK);
    let status_body = status.json();
    assert_eq!(status_body["configured"], true);
    assert_eq!(status_body["authenticated"], true);
    assert_eq!(status_body["user"]["username"], USERNAME);
    assert_eq!(status_body["csrfToken"], session.csrf);

    let legacy_cookie = session
        .cookie
        .replacen("atrium_session=", "keller_session=", 1);
    let legacy_status = get(&env.router, "/api/auth/status", Some(&legacy_cookie)).await;
    assert_eq!(legacy_status.status, StatusCode::OK);
    assert_eq!(legacy_status.json()["authenticated"], true);

    let auth_file =
        fs::read_to_string(env.data_dir.join("security.json")).expect("security.json real");
    assert!(auth_file.contains("passwordHash"));
    assert!(auth_file.contains("salt"));
    assert!(!auth_file.contains(PASSWORD));
    assert!(!auth_file.contains(manual_secret));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(env.data_dir.join("security.json"))
            .expect("metadata security")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let logout_without_csrf = post_json(
        &env.router,
        "/api/auth/logout",
        Some(&session.cookie),
        None,
        &json!({}),
    )
    .await;
    assert_eq!(logout_without_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(logout_without_csrf.json()["code"], "INVALID_CSRF_TOKEN");

    let logout_without_session = post_json(
        &env.router,
        "/api/auth/logout",
        None,
        Some(&session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout_without_session.status, StatusCode::UNAUTHORIZED);

    let logout = post_json(
        &env.router,
        "/api/auth/logout",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    assert_eq!(logout.json()["ok"], true);
    assert_eq!(logout.json()["user"], USERNAME);
    let cleared = logout.set_cookies();
    assert!(cleared
        .iter()
        .any(|cookie| cookie.starts_with("atrium_session=;")
            && cookie.contains("Max-Age=0")
            && cookie.contains("HttpOnly")
            && cookie.contains("SameSite=Strict")));
    assert!(cleared
        .iter()
        .any(|cookie| cookie.starts_with("keller_session=;") && cookie.contains("Max-Age=0")));

    let after_logout = get(&env.router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(after_logout.status, StatusCode::UNAUTHORIZED);
    let after_logout_status = get(&env.router, "/api/auth/status", Some(&session.cookie))
        .await
        .json();
    assert_eq!(after_logout_status["authenticated"], false);
    assert_eq!(after_logout_status["configured"], true);

    let wrong_password = post_json(
        &env.router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": "Senha-Errada-2026!" }),
    )
    .await;
    assert_eq!(wrong_password.status, StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_password.json()["code"], "INVALID_CREDENTIALS");
    assert!(wrong_password.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("Usuário ou senha")));

    let unknown_user = post_json(
        &env.router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "inexistente", "password": PASSWORD }),
    )
    .await;
    assert_eq!(unknown_user.status, StatusCode::UNAUTHORIZED);
    assert_eq!(unknown_user.json()["code"], "INVALID_CREDENTIALS");

    let login = post_json(
        &env.router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "login: {}", login.text());
    let login_body = login.json();
    assert_eq!(login_body["authenticated"], true);
    assert_eq!(login_body["user"]["username"], USERNAME);
    assert!(login_body["csrfToken"].as_str().is_some());
    let new_cookie = login.session_cookie();
    assert_ne!(new_cookie, session.cookie);
    let login_status = get(&env.router, "/api/auth/status", Some(&new_cookie)).await;
    assert_eq!(login_status.json()["authenticated"], true);

    let malformed_login = post_raw(&env.router, "/api/auth/login", None, None, b"{".to_vec()).await;
    assert_eq!(malformed_login.status, StatusCode::BAD_REQUEST);
    assert!(malformed_login.is_json());
    assert_eq!(malformed_login.json()["message"], "JSON inválido.");
}

#[tokio::test]
async fn bundle_wasm_na_raiz_e_servido_e_nomes_arbitrarios_sao_recusados() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let static_dir = root.join("ui");
    fs::create_dir_all(&static_dir).expect("ui dir");
    let bundle = [
        (
            "atrium_ui.js",
            "export default function init() {}",
            "text/javascript; charset=utf-8",
        ),
        ("atrium_ui_bg.wasm", "\0asm\u{1}\0\0\0", "application/wasm"),
        (
            "bootstrap.js",
            "console.log('bootstrap sintetico');",
            "text/javascript; charset=utf-8",
        ),
        (
            "styles.css",
            "body { margin: 0; }",
            "text/css; charset=utf-8",
        ),
    ];
    for (name, content, _) in bundle {
        fs::write(static_dir.join(name), content).expect("grava bundle");
    }
    let denied = [
        "app.js",
        "evil.wasm",
        "config.css",
        "outro.html",
        "atrium_ui.d.ts",
    ];
    for name in denied {
        fs::write(static_dir.join(name), "NAO_PODE_SER_SERVIDO").expect("grava negado");
    }
    let router = build_router(test_config(&data_dir, &static_dir)).expect("router");

    for (name, content, mime) in bundle {
        let response = get(&router, &format!("/{name}"), None).await;
        assert_eq!(response.status, StatusCode::OK, "bundle {name}");
        assert_eq!(response.header("content-type"), Some(mime), "mime {name}");
        assert!(response.text().contains(content), "conteúdo {name}");
        assert_eq!(
            response.header("cache-control"),
            Some("public, max-age=0, must-revalidate")
        );
        assert!(response.header("etag").is_some());
        assert_security_headers(&response);
    }
    for name in denied {
        let response = get(&router, &format!("/{name}"), None).await;
        assert_eq!(response.status, StatusCode::NOT_FOUND, "nome {name}");
        assert!(response.is_json());
        assert_eq!(response.json()["message"], "Arquivo não encontrado.");
        assert!(!response.text().contains("NAO_PODE_SER_SERVIDO"));
        assert_security_headers(&response);
    }
    for traversal in ["/../atrium_ui.js", "/%2e%2e/atrium_ui_bg.wasm"] {
        let response = get(&router, traversal, None).await;
        assert_eq!(
            response.status,
            StatusCode::NOT_FOUND,
            "travessia {traversal}"
        );
    }
}

#[tokio::test]
async fn csp_permite_wasm_e_preserva_demais_diretivas() {
    let env = env_without_static();
    let health = get(&env.router, "/api/health", None).await;
    assert_security_headers(&health);
    let csp = health
        .header("content-security-policy")
        .expect("CSP obrigatória");
    assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval'"));
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("style-src 'self' 'unsafe-inline'"));
    assert!(csp.contains("font-src 'self'"));
    assert!(csp.contains("img-src 'self' data:"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("base-uri 'self'"));
    assert!(csp.contains("form-action 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("https:"));
    assert!(!csp.contains("'unsafe-eval'"));

    let ui = support::env_with_static();
    let index = get(&ui.router, "/", None).await;
    assert_eq!(index.status, StatusCode::OK);
    assert_security_headers(&index);
}

#[tokio::test]
async fn cookie_seguro_configuravel() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let mut config = test_config(&data_dir, &temp.path().join("ui"));
    config.secure_cookie = true;
    let router = build_router(config).expect("router");
    let session = setup_admin(&router).await;
    let logout = post_json(
        &router,
        "/api/auth/logout",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    let cleared = logout.set_cookies();
    assert!(!cleared.is_empty());
    assert!(cleared.iter().all(|cookie| cookie.contains("; Secure")));

    let login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "login: {}", login.text());
    let cookie = &login.set_cookies()[0];
    assert!(cookie.contains("atrium_session="));
    assert!(cookie.contains("; Secure"));
}

#[tokio::test]
async fn state_csrf_revisao_etag_if_match_e_metadados() {
    let env = env_without_static();
    let session = setup_admin(&env.router).await;

    let state1 = sample_state("Escritório Sintético");
    let missing_csrf = post_json(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        None,
        &json!({ "state": state1, "expectedRevision": null }),
    )
    .await;
    assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(missing_csrf.json()["code"], "INVALID_CSRF_TOKEN");

    let wrong_csrf = post_json(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        Some("csrf-invalido"),
        &json!({ "state": state1, "expectedRevision": null }),
    )
    .await;
    assert_eq!(wrong_csrf.status, StatusCode::FORBIDDEN);

    let initial = get(&env.router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(initial.status, StatusCode::OK);
    assert_eq!(initial.json()["state"], Value::Null);
    assert_eq!(initial.json()["revision"], Value::Null);
    assert_eq!(initial.json()["schemaVersion"], SCHEMA_VERSION);

    let missing_state = post_json(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "expectedRevision": null }),
    )
    .await;
    assert_eq!(missing_state.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        missing_state.json()["message"],
        "Estado da aplicação inválido."
    );

    let array_state = post_json(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "state": [1, 2, 3], "expectedRevision": null }),
    )
    .await;
    assert_eq!(array_state.status, StatusCode::BAD_REQUEST);

    let malformed = post_raw(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        b"{\"state\":".to_vec(),
    )
    .await;
    assert_eq!(malformed.status, StatusCode::BAD_REQUEST);
    assert_eq!(malformed.json()["message"], "JSON inválido.");

    let saved = save_state(&env.router, &session, state1.clone(), None).await;
    assert_eq!(saved.status, StatusCode::OK, "save: {}", saved.text());
    let saved_body = saved.json();
    assert_eq!(saved_body["ok"], true);
    assert_eq!(saved_body["schemaVersion"], SCHEMA_VERSION);
    assert!(saved_body["updatedAt"]
        .as_str()
        .is_some_and(|value| value.ends_with('Z')));
    assert!(!saved_body.to_string().contains("officeName"));
    let revision1 = saved_body["revision"]
        .as_str()
        .expect("revisão 1")
        .to_string();
    assert!(!revision1.is_empty());
    let etag1 = saved.header("etag").expect("ETag na gravação").to_string();
    assert!(etag1.starts_with('"') && etag1.ends_with('"'));
    assert_eq!(etag1.len(), 34);

    let fetched = get(&env.router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(fetched.status, StatusCode::OK);
    let fetched_body = fetched.json();
    let fetched_state = &fetched_body["state"];
    assert_eq!(fetched_state["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(fetched_state["dataVersion"], SCHEMA_VERSION);
    assert_eq!(
        fetched_state["settings"]["officeName"],
        "Escritório Sintético"
    );
    assert_eq!(fetched_state["tasks"], json!([]));
    assert!(fetched_state["settings"]["documentNamingTemplate"].is_string());
    assert_eq!(fetched_body["revision"], revision1);
    assert_eq!(fetched_body["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(fetched.header("etag"), Some(etag1.as_str()));
    assert!(fetched
        .header("vary")
        .is_some_and(|value| value.to_lowercase().contains("cookie")));
    assert_eq!(fetched.header("cache-control"), Some("no-store, private"));

    let not_modified = get_with_headers(
        &env.router,
        "/api/state",
        &[("cookie", &session.cookie), ("if-none-match", &etag1)],
    )
    .await;
    assert_eq!(not_modified.status, StatusCode::NOT_MODIFIED);
    assert!(not_modified.body.is_empty());
    assert_eq!(not_modified.header("etag"), Some(etag1.as_str()));
    let weak_not_modified = get_with_headers(
        &env.router,
        "/api/state",
        &[
            ("cookie", &session.cookie),
            ("if-none-match", &format!("W/{etag1}")),
        ],
    )
    .await;
    assert_eq!(weak_not_modified.status, StatusCode::NOT_MODIFIED);
    let wildcard_not_modified = get_with_headers(
        &env.router,
        "/api/state",
        &[("cookie", &session.cookie), ("if-none-match", "*")],
    )
    .await;
    assert_eq!(wildcard_not_modified.status, StatusCode::NOT_MODIFIED);
    let list_not_modified = get_with_headers(
        &env.router,
        "/api/state",
        &[
            ("cookie", &session.cookie),
            ("if-none-match", &format!("\"outro\", {etag1}")),
        ],
    )
    .await;
    assert_eq!(list_not_modified.status, StatusCode::NOT_MODIFIED);
    let different = get_with_headers(
        &env.router,
        "/api/state",
        &[("cookie", &session.cookie), ("if-none-match", "\"outro\"")],
    )
    .await;
    assert_eq!(different.status, StatusCode::OK);

    let state_file = env.data_dir.join(APP_STATE_FILE_NAME);
    let persisted_raw = fs::read_to_string(&state_file).expect("arquivo de estado");
    assert!(!persisted_raw.contains("officeName"));
    assert!(!persisted_raw.contains("Escritório Sintético"));
    let persisted: Value = serde_json::from_str(&persisted_raw).expect("JSON persistido");
    assert_eq!(persisted["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(persisted["revision"], revision1);
    assert_eq!(persisted["algorithm"], "aes-256-gcm");
    assert_eq!(persisted["version"], 1);
    assert!(persisted.get("state").is_none());
    assert!(persisted["encrypted"]["ciphertext"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    assert!(persisted["encrypted"]["iv"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    assert!(persisted["encrypted"]["tag"]
        .as_str()
        .is_some_and(|value| !value.is_empty()));
    assert!(fs::read_dir(&env.data_dir)
        .expect("lista data dir")
        .filter_map(Result::ok)
        .all(|entry| !entry.file_name().to_string_lossy().contains(".tmp-")));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&state_file)
            .expect("metadata estado")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let auth_mode = fs::metadata(env.data_dir.join("security.json"))
            .expect("metadata security")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(auth_mode, 0o600);
    }

    let no_revision = save_state(&env.router, &session, state1.clone(), None).await;
    assert_eq!(no_revision.status, StatusCode::CONFLICT);
    assert_eq!(no_revision.json()["code"], "REVISION_CONFLICT");
    assert_eq!(no_revision.json()["currentRevision"], revision1);

    let wrong_revision = save_state(
        &env.router,
        &session,
        sample_state("Outro"),
        Some("revisao-inexistente"),
    )
    .await;
    assert_eq!(wrong_revision.status, StatusCode::CONFLICT);
    assert_eq!(wrong_revision.json()["currentRevision"], revision1);

    let non_string_revision = post_json(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "state": state1, "expectedRevision": 123 }),
    )
    .await;
    assert_eq!(non_string_revision.status, StatusCode::BAD_REQUEST);

    let stale_header = post_state_with_if_match(
        &env.router,
        &session,
        &json!({ "state": state1 }),
        Some("revisao-inexistente"),
    )
    .await;
    assert_eq!(stale_header.status, StatusCode::CONFLICT);

    let state2 = sample_state("Escritório Sintético 2");
    let mixed = post_state_with_if_match(
        &env.router,
        &session,
        &json!({ "state": state2, "expectedRevision": revision1 }),
        Some(&etag1),
    )
    .await;
    assert_eq!(
        mixed.status,
        StatusCode::OK,
        "save com ETag: {}",
        mixed.text()
    );
    let revision2 = mixed.json()["revision"]
        .as_str()
        .expect("revisão 2")
        .to_string();
    assert_ne!(revision2, revision1);
    let etag2 = mixed.header("etag").expect("ETag 2").to_string();
    assert_ne!(etag2, etag1);

    let stale_etag_new_body = post_state_with_if_match(
        &env.router,
        &session,
        &json!({ "state": state1, "expectedRevision": revision2 }),
        Some(&etag1),
    )
    .await;
    assert_eq!(stale_etag_new_body.status, StatusCode::CONFLICT);
    assert_eq!(stale_etag_new_body.json()["currentRevision"], revision2);

    let etag_only = post_state_with_if_match(
        &env.router,
        &session,
        &json!({ "state": state2 }),
        Some(&etag2),
    )
    .await;
    assert_eq!(
        etag_only.status,
        StatusCode::OK,
        "If-Match ETag: {}",
        etag_only.text()
    );
    let revision3 = etag_only.json()["revision"]
        .as_str()
        .expect("revisão 3")
        .to_string();
    assert_ne!(revision3, revision2);

    let alias_revision = post_json(
        &env.router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "state": state2, "revision": revision3 }),
    )
    .await;
    assert_eq!(alias_revision.status, StatusCode::OK);
    let revision4 = alias_revision.json()["revision"]
        .as_str()
        .expect("revisão 4")
        .to_string();

    let any_revision = post_state_with_if_match(
        &env.router,
        &session,
        &json!({ "state": state1, "expectedRevision": revision4 }),
        Some("*"),
    )
    .await;
    assert_eq!(any_revision.status, StatusCode::OK);
    let revision5 = any_revision.json()["revision"]
        .as_str()
        .expect("revisão 5")
        .to_string();

    let invalid_if_match = post_state_with_if_match(
        &env.router,
        &session,
        &json!({ "state": state1, "expectedRevision": revision5 }),
        Some("\"\""),
    )
    .await;
    assert_eq!(invalid_if_match.status, StatusCode::BAD_REQUEST);

    let future_schema = save_state(
        &env.router,
        &session,
        json!({ "schemaVersion": SCHEMA_VERSION + 1 }),
        Some(&revision5),
    )
    .await;
    assert_eq!(future_schema.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(future_schema.json()["code"], "FUTURE_SCHEMA");
    let outdated_schema = save_state(
        &env.router,
        &session,
        json!({ "schemaVersion": SCHEMA_VERSION - 1, "settings": {} }),
        Some(&revision5),
    )
    .await;
    assert_eq!(outdated_schema.status, StatusCode::BAD_REQUEST);
    assert!(outdated_schema.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("desatualizado")));
    let still_revision5 = get(&env.router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(still_revision5.json()["revision"], revision5);

    let fresh = env_without_static();
    let fresh_session = setup_admin(&fresh.router).await;
    let star_without_state = post_state_with_if_match(
        &fresh.router,
        &fresh_session,
        &json!({ "state": sample_state("Sem estado") }),
        Some("*"),
    )
    .await;
    assert_eq!(star_without_state.status, StatusCode::CONFLICT);
    assert!(star_without_state.json().get("currentRevision").is_none());

    let metadata_unauth = get(&env.router, "/api/system/api-metadata", None).await;
    assert_eq!(metadata_unauth.status, StatusCode::UNAUTHORIZED);
    let metadata = get(
        &env.router,
        "/api/system/api-metadata",
        Some(&session.cookie),
    )
    .await;
    assert_eq!(metadata.status, StatusCode::OK);
    assert_security_headers(&metadata);
    assert_api_headers(&metadata);
    let metadata_body = metadata.json();
    assert_eq!(metadata_body["product"], "ATRIUM");
    assert_eq!(
        metadata_body["applicationVersion"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(
        metadata_body["contractVersion"],
        atrium_server::API_CONTRACT_VERSION
    );
    assert_eq!(metadata_body["stability"], "internal");
    assert_eq!(metadata_body["routeVersioning"], "unversioned-internal");
    assert_eq!(metadata_body["publicApi"], false);
    assert_eq!(metadata_body["supportedVersionPrefixes"], json!([]));
    assert!(metadata_body.get("routes").is_none());

    let unknown_version = get(&env.router, "/api/v999/state", Some(&session.cookie)).await;
    assert_eq!(unknown_version.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_version.json()["code"], "UNSUPPORTED_API_VERSION");
    assert_eq!(
        unknown_version.json()["message"],
        "Versão de API não suportada."
    );
    let unknown_version_upper = get(&env.router, "/api/V2/state", Some(&session.cookie)).await;
    assert_eq!(unknown_version_upper.status, StatusCode::NOT_FOUND);
    assert_eq!(
        unknown_version_upper.json()["code"],
        "UNSUPPORTED_API_VERSION"
    );

    let unknown_route = get(&env.router, "/api/nao-existe", Some(&session.cookie)).await;
    assert_eq!(unknown_route.status, StatusCode::NOT_FOUND);
    assert_eq!(unknown_route.json()["code"], "NOT_FOUND");

    let dot_path = get(&env.router, "/api/%2e%2e/state", Some(&session.cookie)).await;
    assert_eq!(dot_path.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        dot_path.json()["message"],
        "Caminho da requisição inválido."
    );
    assert_security_headers(&dot_path);
}

#[tokio::test]
async fn limite_de_corpo_e_erro_json_em_413() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let mut config = test_config(&data_dir, &temp.path().join("ui"));
    config.max_state_bytes = 4096;
    let router = build_router(config).expect("router");
    let session = setup_admin(&router).await;

    let big_state = json!({
        "schemaVersion": SCHEMA_VERSION,
        "notes": "x".repeat(5000),
    });
    let oversized = save_state(&router, &session, big_state, None).await;
    assert_eq!(oversized.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(oversized.is_json());
    assert_security_headers(&oversized);
    assert_api_headers(&oversized);
    assert!(oversized.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("limite")));

    let small_state = json!({ "ok": true });
    let saved = save_state(&router, &session, small_state, None).await;
    assert_eq!(saved.status, StatusCode::OK);

    let malformed_setup = post_raw(
        &router,
        "/api/auth/setup",
        None,
        None,
        b"nao-e-json".to_vec(),
    )
    .await;
    assert_eq!(malformed_setup.status, StatusCode::BAD_REQUEST);
    assert!(malformed_setup.is_json());
    assert_eq!(malformed_setup.json()["message"], "JSON inválido.");
}

#[tokio::test]
async fn auth_e_estado_persistem_entre_reinicios() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let static_dir = root.join("ui");
    let config = test_config(&data_dir, &static_dir);

    let router1 = build_router(config.clone()).expect("router 1");
    let session = setup_admin(&router1).await;
    let state = sample_state("Persistente");
    let saved = save_state(&router1, &session, state.clone(), None).await;
    assert_eq!(saved.status, StatusCode::OK);
    let revision = saved.json()["revision"]
        .as_str()
        .expect("revisão")
        .to_string();
    drop(router1);

    let router2 = build_router(config.clone()).expect("router 2");
    let status = get(&router2, "/api/auth/status", None).await.json();
    assert_eq!(status["configured"], true);
    assert_eq!(status["authenticated"], false);
    // Com snapshot cifrado persistente (`sessions.enc.json`), a sessão ativa
    // sobrevive ao reinício com a mesma chave e diretório de dados.
    let old_session = get(&router2, "/api/auth/status", Some(&session.cookie))
        .await
        .json();
    assert_eq!(old_session["authenticated"], true);
    let logout = post_json(
        &router2,
        "/api/auth/logout",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK);
    let after_logout = get(&router2, "/api/auth/status", Some(&session.cookie))
        .await
        .json();
    assert_eq!(after_logout["authenticated"], false);

    let login = post_json(
        &router2,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK);
    let new_session = support::Session {
        cookie: login.session_cookie(),
        csrf: login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };
    let fetched = get(&router2, "/api/state", Some(&new_session.cookie)).await;
    assert_eq!(fetched.status, StatusCode::OK);
    assert_eq!(
        fetched.json()["state"]["settings"]["officeName"],
        "Persistente"
    );
    assert_eq!(fetched.json()["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(fetched.json()["revision"], revision);

    let state2 = sample_state("Persistente 2");
    let saved2 = save_state(&router2, &new_session, state2.clone(), Some(&revision)).await;
    assert_eq!(saved2.status, StatusCode::OK);
    assert_ne!(saved2.json()["revision"], revision);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escritas_concorrentes_com_mesma_revisao_geram_200_e_409() {
    let env = env_without_static();
    let session = setup_admin(&env.router).await;
    let base_state = sample_state("Base");
    let initial = save_state(&env.router, &session, base_state.clone(), None).await;
    assert_eq!(initial.status, StatusCode::OK);
    let base_revision = initial.json()["revision"]
        .as_str()
        .expect("revisão base")
        .to_string();

    let state_a = sample_state("Escritório corrida A");
    let state_b = sample_state("Escritório corrida B");
    let (response_a, response_b) = tokio::join!(
        save_state(&env.router, &session, state_a.clone(), Some(&base_revision)),
        save_state(&env.router, &session, state_b.clone(), Some(&base_revision)),
    );
    let statuses = (response_a.status, response_b.status);
    assert!(
        (statuses.0 == StatusCode::OK && statuses.1 == StatusCode::CONFLICT)
            || (statuses.0 == StatusCode::CONFLICT && statuses.1 == StatusCode::OK),
        "esperado 200/409, obtido {:?} / {:?}",
        statuses.0,
        statuses.1
    );
    let (winner, loser, winner_state) = if response_a.status == StatusCode::OK {
        (&response_a, &response_b, state_a)
    } else {
        (&response_b, &response_a, state_b)
    };
    assert_eq!(loser.json()["code"], "REVISION_CONFLICT");
    let winner_revision = winner.json()["revision"]
        .as_str()
        .expect("revisão vencedora")
        .to_string();
    assert_eq!(loser.json()["currentRevision"], winner_revision);

    let final_state = get(&env.router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(final_state.status, StatusCode::OK);
    assert_eq!(final_state.json()["revision"], winner_revision);
    assert_eq!(
        final_state.json()["state"]["settings"]["officeName"],
        winner_state["settings"]["officeName"]
    );
}

#[tokio::test]
async fn portas_em_memoria_sao_injetaveis_sem_tocar_disco() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    let data_dir = root.join("data-nao-criado");
    let static_dir = root.join("ui-ausente");
    let config = test_config(&data_dir, &static_dir);
    let states: Arc<dyn StateRepository> =
        Arc::new(InMemoryStateRepository::with_clock(Arc::new(SystemClock)));
    let auth: Arc<dyn atrium_server::ports::AuthService> =
        Arc::new(ReferenceAuthService::in_memory());
    let router = build_router_with_ports(
        config,
        states,
        auth,
        Arc::new(SchemaVersionValidator),
        Arc::new(SystemClock),
    );

    let health = get(&router, "/api/health", None).await;
    assert_eq!(health.json()["storeStatus"], "NEW_INSTALL");

    let session = setup_admin(&router).await;
    let saved = save_state(&router, &session, sample_state("Memória"), None).await;
    assert_eq!(saved.status, StatusCode::OK);
    assert_eq!(
        get(&router, "/api/state", Some(&session.cookie))
            .await
            .json()["state"],
        sample_state("Memória")
    );
    let health_after = get(&router, "/api/health", None).await;
    assert_eq!(health_after.json()["storeStatus"], "READY");
    assert!(
        !data_dir.exists(),
        "adaptadores em memória não devem criar arquivos"
    );

    let direct = InMemoryStateRepository::new();
    assert_eq!(direct.load().expect("load inicial"), None);
    assert!(matches!(
        direct.save(Some("revisao-errada"), sample_state("x")),
        Err(StateRepositoryError::Conflict { .. })
    ));
    let first = direct
        .save(None, sample_state("Primeiro"))
        .expect("primeiro save");
    let first_revision = first.revision.expect("revisão");
    let conflict = direct.save(None, sample_state("Segundo"));
    assert!(matches!(
        conflict,
        Err(StateRepositoryError::Conflict { current_revision })
            if current_revision.as_deref() == Some(first_revision.as_str())
    ));
    assert!(direct
        .save(Some(&first_revision), sample_state("Terceiro"))
        .is_ok());

    let file_repo = FileStateRepository::new(root.join("estado.json"));
    assert_eq!(file_repo.load().expect("load arquivo"), None);
    assert!(matches!(
        file_repo.save(Some("errada"), sample_state("x")),
        Err(StateRepositoryError::Conflict { .. })
    ));
    let saved_file = file_repo
        .save(None, sample_state("Arquivo"))
        .expect("save arquivo");
    assert!(saved_file.revision.is_some());
}
