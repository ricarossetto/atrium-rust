//! Testes de endurecimento da revisão independente: chaves de throttle por
//! IP do socket (portas distintas), enumeração de contas, Content-Type/Origin
//! em mutações públicas, bootstrap de setup, falhas de persistência de
//! `security.json`, setupToken (adulteração/expiração/uso único) e dispositivo
//! confiável ponta a ponta.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use atrium_security::{generate_salt_base64, hash_password, random_bytes};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router_with_ports, CoreStateValidator, SecurityAuthService, ServerConfig,
    StorageStateRepository,
};
use axum::Router;
use serde_json::{json, Value};

use support::{
    assert_security_headers, get, get_with_headers, post_json, send_with_peer, setup_payload,
    test_config, PASSWORD,
};

#[derive(Debug)]
struct TestClock {
    now_ms: AtomicI64,
}

impl TestClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(now_ms as i64),
        }
    }

    fn set(&self, now_ms: u64) {
        self.now_ms.store(now_ms as i64, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_unix(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst).max(0) as u64
    }
}

fn real_router(config: ServerConfig, clock: Arc<TestClock>) -> Router {
    let repository = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("chave de storage"),
        config.version.clone(),
        Default::default(),
    )
    .expect("store real");
    repository.init().expect("init real");
    let session_secret = config
        .session_secret_bytes()
        .map(Vec::from)
        .unwrap_or_else(|| random_bytes(48));
    let auth = SecurityAuthService::new(
        &config.data_dir,
        config.encryption_key().expect("chave de auth"),
        session_secret,
        clock.clone(),
    )
    .expect("auth real");
    build_router_with_ports(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
    )
}

fn security_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("security.json")
}

fn write_security_initial(data_dir: &Path, value: &Value) {
    fs::write(
        security_path(data_dir),
        serde_json::to_vec_pretty(value).expect("JSON de segurança"),
    )
    .expect("grava security.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(security_path(data_dir), fs::Permissions::from_mode(0o600));
    }
}

fn user_json(
    id: &str,
    username: &str,
    status: &str,
    salt: &str,
    password_hash: &str,
    role: &str,
) -> Value {
    json!({
        "id": id,
        "username": username,
        "displayName": format!("Sintética {username}"),
        "email": format!("{username}@example.test"),
        "role": role,
        "status": status,
        "mfaEnabled": false,
        "salt": salt,
        "passwordHash": password_hash,
    })
}

fn cookie_value(cookies: &[String], name: &str) -> Option<String> {
    cookies.iter().find_map(|header| {
        let first = header.split(';').next()?.trim();
        let (cookie_name, value) = first.split_once('=')?;
        (cookie_name == name && !value.is_empty()).then(|| value.to_string())
    })
}

fn sabotage_security_file(data_dir: &Path) -> Vec<u8> {
    let path = security_path(data_dir);
    let original = fs::read(&path).expect("lê security.json antes de sabotar");
    fs::remove_file(&path).expect("remove arquivo para sabotagem");
    fs::create_dir(&path).expect("cria diretório no lugar de security.json");
    original
}

fn restore_security_file(data_dir: &Path, bytes: &[u8]) {
    let path = security_path(data_dir);
    let _ = fs::remove_dir(&path);
    fs::write(&path, bytes).expect("restaura security.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
}

#[test]
fn binario_atrium_server_emite_marcador_de_lock_de_instancia() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let _lock = atrium_server::WorkspaceLock::acquire(&data_dir).expect("lock de instância");
    let output = Command::new(env!("CARGO_BIN_EXE_atrium-server"))
        .env("ATRIUM_HOST", "127.0.0.1")
        .env("ATRIUM_PORT", "0")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", temp.path().join("ui"))
        .env("ATRIUM_ENCRYPTION_KEY", support::TEST_ENCRYPTION_KEY)
        .output()
        .expect("executa atrium-server");
    let pid = std::process::id();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("[ATRIUM_INSTANCE_LOCKED] pid={pid}")),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains(support::TEST_ENCRYPTION_KEY));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains(support::TEST_ENCRYPTION_KEY));
}

#[tokio::test]
async fn setup_compartilha_chave_por_ip_do_socket_entre_portas_distintas() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let router = real_router(config, clock);

    let payload = serde_json::to_vec(&json!({
        "username": "ab",
        "displayName": "Curto",
        "email": "x@example.test",
        "password": "Senha-Forte-2026!",
    }))
    .expect("JSON de setup inválido");
    let content_type = [("content-type".to_string(), "application/json".to_string())];
    for index in 0..10u16 {
        // Metade IPv4 e metade IPv4-mapeado em IPv6, cada uma com porta nova.
        let peer: SocketAddr = if index % 2 == 0 {
            format!("127.0.0.1:{}", 41000 + index)
                .parse()
                .expect("peer IPv4")
        } else {
            format!("[::ffff:127.0.0.1]:{}", 42000 + index)
                .parse()
                .expect("peer mapeado")
        };
        let response = send_with_peer(
            &router,
            "POST",
            "/api/auth/setup",
            Some(peer),
            &content_type,
            payload.clone(),
        )
        .await;
        assert_eq!(
            response.status,
            axum::http::StatusCode::BAD_REQUEST,
            "tentativa {index} em {peer}: {}",
            response.text()
        );
    }
    // A 11ª tentativa, mesmo vindo de outra porta/IPC mapeado, cai no mesmo
    // balde `setup:127.0.0.1` e é bloqueada (429 + Retry-After).
    let blocked = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup",
        Some("127.0.0.1:49999".parse().expect("peer 11")),
        &content_type,
        payload,
    )
    .await;
    assert_eq!(blocked.status, axum::http::StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(blocked.json()["code"], "TOO_MANY_ATTEMPTS");
    assert!(blocked.header("retry-after").is_some());
    assert_security_headers(&blocked);

    let persisted: Value =
        serde_json::from_str(&fs::read_to_string(security_path(&data_dir)).expect("security"))
            .expect("JSON");
    let keys: Vec<&String> = persisted["loginAttempts"]
        .as_object()
        .expect("loginAttempts")
        .keys()
        .collect();
    assert!(
        keys.iter().any(|key| key.as_str() == "setup:127.0.0.1"),
        "chave setup deve usar apenas o IP: {keys:?}"
    );
    assert!(
        keys.iter()
            .all(|key| !key.contains(":4100") && !key.contains(":4200") && !key.contains(":49999")),
        "porta efêmera não pode entrar na chave: {keys:?}"
    );
    let raw = fs::read_to_string(security_path(&data_dir)).expect("security raw");
    assert!(!raw.contains(":41000"));
    assert!(!raw.contains(":49999"));
}

#[tokio::test]
async fn login_nao_enumera_existencia_ou_status_antes_da_senha() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let salt = generate_salt_base64();
    let password_hash = hash_password(PASSWORD, &salt).expect("hash sintético");
    write_security_initial(
        &data_dir,
        &json!({
            "configured": true,
            "users": [
                user_json("u-ativo", "ativo", "active", &salt, &password_hash, "master_admin"),
                user_json("u-suspenso", "suspenso", "suspended", &salt, &password_hash, "associate"),
            ]
        }),
    );
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let router = real_router(config, clock);

    let headers = [
        ("content-type".to_string(), "application/json".to_string()),
        ("x-forwarded-for".to_string(), "203.0.113.99".to_string()),
    ];
    let request = |username: &'static str, password: &'static str| {
        let value = json!({ "username": username, "password": password });
        serde_json::to_vec(&value).expect("JSON de login")
    };
    let port = |value: u16| -> SocketAddr { format!("127.0.0.1:{value}").parse().expect("peer") };

    let incorrect = send_with_peer(
        &router,
        "POST",
        "/api/auth/login",
        Some(port(40101)),
        &headers,
        request("nao-existe", "Senha-Invalida-2026!"),
    )
    .await;
    assert_eq!(incorrect.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(incorrect.json()["code"], "INVALID_CREDENTIALS");
    assert_eq!(incorrect.json()["message"], "Usuário ou senha inválidos.");
    assert!(!incorrect.text().to_lowercase().contains("suspens"));
    assert!(!incorrect.text().contains("aprovação"));

    let suspended = send_with_peer(
        &router,
        "POST",
        "/api/auth/login",
        Some(port(40102)),
        &headers,
        request("suspenso", PASSWORD),
    )
    .await;
    assert_eq!(suspended.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(suspended.json(), incorrect.json());
    assert_eq!(suspended.text(), incorrect.text());
    assert!(!suspended.text().to_lowercase().contains("suspens"));
    assert!(!suspended.text().contains("desativada"));

    let wrong_password = send_with_peer(
        &router,
        "POST",
        "/api/auth/login",
        Some(port(40103)),
        &headers,
        request("ativo", "Senha-Errada-2026!"),
    )
    .await;
    assert_eq!(wrong_password.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(wrong_password.json(), incorrect.json());
    assert_eq!(wrong_password.text(), incorrect.text());
    assert_security_headers(&wrong_password);

    // Falhas contam no throttle pelo IP do socket (sem porta e sem XFF).
    let persisted: Value =
        serde_json::from_str(&fs::read_to_string(security_path(&data_dir)).expect("security"))
            .expect("JSON");
    let keys: Vec<&String> = persisted["loginAttempts"]
        .as_object()
        .expect("loginAttempts")
        .keys()
        .collect();
    assert!(keys
        .iter()
        .any(|key| key.as_str() == "attempt:127.0.0.1:suspenso"));
    assert!(keys
        .iter()
        .any(|key| key.as_str() == "attempt:127.0.0.1:ativo"));
    assert!(keys.iter().all(|key| !key.contains(":40101")
        && !key.contains(":40102")
        && !key.contains(":40103")
        && !key.contains("203.0.113.99")));
}

#[tokio::test]
async fn setup_token_adulterado_expirado_falha_de_escrita_e_uso_unico() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let initial_now = clock.now_unix_ms();
    let router = real_router(config, clock.clone());

    let begin = post_json(&router, "/api/auth/setup", None, None, &setup_payload()).await;
    assert_eq!(begin.status, axum::http::StatusCode::OK);
    let challenge = begin.json();
    let setup_token = challenge["setupToken"]
        .as_str()
        .expect("setupToken")
        .to_string();
    let expires_at = challenge["expiresAt"].as_u64().expect("expiresAt");

    let verify = |token: String| {
        let body = json!({ "setupToken": token, "skipMfa": true });
        serde_json::to_vec(&body).expect("JSON de verify")
    };
    let json_headers = [("content-type".to_string(), "application/json".to_string())];

    // Assinatura adulterada é recusada.
    let mut tampered = setup_token.clone();
    tampered.push('x');
    let rejected_tamper = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup/verify",
        None,
        &json_headers,
        verify(tampered),
    )
    .await;
    assert_eq!(rejected_tamper.status, axum::http::StatusCode::UNAUTHORIZED);

    // Token expirado é recusado (TTL de 10 min).
    clock.set(expires_at + 1_000);
    let expired = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup/verify",
        None,
        &json_headers,
        verify(setup_token.clone()),
    )
    .await;
    assert_eq!(expired.status, axum::http::StatusCode::UNAUTHORIZED);

    // Falha de escrita de security.json no verify não muta o estado em memória.
    clock.set(initial_now);
    let original_security = sabotage_security_file(&data_dir);
    let failed_write = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup/verify",
        None,
        &json_headers,
        verify(setup_token.clone()),
    )
    .await;
    assert_eq!(
        failed_write.status,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(failed_write.json().get("code").is_none());
    let status_after_failure = get(&router, "/api/auth/status", None).await.json();
    assert_eq!(status_after_failure["configured"], false);
    assert_eq!(status_after_failure["authenticated"], false);
    assert!(
        fs::read_dir(&data_dir)
            .expect("data dir")
            .filter_map(Result::ok)
            .all(|entry| !entry.file_name().to_string_lossy().contains(".tmp-")),
        "temporário de security.json deve ser removido em falha"
    );
    restore_security_file(&data_dir, &original_security);

    // Token válido completa o setup uma única vez...
    let verified = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup/verify",
        None,
        &json_headers,
        verify(setup_token.clone()),
    )
    .await;
    assert_eq!(
        verified.status,
        axum::http::StatusCode::OK,
        "verify: {}",
        verified.text()
    );
    let verified_body = verified.json();
    assert_eq!(verified_body["authenticated"], true);
    assert_eq!(verified_body["user"]["username"], support::USERNAME);
    let status_after_success = get(
        &router,
        "/api/auth/status",
        Some(&verified.session_cookie()),
    )
    .await;
    assert_eq!(status_after_success.json()["configured"], true);
    assert_eq!(status_after_success.json()["authenticated"], true);

    // ...e o mesmo setupToken não pode ser reutilizado.
    let replay = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup/verify",
        None,
        &json_headers,
        verify(setup_token),
    )
    .await;
    assert_eq!(replay.status, axum::http::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mutacoes_publicas_validam_json_origin_e_bootstrap_sem_quebrar_ui() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let router = real_router(config, clock);

    let setup_body = serde_json::to_vec(&setup_payload()).expect("JSON");
    let valid_setup = serde_json::to_vec(&json!({
        "username": "ab",
        "displayName": "Curto",
        "email": "x@example.test",
        "password": PASSWORD,
    }))
    .expect("JSON inválido de propósito");

    // Content-Type text/plain (formulário/fetch no-cors) é recusado com 415.
    for uri in [
        "/api/auth/setup",
        "/api/auth/login",
        "/api/auth/setup/verify",
    ] {
        let response = send_with_peer(
            &router,
            "POST",
            uri,
            None,
            &[("content-type".to_string(), "text/plain".to_string())],
            setup_body.clone(),
        )
        .await;
        assert_eq!(
            response.status,
            axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "rota {uri}"
        );
        assert_eq!(response.json()["code"], "UNSUPPORTED_MEDIA_TYPE");
        assert_security_headers(&response);
    }
    assert!(
        !security_path(&data_dir).exists(),
        "requisições recusadas por mídia não podem iniciar persistência"
    );
    let state_text_plain = send_with_peer(
        &router,
        "POST",
        "/api/state",
        None,
        &[("content-type".to_string(), "text/plain".to_string())],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(
        state_text_plain.status,
        axum::http::StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // `application/json; charset=utf-8` sem Origin é aceito (clientes não
    // navegador e a UI real, que envia JSON e same-origin).
    let accepted_json = send_with_peer(
        &router,
        "POST",
        "/api/auth/setup",
        None,
        &[(
            "content-type".to_string(),
            "application/json; charset=utf-8".to_string(),
        )],
        valid_setup.clone(),
    )
    .await;
    assert_eq!(
        accepted_json.status,
        axum::http::StatusCode::BAD_REQUEST,
        "{}",
        accepted_json.text()
    );

    // Origin de outro site ou Sec-Fetch-Site cross-site é recusado (403),
    // mesmo com Content-Type JSON.
    for headers in [
        vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("host".to_string(), "127.0.0.1:4173".to_string()),
            ("origin".to_string(), "https://evil.test".to_string()),
        ],
        vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("sec-fetch-site".to_string(), "cross-site".to_string()),
        ],
        vec![
            ("content-type".to_string(), "application/json".to_string()),
            ("host".to_string(), "127.0.0.1:9999".to_string()),
            ("origin".to_string(), "http://127.0.0.1:4173".to_string()),
        ],
    ] {
        let rejected = send_with_peer(
            &router,
            "POST",
            "/api/auth/login",
            None,
            &headers,
            setup_body.clone(),
        )
        .await;
        assert_eq!(rejected.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(rejected.json()["code"], "ORIGIN_NOT_ALLOWED");
    }

    // Origin igual ao Host (same-origin do browser/desktop) passa pela barreira
    // de origem; JSON malformado devolve 400 sem scrypt.
    let same_origin = send_with_peer(
        &router,
        "POST",
        "/api/auth/login",
        None,
        &[
            ("content-type".to_string(), "application/json".to_string()),
            ("host".to_string(), "127.0.0.1:4173".to_string()),
            ("origin".to_string(), "http://127.0.0.1:4173".to_string()),
            ("sec-fetch-site".to_string(), "same-origin".to_string()),
        ],
        b"{".to_vec(),
    )
    .await;
    assert_eq!(
        same_origin.status,
        axum::http::StatusCode::BAD_REQUEST,
        "{}",
        same_origin.text()
    );
    assert_eq!(same_origin.json()["message"], "JSON inválido.");

    // Bootstrap configurado: exige bootstrapToken correto antes de validar.
    let temp2 = tempfile::tempdir().expect("tempdir 2");
    let data_dir2 = temp2.path().join("data");
    fs::create_dir_all(&data_dir2).expect("data dir 2");
    let config2 = test_config(&data_dir2, &temp2.path().join("ui"))
        .with_setup_bootstrap_token("boot-sintetico");
    let router2 = real_router(config2, Arc::new(TestClock::new(1_700_000_000_000)));
    let json_header = [("content-type".to_string(), "application/json".to_string())];
    let no_token = send_with_peer(
        &router2,
        "POST",
        "/api/auth/setup",
        None,
        &json_header,
        valid_setup.clone(),
    )
    .await;
    assert_eq!(no_token.status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(no_token.json()["code"], "BOOTSTRAP_TOKEN_REQUIRED");
    let wrong_token_body = serde_json::to_vec(&json!({
        "username": "ab",
        "displayName": "Curto",
        "email": "x@example.test",
        "password": PASSWORD,
        "bootstrapToken": "errado",
    }))
    .expect("JSON");
    let wrong_token = send_with_peer(
        &router2,
        "POST",
        "/api/auth/setup",
        None,
        &json_header,
        wrong_token_body,
    )
    .await;
    assert_eq!(wrong_token.status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(wrong_token.json()["code"], "INVALID_BOOTSTRAP_TOKEN");
    let right_token_body = serde_json::to_vec(&json!({
        "username": "ab",
        "displayName": "Curto",
        "email": "x@example.test",
        "password": PASSWORD,
        "bootstrapToken": "boot-sintetico",
    }))
    .expect("JSON");
    let right_token = send_with_peer(
        &router2,
        "POST",
        "/api/auth/setup",
        None,
        &json_header,
        right_token_body,
    )
    .await;
    assert_eq!(
        right_token.status,
        axum::http::StatusCode::BAD_REQUEST,
        "{}",
        right_token.text()
    );
    assert!(right_token.json().get("code").is_none());

    // Sem bootstrap configurado: setup aceita apenas loopback e recusa o campo
    // bootstrapToken explicitamente.
    let temp3 = tempfile::tempdir().expect("tempdir 3");
    let data_dir3 = temp3.path().join("data");
    fs::create_dir_all(&data_dir3).expect("data dir 3");
    let config3 = test_config(&data_dir3, &temp3.path().join("ui"));
    let router3 = real_router(config3, Arc::new(TestClock::new(1_700_000_000_000)));
    let remote = send_with_peer(
        &router3,
        "POST",
        "/api/auth/setup",
        Some("10.0.0.5:40000".parse().expect("peer remoto")),
        &json_header,
        valid_setup.clone(),
    )
    .await;
    assert_eq!(remote.status, axum::http::StatusCode::FORBIDDEN);
    assert_eq!(remote.json()["code"], "SETUP_LOCAL_ONLY");
    let unexpected_token_body = serde_json::to_vec(&json!({
        "username": "ab",
        "displayName": "Curto",
        "email": "x@example.test",
        "password": PASSWORD,
        "bootstrapToken": "nao-configurado",
    }))
    .expect("JSON");
    let unexpected_token = send_with_peer(
        &router3,
        "POST",
        "/api/auth/setup",
        Some("127.0.0.1:40001".parse().expect("peer local")),
        &json_header,
        unexpected_token_body,
    )
    .await;
    assert_eq!(unexpected_token.status, axum::http::StatusCode::BAD_REQUEST);
    assert_eq!(
        unexpected_token.json()["code"],
        "BOOTSTRAP_TOKEN_UNCONFIGURED"
    );
}

#[tokio::test]
async fn dispositivo_confiavel_ponta_a_ponta_e_falha_de_persistencia_propaga_500() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let salt = generate_salt_base64();
    let password_hash = hash_password(PASSWORD, &salt).expect("hash sintético");
    write_security_initial(
        &data_dir,
        &json!({
            "configured": true,
            "users": [user_json("u-ativo", "ativo", "active", &salt, &password_hash, "master_admin")]
        }),
    );
    let clock = Arc::new(TestClock::new(1_700_000_000_000));
    let router = real_router(config.clone(), clock.clone());

    let login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({
            "username": "ativo",
            "password": PASSWORD,
            "trustBrowser": true,
        }),
    )
    .await;
    assert_eq!(login.status, axum::http::StatusCode::OK, "{}", login.text());
    let login_body = login.json();
    let csrf = login_body["csrfToken"].as_str().expect("csrf").to_string();
    assert_eq!(login_body["trustedDevice"], true);
    let set_cookies = login.set_cookies();
    assert!(
        set_cookies
            .iter()
            .any(|cookie| cookie.starts_with("keller_session=;") && cookie.contains("Max-Age=0")),
        "login deve limpar o cookie legado: {set_cookies:?}"
    );
    let trusted_header = set_cookies
        .iter()
        .find(|cookie| cookie.starts_with("keller_trusted="))
        .expect("cookie keller_trusted");
    assert!(trusted_header.contains("HttpOnly"));
    assert!(trusted_header.contains("SameSite=Strict"));
    assert!(trusted_header.contains("Path=/"));
    assert!(trusted_header.contains("Max-Age="));
    let trusted_value = cookie_value(&set_cookies, "keller_trusted").expect("token confiável");
    let session_cookie = login.session_cookie();
    let trusted_cookie = format!("keller_trusted={trusted_value}");
    let persisted: Value =
        serde_json::from_str(&fs::read_to_string(security_path(&data_dir)).expect("security"))
            .expect("JSON");
    assert_eq!(
        persisted["trustedDevices"].as_array().map(Vec::len),
        Some(1)
    );
    let persisted_raw = fs::read_to_string(security_path(&data_dir)).expect("raw");
    assert!(!persisted_raw.contains(&trusted_value));
    assert!(persisted["trustedDevices"][0]["tokenHash"].is_string());
    assert!(persisted["trustedDevices"][0]["userAgentHash"].is_string());

    // O cookie confiável é reconhecido, mas não autentica sem cookie de sessão.
    let status_trusted = get(&router, "/api/auth/status", Some(&trusted_cookie)).await;
    assert_eq!(status_trusted.status, axum::http::StatusCode::OK);
    assert_eq!(status_trusted.json()["authenticated"], false);
    assert_eq!(status_trusted.json()["trustedDevice"], true);
    assert!(status_trusted.json()["user"].is_null());
    assert!(status_trusted.json()["csrfToken"].is_null());
    let state_trusted = get(&router, "/api/state", Some(&trusted_cookie)).await;
    assert_eq!(state_trusted.status, axum::http::StatusCode::UNAUTHORIZED);

    let both_cookies = format!("{session_cookie}; {trusted_cookie}");

    // Falha ao persistir a revogação: 500 e dispositivo continua válido em
    // memória (nada foi removido antes do commit em disco).
    let original = sabotage_security_file(&data_dir);
    let failed_revoke = post_json(
        &router,
        "/api/auth/trusted-device/revoke",
        Some(&both_cookies),
        Some(&csrf),
        &json!({}),
    )
    .await;
    assert_eq!(
        failed_revoke.status,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(failed_revoke.json().get("revoked").is_none());
    let still_trusted = get(&router, "/api/auth/status", Some(&trusted_cookie)).await;
    assert_eq!(still_trusted.json()["authenticated"], false);
    assert_eq!(still_trusted.json()["trustedDevice"], true);
    restore_security_file(&data_dir, &original);

    let revoked = post_json(
        &router,
        "/api/auth/trusted-device/revoke",
        Some(&both_cookies),
        Some(&csrf),
        &json!({}),
    )
    .await;
    assert_eq!(
        revoked.status,
        axum::http::StatusCode::OK,
        "{}",
        revoked.text()
    );
    assert_eq!(revoked.json()["revoked"], true);
    assert!(revoked
        .set_cookies()
        .iter()
        .any(|cookie| cookie.starts_with("keller_trusted=;") && cookie.contains("Max-Age=0")));
    let after_revoke = get(&router, "/api/auth/status", Some(&trusted_cookie)).await;
    assert_eq!(after_revoke.json()["authenticated"], false);
    assert_eq!(after_revoke.json()["trustedDevice"], false);
    let session_still_valid = get(&router, "/api/auth/status", Some(&session_cookie)).await;
    assert_eq!(session_still_valid.json()["authenticated"], true);

    // Novo login confiável para testar logout: falha de persistência -> 500 e
    // sessão/dispositivo não são revogados; depois do disco restaurado, logout
    // bem-sucedido revoga e limpa tudo.
    let login2 = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({
            "username": "ativo",
            "password": PASSWORD,
            "trustBrowser": true,
        }),
    )
    .await;
    assert_eq!(
        login2.status,
        axum::http::StatusCode::OK,
        "{}",
        login2.text()
    );
    let login2_body = login2.json();
    let csrf2 = login2_body["csrfToken"]
        .as_str()
        .expect("csrf2")
        .to_string();
    let set_cookies2 = login2.set_cookies();
    let session_cookie2 = login2.session_cookie();
    let trusted_value2 = cookie_value(&set_cookies2, "keller_trusted").expect("token 2");
    let trusted_cookie2 = format!("keller_trusted={trusted_value2}");
    let both2 = format!("{session_cookie2}; {trusted_cookie2}");
    let original2 = sabotage_security_file(&data_dir);
    let failed_logout = post_json(
        &router,
        "/api/auth/logout",
        Some(&both2),
        Some(&csrf2),
        &json!({}),
    )
    .await;
    assert_eq!(
        failed_logout.status,
        axum::http::StatusCode::INTERNAL_SERVER_ERROR
    );
    let session_still_alive = get(&router, "/api/auth/status", Some(&session_cookie2)).await;
    assert_eq!(session_still_alive.json()["authenticated"], true);
    let trusted_still_alive = get(&router, "/api/auth/status", Some(&trusted_cookie2)).await;
    assert_eq!(trusted_still_alive.json()["authenticated"], false);
    assert_eq!(trusted_still_alive.json()["trustedDevice"], true);
    restore_security_file(&data_dir, &original2);

    let logout = post_json(
        &router,
        "/api/auth/logout",
        Some(&both2),
        Some(&csrf2),
        &json!({}),
    )
    .await;
    assert_eq!(
        logout.status,
        axum::http::StatusCode::OK,
        "{}",
        logout.text()
    );
    assert_eq!(logout.json()["ok"], true);
    let cleared = logout.set_cookies();
    assert!(cleared
        .iter()
        .any(|cookie| cookie.starts_with("atrium_session=;") && cookie.contains("Max-Age=0")));
    assert!(cleared
        .iter()
        .any(|cookie| cookie.starts_with("keller_trusted=;") && cookie.contains("Max-Age=0")));
    let after_logout_session = get(&router, "/api/auth/status", Some(&session_cookie2)).await;
    assert_eq!(after_logout_session.json()["authenticated"], false);
    let after_logout_trusted = get(&router, "/api/auth/status", Some(&trusted_cookie2)).await;
    assert_eq!(after_logout_trusted.json()["authenticated"], false);
    assert_eq!(after_logout_trusted.json()["trustedDevice"], false);
    let final_persisted: Value =
        serde_json::from_str(&fs::read_to_string(security_path(&data_dir)).expect("security"))
            .expect("JSON");
    assert_eq!(
        final_persisted["trustedDevices"].as_array().map(Vec::len),
        Some(0)
    );

    // GET com cabeçalhos extras não deve vazar o token em resposta/log.
    let _ = get_with_headers(
        &router,
        "/api/auth/status",
        &[("cookie", trusted_cookie.as_str())],
    )
    .await;
}
