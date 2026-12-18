//! Integração real de `atrium-server` com `atrium-storage`, `atrium-security` e
//! `atrium-core`: migração/quarentena/schema futuro/lock, MFA TOTP anti-replay,
//! códigos de recuperação, RBAC e throttle persistido em `security.json`.

mod support;

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use atrium_security::{generate_totp, totp_counter_at, Revision, StateEnvelope};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router, build_router_with_ports, serve, CoreStateValidator, ReferenceAuthService,
    SecurityAuthService, ServeError, ServerConfig, StorageStateRepository, SystemClock,
    APP_STATE_FILE_NAME,
};
use atrium_storage::WorkspaceLock;
use axum::Router;
use serde_json::{json, Value};

use support::{
    assert_security_headers, get, post_json, send_with_peer, setup_admin, setup_payload,
    test_config, Session, PASSWORD, USERNAME,
};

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

fn router_with_real_security(config: ServerConfig, clock: Arc<ManualClock>) -> Router {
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
        .unwrap_or_else(|| atrium_security::random_bytes(48));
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

fn router_with_real_storage(config: &ServerConfig) -> Router {
    let repository = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("chave de storage"),
        config.version.clone(),
        Default::default(),
    )
    .expect("store real");
    repository.init().expect("init real");
    build_router_with_ports(
        config.clone(),
        Arc::new(repository),
        Arc::new(ReferenceAuthService::in_memory()),
        Arc::new(CoreStateValidator),
        Arc::new(SystemClock),
    )
}

fn write_envelope(config: &ServerConfig, schema_version: u32, state: &Value) {
    let bytes = serde_json::to_vec(state).expect("serializa estado sintético");
    let envelope = StateEnvelope::encrypt(
        &config.encryption_key().expect("chave"),
        &bytes,
        schema_version,
        "0.9-sintetico",
        Revision::generate(),
        "2026-01-01T00:00:00.000Z",
    )
    .expect("envelope cifrado");
    let text = serde_json::to_vec_pretty(&envelope).expect("JSON do envelope");
    fs::write(config.data_dir.join(APP_STATE_FILE_NAME), text).expect("grava envelope");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(
            config.data_dir.join(APP_STATE_FILE_NAME),
            fs::Permissions::from_mode(0o600),
        );
    }
}

fn security_json_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("security.json")
}

#[tokio::test]
async fn store_real_migra_schema_11_para_12_com_backup_e_health_ready() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    write_envelope(
        &config,
        11,
        &json!({
            "schemaVersion": 11,
            "dataVersion": 11,
            "settings": { "officeName": "Migração Sintética 11→12" },
            "intimations": [],
            "tasks": [],
        }),
    );

    // `build_router` executa `StateStore::init` no boot: migra 11→12 e cria o
    // backup pré-migração automático.
    let router = build_router(config.clone()).expect("router real");
    let health = get(&router, "/api/health", None).await;
    assert_eq!(health.status, axum::http::StatusCode::OK);
    assert_eq!(health.json()["storeStatus"], "READY");
    assert_eq!(health.json()["storeIntegrity"], "ok");
    let pre_migration_dir = data_dir.join("migrations").join("pre-migration");
    let backups: Vec<String> = fs::read_dir(&pre_migration_dir)
        .expect("backups pré-migração")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(backups.len(), 1);
    assert!(backups[0].starts_with("pre-migration-"));
    assert!(backups[0].ends_with(".atrium-backup"));

    let summary = atrium_server::ops::inspect_state(
        &data_dir,
        Some(&config.encryption_key().expect("chave")),
    )
    .expect("inspeção real");
    assert!(summary.exists);
    assert_eq!(summary.schema_version, Some(12));
    assert_eq!(summary.decryptable, Some(true));
    assert_eq!(summary.algorithm.as_deref(), Some("aes-256-gcm"));
    assert!(!fs::read_to_string(data_dir.join(APP_STATE_FILE_NAME))
        .expect("envelope")
        .contains("Migração Sintética 11→12"));

    // A rota real de estado devolve o payload migrado/sanitizado.
    let storage_router = router_with_real_storage(&config);
    let session = setup_admin(&storage_router).await;
    let state = get(&storage_router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(state.status, axum::http::StatusCode::OK);
    let body = state.json();
    assert_eq!(body["stateStatus"], "READY");
    assert_eq!(body["schemaVersion"], 12);
    assert_eq!(
        body["state"]["settings"]["officeName"],
        "Migração Sintética 11→12"
    );
    assert_eq!(body["state"]["schemaVersion"], 12);
    assert_eq!(body["state"]["dataVersion"], 12);
    assert!(body["state"]["migrationHistory"]
        .as_array()
        .is_some_and(|items| !items.is_empty()));

    // `ops::migrate_state` devolve o relatório de migração do boot real.
    let temp2 = tempfile::tempdir().expect("tempdir 2");
    let data_dir2 = temp2.path().join("data");
    fs::create_dir_all(&data_dir2).expect("data dir 2");
    let config2 = test_config(&data_dir2, &temp2.path().join("ui"));
    write_envelope(
        &config2,
        11,
        &json!({ "schemaVersion": 11, "dataVersion": 11, "settings": {}, "tasks": [] }),
    );
    let report = atrium_server::ops::migrate_state(
        &data_dir2,
        config2.encryption_key().expect("chave 2"),
        "0.1.0-sintetico",
        Default::default(),
    )
    .expect("migração real");
    assert_eq!(report.status, "READY");
    assert_eq!(report.from_version, Some(11));
    assert_eq!(report.to_version, Some(12));
    assert!(report
        .migrations_applied
        .iter()
        .any(|step| step == "11->12"));
    assert!(report.revision.is_some());
}

#[tokio::test]
async fn estado_corrompido_em_quarentena_bloqueia_escrita() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let corrupt_bytes = b"{isto-nao-e-json-valido".to_vec();
    fs::write(data_dir.join(APP_STATE_FILE_NAME), &corrupt_bytes).expect("grava corrompido");

    let router = router_with_real_storage(&config);
    let health = get(&router, "/api/health", None).await;
    assert_eq!(health.json()["storeStatus"], "RECOVERY_REQUIRED");
    assert_eq!(health.json()["storeIntegrity"], "degraded");

    // Quarentena preserva exatamente os bytes originais e não apaga o arquivo.
    let recovery_dir = data_dir.join("recovery");
    let quarentened: Vec<PathBuf> = fs::read_dir(&recovery_dir)
        .expect("recovery dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    assert_eq!(quarentened.len(), 1);
    assert_eq!(
        fs::read(&quarentened[0]).expect("lê quarentena"),
        corrupt_bytes
    );
    assert_eq!(
        fs::read(data_dir.join(APP_STATE_FILE_NAME)).expect("lê original"),
        corrupt_bytes
    );

    let session = setup_admin(&router).await;
    let state = get(&router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(state.status, axum::http::StatusCode::OK);
    let state_body = state.json();
    assert_eq!(state_body["stateStatus"], "RECOVERY_REQUIRED");
    assert_eq!(state_body["state"], Value::Null);
    assert!(state_body["message"]
        .as_str()
        .is_some_and(|message| message.contains("Nenhum dado foi sobrescrito")));
    if let Some(details) = state_body["recoveryDetails"].as_object() {
        assert!(!details.contains_key("error"));
        for key in details.keys() {
            assert!(
                [
                    "reason",
                    "at",
                    "file",
                    "foundVersion",
                    "expectedVersion",
                    "message"
                ]
                .contains(&key.as_str()),
                "detalhe interno não deve vazar: {key}"
            );
        }
    }

    let blocked = post_json(
        &router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "state": { "schemaVersion": 12, "settings": { "officeName": "Não gravar" } } }),
    )
    .await;
    assert_eq!(blocked.status, axum::http::StatusCode::LOCKED);
    assert!(blocked.is_json());
    assert_security_headers(&blocked);
    assert!(blocked.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("Modo de Recuperação")));
    assert_eq!(
        fs::read(data_dir.join(APP_STATE_FILE_NAME)).expect("original intacto"),
        corrupt_bytes
    );
}

#[tokio::test]
async fn schema_futuro_reporta_422_na_escrita_e_423_em_recuperacao_sem_sobrescrever() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    write_envelope(&config, 13, &json!({ "schemaVersion": 13, "settings": {} }));
    let original = fs::read(data_dir.join(APP_STATE_FILE_NAME)).expect("envelope original");

    let router = router_with_real_storage(&config);
    let health = get(&router, "/api/health", None).await;
    assert_eq!(health.json()["storeStatus"], "FUTURE_SCHEMA_ERROR");
    assert_eq!(health.json()["storeIntegrity"], "degraded");

    let session = setup_admin(&router).await;
    let state = get(&router, "/api/state", Some(&session.cookie)).await;
    assert_eq!(state.status, axum::http::StatusCode::OK);
    let state_body = state.json();
    assert_eq!(state_body["stateStatus"], "FUTURE_SCHEMA_ERROR");
    assert_eq!(state_body["state"], Value::Null);
    assert_eq!(state_body["recoveryDetails"]["reason"], "FUTURE_SCHEMA");
    assert_eq!(state_body["recoveryDetails"]["foundVersion"], 13);
    assert_eq!(state_body["recoveryDetails"]["expectedVersion"], 12);
    assert!(!state_body["recoveryDetails"]
        .as_object()
        .expect("detalhes")
        .contains_key("error"));
    assert!(state_body["message"]
        .as_str()
        .is_some_and(|message| message.contains("schema 13 > 12")));

    let post = post_json(
        &router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "state": { "schemaVersion": 12, "settings": {} } }),
    )
    .await;
    assert_eq!(post.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(post.json()["code"], "FUTURE_SCHEMA");
    assert!(post.json()["message"]
        .as_str()
        .is_some_and(|message| message.contains("schema 13 > 12")));
    assert_eq!(
        fs::read(data_dir.join(APP_STATE_FILE_NAME)).expect("envelope preservado"),
        original
    );
}

#[tokio::test]
async fn lock_de_instancia_impede_segundo_servidor_no_mesmo_diretorio() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let lock = WorkspaceLock::acquire(&data_dir).expect("lock de instância");
    let error = serve(config)
        .await
        .expect_err("segundo servidor deve ser recusado pelo lock");
    match error {
        ServeError::InstanceLocked { holder_pid } => {
            assert_eq!(holder_pid, i64::from(std::process::id()));
        }
        other => panic!("erro inesperado: {other}"),
    }
    drop(lock);
}

#[tokio::test]
async fn mfa_totp_anti_replay_recuperacao_rbac_e_security_json_reais() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let router = router_with_real_security(config.clone(), clock.clone());

    let begin = post_json(&router, "/api/auth/setup", None, None, &setup_payload()).await;
    assert_eq!(begin.status, axum::http::StatusCode::OK);
    let challenge = begin.json();
    let setup_token = challenge["setupToken"]
        .as_str()
        .expect("setupToken")
        .to_string();
    let manual_secret = challenge["manualSecret"]
        .as_str()
        .expect("manualSecret")
        .to_string();
    let now_ms = clock.now_unix_ms();
    let counter = totp_counter_at(now_ms);
    let code = generate_totp(&manual_secret, counter).expect("TOTP sintético");

    let verify = post_json(
        &router,
        "/api/auth/setup/verify",
        None,
        None,
        &json!({ "setupToken": setup_token, "code": code }),
    )
    .await;
    assert_eq!(
        verify.status,
        axum::http::StatusCode::OK,
        "verify: {}",
        verify.text()
    );
    let verify_body = verify.json();
    let recovery_codes: Vec<String> = verify_body["recoveryCodes"]
        .as_array()
        .expect("recoveryCodes")
        .iter()
        .map(|item| item.as_str().expect("código").to_string())
        .collect();
    assert_eq!(recovery_codes.len(), 8);
    assert_eq!(verify_body["user"]["officeRoleId"], "office_principal");
    assert_eq!(verify_body["user"]["isPrincipal"], true);
    assert!(verify_body["user"]["permissions"]
        .as_array()
        .is_some_and(|items| !items.is_empty()));
    let first_session = Session {
        cookie: verify.session_cookie(),
        csrf: verify_body["csrfToken"].as_str().expect("csrf").to_string(),
    };

    let raw = fs::read_to_string(security_json_path(&data_dir)).expect("security.json");
    assert!(!raw.contains(&manual_secret));
    assert!(!raw.contains(PASSWORD));
    assert!(!raw.contains(&recovery_codes[0]));
    let persisted: Value = serde_json::from_str(&raw).expect("JSON de segurança");
    let user = &persisted["users"][0];
    assert_eq!(user["username"], USERNAME);
    assert_eq!(user["mfaEnabled"], true);
    assert!(user["encryptedTotp"]["ciphertext"].is_string());
    assert_eq!(user["recoveryHashes"].as_array().map(Vec::len), Some(8));
    assert_eq!(user["totpLastUsedStep"], json!(counter));
    assert!(raw.contains("passwordHash"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(security_json_path(&data_dir))
            .expect("metadata security")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Sem código, conta com MFA recebe o desafio explícito reconhecido pela UI
    // (`mfaRequired: true` / `MFA_REQUIRED`), sempre depois da senha conferida.
    let challenge = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(challenge.status, axum::http::StatusCode::UNAUTHORIZED);
    let challenge_body = challenge.json();
    assert_eq!(challenge_body["code"], "MFA_REQUIRED");
    assert_eq!(challenge_body["mfaRequired"], true);
    assert!(!challenge.text().contains("suspens"));

    // Anti-replay: o código TOTP usado no setup/verify não pode ser reutilizado.
    let replay = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD, "code": code }),
    )
    .await;
    assert_eq!(replay.status, axum::http::StatusCode::UNAUTHORIZED);
    assert_eq!(replay.json()["code"], "INVALID_CREDENTIALS");
    let attempts_after_failure: Value = serde_json::from_str(
        &fs::read_to_string(security_json_path(&data_dir)).expect("security.json"),
    )
    .expect("JSON");
    assert!(attempts_after_failure["loginAttempts"]
        .as_object()
        .is_some_and(|map| !map.is_empty()));

    // Novo passo TOTP (janela seguinte) autentica normalmente.
    clock.advance_ms(30_000);
    let next_code =
        generate_totp(&manual_secret, totp_counter_at(clock.now_unix_ms())).expect("próximo TOTP");
    let login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD, "code": next_code }),
    )
    .await;
    assert_eq!(
        login.status,
        axum::http::StatusCode::OK,
        "login: {}",
        login.text()
    );
    let login_body = login.json();
    let logged = Session {
        cookie: login.session_cookie(),
        csrf: login_body["csrfToken"].as_str().expect("csrf").to_string(),
    };
    let status = get(&router, "/api/auth/status", Some(&logged.cookie)).await;
    assert_eq!(status.json()["authenticated"], true);
    assert_eq!(status.json()["user"]["officeRoleId"], "office_principal");
    let logout = post_json(
        &router,
        "/api/auth/logout",
        Some(&logged.cookie),
        Some(&logged.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout.status, axum::http::StatusCode::OK);
    let logout_first = post_json(
        &router,
        "/api/auth/logout",
        Some(&first_session.cookie),
        Some(&first_session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout_first.status, axum::http::StatusCode::OK);

    // Código de recuperação: uso único, hash consumido e persistido.
    let recovery = post_json(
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
    assert_eq!(
        recovery.status,
        axum::http::StatusCode::OK,
        "recovery: {}",
        recovery.text()
    );
    let recovery_body = recovery.json();
    let recovery_session = Session {
        cookie: recovery.session_cookie(),
        csrf: recovery_body["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };
    let after_recovery: Value = serde_json::from_str(
        &fs::read_to_string(security_json_path(&data_dir)).expect("security.json"),
    )
    .expect("JSON");
    assert_eq!(
        after_recovery["users"][0]["recoveryHashes"]
            .as_array()
            .map(Vec::len),
        Some(7)
    );
    let logout = post_json(
        &router,
        "/api/auth/logout",
        Some(&recovery_session.cookie),
        Some(&recovery_session.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(logout.status, axum::http::StatusCode::OK);
    let reuse = post_json(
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
    assert_eq!(reuse.status, axum::http::StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn throttle_persistido_em_security_json_devolve_429_com_retry_after() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_700_000_000_000));
    let now = clock.now_unix_ms();
    let seeded = json!({
        "configured": false,
        "loginAttempts": {
            "attempt:127.0.0.1:admin": {
                "count": 5,
                "resetAt": now + 900_000,
                "blockedUntil": now + 900_000,
                "strikes": 1
            },
            "address:127.0.0.1": {
                "count": 20,
                "resetAt": now + 900_000,
                "blockedUntil": now + 900_000,
                "strikes": 1
            }
        }
    });
    fs::write(
        security_json_path(&data_dir),
        serde_json::to_vec_pretty(&seeded).expect("JSON de tentativas"),
    )
    .expect("grava security.json sintético");

    let peers: [SocketAddr; 3] = [
        "127.0.0.1:40001".parse().expect("peer IPv4 porta 1"),
        "127.0.0.1:40002".parse().expect("peer IPv4 porta 2"),
        "[::ffff:127.0.0.1]:40003"
            .parse()
            .expect("peer IPv4-mapeado porta 3"),
    ];
    let body = serde_json::to_vec(&json!({ "username": USERNAME, "password": PASSWORD }))
        .expect("JSON de login");
    for (attempt, peer) in peers.into_iter().enumerate() {
        // Reconstrói o roteador entre tentativas (persistência) e usa portas
        // efêmeras distintas: o throttle deve compartilhar o IP do socket.
        let router = router_with_real_security(config.clone(), clock.clone());
        let response = send_with_peer(
            &router,
            "POST",
            "/api/auth/login",
            Some(peer),
            &[("content-type".to_string(), "application/json".to_string())],
            body.clone(),
        )
        .await;
        assert_eq!(
            response.status,
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            "tentativa {attempt} peer {peer}"
        );
        let body = response.json();
        assert_eq!(body["code"], "TOO_MANY_ATTEMPTS");
        assert!(body["message"]
            .as_str()
            .is_some_and(|message| message.contains("Muitas tentativas")));
        let retry_after: u64 = response
            .header("retry-after")
            .expect("Retry-After")
            .parse()
            .expect("Retry-After numérico");
        assert!((1..=900).contains(&retry_after));
        assert_security_headers(&response);
    }
    // O arquivo persistido permaneceu íntegro (sem senha em claro).
    let raw = fs::read_to_string(security_json_path(&data_dir)).expect("security.json");
    assert!(!raw.contains(PASSWORD));
    assert!(raw.contains("loginAttempts"));
    assert!(raw.contains("attempt:127.0.0.1:admin"));
    assert!(!raw.contains("127.0.0.1:40001"));
}
