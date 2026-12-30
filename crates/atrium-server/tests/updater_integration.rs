//! Testes de integração reais do subsistema de auto-update integrado ao `atrium-server`:
//! - Controle de acesso (401 sem sessão, 403 não-admin, 403 sem CSRF);
//! - Fluxo HTTP ponta a ponta real (GET status -> POST check -> POST apply -> POST rollback -> POST settings);
//! - Preservação absoluta do cofre (`data_dir`) durante atualização e rollback;
//! - Rejeição fail-closed para assinatura Ed25519 adulterada e SHA-256 inválido.

mod support;

use std::collections::BTreeMap;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};

use atrium_installer::{
    generate_release_keypair, install, load_install_state, pack_release_bundle_with_version,
    sign_manifest, ArtifactEntry, InstallConfig, InstallSource, PlatformPaths, ReleaseManifest,
    SignedReleaseManifest, TargetPlatform, TrustedPublicKey,
};
use atrium_server::build_router;
use axum::http::StatusCode;
use axum::routing::get as axum_get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use support::{get, post_json, setup_admin, test_config, Session};

const COLLAB_PASSWORD: &str = "Senha-Colab-Updater-2026!";

#[derive(Clone)]
struct ReleaseServerState {
    manifest: Arc<Mutex<SignedReleaseManifest>>,
    bundle_bytes: Arc<Mutex<Vec<u8>>>,
}

async fn spawn_release_server(
    initial_manifest: SignedReleaseManifest,
    bundle_bytes: Vec<u8>,
) -> (SocketAddr, ReleaseServerState, tokio::task::JoinHandle<()>) {
    let state = ReleaseServerState {
        manifest: Arc::new(Mutex::new(initial_manifest)),
        bundle_bytes: Arc::new(Mutex::new(bundle_bytes)),
    };
    let manifest_state = state.clone();
    let bundle_state = state.clone();
    let app = Router::new()
        .route(
            "/manifest.signed.json",
            axum_get(move || {
                let st = manifest_state.clone();
                async move {
                    let signed = st.manifest.lock().expect("lock manifest").clone();
                    Json(signed)
                }
            }),
        )
        .route(
            "/atrium-0.2.0.zip",
            axum_get(move || {
                let st = bundle_state.clone();
                async move { st.bundle_bytes.lock().expect("lock bundle").clone() }
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind release server");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, state, handle)
}

/// Segundos Unix de `AAAA-MM-DDTHH:MM:SS[.mmm]Z`, independente do código testado.
fn unix_from_iso8601(text: &str) -> i64 {
    let number = |range: std::ops::Range<usize>| -> i64 {
        text.get(range)
            .and_then(|part| part.parse().ok())
            .unwrap_or_else(|| panic!("data inválida: {text}"))
    };
    assert!(text.ends_with('Z') && text.as_bytes()[10] == b'T', "{text}");
    let (year, month, day) = (number(0..4), number(5..7), number(8..10));
    let leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let lengths = [
        31,
        28 + i64::from(leap(year)),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    let days = (1970..year).map(|y| 365 + i64::from(leap(y))).sum::<i64>()
        + lengths[..month as usize - 1].iter().sum::<i64>()
        + day
        - 1;
    days * 86_400 + number(11..13) * 3600 + number(14..16) * 60 + number(17..19)
}

fn create_fake_executable(path: &Path, _version_label: &str) {
    let real_bin = Path::new(env!("CARGO_BIN_EXE_atrium-server"));
    fs::copy(real_bin, path).expect("copy compiled atrium-server binary");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod +x");
    }
}

fn create_fake_ui_dist(dir: &Path, version_label: &str) {
    fs::create_dir_all(dir).expect("create ui_dist");
    fs::write(
        dir.join("index.html"),
        format!("<!doctype html><html><body>ATRIUM {version_label}</body></html>"),
    )
    .expect("write index.html");
}

fn setup_managed_install_v010(
    root: &Path,
    data_dir: &Path,
    platform: TargetPlatform,
    feed_url: &str,
    trusted_key: TrustedPublicKey,
) -> std::path::PathBuf {
    let install_dir = root.join("install");
    let src_dir = root.join("src-0.1.0");
    fs::create_dir_all(&src_dir).expect("src_dir");
    let bin_v1 = src_dir.join("atrium");
    let ui_v1 = src_dir.join("ui-dist");
    create_fake_executable(&bin_v1, "0.1.0");
    create_fake_ui_dist(&ui_v1, "0.1.0");
    let zip_v1 = src_dir.join("atrium-0.1.0.zip");
    let packed_v1 =
        pack_release_bundle_with_version(&bin_v1, &ui_v1, &zip_v1, platform, Some("0.1.0"))
            .expect("pack v0.1.0");

    let paths = PlatformPaths {
        install_dir: install_dir.clone(),
        data_dir: data_dir.to_path_buf(),
        bin_dir: root.join("bin"),
        applications_dir: root.join("applications"),
        service_dir: root.join("services"),
    };
    let install_cfg = InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip_v1,
            expected_sha256: Some(packed_v1.sha256),
            allow_unverified: false,
            version: Some("0.1.0".to_string()),
        },
        paths,
        channel: "stable".to_string(),
        auto_update_enabled: true,
        update_feed_url: Some(feed_url.to_string()),
        trusted_public_keys: vec![trusted_key],
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    };
    install(&install_cfg).expect("install v0.1.0");
    install_dir
}

fn build_signed_v020(
    root: &Path,
    platform: TargetPlatform,
    bundle_url: &str,
    private_pkcs8_b64: &str,
    key_id: &str,
    sha256_override: Option<String>,
) -> (SignedReleaseManifest, Vec<u8>) {
    let src_dir = root.join("src-0.2.0");
    fs::create_dir_all(&src_dir).expect("src_dir 0.2.0");
    let bin_v2 = src_dir.join("atrium");
    let ui_v2 = src_dir.join("ui-dist");
    create_fake_executable(&bin_v2, "0.2.0");
    create_fake_ui_dist(&ui_v2, "0.2.0");
    let zip_v2 = src_dir.join("atrium-0.2.0.zip");
    let packed_v2 =
        pack_release_bundle_with_version(&bin_v2, &ui_v2, &zip_v2, platform, Some("0.2.0"))
            .expect("pack v0.2.0");
    let bundle_bytes = fs::read(&zip_v2).expect("read v0.2.0 zip");

    let mut artifacts = BTreeMap::new();
    artifacts.insert(
        platform.id().to_string(),
        ArtifactEntry {
            url: bundle_url.to_string(),
            sha256: sha256_override.unwrap_or(packed_v2.sha256),
            size_bytes: packed_v2.size_bytes,
            binary_rel_path: packed_v2.binary_rel_path,
            ui_dir_rel_path: packed_v2.ui_dir_rel_path,
        },
    );
    let manifest = ReleaseManifest {
        schema_version: 1,
        channel: "stable".to_string(),
        version: "0.2.0".to_string(),
        published_at: "2026-12-20T20:00:00Z".to_string(),
        release_notes: "Correções de estabilidade e melhorias de desempenho.".to_string(),
        min_updater_version: None,
        artifacts,
    };
    let pkcs8_der = STANDARD
        .decode(private_pkcs8_b64)
        .expect("decode pkcs8 b64");
    let signed = sign_manifest(&manifest, &pkcs8_der, key_id).expect("sign manifest");
    (signed, bundle_bytes)
}

async fn invite_and_login_non_admin(router: &Router, admin: &Session) -> Session {
    let invite_resp = support::post_json_step_up(
        router,
        "/api/admin/invites",
        admin,
        "admin:users",
        &json!({
            "email": "colab.updater@example.test",
            "role": "collaborator",
        }),
    )
    .await;
    assert_eq!(invite_resp.status, StatusCode::CREATED);
    let invite_token = invite_resp.json()["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_string();

    let accept_resp = post_json(
        router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite_token,
            "username": "colab_updater",
            "displayName": "Colaborador Updater",
            "email": "colab.updater@example.test",
            "password": COLLAB_PASSWORD,
        }),
    )
    .await;
    assert_eq!(accept_resp.status, StatusCode::CREATED);

    let login_resp = post_json(
        router,
        "/api/auth/login",
        None,
        None,
        &json!({
            "username": "colab_updater",
            "password": COLLAB_PASSWORD,
        }),
    )
    .await;
    assert_eq!(login_resp.status, StatusCode::OK);
    let csrf = login_resp.json()["csrfToken"]
        .as_str()
        .expect("csrfToken")
        .to_string();
    let cookie = login_resp.session_cookie();
    Session { cookie, csrf }
}

#[tokio::test]
async fn updater_rbac_csrf_e_fluxo_completo_apply_rollback_settings() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    fs::create_dir_all(&static_dir).expect("static_dir");

    let platform = TargetPlatform::current().expect("current platform");
    let keypair = generate_release_keypair().expect("keygen");
    let trusted_key = TrustedPublicKey {
        key_id: keypair.key_id.clone(),
        public_key_base64: keypair.public_key_base64.clone(),
    };

    // Inicia servidor loopback de release com placeholder e depois injeta URL real.
    let placeholder_manifest = SignedReleaseManifest {
        manifest_json: "{}".to_string(),
        signature_base64: String::new(),
        key_id: keypair.key_id.clone(),
    };
    let (addr, rel_state, rel_handle) =
        spawn_release_server(placeholder_manifest, Vec::new()).await;
    let feed_url = format!("http://{addr}/manifest.signed.json");
    let bundle_url = format!("http://{addr}/atrium-0.2.0.zip");

    let (signed_v2, bytes_v2) = build_signed_v020(
        temp.path(),
        platform,
        &bundle_url,
        &keypair.private_pkcs8_base64,
        &keypair.key_id,
        None,
    );
    *rel_state.manifest.lock().expect("lock") = signed_v2;
    *rel_state.bundle_bytes.lock().expect("lock") = bytes_v2;

    let install_dir = setup_managed_install_v010(
        temp.path(),
        &data_dir,
        platform,
        &feed_url,
        trusted_key.clone(),
    );
    // Sentinela no cofre de dados: nunca pode ser modificada ou removida!
    let vault_sentinel = data_dir.join("vault-sentinel.txt");
    fs::write(&vault_sentinel, "cofre-intocavel-atrium").expect("write sentinel");

    let mut config = test_config(&data_dir, &static_dir)
        .with_install_dir(&install_dir)
        .with_update_feed_url(&feed_url)
        .with_update_public_keys(vec![trusted_key])
        .with_update_allow_loopback_http(true);
    // O servidor em execução é a própria versão instalada nestes cenários.
    config.version = "0.1.0".to_string();
    let router = build_router(config).expect("build_router");
    let admin = setup_admin(&router).await;
    let non_admin = invite_and_login_non_admin(&router, &admin).await;

    // 1. Controle de acesso: 401 sem sessão.
    let unauth_get = get(&router, "/api/system/updates", None).await;
    assert_eq!(unauth_get.status, StatusCode::UNAUTHORIZED);
    let unauth_post = post_json(&router, "/api/system/updates/check", None, None, &json!({})).await;
    assert_eq!(unauth_post.status, StatusCode::UNAUTHORIZED);

    // 2. Controle de acesso: 403 para usuário não-admin.
    let non_admin_get = get(&router, "/api/system/updates", Some(&non_admin.cookie)).await;
    assert_eq!(non_admin_get.status, StatusCode::FORBIDDEN);
    let non_admin_post = post_json(
        &router,
        "/api/system/updates/check",
        Some(&non_admin.cookie),
        Some(&non_admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(non_admin_post.status, StatusCode::FORBIDDEN);

    // 3. Controle de acesso: 403 sem X-CSRF-Token em todos os POST.
    for path in [
        "/api/system/updates/check",
        "/api/system/updates/apply",
        "/api/system/updates/rollback",
        "/api/system/updates/settings",
    ] {
        let resp = post_json(&router, path, Some(&admin.cookie), None, &json!({})).await;
        assert_eq!(
            resp.status,
            StatusCode::FORBIDDEN,
            "POST {path} sem CSRF deveria retornar 403"
        );
    }

    // 3b. Admin + CSRF sem prova de step-up não aplica/reverte/configura.
    for path in [
        "/api/system/updates/apply",
        "/api/system/updates/rollback",
        "/api/system/updates/settings",
    ] {
        let resp = post_json(
            &router,
            path,
            Some(&admin.cookie),
            Some(&admin.csrf),
            &json!({}),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::FORBIDDEN,
            "POST {path} sem step-up deveria retornar 403: {}",
            resp.text()
        );
        assert_eq!(resp.json()["code"], "STEP_UP_REQUIRED");
    }

    // 4. GET /api/system/updates (admin autenticado).
    let status_resp = get(&router, "/api/system/updates", Some(&admin.cookie)).await;
    assert_eq!(status_resp.status, StatusCode::OK);
    assert_eq!(
        status_resp.header("cache-control"),
        Some("no-store"),
        "Cache-Control deve ser no-store"
    );
    let status_json: Value = status_resp.json();
    assert_eq!(status_json["currentVersion"], "0.1.0");
    assert_eq!(status_json["managedInstall"], true);
    assert_eq!(status_json["feedConfigured"], true);
    assert_eq!(status_json["keysConfigured"], true);
    assert_eq!(status_json["restartRequired"], false);

    // 5. POST /api/system/updates/check -> detecta 0.2.0.
    let check_resp = post_json(
        &router,
        "/api/system/updates/check",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(check_resp.status, StatusCode::OK, "{}", check_resp.text());
    let check_json = check_resp.json();
    assert_eq!(check_json["availableVersion"], "0.2.0");
    let checked_at = check_json["lastCheckedAt"]
        .as_str()
        .expect("lastCheckedAt string");
    let checked_unix = unix_from_iso8601(checked_at);
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio")
        .as_secs() as i64;
    assert!(
        (now_unix - checked_unix).abs() <= 120,
        "lastCheckedAt deve ser o instante da verificação: {checked_at}"
    );

    // 6. POST /api/system/updates/apply -> promove 0.2.0, preserva data_dir.
    let apply_resp = support::post_json_step_up(
        &router,
        "/api/system/updates/apply",
        &admin,
        "updates:manage",
        &json!({}),
    )
    .await;
    assert_eq!(apply_resp.status, StatusCode::OK, "{}", apply_resp.text());
    let apply_json = apply_resp.json();
    assert_eq!(apply_json["currentVersion"], "0.2.0");
    assert_eq!(apply_json["previousVersion"], "0.1.0");
    assert_eq!(apply_json["restartRequired"], true);
    assert_eq!(
        fs::read_to_string(&vault_sentinel).expect("read sentinel"),
        "cofre-intocavel-atrium"
    );

    // 7. POST /api/system/updates/rollback -> volta para 0.1.0, preserva data_dir.
    let rollback_resp = support::post_json_step_up(
        &router,
        "/api/system/updates/rollback",
        &admin,
        "updates:manage",
        &json!({}),
    )
    .await;
    assert_eq!(
        rollback_resp.status,
        StatusCode::OK,
        "{}",
        rollback_resp.text()
    );
    let rollback_json = rollback_resp.json();
    assert_eq!(rollback_json["currentVersion"], "0.1.0");
    assert_eq!(rollback_json["rolledBackFrom"], "0.2.0");
    assert_eq!(rollback_json["restartRequired"], true);
    assert_eq!(
        fs::read_to_string(&vault_sentinel).expect("read sentinel"),
        "cofre-intocavel-atrium"
    );

    // 8. POST /api/system/updates/settings -> persiste autoUpdateEnabled, checkIntervalMinutes e channel.
    let settings_resp = support::post_json_step_up(
        &router,
        "/api/system/updates/settings",
        &admin,
        "updates:manage",
        &json!({
            "autoUpdateEnabled": false,
            "checkIntervalMinutes": 1440,
            "channel": "beta",
        }),
    )
    .await;
    assert_eq!(
        settings_resp.status,
        StatusCode::OK,
        "{}",
        settings_resp.text()
    );
    let settings_json = settings_resp.json();
    assert_eq!(settings_json["autoUpdateEnabled"], false);
    assert_eq!(settings_json["checkIntervalMinutes"], 1440);
    assert_eq!(settings_json["channel"], "beta");

    let persisted = load_install_state(&install_dir).expect("reload install-state.json");
    assert!(!persisted.auto_update_enabled);
    assert_eq!(persisted.check_interval_minutes, 1440);
    assert_eq!(persisted.channel, "beta");
    assert_eq!(
        persisted.update_feed_url.as_deref(),
        Some(feed_url.as_str()),
        "trocar o canal não pode mexer em feed escolhido pelo usuário"
    );

    // Com o feed oficial, a troca de canal leva junto o endereço.
    const STABLE_FEED: &str =
        "https://github.com/ricarossetto/atrium-rust/releases/latest/download/manifest.signed.json";
    let mut official = persisted.clone();
    official.active_version = "0.1.0-beta.3".to_string();
    official.update_feed_url = Some(
        "https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.3/manifest.signed.json"
            .to_string(),
    );
    let beta_feed = official.update_feed_url.clone();
    atrium_installer::save_install_state_atomic(&install_dir, &official).expect("feed oficial");
    for (channel, expected) in [
        ("stable", Some(STABLE_FEED.to_string())),
        ("beta", beta_feed),
    ] {
        let resp = support::post_json_step_up(
            &router,
            "/api/system/updates/settings",
            &admin,
            "updates:manage",
            &json!({ "channel": channel }),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
        let state = load_install_state(&install_dir).expect("estado");
        assert_eq!(state.channel, channel);
        assert_eq!(state.update_feed_url, expected);
    }

    // Beta antiga com os dados na pasta de uma conta: nada é gravado, e a tela explica.
    #[cfg(unix)]
    {
        let mut unsafe_state = persisted.clone();
        unsafe_state.data_dir = "/home/conta-sintetica".into();
        let raw = serde_json::to_vec_pretty(&unsafe_state).expect("json");
        fs::write(install_dir.join("install-state.json"), &raw).expect("estado");
        let pointer = fs::read(install_dir.join("current-version.txt")).expect("ponteiro");
        for (path, body) in [
            (
                "/api/system/updates/settings",
                json!({ "channel": "stable" }),
            ),
            ("/api/system/updates/rollback", json!({})),
        ] {
            let resp = support::post_json_step_up(
                &router,
                path,
                &admin,
                "updates:manage",
                &body,
            )
            .await;
            assert_eq!(resp.status, StatusCode::CONFLICT, "{path}: {}", resp.text());
            assert!(resp.text().contains("UPDATE_FOLDER_NOT_ALLOWED"));
            assert!(resp.text().contains("pasta própria") && !resp.text().contains("/home"));
        }
        let now = |name: &str| fs::read(install_dir.join(name)).expect("arquivo");
        assert_eq!(now("install-state.json"), raw);
        assert_eq!(now("current-version.txt"), pointer);
        atrium_installer::save_install_state_atomic(&install_dir, &persisted).expect("volta");
    }

    // 9. I-2: last_error persistido com caminho absoluto do servidor nunca vaza no JSON.
    let mut polluted = persisted;
    polluted.last_error =
        Some("erro em /home/secret/install/releases/0.2.0/bin/atrium".to_string());
    atrium_installer::save_install_state_atomic(&install_dir, &polluted)
        .expect("save polluted state");
    let sanitized_resp = get(&router, "/api/system/updates", Some(&admin.cookie)).await;
    assert_eq!(sanitized_resp.status, StatusCode::OK);
    let sanitized_err = sanitized_resp.json()["lastError"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        !sanitized_err.contains("/home/secret"),
        "lastError vazou caminho absoluto do servidor: {sanitized_err}"
    );

    rel_handle.abort();
}

#[tokio::test]
async fn updater_fail_closed_rejeita_assinatura_adulterada_e_sha256_invalido() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    fs::create_dir_all(&static_dir).expect("static_dir");

    let platform = TargetPlatform::current().expect("current platform");
    let keypair = generate_release_keypair().expect("keygen");
    let trusted_key = TrustedPublicKey {
        key_id: keypair.key_id.clone(),
        public_key_base64: keypair.public_key_base64.clone(),
    };

    let placeholder_manifest = SignedReleaseManifest {
        manifest_json: "{}".to_string(),
        signature_base64: String::new(),
        key_id: keypair.key_id.clone(),
    };
    let (addr, rel_state, rel_handle) =
        spawn_release_server(placeholder_manifest, Vec::new()).await;
    let feed_url = format!("http://{addr}/manifest.signed.json");
    let bundle_url = format!("http://{addr}/atrium-0.2.0.zip");

    let install_dir = setup_managed_install_v010(
        temp.path(),
        &data_dir,
        platform,
        &feed_url,
        trusted_key.clone(),
    );

    let mut config = test_config(&data_dir, &static_dir)
        .with_install_dir(&install_dir)
        .with_update_feed_url(&feed_url)
        .with_update_public_keys(vec![trusted_key])
        .with_update_allow_loopback_http(true);
    // O servidor em execução é a própria versão instalada nestes cenários.
    config.version = "0.1.0".to_string();
    let router = build_router(config).expect("build_router");
    let admin = setup_admin(&router).await;

    // Caso A: assinatura Ed25519 adulterada.
    let (mut tampered, bytes_v2) = build_signed_v020(
        temp.path(),
        platform,
        &bundle_url,
        &keypair.private_pkcs8_base64,
        &keypair.key_id,
        None,
    );
    tampered.manifest_json = tampered.manifest_json.replace("0.2.0", "0.2.1");
    *rel_state.manifest.lock().expect("lock") = tampered;
    *rel_state.bundle_bytes.lock().expect("lock") = bytes_v2.clone();

    let bad_sig_resp = post_json(
        &router,
        "/api/system/updates/check",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(
        bad_sig_resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "assinatura adulterada deve falhar fechado: {}",
        bad_sig_resp.text()
    );
    assert_eq!(
        load_install_state(&install_dir)
            .expect("state")
            .active_version,
        "0.1.0"
    );

    // Caso B: assinatura Ed25519 válida, mas SHA-256 do artefato não confere com o .zip baixado.
    let (bad_hash_manifest, _) = build_signed_v020(
        temp.path(),
        platform,
        &bundle_url,
        &keypair.private_pkcs8_base64,
        &keypair.key_id,
        Some("00".repeat(32)),
    );
    *rel_state.manifest.lock().expect("lock") = bad_hash_manifest;
    *rel_state.bundle_bytes.lock().expect("lock") = bytes_v2;

    let bad_hash_resp = support::post_json_step_up(
        &router,
        "/api/system/updates/apply",
        &admin,
        "updates:manage",
        &json!({}),
    )
    .await;
    assert_eq!(
        bad_hash_resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "SHA-256 inválido deve falhar fechado: {}",
        bad_hash_resp.text()
    );
    assert_eq!(
        load_install_state(&install_dir)
            .expect("state")
            .active_version,
        "0.1.0"
    );

    rel_handle.abort();
}
