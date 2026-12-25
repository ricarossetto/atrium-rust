//! `--purge-data` só apaga o que se prova ser do ATRIUM. Este teste confere o outro lado:
//! os arquivos que o servidor grava de verdade passam nessa prova e nada sobra.

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use atrium_installer::{
    install, pack_release_bundle_with_version, uninstall, InstallConfig, InstallSource,
    PlatformPaths, TargetPlatform,
};
use atrium_security::{generate_totp, totp_counter_at};
use atrium_server::{build_router, SCHEMA_VERSION};
use atrium_storage::{
    CollectorPortal, CollectorQueueStore, CommunicationSource, CommunicationsStore,
    EnqueueJobRequest, NewCommunication, WorkspaceRegistry, DEFAULT_WORKSPACE_ID,
};
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;

use support::{post_json, post_json_step_up, save_state, setup_admin, test_config};

const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

fn files(dir: &Path, root: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("pasta") {
        let path = entry.expect("item").path();
        if path.is_dir() {
            files(&path, root, out);
        } else {
            let name = path.strip_prefix(root).expect("dentro");
            out.push(name.to_string_lossy().replace('\\', "/"));
        }
    }
}

fn install_app(root: &Path) -> PlatformPaths {
    let platform = TargetPlatform::current().expect("plataforma");
    let source = root.join("fonte");
    let ui = source.join("ui");
    fs::create_dir_all(&ui).expect("ui");
    fs::write(ui.join("index.html"), "<!doctype html>").expect("index");
    let zip_path = source.join("atrium.zip");
    // Script leve no Unix; no Windows só um executável real passa na sonda de saúde.
    let binary = if cfg!(windows) {
        PathBuf::from(env!("CARGO_BIN_EXE_atrium-server"))
    } else {
        let script = source.join("atrium");
        fs::write(&script, "#!/bin/sh\necho atrium\n").expect("script");
        script
    };
    let packed = pack_release_bundle_with_version(&binary, &ui, &zip_path, platform, Some("0.1.0"))
        .expect("pacote");
    let paths = PlatformPaths {
        install_dir: root.join("app"),
        data_dir: root.join("dados"),
        bin_dir: root.join("bin"),
        applications_dir: root.join("apps"),
        service_dir: root.join("servicos"),
    };
    install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0".to_string()),
        },
        paths: paths.clone(),
        channel: "beta".to_string(),
        auto_update_enabled: false,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .expect("instala");
    paths
}

#[tokio::test]
async fn purge_apaga_por_inteiro_um_cofre_gravado_pelo_servidor() {
    let temp = tempfile::tempdir().expect("tempdir");
    let paths = install_app(temp.path());
    let data = &paths.data_dir;
    let config = || test_config(data, &temp.path().join("ui-ausente"));

    let router = build_router(config()).expect("roteador");
    let admin = setup_admin(&router).await;
    let state = json!({
        "schemaVersion": SCHEMA_VERSION,
        "processes": [{
            "id": "proc-1", "number": "0009999-88.2025.8.21.0001", "client": "Cliente Sintético"
        }]
    });
    let saved = save_state(&router, &admin, state, None).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
    let document = post_json(
        &router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "sintetico.txt", "mimeType": "text/plain",
            "contentBase64": STANDARD.encode(b"conteudo sintetico"),
        }),
    )
    .await;
    assert_eq!(document.status, StatusCode::CREATED, "{}", document.text());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio")
        .as_millis() as i64;
    let pki = support::pki::generate_synthetic_pki();
    let credential = post_json_step_up(
        &router,
        "/api/judicial/credentials",
        &admin,
        "vault:write",
        &json!({
            "label": "Sintética", "portal": "TJRS", "oab": "000000", "oabUf": "rs",
            "holderName": "Titular Sintético",
            "pfxBase64": STANDARD.encode(&pki.client_pfx),
            "pfxFileName": "sintetico.pfx",
            "password": support::pki::SYNTHETIC_PFX_PASSWORD,
            "otpauthUri": format!("otpauth://totp/Teste:ana?secret={TOTP_SECRET}&issuer=Teste"),
            "totpCode": generate_totp(TOTP_SECRET, totp_counter_at(now as u64)).expect("totp"),
        }),
    )
    .await;
    assert_eq!(
        credential.status,
        StatusCode::CREATED,
        "{}",
        credential.text()
    );
    let backup = post_json_step_up(
        &router,
        "/api/system/backups",
        &admin,
        "backup:create",
        &json!({}),
    )
    .await;
    assert_eq!(backup.status, StatusCode::CREATED, "{}", backup.text());
    drop(router);
    let key = config().encryption_key().expect("chave");
    CommunicationsStore::for_workspace(data, DEFAULT_WORKSPACE_ID, key)
        .expect("comunicações")
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("sintetica-1".to_string()),
                process_number: None,
                organ: Some("DJEN".to_string()),
                published_at: Some("2026-05-01".to_string()),
                summary: "Resumo sintético".to_string(),
                body: None,
                deadline_ref: None,
            }],
            now,
        )
        .expect("grava");
    let key = config().encryption_key().expect("chave");
    CollectorQueueStore::for_workspace(data, DEFAULT_WORKSPACE_ID, key)
        .expect("fila")
        .enqueue_job(&EnqueueJobRequest::for_portal(CollectorPortal::Djen), now)
        .expect("grava");
    WorkspaceRegistry::new(data)
        .register("ws-outro-escritorio", "Outro", now)
        .expect("registra");

    // Sessões ilegíveis são guardadas em `recovery/` na abertura seguinte.
    let sessions = data.join("sessions.enc.json");
    let original = fs::read(&sessions).expect("sessões");
    fs::write(&sessions, "ilegível").expect("corrompe");
    drop(build_router(config()));
    fs::write(&sessions, original).expect("devolve");

    let mut written = Vec::new();
    files(data, data, &mut written);
    written.sort();
    for expected in [
        "app-state.json",
        "atrium.env",
        ".atrium-dados",
        "security.json",
        "documents/documents-index.enc.json",
        "workspaces/ws-default/judicial-credentials.json",
        "workspaces/ws-default/judicial-credentials-audit.jsonl",
        "workspaces/ws-default/judicial-credentials-totp.json",
        "communications.enc.json",
        "collector-queue.enc.json",
        "workspaces-registry.json",
        "sessions.enc.json",
    ] {
        assert!(
            written.iter().any(|name| name == expected),
            "faltou {expected}"
        );
    }

    for prefix in ["recovery/sessions-corrupt-", "backups/", "documents/doc-"] {
        assert!(
            written.iter().any(|name| name.starts_with(prefix)),
            "faltou {prefix}"
        );
    }

    let report = uninstall(&paths.install_dir, true).expect("desinstala");
    assert!(report.data_purged, "{:?}", report.warnings);
    assert!(!data.exists());
}
