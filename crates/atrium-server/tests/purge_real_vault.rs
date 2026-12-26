//! `--purge-data` só apaga o que se prova ser do ATRIUM. Este teste confere o outro lado:
//! os arquivos que o servidor grava de verdade passam nessa prova e nada sobra.

#[path = "support/real_vault.rs"]
mod real_vault;
mod support;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use atrium_installer::{uninstall, unrecognized_data_files};
use atrium_security::{generate_totp, totp_counter_at, InstanceLock};
use atrium_server::{build_router, SCHEMA_VERSION};
use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use real_vault::{assert_storage_files, files, install_app, write_storage_files};
use support::{post_json, post_json_step_up, save_state, setup_admin, test_config};

const TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

#[tokio::test]
async fn purge_apaga_por_inteiro_um_cofre_gravado_pelo_servidor() {
    let temp = tempfile::tempdir().expect("tempdir");
    let paths = install_app(temp.path(), Path::new(env!("CARGO_BIN_EXE_atrium-server")));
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
    let key = || config().encryption_key().expect("chave");
    write_storage_files(data, &key, &Value::Null);

    // Arquivos ilegíveis são guardados em `recovery/` na abertura seguinte.
    for name in ["sessions.enc.json", "security.json"] {
        let path = data.join(name);
        let original = fs::read(&path).expect("original");
        fs::write(&path, "ilegível").expect("corrompe");
        drop(build_router(config()));
        fs::write(&path, original).expect("devolve");
    }

    // Um encerramento à força deixa o arquivo do PID.
    let pid_file = data.join("atrium-instance.pid");
    let mut lock = InstanceLock::acquire(data).expect("trava");
    let pid = fs::read(&pid_file).expect("pid");
    lock.release().expect("solta");
    drop(lock);
    fs::write(&pid_file, pid).expect("devolve o pid");

    let mut written = Vec::new();
    files(data, data, &mut written);
    written.sort();
    for expected in [
        "atrium-instance.lock",
        "atrium-instance.pid",
        "atrium.env",
        ".atrium-dados",
        "security.json",
        "workspaces/ws-default/judicial-credentials.json",
        "workspaces/ws-default/judicial-credentials-audit.jsonl",
        "workspaces/ws-default/judicial-credentials-totp.json",
        "workspaces-registry.json",
        "sessions.enc.json",
    ] {
        assert!(
            written.iter().any(|name| name == expected),
            "faltou {expected}"
        );
    }

    for prefix in ["recovery/sessions-corrupt-", "recovery/security-corrupt-"] {
        assert!(
            written.iter().any(|name| name.starts_with(prefix)),
            "faltou {prefix}"
        );
    }

    assert_storage_files(&written);

    // Uma queda antes da troca de nome deixa o temporário já completo ao lado de cada um.
    for name in &written {
        if name != "atrium.env" && name != ".atrium-dados" {
            let temp = data.join(format!("{name}.tmp-0123456789ab"));
            fs::copy(data.join(name), temp).expect("temporário");
        }
    }

    let unrecognized = unrecognized_data_files(data).expect("lê a pasta de dados");
    assert!(unrecognized.is_empty(), "{unrecognized:#?}");
    let report = uninstall(&paths.install_dir, true).expect("desinstala");
    assert!(report.data_purged, "{:?}", report.warnings);
    assert!(!data.exists());
}

/// Chamadas que criam arquivo ou pasta.
const WRITERS: [&str; 17] = [
    "atomic_write_bytes",
    "atomic_write_json_pretty(",
    "atomic_write_json(",
    "write_private_atomic",
    "write_private_new(",
    "create_new_durable",
    "ensure_private_dir(",
    "ensure_private_dir_no_symlink(",
    "fs::write(",
    "fs::copy(",
    "fs::rename(",
    "fs::hard_link(",
    "fs::create_dir",
    "File::create",
    "OpenOptions::new(",
    "DirBuilder::new(",
    "tempfile::",
];

/// Conta as chamadas de [`WRITERS`] por arquivo, sem comentários nem módulos de teste.
fn count_writers(dir: &Path, root: &Path, out: &mut BTreeMap<String, usize>) {
    for entry in fs::read_dir(dir).expect("fontes") {
        let path = entry.expect("item").path();
        if path.is_dir() {
            count_writers(&path, root, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = fs::read_to_string(&path).expect("fonte").replace('\r', "");
            let code = text.split("\n#[cfg(test)]\nmod ").next().unwrap_or("");
            let count: usize = code
                .lines()
                .map(str::trim_start)
                .filter(|line| !line.starts_with("//") && !line.contains("fn "))
                .map(|line| WRITERS.iter().filter(|name| line.contains(**name)).count())
                .sum();
            if count > 0 {
                let name = path.strip_prefix(root).expect("dentro").to_string_lossy();
                out.insert(name.replace('\\', "/"), count);
            }
        }
    }
}

/// Um ponto novo que grava em disco faz este teste falhar. Se ele grava na pasta de dados,
/// ensine o arquivo a `atrium-installer/src/vault_files.rs`, faça o teste acima (ou
/// `purge_real_vault` em `atrium-cli`) gerá-lo pelo código real e só então ajuste o número.
#[test]
fn todo_ponto_que_grava_em_disco_e_conhecido() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut found = BTreeMap::new();
    for name in [
        "cli", "core", "judicial", "calculos", "security", "server", "storage",
    ] {
        let src = crates.join(format!("atrium-{name}")).join("src");
        count_writers(&src, &crates, &mut found);
    }
    let known: BTreeMap<String, usize> = [
        ("atrium-cli/src/common.rs", 1),
        ("atrium-cli/src/key.rs", 7),
        ("atrium-cli/src/lib.rs", 1),
        ("atrium-cli/src/user.rs", 5),
        ("atrium-security/src/fs_hardening.rs", 6),
        ("atrium-security/src/instance_lock.rs", 5),
        ("atrium-security/src/judicial_credentials.rs", 2),
        ("atrium-security/src/throttle.rs", 2),
        ("atrium-server/src/app.rs", 1),
        ("atrium-server/src/judicial_vault.rs", 9),
        ("atrium-server/src/reference.rs", 4),
        ("atrium-server/src/security_account.rs", 4),
        ("atrium-server/src/security_adapter.rs", 5),
        ("atrium-storage/src/atomic.rs", 11),
        ("atrium-storage/src/backup.rs", 2),
        ("atrium-storage/src/collector_queue.rs", 2),
        ("atrium-storage/src/communications_store.rs", 2),
        ("atrium-storage/src/documents_store.rs", 6),
        ("atrium-storage/src/store.rs", 3),
        ("atrium-storage/src/workspace.rs", 9),
        ("atrium-storage/src/workspace_registry.rs", 2),
    ]
    .into_iter()
    .map(|(name, count)| (name.to_string(), count))
    .collect();
    assert_eq!(found, known);
}
