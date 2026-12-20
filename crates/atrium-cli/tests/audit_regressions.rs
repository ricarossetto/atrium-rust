//! Testes de regressão sintéticos para os achados de auditoria em `atrium-cli`
//! (`I-2`, `I-7`, `S-6`).

use std::fs;
use std::process::Command;
#[cfg(unix)]
use std::time::{Duration, Instant};

use atrium_security::{
    base64_encode, encrypt_bytes, sha256_hex, EncryptedBackup, EncryptionKey, Revision,
    StateEnvelope, ENCRYPTED_BACKUP_FORMAT_V1,
};
use atrium_storage::{StateStore, WorkspacePaths};
use serde_json::{json, Value};
use tempfile::tempdir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_atrium")
}

fn key_b64(byte: u8) -> String {
    base64_encode(&[byte; 32])
}

#[cfg(unix)]
fn run_with_timeout(mut command: Command, limit: Duration) -> std::process::Output {
    use std::process::Stdio;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn");
    let started = Instant::now();
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return child.wait_with_output().expect("wait");
        }
        if started.elapsed() >= limit {
            let _ = child.kill();
            return child.wait_with_output().expect("wait após kill");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
#[test]
fn i2_cli_commands_reject_symlink_data_dir_with_trailing_slash() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_dir = dir.path().join("real-data");
    fs::create_dir_all(&real_dir).unwrap();
    let link_dir = dir.path().join("link-data");
    symlink(&real_dir, &link_dir).unwrap();
    let link_trailing = format!("{}/", link_dir.display());
    let key = key_b64(0x11);

    // Cria um backup válido no caminho real para que `backup restore` falhe
    // exclusivamente pela recusa do symlink, e não por arquivo inválido.
    let created = Command::new(cli_bin())
        .args(["backup", "create", "--data-dir", real_dir.to_str().unwrap()])
        .env("ATRIUM_ENCRYPTION_KEY", &key)
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "backup create no caminho real falhou: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let backup_path = fs::read_dir(real_dir.join("backups"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "atrium-backup"))
        .expect("backup criado");

    let backup_path_str = backup_path.to_str().unwrap().to_string();
    let trailing_str = link_trailing.clone();
    for args in [
        vec!["state", "inspect", "--data-dir", &link_trailing],
        vec!["state", "migrate", "--data-dir", &link_trailing],
        vec!["backup", "list", "--data-dir", &link_trailing],
        vec!["backup", "create", "--data-dir", &link_trailing],
        vec![
            "backup",
            "restore",
            "--data-dir",
            &link_trailing,
            "--path",
            &backup_path_str,
        ],
        vec![
            "judicial",
            "diagnose",
            "--data-dir",
            &link_trailing,
            "--cnj",
            "0000001-23.2025.8.21.0001",
            "--portal",
            "eproc",
            "--uf",
            "RS",
        ],
    ] {
        let out = Command::new(cli_bin())
            .args(&args)
            .env("ATRIUM_ENCRYPTION_KEY", &key)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "comando {:?} deveria recusar --data-dir symlink",
            args
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("link simbólico"),
            "comando {:?} deveria reportar link simbólico, veio: {stderr}",
            args
        );
    }

    // `serve` também deve recusar antes de abrir socket (timeout evita travar
    // o teste caso a regressão volte a iniciar o servidor).
    let serve_out = run_with_timeout(
        {
            let mut command = Command::new(cli_bin());
            command
                .args([
                    "serve",
                    "--data-dir",
                    &trailing_str,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                ])
                .env("ATRIUM_ENCRYPTION_KEY", &key);
            command
        },
        Duration::from_secs(10),
    );
    assert!(!serve_out.status.success());
    assert!(
        String::from_utf8_lossy(&serve_out.stderr).contains("link simbólico"),
        "serve deveria recusar symlink: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );

    // doctor também deve falhar quando ATRIUM_DATA_DIR é symlink.
    let doc_out = Command::new(cli_bin())
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &link_trailing)
        .env("ATRIUM_ENCRYPTION_KEY", &key)
        .output()
        .unwrap();
    assert!(!doc_out.status.success());
    let stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(
        stdout.contains("link simbólico"),
        "esperava aviso de symlink no doctor, veio: {stdout}"
    );
}

#[cfg(unix)]
#[test]
fn r2b1_cli_rejeita_symlink_ancestral_e_aceita_caminho_real() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let real_dir = dir.path().join("real-data");
    let real_sub = real_dir.join("sub");
    fs::create_dir_all(&real_sub).unwrap();
    let alias = dir.path().join("alias");
    symlink(&real_dir, &alias).unwrap();
    let alias_sub = alias.join("sub");
    let alias_sub_str = alias_sub.to_str().unwrap().to_string();
    let real_sub_str = real_sub.to_str().unwrap().to_string();
    let key = key_b64(0x11);

    let created = Command::new(cli_bin())
        .args(["backup", "create", "--data-dir", &real_sub_str])
        .env("ATRIUM_ENCRYPTION_KEY", &key)
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "backup create no caminho real falhou: {}",
        String::from_utf8_lossy(&created.stderr)
    );
    let backup_path = fs::read_dir(real_sub.join("backups"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "atrium-backup"))
        .expect("backup criado no caminho real");
    let backup_path_str = backup_path.to_str().unwrap().to_string();

    for args in [
        vec!["state", "inspect", "--data-dir", &alias_sub_str],
        vec!["state", "migrate", "--data-dir", &alias_sub_str],
        vec!["backup", "create", "--data-dir", &alias_sub_str],
        vec!["backup", "list", "--data-dir", &alias_sub_str],
        vec![
            "backup",
            "restore",
            "--data-dir",
            &alias_sub_str,
            "--path",
            &backup_path_str,
        ],
        vec![
            "judicial",
            "diagnose",
            "--data-dir",
            &alias_sub_str,
            "--cnj",
            "0000001-23.2025.8.21.0001",
            "--portal",
            "eproc",
            "--uf",
            "RS",
        ],
    ] {
        let out = Command::new(cli_bin())
            .args(&args)
            .env("ATRIUM_ENCRYPTION_KEY", &key)
            .output()
            .unwrap();
        assert!(
            !out.status.success(),
            "comando {:?} deveria recusar symlink ancestral em --data-dir",
            args
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("link simbólico"),
            "comando {:?} deveria reportar link simbólico, veio: {stderr}",
            args
        );
    }

    let serve_out = run_with_timeout(
        {
            let mut command = Command::new(cli_bin());
            command
                .args([
                    "serve",
                    "--data-dir",
                    &alias_sub_str,
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "0",
                ])
                .env("ATRIUM_ENCRYPTION_KEY", &key);
            command
        },
        Duration::from_secs(10),
    );
    assert!(!serve_out.status.success());
    assert!(
        String::from_utf8_lossy(&serve_out.stderr).contains("link simbólico"),
        "serve deveria recusar symlink ancestral: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );

    let doc_out = Command::new(cli_bin())
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &alias_sub_str)
        .env("ATRIUM_ENCRYPTION_KEY", &key)
        .output()
        .unwrap();
    assert!(!doc_out.status.success());
    let stdout = String::from_utf8_lossy(&doc_out.stdout);
    assert!(
        stdout.contains("link simbólico"),
        "esperava aviso de symlink ancestral no doctor, veio: {stdout}"
    );

    // O mesmo diretório pelo caminho real deve continuar funcionando.
    let inspect_real = Command::new(cli_bin())
        .args(["state", "inspect", "--data-dir", &real_sub_str])
        .env("ATRIUM_ENCRYPTION_KEY", &key)
        .output()
        .unwrap();
    assert!(
        inspect_real.status.success(),
        "state inspect no caminho real falhou: {}",
        String::from_utf8_lossy(&inspect_real.stderr)
    );
    let list_real = Command::new(cli_bin())
        .args(["backup", "list", "--data-dir", &real_sub_str])
        .env("ATRIUM_ENCRYPTION_KEY", &key)
        .output()
        .unwrap();
    assert!(
        list_real.status.success(),
        "backup list no caminho real falhou: {}",
        String::from_utf8_lossy(&list_real.stderr)
    );
    assert!(
        String::from_utf8_lossy(&list_real.stdout).contains("atrium-backup-"),
        "backup list deveria listar o backup criado"
    );
}

#[test]
fn b3_restauracao_v1_legada_emite_aviso_de_auditoria() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let key_bytes = [0x31u8; 32];
    let key = EncryptionKey::from_bytes(key_bytes);
    let key_env = base64_encode(&key_bytes);

    let store = StateStore::new(
        WorkspacePaths::default_workspace(&data_dir).unwrap(),
        EncryptionKey::from_bytes(key_bytes),
        "3.5.1",
    )
    .unwrap();
    let record = store.create_backup("teste").unwrap();
    let plaintext = record.payload.decrypt(&key, Some("ws-default")).unwrap();
    let legacy = EncryptedBackup {
        format: ENCRYPTED_BACKUP_FORMAT_V1.to_string(),
        created_at: "2026-01-01T00:00:00.000Z".to_string(),
        created_by: "senda".to_string(),
        app_version: "3.5.1".to_string(),
        workspace_id: "ws-default".to_string(),
        purpose: None,
        source_revision: None,
        encrypted_state: encrypt_bytes(&key, &plaintext).unwrap(),
        checksum: Some(sha256_hex(&plaintext)),
    };
    let legacy_path = dir.path().join("legacy-v1.atrium-backup");
    fs::write(&legacy_path, serde_json::to_vec_pretty(&legacy).unwrap()).unwrap();

    let out = Command::new(cli_bin())
        .args([
            "backup",
            "restore",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--path",
            legacy_path.to_str().unwrap(),
        ])
        .env("ATRIUM_ENCRYPTION_KEY", &key_env)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "restauração v1 legítima deveria funcionar com aviso: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("[aviso]") && stderr.contains("v1") && stderr.contains("legado"),
        "esperava aviso de auditoria para backup v1, veio: {stderr}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("Backup restaurado."),
        "saída sem confirmação de restauração"
    );
}

#[cfg(unix)]
#[test]
fn i7_doctor_detecta_journal_symlink_quebrado() {
    use std::os::unix::fs::symlink;

    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    let recovery = data_dir.join("recovery");
    fs::create_dir_all(&recovery).unwrap();
    let journal = recovery.join("key-rotate-journal");
    symlink(dir.path().join("alvo-inexistente"), &journal).unwrap();
    let out = Command::new(cli_bin())
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", key_b64(0x11))
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("Rotação de chave interrompida"),
        "doctor deveria detectar journal symlink quebrado, veio: {stdout}"
    );
}

#[test]
fn i7_key_rotate_handles_legacy_senda_artifacts_journal_and_non_senda_numbers() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let old_key_b64 = key_b64(0x21);
    let new_key_b64 = key_b64(0x22);
    let old_key = EncryptionKey::from_bytes([0x21; 32]);

    // Estado válido em Rust com número float 1.0 (fora do subconjunto estrito do Senda).
    let state_json = br#"{"schemaVersion":12,"dataVersion":1,"appVersion":"3.5.1","settings":{"officeName":"Escritorio","ratio":1.0},"clients":[],"processes":[],"deadlines":[],"tasks":[],"documents":[],"communications":[],"financial":{"transactions":[],"categories":[]},"auditLogs":[]}"#;
    let env = StateEnvelope::encrypt(
        &old_key,
        state_json,
        12,
        "3.5.1",
        Revision::generate(),
        "2026-01-01T00:00:00.000Z",
    )
    .unwrap();
    fs::write(
        data_dir.join("app-state.json"),
        serde_json::to_vec_pretty(&env).unwrap(),
    )
    .unwrap();

    // 1. Artefato legado Senda (runtime.json) bloqueia rotação sem --ignore-legacy-artifacts.
    fs::write(data_dir.join("runtime.json"), r#"{"version":1}"#).unwrap();
    let blocked = Command::new(cli_bin())
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--new-key-env",
            "NEW_KEY",
            "--json",
        ])
        .env("ATRIUM_ENCRYPTION_KEY", &old_key_b64)
        .env("NEW_KEY", &new_key_b64)
        .output()
        .unwrap();
    assert!(!blocked.status.success());
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(stderr.contains("runtime.json"));

    // 2. Journal de rotação interrompida bloqueia rotação e é detectado pelo doctor.
    let journal_dir = data_dir.join("recovery").join("key-rotate-journal");
    fs::create_dir_all(&journal_dir).unwrap();
    let blocked_journal = Command::new(cli_bin())
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--new-key-env",
            "NEW_KEY",
            "--ignore-legacy-artifacts",
        ])
        .env("ATRIUM_ENCRYPTION_KEY", &old_key_b64)
        .env("NEW_KEY", &new_key_b64)
        .output()
        .unwrap();
    assert!(!blocked_journal.status.success());
    assert!(String::from_utf8_lossy(&blocked_journal.stderr).contains("journal"));

    let doc_journal = Command::new(cli_bin())
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", &old_key_b64)
        .output()
        .unwrap();
    assert!(!doc_journal.status.success());
    assert!(String::from_utf8_lossy(&doc_journal.stdout).contains("Rotação de chave interrompida"));

    // Remove o journal simulado e executa com --ignore-legacy-artifacts:
    // deve concluir com fallback de backup bruto para o float 1.0 e remover o journal ao final.
    fs::remove_dir_all(&journal_dir).unwrap();
    let ok = Command::new(cli_bin())
        .args([
            "key",
            "rotate",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--new-key-env",
            "NEW_KEY",
            "--ignore-legacy-artifacts",
            "--json",
        ])
        .env("ATRIUM_ENCRYPTION_KEY", &old_key_b64)
        .env("NEW_KEY", &new_key_b64)
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "rotação deveria suceder: stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let report: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(report["ok"], json!(true));
    assert!(
        report["warnings"].as_array().unwrap().len() >= 2,
        "esperava avisos de artefato legado e fallback bruto: {}",
        report["warnings"]
    );
    assert!(
        !journal_dir.exists(),
        "journal deve ser removido após sucesso"
    );
}

#[test]
fn s6_user_unlock_clears_unicode_accented_username_throttle_keys() {
    let dir = tempdir().unwrap();
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let future = 4_102_444_800_000u64;
    let security = json!({
        "configured": true,
        "defaultWorkspaceId": "ws-default",
        "users": [{
            "id": "usr-1",
            "username": "álvaro",
            "displayName": "Álvaro",
            "role": "admin",
            "officeRoleId": "office_principal",
            "status": "active",
            "isPrincipal": true
        }],
        "loginAttempts": {
            "attempt:127.0.0.1:ÁLVARO": {"count": 5, "resetAt": future, "blockedUntil": future, "strikes": 1},
            "reauth:127.0.0.1:ÁLVARO": {"count": 5, "resetAt": future, "blockedUntil": future, "strikes": 1},
            "attempt:127.0.0.1:outro": {"count": 2, "resetAt": future, "blockedUntil": 0, "strikes": 0}
        }
    });
    fs::write(
        data_dir.join("security.json"),
        serde_json::to_vec_pretty(&security).unwrap(),
    )
    .unwrap();

    let out = Command::new(cli_bin())
        .args([
            "user",
            "unlock",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--username",
            "álvaro",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "user unlock falhou: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let updated: Value =
        serde_json::from_slice(&fs::read(data_dir.join("security.json")).unwrap()).unwrap();
    let map = updated["loginAttempts"].as_object().unwrap();
    assert!(!map.contains_key("attempt:127.0.0.1:ÁLVARO"));
    assert!(!map.contains_key("reauth:127.0.0.1:ÁLVARO"));
    assert!(map.contains_key("attempt:127.0.0.1:outro"));
}
