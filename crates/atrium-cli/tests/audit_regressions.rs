//! Testes de regressão sintéticos para os achados de auditoria em `atrium-cli`
//! (`I-2`, `I-7`, `S-6`).

use std::fs;
use std::process::Command;

use atrium_security::{base64_encode, EncryptionKey, Revision, StateEnvelope};
use serde_json::{json, Value};
use tempfile::tempdir;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_atrium")
}

fn key_b64(byte: u8) -> String {
    base64_encode(&[byte; 32])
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

    for args in [
        vec!["state", "inspect", "--data-dir", &link_trailing],
        vec!["state", "migrate", "--data-dir", &link_trailing],
        vec!["backup", "list", "--data-dir", &link_trailing],
        vec!["backup", "create", "--data-dir", &link_trailing],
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
    }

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
