use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use atrium_server::{vault_audit_path, vault_file_path, WorkspaceLock};
use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_atrium");
const TEST_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const SYNTHETIC_PFX: &[u8] = b"PFX-CLI-SINTETICO-SECRETO-0001";
const SYNTHETIC_PASS: &str = "Senha-CLI-A1-Secreta-1234!";
const SYNTHETIC_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const SYNTHETIC_TOTP_URI: &str =
    "otpauth://totp/TJRS:cli?secret=JBSWY3DPEHPK3PXP&issuer=TJRS&algorithm=SHA1&digits=6&period=30";

fn clean_command() -> Command {
    let mut command = Command::new(BIN);
    for key in [
        "ATRIUM_DATA_DIR",
        "ATRIUM_ENCRYPTION_KEY",
        "AUTH_ENCRYPTION_KEY",
        "DATAJUD_API_KEY",
    ] {
        command.env_remove(key);
    }
    command
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("grava arquivo");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
}

fn assert_no_secrets(text: &str, context: &str) {
    for secret in [
        "PFX-CLI-SINTETICO",
        SYNTHETIC_PASS,
        SYNTHETIC_TOTP_SECRET,
        SYNTHETIC_TOTP_URI,
        "otpauth://totp/",
        TEST_KEY,
    ] {
        assert!(!text.contains(secret), "segredo vazou em {context}");
    }
}

#[test]
fn help_judicial_em_portugues() {
    let output = clean_command()
        .args(["judicial", "--help"])
        .output()
        .expect("executa atrium judicial --help");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Uso:"));
    assert!(stdout.contains("credentials"));
    assert!(stdout.contains("diagnose"));
    assert!(!stdout.contains("Usage:"));
    assert!(!stdout.contains("Commands:"));
}

#[test]
fn cli_credentials_crud_sem_vazar_segredos_e_respeitando_lock() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    let pfx_path = temp.path().join("cert.pfx");
    let pass_path = temp.path().join("pass.txt");
    let uri_path = temp.path().join("uri.txt");
    write_private_file(&pfx_path, SYNTHETIC_PFX);
    write_private_file(&pass_path, SYNTHETIC_PASS.as_bytes());
    write_private_file(&uri_path, SYNTHETIC_TOTP_URI.as_bytes());

    // Falha fechada sem ATRIUM_ENCRYPTION_KEY.
    let no_key = clean_command()
        .args([
            "judicial",
            "credentials",
            "list",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
        ])
        .output()
        .expect("list sem chave");
    assert!(!no_key.status.success());
    assert!(String::from_utf8_lossy(&no_key.stderr).contains("ATRIUM_ENCRYPTION_KEY"));

    // Cadastra credencial TJRS via arquivos privados.
    let add = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "tjrs",
            "--label",
            "TJRS CLI",
            "--oab",
            "000001",
            "--uf",
            "RS",
            "--pfx-file",
            pfx_path.to_str().expect("utf8"),
            "--password-file",
            pass_path.to_str().expect("utf8"),
            "--totp-uri-file",
            uri_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("add");
    assert!(
        add.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_out = String::from_utf8_lossy(&add.stdout);
    let add_err = String::from_utf8_lossy(&add.stderr);
    assert_no_secrets(&add_out, "add stdout");
    assert_no_secrets(&add_err, "add stderr");
    let created: Value = serde_json::from_str(&add_out).expect("json add");
    assert_eq!(created["credential"]["oab"], "000001");
    assert!(created["credential"].get("oabNumber").is_none());
    assert_eq!(created["credential"]["hasPfx"], true);
    assert!(created["credential"].get("hasCertificate").is_none());
    let cred_id = created["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    // Arquivo cifrado em disco com 0600 (data_dir, workspaces e ws-default 0700) e sem segredos.
    let vault_path = vault_file_path(&data_dir, "ws-default").expect("vault path");
    assert!(vault_path.is_file());
    assert_no_secrets(
        &fs::read_to_string(&vault_path).expect("ler cofre"),
        "cofre em disco",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ws_dir = vault_path.parent().expect("ws dir");
        let workspaces_dir = ws_dir.parent().expect("workspaces dir");
        let mode = fs::metadata(&vault_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        let ws_mode = fs::metadata(ws_dir).expect("stat").permissions().mode() & 0o777;
        let workspaces_mode = fs::metadata(workspaces_dir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        let data_mode = fs::metadata(&data_dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(ws_mode, 0o700);
        assert_eq!(workspaces_mode, 0o700);
        assert_eq!(data_mode, 0o700);
    }

    // Lista em JSON somente metadados.
    let list = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "list",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("list");
    assert!(list.status.success());
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert_no_secrets(&list_out, "list stdout");
    let list_json: Value = serde_json::from_str(&list_out).expect("json list");
    assert_eq!(list_json["credentials"].as_array().expect("arr").len(), 1);

    // Diagnóstico dry-run TJRS com credencial.
    let diag = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "diagnose",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "tjrs",
            "--credential-id",
            &cred_id,
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("diagnose");
    // not_implemented_live retorna código 1 honestamente, com JSON completo.
    assert!(!diag.status.success());
    let diag_out = String::from_utf8_lossy(&diag.stdout);
    assert_no_secrets(&diag_out, "diagnose tjrs");
    let diag_json: Value = serde_json::from_str(&diag_out).expect("json diagnose");
    assert_eq!(diag_json["readOnly"], true);
    assert_eq!(diag_json["status"], "not_implemented_live");
    assert_eq!(diag_json["credentialSummary"]["oabMasked"], "OAB/RS ***001");

    // Diagnóstico dry-run DJEN com OAB -> sucesso.
    let diag_djen = clean_command()
        .args([
            "judicial",
            "diagnose",
            "--portal",
            "djen",
            "--oab",
            "000001",
            "--uf",
            "RS",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("diagnose djen");
    assert!(diag_djen.status.success());
    let djen_json: Value = serde_json::from_slice(&diag_djen.stdout).expect("json djen");
    assert_eq!(djen_json["ok"], true);
    assert_eq!(djen_json["readOnly"], true);
    assert_eq!(djen_json["status"], "ok");

    // verify-totp via stdin: inválido retorna exit 1 e valid=false.
    let mut bad_child = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "verify-totp",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--id",
            &cred_id,
            "--code-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn verify-totp");
    bad_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"000000\n")
        .expect("write");
    let bad_out = bad_child.wait_with_output().expect("wait");
    assert!(!bad_out.status.success());
    let bad_json: Value = serde_json::from_slice(&bad_out.stdout).expect("json");
    assert_eq!(bad_json["valid"], false);

    // Trava de instância ativa bloqueia escrita da CLI com [ATRIUM_INSTANCE_LOCKED].
    let mut lock = WorkspaceLock::acquire(&data_dir).expect("acquire lock");
    let locked_add = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "add",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--portal",
            "eproc",
            "--label",
            "Bloqueada",
            "--totp-secret-file",
            uri_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("locked add");
    assert!(!locked_add.status.success());
    assert!(
        String::from_utf8_lossy(&locked_add.stderr).contains("[ATRIUM_INSTANCE_LOCKED]"),
        "stderr: {}",
        String::from_utf8_lossy(&locked_add.stderr)
    );
    let locked_remove = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "remove",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--id",
            &cred_id,
        ])
        .output()
        .expect("locked remove");
    assert!(!locked_remove.status.success());
    assert!(String::from_utf8_lossy(&locked_remove.stderr).contains("[ATRIUM_INSTANCE_LOCKED]"));
    let locked_verify = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "verify-totp",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--id",
            &cred_id,
            "--code-stdin",
        ])
        .stdin(Stdio::piped())
        .output()
        .expect("locked verify");
    assert!(!locked_verify.status.success());
    assert!(String::from_utf8_lossy(&locked_verify.stderr).contains("[ATRIUM_INSTANCE_LOCKED]"));
    lock.release().expect("release lock");

    // Remove após liberar o lock.
    let removed = clean_command()
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .args([
            "judicial",
            "credentials",
            "remove",
            "--data-dir",
            data_dir.to_str().expect("utf8"),
            "--id",
            &cred_id,
            "--json",
        ])
        .output()
        .expect("remove");
    assert!(removed.status.success());
    assert_no_secrets(&String::from_utf8_lossy(&removed.stdout), "remove stdout");

    let audit = fs::read_to_string(vault_audit_path(&data_dir, "ws-default").expect("audit"))
        .expect("ler auditoria");
    assert_no_secrets(&audit, "auditoria cli");
    assert!(audit.contains("credential.created"));
    assert!(audit.contains("credential.deleted"));
}
