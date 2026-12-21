//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classes 1, 5, 8 e 10 em `atrium-server`).

mod support;

use std::fs;
use std::sync::Arc;

use atrium_security::EncryptionKey;
use atrium_server::judicial_vault::{
    JudicialVaultService, UpsertCredentialInput, VAULT_TOTP_STATE_FILE_NAME, WORKSPACES_DIR_NAME,
};
use atrium_server::ports::{AuthError, Clock};
use atrium_server::security_adapter::SecurityAuthService;
use atrium_server::SCHEMA_VERSION;
use atrium_storage::{DocumentsStore, PutDocumentInput, VisibilityScope};
use axum::http::StatusCode;
use serde_json::json;
use tempfile::TempDir;

use support::{
    env_without_static, post_json, save_state, setup_admin, TEST_ENCRYPTION_KEY as TEST_KEY_B64,
};

struct TestFixedClock(u64);

impl Clock for TestFixedClock {
    fn now_unix(&self) -> i64 {
        self.0 as i64
    }
    fn now_unix_ms(&self) -> u64 {
        self.0 * 1_000
    }
}

fn test_key() -> EncryptionKey {
    EncryptionKey::from_base64(TEST_KEY_B64).expect("chave sintética")
}

#[test]
fn classe1_security_e_sessions_corrompidos_vao_para_quarentena_0600_sem_apagar_original() {
    let dir = TempDir::new().expect("tempdir");
    let security_path = dir.path().join("security.json");
    let corrupt_bytes = b"{ corrompido \xff";
    fs::write(&security_path, corrupt_bytes).expect("write corrupt security");

    let clock = Arc::new(TestFixedClock(1_780_000_000));
    let res = SecurityAuthService::new(dir.path(), test_key(), vec![0x11; 32], clock.clone());
    assert!(
        matches!(res, Err(AuthError::Internal)),
        "security.json corrompido deve falhar fechado"
    );
    assert_eq!(
        fs::read(&security_path).expect("original preservado"),
        corrupt_bytes,
        "security.json original não deve ser removido nem sobrescrito"
    );
    let recovery_dir = dir.path().join("recovery");
    assert!(recovery_dir.is_dir());
    let quarantined: Vec<_> = fs::read_dir(&recovery_dir)
        .expect("read recovery")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("security-corrupt-")
        })
        .collect();
    assert_eq!(quarantined.len(), 1);
    assert_eq!(
        fs::read(quarantined[0].path()).expect("bytes quarentena"),
        corrupt_bytes
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&recovery_dir)
                .expect("meta recovery")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(quarantined[0].path())
                .expect("meta q")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    // Agora testa sessions.enc.json corrompido com security.json ausente/fresco.
    let dir2 = TempDir::new().expect("tempdir 2");
    let sessions_path = dir2.path().join("sessions.enc.json");
    let corrupt_sessions = b"not-valid-encrypted-sessions";
    fs::write(&sessions_path, corrupt_sessions).expect("write corrupt sessions");
    let res2 = SecurityAuthService::new(dir2.path(), test_key(), vec![0x22; 32], clock);
    assert!(
        res2.is_err(),
        "sessions.enc.json corrompido deve falhar fechado"
    );
    assert_eq!(
        fs::read(&sessions_path).expect("sessions original preservado"),
        corrupt_sessions
    );
    let q_sessions: Vec<_> = fs::read_dir(dir2.path().join("recovery"))
        .expect("read recovery 2")
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("sessions-corrupt-")
        })
        .collect();
    assert_eq!(q_sessions.len(), 1);
    assert_eq!(
        fs::read(q_sessions[0].path()).expect("bytes q sessions"),
        corrupt_sessions
    );
}

#[cfg(unix)]
#[test]
fn classe1_rejeita_symlinks_em_security_e_judicial_vault() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().expect("tempdir");
    let target = dir.path().join("real-target.json");
    fs::write(&target, b"{}").expect("write target");
    symlink(&target, dir.path().join("security.json")).expect("symlink security");

    let clock = Arc::new(TestFixedClock(1_780_000_000));
    let res = SecurityAuthService::new(dir.path(), test_key(), vec![0x33; 32], clock.clone());
    assert!(res.is_err(), "symlink security.json deve ser recusado");

    let vault_dir = dir.path().join(WORKSPACES_DIR_NAME).join("ws-default");
    fs::create_dir_all(&vault_dir).expect("mkdir vault");
    symlink(&target, vault_dir.join("judicial-credentials.json")).expect("symlink vault");
    let vault = JudicialVaultService::new(dir.path(), test_key(), clock);
    assert!(
        vault.list("ws-default").is_err(),
        "symlink judicial-credentials.json deve ser recusado"
    );
}

#[test]
fn classe10_judicial_vault_faz_rollback_se_save_totp_steps_falhar() {
    let dir = TempDir::new().expect("tempdir");
    let clock = Arc::new(TestFixedClock(1_780_000_000));
    let vault = JudicialVaultService::new(dir.path(), test_key(), clock);

    let ws_dir = dir.path().join(WORKSPACES_DIR_NAME).join("ws-default");
    fs::create_dir_all(&ws_dir).expect("mkdir ws");
    // Bloqueia gravação de judicial-credentials-totp.json criando um diretório nesse caminho.
    fs::create_dir(ws_dir.join(VAULT_TOTP_STATE_FILE_NAME)).expect("mkdir block totp");

    let secret = "JBSWY3DPEHPK3PXP";
    let code = atrium_security::generate_totp(secret, 1_780_000_000_000).expect("totp");
    let err = vault.upsert(
        "ws-default",
        UpsertCredentialInput {
            id: None,
            portal: "eproc".into(),
            label: "Credencial Rollback".into(),
            oab: "12345".into(),
            oab_uf: "RS".into(),
            holder_name: Some("Advogado Teste".into()),
            pfx_base64: None,
            pfx_file_name: None,
            certificate_password: None,
            totp_secret: Some(secret.into()),
            totp_uri: None,
            totp_code: Some(code),
            qr_payload: None,
            metadata: None,
        },
        "admin",
    );
    assert!(
        err.is_err(),
        "falha em save_totp_steps_locked deve retornar Err"
    );
    assert!(
        !ws_dir.join("judicial-credentials.json").exists(),
        "judicial-credentials.json recém-criado deve ser revertido no rollback"
    );
}

#[tokio::test]
async fn classe8_http_rejeita_bidi_e_desvincula_documentos_ao_remover_processo() {
    let env = env_without_static();
    let admin = setup_admin(&env.router).await;

    // 1. Upload com caractere bidi U+202E deve retornar 400.
    let bad_upload = post_json(
        &env.router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "contrato_\u{202E}gpj.pdf",
            "mimeType": "application/pdf",
            "contentBase64": "JVBERi0xLjQK"
        }),
    )
    .await;
    assert_eq!(bad_upload.status, StatusCode::BAD_REQUEST);

    // 2. Salva estado com proc-unlink, vincula documento no DocumentsStore, remove proc-unlink em POST /api/state.
    let state_with_proc = json!({
        "schemaVersion": SCHEMA_VERSION,
        "processes": [{
            "id": "proc-unlink",
            "number": "0009999-88.2025.8.21.0001",
            "client": "Cliente Desvinculo"
        }]
    });
    let resp1 = save_state(&env.router, &admin, state_with_proc, None).await;
    assert_eq!(resp1.status, StatusCode::OK);
    let rev1 = resp1.json()["revision"]
        .as_str()
        .expect("revision")
        .to_string();

    let store =
        DocumentsStore::for_workspace(&env.data_dir, "ws-default", test_key()).expect("docs store");
    store
        .put(
            PutDocumentInput {
                id: "doc-linked-1",
                process_id: Some("proc-unlink"),
                title: "Procuracao.pdf",
                mime_type: "application/pdf",
                bytes: b"%PDF-1.4 ok",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
            },
            1_780_000_000_000,
        )
        .expect("put doc");

    let state_without_proc = json!({
        "schemaVersion": SCHEMA_VERSION,
        "processes": []
    });
    let resp2 = save_state(&env.router, &admin, state_without_proc, Some(&rev1)).await;
    assert_eq!(resp2.status, StatusCode::OK);

    let meta = store
        .get_metadata("doc-linked-1")
        .expect("get meta")
        .expect("doc still exists");
    assert_eq!(
        meta.process_id, None,
        "POST /api/state removendo processo deve desvincular process_id do documento"
    );
}
