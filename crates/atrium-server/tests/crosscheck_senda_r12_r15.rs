//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classes 1, 5, 8 e 10 em `atrium-server`).

mod support;

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use atrium_security::EncryptionKey;
use atrium_server::judicial_vault::{
    JudicialVaultService, UpsertCredentialInput, VaultError, VAULT_TOTP_STATE_FILE_NAME,
    WORKSPACES_DIR_NAME,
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

/// R2-O3: reinícios com o mesmo arquivo corrompido não acumulam cópias, e
/// conteúdos distintos respeitam o teto preservando a cópia atual.
#[test]
fn classe1_quarentena_deduplica_por_conteudo_e_limita_quantidade() {
    for (file, prefix) in [
        ("security.json", "security-corrupt-"),
        ("sessions.enc.json", "sessions-corrupt-"),
    ] {
        let dir = TempDir::new().expect("tempdir");
        let path = dir.path().join(file);
        let recovery = dir.path().join("recovery");
        let boot = |now: u64| {
            let clock = Arc::new(TestFixedClock(now));
            assert!(
                SecurityAuthService::new(dir.path(), test_key(), vec![0x11; 32], clock).is_err()
            );
        };
        let copies = || -> Vec<std::path::PathBuf> {
            fs::read_dir(&recovery)
                .expect("recovery")
                .map(|e| e.expect("entrada").path())
                .filter(|p| {
                    p.file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with(prefix))
                })
                .collect()
        };

        fs::write(&path, b"{ corrompido").expect("corromper");
        for n in 0..3 {
            boot(1_780_000_000 + n);
        }
        assert_eq!(copies().len(), 1, "{file}: 3 boots, 1 cópia");

        // Arquivo alheio em recovery/ não entra na contagem nem é removido.
        let unrelated = recovery.join("app-state-corrupt.json");
        fs::write(&unrelated, b"x").expect("arquivo alheio");
        for n in 0..14 {
            let bytes = format!("{{ corrompido {n}");
            fs::write(&path, &bytes).expect("corromper");
            boot(1_780_000_100 + n);
            assert!(
                copies()
                    .iter()
                    .any(|p| fs::read(p).expect("cópia") == bytes.as_bytes()),
                "a cópia do arquivo atual deve existir"
            );
        }
        assert_eq!(copies().len(), 10, "{file}: teto de cópias");
        assert!(unrelated.exists());
    }
}

/// Relógio que, uma vez armado, troca o arquivo de estado TOTP por um diretório
/// na chamada escolhida. Em `upsert` (`now_unix_ms`) e `remove` (`now_unix`) essa
/// chamada ocorre depois de `load_totp_steps_locked` e antes de gravar o cofre;
/// a única gravação que falha é, portanto, a de `save_totp_steps_locked`.
struct SabotageClock {
    secs: AtomicU64,
    totp_path: std::path::PathBuf,
    armed: Mutex<Option<ClockCall>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ClockCall {
    Unix,
    UnixMs,
}

impl SabotageClock {
    fn hit(&self, call: ClockCall) {
        let mut armed = self.armed.lock().expect("armed");
        if *armed == Some(call) {
            *armed = None;
            let _ = fs::remove_file(&self.totp_path);
            fs::create_dir(&self.totp_path).expect("bloqueio do TOTP");
        }
    }
    fn arm(&self, call: ClockCall) {
        *self.armed.lock().expect("armed") = Some(call);
    }
    /// Desfaz o bloqueio e confirma que a sabotagem foi de fato acionada.
    fn disarm(&self) {
        assert!(
            self.armed.lock().expect("armed").is_none(),
            "a sabotagem não foi acionada"
        );
        fs::remove_dir(&self.totp_path).expect("TOTP ainda bloqueado e vazio");
    }
    fn code(&self) -> String {
        let step = self.secs.load(Ordering::SeqCst) / 30;
        atrium_security::generate_totp(VAULT_TOTP_SECRET, step).expect("totp")
    }
}

impl Clock for SabotageClock {
    fn now_unix(&self) -> i64 {
        self.hit(ClockCall::Unix);
        self.secs.load(Ordering::SeqCst) as i64
    }
    fn now_unix_ms(&self) -> u64 {
        self.hit(ClockCall::UnixMs);
        self.secs.load(Ordering::SeqCst) * 1_000
    }
}

const VAULT_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

fn vault_input(id: Option<&str>, label: &str, code: String) -> UpsertCredentialInput {
    UpsertCredentialInput {
        id: id.map(str::to_string),
        portal: "eproc".into(),
        label: label.into(),
        oab: "12345".into(),
        oab_uf: "RS".into(),
        holder_name: Some("Advogado Teste".into()),
        pfx_base64: None,
        pfx_file_name: None,
        certificate_password: None,
        totp_secret: Some(VAULT_TOTP_SECRET.into()),
        totp_uri: None,
        totp_code: Some(code),
        qr_payload: None,
        metadata: None,
    }
}

#[test]
fn classe10_judicial_vault_faz_rollback_se_save_totp_steps_falhar() {
    let dir = TempDir::new().expect("tempdir");
    let ws_dir = dir.path().join(WORKSPACES_DIR_NAME).join("ws-default");
    let vault_path = ws_dir.join("judicial-credentials.json");
    let totp_path = ws_dir.join(VAULT_TOTP_STATE_FILE_NAME);
    let clock = Arc::new(SabotageClock {
        secs: AtomicU64::new(1_780_000_000),
        totp_path: totp_path.clone(),
        armed: Mutex::new(None),
    });
    let vault = JudicialVaultService::new(dir.path(), test_key(), clock.clone());
    fs::create_dir_all(&ws_dir).expect("mkdir ws");

    // 1. Criação: sem cofre anterior, o arquivo recém-gravado é removido.
    clock.arm(ClockCall::UnixMs);
    let result = vault.upsert(
        "ws-default",
        vault_input(None, "Nova", clock.code()),
        "admin",
    );
    assert!(matches!(result, Err(VaultError::Io)), "{result:?}");
    clock.disarm();
    assert!(
        !vault_path.exists(),
        "cofre recém-criado deve ser revertido"
    );

    // Controle: a mesma entrada é aceita sem a falha (o código TOTP é válido).
    let (created, _) = vault
        .upsert(
            "ws-default",
            vault_input(None, "Original", clock.code()),
            "admin",
        )
        .expect("upsert sem falha");
    assert!(totp_path.is_file(), "passo TOTP deve ter sido persistido");
    let original = fs::read(&vault_path).expect("cofre original");
    let original_steps = fs::read(&totp_path).expect("passos originais");

    // 2. Atualização: o cofre volta aos bytes exatos anteriores.
    clock.secs.fetch_add(30, Ordering::SeqCst);
    clock.arm(ClockCall::UnixMs);
    let result = vault.upsert(
        "ws-default",
        vault_input(Some(&created.id), "Alterada", clock.code()),
        "admin",
    );
    assert!(matches!(result, Err(VaultError::Io)), "{result:?}");
    clock.disarm();
    assert_eq!(fs::read(&vault_path).expect("cofre"), original);

    // 3. Remoção: idem, e a credencial continua listada.
    fs::write(&totp_path, &original_steps).expect("restaurar passos");
    clock.arm(ClockCall::Unix);
    let result = vault.remove("ws-default", &created.id, "admin");
    assert!(matches!(result, Err(VaultError::Io)), "{result:?}");
    clock.disarm();
    assert_eq!(fs::read(&vault_path).expect("cofre"), original);
    let listed = vault.list("ws-default").expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].label, "Original");

    // Controle: sem a falha, a remoção conclui.
    fs::write(&totp_path, &original_steps).expect("restaurar passos");
    assert!(vault
        .remove("ws-default", &created.id, "admin")
        .expect("remove sem falha"));
    assert!(vault.list("ws-default").expect("list").is_empty());
}

#[tokio::test]
async fn classe8_http_rejeita_bidi_e_desvincula_documentos_ao_remover_processo() {
    let env = env_without_static();
    let admin = setup_admin(&env.router).await;

    // 1. Upload com caractere bidi ou invisível no nome deve retornar 400.
    for c in [
        '\u{202E}', '\u{061C}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{00AD}',
    ] {
        let bad_upload = post_json(
            &env.router,
            "/api/documents",
            Some(&admin.cookie),
            Some(&admin.csrf),
            &json!({
                "name": format!("contrato_{c}gpj.pdf"),
                "mimeType": "application/pdf",
                "contentBase64": "JVBERi0xLjQK"
            }),
        )
        .await;
        assert_eq!(
            bad_upload.status,
            StatusCode::BAD_REQUEST,
            "U+{:04X}",
            c as u32
        );
        assert_eq!(bad_upload.json()["code"], "INVALID_DOCUMENT_NAME");
    }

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
