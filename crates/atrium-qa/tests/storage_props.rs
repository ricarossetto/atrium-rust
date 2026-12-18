//! Testes de propriedades e invariantes de `atrium-storage`.
//!
//! Usam diretórios temporários e chaves/estados sintéticos: instalação nova,
//! gravação/leitura cifrada, revisão otimista (409 sem lost update), backup
//! criar/restaurar, recusa de backup adulterado/de outro escritório sem
//! corromper o estado e quarentena de arquivo inválido (JSON e UTF-8).

use std::fs;
use std::path::Path;

use atrium_security::{base64_decode, base64_encode, EncryptionKey};
use atrium_storage::{health::reasons, StateStore, StorageError, StoreStatus, APP_STATE_FILE_NAME};
use serde_json::{json, Value};
use tempfile::TempDir;

fn synthetic_key() -> EncryptionKey {
    EncryptionKey::from_bytes([0x2A; 32])
}

fn other_key() -> EncryptionKey {
    EncryptionKey::from_bytes([0x99; 32])
}

fn open_store(directory: &Path) -> StateStore {
    StateStore::for_workspace(directory, "ws-default", synthetic_key(), "3.5.1")
        .expect("store sintético")
}

fn sample_state(marker: &str) -> Value {
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "appVersion": "3.5.1",
        "settings": { "officeName": marker },
        "processes": [{
            "id": "proc-qa-1",
            "number": "0000001-00.2024.8.21.0001",
            "client": marker,
        }],
    })
}

#[cfg(unix)]
fn file_mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).expect("metadados").permissions().mode() & 0o777
}

#[test]
fn init_new_install_save_e_ready_sem_lost_update() {
    let directory = TempDir::new().expect("tempdir");
    let store = open_store(directory.path());

    let outcome = store.init().expect("boot em diretório vazio");
    assert_eq!(outcome.status, StoreStatus::NewInstall);
    assert!(outcome.state.is_none());
    assert!(!outcome.is_ready());
    let health = store.health().expect("saúde");
    assert_eq!(health.store_status(), "NEW_INSTALL");
    assert_eq!(health.store_integrity(), "degraded");

    let first = store
        .save(&sample_state("primeiro"), None)
        .expect("primeira gravação");
    assert_eq!(first.schema_version, 12);
    assert_eq!(first.data_version, 12);
    assert_eq!(first.revision.len(), 24);
    let health = store.health().expect("saúde após gravação");
    assert_eq!(health.store_status(), "READY");
    assert_eq!(health.store_integrity(), "ok");

    let loaded = store.load().expect("leitura").expect("estado gravado");
    assert_eq!(loaded.revision, first.revision);
    assert_eq!(loaded.schema_version, 12);
    assert_eq!(loaded.state["settings"]["officeName"], "primeiro");

    let second = store
        .save(&sample_state("segundo"), Some(&first.revision))
        .expect("gravação com revisão vigente");
    assert_ne!(second.revision, first.revision);

    // Revisão velha e ausência de revisão conflitam sem sobrescrever.
    match store.save(&sample_state("terceiro"), Some(&first.revision)) {
        Err(StorageError::RevisionConflict { current_revision }) => {
            assert_eq!(current_revision.as_deref(), Some(second.revision.as_str()));
        }
        other => panic!("esperava RevisionConflict, veio {other:?}"),
    }
    assert!(matches!(
        store.save(&sample_state("quarto"), None),
        Err(StorageError::RevisionConflict { .. })
    ));
    let loaded = store.load().expect("leitura").expect("estado vigente");
    assert_eq!(
        loaded.state["settings"]["officeName"], "segundo",
        "conflito não pode causar lost update"
    );
    assert_eq!(loaded.revision, second.revision);

    // Um novo store no mesmo diretório abre READY com a mesma revisão.
    let reopened = open_store(directory.path());
    let boot = reopened.init().expect("reabertura");
    assert_eq!(boot.status, StoreStatus::Ready);
    assert!(boot.is_ready());
    assert_eq!(boot.revision.as_deref(), Some(second.revision.as_str()));
    assert_eq!(
        boot.state.expect("estado")["settings"]["officeName"],
        "segundo"
    );
}

#[test]
fn payload_em_disco_e_cifrado_e_chave_errada_nao_abre() {
    let directory = TempDir::new().expect("tempdir");
    let marker = "marcador-sintetico-que-nao-pode-aparecer-em-claro";
    open_store(directory.path())
        .save(&sample_state(marker), None)
        .expect("gravação");

    let file = directory.path().join(APP_STATE_FILE_NAME);
    let raw = fs::read_to_string(&file).expect("envelope gravado");
    assert!(!raw.contains(marker), "estado não pode ficar em claro");
    let envelope: Value = serde_json::from_str(&raw).expect("envelope JSON");
    assert!(
        envelope.get("encrypted").is_some(),
        "envelope cifrado: {envelope}"
    );
    assert!(envelope.get("updatedAt").is_some());
    #[cfg(unix)]
    assert_eq!(file_mode(&file), 0o600, "app-state.json deve ser 0600");

    // Chave errada não abre o envelope: quarentena por falha de decifragem.
    let wrong = StateStore::for_workspace(directory.path(), "ws-default", other_key(), "3.5.1")
        .expect("store com chave errada");
    let outcome = wrong.init().expect("boot com chave errada");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::DECRYPTION_ERROR);
    // O arquivo original é preservado (não é apagado).
    assert!(file.exists());
}

#[test]
fn backup_cria_restaura_e_recusa_adulterado_sem_corromper_estado() {
    let directory = TempDir::new().expect("tempdir");
    let store = open_store(directory.path());
    let first = store
        .save(&sample_state("estado-a"), None)
        .expect("estado A");
    let backup = store.create_backup("qa-sintetico").expect("backup");
    assert!(backup.file_name.ends_with(".atrium-backup"));
    assert!(backup.checksum.is_some());
    assert_eq!(store.list_backups().expect("listar").len(), 1);

    let second = store
        .save(&sample_state("estado-b"), Some(&first.revision))
        .expect("estado B");
    assert_eq!(
        store.load().expect("leitura").expect("B").state["settings"]["officeName"],
        "estado-b"
    );

    // Restauração do backup devolve o estado A.
    let restored = store
        .restore_backup_file(&backup.file_name, "qa-sintetico")
        .expect("restauração");
    assert_eq!(restored.schema_version, 12);
    assert!(
        restored.safety_snapshot.is_some(),
        "snapshot pré-restauração"
    );
    assert_ne!(restored.revision, second.revision);
    // Um novo StateStore no mesmo diretório relê o estado restaurado do disco.
    let reopened = open_store(directory.path());
    let loaded = reopened
        .load()
        .expect("leitura reaberta")
        .expect("restaurado");
    assert_eq!(loaded.state["settings"]["officeName"], "estado-a");

    // Backup adulterado (ciphertext) é recusado e o estado vigente permanece.
    let backup_text = fs::read_to_string(&backup.path).expect("texto do backup");
    let mut tampered: Value = serde_json::from_str(&backup_text).expect("JSON");
    let ciphertext = tampered["encryptedState"]["ciphertext"]
        .as_str()
        .expect("ciphertext");
    let mut bytes = base64_decode(ciphertext).expect("base64");
    if let Some(first) = bytes.first_mut() {
        *first ^= 0xFF;
    }
    tampered["encryptedState"]["ciphertext"] = Value::String(base64_encode(&bytes));
    let tampered_text = tampered.to_string();
    let before = store.load().expect("leitura").expect("vigente");
    assert!(store
        .restore_backup_text(&tampered_text, "qa-sintetico")
        .is_err());
    let after = store.load().expect("leitura").expect("vigente");
    assert_eq!(before, after, "recusa não pode alterar o estado");

    // Checksum adulterado também é recusado.
    let mut bad_checksum: Value = serde_json::from_str(&backup_text).expect("JSON");
    bad_checksum["checksum"] = Value::String("0".repeat(64));
    assert!(store
        .restore_backup_text(&bad_checksum.to_string(), "qa-sintetico")
        .is_err());

    // Backup de outro escritório é recusado pelo vínculo de workspace.
    let mut other_workspace: Value = serde_json::from_str(&backup_text).expect("JSON");
    other_workspace["workspaceId"] =
        Value::String("ws-aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string());
    assert!(store
        .restore_backup_text(&other_workspace.to_string(), "qa-sintetico")
        .is_err());
    let after = store.load().expect("leitura").expect("vigente");
    assert_eq!(after.state["settings"]["officeName"], "estado-a");
}

#[test]
fn backup_de_estado_invalido_e_schema_futuro_sao_recusados() {
    let directory = TempDir::new().expect("tempdir");
    let store = open_store(directory.path());
    store.save(&sample_state("base"), None).expect("base");

    // Estado inválido dentro de um backup legítimo (cifrado com a mesma chave).
    let invalid = json!({ "schemaVersion": 12, "processes": "não é array" });
    let payload = store
        .build_backup_payload(&invalid, "qa-sintetico", None, None)
        .expect("payload do backup");
    assert!(store
        .restore_backup_payload(&payload, "qa-sintetico")
        .is_err());

    // Schema futuro é recusado com FutureSchema (422).
    let future = json!({ "schemaVersion": 13 });
    let payload = store
        .build_backup_payload(&future, "qa-sintetico", None, None)
        .expect("payload do backup");
    match store.restore_backup_payload(&payload, "qa-sintetico") {
        Err(StorageError::FutureSchema { found, current }) => {
            assert_eq!(found, 13);
            assert_eq!(current, 12);
        }
        other => panic!("esperava FutureSchema, veio {other:?}"),
    }
    let loaded = store.load().expect("leitura").expect("estado");
    assert_eq!(loaded.state["settings"]["officeName"], "base");
}

#[test]
fn quarentena_preserva_json_invalido_e_bloqueia_escrita() {
    let directory = TempDir::new().expect("tempdir");
    let raw = b"{ isto nao e json valido".to_vec();
    let file = directory.path().join(APP_STATE_FILE_NAME);
    fs::write(&file, &raw).expect("arquivo inválido");

    let store = open_store(directory.path());
    let outcome = store.init().expect("boot com corrupção");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::JSON_PARSE_ERROR);
    assert!(details.file.is_some());

    let recovery_files = store.list_recovery_files().expect("lista de quarentena");
    assert_eq!(recovery_files.len(), 1);
    let preserved =
        fs::read(store.paths().recovery_dir().join(&recovery_files[0])).expect("quarentena");
    assert_eq!(preserved, raw, "bytes originais preservados");
    assert_eq!(
        fs::read(&file).expect("original"),
        raw,
        "original não é apagado"
    );

    // Escrita bloqueada enquanto houver recuperação pendente.
    assert!(matches!(
        store.save(&sample_state("nao-pode"), None),
        Err(StorageError::RecoveryRequired(_))
    ));
}

#[test]
fn quarentena_preserva_bytes_utf8_invalidos() {
    let directory = TempDir::new().expect("tempdir");
    let raw = vec![0xFF, 0xFE, 0x00, 0x80, 0xC3, 0x28, b'{'];
    fs::write(directory.path().join(APP_STATE_FILE_NAME), &raw).expect("bytes inválidos");

    let store = open_store(directory.path());
    let outcome = store.init().expect("boot com UTF-8 inválido");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::JSON_PARSE_ERROR);

    let recovery_files = store.list_recovery_files().expect("quarentena");
    assert_eq!(recovery_files.len(), 1);
    let preserved =
        fs::read(store.paths().recovery_dir().join(&recovery_files[0])).expect("quarentena");
    assert_eq!(preserved, raw, "bytes inválidos preservados sem perda");
}

#[test]
fn schema_futuro_no_disco_vira_future_schema_error() {
    let directory = TempDir::new().expect("tempdir");
    let store = open_store(directory.path());
    store.save(&sample_state("atual"), None).expect("estado");

    // Reescreve o payload cifrado com schema futuro usando a própria chave.
    let future = json!({ "schemaVersion": 13, "processes": [] });
    let envelope = atrium_security::StateEnvelope::encrypt(
        &synthetic_key(),
        &serde_json::to_vec(&future).expect("json"),
        13,
        "3.5.1",
        atrium_security::Revision::generate(),
        "2026-01-01T00:00:00.000Z",
    )
    .expect("envelope futuro");
    fs::write(
        directory.path().join(APP_STATE_FILE_NAME),
        serde_json::to_string_pretty(&envelope).expect("json"),
    )
    .expect("gravação");

    let reopened = open_store(directory.path());
    let outcome = reopened.init().expect("boot");
    assert_eq!(outcome.status, StoreStatus::FutureSchemaError);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::FUTURE_SCHEMA);
    assert_eq!(details.found_version, Some(13));
    assert_eq!(details.expected_version, Some(12));
    assert!(matches!(
        reopened.save(&sample_state("x"), None),
        Err(StorageError::RecoveryRequired(_)) | Err(StorageError::FutureSchema { .. })
    ));
}
