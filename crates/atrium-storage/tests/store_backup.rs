//! Testes de integração do store, envelope cifrado, backups, migração de boot,
//! quarentena e limites (dados estritamente sintéticos).

use atrium_security::{
    base64_decode, base64_encode, encrypt_bytes, sha256_hex, EncryptedBackup, EncryptionKey,
    LegacyTenantStateEnvelope, Revision, StateEnvelope,
};
use atrium_storage::{
    reasons, FixedClock, RestoreOutcome, StateStore, StorageError, StorageLimits, StoreStatus,
    WorkspacePaths, BACKUP_SUFFIX, MAX_BACKUP_RESTORE_BYTES, MAX_STATE_PAYLOAD_BYTES,
    PRE_RESTORE_SNAPSHOT_PURPOSE,
};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

const KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const KEY2_B64: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const NOW_ISO: &str = "2026-01-01T00:00:00.000Z";
const APP_VERSION: &str = "3.5.1";
const EXTRA_WORKSPACE: &str = "ws-12345678-1234-1234-1234-123456789012";
const SECRET_MARKER: &str = "SEGREDO-SINTETICO-NAO-VAZAR";

fn key() -> EncryptionKey {
    EncryptionKey::from_base64(KEY_B64).expect("chave sintética")
}

fn key2() -> EncryptionKey {
    EncryptionKey::from_base64(KEY2_B64).expect("chave sintética 2")
}

fn clock(iso: &str) -> Arc<dyn atrium_storage::StorageClock> {
    Arc::new(FixedClock::from_iso(iso).expect("iso fixo"))
}

fn make_store(directory: &Path) -> StateStore {
    StateStore::new(
        WorkspacePaths::default_workspace(directory).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_clock(clock(NOW_ISO))
}

fn make_store_for(directory: &Path, workspace_id: &str) -> StateStore {
    StateStore::for_workspace(directory, workspace_id, key(), APP_VERSION)
        .expect("store workspace")
        .with_clock(clock(NOW_ISO))
}

fn minimal_state() -> Value {
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "agenda": [],
        "contacts": [],
        "documents": [],
        "calculations": [],
        "officeExpenses": [],
        "officeRecurringExpenses": [],
        "officeImportRules": [],
        "audit": [],
        "customPrompts": [],
        "customLinks": [],
        "communications": [],
        "settings": {},
        "configuration": {}
    })
}

fn synthetic_state(office_name: &str) -> Value {
    let mut state = minimal_state();
    state["settings"] = json!({
        "officeName": office_name,
        "officeSlogan": "Fixture sintética",
        "lawyerName": "Advogada Teste",
        "lawyerOab": "OAB/RS 000000"
    });
    state["terms"] = json!([{
        "id": "term-sintetico",
        "name": "Advogada Teste",
        "registration": "OAB/RS 000000",
        "oabNumber": "000000",
        "oabUf": "RS",
        "active": true,
        "primary": true
    }]);
    state["contacts"] = json!([{
        "id": "contact-sintetico",
        "name": "Cliente Teste",
        "email": "teste@example.test",
        "cpf": "CPF-SINTETICO-000"
    }]);
    state["processes"] = json!([{
        "id": "process-sintetico",
        "number": "0000000-00.0000.0.00.0000",
        "client": "Cliente Teste",
        "notes": SECRET_MARKER
    }]);
    state["tasks"] = json!([{
        "id": "task-sintetica",
        "title": "Tarefa sintética",
        "status": "triagem",
        "priority": "normal",
        "responsible": "Advogada Teste"
    }]);
    state["intimations"] = json!([{
        "id": "intimation-sintetica",
        "externalId": "manual:sintetico",
        "title": "Publicação sintética",
        "text": "Conteúdo sintético de teste, sem dados reais.",
        "publishedAt": "2026-08-31",
        "treatmentStatus": "untreated"
    }]);
    state
}

fn write_encrypted_state_file(
    path: &Path,
    key: &EncryptionKey,
    state: &Value,
    envelope_schema_version: u32,
    app_version: &str,
    updated_at: &str,
) -> StateEnvelope {
    let plaintext = serde_json::to_vec(state).expect("serializar estado");
    let envelope = StateEnvelope::encrypt(
        key,
        &plaintext,
        envelope_schema_version,
        app_version,
        Revision::generate(),
        updated_at,
    )
    .expect("envelope");
    let value = serde_json::to_value(&envelope).expect("envelope json");
    fs::create_dir_all(path.parent().expect("pai")).expect("criar diretório");
    fs::write(path, serde_json::to_vec_pretty(&value).expect("pretty")).expect("gravar");
    envelope
}

fn tmp_files_in(directory: &Path) -> Vec<String> {
    match fs::read_dir(directory) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".tmp-"))
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn rights_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o600
    }
}

#[test]
fn envelope_cifrado_layout_e_workspaces() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    let initial = store.init().expect("init");
    assert_eq!(initial.status, StoreStatus::NewInstall);
    assert_eq!(
        store.health().expect("health").store_status(),
        "NEW_INSTALL"
    );

    let state = synthetic_state("Escritório Sigiloso Sintético");
    let saved = store.save(&state, None).expect("save");
    let app_state = directory.path().join("app-state.json");
    assert!(app_state.exists());
    assert_eq!(rights_mode(directory.path()), 0o700);
    assert_eq!(rights_mode(&app_state), 0o600);
    assert!(tmp_files_in(directory.path()).is_empty());

    let text = fs::read_to_string(&app_state).expect("ler");
    assert!(
        !text.contains(SECRET_MARKER),
        "estado não pode vazar em claro"
    );
    assert!(!text.contains("Cliente Teste"));
    let value: Value = serde_json::from_str(&text).expect("json");
    assert_eq!(value["version"], 1);
    assert_eq!(value["schemaVersion"], 12);
    assert_eq!(value["appVersion"], APP_VERSION);
    assert_eq!(value["algorithm"], "aes-256-gcm");
    assert_eq!(value["revision"], saved.revision);
    assert_eq!(value["updatedAt"], NOW_ISO);
    for field in ["iv", "tag", "ciphertext"] {
        assert!(value["encrypted"][field].is_string());
    }

    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.revision, saved.revision);
    assert_eq!(loaded.updated_at, NOW_ISO);
    assert_eq!(
        loaded.state["settings"]["officeName"],
        "Escritório Sigiloso Sintético"
    );
    assert_eq!(loaded.state["terms"][0]["name"], "Advogada Teste");
    assert_eq!(loaded.state["contacts"][0]["email"], "teste@example.test");

    // Workspace adicional fica em DATA_DIR/workspaces/<id>, isolado do padrão.
    let extra = make_store_for(directory.path(), EXTRA_WORKSPACE);
    assert_eq!(
        extra.paths().app_state_file(),
        directory
            .path()
            .join("workspaces")
            .join(EXTRA_WORKSPACE)
            .join("app-state.json")
    );
    extra.init().expect("init extra");
    extra
        .save(&synthetic_state("Escritório Extra"), None)
        .expect("save extra");
    let extra_file = directory
        .path()
        .join("workspaces")
        .join(EXTRA_WORKSPACE)
        .join("app-state.json");
    assert!(extra_file.exists());
    assert_eq!(rights_mode(&extra_file), 0o600);
    // Estado padrão não foi tocado.
    let loaded_default = store.load().expect("load").expect("estado");
    assert_eq!(
        loaded_default.state["settings"]["officeName"],
        "Escritório Sigiloso Sintético"
    );
    let loaded_extra = extra.load().expect("load extra").expect("estado extra");
    assert_eq!(
        loaded_extra.state["settings"]["officeName"],
        "Escritório Extra"
    );

    // Identificador inválido falha com 400 e mensagem do Senda.
    let error = StateStore::for_workspace(
        directory.path(),
        "../ws-default",
        EncryptionKey::from_base64(KEY_B64).expect("key"),
        APP_VERSION,
    )
    .expect_err("workspace inválido");
    assert_eq!(error.status_code(), 400);
    assert_eq!(error.to_string(), "Identificador de escritório inválido.");
}

#[test]
fn envelope_legado_de_tenant_e_migrado_para_formato_atual() {
    let directory = TempDir::new().expect("tempdir");
    let path = directory.path().join("app-state.json");
    let legacy_state = json!({
        "version": 11,
        "schemaVersion": 11,
        "dataVersion": 11,
        "terms": [{
            "id": "term-legado",
            "name": "Advogada Teste",
            "registration": "OAB/RS 000000",
            "oabNumber": "000000",
            "oabUf": "RS",
            "active": true,
            "primary": true
        }],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "agenda": [],
        "contacts": [{"id": "contact-legado", "name": "Cliente Teste"}],
        "documents": [],
        "calculations": [],
        "audit": [],
        "customPrompts": [],
        "customLinks": [],
        "settings": {"officeName": "Escritório Legado"},
        "configuration": {}
    });
    let plaintext = serde_json::to_vec(&legacy_state).expect("json");
    let encrypted = encrypt_bytes(&key(), &plaintext).expect("cifrar");
    let legacy_envelope = LegacyTenantStateEnvelope {
        version: 11,
        encrypted,
        updated_at: "2025-12-31T23:59:59.000Z".to_string(),
        revision: "0123456789abcdef01234567".to_string(),
    };
    let value = serde_json::to_value(&legacy_envelope).expect("json");
    fs::write(&path, serde_json::to_vec_pretty(&value).expect("pretty")).expect("gravar");

    let store = make_store(directory.path());
    let outcome = store.init().expect("init legado");
    assert_eq!(outcome.status, StoreStatus::Ready, "{outcome:?}");
    assert_eq!(outcome.migration.as_ref().map(|m| m.from_version), Some(11));
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["schemaVersion"], 12);
    assert_eq!(loaded.state["contacts"][0]["name"], "Cliente Teste");
    assert_eq!(loaded.state["settings"]["officeName"], "Escritório Legado");

    // Depois da migração o arquivo é regravado no StateEnvelope atual.
    let rewritten: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("ler")).expect("json");
    assert_eq!(rewritten["version"], 1);
    assert_eq!(rewritten["schemaVersion"], 12);
    assert_eq!(rewritten["algorithm"], "aes-256-gcm");
    assert_eq!(rewritten["appVersion"], APP_VERSION);
    assert_eq!(rewritten["revision"].as_str().map(str::len), Some(24));
    assert!(rewritten.get("schemaVersion").is_some());
    assert_eq!(store.health().expect("health").store_status(), "READY");
}

#[test]
fn chave_errada_e_adulteracao_entram_em_recuperacao_sem_sobrescrever() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store
        .save(&synthetic_state("Escritório Original"), None)
        .expect("save");
    let app_state = directory.path().join("app-state.json");
    let original_bytes = fs::read(&app_state).expect("ler bytes");

    let wrong = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key2(),
        APP_VERSION,
    )
    .expect("store")
    .with_clock(clock(NOW_ISO));
    let outcome = wrong.init().expect("init chave errada");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::DECRYPTION_ERROR);
    let file = details.file.expect("arquivo de recuperação");
    assert!(file.starts_with("recovery/app-state-corrupt-"));
    let recovery_path = directory.path().join(&file);
    assert_eq!(
        fs::read(&recovery_path).expect("recuperação"),
        original_bytes
    );
    assert_eq!(rights_mode(&recovery_path), 0o600);
    assert_eq!(fs::read(&app_state).expect("bytes"), original_bytes);
    assert_eq!(
        wrong.health().expect("health").store_status(),
        "RECOVERY_REQUIRED"
    );
    assert_eq!(
        wrong.health().expect("health").store_integrity(),
        "degraded"
    );
    assert!(matches!(
        wrong.load().expect_err("load"),
        StorageError::StateUnreadable
    ));
    let blocked = wrong
        .save(&synthetic_state("Nova"), None)
        .expect_err("escrita bloqueada");
    assert_eq!(blocked.status_code(), 423);
    assert!(blocked.to_string().contains("Modo de Recuperação"));
    assert_eq!(fs::read(&app_state).expect("bytes"), original_bytes);
    assert!(matches!(
        wrong
            .create_backup("advogada.teste")
            .expect_err("backup bloqueado"),
        StorageError::RecoveryRequired(_)
    ));

    // Adultera o ciphertext de um envelope válido: mesma recuperação.
    let directory2 = TempDir::new().expect("tempdir 2");
    let app_state2 = directory2.path().join("app-state.json");
    let envelope = write_encrypted_state_file(
        &app_state2,
        &key(),
        &synthetic_state("Escritório Original"),
        12,
        APP_VERSION,
        NOW_ISO,
    );
    let mut envelope_value = serde_json::to_value(&envelope).expect("json");
    let mut ciphertext = base64_decode(
        envelope_value["encrypted"]["ciphertext"]
            .as_str()
            .expect("ciphertext"),
    )
    .expect("base64");
    ciphertext[0] ^= 0xff;
    envelope_value["encrypted"]["ciphertext"] = Value::String(base64_encode(&ciphertext));
    fs::write(
        &app_state2,
        serde_json::to_vec_pretty(&envelope_value).expect("pretty"),
    )
    .expect("gravar");
    let store2 = make_store(directory2.path());
    let outcome2 = store2.init().expect("init adulterado");
    assert_eq!(outcome2.status, StoreStatus::RecoveryRequired);
    assert_eq!(
        outcome2.recovery_details.expect("detalhes").reason,
        reasons::DECRYPTION_ERROR
    );
}

#[test]
fn migracao_de_boot_cria_backup_pre_migracao_e_restaura() {
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let legacy_v1 = json!({
        "version": 1,
        "terms": [{
            "id": "term-1",
            "name": "Advogada Teste",
            "registration": "OAB/RS 000000",
            "active": true,
            "primary": true
        }],
        "sources": [{"id": "djen"}, {"id": "datajud"}],
        "intimations": [{
            "id": "intimation-legacy",
            "title": "Publicação legada sintética",
            "status": "nova"
        }],
        "tasks": [{"id": "task-1", "title": "Tarefa legada", "status": "triagem", "priority": "normal"}],
        "processes": [{
            "id": "process-1",
            "number": "0000000-00.0000.0.00.0000",
            "client": "Cliente Teste",
            "rpvAmount": 15000,
            "feeStatus": "pago"
        }],
        "contacts": [{"id": "contact-1", "name": "Cliente Teste", "email": "teste@example.test"}],
        "agenda": [],
        "audit": [],
        "settings": {
            "officeName": "Escritório Legado",
            "lawyerName": "Advogada Teste",
            "geminiApiKey": "marcador-legado-sintetico"
        }
    });
    write_encrypted_state_file(
        &app_state,
        &key(),
        &legacy_v1,
        1,
        "2.0.0",
        "2025-01-01T00:00:00.000Z",
    );

    let store = make_store(directory.path());
    let outcome = store.init().expect("init migração");
    assert_eq!(outcome.status, StoreStatus::Ready, "{outcome:?}");
    let migration = outcome.migration.expect("resumo migração");
    assert_eq!(migration.from_version, 1);
    assert_eq!(migration.to_version, 12);
    assert_eq!(migration.migrations_applied.len(), 11);
    assert_eq!(
        store.health().expect("health").last_migration_at.as_deref(),
        Some(NOW_ISO)
    );

    let pre_dir = directory.path().join("migrations").join("pre-migration");
    assert_eq!(rights_mode(&pre_dir), 0o700);
    let files: Vec<String> = fs::read_dir(&pre_dir)
        .expect("listar")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files.len(), 1);
    let backup_name = files[0].clone();
    assert!(backup_name.starts_with("pre-migration-"));
    assert!(backup_name.ends_with(BACKUP_SUFFIX));
    let backup_path = pre_dir.join(&backup_name);
    assert_eq!(rights_mode(&backup_path), 0o600);
    let backup_text = fs::read_to_string(&backup_path).expect("ler");
    let pre_backup = EncryptedBackup::parse_json(&backup_text).expect("backup pré-migração v2");
    assert_eq!(pre_backup.format, "atrium-encrypted-backup-v2");
    assert_eq!(pre_backup.workspace_id, "ws-default");
    let decrypted = pre_backup
        .decrypt(&key(), Some("ws-default"))
        .expect("abrir backup");
    let old_state: Value = serde_json::from_slice(&decrypted).expect("estado antigo");
    assert_eq!(old_state["version"], 1);
    assert_eq!(
        old_state["settings"]["geminiApiKey"],
        "marcador-legado-sintetico"
    );

    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["schemaVersion"], 12);
    assert_eq!(loaded.state["processes"][0]["requisitionAmount"], 15000);
    assert_eq!(loaded.state["settings"]["officeName"], "Escritório Legado");
    assert!(loaded.state["settings"].get("geminiApiKey").is_none());
    assert_eq!(store.list_pre_migration_backups().expect("lista").len(), 1);

    // Modifica o estado atual e restaura o backup pré-migração.
    let mut modified = loaded.state.clone();
    modified["settings"]["officeName"] = Value::String("Escritório Modificado".to_string());
    let saved_modified = store
        .save(&modified, Some(&loaded.revision))
        .expect("save modificado");
    let restored: RestoreOutcome = store
        .restore_pre_migration_backup(&backup_name, "advogada.teste")
        .expect("restaurar pré-migração");
    assert_eq!(restored.migrated_from, Some(1));
    assert_eq!(restored.schema_version, 12);
    let safety_name = restored.safety_snapshot.expect("snapshot de segurança");
    assert!(safety_name.starts_with("safety-snapshot-pre-restore-"));
    let safety_path = directory.path().join("backups").join(&safety_name);
    assert_eq!(rights_mode(&safety_path), 0o600);
    let safety_payload =
        EncryptedBackup::parse_json(&fs::read_to_string(&safety_path).expect("ler"))
            .expect("parse snapshot");
    assert_eq!(
        safety_payload.purpose.as_deref(),
        Some(PRE_RESTORE_SNAPSHOT_PURPOSE)
    );
    assert_eq!(
        safety_payload.source_revision.as_deref(),
        Some(saved_modified.revision.as_str())
    );
    let safety_plain = safety_payload
        .decrypt(&key(), Some("ws-default"))
        .expect("abrir snapshot");
    let safety_state: Value = serde_json::from_slice(&safety_plain).expect("json");
    assert_eq!(
        safety_state["settings"]["officeName"],
        "Escritório Modificado"
    );

    let restored_loaded = store.load().expect("load restaurado").expect("estado");
    assert_eq!(
        restored_loaded.state["settings"]["officeName"],
        "Escritório Legado"
    );
    assert_eq!(restored_loaded.state["schemaVersion"], 12);
    assert_eq!(restored_loaded.revision, restored.revision);
    assert!(tmp_files_in(directory.path()).is_empty());
    assert!(tmp_files_in(&directory.path().join("backups")).is_empty());

    // Arquivo inexistente e nome com travessia são recusados.
    assert!(matches!(
        store.restore_pre_migration_backup("pre-migration-inexistente.atrium-backup", "x"),
        Err(StorageError::BackupNotFound(_))
    ));
    assert!(matches!(
        store.restore_pre_migration_backup("../app-state.json", "x"),
        Err(StorageError::InvalidFileName(_))
    ));
}

#[test]
fn falha_no_backup_pre_migracao_bloqueia_com_recuperacao() {
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let legacy_v1 = json!({
        "version": 1,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "contacts": [],
        "agenda": [],
        "audit": [],
        "settings": {}
    });
    write_encrypted_state_file(&app_state, &key(), &legacy_v1, 1, "2.0.0", NOW_ISO);
    let original_bytes = fs::read(&app_state).expect("bytes");
    // Cria um arquivo comum onde deveria existir o diretório de backups pré-migração.
    let migrations = directory.path().join("migrations");
    fs::create_dir_all(&migrations).expect("migrations");
    fs::write(migrations.join("pre-migration"), b"bloqueia diretorio").expect("arquivo");

    let store = make_store(directory.path());
    let outcome = store.init().expect("init");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::PRE_MIGRATION_BACKUP_FAILED);
    assert!(details.error.is_some());
    assert_eq!(fs::read(&app_state).expect("bytes"), original_bytes);
    assert_eq!(
        store.health().expect("health").store_status(),
        "RECOVERY_REQUIRED"
    );

    // O estado legado ainda é legível: a restauração precisa preservá-lo em
    // snapshot antes de sobrescrever.
    let backup = store
        .build_backup_payload(&synthetic_state("Restaurado"), "ator", None, None)
        .expect("payload");
    let restored = store
        .restore_backup_payload(&backup, "ator")
        .expect("restore sobre recuperação com estado legível");
    let safety_name = restored
        .safety_snapshot
        .expect("snapshot do estado legível em recuperação");
    let safety = EncryptedBackup::parse_json(
        &fs::read_to_string(directory.path().join("backups").join(&safety_name)).expect("ler"),
    )
    .expect("parse snapshot");
    let safety_state: Value = serde_json::from_slice(
        &safety
            .decrypt(&key(), Some("ws-default"))
            .expect("abrir snapshot"),
    )
    .expect("json snapshot");
    assert_eq!(safety_state, legacy_v1);
    let recovery_files = store.list_recovery_files().expect("recovery");
    assert_eq!(recovery_files.len(), 1);
    assert_eq!(
        fs::read(directory.path().join("recovery").join(&recovery_files[0])).expect("cópia bruta"),
        original_bytes
    );
}

#[test]
fn validacao_e_migracao_com_erro_quarentenam_arquivo_e_nao_sobrescrevem() {
    // Estado schema 12 válido criptografado, porém inválido para o domínio.
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let invalid = json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "contacts": {"nao": "array"},
        "settings": {}
    });
    write_encrypted_state_file(&app_state, &key(), &invalid, 12, APP_VERSION, NOW_ISO);
    let original = fs::read(&app_state).expect("bytes");
    let store = make_store(directory.path());
    let outcome = store.init().expect("init inválido");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::VALIDATION_FAILED);
    assert!(details
        .error
        .as_deref()
        .is_some_and(|message| message.contains("Coleção corrompida")));
    let recovery_path = directory.path().join(details.file.expect("arquivo"));
    assert_eq!(fs::read(&recovery_path).expect("quarentena"), original);
    assert_eq!(fs::read(&app_state).expect("bytes"), original);
    assert_eq!(
        store.list_recovery_files().expect("lista quarentena").len(),
        1
    );

    // Migração que falha (chave perigosa) preserva o arquivo bruto.
    let directory2 = TempDir::new().expect("tempdir 2");
    let app_state2 = directory2.path().join("app-state.json");
    let dangerous = json!({
        "version": 1,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [{"__proto__": {"poluido": true}}],
        "processes": [],
        "contacts": [],
        "agenda": [],
        "audit": [],
        "settings": {}
    });
    write_encrypted_state_file(&app_state2, &key(), &dangerous, 1, "2.0.0", NOW_ISO);
    let original2 = fs::read(&app_state2).expect("bytes 2");
    let store2 = make_store(directory2.path());
    let outcome2 = store2.init().expect("init migração falha");
    assert_eq!(outcome2.status, StoreStatus::RecoveryRequired);
    let details2 = outcome2.recovery_details.expect("detalhes");
    assert_eq!(details2.reason, reasons::MIGRATION_FAILED);
    let recovery_file = directory2.path().join(details2.file.expect("file"));
    assert_eq!(
        fs::read(&recovery_file).expect("quarentena"),
        original2,
        "conteúdo bruto do estado preservado em quarentena"
    );
    assert_eq!(fs::read(&app_state2).expect("bytes 2"), original2);
    // O backup pré-migração foi criado antes de tentar migrar.
    assert_eq!(store2.list_pre_migration_backups().expect("lista").len(), 1);
}

#[test]
fn quarentena_preserva_varias_versoes_e_restauracao_sai_do_modo_recuperacao() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store
        .save(&synthetic_state("Escritório Base"), None)
        .expect("save base");
    let backup = store.create_backup("advogada.teste").expect("backup");
    let backup_text = fs::read_to_string(&backup.path).expect("ler backup");

    let app_state = directory.path().join("app-state.json");
    let corrupt_one = "{arquivo-corrompido-um";
    fs::write(&app_state, corrupt_one).expect("gravar corrompido 1");
    let store2 = make_store(directory.path());
    let first = store2.init().expect("init 1");
    assert_eq!(
        first.recovery_details.expect("detalhes").reason,
        reasons::JSON_PARSE_ERROR
    );
    let recovery_dir = directory.path().join("recovery");
    assert_eq!(rights_mode(&recovery_dir), 0o700);

    // Mesmo instante/relógio: nova quarentena não sobrescreve a anterior.
    let corrupt_two = "{arquivo-corrompido-dois";
    fs::write(&app_state, corrupt_two).expect("gravar corrompido 2");
    let second = store2.init().expect("init 2");
    assert_eq!(
        second.recovery_details.expect("detalhes").reason,
        reasons::JSON_PARSE_ERROR
    );
    let files = store2.list_recovery_files().expect("lista");
    assert_eq!(files.len(), 2, "quarentenas preservadas: {files:?}");
    let contents: Vec<String> = files
        .iter()
        .map(|name| fs::read_to_string(recovery_dir.join(name)).expect("ler"))
        .collect();
    assert!(contents.iter().any(|text| text == corrupt_one));
    assert!(contents.iter().any(|text| text == corrupt_two));

    // Restauração válida sobrepõe o estado corrompido e volta a READY.
    let restored = store2
        .restore_backup_text(&backup_text, "advogada.teste")
        .expect("restore");
    assert_eq!(restored.safety_snapshot, None, "sem estado atual legível");
    assert_eq!(store2.health().expect("health").store_status(), "READY");
    assert_eq!(store2.health().expect("health").store_integrity(), "ok");
    let loaded = store2.load().expect("load").expect("estado");
    assert_eq!(loaded.state["settings"]["officeName"], "Escritório Base");
    assert_eq!(loaded.revision, restored.revision);
    // Arquivos de quarentena continuam preservados.
    assert_eq!(store2.list_recovery_files().expect("lista").len(), 2);
    assert!(tmp_files_in(directory.path()).is_empty());
}

#[test]
fn schema_futuro_no_disco_422_sem_quarentena_e_restauracao_recupera() {
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let future = json!({
        "schemaVersion": 13,
        "dataVersion": 13,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "agenda": [],
        "contacts": [],
        "settings": {}
    });
    write_encrypted_state_file(&app_state, &key(), &future, 13, "9.0.0", NOW_ISO);
    let original = fs::read(&app_state).expect("bytes");

    let store = make_store(directory.path());
    let outcome = store.init().expect("init futuro");
    assert_eq!(outcome.status, StoreStatus::FutureSchemaError);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::FUTURE_SCHEMA);
    assert_eq!(details.found_version, Some(13));
    assert_eq!(details.expected_version, Some(12));
    assert!(details
        .message
        .as_deref()
        .is_some_and(|message| message.contains("schema 13 > 12")));
    let details_json = serde_json::to_value(&details).expect("json");
    assert_eq!(details_json["reason"], "FUTURE_SCHEMA");
    assert_eq!(details_json["foundVersion"], 13);
    assert_eq!(details_json["expectedVersion"], 12);
    assert!(details_json.get("file").is_none());
    assert_eq!(
        store.health().expect("health").store_status(),
        "FUTURE_SCHEMA_ERROR"
    );
    assert_eq!(
        store.health().expect("health").store_integrity(),
        "degraded"
    );
    assert!(!directory.path().join("recovery").exists());
    assert_eq!(fs::read(&app_state).expect("bytes"), original);

    let load_error = store.load().expect_err("load futuro");
    assert!(matches!(
        load_error,
        StorageError::FutureSchema {
            found: 13,
            current: 12
        }
    ));
    assert_eq!(load_error.status_code(), 422);

    let save_error = store
        .save(&synthetic_state("Novo"), None)
        .expect_err("save bloqueado");
    assert_eq!(save_error.status_code(), 423);

    // Backup válido em schema 12 restaura e sai do schema futuro.
    let backup_dir_other = TempDir::new().expect("tempdir backup");
    let source_store = make_store(backup_dir_other.path());
    let backup = source_store
        .build_backup_payload(&synthetic_state("Restaurado"), "advogada.teste", None, None)
        .expect("payload");
    let restored = store
        .restore_backup_payload(&backup, "advogada.teste")
        .expect("restore sobre futuro");
    assert_eq!(restored.schema_version, 12);
    assert_eq!(store.health().expect("health").store_status(), "READY");
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["settings"]["officeName"], "Restaurado");
    let safety_name = restored
        .safety_snapshot
        .expect("snapshot de segurança do estado em schema futuro");
    let safety_path = directory.path().join("backups").join(&safety_name);
    let safety = EncryptedBackup::parse_json(&fs::read_to_string(&safety_path).expect("ler"))
        .expect("parse snapshot");
    assert_eq!(
        safety.purpose.as_deref(),
        Some(PRE_RESTORE_SNAPSHOT_PURPOSE)
    );
    let safety_state: Value = serde_json::from_slice(
        &safety
            .decrypt(&key(), Some("ws-default"))
            .expect("abrir snapshot"),
    )
    .expect("json snapshot");
    assert_eq!(safety_state["schemaVersion"], 13);
    assert_eq!(safety_state["dataVersion"], 13);
    let recovery_files = store.list_recovery_files().expect("recovery");
    assert_eq!(recovery_files.len(), 1);
    assert_eq!(
        fs::read(directory.path().join("recovery").join(&recovery_files[0])).expect("cópia bruta"),
        original
    );
}

#[test]
fn backup_criado_listado_lido_e_restaurado_com_snapshot() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store
        .save(&synthetic_state("Escritório A"), None)
        .expect("save A");

    let record = store.create_backup("advogada.teste").expect("backup");
    assert!(
        record
            .file_name
            .starts_with("atrium-backup-2026-01-01T00-00-00-000Z-")
            && record.file_name.ends_with(".atrium-backup"),
        "esperado prefixo com sufixo CSPRNG, recebido {}",
        record.file_name
    );
    assert!(record.path.starts_with(directory.path().join("backups")));
    assert_eq!(rights_mode(&record.path), 0o600);
    let dir_mode = rights_mode(&directory.path().join("backups"));
    assert_eq!(dir_mode, 0o700);
    let text = fs::read_to_string(&record.path).expect("ler backup");
    assert!(!text.contains(SECRET_MARKER));
    assert!(!text.contains("Cliente Teste"));
    let value: Value = serde_json::from_str(&text).expect("json backup");
    assert_eq!(value["format"], "atrium-encrypted-backup-v2");
    assert_eq!(value["createdAt"], NOW_ISO);
    assert_eq!(value["createdBy"], "advogada.teste");
    assert_eq!(value["appVersion"], APP_VERSION);
    assert_eq!(value["workspaceId"], "ws-default");
    assert!(value.get("purpose").is_none());
    assert!(value.get("sourceRevision").is_none());
    for field in ["iv", "tag", "ciphertext"] {
        assert!(value["encryptedState"][field].is_string());
    }
    let plaintext = record
        .payload
        .decrypt(&key(), Some("ws-default"))
        .expect("decifrar backup");
    assert_eq!(
        record.payload.checksum.as_deref(),
        Some(sha256_hex(&plaintext).as_str())
    );
    assert_eq!(
        value["checksum"],
        record.payload.checksum.clone().expect("checksum")
    );

    let listed = store.list_backups().expect("listar");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].file_name, record.file_name);
    assert_eq!(listed[0].size_bytes, text.len() as u64);
    let read = store.read_backup_file(&record.file_name).expect("ler");
    assert_eq!(read.payload, record.payload);

    // Altera o estado e restaura o backup: snapshot de segurança é criado.
    let loaded_a = store.load().expect("load").expect("A");
    let state_b = synthetic_state("Escritório B");
    let saved_b = store
        .save(&state_b, Some(&loaded_a.revision))
        .expect("save B");
    let outcome = store
        .restore_backup_file(&record.file_name, "advogada.teste")
        .expect("restore");
    assert_eq!(outcome.schema_version, 12);
    assert_eq!(outcome.data_version, 12);
    assert_eq!(outcome.migrated_from, None);
    assert!(outcome.legacy_v1_warning.is_none());
    let safety_name = outcome.safety_snapshot.expect("snapshot");
    assert!(safety_name.starts_with("safety-snapshot-pre-restore-"));
    let safety_path = directory.path().join("backups").join(&safety_name);
    assert_eq!(rights_mode(&safety_path), 0o600);
    let safety = EncryptedBackup::parse_json(&fs::read_to_string(&safety_path).expect("ler"))
        .expect("parse snapshot");
    assert_eq!(
        safety.purpose.as_deref(),
        Some(PRE_RESTORE_SNAPSHOT_PURPOSE)
    );
    assert_eq!(
        safety.source_revision.as_deref(),
        Some(saved_b.revision.as_str())
    );
    let safety_state: Value =
        serde_json::from_slice(&safety.decrypt(&key(), Some("ws-default")).expect("abrir"))
            .expect("json");
    assert_eq!(safety_state["settings"]["officeName"], "Escritório B");
    assert!(fs::read_to_string(&safety_path)
        .expect("ler")
        .contains("checksum"));
    assert!(!fs::read_to_string(&safety_path)
        .expect("ler")
        .contains(SECRET_MARKER));

    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["settings"]["officeName"], "Escritório A");
    assert_eq!(loaded.revision, outcome.revision);
    assert_eq!(
        store.list_backups().expect("listar").len(),
        2,
        "backup + snapshot"
    );
    assert!(tmp_files_in(&directory.path().join("backups")).is_empty());
    assert!(tmp_files_in(directory.path()).is_empty());

    // Instalação nova: backup oficial vazio e restauração sem snapshot.
    let empty_dir = TempDir::new().expect("tempdir vazio");
    let empty_store = make_store(empty_dir.path());
    assert_eq!(
        empty_store.init().expect("init").status,
        StoreStatus::NewInstall
    );
    let empty_backup = empty_store.create_backup("system").expect("backup vazio");
    assert!(empty_backup.file_name.ends_with(BACKUP_SUFFIX));
    let empty_state: Value = serde_json::from_slice(
        &empty_backup
            .payload
            .decrypt(&key(), Some("ws-default"))
            .expect("abrir"),
    )
    .expect("json");
    assert_eq!(empty_state["schemaVersion"], 12);
    assert_eq!(empty_state["dataVersion"], 12);
    assert_eq!(empty_state["terms"].as_array().map(Vec::len), Some(1));
    assert_eq!(empty_state["sources"].as_array().map(Vec::len), Some(5));
    let restored_empty = empty_store
        .restore_backup_file(&empty_backup.file_name, "system")
        .expect("restore vazio");
    assert_eq!(restored_empty.safety_snapshot, None);
    assert_eq!(
        empty_store.health().expect("health").store_status(),
        "READY"
    );
}

#[test]
fn backups_invalidos_adulterados_ou_de_outro_escritorio_nao_mutam_estado() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store
        .save(&synthetic_state("Escritório Atual"), None)
        .expect("save atual");
    let valid = store
        .build_backup_payload(&synthetic_state("Candidato"), "advogada.teste", None, None)
        .expect("payload válido");
    let valid_json = serde_json::to_string(&valid).expect("json");
    let app_state = directory.path().join("app-state.json");
    let baseline_bytes = fs::read(&app_state).expect("bytes");
    let baseline_revision = store.load().expect("load").expect("estado").revision;
    let baseline_backups = store.list_backups().expect("lista").len();

    let assert_unchanged = |label: &str| {
        assert_eq!(
            fs::read(&app_state).expect("bytes"),
            baseline_bytes,
            "{label} alterou bytes do app-state"
        );
        assert_eq!(
            store.load().expect("load").expect("estado").revision,
            baseline_revision,
            "{label} alterou revisão"
        );
        assert_eq!(
            store.list_backups().expect("lista").len(),
            baseline_backups,
            "{label} criou snapshot indevido"
        );
        assert!(tmp_files_in(directory.path()).is_empty());
    };

    // JSON inválido / formato desconhecido.
    let error = store
        .restore_backup_text("{", "x")
        .expect_err("json inválido");
    assert_eq!(error.to_string(), "Formato de arquivo de backup inválido.");
    assert_eq!(error.status_code(), 400);
    assert_unchanged("json inválido");

    let unknown_format =
        valid_json.replace("atrium-encrypted-backup-v2", "atrium-encrypted-backup-v3");
    let error = store
        .restore_backup_text(&unknown_format, "x")
        .expect_err("formato desconhecido");
    assert!(error.to_string().contains("Formato ou versão"));
    assert_unchanged("formato desconhecido");

    let missing_payload =
        json!({"format": "atrium-encrypted-backup-v1", "checksum": "0".repeat(64)});
    let error = store
        .restore_backup_text(&missing_payload.to_string(), "x")
        .expect_err("payload ausente");
    assert!(error.to_string().contains("Payload criptografado"));
    assert_unchanged("payload ausente");

    // Checksum adulterado.
    let mut bad_checksum = valid.clone();
    bad_checksum.checksum = Some("0".repeat(64));
    let error = store
        .restore_backup_payload(&bad_checksum, "x")
        .expect_err("checksum");
    assert!(error.to_string().contains("integridade"));
    assert_eq!(error.status_code(), 400);
    assert_unchanged("checksum");

    // Ciphertext adulterado.
    let mut bad_cipher = valid.clone();
    let mut raw = base64_decode(&bad_cipher.encrypted_state.ciphertext).expect("base64");
    raw[0] ^= 0x5a;
    bad_cipher.encrypted_state.ciphertext = base64_encode(&raw);
    let error = store
        .restore_backup_payload(&bad_cipher, "x")
        .expect_err("cipher adulterado");
    assert!(error
        .to_string()
        .contains("Falha ao descriptografar o backup"));
    assert_unchanged("ciphertext");

    // Backup de outro workspace (workspaceId divergente).
    let mut other_workspace = valid.clone();
    other_workspace.workspace_id = "ws-87654321-4321-4321-4321-210987654321".to_string();
    let error = store
        .restore_backup_payload(&other_workspace, "x")
        .expect_err("outro workspace");
    assert!(error.to_string().contains("outro escritório"));
    assert_unchanged("outro workspace");

    // Backup v2 com workspaceId apagado falha na autenticação AAD.
    let mut no_workspace_v2 = valid.clone();
    no_workspace_v2.workspace_id.clear();
    let error = store
        .restore_backup_payload(&no_workspace_v2, "x")
        .expect_err("sem workspace v2");
    assert!(error
        .to_string()
        .contains("Falha ao descriptografar o backup"));
    assert_unchanged("sem workspace v2");

    // Backup legado v1 sem workspaceId declarado: recusa no vínculo de origem.
    let legacy_plain = serde_json::to_vec(&synthetic_state("Legado sem origem")).expect("json");
    let legacy_no_workspace = EncryptedBackup {
        format: atrium_security::ENCRYPTED_BACKUP_FORMAT_V1.to_string(),
        created_at: NOW_ISO.to_string(),
        created_by: "senda".to_string(),
        app_version: APP_VERSION.to_string(),
        workspace_id: String::new(),
        purpose: None,
        source_revision: None,
        encrypted_state: encrypt_bytes(&key(), &legacy_plain).expect("enc"),
        checksum: None,
    };
    let error = store
        .restore_backup_payload(&legacy_no_workspace, "x")
        .expect_err("sem workspace v1");
    assert!(error.to_string().contains("não declara o escritório"));
    assert_unchanged("sem workspace");

    // Chave errada.
    let wrong_key_store = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key2(),
        APP_VERSION,
    )
    .expect("store")
    .with_clock(clock(NOW_ISO));
    let error = wrong_key_store
        .restore_backup_payload(&valid, "x")
        .expect_err("chave errada");
    assert!(error
        .to_string()
        .contains("Falha ao descriptografar o backup"));
    assert_unchanged("chave errada");

    // Estado inválido dentro de backup (schema 12 com coleção corrompida).
    let mut invalid_state = synthetic_state("Inválido");
    invalid_state["contacts"] = json!({"invalido": true});
    let invalid_backup = store
        .build_backup_payload(&invalid_state, "advogada.teste", None, None)
        .expect("payload");
    let error = store
        .restore_backup_payload(&invalid_backup, "x")
        .expect_err("estado inválido");
    assert!(error
        .to_string()
        .contains("O estado contido no backup é inválido"));
    assert_eq!(error.status_code(), 400);
    assert_unchanged("estado inválido");

    // Schema futuro no backup ⇒ 422.
    let mut future_state = synthetic_state("Futuro");
    future_state["schemaVersion"] = json!(13);
    future_state["dataVersion"] = json!(13);
    let future_backup = store
        .build_backup_payload(&future_state, "advogada.teste", None, None)
        .expect("payload futuro");
    let error = store
        .restore_backup_payload(&future_backup, "x")
        .expect_err("schema futuro");
    assert!(matches!(
        error,
        StorageError::FutureSchema {
            found: 13,
            current: 12
        }
    ));
    assert_eq!(error.status_code(), 422);
    assert_unchanged("schema futuro");

    // Backup de schema 11 é migrado antes de gravar.
    let mut legacy_state = synthetic_state("Legado");
    legacy_state["schemaVersion"] = json!(11);
    legacy_state["dataVersion"] = json!(11);
    legacy_state
        .as_object_mut()
        .expect("obj")
        .remove("migratedAt");
    let legacy_backup = store
        .build_backup_payload(&legacy_state, "advogada.teste", None, None)
        .expect("payload legado");
    let outcome = store
        .restore_backup_payload(&legacy_backup, "advogada.teste")
        .expect("restore legado");
    assert_eq!(outcome.migrated_from, Some(11));
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["schemaVersion"], 12);
    assert_eq!(loaded.state["dataVersion"], 12);
    assert_eq!(loaded.state["settings"]["officeName"], "Legado");
    let history = loaded.state["migrationHistory"]
        .as_array()
        .expect("history");
    let last = history.last().expect("entrada");
    assert_eq!(last["from"], 11);
    assert_eq!(last["to"], 12);
    assert_eq!(last["applied"], json!(["11->12"]));

    // Nome inválido e arquivo inexistente.
    assert!(matches!(
        store.read_backup_file("../app-state.json"),
        Err(StorageError::InvalidFileName(_))
    ));
    assert!(matches!(
        store.restore_backup_file("atrium-backup-nao-existe.atrium-backup", "x"),
        Err(StorageError::BackupNotFound(_))
    ));
}

#[test]
fn fixture_sintetica_no_formato_do_senda_e_restaurada() {
    let fixture = include_str!("fixtures/senda-backup-synthetic.atrium-backup.json");
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store.init().expect("init");

    // No workspace errado o fixture é recusado sem criar estado.
    let other_dir = TempDir::new().expect("tempdir outro");
    let other_store = make_store_for(other_dir.path(), EXTRA_WORKSPACE);
    other_store.init().expect("init outro");
    let error = other_store
        .restore_backup_text(fixture, "advogada.teste")
        .expect_err("workspace errado");
    assert!(error.to_string().contains("outro escritório"));
    assert!(
        !other_store.paths().app_state_file().exists(),
        "estado não pode ser criado em recusa"
    );

    let outcome = store
        .restore_backup_text(fixture, "advogada.teste")
        .expect("restaurar fixture do Senda");
    assert_eq!(outcome.schema_version, 12);
    assert_eq!(outcome.safety_snapshot, None);
    let legacy_warning = outcome
        .legacy_v1_warning
        .as_deref()
        .expect("fixture v1 deve registrar aviso de auditoria");
    assert!(legacy_warning.contains("v1") && legacy_warning.contains("legado"));
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["terms"][0]["name"], "Advogada Teste");
    assert_eq!(loaded.state["terms"][0]["registration"], "OAB/RS 000000");
    assert_eq!(loaded.state["contacts"][0]["name"], "Cliente Teste");
    assert_eq!(loaded.state["contacts"][0]["email"], "teste@example.test");
    assert_eq!(
        loaded.state["intimations"][0]["disponibilizadoEm"],
        "2026-08-28"
    );
    assert_eq!(loaded.state["intimations"][0]["publishedAt"], "2026-08-31");
    assert_eq!(loaded.state["schemaVersion"], 12);

    // Fixture adulterada (checksum) é recusada.
    let tampered_checksum = fixture.replace(
        "3dc95ef1a176b6a7e57e9d93586d8eb7968d90f98cad3a386a021f8325981387",
        &"1".repeat(64),
    );
    let error = store
        .restore_backup_text(&tampered_checksum, "x")
        .expect_err("checksum adulterado");
    assert!(error.to_string().contains("integridade"));
}

#[test]
fn limite_de_payload_do_senda_e_estado_grande() {
    assert_eq!(MAX_STATE_PAYLOAD_BYTES, 16_000_000);
    assert_eq!(MAX_BACKUP_RESTORE_BYTES, 10_000_000);

    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());

    // Estado legítimo acima do teto antigo (3 MB) é aceito (limite 16 MB).
    let filler = "Conteúdo sintético de publicação para medir o limite de transporte. ";
    let repetitions = (3_200_000 / filler.len()) + 1;
    let mut large = minimal_state();
    large["intimations"] = json!([{
        "id": "intimation-grande-sintetica",
        "externalId": "manual:grande",
        "text": filler.repeat(repetitions)
    }]);
    let saved = store.save(&large, None).expect("estado de 3,2 MB aceito");
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.revision, saved.revision);
    assert!(loaded.state["intimations"][0]["text"]
        .as_str()
        .is_some_and(|text| text.len() > 3_000_000));

    let baseline_bytes = fs::read(directory.path().join("app-state.json")).expect("bytes");
    let baseline_revision = loaded.revision.clone();

    // Estado acima de 16 MB falha com 413 sem gravar parcialmente.
    let mut too_large = minimal_state();
    too_large["intimations"] = json!([{
        "id": "intimation-excessiva",
        "externalId": "manual:excessiva",
        "text": "a".repeat(MAX_STATE_PAYLOAD_BYTES + 1)
    }]);
    let error = store
        .save(&too_large, Some(&baseline_revision))
        .expect_err("413");
    assert!(matches!(
        error,
        StorageError::PayloadTooLarge {
            limit_bytes: MAX_STATE_PAYLOAD_BYTES
        }
    ));
    assert_eq!(error.status_code(), 413);
    assert_eq!(
        fs::read(directory.path().join("app-state.json")).expect("bytes"),
        baseline_bytes
    );
    assert_eq!(
        store.load().expect("load").expect("estado").revision,
        baseline_revision
    );
    assert!(tmp_files_in(directory.path()).is_empty());

    // Limite de backup na restauração (10 MB) e limite configurável.
    let huge_text = "x".repeat(MAX_BACKUP_RESTORE_BYTES + 1);
    let error = store
        .restore_backup_text(&huge_text, "x")
        .expect_err("413 backup");
    assert!(matches!(
        error,
        StorageError::PayloadTooLarge {
            limit_bytes: MAX_BACKUP_RESTORE_BYTES
        }
    ));

    let small_store = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_limits(StorageLimits {
        max_state_bytes: 128,
        max_backup_bytes: 256,
    })
    .with_clock(clock(NOW_ISO));
    let error = small_store
        .save(&minimal_state(), Some(&baseline_revision))
        .expect_err("limite custom");
    assert_eq!(error.status_code(), 413);

    // Fluxo grande com documentos/comunicações (128 KB sintéticos).
    let mut with_collections = minimal_state();
    with_collections["documents"] = json!([{"id": "doc-large", "content": "x".repeat(128 * 1024)}]);
    with_collections["communications"] =
        json!([{"id": "comm-large", "text": "y".repeat(128 * 1024)}]);
    let saved_collections = store
        .save(&with_collections, Some(&baseline_revision))
        .expect("coleções grandes");
    assert_ne!(saved_collections.revision, baseline_revision);
}

#[test]
fn leitura_de_envelope_legado_schema_12_e_plaintext_recusado() {
    // Shape legado do TenantContext com schema 12 continua legível e a
    // revisão hex opaca é devolvida como revisão vigente.
    let directory = TempDir::new().expect("tempdir");
    let path = directory.path().join("app-state.json");
    let state = synthetic_state("Escritório Tenant");
    let plaintext = serde_json::to_vec(&state).expect("json");
    let legacy = LegacyTenantStateEnvelope {
        version: 12,
        encrypted: encrypt_bytes(&key(), &plaintext).expect("cifrar"),
        updated_at: "2025-12-31T23:59:59.000Z".to_string(),
        revision: "0123456789abcdef01234567".to_string(),
    };
    fs::write(
        &path,
        serde_json::to_vec_pretty(&serde_json::to_value(&legacy).expect("json")).expect("pretty"),
    )
    .expect("gravar");
    let store = make_store(directory.path());
    let outcome = store.init().expect("init tenant");
    assert_eq!(outcome.status, StoreStatus::Ready);
    assert_eq!(
        outcome.revision.as_deref(),
        Some("0123456789abcdef01234567")
    );
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.revision, "0123456789abcdef01234567");
    assert_eq!(loaded.state["settings"]["officeName"], "Escritório Tenant");
    // Gravar com a revisão hex legada regrava no formato StateEnvelope atual.
    let mut next = loaded.state.clone();
    next["settings"]["officeName"] = Value::String("Escritório Atualizado".to_string());
    let saved = store
        .save(&next, Some("0123456789abcdef01234567"))
        .expect("save sobre legado");
    assert_eq!(saved.revision.len(), 24);
    let current: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("ler")).expect("json");
    assert_eq!(current["version"], 1);
    assert_eq!(current["schemaVersion"], 12);
    assert_eq!(current["algorithm"], "aes-256-gcm");

    // Estado em texto puro (não cifrado) não é suportado pelo Senda; vira
    // quarentena com motivo de falha de envelope/decifragem.
    let plain_directory = TempDir::new().expect("tempdir plain");
    let plain_path = plain_directory.path().join("app-state.json");
    let plain_json = serde_json::to_vec_pretty(&state).expect("json");
    fs::write(&plain_path, &plain_json).expect("gravar plaintext");
    let plain_store = make_store(plain_directory.path());
    let outcome = plain_store.init().expect("init plaintext");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::DECRYPTION_ERROR);
    assert!(details
        .error
        .as_deref()
        .is_some_and(|message| message.contains("Envelope criptografado")));
    let recovery = plain_directory.path().join(details.file.expect("arquivo"));
    assert_eq!(fs::read(&recovery).expect("quarentena"), plain_json);
}

#[test]
fn stores_distintos_no_mesmo_workspace_serializam_sem_lost_update() {
    let directory = TempDir::new().expect("tempdir");
    let store_a = Arc::new(make_store(directory.path()));
    let store_b = Arc::new(make_store(directory.path()));
    let saved = store_a
        .save(&synthetic_state("Base"), None)
        .expect("save base");
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handles = [
        (Arc::clone(&store_a), 1usize),
        (Arc::clone(&store_b), 2usize),
    ]
    .into_iter()
    .map(|(store, index)| {
        let barrier = Arc::clone(&barrier);
        let revision = saved.revision.clone();
        std::thread::spawn(move || {
            let mut state = synthetic_state(&format!("Concorrente {index}"));
            state["settings"]["marker"] = json!(index);
            barrier.wait();
            store.save(&state, Some(&revision))
        })
    })
    .collect::<Vec<_>>();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().expect("thread"))
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    let conflict = results
        .iter()
        .find_map(|result| match result {
            Err(StorageError::RevisionConflict { current_revision }) => current_revision.clone(),
            _ => None,
        })
        .expect("um conflito 409 com current_revision");
    let loaded = store_a.load().expect("load").expect("estado");
    assert_eq!(Some(loaded.revision.clone()), Some(conflict));
    assert!(loaded.state["settings"]["marker"].as_u64().is_some());
    assert!(tmp_files_in(directory.path()).is_empty());
}

#[test]
fn backup_recusa_json_incompativel_com_o_senda() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store.save(&synthetic_state("Base"), None).expect("save");

    let mut float_state = synthetic_state("Float");
    float_state["settings"]["valor"] = json!(1.0);
    let error = store
        .build_backup_payload(&float_state, "sistema", None, None)
        .expect_err("1.0 incompatível");
    assert_eq!(error.status_code(), 400);
    assert!(error.to_string().contains("Senda"));
    assert!(error.to_string().contains("1.0"));

    let mut big_int_state = synthetic_state("BigInt");
    big_int_state["settings"]["valor"] = json!(9_007_199_254_740_992u64);
    let error = store
        .build_backup_payload(&big_int_state, "sistema", None, None)
        .expect_err("inteiro > 2^53-1");
    assert!(error.to_string().contains("Senda"));
    assert!(error.to_string().contains("9007199254740991"));

    let mut fraction_state = synthetic_state("Fracao");
    fraction_state["settings"]["valor"] = json!(0.1);
    let payload = store
        .build_backup_payload(&fraction_state, "sistema", None, None)
        .expect("fração decimal curta é compatível");
    let plain = payload
        .decrypt(&key(), Some("ws-default"))
        .expect("abrir payload");
    let parsed: Value = serde_json::from_slice(&plain).expect("json");
    assert_eq!(parsed["settings"]["valor"], json!(0.1));
}

#[test]
fn restauracao_avanca_revisao_e_save_obsoleto_conflita() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    let saved_a = store.save(&synthetic_state("A"), None).expect("save A");
    let backup = store
        .build_backup_payload(&synthetic_state("B"), "advogada.teste", None, None)
        .expect("backup B");
    let outcome = store
        .restore_backup_payload(&backup, "advogada.teste")
        .expect("restore B");
    assert_ne!(outcome.revision, saved_a.revision);
    let conflict = store
        .save(&synthetic_state("C"), Some(&saved_a.revision))
        .expect_err("revisão obsoleta");
    assert!(matches!(
        conflict,
        StorageError::RevisionConflict { current_revision: Some(ref rev) } if rev == &outcome.revision
    ));
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.revision, outcome.revision);
    assert_eq!(loaded.state["settings"]["officeName"], "B");
}

#[test]
fn bytes_invalidos_utf8_entram_em_quarentena_e_saude_degradada() {
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let bad_bytes: Vec<u8> = vec![0x7b, 0xff, 0x7d];
    fs::write(&app_state, &bad_bytes).expect("gravar bytes inválidos");

    let store = make_store(directory.path());
    let outcome = store.init().expect("init deve tratar como corrupção");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::JSON_PARSE_ERROR);
    assert_eq!(details.reason, "ARQUIVO_JSON_CORROMPIDO");
    assert!(details.error.is_some());
    let file = details.file.expect("arquivo de quarentena");
    assert!(file.starts_with("recovery/app-state-corrupt-"));
    let recovery_path = directory.path().join(&file);
    assert_eq!(
        fs::read(&recovery_path).expect("quarentena"),
        bad_bytes,
        "bytes originais inválidos em UTF-8 preservados sem perda"
    );
    assert_eq!(rights_mode(&recovery_path), 0o600);
    assert_eq!(fs::read(&app_state).expect("original"), bad_bytes);
    assert_eq!(store.list_recovery_files().expect("lista").len(), 1);

    let health = store.health().expect("health");
    assert_eq!(health.store_status(), "RECOVERY_REQUIRED");
    assert_eq!(health.store_integrity(), "degraded");
    assert!(health.is_write_blocked());
    let blocked = store
        .save(&synthetic_state("Novo"), None)
        .expect_err("escrita bloqueada");
    assert_eq!(blocked.status_code(), 423);
    let load_error = store.load().expect_err("load em recuperação");
    assert!(matches!(load_error, StorageError::StateUnreadable));
    assert_eq!(
        load_error.to_string(),
        "O estado criptografado não pôde ser aberto."
    );

    // Corrupção detectada em runtime após o boot: `load` devolve StateUnreadable
    // (não `Io`); a saúde só muda em novo `init`/restauração (como no Senda).
    let runtime_directory = TempDir::new().expect("tempdir runtime");
    let runtime_store = make_store(runtime_directory.path());
    runtime_store
        .save(&synthetic_state("Base"), None)
        .expect("save base");
    let runtime_app_state = runtime_directory.path().join("app-state.json");
    fs::write(&runtime_app_state, &bad_bytes).expect("corromper em runtime");
    let runtime_error = runtime_store.load().expect_err("runtime corrompido");
    assert!(matches!(runtime_error, StorageError::StateUnreadable));
    assert_eq!(
        runtime_error.to_string(),
        "O estado criptografado não pôde ser aberto."
    );
    assert_eq!(runtime_error.status_code(), 500);
    assert_eq!(
        runtime_store.health().expect("health").store_status(),
        "READY"
    );
    assert!(runtime_store
        .list_recovery_files()
        .expect("lista")
        .is_empty());
}

#[test]
fn erro_real_de_io_no_init_nao_deixa_saude_ok_ou_inicializando() {
    let directory = TempDir::new().expect("tempdir");
    // Um diretório no lugar de app-state.json gera erro de E/S real (não é
    // NotFound nem bytes inválidos em UTF-8).
    fs::create_dir(directory.path().join("app-state.json")).expect("diretório intruso");
    let store = make_store(directory.path());
    let error = store.init().expect_err("erro de E/S deve propagar");
    assert_eq!(error.status_code(), 500);
    let health = store.health().expect("health");
    assert_eq!(health.store_status(), "RECOVERY_REQUIRED");
    assert_eq!(health.store_integrity(), "degraded");
    assert!(health.is_write_blocked());
    assert!(health.recovery_details.is_some());
    assert!(store.list_recovery_files().expect("lista").is_empty());
}

#[test]
fn save_sem_init_executa_boot_migra_e_cria_backup_pre_migracao() {
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let legacy = json!({
        "version": 1,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "contacts": [],
        "agenda": [],
        "audit": [],
        "settings": {"officeName": "Escritório Legado"}
    });
    let old_envelope = write_encrypted_state_file(
        &app_state,
        &key(),
        &legacy,
        1,
        "2.0.0",
        "2025-01-01T00:00:00.000Z",
    );

    let store = make_store(directory.path());
    // Sem init/load prévios: save executa o boot (migração + backup
    // pré-migração) antes de comparar revisão; a revisão antiga conflita 409.
    let error = store
        .save(
            &synthetic_state("Novo"),
            Some(old_envelope.revision.as_str()),
        )
        .expect_err("migração no boot avança a revisão");
    let conflict = match error {
        StorageError::RevisionConflict {
            current_revision: Some(current),
        } => current,
        other => panic!("esperado conflito 409 com current_revision, veio {other:?}"),
    };
    assert_ne!(conflict, old_envelope.revision);
    assert_eq!(store.list_pre_migration_backups().expect("lista").len(), 1);
    assert_eq!(store.health().expect("health").store_status(), "READY");

    let migrated = store.load().expect("load").expect("estado migrado");
    assert_eq!(migrated.state["schemaVersion"], 12);
    assert_eq!(
        migrated.state["settings"]["officeName"],
        "Escritório Legado"
    );
    assert_eq!(migrated.revision, conflict);
    let saved = store
        .save(&synthetic_state("Novo"), Some(&migrated.revision))
        .expect("save com revisão migrada");
    assert_ne!(saved.revision, migrated.revision);
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["settings"]["officeName"], "Novo");

    // Instalação nova sem init: save inicializa (NEW_INSTALL) e grava.
    let fresh_directory = TempDir::new().expect("tempdir fresh");
    let fresh = make_store(fresh_directory.path());
    let saved_fresh = fresh
        .save(&synthetic_state("Fresh"), None)
        .expect("save sem init em instalação nova");
    assert_eq!(saved_fresh.revision.len(), 24);
    assert_eq!(fresh.health().expect("health").store_status(), "READY");
    assert_eq!(
        fresh.load().expect("load").expect("estado").state["settings"]["officeName"],
        "Fresh"
    );
}

#[test]
fn backup_sem_workspace_valida_schema_antes_de_recusar_origem() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store
        .save(&synthetic_state("Base"), None)
        .expect("save base");
    let app_state = directory.path().join("app-state.json");
    let baseline_bytes = fs::read(&app_state).expect("bytes");
    let baseline_revision = store.load().expect("load").expect("estado").revision;
    let baseline_backups = store.list_backups().expect("lista").len();

    let mut future_state = synthetic_state("Futuro sem origem");
    future_state["schemaVersion"] = json!(13);
    future_state["dataVersion"] = json!(13);
    let future_plain = serde_json::to_vec(&future_state).expect("json");
    let future_backup = EncryptedBackup {
        format: atrium_security::ENCRYPTED_BACKUP_FORMAT_V1.to_string(),
        created_at: NOW_ISO.to_string(),
        created_by: "ator".to_string(),
        app_version: APP_VERSION.to_string(),
        workspace_id: String::new(),
        purpose: None,
        source_revision: None,
        encrypted_state: encrypt_bytes(&key(), &future_plain).expect("enc"),
        checksum: None,
    };
    let error = store
        .restore_backup_payload(&future_backup, "ator")
        .expect_err("futuro sem workspace");
    assert!(matches!(
        error,
        StorageError::FutureSchema {
            found: 13,
            current: 12
        }
    ));
    assert_eq!(error.status_code(), 422);

    let mut invalid_state = synthetic_state("Inválido sem origem");
    invalid_state["contacts"] = json!({"inválido": true});
    let invalid_plain = serde_json::to_vec(&invalid_state).expect("json");
    let invalid_backup = EncryptedBackup {
        format: atrium_security::ENCRYPTED_BACKUP_FORMAT_V1.to_string(),
        created_at: NOW_ISO.to_string(),
        created_by: "ator".to_string(),
        app_version: APP_VERSION.to_string(),
        workspace_id: String::new(),
        purpose: None,
        source_revision: None,
        encrypted_state: encrypt_bytes(&key(), &invalid_plain).expect("enc"),
        checksum: None,
    };
    let error = store
        .restore_backup_payload(&invalid_backup, "ator")
        .expect_err("inválido sem workspace");
    assert!(error
        .to_string()
        .contains("O estado contido no backup é inválido"));
    assert!(!error.to_string().contains("não declara"));
    assert_eq!(error.status_code(), 400);

    let valid_plain = serde_json::to_vec(&synthetic_state("Sem origem")).expect("json");
    let valid_backup = EncryptedBackup {
        format: atrium_security::ENCRYPTED_BACKUP_FORMAT_V1.to_string(),
        created_at: NOW_ISO.to_string(),
        created_by: "ator".to_string(),
        app_version: APP_VERSION.to_string(),
        workspace_id: String::new(),
        purpose: None,
        source_revision: None,
        encrypted_state: encrypt_bytes(&key(), &valid_plain).expect("enc"),
        checksum: None,
    };
    let error = store
        .restore_backup_payload(&valid_backup, "ator")
        .expect_err("válido sem workspace");
    assert!(error.to_string().contains("não declara o escritório"));
    assert_eq!(error.status_code(), 400);

    assert_eq!(fs::read(&app_state).expect("bytes"), baseline_bytes);
    assert_eq!(
        store.load().expect("load").expect("estado").revision,
        baseline_revision
    );
    assert_eq!(store.list_backups().expect("lista").len(), baseline_backups);
}

#[test]
fn save_preserva_audit_por_id_e_at_ordena_e_trunca_em_1000() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    let mut base = synthetic_state("Audit");
    base["audit"] = json!([
        {"id": "keep-1", "at": "2026-01-01T00:00:00.000Z", "action": "Manter"},
        {"id": "server-old", "at": "2026-01-03T00:00:00.000Z", "action": "Só no atual"},
        {"id": "same-at", "at": "2026-01-02T00:00:00.000Z", "action": "Atual"}
    ]);
    let saved = store.save(&base, None).expect("save base");

    let mut next = synthetic_state("Audit");
    next["audit"] = json!([
        {"id": "keep-1", "at": "2026-01-01T00:00:00.000Z", "action": "Manter"},
        {"id": "client-new", "at": "2026-01-02T00:00:00.000Z", "action": "Mesmo at"},
        {"id": "newest", "at": "2026-01-04T00:00:00.000Z", "action": "Mais novo"}
    ]);
    store
        .save(&next, Some(&saved.revision))
        .expect("save com merge de audit");
    let loaded = store.load().expect("load").expect("estado");
    let audit = loaded.state["audit"].as_array().expect("audit");
    let ids: Vec<&str> = audit
        .iter()
        .filter_map(|entry| entry["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["newest", "server-old", "client-new", "keep-1"]);

    // Teto de 1000 entradas após merge/ordenação.
    let big_directory = TempDir::new().expect("tempdir big");
    let big_store = make_store(big_directory.path());
    let base_ms: i64 = 1_767_225_600_000; // 2026-01-01T00:00:00.000Z
    let history: Vec<Value> = (0..1005)
        .map(|index| {
            json!({
                "id": format!("hist-{index}"),
                "at": atrium_storage::format_iso8601_ms(base_ms + index * 1000),
                "action": "Histórico"
            })
        })
        .collect();
    let mut huge = synthetic_state("AuditMil");
    huge["audit"] = Value::Array(history);
    let saved_huge = big_store.save(&huge, None).expect("save 1005");
    let mut new_audit = synthetic_state("AuditMil");
    new_audit["audit"] = json!([{
        "id": "novo-topo",
        "at": atrium_storage::format_iso8601_ms(base_ms + 10_000_000),
        "action": "Novo"
    }]);
    big_store
        .save(&new_audit, Some(&saved_huge.revision))
        .expect("save merge truncado");
    let loaded_big = big_store.load().expect("load").expect("estado");
    let audit_big = loaded_big.state["audit"].as_array().expect("audit");
    assert_eq!(audit_big.len(), 1000);
    assert_eq!(audit_big[0]["id"], "novo-topo");
    assert_eq!(audit_big[999]["id"], "hist-6");
    assert!(audit_big.iter().all(|entry| entry["id"] != "hist-0"));
}

#[test]
fn restore_pre_migration_aceita_backup_padrao_e_respeita_limite() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store.save(&synthetic_state("A"), None).expect("save A");
    let payload = store
        .build_backup_payload(&synthetic_state("B"), "ator", None, None)
        .expect("payload B");
    let payload_value = serde_json::to_value(&payload).expect("json");
    let pre_dir = store.paths().ensure_pre_migration_dir().expect("pre dir");
    let file_name = "pre-migration-padrao.atrium-backup";
    fs::write(
        pre_dir.join(file_name),
        serde_json::to_vec_pretty(&payload_value).expect("pretty"),
    )
    .expect("gravar backup padrão pré-migração");

    let outcome = store
        .restore_pre_migration_backup(file_name, "ator")
        .expect("restaurar backup padrão via pre-migration");
    assert_eq!(outcome.migrated_from, None);
    assert_eq!(outcome.schema_version, 12);
    let safety = outcome.safety_snapshot.expect("snapshot");
    assert!(safety.starts_with("safety-snapshot-pre-restore-"));
    let loaded = store.load().expect("load").expect("estado");
    assert_eq!(loaded.state["settings"]["officeName"], "B");

    // O limite de restauração (10 MB por padrão) também vale para o caminho
    // de backup pré-migração (limite configurável para o teste).
    let limited = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store limitado")
    .with_limits(StorageLimits {
        max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
        max_backup_bytes: 64,
    })
    .with_clock(clock(NOW_ISO));
    let error = limited
        .restore_pre_migration_backup(file_name, "ator")
        .expect_err("limite de backup");
    assert!(matches!(
        error,
        StorageError::PayloadTooLarge { limit_bytes: 64 }
    ));
    assert_eq!(error.status_code(), 413);
    assert_eq!(
        store.load().expect("load").expect("estado").state["settings"]["officeName"],
        "B",
        "recusa por limite não altera o estado"
    );
}

/// Item 195: base gravada antes das regras de finanças e `leads` abre, grava e
/// restaura; a gravação de dado novo fora das regras continua recusada.
#[test]
fn base_antiga_fora_do_esquema_financeiro_nao_vai_para_quarentena() {
    let mut old = synthetic_state("Escritório Antigo");
    old["processes"][0]["feeAmount"] = json!(-50);
    old["leads"] = json!([{ "id": "l", "status": "ganho", "registeredAt": "01/12/2022" }]);
    old["financialEntries"] = json!([{ "id": "f", "amount": "R$ 1.500,50" }]);
    let check = |state: &Value| {
        assert_eq!(state["leads"][0]["status"], "novo");
        assert_eq!(state["leads"][0]["legacyStatus"], "ganho");
        assert_eq!(state["leads"][0]["registeredAt"], "2022-12-01");
        assert_eq!(state["financialEntries"][0]["amount"], 1500.5);
        assert!(state["processes"][0]["feeNotes"]
            .as_str()
            .is_some_and(|notes| notes.contains("feeAmount: -50")));
    };

    for version in [12u32, 11] {
        let directory = TempDir::new().expect("tempdir");
        let app_state = directory.path().join("app-state.json");
        old["schemaVersion"] = json!(version);
        old["dataVersion"] = json!(version);
        write_encrypted_state_file(&app_state, &key(), &old, version, APP_VERSION, NOW_ISO);

        // Leitura direta do disco (sem `init`) e boot usam a mesma adequação.
        if version == 12 {
            let loaded = make_store(directory.path()).load().expect("load");
            check(&loaded.expect("estado").state);
        }
        let store = make_store(directory.path());
        let outcome = store.init().expect("init");
        assert_eq!(outcome.status, StoreStatus::Ready, "schema {version}");
        assert!(store.list_recovery_files().expect("quarentena").is_empty());
        let loaded = store.load().expect("load").expect("estado");
        check(&loaded.state);

        let mut invalid = loaded.state.clone();
        invalid["leads"][0]["estimatedFee"] = json!(-1);
        assert!(matches!(
            store.save(&invalid, Some(&loaded.revision)),
            Err(StorageError::InvalidState(_))
        ));
        store
            .save(&loaded.state, Some(&loaded.revision))
            .expect("gravação após adequação");
    }

    // Backup antigo no schema atual.
    old["schemaVersion"] = json!(12);
    old["dataVersion"] = json!(12);
    let source = TempDir::new().expect("tempdir");
    let backup = make_store(source.path())
        .build_backup_payload(&old, "advogada.teste", None, None)
        .expect("backup");
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    store
        .restore_backup_payload(&backup, "advogada.teste")
        .expect("restauração");
    check(&store.load().expect("load").expect("estado").state);
}

/// Tudo que a beta.2 aceitava como valor financeiro precisa abrir. O que não
/// cabe na regra nova sai do campo inteiro, sem arredondar.
#[test]
fn estado_da_beta2_com_valor_fora_da_regra_nova_abre_e_guarda_o_original() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    let mut old = minimal_state();
    let expense = |id: &str, amount: Value| json!({ "id": id, "description": "Custas sinteticas", "status": "pendente", "amount": amount });
    old["officeExpenses"] = json!([
        expense("e-ok", json!(1234.56)),
        expense("e-3", json!(12.345)),
        expense("e-artefato", json!(0.30000000000000004)),
        expense("e-teto", json!(5_000_000_000.0)),
        expense("e-min", json!(0.00001))
    ]);
    old["financialEntries"] =
        json!([{ "id": "f-1", "amount": 12.345 }, { "id": "f-2", "amount": "1e3" }]);
    old["officeRecurringExpenses"] = json!([{
        "id": "r-1", "description": "Aluguel", "amount": 33.333, "dayOfMonth": 5,
        "startMonth": "2026-01", "active": true
    }]);
    old["processes"] = json!([{
        "id": "p-1", "client": "Cliente Teste",
        "expenses": [{ "id": "n-1", "amount": 12.345 }, { "id": "n-2", "amount": "12.345" }],
        "receipts": [{ "id": "n-3", "amount": 7.125 }]
    }]);
    // Grava como a versão antiga gravava, sem passar pela validação nova.
    write_encrypted_state_file(
        &directory.path().join("app-state.json"),
        &key(),
        &old,
        12,
        "0.1.0-beta.2",
        NOW_ISO,
    );

    let outcome = store.init().expect("init");
    assert_eq!(outcome.status, StoreStatus::Ready, "{outcome:?}");
    let state = outcome.state.expect("estado");
    let expenses = &state["officeExpenses"];
    assert_eq!(expenses[0]["amount"], json!(1234.56));
    for (index, original) in [
        (1, json!(12.345)),
        (2, json!(0.30000000000000004)),
        (3, json!(5_000_000_000.0)),
        (4, json!(0.00001)),
    ] {
        assert_eq!(expenses[index]["legacyAmount"], original);
        assert!(expenses[index]["amount"].is_null());
    }
    assert_eq!(state["financialEntries"][0]["legacyAmount"], json!(12.345));
    assert_eq!(state["financialEntries"][1]["legacyAmount"], json!("1e3"));
    let process = &state["processes"][0];
    assert_eq!(process["expenses"][0]["legacyAmount"], json!(12.345));
    assert_eq!(process["expenses"][1]["legacyAmount"], json!("12.345"));
    assert_eq!(process["receipts"][0]["legacyAmount"], json!(7.125));
    assert_eq!(state["officeRecurringExpenses"][0]["amount"], json!(33.333));
}

#[test]
fn backup_listagem_e_restauracao_ignoram_os_arquivos_da_trava() {
    let temp = TempDir::new().expect("tempdir");
    let store = make_store(temp.path());
    let lock = store.acquire_instance_lock().expect("trava");
    let lock_files = ["atrium-instance.lock", "atrium-instance.pid"];
    for name in lock_files {
        assert!(temp.path().join(name).is_file(), "{name}");
    }

    store.save(&synthetic_state("Antes"), None).expect("save");
    let record = store.create_backup("tester").expect("backup");
    let listed = store.list_backups().expect("lista");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].file_name, record.file_name);
    assert!(store
        .list_pre_migration_backups()
        .expect("lista")
        .is_empty());
    let text = fs::read_to_string(&record.path).expect("texto do backup");
    assert!(!text.contains("atrium-instance"));

    store
        .restore_backup_file(&record.file_name, "tester")
        .expect("restauração com a trava ativa");
    for name in lock_files {
        assert!(temp.path().join(name).is_file(), "{name} sumiu");
    }
    // A restauração não solta a trava.
    assert!(store.acquire_instance_lock().is_err());
    drop(lock);
    store.acquire_instance_lock().expect("trava livre de novo");
}

#[test]
fn backup_grande_acima_do_limite_de_restauracao_e_recusado_na_criacao() {
    let directory = TempDir::new().expect("tempdir");
    let store = make_store(directory.path());
    let mut large = minimal_state();
    large["intimations"] = json!([{
        "id": "intimation-backup-grande",
        "externalId": "manual:backup-grande",
        "text": "a".repeat(8_000_000)
    }]);
    store.save(&large, None).expect("estado de 8 MB aceito");
    let error = store
        .create_backup("advogada.teste")
        .expect_err("backup acima do limite de restauração");
    assert!(matches!(
        error,
        StorageError::PayloadTooLarge { limit_bytes } if limit_bytes == MAX_BACKUP_RESTORE_BYTES
    ));
    assert_eq!(error.status_code(), 413);
    assert!(store.list_backups().expect("lista").is_empty());
}

#[test]
fn backup_no_limite_exato_e_criado_e_restaurado() {
    let measure_dir = TempDir::new().expect("tempdir medida");
    let measure_store = make_store(measure_dir.path());
    measure_store
        .save(&synthetic_state("No limite"), None)
        .expect("save medida");
    let measured = measure_store
        .create_backup("advogada.teste")
        .expect("backup medida");
    let limit = fs::read(&measured.path).expect("bytes medida").len();

    let directory = TempDir::new().expect("tempdir");
    let store = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_limits(StorageLimits {
        max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
        max_backup_bytes: limit,
    })
    .with_clock(clock(NOW_ISO));
    store
        .save(&synthetic_state("No limite"), None)
        .expect("save");
    let record = store
        .create_backup("advogada.teste")
        .expect("backup no limite exato");
    assert_eq!(fs::read(&record.path).expect("bytes").len(), limit);
    let backup_text = fs::read_to_string(&record.path).expect("texto");
    let fresh_dir = TempDir::new().expect("tempdir restauração");
    let fresh = StateStore::new(
        WorkspacePaths::default_workspace(fresh_dir.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_limits(StorageLimits {
        max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
        max_backup_bytes: limit,
    })
    .with_clock(clock(NOW_ISO));
    fresh.init().expect("init");
    let restored = fresh
        .restore_backup_text(&backup_text, "advogada.teste")
        .expect("restauração no limite exato");
    assert_eq!(restored.schema_version, 12);

    let below = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_limits(StorageLimits {
        max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
        max_backup_bytes: limit - 1,
    })
    .with_clock(clock(NOW_ISO));
    let backups_before = below.list_backups().expect("lista").len();
    let error = below
        .create_backup("advogada.teste")
        .expect_err("backup acima do limite");
    assert!(matches!(
        error,
        StorageError::PayloadTooLarge { limit_bytes } if limit_bytes == limit - 1
    ));
    assert_eq!(
        below.list_backups().expect("lista").len(),
        backups_before,
        "backup recusado não grava arquivo"
    );
}

#[test]
fn restauracao_recusa_snapshot_de_seguranca_acima_do_limite_sem_sobrescrever() {
    let directory = TempDir::new().expect("tempdir");
    let base = make_store(directory.path());
    base.save(&synthetic_state("Original"), None).expect("save");
    let app_state = directory.path().join("app-state.json");
    let original_bytes = fs::read(&app_state).expect("bytes");
    let backup = base
        .build_backup_payload(&synthetic_state("Novo"), "ator", None, None)
        .expect("payload");
    let limited = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_limits(StorageLimits {
        max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
        max_backup_bytes: 64,
    })
    .with_clock(clock(NOW_ISO));
    limited.init().expect("init");
    let error = limited
        .restore_backup_payload(&backup, "ator")
        .expect_err("snapshot acima do limite");
    assert!(matches!(
        error,
        StorageError::PayloadTooLarge { limit_bytes: 64 }
    ));
    assert_eq!(fs::read(&app_state).expect("bytes"), original_bytes);
    assert!(limited.list_backups().expect("lista").is_empty());
    assert_eq!(limited.health().expect("health").store_status(), "READY");
}

#[test]
fn backup_pre_migracao_acima_do_limite_falha_fechado_sem_tocar_estado() {
    let directory = TempDir::new().expect("tempdir");
    let app_state = directory.path().join("app-state.json");
    let legacy_v1 = json!({
        "version": 1,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "contacts": [],
        "agenda": [],
        "audit": [],
        "settings": {}
    });
    write_encrypted_state_file(&app_state, &key(), &legacy_v1, 1, "2.0.0", NOW_ISO);
    let original_bytes = fs::read(&app_state).expect("bytes");
    let store = StateStore::new(
        WorkspacePaths::default_workspace(directory.path()).expect("paths"),
        key(),
        APP_VERSION,
    )
    .expect("store")
    .with_limits(StorageLimits {
        max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
        max_backup_bytes: 64,
    })
    .with_clock(clock(NOW_ISO));
    let outcome = store.init().expect("init");
    assert_eq!(outcome.status, StoreStatus::RecoveryRequired);
    let details = outcome.recovery_details.expect("detalhes");
    assert_eq!(details.reason, reasons::PRE_MIGRATION_BACKUP_FAILED);
    assert!(details.error.is_some());
    assert_eq!(fs::read(&app_state).expect("bytes"), original_bytes);
    assert!(store
        .list_pre_migration_backups()
        .expect("lista")
        .is_empty());
}
