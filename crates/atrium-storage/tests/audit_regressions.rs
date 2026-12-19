//! Testes de regressão sintéticos para os achados de auditoria em `atrium-storage`
//! (`B-3`, `B-4`, `I-1`, `I-4`, `S-4`).

use atrium_security::{EncryptionKey, ENCRYPTED_BACKUP_FORMAT_V1, ENCRYPTED_BACKUP_FORMAT_V2};
use atrium_storage::atomic::{
    atomic_write_bytes, check_dir_not_symlink_if_exists, ensure_private_dir_no_symlink,
    read_to_string_limited,
};
use atrium_storage::{StateStore, StorageError, StorageLimits, WorkspacePaths};
use serde_json::json;
use tempfile::tempdir;

fn test_key() -> EncryptionKey {
    EncryptionKey::from_bytes([0x33; 32])
}

#[test]
fn b3_restore_backup_rejects_tampered_workspace_id_v2_and_downgrade() {
    let dir = tempdir().unwrap();
    let origem = StateStore::for_workspace(dir.path(), "ws-origem", test_key(), "3.5.1").unwrap();
    let destino = StateStore::for_workspace(dir.path(), "ws-destino", test_key(), "3.5.1").unwrap();
    origem.init().unwrap();
    destino.init().unwrap();

    let mut state = origem.empty_state_for_tests();
    state["settings"]["officeName"] = json!("Escritório Origem");
    origem.save(&state, None).unwrap();

    let backup = origem.create_backup("auditoria").unwrap();
    assert_eq!(backup.payload.format, ENCRYPTED_BACKUP_FORMAT_V2);

    // Adultera workspaceId no JSON para tentar restaurar em ws-destino.
    let mut tampered = serde_json::to_value(&backup.payload).unwrap();
    tampered["workspaceId"] = json!("ws-destino");
    let tampered_text = serde_json::to_string(&tampered).unwrap();
    assert!(destino
        .restore_backup_text(&tampered_text, "atacante")
        .is_err());

    // Tenta downgrade para v1 junto com troca de workspaceId.
    tampered["format"] = json!(ENCRYPTED_BACKUP_FORMAT_V1);
    let downgraded_text = serde_json::to_string(&tampered).unwrap();
    assert!(destino
        .restore_backup_text(&downgraded_text, "atacante")
        .is_err());

    // Restauração legítima no próprio workspace origem funciona.
    let original_text = serde_json::to_string(&backup.payload).unwrap();
    assert!(origem
        .restore_backup_text(&original_text, "operador")
        .is_ok());
}

#[test]
fn i4_state_store_for_workspace_accepts_slug_workspace() {
    let dir = tempdir().unwrap();
    let store =
        StateStore::for_workspace(dir.path(), "ws-filial-sul", test_key(), "3.5.1").unwrap();
    assert_eq!(store.paths().workspace_id(), "ws-filial-sul");
    let init = store.init().unwrap();
    assert_eq!(init.status.as_str(), "NEW_INSTALL");

    let mut state = store.empty_state_for_tests();
    state["settings"]["officeName"] = json!("Filial Sul");
    let saved = store.save(&state, None).unwrap();
    assert!(!saved.revision.is_empty());

    let reloaded =
        StateStore::for_workspace(dir.path(), "ws-filial-sul", test_key(), "3.5.1").unwrap();
    let loaded = reloaded.init().unwrap();
    assert_eq!(
        loaded.state.unwrap()["settings"]["officeName"],
        json!("Filial Sul")
    );
}

#[cfg(unix)]
#[test]
fn i1_trailing_slash_symlink_bypass_and_store_limits_blocked() {
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;

    let dir = tempdir().unwrap();
    let real_dir = dir.path().join("real-dir");
    std::fs::create_dir_all(&real_dir).unwrap();
    let link_dir = dir.path().join("link-dir");
    symlink(&real_dir, &link_dir).unwrap();

    // Bypass via `/` e `/.` deve ser bloqueado.
    let link_with_slash = PathBuf::from(format!("{}/", link_dir.display()));
    let link_with_dot = PathBuf::from(format!("{}/.", link_dir.display()));
    assert!(matches!(
        check_dir_not_symlink_if_exists(&link_with_slash, "dir"),
        Err(StorageError::InvalidWorkspacePath(_))
    ));
    assert!(matches!(
        check_dir_not_symlink_if_exists(&link_with_dot, "dir"),
        Err(StorageError::InvalidWorkspacePath(_))
    ));
    assert!(matches!(
        ensure_private_dir_no_symlink(&link_with_slash),
        Err(StorageError::InvalidWorkspacePath(_))
    ));
    assert!(matches!(
        ensure_private_dir_no_symlink(&link_with_dot),
        Err(StorageError::InvalidWorkspacePath(_))
    ));

    // atomic_write_bytes recusa gravar quando o diretório pai é symlink.
    let file_under_link = link_dir.join("out.json");
    assert!(matches!(
        atomic_write_bytes(&file_under_link, b"{}"),
        Err(StorageError::InvalidWorkspacePath(_))
    ));

    // read_to_string_limited recusa symlink de arquivo e excesso de tamanho.
    let real_file = real_dir.join("data.txt");
    std::fs::write(&real_file, "0123456789abcdef").unwrap();
    let link_file = dir.path().join("link.txt");
    symlink(&real_file, &link_file).unwrap();
    assert!(matches!(
        read_to_string_limited(&link_file, 1024),
        Err(StorageError::InvalidWorkspacePath(_))
    ));
    assert!(matches!(
        read_to_string_limited(&real_file, 8),
        Err(StorageError::PayloadTooLarge { .. })
    ));

    // ensure_backups_dir / ensure_pre_migration_dir / ensure_recovery_dir recusam symlink.
    let ws_root = dir.path().join("ws-sym");
    std::fs::create_dir_all(&ws_root).unwrap();
    let paths = WorkspacePaths::for_workspace(&ws_root, "ws-default").unwrap();
    symlink(&real_dir, paths.backups_dir()).unwrap();
    assert!(matches!(
        paths.ensure_backups_dir(),
        Err(StorageError::InvalidWorkspacePath(_))
    ));
    symlink(&real_dir, paths.recovery_dir()).unwrap();
    assert!(matches!(
        paths.ensure_recovery_dir(),
        Err(StorageError::InvalidWorkspacePath(_))
    ));

    // StateStore::init recusa app-state.json symlink e arquivo acima do limite.
    let sym_state_dir = dir.path().join("sym-state");
    std::fs::create_dir_all(&sym_state_dir).unwrap();
    symlink(&real_file, sym_state_dir.join("app-state.json")).unwrap();
    let sym_store =
        StateStore::for_workspace(&sym_state_dir, "ws-default", test_key(), "3.5.1").unwrap();
    assert!(matches!(
        sym_store.init(),
        Err(StorageError::InvalidWorkspacePath(_))
    ));

    let big_state_dir = dir.path().join("big-state");
    std::fs::create_dir_all(&big_state_dir).unwrap();
    std::fs::write(big_state_dir.join("app-state.json"), vec![b'a'; 400_000]).unwrap();
    let small_limits = StorageLimits {
        max_state_bytes: 1024,
        max_backup_bytes: 1024,
    };
    let big_store = StateStore::for_workspace(&big_state_dir, "ws-default", test_key(), "3.5.1")
        .unwrap()
        .with_limits(small_limits);
    assert!(matches!(
        big_store.init(),
        Err(StorageError::PayloadTooLarge { .. })
    ));
}

trait EmptyStateHelper {
    fn empty_state_for_tests(&self) -> serde_json::Value;
}

impl EmptyStateHelper for StateStore {
    fn empty_state_for_tests(&self) -> serde_json::Value {
        json!({
            "schemaVersion": 12,
            "dataVersion": 1,
            "appVersion": "3.5.1",
            "settings": {
                "officeName": "Teste",
                "oabNumber": "",
                "oabUf": "",
                "theme": "light"
            },
            "clients": [],
            "processes": [],
            "deadlines": [],
            "tasks": [],
            "documents": [],
            "communications": [],
            "financial": { "transactions": [], "categories": [] },
            "auditLogs": []
        })
    }
}
