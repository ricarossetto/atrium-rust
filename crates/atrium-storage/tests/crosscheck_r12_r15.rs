//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classes 1, 6, 8 e 10 em `atrium-storage`).

use atrium_security::{EncryptedBackup, EncryptionKey, Revision, StateEnvelope};
use atrium_storage::atomic::ensure_private_dir;
use atrium_storage::{
    DocumentsStore, FixedClock, PutDocumentInput, StateStore, VisibilityScope, WorkspacePaths,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::sync::Arc;
use tempfile::TempDir;

const KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const NOW_ISO: &str = "2026-04-10T12:00:00.000Z";

fn key() -> EncryptionKey {
    EncryptionKey::from_base64(KEY_B64).expect("chave sintética")
}

fn minimal_state(schema_version: u32) -> Value {
    json!({
        "schemaVersion": schema_version,
        "dataVersion": schema_version,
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

#[cfg(unix)]
#[test]
fn classe1_ensure_private_dir_cria_intermediarios_0700_e_rejeita_symlink() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = TempDir::new().expect("tempdir");
    let nested = dir.path().join("a").join("b").join("c");
    ensure_private_dir(&nested).expect("criar aninhado");
    for path in [dir.path().join("a"), dir.path().join("a").join("b"), nested] {
        let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "diretório {path:?} deve ser 0700");
    }

    let real_target = dir.path().join("real");
    fs::create_dir(&real_target).expect("mkdir");
    let link = dir.path().join("link-dir");
    symlink(&real_target, &link).expect("symlink");
    assert!(
        ensure_private_dir(&link.join("sub")).is_err(),
        "symlink intermediário deve ser recusado"
    );
}

#[test]
fn classe6_backups_no_mesmo_ms_sao_unicos_e_pre_migration_usa_v2_com_aad() {
    let dir = TempDir::new().expect("tempdir");
    let clock = Arc::new(FixedClock::from_iso(NOW_ISO).expect("clock"));
    let store = StateStore::new(
        WorkspacePaths::default_workspace(dir.path()).expect("paths"),
        key(),
        "3.5.1",
    )
    .expect("store")
    .with_clock(clock.clone());
    store.save(&minimal_state(12), None).expect("save");

    let first = store.create_backup("admin").expect("backup 1");
    let second = store.create_backup("admin").expect("backup 2");
    assert_ne!(first.file_name, second.file_name);
    assert!(first.path.exists() && second.path.exists());
    // Formato <prefix><timestamp>-<16 hex>.atrium-backup
    let suffix_len = first
        .file_name
        .trim_end_matches(".atrium-backup")
        .rsplit('-')
        .next()
        .map(str::len)
        .unwrap_or(0);
    assert_eq!(suffix_len, 16, "sufixo CSPRNG deve ter 16 hex (8 bytes)");

    // Migração de schema 11 -> 12 grava pre-migration em v2 com AAD de workspaceId.
    let mig_dir = TempDir::new().expect("tempdir mig");
    let ws1_paths = WorkspacePaths::for_workspace(mig_dir.path(), "ws-alpha").expect("ws-alpha");
    ws1_paths.ensure_workspace_dir().expect("dir");
    let old_state = minimal_state(11);
    let plaintext = serde_json::to_vec(&old_state).expect("json");
    let envelope = StateEnvelope::encrypt(
        &key(),
        &plaintext,
        11,
        "3.5.1",
        Revision::generate(),
        NOW_ISO,
    )
    .expect("env");
    fs::write(
        ws1_paths.app_state_file(),
        serde_json::to_vec(&envelope).expect("env"),
    )
    .expect("write");

    let ws1_store = StateStore::for_workspace(mig_dir.path(), "ws-alpha", key(), "3.5.1")
        .expect("store ws1")
        .with_clock(clock.clone());
    let init = ws1_store.init().expect("init mig");
    assert!(init.migration.is_some());

    let pre_backups = ws1_store.list_pre_migration_backups().expect("list pre");
    assert_eq!(pre_backups.len(), 1);
    let pre_file = ws1_paths
        .pre_migration_dir()
        .join(&pre_backups[0].file_name);
    let raw_text = fs::read_to_string(&pre_file).expect("read pre");
    let parsed = EncryptedBackup::parse_json(&raw_text).expect("v2 backup");
    assert_eq!(parsed.format, "atrium-encrypted-backup-v2");
    assert_eq!(parsed.workspace_id, "ws-alpha");

    // Copiar para outro workspace com a mesma chave deve falhar por AAD/workspaceId.
    let ws2_paths = WorkspacePaths::for_workspace(mig_dir.path(), "ws-beta").expect("ws-beta");
    ws2_paths.ensure_pre_migration_dir().expect("pre dir ws2");
    fs::copy(
        &pre_file,
        ws2_paths
            .pre_migration_dir()
            .join(&pre_backups[0].file_name),
    )
    .expect("copy");
    let ws2_store = StateStore::for_workspace(mig_dir.path(), "ws-beta", key(), "3.5.1")
        .expect("store ws2")
        .with_clock(clock);
    assert!(
        ws2_store
            .restore_pre_migration_backup(&pre_backups[0].file_name, "admin")
            .is_err(),
        "pre-migration v2 copiado de outro workspace deve ser rejeitado"
    );
}

#[test]
fn classes8_e_10_documents_bidi_unlink_e_gc_de_blobs_orfaos() {
    let dir = TempDir::new().expect("tempdir");
    let store = DocumentsStore::for_workspace(dir.path(), "ws-default", key()).expect("store");

    // Classe 8: rejeitar bidi Unicode no título.
    for bad_title in [
        "contrato_\u{202E}gpj.pdf",
        "peticao\u{2066}teste.pdf",
        "\u{FEFF}inicial.pdf",
    ] {
        let res = store.put(
            PutDocumentInput {
                id: "doc-bidi",
                process_id: None,
                title: bad_title,
                mime_type: "application/pdf",
                bytes: b"%PDF-1.4",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
            },
            1_000,
        );
        assert!(res.is_err(), "título bidi {bad_title:?} deve ser rejeitado");
    }

    // Classe 8: unlink_process_ids limpa apenas processos removidos.
    store
        .put(
            PutDocumentInput {
                id: "doc-p1",
                process_id: Some("proc-1"),
                title: "Peticao 1.pdf",
                mime_type: "application/pdf",
                bytes: b"%PDF-1.4 doc1",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
            },
            1_000,
        )
        .expect("put doc-p1");
    store
        .put(
            PutDocumentInput {
                id: "doc-p2",
                process_id: Some("proc-2"),
                title: "Peticao 2.pdf",
                mime_type: "application/pdf",
                bytes: b"%PDF-1.4 doc2",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
            },
            1_000,
        )
        .expect("put doc-p2");

    let mut removed = HashSet::new();
    removed.insert("proc-1".to_string());
    let unlinked = store
        .unlink_process_ids(&removed, 5_000)
        .expect("unlink_process_ids");
    assert_eq!(unlinked, 1);

    let meta1 = store.get_metadata("doc-p1").expect("get 1").expect("some");
    assert_eq!(meta1.process_id, None);
    assert_eq!(meta1.updated_at_ms, Some(5_000));
    let meta2 = store.get_metadata("doc-p2").expect("get 2").expect("some");
    assert_eq!(meta2.process_id.as_deref(), Some("proc-2"));

    // Documento comum de processo particular fica do dono; o já particular não troca.
    let owned = HashSet::from(["proc-2".to_string()]);
    assert_eq!(
        store
            .restrict_process_documents(&owned, "u-dono", 6_000)
            .expect("restringe"),
        1
    );
    assert_eq!(
        store
            .restrict_process_documents(&owned, "u-outro", 7_000)
            .expect("restringe de novo"),
        0
    );
    let meta2 = store.get_metadata("doc-p2").expect("get 2").expect("some");
    assert_eq!(meta2.visibility_scope, VisibilityScope::Private);
    assert_eq!(meta2.owner_user_id.as_deref(), Some("u-dono"));

    // Classe 10: GC remove blob órfão regular, preserva referenciado e ignora symlink.
    let docs_dir = WorkspacePaths::default_workspace(dir.path())
        .expect("paths")
        .documents_dir();
    let orphan = docs_dir.join("doc-orphan.deadbeef.doc.enc.json");
    fs::write(&orphan, b"{}").expect("write orphan");

    #[cfg(unix)]
    let symlink_blob = {
        use std::os::unix::fs::symlink;
        let outside = dir.path().join("outside.txt");
        fs::write(&outside, b"nao-apagar").expect("outside");
        let link = docs_dir.join("doc-link.00000000.doc.enc.json");
        symlink(&outside, &link).expect("symlink");
        (link, outside)
    };

    let cleaned = store.gc_orphan_blobs().expect("gc");
    assert_eq!(cleaned, 1);
    assert!(!orphan.exists(), "blob órfão deve sair de documents/");
    let quarantine = dir.path().join("recovery").join("orphan-blobs");
    let quarantined = quarantine.join("doc-orphan.deadbeef.doc.enc.json");
    assert_eq!(fs::read(&quarantined).expect("quarentena"), b"{}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            |path: &std::path::Path| fs::metadata(path).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&quarantine), 0o700);
        assert_eq!(mode(&quarantined), 0o600);
    }
    assert!(
        store.get("doc-p1").expect("read doc-p1").is_some(),
        "blob referenciado deve permanecer íntegro"
    );
    #[cfg(unix)]
    {
        assert!(symlink_blob.0.symlink_metadata().is_ok());
        assert!(symlink_blob.1.exists());
    }
}

fn put_doc(store: &DocumentsStore, id: &str) -> atrium_storage::DocumentMetadata {
    store
        .put(
            PutDocumentInput {
                id,
                process_id: Some("proc-1"),
                title: "Peticao.pdf",
                mime_type: "application/pdf",
                bytes: id.as_bytes(),
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
            },
            1_000,
        )
        .expect("put doc")
}

/// R2-O1: índice perdido + uso normal não pode destruir os blobs anteriores.
#[test]
fn classe10_gc_nao_apaga_blobs_quando_indice_foi_perdido() {
    for new_docs in [1usize, 2, 8] {
        let dir = TempDir::new().expect("tempdir");
        let store = DocumentsStore::for_workspace(dir.path(), "ws-default", key()).expect("store");
        let originals: Vec<(String, Vec<u8>)> = (0..5)
            .map(|i| {
                let meta = put_doc(&store, &format!("doc-old-{i}"));
                let name = meta.blob_file_name.expect("blob");
                let bytes = fs::read(store.documents_dir().join(&name)).expect("blob original");
                (name, bytes)
            })
            .collect();
        fs::remove_file(store.index_file_path()).expect("perde índice");

        // Sem índice em disco, a coleta explícita não toca em nada.
        assert_eq!(store.gc_orphan_blobs().expect("gc sem índice"), 0);

        for i in 0..new_docs {
            put_doc(&store, &format!("doc-new-{i}"));
        }
        assert!(store.delete("doc-new-0", 2_000).expect("delete"));

        let quarantine = dir.path().join("recovery").join("orphan-blobs");
        for (name, bytes) in &originals {
            let in_place = store.documents_dir().join(name);
            let kept = fs::read(&in_place).or_else(|_| fs::read(quarantine.join(name)));
            assert_eq!(
                kept.ok().as_ref(),
                Some(bytes),
                "blob original perdido com {new_docs} documento(s) novo(s)"
            );
            if new_docs <= 2 {
                assert!(in_place.exists(), "órfãos em massa ficam em documents/");
            }
        }
    }
}

/// R2-O6: demais invisíveis e controle bidi árabe também são recusados.
#[test]
fn classe8_titulo_rejeita_invisiveis_adicionais() {
    let dir = TempDir::new().expect("tempdir");
    let store = DocumentsStore::for_workspace(dir.path(), "ws-default", key()).expect("store");
    for c in [
        '\u{061C}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}', '\u{00AD}',
    ] {
        let title = format!("contrato{c}.pdf");
        let result = store.put(
            PutDocumentInput {
                id: "doc-inv",
                process_id: None,
                title: &title,
                mime_type: "application/pdf",
                bytes: b"%PDF-1.4",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
            },
            1_000,
        );
        assert!(result.is_err(), "U+{:04X} deve ser rejeitado", c as u32);
    }
}

/// R2-O8: sem desvínculo, o índice não ganha campo desconhecido por versões
/// anteriores (que usam `deny_unknown_fields`).
#[test]
fn classe8_upload_nao_emite_updated_at_ms() {
    let dir = TempDir::new().expect("tempdir");
    let store = DocumentsStore::for_workspace(dir.path(), "ws-default", key()).expect("store");
    let meta = put_doc(&store, "doc-1");
    assert_eq!(meta.updated_at_ms, None);
    let stored = store.get_metadata("doc-1").expect("get").expect("doc");
    let value = serde_json::to_value(&stored).expect("json");
    assert!(value.get("updatedAtMs").is_none());
}

/// R2-O2: backups criados pelo store não deixam temporários no diretório.
#[test]
fn classe6_backup_nao_deixa_temporario_nem_link_extra() {
    let dir = TempDir::new().expect("tempdir");
    let store = StateStore::for_workspace(dir.path(), "ws-default", key(), "3.5.1").expect("store");
    let first = store.create_backup("admin").expect("backup 1");
    let second = store.create_backup("admin").expect("backup 2");
    let mut names: Vec<String> = fs::read_dir(first.path.parent().expect("backups"))
        .expect("listar")
        .map(|e| e.expect("entrada").file_name().to_string_lossy().into())
        .collect();
    names.sort();
    let mut expected = vec![first.file_name, second.file_name];
    expected.sort();
    assert_eq!(names, expected);
}
