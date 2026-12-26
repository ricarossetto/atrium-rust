//! Cofre gravado pelo código real, para os testes que conferem o `--purge-data`. Usado também
//! por `atrium-cli`.

use std::fs;
use std::path::Path;

use atrium_installer::{
    install, pack_release_bundle_with_version, InstallConfig, InstallSource, PlatformPaths,
    TargetPlatform,
};
use atrium_security::{EncryptionKey, Revision, StateEnvelope};
use atrium_storage::{
    CollectorPortal, CollectorQueueStore, CommunicationSource, CommunicationsStore, DocumentsStore,
    EnqueueJobRequest, NewCommunication, PutDocumentInput, StateStore, VisibilityScope,
    WorkspaceRegistry,
};
use serde_json::{json, Value};

/// O principal, um com nome livre e um com UUID.
pub const WORKSPACES: [&str; 3] = [
    "ws-default",
    "filial-sul",
    "ws-12345678-1234-1234-1234-123456789012",
];

const NOW_MS: i64 = 1_766_534_400_000;

pub fn files(dir: &Path, root: &Path, out: &mut Vec<String>) {
    for entry in fs::read_dir(dir).expect("pasta") {
        let path = entry.expect("item").path();
        if path.is_dir() {
            files(&path, root, out);
        } else {
            let name = path.strip_prefix(root).expect("dentro");
            out.push(name.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// Instala um pacote de teste em `root`. `windows_binary` é um executável real, porque no
/// Windows só ele passa na sonda de saúde.
pub fn install_app(root: &Path, windows_binary: &Path) -> PlatformPaths {
    let platform = TargetPlatform::current().expect("plataforma");
    let source = root.join("fonte");
    let ui = source.join("ui");
    fs::create_dir_all(&ui).expect("ui");
    fs::write(ui.join("index.html"), "<!doctype html>").expect("index");
    let zip_path = source.join("atrium.zip");
    let binary = if cfg!(windows) {
        windows_binary.to_path_buf()
    } else {
        let script = source.join("atrium");
        fs::write(&script, "#!/bin/sh\necho atrium\n").expect("script");
        script
    };
    let packed = pack_release_bundle_with_version(&binary, &ui, &zip_path, platform, Some("0.1.0"))
        .expect("pacote");
    let paths = PlatformPaths {
        install_dir: root.join("app"),
        data_dir: root.join("dados"),
        bin_dir: root.join("bin"),
        applications_dir: root.join("apps"),
        service_dir: root.join("servicos"),
    };
    install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0".to_string()),
        },
        paths: paths.clone(),
        channel: "beta".to_string(),
        auto_update_enabled: false,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .expect("instala");
    paths
}

/// Pastas de um escritório, relativas à pasta de dados.
pub fn workspace_prefix(workspace: &str) -> String {
    if workspace == "ws-default" {
        String::new()
    } else {
        format!("workspaces/{workspace}/")
    }
}

/// Faz `atrium-storage` gravar tudo o que sabe gravar em cada escritório, inclusive depois de
/// falha: migração, restauração, estado corrompido e documentos órfãos.
pub fn write_storage_files(data: &Path, key: &dyn Fn() -> EncryptionKey, extra: &Value) {
    WorkspaceRegistry::new(data)
        .register("filial-sul", "Filial Sul", NOW_MS)
        .expect("registra");
    for workspace in WORKSPACES {
        let open = || StateStore::for_workspace(data, workspace, key(), "0.1.0").expect("store");
        let state_file = open().paths().app_state_file();
        let previous = fs::read(&state_file).ok();

        // Estado de versão anterior: a abertura guarda a cópia e migra.
        open().paths().ensure_workspace_dir().expect("pasta");
        let old = json!({
            "schemaVersion": 11, "dataVersion": 11, "processes": [], "contacts": [], "tasks": []
        });
        let envelope = StateEnvelope::encrypt(
            &key(),
            &serde_json::to_vec(&old).expect("json"),
            11,
            "0.1.0",
            Revision::generate(),
            "2026-01-01T00:00:00.000Z",
        )
        .expect("envelope");
        fs::write(&state_file, serde_json::to_vec(&envelope).expect("json")).expect("grava");
        assert!(open().init().expect("abre").migration.is_some());

        let store = open();
        store.init().expect("abre");
        let backup = store.create_backup("teste").expect("backup");
        let restored = store
            .restore_backup_file(&backup.file_name, "teste")
            .expect("restaura");
        assert!(restored.safety_snapshot.is_some());

        let good = fs::read(&state_file).expect("estado");
        // Duas vezes, para o nome também sair com o sufixo de desempate quando coincidir.
        for _ in 0..2 {
            fs::write(&state_file, "ilegível").expect("corrompe");
            open().init().expect("quarentena");
        }
        fs::write(&state_file, previous.unwrap_or(good)).expect("devolve");

        if !extra.is_null() {
            let store = open();
            let loaded = store.load().expect("lê").expect("estado");
            let mut state = loaded.state;
            state["settings"] = extra.clone();
            store
                .save(&state, Some(&loaded.revision))
                .expect("grava estado");
        }

        write_documents(data, workspace, key());
        CommunicationsStore::for_workspace(data, workspace, key())
            .expect("comunicações")
            .upsert_batch(
                &[NewCommunication {
                    source: CommunicationSource::Djen,
                    external_id: Some("sintetica-1".to_string()),
                    process_number: None,
                    organ: Some("DJEN".to_string()),
                    published_at: Some("2026-05-01".to_string()),
                    summary: "Resumo sintético".to_string(),
                    body: None,
                    deadline_ref: None,
                }],
                NOW_MS,
            )
            .expect("grava");
        CollectorQueueStore::for_workspace(data, workspace, key())
            .expect("fila")
            .enqueue_job(
                &EnqueueJobRequest::for_portal(CollectorPortal::Djen),
                NOW_MS,
            )
            .expect("grava");
    }
}

/// Um documento e, na quarentena, dois órfãos de mesmo nome: a gravação do índice que caiu
/// depois do blob é imitada com uma cópia do blob real.
fn write_documents(data: &Path, workspace: &str, key: EncryptionKey) {
    let store = DocumentsStore::for_workspace(data, workspace, key).expect("documentos");
    let saved = store
        .put(
            PutDocumentInput {
                id: "doc-sintetico",
                process_id: None,
                title: "Sintético",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: b"conteudo sintetico",
            },
            NOW_MS,
        )
        .expect("grava documento");
    let dir = data.join(format!("{}documents", workspace_prefix(workspace)));
    let blob = dir.join(saved.blob_file_name.expect("nome do blob"));
    for _ in 0..2 {
        fs::copy(&blob, dir.join("doc-orfao.0123456789abcdef.doc.enc.json")).expect("órfão");
        assert_eq!(store.gc_orphan_blobs().expect("coleta"), 1);
    }
}

/// O que cada escritório precisa ter recebido de [`write_storage_files`].
pub fn assert_storage_files(written: &[String]) {
    for workspace in WORKSPACES {
        let root = workspace_prefix(workspace);
        for expected in [
            "app-state.json",
            "collector-queue.enc.json",
            "communications.enc.json",
            "documents/documents-index.enc.json",
            "documents/doc-sintetico.",
            "backups/atrium-backup-",
            "backups/safety-snapshot-",
            "migrations/pre-migration/pre-migration-",
            "recovery/app-state-corrupt-",
            "recovery/orphan-blobs/doc-orfao.0123456789abcdef.doc.enc.json",
            "recovery/orphan-blobs/doc-orfao.0123456789abcdef.doc.enc.json.",
        ] {
            let expected = format!("{root}{expected}");
            assert!(
                written.iter().any(|name| name.starts_with(&expected)),
                "faltou {expected}: {written:#?}"
            );
        }
    }
}
