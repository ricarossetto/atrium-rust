//! O que os comandos do `atrium` gravam na pasta de dados é reconhecido pelo `--purge-data`,
//! inclusive a cópia bruta que a rotação de chave faz de um estado fora do formato de backup.

#[path = "../../atrium-server/tests/support/real_vault.rs"]
mod real_vault;

use std::path::Path;
use std::process::Command;

use atrium_installer::{uninstall, unrecognized_data_files};
use atrium_security::EncryptionKey;
use serde_json::json;

use real_vault::{
    assert_storage_files, files, install_app, workspace_prefix, write_storage_files, WORKSPACES,
};

fn hex_key(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn atrium(data: &Path, args: &[&str]) {
    let output = Command::new(env!("CARGO_BIN_EXE_atrium"))
        .args(args)
        .arg("--data-dir")
        .arg(data)
        .env("ATRIUM_ENCRYPTION_KEY", hex_key(0x11))
        .env("CHAVE_NOVA", hex_key(0x22))
        .output()
        .expect("executa o atrium");
    assert!(
        output.status.success(),
        "{args:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn purge_apaga_por_inteiro_um_cofre_depois_da_rotacao_com_copia_bruta() {
    let temp = tempfile::tempdir().expect("tempdir");
    let paths = install_app(temp.path(), Path::new(env!("CARGO_BIN_EXE_atrium")));
    let data = &paths.data_dir;
    // Inteiro acima de 2^53-1: o estado vale, mas o backup padrão o recusa.
    let extra = json!({ "marcador": 9_007_199_254_740_992_u64 });
    write_storage_files(data, &|| EncryptionKey::from_bytes([0x11; 32]), &extra);
    // Escritório fora do registro, só com a fila.
    let queue = [
        "judicial",
        "queue",
        "enqueue",
        "--portal",
        "djen",
        "--workspace",
        "avulso",
    ];
    atrium(data, &queue);
    atrium(
        data,
        &["key", "rotate", "--new-key-env", "CHAVE_NOVA", "--json"],
    );

    let mut written = Vec::new();
    files(data, data, &mut written);
    assert_storage_files(&written);
    for workspace in WORKSPACES {
        let prefix = workspace_prefix(workspace);
        let raw = format!("{prefix}backups/pre-rotate-raw-{workspace}-");
        assert!(
            written.iter().any(|name| name.starts_with(&raw)),
            "faltou {raw}: {written:#?}"
        );
    }
    assert!(written.contains(&"workspaces/avulso/collector-queue.enc.json".to_string()));

    let unrecognized = unrecognized_data_files(data).expect("lê a pasta de dados");
    assert!(unrecognized.is_empty(), "{unrecognized:#?}");
    let report = uninstall(&paths.install_dir, true).expect("desinstala");
    assert!(report.data_purged, "{:?}", report.warnings);
    assert!(!data.exists());
}
