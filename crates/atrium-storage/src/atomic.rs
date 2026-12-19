//! Escrita atômica e permissões privadas (Unix: arquivos 0600, diretórios 0700).
//!
//! O padrão do Senda é arquivo temporário no mesmo diretório + `fsync` +
//! renomeação atômica. No Windows, renomeações sobre destinos momentaneamente
//! abertos por antivírus/indexador podem falhar com `EPERM`/`EBUSY`/`EACCES`;
//! reproduzimos as tentativas curtas de `lib/atomic-rename.mjs`
//! (25/50/100/200/400 ms). Temporários são sempre removidos em caso de erro.

use crate::error::{Result, StorageError};
use atrium_security::random_bytes;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;
use std::time::Duration;

/// Atrasos entre tentativas de renomeação (mesmos valores de `atomic-rename.mjs`).
pub const RENAME_RETRY_DELAYS_MS: [u64; 5] = [25, 50, 100, 200, 400];

/// Cria/garante um diretório com permissão privada (0700 no Unix).
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).map_err(|error| StorageError::io("criar diretório", error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|error| StorageError::io("ajustar permissão do diretório", error))?;
    }
    Ok(())
}

fn temp_suffix() -> String {
    let bytes = random_bytes(6);
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut text, "{byte:02x}");
    }
    text
}

fn temp_path_for(target: &Path) -> std::path::PathBuf {
    let file_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "atrium.json".to_string());
    target.with_file_name(format!("{file_name}.tmp-{}", temp_suffix()))
}

fn is_retryable_rename_error(error: &std::io::Error) -> bool {
    if error.kind() == ErrorKind::PermissionDenied || error.kind() == ErrorKind::Interrupted {
        return true;
    }
    #[cfg(windows)]
    {
        if error.kind() == ErrorKind::AlreadyExists {
            return true;
        }
    }
    matches!(error.raw_os_error(), Some(1 | 13 | 16))
}

fn rename_with_retry(source: &Path, target: &Path) -> std::io::Result<()> {
    let mut attempt = 0usize;
    loop {
        match fs::rename(source, target) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if !is_retryable_rename_error(&error) || attempt >= RENAME_RETRY_DELAYS_MS.len() {
                    return Err(error);
                }
                let delay = RENAME_RETRY_DELAYS_MS.get(attempt).copied().unwrap_or(400);
                std::thread::sleep(Duration::from_millis(delay));
                attempt += 1;
            }
        }
    }
}

fn create_private_temp(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn fsync_parent_best_effort(target: &Path) {
    #[cfg(unix)]
    if let Some(parent) = target.parent() {
        if let Ok(directory) = File::open(parent) {
            let _ = directory.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = target;
}

/// Lê os bytes de um arquivo regular limitado a `max_bytes`, recusando
/// symlinks e evitando crescimento por TOCTOU durante a leitura.
pub fn read_bytes_limited_no_symlink(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    use std::io::Read as _;

    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StorageError::io("inspecionar arquivo", error)),
    };
    if metadata.file_type().is_symlink() {
        return Err(StorageError::InvalidWorkspacePath(
            "Link simbólico recusado por segurança.".to_string(),
        ));
    }
    if !metadata.is_file() {
        return Err(StorageError::InvalidWorkspacePath(
            "Caminho esperado deve ser arquivo regular.".to_string(),
        ));
    }
    if metadata.len() > max_bytes as u64 {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_bytes,
        });
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StorageError::io("abrir arquivo", error)),
    };
    let open_metadata = file
        .metadata()
        .map_err(|error| StorageError::io("inspecionar descritor de arquivo", error))?;
    if !open_metadata.is_file() {
        return Err(StorageError::InvalidWorkspacePath(
            "Caminho esperado deve ser arquivo regular.".to_string(),
        ));
    }
    if open_metadata.len() > max_bytes as u64 {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_bytes,
        });
    }
    let limit_u64 = max_bytes as u64;
    let initial_cap = usize::try_from(open_metadata.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(initial_cap.min(max_bytes).min(64 * 1024));
    file.take(limit_u64.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| StorageError::io("ler arquivo", error))?;
    if bytes.len() > max_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_bytes,
        });
    }
    Ok(Some(bytes))
}

/// Cria/garante um diretório com permissão privada (0700 no Unix), recusando
/// caso o caminho final já exista como link simbólico.
pub fn ensure_private_dir_no_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err(StorageError::InvalidWorkspacePath(
                "Diretório simbólico recusado por segurança.".to_string(),
            ));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Err(StorageError::InvalidWorkspacePath(
                "Caminho esperado deve ser diretório.".to_string(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(StorageError::io("inspecionar diretório", error)),
    }
    ensure_private_dir(path)
}

/// Remove um arquivo regular recusando links simbólicos. Retorna `true` se
/// existia e foi removido.
pub fn remove_file_no_symlink(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(StorageError::InvalidWorkspacePath(
                "Link simbólico recusado por segurança.".to_string(),
            ))
        }
        Ok(metadata) if !metadata.is_file() => Err(StorageError::InvalidWorkspacePath(
            "Caminho esperado deve ser arquivo regular.".to_string(),
        )),
        Ok(_) => match fs::remove_file(path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(StorageError::io("remover arquivo", error)),
        },
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StorageError::io("inspecionar arquivo", error)),
    }
}

/// Escreve bytes de forma atômica: temporário 0600 no mesmo diretório,
/// `sync_all`, rename com tentativas curtas e `fsync` do diretório (Unix,
/// best-effort). Em qualquer falha o temporário é removido.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    let Some(parent) = target.parent() else {
        return Err(StorageError::InvalidState(format!(
            "Caminho sem diretório pai para gravação atômica: {}",
            target.display()
        )));
    };
    ensure_private_dir(parent)?;
    let tmp = temp_path_for(target);
    let result = (|| -> std::io::Result<()> {
        let mut file = create_private_temp(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        rename_with_retry(&tmp, target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
        }
        fsync_parent_best_effort(target);
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&tmp);
        return Err(StorageError::io("gravar arquivo atomicamente", error));
    }
    Ok(())
}

/// Serializa um valor JSON com formatação indentada (2 espaços, como o
/// `JSON.stringify(valor, null, 2)` do Senda) e grava atomicamente.
pub fn atomic_write_json_pretty(target: &Path, value: &serde_json::Value) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| {
        StorageError::InvalidState(format!("Falha ao serializar JSON: {error}"))
    })?;
    atomic_write_bytes(target, &bytes)
}

/// Lê um arquivo de texto UTF-8 limitado a `max_bytes` (limite de transporte).
pub fn read_to_string_limited(path: &Path, max_bytes: usize) -> Result<Option<String>> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StorageError::io("inspecionar arquivo", error)),
    };
    if metadata.len() > max_bytes as u64 {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_bytes,
        });
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(StorageError::io("ler arquivo", error)),
    };
    if bytes.len() > max_bytes {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: max_bytes,
        });
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| StorageError::corrupted("Arquivo não está em UTF-8 válido."))
}

/// Lista nomes de arquivos regulares terminados em `suffix`, ordenados.
pub fn list_files_with_suffix(dir: &Path, suffix: &str) -> Result<Vec<(String, u64)>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(StorageError::io("listar diretório", error)),
    };
    let mut files = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return Err(StorageError::io("listar diretório", error)),
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.ends_with(suffix) || name.contains(".tmp-") {
            continue;
        }
        let metadata = match fs::metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(StorageError::io("inspecionar arquivo", error)),
        };
        if metadata.is_file() {
            files.push((name, metadata.len()));
        }
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn grava_atomicamente_com_0600_e_sem_temporarios() {
        let directory = tempdir().expect("tempdir");
        let target = directory.path().join("sub").join("dados.json");
        atomic_write_json_pretty(&target, &json!({"schemaVersion": 12})).expect("gravar");
        let text = fs::read_to_string(&target).expect("ler");
        assert!(text.contains("\"schemaVersion\": 12"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(directory.path().join("sub"))
                .expect("stat")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = fs::metadata(&target).expect("stat").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        let names: Vec<String> = fs::read_dir(directory.path().join("sub"))
            .expect("listar")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["dados.json".to_string()]);
    }

    #[test]
    fn sobrescreve_sem_deixar_parcial() {
        let directory = tempdir().expect("tempdir");
        let target = directory.path().join("app-state.json");
        atomic_write_bytes(&target, b"primeiro").expect("primeira");
        atomic_write_bytes(&target, b"segundo").expect("segunda");
        assert_eq!(fs::read_to_string(&target).expect("ler"), "segundo");
    }

    #[test]
    fn limite_de_leitura() {
        let directory = tempdir().expect("tempdir");
        let target = directory.path().join("grande.bin");
        fs::write(&target, vec![b'a'; 64]).expect("escrever");
        assert!(matches!(
            read_to_string_limited(&target, 32),
            Err(StorageError::PayloadTooLarge { limit_bytes: 32 })
        ));
        assert!(read_to_string_limited(&target, 64)
            .expect("dentro")
            .is_some());
        assert!(
            read_to_string_limited(&directory.path().join("ausente"), 64)
                .expect("ausente")
                .is_none()
        );
    }
}
