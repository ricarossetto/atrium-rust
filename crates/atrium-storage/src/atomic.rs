//! Escrita atômica e permissões privadas (Unix: arquivos 0600, diretórios 0700).
//!
//! O padrão do Senda é arquivo temporário no mesmo diretório + `fsync` +
//! renomeação atômica. No Windows, renomeações sobre destinos momentaneamente
//! abertos por antivírus/indexador podem falhar com `EPERM`/`EBUSY`/`EACCES`;
//! reproduzimos as tentativas curtas de `lib/atomic-rename.mjs`
//! (25/50/100/200/400 ms). Temporários são sempre removidos em caso de erro.

use crate::error::{Result, StorageError};
use atrium_security::{lexical_absolute_path, random_bytes};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

fn shared_path_locks_registry() -> &'static Mutex<HashMap<PathBuf, Weak<Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Retorna um mutex compartilhado entre todas as instâncias no mesmo processo
/// que operem sobre o mesmo caminho absoluto lexical (com poda de `Weak` mortos).
pub(crate) fn shared_path_lock(path: &Path) -> Result<Arc<Mutex<()>>> {
    let key = lexical_absolute_path(path);
    let mut registry = shared_path_locks_registry()
        .lock()
        .map_err(|_| StorageError::LockPoisoned)?;
    if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    registry.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(Mutex::new(()));
    registry.insert(key, Arc::downgrade(&lock));
    Ok(lock)
}

/// Executa `operation` segurando a trava compartilhada por caminho absoluto lexical.
pub(crate) fn with_shared_path_lock<T>(
    path: &Path,
    operation: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let lock = shared_path_lock(path)?;
    let _guard = lock.lock().map_err(|_| StorageError::LockPoisoned)?;
    operation()
}

/// `true` para nomes reservados de dispositivos do Windows (sem extensão),
/// comparando em ASCII minúsculo.
pub(crate) fn is_windows_reserved_name(name: &str) -> bool {
    matches!(
        name,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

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
        // Win32: ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32),
        // ERROR_LOCK_VIOLATION (33), ERROR_ALREADY_EXISTS (183).
        matches!(error.raw_os_error(), Some(5 | 32 | 33 | 183))
    }
    #[cfg(unix)]
    {
        // POSIX: EPERM (1), EACCES (13), EBUSY (16).
        matches!(error.raw_os_error(), Some(1 | 13 | 16))
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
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

#[cfg(unix)]
fn unix_open_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    {
        // Linux (exceto aarch64/powerpc/mips/sparc): O_NOFOLLOW = 0x20000, O_NONBLOCK = 0x800.
        0x20000 | 0x800
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        // Linux aarch64/ppc: O_NOFOLLOW = 0x10000, O_NONBLOCK = 0x800.
        0x10000 | 0x800
    }
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    {
        // Linux mips: O_NOFOLLOW = 0x20000, O_NONBLOCK = 0x0080.
        0x20000 | 0x0080
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        // Linux sparc: O_NOFOLLOW = 0x8000, O_NONBLOCK = 0x4000.
        0x8000 | 0x4000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        // BSD/Darwin: O_NOFOLLOW = 0x0100, O_NONBLOCK = 0x0004.
        0x0100 | 0x0004
    }
    #[cfg(not(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "x86",
                target_arch = "arm",
                target_arch = "riscv32",
                target_arch = "riscv64",
                target_arch = "s390x",
                target_arch = "loongarch64",
                target_arch = "aarch64",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "mips",
                target_arch = "mips64",
                target_arch = "sparc",
                target_arch = "sparc64"
            )
        ),
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_eloop_error(error: &std::io::Error) -> bool {
    #[cfg(target_os = "linux")]
    {
        error.raw_os_error() == Some(40)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        error.raw_os_error() == Some(62)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = error;
        false
    }
}

fn open_regular_read_no_symlink(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_open_nofollow_nonblock_flags();
        if flags != 0 {
            options.custom_flags(flags);
        }
    }
    options.open(path)
}

/// Remove separadores e `.` finais para evitar bypass de `lstat` em Unix
/// (`lstat("link/")` ou `lstat("link/.")` resolvem o link simbólico).
fn normalize_path_for_lstat(path: &Path) -> std::path::PathBuf {
    let mut normalized = std::path::PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        std::path::PathBuf::from(".")
    } else {
        normalized
    }
}

/// Garante que, se `path` existir, ele é um diretório real (não link simbólico).
/// Normaliza barras finais (`/` e `/.`) antes de `symlink_metadata` para evitar
/// bypass de `lstat` em Unix. Propaga erros de E/S diferentes de `NotFound`.
pub fn check_dir_not_symlink_if_exists(path: &Path, message: &str) -> Result<()> {
    let clean = normalize_path_for_lstat(path);
    match fs::symlink_metadata(&clean) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            Err(StorageError::InvalidWorkspacePath(message.to_string()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(StorageError::io("inspecionar diretório", error)),
    }
}

/// Garante que, se `path` existir, ele é um arquivo regular (não link simbólico
/// nem diretório/FIFO/device). Retorna `Ok(true)` se existe, `Ok(false)` se ausente.
pub fn check_file_not_symlink_if_exists(path: &Path) -> Result<bool> {
    let clean = normalize_path_for_lstat(path);
    match fs::symlink_metadata(&clean) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(StorageError::InvalidWorkspacePath(
                "Link simbólico recusado por segurança.".to_string(),
            ))
        }
        Ok(metadata) if !metadata.is_file() => Err(StorageError::InvalidWorkspacePath(
            "Caminho esperado deve ser arquivo regular.".to_string(),
        )),
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(StorageError::io("inspecionar arquivo", error)),
    }
}

/// Lê os bytes de um arquivo regular limitado a `max_bytes`, recusando
/// symlinks (`O_NOFOLLOW` + `O_NONBLOCK` em Unix), validando `(dev, ino)`
/// contra TOCTOU e evitando crescimento concorrente durante a leitura.
pub fn read_bytes_limited_no_symlink(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    use std::io::Read as _;

    let clean = normalize_path_for_lstat(path);
    let metadata = match fs::symlink_metadata(&clean) {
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
    let file = match open_regular_read_no_symlink(&clean) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(error) if is_eloop_error(&error) => {
            return Err(StorageError::InvalidWorkspacePath(
                "Link simbólico recusado por segurança.".to_string(),
            ));
        }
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_metadata.dev() != metadata.dev() || open_metadata.ino() != metadata.ino() {
            return Err(StorageError::InvalidWorkspacePath(
                "Arquivo alterado concorrentemente durante a abertura.".to_string(),
            ));
        }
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
/// caso o caminho final já exista como link simbólico (inclusive com `/` ou
/// `/.` final).
pub fn ensure_private_dir_no_symlink(path: &Path) -> Result<()> {
    let clean = normalize_path_for_lstat(path);
    match fs::symlink_metadata(&clean) {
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
    ensure_private_dir(&clean)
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

/// Escreve bytes de forma atômica: temporário 0600 (`fchmod` no descritor) no
/// mesmo diretório, `sync_all`, rename com tentativas curtas e `fsync` do
/// diretório (Unix, best-effort). Recusa substituir link simbólico ou objeto
/// não regular no destino. Em qualquer falha o temporário é removido.
pub fn atomic_write_bytes(target: &Path, bytes: &[u8]) -> Result<()> {
    let Some(parent) = target.parent() else {
        return Err(StorageError::InvalidState(format!(
            "Caminho sem diretório pai para gravação atômica: {}",
            target.display()
        )));
    };
    ensure_private_dir_no_symlink(parent)?;
    let _ = check_file_not_symlink_if_exists(target)?;
    let tmp = temp_path_for(target);
    let result = (|| -> std::io::Result<()> {
        let mut file = create_private_temp(&tmp)?;
        file.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.sync_all()?;
        drop(file);
        rename_with_retry(&tmp, target)?;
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

/// Lê um arquivo de texto UTF-8 regular limitado a `max_bytes`, recusando
/// symlinks/FIFOs (`O_NOFOLLOW | O_NONBLOCK`) e crescimento concorrente.
pub fn read_to_string_limited(path: &Path, max_bytes: usize) -> Result<Option<String>> {
    let Some(bytes) = read_bytes_limited_no_symlink(path, max_bytes)? else {
        return Ok(None);
    };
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

    #[test]
    fn leitura_e_escrita_recusam_symlinks_e_diretorio() {
        let dir = tempdir().expect("tempdir");
        let outside = tempdir().expect("outside");
        let secret = outside.path().join("externo.bin");
        fs::write(&secret, b"segredo-externo").expect("write");

        // Diretório no caminho do arquivo é recusado.
        let sub = dir.path().join("subdir");
        fs::create_dir(&sub).expect("mkdir");
        assert!(matches!(
            read_bytes_limited_no_symlink(&sub, 1024),
            Err(StorageError::InvalidWorkspacePath(_))
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let link = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&secret, &link).expect("symlink");
            assert!(matches!(
                read_bytes_limited_no_symlink(&link, 1024),
                Err(StorageError::InvalidWorkspacePath(_))
            ));
            // Escrita atômica também recusa substituir symlink.
            assert!(matches!(
                atomic_write_bytes(&link, b"novo"),
                Err(StorageError::InvalidWorkspacePath(_))
            ));
            // Arquivo externo não foi modificado.
            assert_eq!(fs::read(&secret).expect("read"), b"segredo-externo");

            // Arquivo regular dentro do limite é lido normalmente.
            let regular = dir.path().join("ok.bin");
            atomic_write_bytes(&regular, b"conteudo-ok").expect("write");
            let mode = fs::metadata(&regular).expect("stat").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
            assert_eq!(
                read_bytes_limited_no_symlink(&regular, 64)
                    .expect("read ok")
                    .as_deref(),
                Some(&b"conteudo-ok"[..])
            );

            // Symlink quebrado também é recusado com InvalidWorkspacePath.
            let dangling = dir.path().join("dangling.bin");
            std::os::unix::fs::symlink(outside.path().join("inexistente"), &dangling)
                .expect("dangling");
            assert!(matches!(
                read_bytes_limited_no_symlink(&dangling, 64),
                Err(StorageError::InvalidWorkspacePath(_))
            ));
        }
    }
}
