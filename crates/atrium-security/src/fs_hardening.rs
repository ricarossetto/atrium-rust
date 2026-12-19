//! Utilitários internos de endurecimento de sistema de arquivos para
//! `atrium-security`: leitura limitada com `O_NOFOLLOW | O_NONBLOCK`,
//! criação de diretório privado (`0o700`) sem seguir symlinks e `rename`
//! resiliente para contenção transitória no Windows e Unix.

use crate::encoding::hex_lower;
use crate::error::{Result, SecurityError};
use crate::tokens::random_bytes;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

const RENAME_MAX_ATTEMPTS: usize = 8;

/// Remove separadores e componentes `.` finais para evitar bypass de `lstat`
/// em Unix (`lstat("link/")` e `lstat("link/.")` resolvem o symlink).
pub(crate) fn strip_trailing_separators(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    if normalized.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        normalized
    }
}

/// Verifica se um erro de `fs::rename` é transitório e merece nova tentativa.
pub(crate) fn is_retryable_rename_error(error: &io::Error) -> bool {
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

/// Renomeia com retentativas curtas para contenção transitória (antivírus,
/// indexadores e leitores concorrentes no Windows; EBUSY/EACCES no Unix).
pub(crate) fn rename_with_retry(from: &Path, to: &Path) -> io::Result<()> {
    let mut last_error = None;
    for attempt in 0..RENAME_MAX_ATTEMPTS {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(error)
                if is_retryable_rename_error(&error) && attempt + 1 < RENAME_MAX_ATTEMPTS =>
            {
                last_error = Some(error);
                std::thread::sleep(Duration::from_millis(5 * (attempt as u64 + 1)));
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("falha ao renomear arquivo temporário")))
}

#[cfg(unix)]
fn unix_nofollow_nonblock_flags() -> i32 {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "x86", target_arch = "riscv64")
    ))]
    const O_NOFOLLOW: i32 = 0x20000;
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    const O_NOFOLLOW: i32 = 0x10000;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "powerpc", target_arch = "powerpc64")
    ))]
    const O_NOFOLLOW: i32 = 0x10000;
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    const O_NOFOLLOW: i32 = 0x20000;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
        ))
    ))]
    const O_NOFOLLOW: i32 = 0x20000;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    const O_NOFOLLOW: i32 = 0x0100;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    const O_NOFOLLOW: i32 = 0;

    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
        )
    ))]
    const O_NONBLOCK: i32 = 0x0800;
    #[cfg(all(target_os = "linux", any(target_arch = "mips", target_arch = "mips64")))]
    const O_NONBLOCK: i32 = 0x0080;
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "mips",
            target_arch = "mips64",
        ))
    ))]
    const O_NONBLOCK: i32 = 0x0800;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    ))]
    const O_NONBLOCK: i32 = 0x0004;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
    )))]
    const O_NONBLOCK: i32 = 0;

    O_NOFOLLOW | O_NONBLOCK
}

/// Lê no máximo `max_bytes` de um arquivo regular sem seguir symlink e sem
/// bloquear em FIFO/dispositivo especial.
pub(crate) fn read_bytes_limited_no_symlink(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let clean = strip_trailing_separators(path);
    let meta = fs::symlink_metadata(&clean)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Recusado abrir link simbólico em arquivo de segurança.",
        ));
    }
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Caminho de segurança não é um arquivo regular.",
        ));
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(unix_nofollow_nonblock_flags());
    }
    let file = options.open(&clean)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "Descritor aberto não é um arquivo regular.",
        ));
    }
    let cap = (meta.len() as usize)
        .min(max_bytes.saturating_add(1))
        .min(64 * 1024);
    let mut buffer = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut buffer)?;
    if buffer.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "Arquivo excede o limite máximo de tamanho permitido.",
        ));
    }
    Ok(buffer)
}

/// Garante que o diretório existe, não é symlink e tem permissão `0o700` no Unix.
pub(crate) fn ensure_private_dir_no_symlink(dir: &Path) -> io::Result<()> {
    let clean = strip_trailing_separators(dir);
    if clean.as_os_str().is_empty() || clean == Path::new(".") {
        return Ok(());
    }
    match fs::symlink_metadata(&clean) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Diretório de segurança não pode ser link simbólico.",
                ));
            }
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "Caminho de diretório de segurança não é um diretório.",
                ));
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(&clean)?;
        }
        Err(error) => return Err(error),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::symlink_metadata(&clean)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Diretório de segurança não pode ser link simbólico.",
            ));
        }
        fs::set_permissions(&clean, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Grava `bytes` atomicamente em `path` com permissão `0o600` no Unix,
/// diretório pai `0o700` sem symlinks, recusa de alvo symlink e `rename` com retry.
pub(crate) fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let clean = strip_trailing_separators(path);
    match fs::symlink_metadata(&clean) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(SecurityError::SecurityIo(
                "Recusado sobrescrever link simbólico em arquivo de segurança.".into(),
            ));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(SecurityError::SecurityIo(
                "Destino de gravação de segurança não é um arquivo regular.".into(),
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(SecurityError::SecurityIo(error.to_string())),
    }

    if let Some(parent) = clean.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir_no_symlink(parent)
                .map_err(|error| SecurityError::SecurityIo(error.to_string()))?;
        }
    }
    let suffix = hex_lower(&random_bytes(6));
    let file_name = clean
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| SecurityError::SecurityIo("Caminho de arquivo inválido.".into()))?;
    let temporary = clean.with_file_name(format!("{file_name}.tmp-{suffix}"));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| -> io::Result<()> {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        rename_with_retry(&temporary, &clean)
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(&temporary);
        return Err(SecurityError::SecurityIo(error.to_string()));
    }
    #[cfg(unix)]
    if let Some(parent) = clean.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(directory) = OpenOptions::new().read(true).open(parent) {
                let _ = directory.sync_all();
            }
        }
    }
    Ok(())
}
