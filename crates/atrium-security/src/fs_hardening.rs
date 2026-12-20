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

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenamePlatform {
    Unix,
    Windows,
    Other,
}

/// Verifica se um erro de `fs::rename` é transitório e merece nova tentativa
/// segundo a política explícita da plataforma.
fn is_retryable_rename_error_with_platform(error: &io::Error, platform: RenamePlatform) -> bool {
    if error.kind() == ErrorKind::PermissionDenied || error.kind() == ErrorKind::Interrupted {
        return true;
    }
    match platform {
        RenamePlatform::Windows => {
            // Win32: ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32),
            // ERROR_LOCK_VIOLATION (33), ERROR_ALREADY_EXISTS (183).
            error.kind() == ErrorKind::AlreadyExists
                || matches!(error.raw_os_error(), Some(5 | 32 | 33 | 183))
        }
        // POSIX: EPERM (1), EACCES (13), EBUSY (16).
        RenamePlatform::Unix => matches!(error.raw_os_error(), Some(1 | 13 | 16)),
        RenamePlatform::Other => false,
    }
}

/// Verifica se um erro de `fs::rename` é transitório e merece nova tentativa.
pub(crate) fn is_retryable_rename_error(error: &io::Error) -> bool {
    #[cfg(windows)]
    {
        is_retryable_rename_error_with_platform(error, RenamePlatform::Windows)
    }
    #[cfg(unix)]
    {
        is_retryable_rename_error_with_platform(error, RenamePlatform::Unix)
    }
    #[cfg(not(any(unix, windows)))]
    {
        is_retryable_rename_error_with_platform(error, RenamePlatform::Other)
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
fn unix_open_flags_for(os: &str, arch: &str) -> i32 {
    match os {
        "linux" | "android" => match arch {
            // libc 0.2.191: aarch64/arm/powerpc/powerpc64/m68k usam O_NOFOLLOW
            // 0x8000 e O_NONBLOCK 0x800.
            "aarch64" | "arm" | "powerpc" | "powerpc64" | "m68k" => 0x8000 | 0x800,
            // Linux mips/mips64: O_NOFOLLOW = 0x20000, O_NONBLOCK = 0x0080.
            "mips" | "mips64" => 0x20000 | 0x0080,
            // Linux sparc/sparc64: O_NOFOLLOW = 0x20000, O_NONBLOCK = 0x4000.
            "sparc" | "sparc64" => 0x20000 | 0x4000,
            // Demais Linux (x86_64/x86/riscv/s390x/loongarch64/csky): O_NOFOLLOW
            // = 0x20000, O_NONBLOCK = 0x800.
            _ => 0x20000 | 0x800,
        },
        // BSD/Darwin: O_NOFOLLOW = 0x0100, O_NONBLOCK = 0x0004.
        "macos" | "ios" | "freebsd" | "openbsd" | "netbsd" | "dragonfly" => 0x0100 | 0x0004,
        _ => 0,
    }
}

#[cfg(unix)]
fn unix_nofollow_nonblock_flags() -> i32 {
    unix_open_flags_for(std::env::consts::OS, std::env::consts::ARCH)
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

/// Garante que `clean` e qualquer ancestral existente são diretórios reais,
/// Valida todos os componentes de `clean` na ordem real de travessia sem
/// seguir links simbólicos e recusando `..` após segmento inexistente.
fn check_dir_chain_no_symlink(clean: &Path) -> io::Result<()> {
    let absolute_raw = if clean.is_absolute() {
        clean.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(current) => current.join(clean),
            Err(_) => clean.to_path_buf(),
        }
    };
    let is_abs = absolute_raw.is_absolute();
    let mut prefix = PathBuf::new();
    let mut missing_seen = false;
    for component in absolute_raw.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => {
                prefix.push(component.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if missing_seen {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "Caminho de diretório de segurança inválido (.. após segmento inexistente).",
                    ));
                }
                if !prefix.pop() && !is_abs {
                    prefix.push("..");
                    match fs::symlink_metadata(&prefix) {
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
                            missing_seen = true;
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            Component::Normal(part) => {
                prefix.push(part);
                if missing_seen {
                    continue;
                }
                match fs::symlink_metadata(&prefix) {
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
                        missing_seen = true;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

/// Garante que o diretório existe, não é symlink em nenhum componente e tem
/// permissão `0o700` no Unix.
pub(crate) fn ensure_private_dir_no_symlink(dir: &Path) -> io::Result<()> {
    let clean = strip_trailing_separators(dir);
    if clean.as_os_str().is_empty() || clean == Path::new(".") {
        return Ok(());
    }
    check_dir_chain_no_symlink(&clean)?;
    match fs::symlink_metadata(&clean) {
        Ok(_) => {}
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use tempfile::tempdir;

    #[test]
    fn b4_politica_de_retry_de_rename_distingue_windows_e_unix() {
        let windows_error = |code: i32| io::Error::from_raw_os_error(code);
        for code in [5, 32, 33, 183] {
            assert!(
                is_retryable_rename_error_with_platform(
                    &windows_error(code),
                    RenamePlatform::Windows
                ),
                "Windows deveria retentar código {code}"
            );
        }
        for code in [1, 13, 16] {
            assert!(
                is_retryable_rename_error_with_platform(&windows_error(code), RenamePlatform::Unix),
                "Unix deveria retentar código {code}"
            );
        }
        assert!(!is_retryable_rename_error_with_platform(
            &windows_error(32),
            RenamePlatform::Unix
        ));
        assert!(!is_retryable_rename_error_with_platform(
            &windows_error(183),
            RenamePlatform::Unix
        ));
        assert!(!is_retryable_rename_error_with_platform(
            &windows_error(16),
            RenamePlatform::Windows
        ));
        assert!(is_retryable_rename_error_with_platform(
            &io::Error::new(ErrorKind::PermissionDenied, "negado"),
            RenamePlatform::Unix
        ));
        assert!(is_retryable_rename_error_with_platform(
            &io::Error::new(ErrorKind::Interrupted, "interrompido"),
            RenamePlatform::Windows
        ));
        assert!(is_retryable_rename_error_with_platform(
            &io::Error::new(ErrorKind::AlreadyExists, "existe"),
            RenamePlatform::Windows
        ));
        assert!(!is_retryable_rename_error_with_platform(
            &io::Error::new(ErrorKind::AlreadyExists, "existe"),
            RenamePlatform::Unix
        ));
    }

    #[cfg(unix)]
    #[test]
    fn s5_constantes_de_open_flags_conferem_com_libc_0191() {
        let cases: [(&str, &str, i32); 19] = [
            ("linux", "x86_64", 0x20000 | 0x800),
            ("linux", "x86", 0x20000 | 0x800),
            ("linux", "riscv64", 0x20000 | 0x800),
            ("linux", "riscv32", 0x20000 | 0x800),
            ("linux", "s390x", 0x20000 | 0x800),
            ("linux", "loongarch64", 0x20000 | 0x800),
            ("linux", "aarch64", 0x8000 | 0x800),
            ("linux", "arm", 0x8000 | 0x800),
            ("linux", "powerpc", 0x8000 | 0x800),
            ("linux", "powerpc64", 0x8000 | 0x800),
            ("linux", "m68k", 0x8000 | 0x800),
            ("linux", "mips", 0x20000 | 0x0080),
            ("linux", "mips64", 0x20000 | 0x0080),
            ("linux", "sparc", 0x20000 | 0x4000),
            ("linux", "sparc64", 0x20000 | 0x4000),
            ("macos", "aarch64", 0x0100 | 0x0004),
            ("freebsd", "x86_64", 0x0100 | 0x0004),
            ("openbsd", "amd64", 0x0100 | 0x0004),
            ("windows", "x86_64", 0),
        ];
        for (os, arch, expected) in cases {
            assert_eq!(
                unix_open_flags_for(os, arch),
                expected,
                "flags divergentes para {os}/{arch}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_dir_rejeita_symlink_ancestral() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir_all(&real).unwrap();
        let alias = dir.path().join("alias");
        symlink(&real, &alias).unwrap();
        let nested = alias.join("sub");
        assert!(ensure_private_dir_no_symlink(&nested).is_err());
        assert!(!real.join("sub").exists());
        assert!(ensure_private_dir_no_symlink(&real.join("sub")).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn r3b1_ensure_private_dir_rejeita_symlink_parent_e_parent_apos_inexistente() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let other_deep = dir.path().join("other").join("deep");
        let base_real = dir.path().join("base").join("real_dir");
        fs::create_dir_all(&other_deep).unwrap();
        fs::create_dir_all(&base_real).unwrap();

        let alias2 = dir.path().join("alias2");
        symlink(&other_deep, &alias2).unwrap();

        let alias_parent_sub = alias2.join("..").join("base").join("sub");
        assert!(ensure_private_dir_no_symlink(&alias_parent_sub).is_err());
        assert!(!dir.path().join("other").join("base").join("sub").exists());

        let missing_parent = dir
            .path()
            .join("nao_existe")
            .join("..")
            .join("base")
            .join("sub");
        assert!(ensure_private_dir_no_symlink(&missing_parent).is_err());

        let legit = base_real.join("..").join("sub");
        assert!(ensure_private_dir_no_symlink(&legit).is_ok());
        assert!(dir.path().join("base").join("sub").is_dir());
    }
}
