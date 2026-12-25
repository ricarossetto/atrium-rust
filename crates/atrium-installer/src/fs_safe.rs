//! Utilitários defensivos de sistema de arquivos: anti-symlink, escrita atômica,
//! permissões restritas (`0700`/`0600`/`0755`) e timestamp ISO-8601 UTC.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{InstallerError, Result};

/// Verifica que nenhum componente de `path` é travessia `..` (`Component::ParentDir`)
/// e que nenhum prefixo existente de `path` (inclusive o próprio `path`) é um link simbólico.
/// No Windows, `is_symlink` da biblioteca padrão também é verdadeiro para junctions
/// (qualquer reparse tag com o bit *name surrogate*).
pub fn reject_symlinks_in_path(path: &Path) -> Result<()> {
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(InstallerError::UnsafePath {
                path: path.display().to_string(),
                reason: "travessia de diretório '..' não é permitida".to_string(),
            });
        }
    }

    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component.as_os_str());
        if matches!(
            component,
            Component::RootDir | Component::Prefix(_) | Component::CurDir
        ) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(InstallerError::UnsafePath {
                        path: current.display().to_string(),
                        reason: "link simbólico não é permitido no caminho de destino".to_string(),
                    });
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                break;
            }
            Err(err) => return Err(InstallerError::io(&current, err)),
        }
    }
    Ok(())
}

/// Garante que um diretório exista sem atravessar symlinks e aplica modo Unix opcional.
/// Em Unix, cria diretórios privados atomicamente com `DirBuilderExt::mode` para eliminar
/// janelas transitórias de permissão.
pub fn ensure_dir_no_symlink(dir: &Path, unix_mode: Option<u32>) -> Result<()> {
    reject_symlinks_in_path(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        if let Some(mode) = unix_mode {
            builder.mode(mode);
        }
        builder
            .create(dir)
            .map_err(|e| InstallerError::io(dir, e))?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|e| InstallerError::io(dir, e))?;
    }
    let meta = fs::symlink_metadata(dir).map_err(|e| InstallerError::io(dir, e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(InstallerError::UnsafePath {
            path: dir.display().to_string(),
            reason: "destino esperado como diretório é symlink ou arquivo".to_string(),
        });
    }
    if let Some(mode) = unix_mode {
        set_unix_permissions(dir, mode)?;
    }
    Ok(())
}

/// Aplica permissões Unix (`0o700`, `0o600`, `0o755`, etc.). Em Windows é no-op.
#[cfg(unix)]
pub fn set_unix_permissions(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let perms = fs::Permissions::from_mode(mode);
    fs::set_permissions(path, perms).map_err(|e| InstallerError::io(path, e))
}

/// Aplica permissões Unix (no-op em plataformas não-Unix).
#[cfg(not(unix))]
pub fn set_unix_permissions(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

/// Escreve `bytes` atomicamente em `dest` via arquivo temporário no mesmo diretório + rename.
/// Rejeita symlinks no diretório pai e no destino.
pub fn write_file_atomic(dest: &Path, bytes: &[u8], unix_mode: Option<u32>) -> Result<()> {
    let parent = dest.parent().ok_or_else(|| InstallerError::UnsafePath {
        path: dest.display().to_string(),
        reason: "arquivo sem diretório pai".to_string(),
    })?;
    ensure_dir_no_symlink(parent, None)?;
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_symlink() {
            return Err(InstallerError::UnsafePath {
                path: dest.display().to_string(),
                reason: "destino é um link simbólico".to_string(),
            });
        }
    }

    let suffix = random_hex(8)?;
    let file_name = dest.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.tmp-{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(unix_mode.unwrap_or(0o644));
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| InstallerError::io(&tmp_path, e))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::io(&tmp_path, err));
    }
    drop(file);

    if let Some(mode) = unix_mode {
        if let Err(err) = set_unix_permissions(&tmp_path, mode) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
    }

    // Também no Windows o rename substitui o destino. Apagá-lo antes, como a beta.2
    // fazia, perderia o arquivo em uma queda entre os dois passos.
    crate::recovery::step();
    if let Err(err) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(InstallerError::io(dest, err));
    }
    crate::recovery::step();
    Ok(())
}

/// Valida um caminho relativo seguro (sem `..`, sem raiz, sem prefixo de drive Windows, sem `\`).
pub fn validate_safe_rel_path(raw: &str) -> Result<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(InstallerError::UnsafePath {
            path: raw.to_string(),
            reason: "caminho relativo vazio".to_string(),
        });
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(InstallerError::UnsafePath {
            path: raw.to_string(),
            reason: "separador inválido ou caractere nulo".to_string(),
        });
    }
    if trimmed.starts_with('/') || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':') {
        return Err(InstallerError::UnsafePath {
            path: raw.to_string(),
            reason: "caminho absoluto ou com prefixo de drive não permitido".to_string(),
        });
    }

    let mut clean = PathBuf::new();
    for part in trimmed.split('/') {
        if part.is_empty() || part == "." {
            return Err(InstallerError::UnsafePath {
                path: raw.to_string(),
                reason: "segmento vazio ou '.' não permitido".to_string(),
            });
        }
        if part == ".." {
            return Err(InstallerError::UnsafePath {
                path: raw.to_string(),
                reason: "travessia de diretório '..' bloqueada".to_string(),
            });
        }
        clean.push(part);
    }

    if clean.as_os_str().is_empty() {
        return Err(InstallerError::UnsafePath {
            path: raw.to_string(),
            reason: "caminho relativo resultante vazio".to_string(),
        });
    }
    Ok(clean)
}

/// Gera `num_bytes` aleatórios via CSPRNG do SO (`getrandom`) codificados em hex minúsculo.
pub fn random_hex(num_bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::fill(&mut buf)
        .map_err(|_| InstallerError::Crypto("falha ao obter entropia do CSPRNG".to_string()))?;
    Ok(hex::encode(buf))
}

/// Retorna timestamp UTC atual no formato ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) sem dependências extras.
pub fn utc_now_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_seconds_iso8601(secs)
}

/// Converte segundos desde `1970-01-01T00:00:00Z` em `YYYY-MM-DDTHH:MM:SSZ`.
pub(crate) fn format_unix_seconds_iso8601(secs: u64) -> String {
    crate::timestamp::format_iso8601_utc(i64::try_from(secs).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_known_date_format_correctly() {
        assert_eq!(format_unix_seconds_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_seconds_iso8601(1_700_000_000),
            "2023-11-14T22:13:20Z"
        );
    }

    #[test]
    fn validate_safe_rel_path_rejects_traversal_and_absolute() {
        assert!(validate_safe_rel_path("bin/atrium").is_ok());
        assert!(validate_safe_rel_path("../evil").is_err());
        assert!(validate_safe_rel_path("a/../../evil").is_err());
        assert!(validate_safe_rel_path("/etc/passwd").is_err());
        assert!(validate_safe_rel_path("C:foo").is_err());
        assert!(validate_safe_rel_path("bin\\atrium.exe").is_err());
    }

    /// Junction de verdade, criada sem privilégio de administrador.
    #[cfg(windows)]
    #[test]
    fn junction_e_recusada_e_nunca_seguida_ao_apagar() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("alvo");
        let link = tmp.path().join("link");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("importante.txt"), "x").unwrap();
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .status()
            .unwrap();
        assert!(status.success());
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(reject_symlinks_in_path(&link).is_err());
        assert!(reject_symlinks_in_path(&link.join("dentro")).is_err());
        assert!(write_file_atomic(&link.join("novo.txt"), b"x", None).is_err());
        fs::remove_dir_all(&link).unwrap();
        assert!(target.join("importante.txt").exists());
    }
}
