//! Pastas que nunca podem ser o aplicativo nem o cofre: raiz de disco, pasta do
//! usuário e tudo acima dela. Vale antes de instalar e antes de apagar.

use std::path::{Component, Path, PathBuf};

use crate::error::{InstallerError, Result};
use crate::platform::{normalized_path_text, same_path, OsFamily, TargetPlatform};

fn refuse(label: &str, dir: &Path, reason: &str) -> InstallerError {
    InstallerError::UnsafePath {
        path: dir.display().to_string(),
        reason: format!("{label} {reason}"),
    }
}

/// Recusa um diretório vazio, relativo, com `..`, na raiz ou que contenha a pasta do
/// usuário.
pub(crate) fn check_dir(platform: TargetPlatform, label: &str, dir: &Path) -> Result<()> {
    check_dir_with_homes(platform, label, dir, &user_homes())
}

fn check_dir_with_homes(
    platform: TargetPlatform,
    label: &str,
    dir: &Path,
    homes: &[PathBuf],
) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(refuse(label, dir, "não pode ser vazio"));
    }
    if !dir.is_absolute() {
        return Err(refuse(label, dir, "precisa ser um caminho completo"));
    }
    if dir.components().any(|part| part == Component::ParentDir) {
        return Err(refuse(label, dir, "não pode conter '..'"));
    }
    let is_root = identity(dir).is_some_and(|id| identity(&dir.join("..")) == Some(id));
    if dir.parent().is_none() || is_root {
        return Err(refuse(label, dir, "não pode ser a raiz do disco"));
    }
    if homes.iter().any(|home| contains(platform, dir, home)) {
        return Err(refuse(
            label,
            dir,
            "não pode ser a pasta do usuário nem uma pasta acima dela; escolha uma subpasta \
             própria",
        ));
    }
    Ok(())
}

/// Recusa cofre que é, contém ou seria apagado junto com o aplicativo.
pub(crate) fn check_pair(platform: TargetPlatform, install_dir: &Path, data: &Path) -> Result<()> {
    for name in ["releases", "updates"] {
        check_outside(platform, &install_dir.join(name), data)?;
    }
    if contains(platform, data, install_dir) {
        return Err(refuse(
            "o diretório de dados",
            data,
            "não pode ser nem conter a pasta do aplicativo",
        ));
    }
    Ok(())
}

/// Recusa cofre dentro de uma pasta que o instalador esvazia.
pub(crate) fn check_outside(platform: TargetPlatform, dir: &Path, data: &Path) -> Result<()> {
    if contains(platform, dir, data) {
        return Err(refuse(
            "o diretório de dados",
            data,
            "não pode ficar dentro de uma pasta que as atualizações apagam",
        ));
    }
    Ok(())
}

/// `outer` é `inner` ou uma pasta acima dele, pelo texto ou pela pasta real em disco
/// (links, nomes curtos do Windows e discos que ignoram caixa).
fn contains(platform: TargetPlatform, outer: &Path, inner: &Path) -> bool {
    contains_text(platform, outer, inner) || contains_on_disk(platform, outer, inner)
}

fn contains_text(platform: TargetPlatform, outer: &Path, inner: &Path) -> bool {
    let separator = if platform.os_family() == OsFamily::Windows {
        '\\'
    } else {
        '/'
    };
    let outer = normalized_path_text(platform, outer);
    let inner = normalized_path_text(platform, inner);
    inner
        .strip_prefix(outer.trim_end_matches(separator))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(separator))
}

fn contains_on_disk(platform: TargetPlatform, outer: &Path, inner: &Path) -> bool {
    let (Some((outer, outer_rest)), Some((inner, inner_rest))) =
        (split_existing(outer), split_existing(inner))
    else {
        return false;
    };
    let target = identity(outer);
    if !outer_rest.as_os_str().is_empty() {
        return target == identity(inner) && contains_text(platform, outer_rest, inner_rest);
    }
    // `..` sobe pela pasta real, mesmo quando o caminho passa por um link.
    let mut current = inner.to_path_buf();
    let mut last = None;
    loop {
        let id = identity(&current);
        if id == target {
            return true;
        }
        if id.is_none() || id == last {
            return false;
        }
        last = id;
        current.push("..");
    }
}

/// Divide na parte mais funda que existe e no resto.
fn split_existing(path: &Path) -> Option<(&Path, &Path)> {
    path.ancestors()
        .find(|ancestor| identity(ancestor).is_some())
        .and_then(|ancestor| Some((ancestor, path.strip_prefix(ancestor).ok()?)))
}

/// O que distingue uma pasta em disco, seguindo links.
#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// O índice do arquivo não está na biblioteca padrão estável. As datas em unidades de
/// 100 ns bastam para recusar uma pasta, mas não provam que duas são a mesma: ver
/// [`same_dir`].
#[cfg(windows)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::windows::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.creation_time(), meta.last_write_time()))
}

/// Mesmo diretório. No Unix também quando a grafia difere por link ou, em discos que
/// ignoram caixa (padrão do macOS), por maiúsculas. No Windows vale o texto normalizado,
/// porque uma cópia pode manter as datas da original.
pub(crate) fn same_dir(platform: TargetPlatform, left: &Path, right: &Path) -> bool {
    same_path(platform, left, right)
        || (cfg!(unix) && identity(left).is_some_and(|id| identity(right) == Some(id)))
}

fn user_homes() -> Vec<PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(std::env::home_dir())
        .filter(|home| home.is_absolute())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn raiz_e_ancestrais_da_pasta_do_usuario_sao_recusados() {
        let homes = [PathBuf::from("/nao-existe/ana")];
        let ok = |dir: &str| {
            check_dir_with_homes(TargetPlatform::LinuxX64, "teste", Path::new(dir), &homes).is_ok()
        };
        for bad in [
            "",
            ".",
            "dados",
            "/",
            "//",
            "/./",
            "/nao-existe",
            "/nao-existe/ana",
            "/nao-existe/ana/",
            "/nao-existe/ana/x/..",
        ] {
            assert!(!ok(bad), "aceitou {bad:?}");
        }
        for good in ["/nao-existe/ana/atrium", "/nao-existe/anabela", "/srv/x"] {
            assert!(ok(good), "recusou {good:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn raiz_e_ancestrais_da_pasta_do_usuario_sao_recusados() {
        let homes = [PathBuf::from(r"C:\Nao Existe\Ana")];
        let ok = |dir: &str| {
            check_dir_with_homes(TargetPlatform::WindowsX64, "teste", Path::new(dir), &homes)
                .is_ok()
        };
        for bad in [
            "",
            "C:",
            r"C:\",
            "c:/",
            r"\\?\C:\",
            r"\\servidor\pasta\",
            r"c:\nao existe",
            r"C:\NAO EXISTE\ana\",
        ] {
            assert!(!ok(bad), "aceitou {bad:?}");
        }
        assert!(ok(r"C:\Nao Existe\Ana\ATRIUM"));
    }

    #[test]
    fn cofre_nao_pode_conter_nem_ser_apagado_com_o_aplicativo() {
        let ok = |install: &str, data: &str| {
            check_pair(
                TargetPlatform::WindowsX64,
                Path::new(install),
                Path::new(data),
            )
            .is_ok()
        };
        assert!(!ok("/x/app", "/x/APP"));
        assert!(!ok("/x/app", "/x"));
        assert!(!ok("/x/app", "/x/app/Releases/dados"));
        assert!(!ok("/x/app", "/x/app/updates"));
        assert!(ok("/x/app", "/x/app/dados"));
        assert!(ok("/x/app", "/x/app2"));
    }

    #[cfg(unix)]
    #[test]
    fn link_para_a_pasta_do_usuario_ou_acima_dela_e_recusado() {
        let tmp = tempfile::TempDir::new().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(real.join("ana/app")).unwrap();
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let platform = TargetPlatform::LinuxX64;
        for (dir, home) in [
            (link.clone(), real.join("ana")),
            (link.join("ana"), real.join("ana")),
            (real.clone(), link.join("ana")),
        ] {
            assert!(check_dir_with_homes(platform, "teste", &dir, &[home]).is_err());
        }
        let home = [real.join("ana")];
        assert!(check_dir_with_homes(platform, "teste", &link.join("ana/novo"), &home).is_ok());
        // Mesmo sem existir ainda, a pasta esvaziada é reconhecida pelo outro nome.
        let app = real.join("ana/app");
        assert!(check_pair(platform, &app, &link.join("ana/app/updates/dados")).is_err());
        assert!(check_pair(platform, &app, &link.join("ana")).is_err());
        assert!(same_dir(platform, &app, &link.join("ana/app")));
    }
}
