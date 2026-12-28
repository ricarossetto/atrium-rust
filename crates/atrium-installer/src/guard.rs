//! Verificação única de pasta segura e de posse. Toda operação que grava começa aqui: a
//! trava e a recuperação só aceitam uma pasta que passou por uma destas funções.
//!
//! Raiz de disco, pasta de usuário e tudo acima dela nunca podem ser o aplicativo nem o
//! cofre.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::error::{InstallerError, Result};
use crate::install::{check_anchor, release_dir_for, InstallState, CURRENT_VERSION_FILE};
use crate::platform::{normalized_path_text, same_path, OsFamily, PlatformPaths, TargetPlatform};
use crate::recovery::is_release_dir;
use crate::vault_files::{self, DataDir};

const APP_LABEL: &str = "o diretório do aplicativo";
const DATA_LABEL: &str = "o diretório de dados";

/// Pasta de aplicativo em que o instalador pode gravar. Só este módulo cria um valor.
pub(crate) struct Checked {
    install_dir: PathBuf,
}

impl Checked {
    pub fn dir(&self) -> &Path {
        &self.install_dir
    }
}

/// Instalação existente que será alterada: o estado é da pasta em que foi achado, e nem o
/// aplicativo nem o cofre estão em uma pasta perigosa. Uma beta antiga pode estar; ela
/// continua abrindo, mas não é tocada.
pub(crate) fn check_installation(state: &InstallState, found: &Path) -> Result<Checked> {
    check_anchor(state, found)?;
    check_dir(state.platform, APP_LABEL, &state.install_dir)
        .and_then(|()| {
            // Um caminho relativo que não se confirmou não diz onde o cofre está; quem
            // depende dele recusa.
            if state.data_dir.is_absolute() {
                check_dir(state.platform, DATA_LABEL, &state.data_dir)?;
                check_pair(state.platform, &state.install_dir, &state.data_dir)?;
            }
            Ok(())
        })
        .map_err(|error| InstallerError::ProtectedInstallation {
            reason: error.to_string(),
        })?;
    Ok(Checked {
        install_dir: state.install_dir.clone(),
    })
}

/// Cofre de uma instalação existente que será reinstalada: sem ele, seria criado outro,
/// vazio, no lugar.
pub(crate) fn check_vault(data_dir: &Path) -> Result<()> {
    if vault_files::is_vault(data_dir) {
        return Ok(());
    }
    Err(InstallerError::InvalidState(format!(
        "a instalação usa os dados de '{}', mas o atrium.env com a chave do cofre não está lá. \
         Devolva a pasta de dados ao lugar e tente de novo; para começar do zero, desinstale \
         antes. Nenhum cofre novo foi criado",
        data_dir.display()
    )))
}

/// Instalação nova: pasta de dados livre ou cofre comprovado, e nada na pasta do
/// aplicativo que o instalador fosse sobrescrever.
pub(crate) fn check_new(platform: TargetPlatform, paths: &PlatformPaths) -> Result<Checked> {
    check_dir(platform, APP_LABEL, &paths.install_dir)?;
    check_dir(platform, DATA_LABEL, &paths.data_dir)?;
    check_pair(platform, &paths.install_dir, &paths.data_dir)?;
    check_data_content(&paths.data_dir)?;
    check_app_content(&paths.install_dir)?;
    Ok(Checked {
        install_dir: paths.install_dir.clone(),
    })
}

/// Pasta com conteúdo que não é comprovadamente um cofre do ATRIUM é recusada.
pub(crate) fn check_data_content(data_dir: &Path) -> Result<DataDir> {
    let found = vault_files::inspect(data_dir)?;
    if found == DataDir::Foreign {
        return Err(refuse(
            DATA_LABEL,
            data_dir,
            &format!(
                "já tem arquivos e não foi reconhecido como cofre do ATRIUM, que tem um \
                 atrium.env com a chave; escolha uma subpasta vazia, por exemplo '{}'",
                data_dir.join("atrium-dados").display()
            ),
        ));
    }
    Ok(found)
}

fn check_app_content(install_dir: &Path) -> Result<()> {
    let is_link = |path: &Path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink());
    let taken = |name: &str| {
        refuse(
            APP_LABEL,
            install_dir,
            &format!("já tem um item '{name}' que não é do ATRIUM; escolha uma subpasta vazia"),
        )
    };
    let pointer = install_dir.join(CURRENT_VERSION_FILE);
    if fs::symlink_metadata(&pointer).is_ok() {
        // Uma instalação nova interrompida grava o ponteiro depois da versão.
        let ours = fs::read_to_string(&pointer).is_ok_and(|text| {
            !is_link(&pointer) && is_release_dir(&release_dir_for(install_dir, text.trim()))
        });
        if !ours {
            return Err(taken(CURRENT_VERSION_FILE));
        }
    }
    if fs::symlink_metadata(install_dir.join("current")).is_ok() && !is_current_link(install_dir) {
        return Err(taken("current"));
    }
    let releases = install_dir.join("releases");
    for entry in fs::read_dir(&releases).into_iter().flatten().flatten() {
        if is_release_dir(&entry.path()) && !entry.path().join("bin").is_dir() {
            return Err(taken("releases"));
        }
    }
    Ok(())
}

/// `current` é o link que o instalador cria para `releases/<versão>`.
pub(crate) fn is_current_link(install_dir: &Path) -> bool {
    fs::read_link(install_dir.join("current")).is_ok_and(|target| {
        target.parent() == Some(Path::new("releases"))
            && target
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| semver::Version::parse(name).is_ok())
    })
}

/// Desinstalação. Sem `purge_data` o cofre não é tocado, e basta que ele não esteja em uma
/// pasta que sai junto com o aplicativo.
pub(crate) fn check_uninstall(
    state: &InstallState,
    found: &Path,
    purge_data: bool,
) -> Result<Checked> {
    check_anchor(state, found)?;
    check_dir(state.platform, APP_LABEL, &state.install_dir)?;
    if state.data_dir.is_absolute() {
        for name in ["releases", "updates"] {
            check_outside(
                state.platform,
                &state.install_dir.join(name),
                &state.data_dir,
            )?;
        }
    }
    if purge_data {
        check_dir(state.platform, DATA_LABEL, &state.data_dir)?;
        check_pair(state.platform, &state.install_dir, &state.data_dir)?;
    }
    Ok(Checked {
        install_dir: state.install_dir.clone(),
    })
}

fn refuse(label: &str, dir: &Path, reason: &str) -> InstallerError {
    InstallerError::UnsafePath {
        path: dir.display().to_string(),
        reason: format!("{label} {reason}"),
    }
}

/// Recusa um diretório vazio, relativo, com `..`, na raiz ou que contenha a pasta do
/// usuário.
fn check_dir(platform: TargetPlatform, label: &str, dir: &Path) -> Result<()> {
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
    if is_account_folder(platform, dir) || homes.iter().any(|home| contains(platform, dir, home)) {
        return Err(refuse(
            label,
            dir,
            "não pode ser a pasta do usuário nem uma pasta acima dela; escolha uma subpasta \
             própria",
        ));
    }
    Ok(())
}

/// `/home`, `/Users`, `C:\Users` e as pastas logo abaixo, de qualquer usuário: `HOME` pode
/// ter sido trocada (sudo, serviço, script).
fn is_account_folder(platform: TargetPlatform, dir: &Path) -> bool {
    let text = normalized_path_text(platform, dir);
    let below_or_same = |base: &str| {
        text.strip_prefix(base).is_some_and(|rest| {
            let rest = rest.trim_start_matches(['/', '\\']);
            !rest.contains(['/', '\\'])
                && (rest.is_empty() || text[base.len()..].starts_with(['/', '\\']))
        })
    };
    if platform.os_family() == OsFamily::Windows {
        return text
            .get(1..)
            .is_some_and(|rest| rest.starts_with(":\\users") && below_or_same(&text[..8]));
    }
    text == "/root"
        || ["/home", "/Users", "/users"].into_iter().any(below_or_same)
        // Pelo disco: um link para a pasta de outra conta.
        || (cfg!(unix)
            && ["/home", "/Users"].iter().any(|base| {
                identity(Path::new(base))
                    .is_some_and(|id| identity(&dir.join("..")) == Some(id))
            }))
}

/// Recusa cofre que é, contém ou seria apagado junto com o aplicativo.
fn check_pair(platform: TargetPlatform, install_dir: &Path, data: &Path) -> Result<()> {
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
fn check_outside(platform: TargetPlatform, dir: &Path, data: &Path) -> Result<()> {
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

#[cfg(unix)]
type DirIdentity = (u64, u64);
#[cfg(windows)]
type DirIdentity = String;

/// O que distingue uma pasta em disco, seguindo links.
#[cfg(unix)]
fn identity(path: &Path) -> Option<DirIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Identidade estável no Windows: o caminho final resolvido pelo sistema, em minúsculas.
/// Datas de criação e alteração não servem — pastas criadas no mesmo tique de relógio
/// (~15 ms) recebem os mesmos horários e eram confundidas, recusando atualizações e
/// reinstalações com mensagens falsas de caminho inseguro (inclusive "raiz do disco").
/// A resolução final do sistema segue junctions/symlinks e não muda quando `LastWriteTime` é alterado.
#[cfg(windows)]
fn identity(path: &Path) -> Option<DirIdentity> {
    Some(
        std::fs::canonicalize(path)
            .ok()?
            .to_string_lossy()
            .to_lowercase(),
    )
}

/// Mesmo diretório, também quando a grafia difere por link, nome curto ou caixa.
/// A identidade em disco completa o texto normalizado sem usar datas: uma cópia pode
/// manter os horários da original e não é a mesma pasta.
pub(crate) fn same_dir(platform: TargetPlatform, left: &Path, right: &Path) -> bool {
    same_path(platform, left, right) || identity(left).is_some_and(|id| identity(right) == Some(id))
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

    #[test]
    fn pasta_de_qualquer_conta_e_recusada_sem_depender_de_home() {
        for (platform, dir, refused) in [
            (TargetPlatform::LinuxX64, "/home", true),
            (TargetPlatform::LinuxX64, "/home/ana", true),
            (TargetPlatform::LinuxX64, "/home/ana/", true),
            (TargetPlatform::LinuxX64, "/root", true),
            (TargetPlatform::LinuxX64, "/home/ana/atrium", false),
            (TargetPlatform::LinuxX64, "/homes/ana", false),
            (TargetPlatform::MacosArm64, "/Users/ana", true),
            (TargetPlatform::MacosArm64, "/Users/ana/atrium", false),
            (TargetPlatform::WindowsX64, r"C:\Users", true),
            (TargetPlatform::WindowsX64, r"d:\USERS\Ana\", true),
            (TargetPlatform::WindowsX64, r"C:\Users\Ana\ATRIUM", false),
            (TargetPlatform::WindowsX64, r"C:\Usuarios\x", false),
        ] {
            assert_eq!(
                is_account_folder(platform, Path::new(dir)),
                refused,
                "{dir}"
            );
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

    /// Regressão do guard de caminho no Windows: `releases`, `updates` e o cofre criados
    /// no mesmo tique tinham `(creation_time, last_write_time)` iguais e eram tratados como
    /// a mesma pasta. A identidade precisa distinguir irmãs e não mudar ao tocar o mtime.
    #[test]
    fn identidade_de_pastas_nao_depende_de_data_nem_de_horario_de_criacao() {
        let tmp = tempfile::TempDir::new().unwrap();
        let releases = tmp.path().join("releases");
        let updates = tmp.path().join("updates");
        let dados = tmp.path().join("dados");
        for dir in [&releases, &updates, &dados] {
            fs::create_dir(dir).unwrap();
        }
        let id_releases = identity(&releases).expect("identidade de releases");
        let id_updates = identity(&updates).expect("identidade de updates");
        let id_dados = identity(&dados).expect("identidade de dados");
        assert_ne!(id_releases, id_updates);
        assert_ne!(id_releases, id_dados);
        assert_ne!(id_updates, id_dados);
        assert_ne!(id_dados, identity(tmp.path()).unwrap());

        let before = identity(&dados).unwrap();
        // Alterar o mtime de forma portátil: criar e remover um filho muda o mtime da
        // pasta no Windows e no Unix (abrir diretório com `File::open` falha no Windows).
        let child = dados.join("filho-temporario");
        fs::write(&child, b"x").unwrap();
        assert_eq!(
            identity(&dados).unwrap(),
            before,
            "criar filho mudou a identidade"
        );
        fs::remove_file(&child).unwrap();
        assert_eq!(
            identity(&dados).unwrap(),
            before,
            "remover filho mudou a identidade"
        );

        // Layout padrão: releases, updates e o cofre criados no mesmo tique são aceitos.
        let app = tmp.path().join("app");
        fs::create_dir_all(app.join("releases")).unwrap();
        fs::create_dir(app.join("updates")).unwrap();
        assert!(check_pair(TargetPlatform::WindowsX64, &app, &dados).is_ok());
        for name in ["releases", "updates"] {
            assert!(check_outside(TargetPlatform::WindowsX64, &app.join(name), &dados).is_ok());
        }
    }

    /// Cobertura do ramo Windows no próprio Windows: caixa, prefixo `\\?\`, junction e
    /// nome curto 8.3 (quando o volume o fornecer) precisam cair na mesma pasta real.
    #[cfg(windows)]
    #[test]
    fn identidade_no_windows_resolve_caixa_prefixo_junction_e_nome_curto() {
        let tmp = tempfile::TempDir::new().unwrap();
        let base = tmp.path().join("Base");
        let app = base.join("App");
        let dados = base.join("Dados");
        fs::create_dir_all(app.join("releases")).unwrap();
        fs::create_dir_all(&dados).unwrap();
        let platform = TargetPlatform::WindowsX64;

        // Caixa diferente na grafia do caminho.
        let upper = PathBuf::from(dados.to_string_lossy().to_uppercase());
        assert_eq!(identity(&dados), identity(&upper));
        assert!(same_dir(platform, &dados, &upper));
        assert_eq!(
            normalized_path_text(platform, &dados),
            normalized_path_text(platform, &upper)
        );

        // Prefixo verbatim `\\?\`.
        let verbatim = PathBuf::from(format!(r"\\?\{}", dados.display()));
        assert_eq!(identity(&dados), identity(&verbatim));
        assert!(same_dir(platform, &dados, &verbatim));
        let verbatim_app = PathBuf::from(format!(r"\\?\{}", app.display()));
        assert!(check_pair(platform, &verbatim_app, &verbatim).is_ok());

        // Junction: a resolução final segue o reparse point e o guard enxerga a pasta real.
        let junction = base.join("Atalho");
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&app)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /J falhou: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(identity(&junction), identity(&app));
        assert!(same_dir(platform, &junction, &app));
        assert!(contains(platform, &junction, &app.join("releases")));
        // Cofre dentro de `releases`, visto pela junction, é recusado.
        assert!(check_pair(
            platform,
            &junction,
            &junction.join("releases").join("cofre")
        )
        .is_err());

        // Nome curto 8.3, quando disponível no volume.
        let full = dados.to_string_lossy().into_owned();
        let command = format!(r#"for %I in ("{full}") do @echo %~sI"#);
        if let Ok(short) = std::process::Command::new("cmd")
            .args(["/C", &command])
            .output()
        {
            let short = String::from_utf8_lossy(&short.stdout).trim().to_string();
            if short.is_empty() {
                // `cmd /C for` não devolve nada quando 8.3 está desativado.
            } else if !short.eq_ignore_ascii_case(&full) {
                let short_path = PathBuf::from(&short);
                assert_eq!(identity(&dados), identity(&short_path));
                assert!(same_dir(platform, &dados, &short_path));
            }
        }
    }
}
