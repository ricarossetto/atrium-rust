//! Interrupções: trava entre instalações simultâneas, restauração de trocas pela
//! metade e limpeza das sobras do próprio instalador.
//!
//! `current-version.txt` é a única fonte da verdade sobre a versão ativa, porque é ele
//! que os lançadores leem. É gravado antes do estado, e `load_install_state` acerta um
//! estado que ficou para trás.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;

use crate::error::{InstallerError, Result};
use crate::fs_safe::{
    create_dir_all_with_retry, ensure_dir_no_symlink, random_hex, remove_dir_all_with_retry,
    remove_dir_with_retry, remove_file_with_retry, rename_with_retry,
};
use crate::guard::Checked;
use crate::install::{
    load_install_state, restore_interrupted_state, CURRENT_VERSION_FILE, INSTALL_STATE_FILE,
};
use crate::os_integration::WINDOWS_SCRIPTS;
use crate::vault_files::is_hex;

/// Ponto em que os testes simulam uma queda: o processo termina na N-ésima
/// passagem, sem rodar nenhum `Drop`, com N em `ATRIUM_TEST_ABORT_AT`. Não existe em compilações de release.
#[cfg(debug_assertions)]
pub(crate) fn step() {
    use std::sync::atomic::{AtomicU32, Ordering};
    static STEPS: AtomicU32 = AtomicU32::new(1);
    let limit = std::env::var("ATRIUM_TEST_ABORT_AT").ok();
    if let Some(limit) = limit.and_then(|text| text.parse::<u32>().ok()) {
        if STEPS.fetch_add(1, Ordering::Relaxed) == limit {
            std::process::exit(86);
        }
    }
}

#[cfg(not(debug_assertions))]
pub(crate) fn step() {}

/// Impede duas instalações, atualizações ou desinstalações ao mesmo tempo na mesma
/// pasta: a limpeza de sobras apagaria o preparo da outra. É do SO e não deixa arquivo.
pub(crate) struct OperationLock {
    #[allow(dead_code)]
    file: Option<fs::File>,
}

impl OperationLock {
    #[cfg(unix)]
    pub fn acquire(checked: &Checked) -> Result<Self> {
        let install_dir = checked.dir();
        let file = fs::File::open(install_dir).map_err(|e| InstallerError::io(install_dir, e))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { file: Some(file) }),
            Err(fs::TryLockError::WouldBlock) => Err(busy()),
            // Sistemas de arquivos sem trava em diretórios.
            Err(fs::TryLockError::Error(_)) => Ok(Self { file: None }),
        }
    }

    #[cfg(windows)]
    pub fn acquire(checked: &Checked) -> Result<Self> {
        let install_dir = checked.dir();
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
        const ERROR_SHARING_VIOLATION: i32 = 32;
        let path = install_dir.join(".atrium-install.lock");
        match fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
            .open(&path)
        {
            Ok(file) => Ok(Self { file: Some(file) }),
            Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Err(busy()),
            Err(error) => Err(InstallerError::io(path, error)),
        }
    }
}

fn busy() -> InstallerError {
    InstallerError::InvalidState(
        "há outra instalação, atualização ou desinstalação em andamento nesta pasta; aguarde o \
         término e tente de novo"
            .to_string(),
    )
}

#[cfg(unix)]
impl Drop for OperationLock {
    /// Um processo filho em criação herda o descritor; fechar não bastaria.
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let _ = file.unlock();
        }
    }
}

const REMOVING_PREFIX: &str = "releases.removing-";

/// Marca que o instalador deixa em cada pasta que cria em `updates/`. Só o nome certo com
/// a marca, ou a pasta ainda vazia, autoriza a limpeza.
pub(crate) const WORKDIR_MARKER: &str = ".atrium-instalador";

/// Pasta de trabalho do instalador em `updates/`.
pub(crate) enum Workdir<'a> {
    /// Pacote em preparo, na instalação.
    Install,
    /// Pacote em preparo, na atualização para a versão.
    Update(&'a str),
    /// Versão substituída por uma reinstalação, em [`REPLACED_RELEASE`].
    Replaced(&'a str),
    /// Script do desinstalador do Windows.
    Uninstall,
}

pub(crate) const REPLACED_RELEASE: &str = "release";

impl<'a> Workdir<'a> {
    pub fn create(&self, checked: &Checked) -> Result<PathBuf> {
        let name = match self {
            Self::Install => format!("install-staging-{}", random_hex(6)?),
            Self::Update(version) => format!("staging-{version}-{}", random_hex(4)?),
            Self::Replaced(version) => format!("replaced-{version}-{}", random_hex(6)?),
            Self::Uninstall => format!("uninstall-{}", random_hex(6)?),
        };
        let dir = checked.dir().join("updates").join(name);
        ensure_dir_no_symlink(&dir, None)?;
        step();
        let marker = dir.join(WORKDIR_MARKER);
        fs::write(&marker, "").map_err(|e| InstallerError::io(&marker, e))?;
        step();
        Ok(dir)
    }

    /// Reconhece uma pasta de trabalho pelo nome exato.
    fn parse(name: &'a str) -> Option<Self> {
        let (kind, suffix) = name.rsplit_once('-')?;
        let versioned = |prefix: &str| {
            kind.strip_prefix(prefix)
                .filter(|version| Version::parse(version).is_ok())
        };
        if is_hex(suffix, 12) {
            match kind {
                "install-staging" => Some(Self::Install),
                "uninstall" => Some(Self::Uninstall),
                _ => versioned("replaced-").map(Self::Replaced),
            }
        } else if is_hex(suffix, 8) {
            versioned("staging-").map(Self::Update)
        } else {
            None
        }
    }
}

/// Apaga uma pasta de trabalho. A marca sai por último, para uma queda no meio poder ser
/// retomada.
pub(crate) fn remove_workdir(dir: &Path) {
    for path in children(dir) {
        if name_of(&path) != WORKDIR_MARKER {
            step();
            let _ = if fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir()) {
                remove_dir_all_with_retry(&path)
            } else {
                remove_file_with_retry(&path)
            };
        }
    }
    if children(dir)
        .iter()
        .all(|path| name_of(path) == WORKDIR_MARKER)
    {
        let _ = remove_file_with_retry(&dir.join(WORKDIR_MARKER));
        let _ = remove_dir_with_retry(dir);
    }
}

fn is_marked(dir: &Path) -> bool {
    fs::symlink_metadata(dir.join(WORKDIR_MARKER)).is_ok_and(|meta| meta.is_file())
}

pub(crate) fn removing_path(install_dir: &Path) -> Result<PathBuf> {
    Ok(install_dir.join(format!("{REMOVING_PREFIX}{}", random_hex(6)?)))
}

/// Pasta de versão: nome SemVer e não é link.
pub(crate) fn is_release_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| Version::parse(name).is_ok())
        && fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

fn children(dir: &Path) -> Vec<PathBuf> {
    // Uma pasta que é link pertence a outra árvore: nada nela é nosso.
    if !fs::symlink_metadata(dir).is_ok_and(|meta| meta.is_dir()) {
        return Vec::new();
    }
    fs::read_dir(dir).map_or_else(
        |_| Vec::new(),
        |entries| entries.flatten().map(|entry| entry.path()).collect(),
    )
}

fn name_of(path: &Path) -> &str {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
}

/// Apaga as versões de uma pasta `releases`; devolve se ela sumiu por inteiro.
pub(crate) fn remove_releases(dir: &Path) -> Result<bool> {
    for path in children(dir) {
        if is_release_dir(&path) {
            step();
            remove_dir_all_with_retry(&path).map_err(|e| InstallerError::io(&path, e))?;
        }
    }
    let _ = remove_dir_with_retry(dir);
    Ok(fs::symlink_metadata(dir).is_err())
}

fn is_removing_dir(path: &Path) -> bool {
    // 12 dígitos aqui, 32 no `uninstall-atrium.ps1`.
    name_of(path)
        .strip_prefix(REMOVING_PREFIX)
        .is_some_and(|suffix| is_hex(suffix, 12) || is_hex(suffix, 32))
        && fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir())
}

/// Desfaz trocas interrompidas e apaga as sobras do instalador. Só pode rodar com a
/// [`OperationLock`]. Itens com outros nomes e links ficam como estão.
pub(crate) fn recover(checked: &Checked) -> Result<()> {
    let install_dir = checked.dir();
    // Antes da limpeza, que apaga o temporário.
    restore_interrupted_state(install_dir)?;
    let releases = install_dir.join("releases");
    for path in children(install_dir) {
        if is_removing_dir(&path) {
            if fs::symlink_metadata(&releases).is_err() {
                rename_with_retry(&path, &releases).map_err(|e| InstallerError::io(&path, e))?;
            } else {
                remove_releases(&path)?;
            }
        }
    }
    restore_replaced(install_dir)?;
    restore_replaced_update(install_dir)?;
    clean_updates(checked);

    let known = [CURRENT_VERSION_FILE, INSTALL_STATE_FILE, "current"];
    for path in children(install_dir) {
        let target = temp_target(name_of(&path));
        if target.is_some_and(|name| known.contains(&name) || WINDOWS_SCRIPTS.contains(&name)) {
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

fn restore_replaced(install_dir: &Path) -> Result<()> {
    for path in children(&install_dir.join("updates")) {
        let Some(Workdir::Replaced(version)) = Workdir::parse(name_of(&path)) else {
            continue;
        };
        let saved = path.join(REPLACED_RELEASE);
        let is_saved = fs::symlink_metadata(&saved).is_ok_and(|meta| meta.is_dir());
        let release = install_dir.join("releases").join(version);
        if is_marked(&path) && is_saved && fs::symlink_metadata(&release).is_err() {
            let releases = install_dir.join("releases");
            create_dir_all_with_retry(&releases).map_err(|e| InstallerError::io(&releases, e))?;
            rename_with_retry(&saved, &release).map_err(|e| InstallerError::io(&saved, e))?;
        }
    }
    Ok(())
}

/// Uma atualização que substituiu `releases/<versao>` guarda a pasta anterior em
/// `staging-<versao>-<hex>/substituida`. Se o processo caiu antes de confirmar a
/// promoção (`install-state.json` ainda não tem a versão ativa), devolve a pasta
/// anterior; só a promoção confirmada permite descartá-la na limpeza.
fn restore_replaced_update(install_dir: &Path) -> Result<()> {
    for path in children(&install_dir.join("updates")) {
        let Some(Workdir::Update(version)) = Workdir::parse(name_of(&path)) else {
            continue;
        };
        if !is_marked(&path) {
            continue;
        }
        let saved = path.join("substituida");
        if !fs::symlink_metadata(&saved).is_ok_and(|meta| meta.is_dir()) {
            continue;
        }
        let promoted = load_install_state(install_dir)
            .map(|state| state.active_version == version)
            .unwrap_or(false);
        if promoted {
            continue;
        }
        let release = install_dir.join("releases").join(version);
        if fs::symlink_metadata(&release).is_ok() {
            remove_dir_all_with_retry(&release).map_err(|e| InstallerError::io(&release, e))?;
        }
        let releases = install_dir.join("releases");
        create_dir_all_with_retry(&releases).map_err(|e| InstallerError::io(&releases, e))?;
        rename_with_retry(&saved, &release).map_err(|e| InstallerError::io(&saved, e))?;
    }
    Ok(())
}

/// Apaga de `updates/` só as pastas com o nome e a marca que o instalador gera. As sobras
/// da beta.1/beta.2 não têm marca e ficam.
pub(crate) fn clean_updates(checked: &Checked) {
    let updates = checked.dir().join("updates");
    for path in children(&updates) {
        let is_dir = fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_dir());
        if is_dir && Workdir::parse(name_of(&path)).is_some() {
            if is_marked(&path) {
                remove_workdir(&path);
            } else {
                // Só sai se estiver vazia: a queda foi antes da marca.
                let _ = fs::remove_dir(&path);
            }
        }
    }
    let _ = fs::remove_dir(&updates);
}

/// Nome final de um temporário de `write_file_atomic` ou do link `current`.
pub(crate) fn temp_target(name: &str) -> Option<&str> {
    let (target, suffix) = name.strip_prefix('.')?.rsplit_once(".tmp-")?;
    (is_hex(suffix, 16) || is_hex(suffix, 12)).then_some(target)
}

/// Temporários deixados ao lado de `target`.
pub(crate) fn temps_of(target: &Path) -> Vec<PathBuf> {
    let (Some(parent), name) = (target.parent(), name_of(target)) else {
        return Vec::new();
    };
    children(parent)
        .into_iter()
        .filter(|path| temp_target(name_of(path)) == Some(name))
        .collect()
}

/// Pastas que ainda não existem no caminho até `path`, da mais funda para a mais rasa.
pub(crate) fn missing_dirs(path: &Path) -> Vec<PathBuf> {
    path.ancestors()
        .take_while(|dir| !dir.as_os_str().is_empty() && fs::symlink_metadata(dir).is_err())
        .map(Path::to_path_buf)
        .collect()
}

/// As duas árvores têm os mesmos arquivos, com o mesmo conteúdo e permissões.
pub(crate) fn same_tree(left: &Path, right: &Path) -> bool {
    let (Ok(a), Ok(b)) = (fs::symlink_metadata(left), fs::symlink_metadata(right)) else {
        return false;
    };
    if a.file_type() != b.file_type() || a.permissions() != b.permissions() {
        return false;
    }
    if a.is_file() {
        return a.len() == b.len()
            && matches!((fs::read(left), fs::read(right)), (Ok(a), Ok(b)) if a == b);
    }
    if !a.is_dir() {
        return false;
    }
    let names = |dir: &Path| {
        let mut names: Vec<_> = children(dir)
            .iter()
            .filter_map(|path| path.file_name().map(ToOwned::to_owned))
            .collect();
        names.sort();
        names
    };
    let list = names(left);
    list == names(right)
        && list
            .iter()
            .all(|name| same_tree(&left.join(name), &right.join(name)))
}
