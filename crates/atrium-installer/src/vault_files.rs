//! Arquivos que o ATRIUM cria no diretório de dados. `--purge-data` só apaga o que está
//! aqui: a pasta pode ter sido escolhida pelo usuário e guardar outras coisas.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{InstallerError, Result};

/// Pasta conhecida do cofre; cada uma aceita só os próprios arquivos.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    /// Raiz dos dados ou de um escritório em `workspaces/<id>`.
    Workspace,
    Workspaces,
    Backups,
    Migrations,
    Recovery,
    RotationJournal,
    Documents,
    OrphanBlobs,
}

const ROOT_FILES: [&str; 16] = [
    "atrium.env",
    "atrium-instance.lock",
    "atrium-instance.pid",
    "app-state.json",
    "runtime.json",
    "collector-queue.enc.json",
    "communications.enc.json",
    "security.json",
    "sessions.enc.json",
    "workspaces-registry.json",
    "judicial-credentials.json",
    "judicial-credentials-audit.jsonl",
    "judicial-credentials-totp.json",
    "domicilio-sync.json",
    "state.reference.json",
    "auth.reference.json",
];

fn known_dir(area: Area, name: &str) -> Option<Area> {
    Some(match (area, name) {
        (Area::Workspace, "workspaces") => Area::Workspaces,
        (Area::Workspace, "backups") => Area::Backups,
        (Area::Workspace, "migrations") => Area::Migrations,
        (Area::Migrations, "pre-migration") => Area::Backups,
        (Area::Workspace, "recovery") => Area::Recovery,
        (Area::Recovery, "key-rotate-journal") => Area::RotationJournal,
        (Area::Workspace, "documents") => Area::Documents,
        (Area::Documents, "orphan-blobs") => Area::OrphanBlobs,
        (Area::Workspaces, _) => Area::Workspace,
        _ => return None,
    })
}

fn known_file(area: Area, name: &str) -> bool {
    let name = without_temp_suffix(name);
    let wrapped = |prefix: &str, suffix: &str| name.starts_with(prefix) && name.ends_with(suffix);
    match area {
        Area::Workspace => ROOT_FILES.contains(&name) || wrapped("domicilio-sync.", ".json"),
        Area::Backups => ["atrium-backup-", "safety-snapshot-", "pre-migration-"]
            .iter()
            .any(|prefix| wrapped(prefix, ".atrium-backup")),
        Area::Recovery => [
            "app-state-corrupt-",
            "security-corrupt-",
            "sessions-corrupt-",
        ]
        .iter()
        .any(|prefix| wrapped(prefix, ".json")),
        Area::RotationJournal => {
            name == "manifest.json"
                || name
                    .strip_suffix(".orig")
                    .is_some_and(|index| index.bytes().all(|byte| byte.is_ascii_digit()))
        }
        Area::Documents => name == "documents-index.enc.json" || name.ends_with(".doc.enc.json"),
        Area::OrphanBlobs => {
            let name = match name.rsplit_once('.') {
                Some((rest, suffix)) if is_hex(suffix, 8) => rest,
                _ => name,
            };
            name.ends_with(".doc.enc.json")
        }
        Area::Workspaces | Area::Migrations => false,
    }
}

/// `X.tmp-<hex>` e `.X.tmp-<hex>`: gravação atômica interrompida de `X`.
fn without_temp_suffix(name: &str) -> &str {
    match name.rsplit_once(".tmp-") {
        Some((rest, suffix)) if is_hex(suffix, 12) || is_hex(suffix, 16) => {
            rest.strip_prefix('.').unwrap_or(rest)
        }
        _ => name,
    }
}

pub(crate) fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// A pasta guarda um cofre do ATRIUM.
pub(crate) fn has_vault(dir: &Path) -> bool {
    ["atrium.env", "app-state.json"]
        .iter()
        .any(|name| dir.join(name).is_file())
}

/// A pasta está vazia ou, no primeiro nível, só tem itens do ATRIUM.
pub(crate) fn is_exclusive(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.into_iter().all(|entry| {
            entry.is_ok_and(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                entry.file_type().is_ok_and(|kind| {
                    (kind.is_file() && known_file(Area::Workspace, &name))
                        || (kind.is_dir() && known_dir(Area::Workspace, &name).is_some())
                })
            })
        })
    })
}

/// O ATRIUM está aberto com estes dados.
pub(crate) fn in_use(dir: &Path) -> bool {
    fs::File::open(dir.join("atrium-instance.lock"))
        .is_ok_and(|file| matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)))
}

/// Apaga os arquivos conhecidos e as pastas que ficarem vazias. Links nunca são
/// seguidos. Devolve o que foi preservado.
pub(crate) fn purge(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    purge_area(dir, Area::Workspace, &mut kept)?;
    Ok(kept)
}

fn purge_area(dir: &Path, area: Area, kept: &mut Vec<PathBuf>) -> Result<()> {
    let io = |path: &Path, error| InstallerError::io(path, error);
    for entry in fs::read_dir(dir).map_err(|e| io(dir, e))? {
        let entry = entry.map_err(|e| io(dir, e))?;
        let path = entry.path();
        // Não segue links; junctions do Windows também contam como link aqui.
        let kind = entry.file_type().map_err(|e| io(&path, e))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_file() && known_file(area, &name) {
            crate::recovery::step();
            fs::remove_file(&path).map_err(|e| io(&path, e))?;
        } else if let (true, Some(inner)) = (kind.is_dir(), known_dir(area, &name)) {
            purge_area(&path, inner, kept)?;
        } else {
            kept.push(path);
        }
    }
    // Falha só quando sobrou algo, já listado em `kept`.
    let _ = fs::remove_dir(dir);
    Ok(())
}
