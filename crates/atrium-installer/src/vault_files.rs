//! O que prova que uma pasta de dados é do ATRIUM e que cada arquivo dela foi gravado por
//! ele. O nome é só o primeiro filtro: a pasta pode ter sido escolhida pelo usuário e
//! guardar arquivos dele com nomes iguais.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use serde_json::Value;

use crate::archive::sha256_hex;
use crate::error::{InstallerError, Result};
use crate::fs_safe::write_file_atomic;
use crate::guard::same_dir;
use crate::install::{has_installation, load_install_state, INITIAL_ENV_FILE};
use crate::os_integration::{managed_marker, MANAGED_MARKER_PREFIX};
use crate::platform::TargetPlatform;
use crate::recovery::{step, temp_target};

/// Marcador de posse gravado na pasta de dados, com o ID da instalação que a usa.
pub(crate) const DATA_MARKER_FILE: &str = ".atrium-dados";
const DATA_MARKER_HEADER: &str = "# Pasta de dados do ATRIUM Senda. Não apague este arquivo.\n";
/// Primeira linha do `atrium.env` que o instalador gera.
pub(crate) const ENV_HEADER: &str =
    "# Configuração local gerada automaticamente pelo instalador ATRIUM\n";
const MARKER_INSTALL_DIR: &str = "install_dir=";

/// O que há na pasta escolhida para os dados.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DataDir {
    /// Inexistente, vazia ou só com o que uma instalação interrompida deixou.
    Free,
    /// Cofre comprovado pelo `atrium.env`.
    Vault,
    /// Qualquer outro conteúdo.
    Foreign,
}

pub(crate) fn inspect(dir: &Path) -> Result<DataDir> {
    if is_vault(dir) {
        return Ok(DataDir::Vault);
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(DataDir::Free),
        Err(error) => return Err(InstallerError::io(dir, error)),
    };
    for entry in entries {
        let path = entry.map_err(|e| InstallerError::io(dir, e))?.path();
        let is_marker = path
            .file_name()
            .is_some_and(|name| name == DATA_MARKER_FILE);
        if !(is_marker && read_marker(dir).is_some() || is_own_temp(&path)) {
            return Ok(DataDir::Foreign);
        }
    }
    Ok(DataDir::Free)
}

/// Arquivo comum, sem seguir links.
fn read_file(path: &Path) -> Option<Vec<u8>> {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.is_file())
        .then(|| fs::read(path).ok())?
}

fn read_text(path: &Path) -> Option<String> {
    String::from_utf8(read_file(path)?).ok()
}

/// A pasta guarda um cofre do ATRIUM: o `atrium.env` tem a chave dele.
pub(crate) fn is_vault(dir: &Path) -> bool {
    read_text(&dir.join(INITIAL_ENV_FILE)).is_some_and(|text| is_env(&text))
}

fn is_env(text: &str) -> bool {
    env_value(text, "ATRIUM_ENCRYPTION_KEY=").is_some_and(|key| !key.is_empty())
}

fn env_value<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(name))
        .map(str::trim)
}

/// Temporário do marcador ou do `atrium.env`, de uma gravação interrompida.
fn is_own_temp(path: &Path) -> bool {
    let target = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(temp_target);
    let header = match target {
        Some(DATA_MARKER_FILE) => DATA_MARKER_HEADER,
        Some(INITIAL_ENV_FILE) => ENV_HEADER,
        _ => return false,
    };
    read_file(path).is_some_and(|bytes| bytes.is_empty() || bytes.starts_with(header.as_bytes()))
}

pub(crate) fn remove_own_temps(dir: &Path) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        if is_own_temp(&entry.path()) {
            let _ = fs::remove_file(entry.path());
        }
    }
}

struct Marker {
    line: String,
    install_dir: Option<PathBuf>,
}

fn read_marker(dir: &Path) -> Option<Marker> {
    let text = read_text(&dir.join(DATA_MARKER_FILE))?;
    let line = text.lines().find(|line| {
        line.strip_prefix(MANAGED_MARKER_PREFIX)
            .and_then(|rest| rest.strip_prefix(": "))
            .is_some_and(|id| is_hex(id, 32))
    })?;
    Some(Marker {
        line: line.to_string(),
        install_dir: env_value(&text, MARKER_INSTALL_DIR).map(PathBuf::from),
    })
}

pub(crate) fn write_marker(
    platform: TargetPlatform,
    install_dir: &Path,
    data_dir: &Path,
) -> Result<()> {
    let content = format!(
        "{DATA_MARKER_HEADER}{}\n{MARKER_INSTALL_DIR}{}\n",
        managed_marker(platform, install_dir),
        install_dir.display()
    );
    write_file_atomic(
        &data_dir.join(DATA_MARKER_FILE),
        content.as_bytes(),
        Some(0o600),
    )
}

/// De quem é o cofre, para uma instalação que o registra no próprio estado.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VaultOwner {
    /// Marcador com o ID desta instalação.
    Marked,
    /// Cofre sem marcador, de uma beta anterior.
    Unclaimed,
    /// Marcador de uma instalação que não existe mais. A próxima instalação o assume, mas
    /// ele não autoriza apagar.
    Abandoned,
    /// Outra instalação existente registra a mesma pasta.
    Other(PathBuf),
    Unproven,
}

pub(crate) fn owner(platform: TargetPlatform, install_dir: &Path, data_dir: &Path) -> VaultOwner {
    let marker = read_marker(data_dir);
    if fs::symlink_metadata(data_dir.join(DATA_MARKER_FILE)).is_ok() && marker.is_none() {
        return VaultOwner::Unproven;
    }
    if marker
        .as_ref()
        .is_some_and(|marker| marker.line == managed_marker(platform, install_dir))
    {
        return VaultOwner::Marked;
    }
    let env = read_text(&data_dir.join(INITIAL_ENV_FILE)).filter(|text| is_env(text));
    let named_by_env = env
        .as_deref()
        .and_then(|text| env_value(text, "ATRIUM_INSTALL_DIR="))
        .map(PathBuf::from);
    let has_marker = marker.is_some();
    let named_by_marker = marker.and_then(|marker| marker.install_dir);
    let other = [named_by_marker, named_by_env]
        .into_iter()
        .flatten()
        .find(|dir| {
            dir.is_absolute()
                && !same_dir(platform, dir, install_dir)
                && has_installation(dir)
                && load_install_state(dir)
                    .is_ok_and(|state| same_dir(platform, &state.data_dir, data_dir))
        });
    match (other, env) {
        (Some(dir), _) => VaultOwner::Other(dir),
        (None, _) if has_marker => VaultOwner::Abandoned,
        (None, Some(_)) => VaultOwner::Unclaimed,
        (None, None) => VaultOwner::Unproven,
    }
}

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
        (Area::Workspaces, name) if is_workspace_id(name) => Area::Workspace,
        _ => return None,
    })
}

/// `ws-default` ou `ws-<uuid>`: a mesma regra de `atrium-storage`.
fn is_workspace_id(name: &str) -> bool {
    let Some(id) = name.strip_prefix("ws-") else {
        return false;
    };
    id == "default"
        || id.split_once('-').is_some_and(|(first, rest)| {
            is_hex(first, 8)
                && rest.len() >= 27
                && rest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        })
}

/// O registro de escritórios aceita IDs mais livres que os das pastas.
fn is_registered_id(json: &Value) -> bool {
    json.as_str().is_some_and(|id| {
        !id.is_empty()
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

/// Formato que um arquivo precisa ter para ser do ATRIUM.
#[derive(Clone, Copy)]
enum Format<'a> {
    Env,
    Marker,
    Empty,
    Digits,
    /// JSON aceito pela função.
    Json(fn(&Value) -> bool),
    /// JSON com este `schema` e um conteúdo cifrado.
    Sealed(&'a str),
    AuditLog,
    /// O nome traz o início do SHA-256 do conteúdo.
    NamedByHash(&'a str),
    /// Cópia cujo SHA-256 está no `manifest.json` ao lado.
    Journaled,
    /// Só o nome, gerado com data, hora e milissegundos, identifica o arquivo: o conteúdo
    /// é um estado corrompido, sem formato.
    NameOnly,
}

/// Formato esperado do arquivo `name`, ou `None` se o ATRIUM não cria esse nome ali.
fn known_file(area: Area, name: &str) -> Option<Format<'_>> {
    let between = |prefix: &str, suffix: &str| {
        name.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
    };
    Some(match area {
        Area::Workspace => match name {
            INITIAL_ENV_FILE => Format::Env,
            DATA_MARKER_FILE => Format::Marker,
            "atrium-instance.lock" => Format::Empty,
            "atrium-instance.pid" => Format::Digits,
            "app-state.json" => Format::Json(is_state),
            "runtime.json" => Format::Json(|json| {
                json["algorithm"] == "aes-256-gcm" && is_payload(&json["encrypted"])
            }),
            "security.json" => Format::Json(|json| {
                json["configured"].is_boolean()
                    && json["users"].is_array()
                    && is_registered_id(&json["defaultWorkspaceId"])
            }),
            "workspaces-registry.json" => Format::Json(is_registry),
            "collector-queue.enc.json" => Format::Sealed("atrium-collector-queue-v1"),
            "communications.enc.json" => Format::Sealed("atrium-communications-v1"),
            "sessions.enc.json" => Format::Sealed("atrium-sessions-snapshot-v1"),
            "judicial-credentials.json" => Format::Sealed("atrium-judicial-credentials-v1"),
            "judicial-credentials-audit.jsonl" => Format::AuditLog,
            "judicial-credentials-totp.json" => Format::Json(|json| {
                json.as_object()
                    .is_some_and(|map| map.values().all(Value::is_u64))
            }),
            _ if name == "domicilio-sync.json" || between("domicilio-sync.", ".json").is_some() => {
                Format::Json(|json| {
                    json["version"] == 1
                        && ["captures", "lastRecebidas", "lastNormalizadas"]
                            .iter()
                            .all(|key| json.get(key).is_some())
                })
            }
            _ => return None,
        },
        Area::Backups => {
            ["atrium-backup-", "safety-snapshot-", "pre-migration-"]
                .iter()
                .find_map(|prefix| between(prefix, ".atrium-backup"))?;
            Format::Json(|json| {
                let format = json["format"].as_str().unwrap_or_default();
                (format.starts_with("atrium-encrypted-backup-v")
                    && is_payload(&json["encryptedState"]))
                    || is_state(json)
            })
        }
        Area::Recovery => {
            if let Some(hash) = between("security-corrupt-", ".json")
                .or_else(|| between("sessions-corrupt-", ".enc.json"))
                .filter(|hash| is_hex(hash, 16))
            {
                Format::NamedByHash(hash)
            } else if between("app-state-corrupt-", ".json").is_some_and(is_timestamp_slug) {
                Format::NameOnly
            } else {
                return None;
            }
        }
        Area::RotationJournal if name == "manifest.json" => Format::Json(is_journal),
        Area::RotationJournal => {
            let index = name.strip_suffix(".orig")?;
            (index.len() >= 4 && index.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some(Format::Journaled)?
        }
        Area::Documents if name == "documents-index.enc.json" => {
            Format::Sealed("atrium-documents-index-v1")
        }
        Area::Documents => {
            name.strip_suffix(".doc.enc.json")?;
            Format::Sealed("atrium-document-blob-v1")
        }
        Area::OrphanBlobs => {
            let name = match name.rsplit_once('.') {
                Some((rest, suffix)) if is_hex(suffix, 8) => rest,
                _ => name,
            };
            name.strip_suffix(".doc.enc.json")?;
            Format::Sealed("atrium-document-blob-v1")
        }
        Area::Workspaces | Area::Migrations => return None,
    })
}

/// Conteúdo cifrado do ATRIUM: `iv` de 12 bytes, `tag` de 16 e `ciphertext`, em base64.
fn is_payload(json: &Value) -> bool {
    let bytes = |key: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(json[key].as_str()?)
            .ok()
    };
    bytes("iv").is_some_and(|iv| iv.len() == 12)
        && bytes("tag").is_some_and(|tag| tag.len() == 16)
        && json["ciphertext"].is_string()
}

fn is_state(json: &Value) -> bool {
    json["updatedAt"].is_string() && is_payload(&json["encrypted"])
}

fn is_registry(json: &Value) -> bool {
    json["updatedAt"].is_string()
        && json["workspaces"].as_array().is_some_and(|items| {
            items.iter().all(|item| {
                is_registered_id(&item["workspaceId"])
                    && item["displayName"].is_string()
                    && item["isDefault"].is_boolean()
            })
        })
}

fn is_journal(json: &Value) -> bool {
    json["version"] == 1
        && json["startedAt"].is_string()
        && json["entries"].as_array().is_some_and(|entries| {
            entries
                .iter()
                .all(|entry| entry["backupFile"].is_string() && entry["originalSha256"].is_string())
        })
}

/// `2026-12-24T00-00-00-000Z`, com ou sem `-<8 hex>` no fim.
fn is_timestamp_slug(slug: &str) -> bool {
    let shape = |text: &str| {
        text.bytes()
            .map(|byte| if byte.is_ascii_digit() { b'0' } else { byte })
            .collect::<Vec<_>>()
    };
    let (stamp, suffix) = slug.split_at(slug.find('Z').map_or(0, |end| end + 1));
    shape(stamp) == b"0000-00-00T00-00-00-000Z"
        && (suffix.is_empty() || suffix.strip_prefix('-').is_some_and(|hex| is_hex(hex, 8)))
}

/// Nome final, se `name` é um temporário `X.tmp-<hex>` ou `.X.tmp-<hex>`.
fn temp_of(name: &str) -> Option<&str> {
    let (rest, suffix) = name.rsplit_once(".tmp-")?;
    (is_hex(suffix, 12) || is_hex(suffix, 16)).then(|| rest.strip_prefix('.').unwrap_or(rest))
}

pub(crate) fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// O arquivo comum `path` foi gravado pelo ATRIUM. Na dúvida, não.
fn is_proven(area: Area, path: &Path, name: &str) -> bool {
    let temp = temp_of(name);
    let Some(format) = known_file(area, temp.unwrap_or(name)) else {
        return false;
    };
    let Some(bytes) = read_file(path) else {
        return false;
    };
    if temp.is_some() && bytes.is_empty() {
        return true;
    }
    let json = || serde_json::from_slice::<Value>(&bytes).ok();
    let text = || std::str::from_utf8(&bytes).ok();
    match format {
        Format::Env => text().is_some_and(is_env) || is_own_temp(path),
        Format::Marker => {
            path.parent().and_then(read_marker).is_some() && temp.is_none() || is_own_temp(path)
        }
        Format::Empty => bytes.is_empty(),
        Format::Digits => text().is_some_and(|text| {
            let text = text.trim();
            text.len() <= 10 && text.bytes().all(|byte| byte.is_ascii_digit())
        }),
        Format::Json(accepts) => json().is_some_and(|json| accepts(&json)),
        Format::Sealed(schema) => {
            json().is_some_and(|json| json["schema"] == schema && is_payload(&json["encrypted"]))
        }
        Format::AuditLog => text().is_some_and(|text| {
            text.lines().all(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|json| {
                    ["action", "actor", "portal", "timestamp"]
                        .iter()
                        .all(|key| json[key].is_string())
                })
            })
        }),
        Format::NamedByHash(hash) => sha256_hex(&bytes).starts_with(&hash.to_ascii_lowercase()),
        Format::Journaled => {
            let manifest = path.with_file_name("manifest.json");
            let digest = sha256_hex(&bytes);
            read_file(&manifest)
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .filter(is_journal)
                .and_then(|json| json["entries"].as_array().cloned())
                .is_some_and(|entries| {
                    entries.iter().any(|entry| {
                        entry["backupFile"] == name && entry["originalSha256"] == digest.as_str()
                    })
                })
        }
        Format::NameOnly => true,
    }
}

/// O ATRIUM está aberto com estes dados.
pub(crate) fn in_use(dir: &Path) -> bool {
    fs::File::open(dir.join("atrium-instance.lock"))
        .is_ok_and(|file| matches!(file.try_lock(), Err(fs::TryLockError::WouldBlock)))
}

/// Apaga os arquivos comprovados e as pastas que ficarem vazias. Links nunca são
/// seguidos. Devolve o que foi preservado. Quem chama já confirmou a posse da pasta.
pub(crate) fn purge(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    purge_area(dir, Area::Workspace, &mut kept)?;
    Ok(kept)
}

fn purge_area(dir: &Path, area: Area, kept: &mut Vec<PathBuf>) -> Result<()> {
    let io = |path: &Path, error| InstallerError::io(path, error);
    let mut entries = fs::read_dir(dir)
        .and_then(Iterator::collect::<std::io::Result<Vec<_>>>)
        .map_err(|e| io(dir, e))?;
    // O que prova a posse do resto sai por último, para uma queda poder ser retomada.
    entries.sort_by_key(|entry| {
        let name = entry.file_name();
        let last = ["manifest.json", INITIAL_ENV_FILE, DATA_MARKER_FILE];
        last.iter()
            .position(|last| name == *last)
            .map_or(0, |index| index + 1)
    });
    for entry in entries {
        let path = entry.path();
        // Não segue links; junctions do Windows também contam como link aqui.
        let kind = entry.file_type().map_err(|e| io(&path, e))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_file() && is_proven(area, &path, &name) {
            step();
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
