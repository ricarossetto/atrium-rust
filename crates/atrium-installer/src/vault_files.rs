//! O que prova que uma pasta de dados é do ATRIUM e que cada arquivo dela foi gravado por
//! ele. O nome é só o primeiro filtro: a pasta pode ter sido escolhida pelo usuário e
//! guardar arquivos dele com nomes iguais.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::archive::sha256_hex;
use crate::error::{InstallerError, Result};
use crate::fs_safe::write_file_atomic;
use crate::guard::{is_current_link, same_dir};
use crate::install::{load_install_state, InstallState, CURRENT_VERSION_FILE, INITIAL_ENV_FILE};
use crate::os_integration::{managed_marker, MANAGED_MARKER_PREFIX};
use crate::platform::TargetPlatform;
use crate::recovery::{step, temp_target};

/// Marcador gravado na pasta de dados, com todas as instalações que a usam.
pub(crate) const DATA_MARKER_FILE: &str = ".atrium-dados";
const DATA_MARKER_HEADER: &str = "# Pasta de dados do ATRIUM Senda. Não apague este arquivo.\n";
/// Primeira linha do `atrium.env` que o instalador gera.
pub(crate) const ENV_HEADER: &str =
    "# Configuração local gerada automaticamente pelo instalador ATRIUM\n";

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

/// De onde veio o cofre, para uma instalação. Só [`VaultOrigin::Own`] autoriza apagá-lo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultOrigin {
    /// Criado por esta instalação, que ainda não terminou. Só aparece no marcador.
    Creating,
    /// Criado por esta instalação ou usado por ela desde uma beta anterior.
    Own,
    /// Já existia quando esta instalação passou a usá-lo.
    Unknown,
}

impl VaultOrigin {
    const ALL: [Self; 3] = [Self::Creating, Self::Own, Self::Unknown];

    fn word(self) -> &'static str {
        match self {
            Self::Creating => "criando",
            Self::Own => "propria",
            Self::Unknown => "desconhecida",
        }
    }
}

/// Linha do marcador: uma instalação que usa o cofre.
/// `ATRIUM-MANAGED: <id> <origem> <pasta do aplicativo>`.
#[derive(Clone, PartialEq)]
struct User {
    /// `ATRIUM-MANAGED: <id>`.
    marker: String,
    origin: VaultOrigin,
    install_dir: PathBuf,
}

/// Instalações registradas no marcador; vazio se ele não existe, `None` se é inválido.
fn read_marker(dir: &Path) -> Option<Vec<User>> {
    let path = dir.join(DATA_MARKER_FILE);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        _ => {}
    }
    let users = read_text(&path)?
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(parse_user)
        .collect::<Option<Vec<_>>>()?;
    (!users.is_empty()).then_some(users)
}

fn parse_user(line: &str) -> Option<User> {
    let rest = line
        .strip_prefix(MANAGED_MARKER_PREFIX)?
        .strip_prefix(": ")?;
    let mut parts = rest.splitn(3, ' ');
    let id = parts.next().filter(|id| is_hex(id, 32))?;
    let word = parts.next()?;
    let origin = VaultOrigin::ALL
        .into_iter()
        .find(|origin| origin.word() == word)?;
    let install_dir = PathBuf::from(parts.next()?);
    install_dir.is_absolute().then(|| User {
        marker: format!("{MANAGED_MARKER_PREFIX}: {id}"),
        origin,
        install_dir,
    })
}

fn write_marker(data_dir: &Path, users: &[User]) -> Result<()> {
    let mut content = DATA_MARKER_HEADER.to_string();
    for user in users {
        content.push_str(&format!(
            "{} {} {}\n",
            user.marker,
            user.origin.word(),
            user.install_dir.display()
        ));
    }
    let path = data_dir.join(DATA_MARKER_FILE);
    write_file_atomic(&path, content.as_bytes(), Some(0o600))
}

/// Registra a instalação no marcador, sem mexer nas outras. Um marcador inválido fica
/// como está; devolve se o registro vale.
pub(crate) fn register(
    platform: TargetPlatform,
    install_dir: &Path,
    data_dir: &Path,
    origin: VaultOrigin,
) -> Result<bool> {
    let Some(before) = read_marker(data_dir) else {
        return Ok(false);
    };
    let ours = User {
        marker: managed_marker(platform, install_dir),
        origin,
        install_dir: install_dir.to_path_buf(),
    };
    let mut users = before.clone();
    match users.iter_mut().find(|user| user.marker == ours.marker) {
        Some(user) => *user = ours,
        None => users.push(ours),
    }
    if users != before {
        write_marker(data_dir, &users)?;
    }
    Ok(true)
}

/// Tira a instalação do marcador, que sai junto com o último registro.
pub(crate) fn unregister(
    platform: TargetPlatform,
    install_dir: &Path,
    data_dir: &Path,
) -> Result<()> {
    let before = read_marker(data_dir).unwrap_or_default();
    let ours = managed_marker(platform, install_dir);
    let users: Vec<_> = before
        .iter()
        .filter(|user| user.marker != ours)
        .cloned()
        .collect();
    if users.len() == before.len() {
        return Ok(());
    }
    if !users.is_empty() {
        return write_marker(data_dir, &users);
    }
    crate::fs_safe::reject_symlinks_in_path(data_dir)?;
    let path = data_dir.join(DATA_MARKER_FILE);
    fs::remove_file(&path).map_err(|e| InstallerError::io(&path, e))
}

/// Origem do cofre para a instalação em `install_dir`. A prova é o estado dela, que
/// precisa registrar esta pasta de dados; o marcador sozinho pode ter vindo em uma cópia.
pub(crate) fn origin(
    platform: TargetPlatform,
    install_dir: &Path,
    data_dir: &Path,
    state: Option<&InstallState>,
) -> VaultOrigin {
    let Some(users) = read_marker(data_dir) else {
        return VaultOrigin::Unknown;
    };
    let ours = managed_marker(platform, install_dir);
    let recorded = users
        .iter()
        .find(|user| user.marker == ours)
        .map(|user| user.origin);
    let state = state.filter(|state| {
        state.data_dir.is_absolute() && same_dir(platform, &state.data_dir, data_dir)
    });
    let is_own = match (state, recorded) {
        // Primeira instalação interrompida antes de gravar o estado.
        (None, Some(VaultOrigin::Creating)) => return VaultOrigin::Creating,
        (None, _) | (_, Some(VaultOrigin::Unknown)) => false,
        (Some(state), recorded) => match state.vault_origin {
            Some(VaultOrigin::Unknown) => false,
            Some(_) => recorded.is_some(),
            // Estado de beta anterior: vale, salvo se o cofre cita outra criadora.
            None => env_install_dir(data_dir)
                .is_none_or(|dir| !dir.is_absolute() || same_dir(platform, &dir, install_dir)),
        },
    };
    if is_own {
        VaultOrigin::Own
    } else {
        VaultOrigin::Unknown
    }
}

/// Pasta do aplicativo que criou o cofre. A beta.1 não a gravava.
fn env_install_dir(data_dir: &Path) -> Option<PathBuf> {
    let text = read_text(&data_dir.join(INITIAL_ENV_FILE))?;
    env_value(&text, "ATRIUM_INSTALL_DIR=").map(PathBuf::from)
}

/// Outra instalação que ainda existe e usa este cofre: as registradas, a que o
/// `atrium.env` cita e as dos caminhos padrão.
pub(crate) fn other_user(
    platform: TargetPlatform,
    install_dir: &Path,
    data_dir: &Path,
) -> Option<PathBuf> {
    let defaults = [platform.default_paths(), platform.legacy_paths()]
        .into_iter()
        .flatten()
        .map(|paths| paths.install_dir);
    read_marker(data_dir)
        .unwrap_or_default()
        .into_iter()
        .map(|user| user.install_dir)
        .chain(env_install_dir(data_dir))
        .chain(defaults)
        .find(|dir| {
            dir.is_absolute()
                && !same_dir(platform, dir, install_dir)
                && still_uses(platform, dir, data_dir)
        })
}

/// Na dúvida, sim: estado ilegível ou disco desconectado não provam que ela saiu.
fn still_uses(platform: TargetPlatform, install_dir: &Path, data_dir: &Path) -> bool {
    let root = install_dir.ancestors().last();
    if root.is_some_and(|root| !root.exists()) {
        return true;
    }
    match load_install_state(install_dir) {
        Ok(state) => !state.data_dir.is_absolute() || same_dir(platform, &state.data_dir, data_dir),
        Err(InstallerError::NotInstalled(_)) => has_app_signs(install_dir),
        // Um arquivo no lugar da pasta.
        Err(InstallerError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotADirectory =>
        {
            false
        }
        Err(_) => true,
    }
}

/// Sem o `install-state.json`, ainda há aplicativo na pasta? Arquivos da pessoa não contam.
fn has_app_signs(install_dir: &Path) -> bool {
    use std::io::ErrorKind::{NotADirectory, NotFound};
    let is_version = |text: &str| semver::Version::parse(text).is_ok();
    let has_release = match fs::read_dir(install_dir.join("releases")) {
        Ok(entries) => entries.into_iter().any(|entry| {
            entry.map_or(true, |entry| {
                entry.file_name().to_str().is_some_and(is_version) && entry.path().is_dir()
            })
        }),
        Err(error) => !matches!(error.kind(), NotFound | NotADirectory),
    };
    let names_version = match fs::read(install_dir.join(CURRENT_VERSION_FILE)) {
        Ok(bytes) => std::str::from_utf8(&bytes).is_ok_and(|text| is_version(text.trim())),
        Err(error) => error.kind() == std::io::ErrorKind::PermissionDenied,
    };
    has_release || names_version || is_current_link(install_dir)
}

/// Por que esta instalação não pode apagar o cofre, ou `None` se pode.
pub(crate) fn purge_refusal(state: &InstallState) -> Option<String> {
    let (platform, install_dir, data_dir) = (state.platform, &state.install_dir, &state.data_dir);
    let Some(users) = read_marker(data_dir) else {
        return Some(format!("o arquivo {DATA_MARKER_FILE} dela está ilegível"));
    };
    if origin(platform, install_dir, data_dir, Some(state)) != VaultOrigin::Own {
        return Some("não há registro de que o cofre foi criado por esta instalação".to_string());
    }
    // Sem a chave, só o registro desta instalação mostra que a pasta é um cofre.
    let ours = managed_marker(platform, install_dir);
    if !is_vault(data_dir) && !users.iter().any(|user| user.marker == ours) {
        return Some("falta o atrium.env com a chave do cofre".to_string());
    }
    None
}

const REGISTRY_FILE: &str = "workspaces-registry.json";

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
        (Area::Recovery, "orphan-blobs") => Area::OrphanBlobs,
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

/// Nome livre de escritório, como `filial-sul`: a regra do registro de `atrium-storage`.
fn is_workspace_slug(name: &str) -> bool {
    (3..=64).contains(&name.len())
        && !name.starts_with(['-', '_'])
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

/// Área da pasta `name`, que está em `dir`. O nome livre de um escritório não prova nada: a
/// pasta precisa constar do registro ou guardar algum arquivo comprovado.
fn area_of(dir: &Path, area: Area, name: &str) -> Option<Area> {
    known_dir(area, name).or_else(|| {
        (area == Area::Workspaces
            && is_workspace_slug(name)
            && (is_registered(dir, name) || has_proven_file(&dir.join(name), Area::Workspace)))
        .then_some(Area::Workspace)
    })
}

fn is_registered(workspaces_dir: &Path, id: &str) -> bool {
    read_file(&workspaces_dir.with_file_name(REGISTRY_FILE))
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .filter(is_registry)
        .and_then(|json| json["workspaces"].as_array().cloned())
        .is_some_and(|items| items.iter().any(|item| item["workspaceId"] == id))
}

fn has_proven_file(dir: &Path, area: Area) -> bool {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            let (path, name) = (entry.path(), entry.file_name());
            let name = name.to_string_lossy();
            // Não segue links.
            entry.file_type().is_ok_and(|kind| {
                kind.is_file() && is_proven(area, &path, &name)
                    || kind.is_dir()
                        && area_of(dir, area, &name)
                            .is_some_and(|inner| has_proven_file(&path, inner))
            })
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
    /// Cópia cujo SHA-256 está no `manifest.json` ao lado ou, se a rotação de chave caiu
    /// antes de gravá-lo, cujo formato é o de um arquivo que ela troca.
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
            "security.json" => Format::Json(is_security),
            REGISTRY_FILE => Format::Json(is_registry),
            "collector-queue.enc.json" => Format::Sealed("atrium-collector-queue-v1"),
            "communications.enc.json" => Format::Sealed("atrium-communications-v1"),
            "sessions.enc.json" => Format::Sealed("atrium-sessions-snapshot-v1"),
            "judicial-credentials.json" => Format::Sealed("atrium-judicial-credentials-v1"),
            "judicial-credentials-audit.jsonl" => Format::AuditLog,
            "judicial-credentials-totp.json" => Format::Json(|json| {
                json.as_object()
                    .is_some_and(|map| map.values().all(Value::is_u64))
            }),
            _ if between(".atrium-doctor-", "").is_some_and(is_probe_id) => Format::Empty,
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
        Area::Backups if between("pre-rotate-raw-", ".json").is_some_and(is_raw_backup_id) => {
            Format::Json(is_state)
        }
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

fn is_security(json: &Value) -> bool {
    json["configured"].is_boolean()
        && json["users"].is_array()
        && is_registered_id(&json["defaultWorkspaceId"])
}

fn is_sealed(json: &Value, schema: &str) -> bool {
    json["schema"] == schema && is_payload(&json["encrypted"])
}

/// Formato de um dos arquivos que a rotação de chave regrava.
fn is_rotated(json: &Value) -> bool {
    is_state(json)
        || is_security(json)
        || [
            "atrium-collector-queue-v1",
            "atrium-communications-v1",
            "atrium-sessions-snapshot-v1",
            "atrium-judicial-credentials-v1",
            "atrium-documents-index-v1",
            "atrium-document-blob-v1",
        ]
        .iter()
        .any(|schema| is_sealed(json, schema))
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

/// `<escritório>-2026-12-24T00-00-00-000Z`, da cópia bruta que antecede a rotação de chave.
fn is_raw_backup_id(text: &str) -> bool {
    text.len()
        .checked_sub(25)
        .and_then(|end| Some((text.get(..end)?, text.get(end..)?.strip_prefix('-')?)))
        .is_some_and(|(id, stamp)| {
            (is_workspace_id(id) || is_workspace_slug(id)) && is_timestamp_slug(stamp)
        })
}

/// `<pid>-<nanossegundos>`, da sonda de gravação do `atrium doctor`.
fn is_probe_id(text: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    text.split_once('-')
        .is_some_and(|(pid, nonce)| is_number(pid) && is_number(nonce))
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
        Format::Sealed(schema) => json().is_some_and(|json| is_sealed(&json, schema)),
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
                || json().is_some_and(|json| is_rotated(&json))
        }
        Format::NameOnly => true,
    }
}

/// O ATRIUM está aberto com estes dados: trava do SO no diretório ou trava compatível
/// de PID vivo (beta.1, beta.2 e Senda). Sobra de PID morto não conta como aberta.
pub(crate) fn in_use(dir: &Path) -> bool {
    atrium_security::instance_lock_is_live(dir)
}

/// Remove a trava compatível deixada por um processo morto antes de instalar, reverter
/// ou desinstalar, para a beta.2 oficial abrir o cofre direto depois. Falha fechada:
/// conteúdo inválido, link ou takeover ocupado viram erro antes de qualquer alteração.
pub(crate) fn cleanup_dead_lock(data_dir: &Path) -> Result<()> {
    atrium_security::cleanup_dead_instance_lock(data_dir)
        .map(drop)
        .map_err(|error| InstallerError::InstanceLock {
            data_dir: data_dir.to_path_buf(),
            reason: error.to_string(),
        })
}

/// Apaga os arquivos comprovados e as pastas que ficarem vazias. Links nunca são
/// seguidos. Devolve o que foi preservado. Quem chama já confirmou a posse da pasta.
pub(crate) fn purge(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    visit_area(dir, Area::Workspace, true, &mut kept)?;
    Ok(kept)
}

/// O que `--purge-data` deixaria na pasta de dados, sem apagar nada. Os testes de quem grava
/// ali usam isto para acusar um arquivo novo que o instalador ainda não conhece.
#[doc(hidden)]
pub fn unrecognized_data_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut kept = Vec::new();
    visit_area(dir, Area::Workspace, false, &mut kept)?;
    Ok(kept)
}

fn visit_area(dir: &Path, area: Area, remove: bool, kept: &mut Vec<PathBuf>) -> Result<()> {
    let io = |path: &Path, error| InstallerError::io(path, error);
    let mut entries = fs::read_dir(dir)
        .and_then(Iterator::collect::<std::io::Result<Vec<_>>>)
        .map_err(|e| io(dir, e))?;
    // O que prova o resto sai por último, para uma queda poder ser retomada.
    entries.sort_by_key(|entry| {
        let name = entry.file_name();
        let last = [
            "manifest.json",
            REGISTRY_FILE,
            INITIAL_ENV_FILE,
            DATA_MARKER_FILE,
        ];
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
            if remove {
                step();
                fs::remove_file(&path).map_err(|e| io(&path, e))?;
            }
        } else if let (true, Some(inner)) = (kind.is_dir(), area_of(dir, area, &name)) {
            visit_area(&path, inner, remove, kept)?;
        } else {
            kept.push(path);
        }
    }
    if remove {
        // Falha só quando sobrou algo, já listado em `kept`.
        let _ = fs::remove_dir(dir);
    }
    Ok(())
}
