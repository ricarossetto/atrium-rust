//! Motor de instalação ponta a ponta, estado persistido e desinstalação limpa.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::archive::{extract_bundle_unchecked_hash, extract_verified_bundle};
use crate::error::{InstallerError, Result};
use crate::fs_safe::{
    ensure_dir_no_symlink, random_hex, reject_symlinks_in_path, remove_dir_all_with_retry,
    remove_dir_with_retry, remove_file_with_retry, rename_with_retry, utc_now_iso8601,
    validate_safe_rel_path, write_file_atomic,
};
use crate::guard::{self, Checked};
use crate::manifest::{validate_sha256_hex, TrustedPublicKey, EMBEDDED_RELEASE_PUBLIC_KEYS};
use crate::os_integration::{
    commit_integration, plan_integration, render_os_integration, GeneratedIntegrationFile,
    IntegrationPlan, IntegrationSpec, LINUX_DESKTOP_FILE, LINUX_SERVICE_FILE,
    WINDOWS_AUTOSTART_PS1, WINDOWS_REGISTER_PS1, WINDOWS_START_CMD, WINDOWS_UNINSTALL_PS1,
};
use crate::ownership::{Owner, Ownership};
use crate::platform::{same_path, OsFamily, PlatformPaths, TargetPlatform};
use crate::recovery::{
    self, clean_updates, is_release_dir, missing_dirs, remove_workdir, removing_path, same_tree,
    step, temps_of, OperationLock, Workdir, REPLACED_RELEASE,
};
use crate::timestamp::sanitize_iso8601_utc;
use crate::updater::{
    clamp_check_interval_minutes, default_binary_health_probe, download_artifact_bytes,
    fetch_and_verify_manifest, update_feed_for_channel, DEFAULT_CHECK_INTERVAL_MINUTES,
};
use crate::vault_files::{self, DataDir, VaultOrigin};

/// Versão atual do schema do arquivo `install-state.json`.
pub const INSTALL_STATE_SCHEMA_VERSION: u32 = 1;

/// Nome do arquivo de estado persistido em `install_dir`.
pub const INSTALL_STATE_FILE: &str = "install-state.json";

/// Nome do ponteiro textual atômico da versão ativa em `install_dir`.
pub const CURRENT_VERSION_FILE: &str = "current-version.txt";

/// Lista de digests publicada junto com os pacotes de release.
pub const SHA256SUMS_FILE: &str = "SHA256SUMS.txt";

/// Teto defensivo de leitura do `SHA256SUMS.txt` (1 MiB).
const MAX_SHA256SUMS_BYTES: u64 = 1024 * 1024;

/// Nome do arquivo de configuração inicial gerado em `data_dir` (modo `0600`).
pub const INITIAL_ENV_FILE: &str = "atrium.env";

/// Origem do payload de instalação.
#[derive(Debug, Clone)]
pub enum InstallSource {
    /// Pacote `.zip` local. O SHA-256 é obrigatório: vem de `expected_sha256` ou
    /// do `SHA256SUMS.txt` ao lado do pacote. Só `allow_unverified` dispensa a
    /// verificação, e apenas quando nenhum dos dois existe.
    LocalBundle {
        zip_path: PathBuf,
        expected_sha256: Option<String>,
        allow_unverified: bool,
        version: Option<String>,
    },
    /// Manifesto remoto assinado Ed25519 via HTTPS (ou loopback apenas em testes).
    RemoteManifest {
        feed_url: String,
        trusted_public_keys: Vec<TrustedPublicKey>,
        allow_insecure_loopback_for_tests: bool,
    },
}

/// Configuração completa para executar uma instalação ou reinstalação do ATRIUM.
#[derive(Debug, Clone)]
pub struct InstallConfig {
    /// Plataforma alvo (por padrão `TargetPlatform::current()`).
    pub platform: TargetPlatform,
    /// Origem do payload (`.zip` local ou manifesto remoto assinado).
    pub source: InstallSource,
    /// Diretórios de instalação, dados, bin, atalhos e serviço.
    pub paths: PlatformPaths,
    /// Canal de atualizações (`"stable"` ou `"beta"`).
    pub channel: String,
    /// Habilita verificação automática de atualizações no estado persistido.
    pub auto_update_enabled: bool,
    /// URL do feed de atualizações salva no estado (para o auto-updater futuro).
    /// Quando ausente em instalação local (`--bundle`), o instalador usa o feed
    /// oficial da versão/canal para manter a verificação Ed25519 ativa.
    pub update_feed_url: Option<String>,
    /// Chaves públicas Ed25519 confiáveis salvas no estado.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
    /// Intervalo de verificação do auto-updater em minutos (clamp 15..=10080).
    pub check_interval_minutes: u64,
    /// Cria atalhos/bundle do SO.
    pub create_shortcuts: bool,
    /// Instala serviço/daemon de usuário.
    pub install_service: bool,
}

/// Estado persistido da instalação em `<install_dir>/install-state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallState {
    pub schema_version: u32,
    pub platform: TargetPlatform,
    pub active_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_version: Option<String>,
    pub channel: String,
    pub auto_update_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_feed_url: Option<String>,
    pub check_interval_minutes: u64,
    #[serde(default)]
    pub trusted_public_keys: Vec<TrustedPublicKey>,
    pub install_dir: PathBuf,
    pub data_dir: PathBuf,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub installed_at: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_from: Option<String>,
    #[serde(default)]
    pub managed_files: Vec<PathBuf>,
    /// Pasta de atalhos usada pela integração. Ausente em estados da beta.1/beta.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applications_dir: Option<PathBuf>,
    /// Pasta de serviço/início automático usada pela integração.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_dir: Option<PathBuf>,
    /// Origem do cofre em `data_dir`. Ausente em estados da beta.1/beta.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_origin: Option<VaultOrigin>,
}

fn null_as_empty<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<String, D::Error> {
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

/// Plano de instalação pré-computado (útil para inspeção/confirmação interativa).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallPlan {
    pub platform: TargetPlatform,
    pub install_dir: PathBuf,
    pub data_dir: PathBuf,
    pub channel: String,
    pub auto_update_enabled: bool,
    pub create_shortcuts: bool,
    pub install_service: bool,
    pub existing_installation: bool,
}

/// Relatório estruturado retornado ao final de `install()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstallReport {
    pub version: String,
    pub platform: TargetPlatform,
    pub install_dir: PathBuf,
    pub data_dir: PathBuf,
    pub release_dir: PathBuf,
    pub binary_path: PathBuf,
    pub ui_index_path: PathBuf,
    pub env_file_path: PathBuf,
    pub env_file_created: bool,
    pub managed_files: Vec<PathBuf>,
    /// Arquivos de terceiros preservados e outros avisos para o usuário.
    pub warnings: Vec<String>,
    pub state: InstallState,
}

/// Relatório estruturado retornado ao final de `uninstall()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallReport {
    pub install_dir: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub data_purged: bool,
    pub removed_managed_files: Vec<PathBuf>,
    pub removed_install_dir: bool,
    /// Arquivos preservados por não serem desta instalação.
    pub warnings: Vec<String>,
}

/// Constrói o plano de instalação sem alterar o sistema de arquivos.
pub fn build_install_plan(config: &InstallConfig) -> InstallPlan {
    let existing = has_installation(&config.paths.install_dir);
    InstallPlan {
        platform: config.platform,
        install_dir: config.paths.install_dir.clone(),
        data_dir: config.paths.data_dir.clone(),
        channel: config.channel.clone(),
        auto_update_enabled: config.auto_update_enabled,
        create_shortcuts: config.create_shortcuts,
        install_service: config.install_service,
        existing_installation: existing,
    }
}

/// Carrega `<install_dir>/install-state.json`.
///
/// `install_dir` é a referência para caminhos relativos gravados pela beta.1/beta.2, e
/// `current-version.txt` diz qual versão está ativa se o estado ficou para trás em uma
/// interrupção. Só lê; o acerto vai para o disco na próxima gravação.
pub fn load_install_state(install_dir: &Path) -> Result<InstallState> {
    let mut state = read_state_file(install_dir)?;
    // Datas inválidas não podem derrubar status/update/uninstall: voltam ao instante
    // real quando possível ou assumem a outra data do estado.
    let installed_at = sanitize_iso8601_utc(&state.installed_at);
    let updated_at = sanitize_iso8601_utc(&state.updated_at);
    state.installed_at = installed_at
        .clone()
        .or_else(|| updated_at.clone())
        .unwrap_or_else(utc_now_iso8601);
    state.updated_at = updated_at.unwrap_or_else(|| state.installed_at.clone());
    let found = std::path::absolute(install_dir).map_err(|e| InstallerError::io(install_dir, e))?;
    anchor_relative_paths(&mut state, &found);
    adopt_active_version(&mut state, &found);
    Ok(state)
}

fn read_state_file(install_dir: &Path) -> Result<InstallState> {
    let state_path = install_dir.join(INSTALL_STATE_FILE);
    reject_symlinks_in_path(&state_path)?;
    let bytes = match fs::read(&state_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return interrupted_state(install_dir)
                .ok_or_else(|| InstallerError::NotInstalled(install_dir.to_path_buf()));
        }
        Err(error) => return Err(InstallerError::io(&state_path, error)),
    };
    let state: InstallState = serde_json::from_slice(&bytes)
        .map_err(|e| InstallerError::json("install-state.json", e))?;
    if state.schema_version != INSTALL_STATE_SCHEMA_VERSION {
        return Err(InstallerError::InvalidState(format!(
            "schema_version '{}' não suportada em install-state.json",
            state.schema_version
        )));
    }
    Ok(state)
}

/// Estado que ficou no arquivo temporário: a beta.2 apagava o `install-state.json` no
/// Windows antes de renomear o novo.
fn interrupted_state(install_dir: &Path) -> Option<InstallState> {
    if !install_dir.join(CURRENT_VERSION_FILE).is_file() {
        return None;
    }
    temps_of(&install_dir.join(INSTALL_STATE_FILE))
        .iter()
        .filter_map(|path| {
            let state: InstallState = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
            let modified = fs::metadata(path).and_then(|meta| meta.modified()).ok()?;
            (state.schema_version == INSTALL_STATE_SCHEMA_VERSION).then_some((modified, state))
        })
        .max_by_key(|(modified, _)| *modified)
        .map(|(_, state)| state)
}

/// Devolve ao lugar um estado que só existe no temporário.
pub(crate) fn restore_interrupted_state(install_dir: &Path) -> Result<()> {
    if !install_dir.join(INSTALL_STATE_FILE).exists() && has_installation(install_dir) {
        let state = load_install_state(install_dir)?;
        write_install_state(install_dir, &state)?;
    }
    Ok(())
}

/// Há uma instalação em `install_dir`, mesmo que interrompida no meio da gravação.
pub fn has_installation(install_dir: &Path) -> bool {
    install_dir.join(INSTALL_STATE_FILE).exists() || interrupted_state(install_dir).is_some()
}

/// A beta.1/beta.2 gravava `--install-dir`/`--data-dir` como digitados. Um caminho
/// relativo valia a partir da pasta em que o instalador rodou, que só pode ser deduzida
/// da posição do aplicativo. Um cofre que não se confirma continua relativo no
/// resultado, e quem depende dele recusa.
fn anchor_relative_paths(state: &mut InstallState, found: &Path) {
    let recorded = state.install_dir.clone();
    let base = if recorded.is_absolute() {
        None
    } else {
        state.install_dir = found.to_path_buf();
        base_of_relative(state.platform, found, &recorded)
    };
    for path in &mut state.managed_files {
        if path.is_absolute() {
            continue;
        }
        let anchored = match (path.strip_prefix(&recorded), &base) {
            (Ok(rest), _) if !recorded.is_absolute() => Some(found.join(rest)),
            (_, Some(base)) => Some(join_lexical(base, path)),
            _ => None,
        };
        if let Some(anchored) = anchored {
            *path = anchored;
        }
    }
    if !state.data_dir.is_absolute() && !state.data_dir.as_os_str().is_empty() {
        let candidate = match &base {
            Some(base) => {
                Some(join_lexical(base, &state.data_dir)).filter(|dir| vault_files::is_vault(dir))
            }
            // Aplicativo absoluto e cofre relativo: só com a confirmação do `atrium.env`.
            None => found
                .parent()
                .map(|parent| join_lexical(parent, &state.data_dir))
                .filter(|dir| env_names_install_dir(dir, &recorded)),
        };
        if let Some(dir) = candidate {
            state.data_dir = dir;
        }
    }
}

/// Pasta de onde `relative` leva a `found`.
fn base_of_relative(platform: TargetPlatform, found: &Path, relative: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut names = PathBuf::new();
    for part in relative.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) => names.push(name),
            _ => return None,
        }
    }
    let base = found.ancestors().nth(names.components().count())?;
    same_path(platform, &base.join(&names), found).then(|| base.to_path_buf())
}

fn join_lexical(base: &Path, relative: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = base.to_path_buf();
    for part in relative.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    out
}

fn env_names_install_dir(data_dir: &Path, install_dir: &Path) -> bool {
    let expected = format!("ATRIUM_INSTALL_DIR={}", install_dir.display());
    fs::read_to_string(data_dir.join(INITIAL_ENV_FILE))
        .is_ok_and(|text| text.lines().any(|line| line.trim_end() == expected))
}

/// `current-version.txt` é o que os lançadores leem. Se ele aponta outra versão
/// instalada, a queda foi entre ele e o estado.
fn adopt_active_version(state: &mut InstallState, install_dir: &Path) {
    let Ok(text) = fs::read_to_string(install_dir.join(CURRENT_VERSION_FILE)) else {
        return;
    };
    let version = text.trim();
    if version != state.active_version
        && Version::parse(version).is_ok()
        && is_release_dir(&release_dir_for(install_dir, version))
    {
        let previous = std::mem::replace(&mut state.active_version, version.to_string());
        state.previous_version = Some(previous);
    }
}

/// O estado pertence à pasta em que foi achado. Uma pasta copiada ou movida citaria
/// outra instalação, e agir sobre ela mudaria arquivos que não são estes.
pub(crate) fn check_anchor(state: &InstallState, install_dir: &Path) -> Result<()> {
    if guard::same_dir(state.platform, &state.install_dir, install_dir) {
        return Ok(());
    }
    Err(InstallerError::InvalidState(format!(
        "o estado em '{}' é da instalação em '{}'; a pasta foi movida ou copiada. Devolva-a ao \
         lugar original ou instale em uma pasta nova, com o mesmo --data-dir",
        install_dir.display(),
        state.install_dir.display()
    )))
}

/// Persiste o ponteiro `current-version.txt` e o `InstallState`, cada um atomicamente e
/// nessa ordem: o ponteiro decide a versão ativa (ver [`load_install_state`]).
pub fn save_install_state_atomic(install_dir: &Path, state: &InstallState) -> Result<()> {
    let checked = guard::check_installation(state, install_dir)?;
    write_install_state(checked.dir(), state)
}

/// [`save_install_state_atomic`] para quem já verificou a pasta.
pub(crate) fn write_install_state(install_dir: &Path, state: &InstallState) -> Result<()> {
    ensure_dir_no_symlink(install_dir, None)?;
    let pointer_path = install_dir.join(CURRENT_VERSION_FILE);
    write_file_atomic(
        &pointer_path,
        format!("{}\n", state.active_version).as_bytes(),
        Some(0o644),
    )?;
    update_current_link(install_dir, &state.active_version)?;

    let json = serde_json::to_vec_pretty(state)
        .map_err(|e| InstallerError::json("install-state.json", e))?;
    let state_path = install_dir.join(INSTALL_STATE_FILE);
    write_file_atomic(&state_path, &json, Some(0o644))?;
    Ok(())
}

/// Retorna o diretório `releases/<version>` dentro de `install_dir`.
pub fn release_dir_for(install_dir: &Path, version: &str) -> PathBuf {
    install_dir.join("releases").join(version)
}

/// Resolve o SHA-256 esperado de um pacote local: digest explícito ou, na falta
/// dele, a entrada do pacote no `SHA256SUMS.txt` do mesmo diretório. `Ok(None)`
/// só ocorre com `allow_unverified` e sem nenhuma das duas fontes.
pub fn resolve_local_bundle_sha256(
    zip_path: &Path,
    explicit: Option<&str>,
    allow_unverified: bool,
) -> Result<Option<String>> {
    if let Some(digest) = explicit {
        return validate_sha256_hex(digest).map(Some);
    }
    if let Some(digest) = adjacent_sha256sums_digest(zip_path)? {
        return Ok(Some(digest));
    }
    if allow_unverified {
        return Ok(None);
    }
    Err(InstallerError::Config(format!(
        "pacote local sem SHA-256: informe --sha256 <hex64> ou mantenha o {SHA256SUMS_FILE} \
         oficial, com a entrada deste pacote, no mesmo diretório do .zip"
    )))
}

fn adjacent_sha256sums_digest(zip_path: &Path) -> Result<Option<String>> {
    let Some(file_name) = zip_path.file_name().and_then(|name| name.to_str()) else {
        return Ok(None);
    };
    let sums_path = zip_path.with_file_name(SHA256SUMS_FILE);
    let meta = match fs::symlink_metadata(&sums_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(InstallerError::io(&sums_path, err)),
    };
    reject_symlinks_in_path(&sums_path)?;
    if !meta.is_file() || meta.len() > MAX_SHA256SUMS_BYTES {
        return Err(InstallerError::Config(format!(
            "{SHA256SUMS_FILE} inválido ao lado do pacote (não é arquivo regular ou excede 1 MiB)"
        )));
    }
    let text = fs::read_to_string(&sums_path).map_err(|e| InstallerError::io(&sums_path, e))?;
    let mut found: Option<String> = None;
    for line in text.lines() {
        // Formato do `sha256sum`: `<hex>  <nome>` ou `<hex> *<nome>` (binário).
        let Some((digest, name)) = line.trim().split_once(char::is_whitespace) else {
            continue;
        };
        let name = name.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        if name.strip_prefix("./").unwrap_or(name) != file_name {
            continue;
        }
        let digest = validate_sha256_hex(digest)?;
        if found.as_ref().is_some_and(|previous| *previous != digest) {
            return Err(InstallerError::Config(format!(
                "{SHA256SUMS_FILE} contém digests conflitantes para '{file_name}'"
            )));
        }
        found = Some(digest);
    }
    Ok(found)
}

/// Executa a instalação ponta a ponta do ATRIUM.
///
/// Se já existe uma instalação em `install_dir`, ela é atualizada ali mesmo, com o
/// mesmo diretório de dados. Pacote, SHA-256/assinatura e inicialização do binário
/// são verificados em uma área de preparo antes de qualquer mudança, e uma falha
/// posterior desfaz o que já tinha mudado.
pub fn install(config: &InstallConfig) -> Result<InstallReport> {
    if config.channel != "stable" && config.channel != "beta" {
        return Err(InstallerError::Config(format!(
            "canal inválido '{}': use 'stable' ou 'beta'",
            config.channel
        )));
    }
    // Estado ilegível interrompe: tratá-lo como instalação nova perderia o histórico.
    let existing_state = load_existing(&config.paths.install_dir)?;
    let mut paths = config.paths.clone();
    let checked = match &existing_state {
        Some(state) => {
            let mut state = state.clone();
            guard::check_installation(&state, &paths.install_dir)?;
            state.data_dir = existing_data_dir(&state, &config.paths.data_dir)?;
            // De novo, com o cofre informado agora.
            let checked = guard::check_installation(&state, &paths.install_dir)?;
            guard::check_vault(&state.data_dir)?;
            paths.install_dir = state.install_dir;
            paths.data_dir = state.data_dir;
            checked
        }
        None => guard::check_new(config.platform, &paths)?,
    };

    // Uma versão antiga (beta.2) não recupera trava de PID morto no Windows. Limpar no
    // início deixa o cofre pronto para ela abrir depois da instalação ou reinstalação,
    // sem tocar em trava de processo vivo. Falha fechada: conteúdo inválido, link ou
    // takeover ocupado abortam antes de qualquer alteração.
    vault_files::cleanup_dead_lock(&paths.data_dir)?;

    // Pacote local sem digest é recusado antes de tocar o disco.
    let local_sha256 = match &config.source {
        InstallSource::LocalBundle {
            zip_path,
            expected_sha256,
            allow_unverified,
            ..
        } => resolve_local_bundle_sha256(zip_path, expected_sha256.as_deref(), *allow_unverified)?,
        InstallSource::RemoteManifest { .. } => None,
    };

    // Pastas criadas por esta execução, para uma recusa não deixar nada.
    let contents = paths.applications_dir.join("Contents");
    let mut created: Vec<PathBuf> = [
        paths.install_dir.join("releases"),
        paths.data_dir.clone(),
        paths.bin_dir.clone(),
        contents.join("MacOS"),
        contents.join("Resources"),
        paths.service_dir.clone(),
    ]
    .iter()
    .flat_map(|dir| missing_dirs(dir))
    .collect();
    created.sort_by_key(|dir| std::cmp::Reverse(dir.components().count()));

    let result = ensure_dir_no_symlink(&paths.install_dir, None).and_then(|()| {
        let _lock = OperationLock::acquire(&checked)?;
        recovery::recover(&checked)?;
        let existing_state = load_existing(&paths.install_dir)?;
        let result = install_verified(
            config,
            &checked,
            &paths,
            existing_state.as_ref(),
            local_sha256,
        );
        clean_updates(&checked);
        result
    });
    if result.is_err() {
        for dir in created {
            let _ = remove_dir_with_retry(&dir);
        }
    }
    result
}

fn load_existing(install_dir: &Path) -> Result<Option<InstallState>> {
    match load_install_state(install_dir) {
        Ok(state) => Ok(Some(state)),
        Err(InstallerError::NotInstalled(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Cofre de uma instalação existente: o registrado, ou o informado agora se o registro
/// é relativo e não pôde ser localizado.
fn existing_data_dir(state: &InstallState, requested: &Path) -> Result<PathBuf> {
    if state.data_dir.is_absolute() {
        if guard::same_dir(state.platform, &state.data_dir, requested) {
            return Ok(state.data_dir.clone());
        }
        return Err(InstallerError::Config(format!(
            "a instalação em '{}' usa os dados de '{}'; informe esse --data-dir ou escolha outro \
             --install-dir",
            state.install_dir.display(),
            state.data_dir.display()
        )));
    }
    if requested.is_absolute() && vault_files::is_vault(requested) {
        return Ok(requested.to_path_buf());
    }
    Err(InstallerError::Config(format!(
        "a instalação em '{}' registrou os dados no caminho relativo '{}', e não foi possível \
         localizá-los. Repita com --data-dir e o caminho completo da pasta que contém o \
         {INITIAL_ENV_FILE}. Nenhum cofre novo foi criado",
        state.install_dir.display(),
        state.data_dir.display()
    )))
}

fn install_verified(
    config: &InstallConfig,
    checked: &Checked,
    paths: &PlatformPaths,
    existing_state: Option<&InstallState>,
    local_sha256: Option<String>,
) -> Result<InstallReport> {
    // 1. Obter o pacote.
    let (zip_bytes, expected_sha256, resolved_version, binary_rel_path, ui_dir_rel_path) =
        match &config.source {
            InstallSource::LocalBundle {
                zip_path, version, ..
            } => {
                reject_symlinks_in_path(zip_path)?;
                let bytes = fs::read(zip_path).map_err(|e| InstallerError::io(zip_path, e))?;
                (
                    bytes,
                    local_sha256,
                    version.clone(),
                    config.platform.default_binary_rel_path(),
                    "ui-dist".to_string(),
                )
            }
            InstallSource::RemoteManifest {
                feed_url,
                trusted_public_keys,
                allow_insecure_loopback_for_tests,
            } => {
                let manifest = fetch_and_verify_manifest(
                    feed_url,
                    trusted_public_keys,
                    *allow_insecure_loopback_for_tests,
                )?;
                if let Some(min_updater) = manifest.min_updater_version.as_deref() {
                    let required = Version::parse(min_updater).map_err(|e| {
                        InstallerError::InvalidManifest(format!(
                            "min_updater_version inválida: {e}"
                        ))
                    })?;
                    let self_ver = Version::parse(env!("CARGO_PKG_VERSION")).map_err(|e| {
                        InstallerError::Config(format!(
                            "versão interna do instalador inválida: {e}"
                        ))
                    })?;
                    if self_ver < required {
                        return Err(InstallerError::InvalidManifest(format!(
                            "instalador versão {self_ver} é inferior ao mínimo exigido ({required})"
                        )));
                    }
                }
                let artifact = manifest.artifact_for(config.platform).ok_or_else(|| {
                    InstallerError::InvalidManifest(format!(
                        "manifesto {} não contém artefato para plataforma '{}'",
                        manifest.version,
                        config.platform.id()
                    ))
                })?;
                let bytes = download_artifact_bytes(
                    &artifact.url,
                    artifact.size_bytes,
                    *allow_insecure_loopback_for_tests,
                )?;
                (
                    bytes,
                    Some(artifact.sha256.clone()),
                    Some(manifest.version.clone()),
                    artifact.binary_rel_path.clone(),
                    artifact.ui_dir_rel_path.clone(),
                )
            }
        };

    // 2. Extrair e verificar em uma área de preparo isolada.
    let staging_dir = &Workdir::Install.create(checked)?.join("extracted");
    ensure_dir_no_symlink(staging_dir, None)?;
    step();

    let extracted = match expected_sha256.as_deref() {
        Some(hash) => extract_verified_bundle(&zip_bytes, hash, staging_dir),
        None => extract_bundle_unchecked_hash(&zip_bytes, staging_dir),
    }?;

    let version = resolved_version
        .or_else(|| extracted.metadata.as_ref().and_then(|m| m.version.clone()))
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    if Version::parse(&version).is_err() {
        return Err(InstallerError::Config(format!(
            "versão de instalação não é SemVer válido: '{version}'"
        )));
    }

    let is_remote_manifest = matches!(config.source, InstallSource::RemoteManifest { .. });
    let (final_binary_rel, final_ui_rel) = if is_remote_manifest {
        if let Some(meta) = extracted.metadata.as_ref() {
            if meta.binary_rel_path != binary_rel_path || meta.ui_dir_rel_path != ui_dir_rel_path {
                return Err(InstallerError::Archive(
                    "bundle-meta.json diverge dos caminhos assinados no manifesto de release"
                        .to_string(),
                ));
            }
        }
        (binary_rel_path, ui_dir_rel_path)
    } else {
        let bin_rel = extracted
            .metadata
            .as_ref()
            .map(|m| m.binary_rel_path.clone())
            .unwrap_or(binary_rel_path);
        let ui_rel = extracted
            .metadata
            .as_ref()
            .map(|m| m.ui_dir_rel_path.clone())
            .unwrap_or(ui_dir_rel_path);
        (bin_rel, ui_rel)
    };
    validate_safe_rel_path(&final_binary_rel)?;
    validate_safe_rel_path(&final_ui_rel)?;
    verify_release_files(staging_dir, &final_binary_rel, &final_ui_rel)?;
    if TargetPlatform::current().is_ok_and(|current| current == config.platform) {
        default_binary_health_probe(&staging_dir.join(&final_binary_rel))?;
    }

    // 3. Planejar a integração. Conflito recusa uma instalação nova, que ainda não
    //    mudou nada; em uma existente, o arquivo alheio fica como está e vira aviso.
    let no_files: &[PathBuf] = &[];
    let owner = Owner::new(
        config.platform,
        &paths.install_dir,
        existing_state.map_or(no_files, |state| &state.managed_files),
    );
    let files = render_os_integration(&IntegrationSpec {
        platform: config.platform,
        version: version.clone(),
        paths: paths.clone(),
        create_shortcuts: config.create_shortcuts,
        install_service: config.install_service,
    })?;
    let files = keep_legacy_names(files, existing_state, &owner);
    let IntegrationPlan {
        writes,
        mut conflicts,
    } = plan_integration(files, &owner);
    if existing_state.is_none() {
        if let Some(conflict) = conflicts.into_iter().next() {
            return Err(conflict.into_error());
        }
        conflicts = Vec::new();
    }
    // Artefatos anteriores que esta execução não regrava (ex.: `--no-service`)
    // continuam registrados, para a desinstalação removê-los.
    let carried = existing_state
        .into_iter()
        .flat_map(|state| &state.managed_files)
        .filter(|path| !writes.iter().any(|file| file.path == **path) && owner.owns(path))
        .cloned()
        .collect();
    finish_install(Finish {
        config,
        checked,
        paths,
        existing_state,
        staging_dir,
        version,
        final_binary_rel,
        final_ui_rel,
        writes,
        carried,
        warnings: conflicts
            .into_iter()
            .map(|conflict| conflict.into_warning())
            .collect(),
    })
}

/// Dados já verificados para a etapa que altera a instalação.
struct Finish<'a> {
    config: &'a InstallConfig,
    checked: &'a Checked,
    paths: &'a PlatformPaths,
    existing_state: Option<&'a InstallState>,
    staging_dir: &'a Path,
    version: String,
    final_binary_rel: String,
    final_ui_rel: String,
    writes: Vec<GeneratedIntegrationFile>,
    carried: Vec<PathBuf>,
    warnings: Vec<String>,
}

fn finish_install(finish: Finish<'_>) -> Result<InstallReport> {
    let Finish {
        config,
        checked,
        paths,
        existing_state,
        staging_dir,
        version,
        final_binary_rel,
        final_ui_rel,
        writes,
        carried,
        mut warnings,
    } = finish;
    let mut state = next_state(config, paths, existing_state, &version, &writes, carried);

    // 4. Trocar a versão. A pasta substituída (reinstalação) fica guardada até o fim.
    ensure_dir_no_symlink(&paths.install_dir.join("releases"), None)?;
    let release_dir = release_dir_for(&paths.install_dir, &version);
    // Uma queda entre os dois `rename` é desfeita por `recovery::recover`. Reinstalar o
    // mesmo conteúdo nem passa por eles.
    let exists = release_dir.exists();
    let unchanged = exists && same_tree(staging_dir, &release_dir);
    let had_release = exists && !unchanged;
    let mut replaced = None;
    if had_release {
        reject_symlinks_in_path(&release_dir)?;
        let saved = Workdir::Replaced(&version)
            .create(checked)?
            .join(REPLACED_RELEASE);
        rename_with_retry(&release_dir, &saved).map_err(|e| InstallerError::io(&release_dir, e))?;
        replaced = Some(saved);
    }
    step();
    let restore_release = || {
        if unchanged {
            return;
        }
        let _ = remove_dir_all_with_retry(&release_dir);
        if let Some(saved) = &replaced {
            let _ = rename_with_retry(saved, &release_dir);
        }
    };
    if !unchanged {
        if let Err(error) = rename_with_retry(staging_dir, &release_dir) {
            restore_release();
            return Err(InstallerError::io(&release_dir, error));
        }
    }
    step();

    // 5. Configuração inicial, integração e, por último, o estado que ativa a versão.
    let env_file_path = paths.data_dir.join(INITIAL_ENV_FILE);
    let mut data = DataChanges::new(&paths.data_dir);
    let mut env_file_created = false;
    let outcome = (|| {
        let origin = data.claim(config.platform, &paths.install_dir, existing_state)?;
        warnings.append(&mut data.warnings);
        state.vault_origin = Some(match origin {
            VaultOrigin::Unknown => VaultOrigin::Unknown,
            VaultOrigin::Creating | VaultOrigin::Own => VaultOrigin::Own,
        });
        env_file_created =
            ensure_initial_env_file(&env_file_path, &paths.install_dir, &paths.data_dir)?;
        let undo = commit_integration(&writes)?;
        let saved = write_install_state(&paths.install_dir, &state)
            .and_then(|()| load_install_state(&paths.install_dir).map(|_| ()));
        if saved.is_err() {
            undo.rollback();
            match existing_state {
                Some(previous) => {
                    let _ = write_install_state(&paths.install_dir, previous);
                }
                None => {
                    for name in [INSTALL_STATE_FILE, CURRENT_VERSION_FILE, "current"] {
                        let _ = fs::remove_file(paths.install_dir.join(name));
                    }
                }
            }
        }
        saved?;
        // Troca "criando" pela origem definitiva e repõe o registro se outra instalação
        // simultânea o sobrescreveu. Se falhar, o que `claim` gravou continua valendo.
        let _ = vault_files::register(
            config.platform,
            &paths.install_dir,
            &paths.data_dir,
            state.vault_origin.unwrap_or(VaultOrigin::Unknown),
        );
        Ok(())
    })();
    if let Err(error) = outcome {
        restore_release();
        if env_file_created {
            let _ = fs::remove_file(&env_file_path);
        }
        data.undo();
        return Err(error);
    }
    remove_stale_temps(paths, &state);

    Ok(InstallReport {
        version,
        platform: config.platform,
        install_dir: paths.install_dir.clone(),
        data_dir: paths.data_dir.clone(),
        binary_path: release_dir.join(&final_binary_rel),
        ui_index_path: release_dir.join(&final_ui_rel).join("index.html"),
        release_dir,
        env_file_path,
        env_file_created,
        managed_files: state.managed_files.clone(),
        warnings,
        state,
    })
}

/// O que a instalação mudou na pasta de dados, para uma falha posterior desfazer.
struct DataChanges<'a> {
    dir: &'a Path,
    existed: bool,
    /// Marcador trocado por esta execução, com o conteúdo anterior.
    marker: Option<Option<Vec<u8>>>,
    /// Permissões de uma pasta vazia que já existia.
    permissions: Option<fs::Permissions>,
    warnings: Vec<String>,
}

impl<'a> DataChanges<'a> {
    fn new(dir: &'a Path) -> Self {
        Self {
            dir,
            existed: dir.exists(),
            marker: None,
            permissions: None,
            warnings: Vec::new(),
        }
    }

    /// Cria a pasta ou assume uma vazia, fechada a outros usuários, e registra a
    /// instalação no marcador. Em um cofre que já existia a permissão não muda.
    fn claim(
        &mut self,
        platform: TargetPlatform,
        install_dir: &Path,
        existing_state: Option<&InstallState>,
    ) -> Result<VaultOrigin> {
        reject_symlinks_in_path(self.dir)?;
        let origin = if guard::check_data_content(self.dir)? == DataDir::Free {
            if self.existed {
                self.permissions = fs::metadata(self.dir).map(|meta| meta.permissions()).ok();
            }
            ensure_dir_no_symlink(self.dir, Some(0o700))?;
            step();
            VaultOrigin::Creating
        } else {
            self.warnings.extend(open_permissions_warning(self.dir));
            vault_files::origin(platform, install_dir, self.dir, existing_state)
        };
        let dir = self.dir.display();
        if let Some(other) = vault_files::other_user(platform, install_dir, self.dir) {
            self.warnings.push(format!(
                "o cofre em '{dir}' também é usado pela instalação em '{}'; enquanto ela existir, \
                 --purge-data não o apaga",
                other.display()
            ));
        }
        if origin == VaultOrigin::Unknown {
            self.warnings.push(format!(
                "não há registro de que o cofre em '{dir}' foi criado por esta instalação; ela vai \
                 usá-lo, mas --purge-data não o apagará"
            ));
        }
        let marker = self.dir.join(vault_files::DATA_MARKER_FILE);
        self.marker = Some(fs::read(&marker).ok());
        if !vault_files::register(platform, install_dir, self.dir, origin)? {
            self.marker = None;
            self.warnings.push(format!(
                "o arquivo '{}' está ilegível e foi preservado; esta instalação não foi \
                 registrada no cofre",
                marker.display()
            ));
        }
        Ok(origin)
    }

    fn undo(self) {
        let marker = self.dir.join(vault_files::DATA_MARKER_FILE);
        match self.marker {
            Some(Some(previous)) => {
                let _ = write_file_atomic(&marker, &previous, Some(0o600));
            }
            Some(None) => {
                let _ = fs::remove_file(marker);
            }
            None => {}
        }
        if let Some(permissions) = self.permissions {
            let _ = fs::set_permissions(self.dir, permissions);
        }
        if !self.existed {
            let _ = fs::remove_dir(self.dir);
        }
    }
}

#[cfg(unix)]
fn open_permissions_warning(dir: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let open = fs::metadata(dir).is_ok_and(|meta| meta.permissions().mode() & 0o077 != 0);
    open.then(|| {
        format!(
            "a pasta de dados '{}' já existia; a permissão dela não foi alterada e outros \
             usuários do computador podem ver os nomes dos arquivos",
            dir.display()
        )
    })
}

#[cfg(not(unix))]
fn open_permissions_warning(_dir: &Path) -> Option<String> {
    None
}

/// Temporários de gravações interrompidas fora de `install_dir`. Em pastas
/// compartilhadas só saem os que são desta instalação ou ficaram vazios.
fn remove_stale_temps(paths: &PlatformPaths, state: &InstallState) {
    let owner = Owner::new(state.platform, &state.install_dir, &state.managed_files);
    for path in state.managed_files.iter().flat_map(|path| temps_of(path)) {
        if owner.owns(&path) || fs::metadata(&path).is_ok_and(|meta| meta.len() == 0) {
            let _ = fs::remove_file(path);
        }
    }
    vault_files::remove_own_temps(&paths.data_dir);
}

fn next_state(
    config: &InstallConfig,
    paths: &PlatformPaths,
    existing_state: Option<&InstallState>,
    version: &str,
    writes: &[GeneratedIntegrationFile],
    carried: Vec<PathBuf>,
) -> InstallState {
    let now = utc_now_iso8601();
    let previous_version = existing_state.and_then(|previous| {
        if previous.active_version == version {
            previous.previous_version.clone()
        } else {
            Some(previous.active_version.clone())
        }
    });
    let source_feed = match &config.source {
        InstallSource::RemoteManifest { feed_url, .. } => Some(feed_url.clone()),
        InstallSource::LocalBundle { .. } => None,
    };
    let update_feed_url = config.update_feed_url.clone().or(source_feed).or_else(|| {
        update_feed_for_channel(
            existing_state.and_then(|state| state.update_feed_url.as_deref()),
            &config.channel,
            version,
        )
    });
    let trusted_public_keys = if !config.trusted_public_keys.is_empty() {
        config.trusted_public_keys.clone()
    } else if let InstallSource::RemoteManifest {
        trusted_public_keys,
        ..
    } = &config.source
    {
        // As chaves embutidas acompanham o binário; gravá-las no estado as manteria
        // confiáveis mesmo depois de uma rotação oficial.
        trusted_public_keys
            .iter()
            .filter(|key| {
                !EMBEDDED_RELEASE_PUBLIC_KEYS
                    .iter()
                    .any(|(key_id, _)| *key_id == key.key_id)
            })
            .cloned()
            .collect()
    } else {
        existing_state
            .map(|state| state.trusted_public_keys.clone())
            .unwrap_or_default()
    };
    InstallState {
        schema_version: INSTALL_STATE_SCHEMA_VERSION,
        platform: config.platform,
        active_version: version.to_string(),
        previous_version,
        channel: config.channel.clone(),
        auto_update_enabled: config.auto_update_enabled,
        update_feed_url,
        check_interval_minutes: if config.check_interval_minutes == 0 {
            DEFAULT_CHECK_INTERVAL_MINUTES
        } else {
            clamp_check_interval_minutes(config.check_interval_minutes)
        },
        trusted_public_keys,
        install_dir: paths.install_dir.clone(),
        data_dir: paths.data_dir.clone(),
        installed_at: existing_state
            .map_or_else(|| now.clone(), |state| state.installed_at.clone()),
        updated_at: now,
        last_error: None,
        rolled_back_from: None,
        managed_files: writes
            .iter()
            .map(|file| file.path.clone())
            .chain(carried)
            .collect(),
        vault_origin: None,
        applications_dir: Some(paths.applications_dir.clone()),
        service_dir: Some(paths.service_dir.clone()),
    }
}

/// Atalho e serviço Linux criados pela beta.1/beta.2 mantêm o nome antigo: o usuário
/// pode já ter ativado `atrium.service`, e trocar o nome quebraria essa ativação.
fn keep_legacy_names(
    mut files: Vec<GeneratedIntegrationFile>,
    existing_state: Option<&InstallState>,
    owner: &Owner<'_>,
) -> Vec<GeneratedIntegrationFile> {
    let Some(state) = existing_state else {
        return files;
    };
    for file in &mut files {
        let legacy_name = match file.path.file_name().and_then(|name| name.to_str()) {
            Some(LINUX_DESKTOP_FILE) => "atrium.desktop",
            Some(LINUX_SERVICE_FILE) => "atrium.service",
            _ => continue,
        };
        let legacy = file.path.with_file_name(legacy_name);
        if state.managed_files.contains(&legacy) && owner.owns(&legacy) {
            file.path = legacy;
        }
    }
    files
}

/// Planeja a troca dos scripts do Windows em uma atualização (`apply_update` ou
/// primeira execução da versão nova). Só mexe em arquivos dentro de `install_dir`; nos
/// outros sistemas os lançadores já seguem a versão ativa e nada precisa mudar.
pub(crate) fn plan_script_refresh(state: &InstallState, version: &str) -> Result<IntegrationPlan> {
    if state.platform.os_family() != OsFamily::Windows {
        return Ok(IntegrationPlan {
            writes: Vec::new(),
            conflicts: Vec::new(),
        });
    }
    let owner = Owner::new(state.platform, &state.install_dir, &state.managed_files);
    let start_cmd = state.install_dir.join(WINDOWS_START_CMD);
    let mut files = render_os_integration(&IntegrationSpec {
        platform: state.platform,
        version: version.to_string(),
        paths: state_paths(state)?,
        create_shortcuts: state.install_dir.join(WINDOWS_REGISTER_PS1).exists(),
        install_service: state.install_dir.join(WINDOWS_AUTOSTART_PS1).exists(),
    })?;
    // O launcher antigo pode ser justamente o que está executando este processo.
    files.retain(|file| file.path != start_cmd || !owner.is_legacy_artifact(&start_cmd));
    Ok(plan_integration(files, &owner))
}

/// Caminhos de integração de uma instalação existente. A beta.1/beta.2 não os
/// registrava, mas sempre usava os próprios padrões, inclusive com `--install-dir`.
pub(crate) fn state_paths(state: &InstallState) -> Result<PlatformPaths> {
    let mut paths = state.platform.legacy_paths()?;
    let parent_of = |matches: &dyn Fn(&Path) -> bool| {
        state
            .managed_files
            .iter()
            .find(|path| matches(path))
            .and_then(|path| path.parent())
            .map(Path::to_path_buf)
    };
    let has_ext = |path: &Path, ext: &str| path.extension().is_some_and(|found| found == ext);
    if let Some(dir) = parent_of(&|path| path.file_name().is_some_and(|name| name == "atrium")) {
        paths.bin_dir = dir;
    }
    let applications = parent_of(&|path| has_ext(path, "desktop")).or_else(|| {
        parent_of(&|path| path.ends_with("Contents/Info.plist"))
            .and_then(|contents| contents.parent().map(Path::to_path_buf))
    });
    if let Some(dir) = state.applications_dir.clone().or(applications) {
        paths.applications_dir = dir;
    }
    let service = parent_of(&|path| {
        has_ext(path, "service")
            || (has_ext(path, "plist") && !path.ends_with("Contents/Info.plist"))
    });
    if let Some(dir) = state.service_dir.clone().or(service) {
        paths.service_dir = dir;
    }
    paths.install_dir.clone_from(&state.install_dir);
    paths.data_dir.clone_from(&state.data_dir);
    Ok(paths)
}

/// Atualiza os scripts do Windows na primeira execução de uma versão promovida por um
/// atualizador antigo, que não sabia fazê-lo: é assim que a beta.2 perde o
/// `uninstall-atrium.cmd` que apagava atalhos e registro de outro ATRIUM. A versão em
/// execução já passou por assinatura, SHA-256 e sonda de saúde. Devolve avisos.
pub fn refresh_installed_scripts(install_dir: &Path, running_version: &str) -> Result<Vec<String>> {
    let mut state = load_install_state(install_dir)?;
    if state.active_version != running_version {
        return Ok(Vec::new());
    }
    let checked = guard::check_installation(&state, install_dir)?;
    let _lock = OperationLock::acquire(&checked)?;
    let plan = plan_script_refresh(&state, running_version)?;
    let undo = commit_integration(&plan.writes)?;
    state.track_managed(&plan.writes);
    // Grava também o que `load_install_state` acertou depois de uma interrupção.
    if fs::read(install_dir.join(INSTALL_STATE_FILE)).ok() != serde_json::to_vec_pretty(&state).ok()
    {
        if let Err(error) = write_install_state(install_dir, &state) {
            undo.rollback();
            return Err(error);
        }
    }
    recovery::recover(&checked)?;
    Ok(plan
        .conflicts
        .into_iter()
        .map(|conflict| conflict.into_warning())
        .collect())
}

impl InstallState {
    /// Registra os artefatos gravados.
    pub(crate) fn track_managed(&mut self, files: &[GeneratedIntegrationFile]) {
        for file in files {
            if !self.managed_files.contains(&file.path) {
                self.managed_files.push(file.path.clone());
            }
        }
    }
}

/// Remove a instalação do ATRIUM. Preserva `data_dir` (cofre e banco do usuário) por
/// padrão. Com `purge_data`, apaga dele só o que o ATRIUM cria.
///
/// Remove apenas o que o instalador criou: artefatos com posse comprovada e as entradas
/// conhecidas de `install_dir`. Qualquer outro arquivo é preservado e vira aviso.
pub fn uninstall(install_dir: &Path, purge_data: bool) -> Result<UninstallReport> {
    reject_symlinks_in_path(install_dir)?;
    let mut state = load_install_state(install_dir)?;
    let checked = guard::check_uninstall(&state, install_dir, purge_data)?;
    let install_dir = checked.dir();
    // Com ou sem `--purge-data`, recusa antes de remover qualquer arquivo: no Windows,
    // o servidor aberto impede renomear `releases` e deixava `releases.removing-*` pela
    // metade.
    if vault_files::in_use(&state.data_dir) {
        return Err(InstallerError::InvalidState(
            "o ATRIUM está aberto com estes dados; feche-o e tente de novo. Nada foi removido"
                .to_string(),
        ));
    }
    if purge_data {
        reject_symlinks_in_path(&state.data_dir)?;
        // Para antes de mudar algo: sem esta instalação, o cofre não poderia mais ser
        // apagado pelo instalador depois que a outra saísse.
        let other = state
            .data_dir
            .exists()
            .then(|| vault_files::other_user(state.platform, install_dir, &state.data_dir))
            .flatten();
        if let Some(other) = other {
            return Err(InstallerError::InvalidState(format!(
                "a pasta de dados '{}' também é usada pela instalação em '{}'. Desinstale primeiro \
                 a outra, sem --purge-data, e repita este comando. Se ela não abre mais ou não \
                 consta como instalada, reinstale-a na mesma pasta, com o mesmo --data-dir, e \
                 desinstale-a; ou, se não houver dados seus lá, apague a pasta dela. Para manter os \
                 dados, desinstale sem --purge-data. Nada foi removido",
                state.data_dir.display(),
                other.display()
            )));
        }
    }
    let refused = purge_data
        .then(|| vault_files::purge_refusal(&state))
        .flatten();
    // A beta.2 oficial não limpa trava de PID morto no Windows: a desinstalação deixa o
    // cofre pronto para ela abrir direto depois. Trava viva já foi recusada acima; a
    // limpeza revalida sob o `.takeover` e não toca em PID vivo.
    vault_files::cleanup_dead_lock(&state.data_dir)?;
    let lock = OperationLock::acquire(&checked)?;
    // Uma desinstalação interrompida pode ter deixado as versões com o nome provisório.
    recovery::recover(&checked)?;

    // Artefatos gravados por uma execução que caiu antes de registrá-los no estado.
    let expected = render_os_integration(&IntegrationSpec {
        platform: state.platform,
        version: state.active_version.clone(),
        paths: state_paths(&state)?,
        create_shortcuts: true,
        install_service: true,
    })?;
    {
        let owner = Owner::new(state.platform, &state.install_dir, &state.managed_files);
        let untracked: Vec<_> = expected
            .into_iter()
            .filter(|file| owner.owns(&file.path))
            .collect();
        state.track_managed(&untracked);
    }

    // A posse é decidida antes de apagar: um artefato pode ser a prova de outro.
    let owner = Owner::new(state.platform, &state.install_dir, &state.managed_files);
    let mut warnings = Vec::new();
    let mut owned = Vec::new();
    for path in &state.managed_files {
        match owner.check(path) {
            Ownership::Ours => owned.push(path.clone()),
            Ownership::Absent => {}
            Ownership::Foreign(reason) => {
                warnings.push(format!("arquivo preservado ({reason}): {}", path.display()))
            }
        }
    }

    // Com o ATRIUM aberto, o Windows recusa renomear a pasta das versões. Nesse caso
    // nada foi alterado ainda.
    let releases = install_dir.join("releases");
    let removing = removing_path(install_dir)?;
    let is_real_dir = |path: &Path| fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    let renamed = is_real_dir(&releases);
    if renamed {
        rename_with_retry(&releases, &removing).map_err(|error| {
            InstallerError::InvalidState(format!(
                "não foi possível remover '{}' ({error}); feche o ATRIUM e tente de novo. Nada \
                 foi removido",
                releases.display()
            ))
        })?;
    }
    step();
    if cfg!(windows) && state.platform.os_family() == OsFamily::Windows {
        if let Err(error) = remove_windows_integration(&checked, &state) {
            if renamed {
                let _ = rename_with_retry(&removing, &releases);
            }
            return Err(error);
        }
    }

    let mut removed_managed = Vec::new();
    for path in owned {
        if let Some(parent) = path.parent() {
            reject_symlinks_in_path(parent)?;
        }
        remove_file_with_retry(&path).map_err(|e| InstallerError::io(&path, e))?;
        remove_empty_app_bundle_dirs(&path);
        removed_managed.push(path);
        step();
    }

    // Só versões e sobras do instalador; o que mais houver volta para `releases/`.
    if renamed && !recovery::remove_releases(&removing)? {
        rename_with_retry(&removing, &releases).map_err(|e| InstallerError::io(&removing, e))?;
    }
    recovery::recover(&checked)?;
    step();

    let mut data_purged = false;
    // Uma pasta já vazia sai sem prova: é o que resta de um purge interrompido.
    if purge_data && state.data_dir.exists() && remove_dir_with_retry(&state.data_dir).is_ok() {
        data_purged = true;
    } else if let (true, true, Some(reason)) = (purge_data, state.data_dir.exists(), &refused) {
        warnings.push(format!(
            "a posse da pasta de dados '{}' não foi comprovada: {reason}. Nada foi apagado nela. Para \
             apagar à mão, confirme que nenhuma instalação do ATRIUM a usa e apague os arquivos do \
             cofre",
            state.data_dir.display()
        ));
    } else if purge_data && state.data_dir.exists() {
        let kept = vault_files::purge(&state.data_dir)?;
        data_purged = !state.data_dir.exists();
        if !data_purged {
            warnings.push(format!(
                "a pasta de dados '{}' tem arquivos que não são comprovadamente do ATRIUM e foi \
                 preservada com eles; só o cofre foi apagado",
                state.data_dir.display()
            ));
        }
        const MAX_LISTED: usize = 50;
        for path in kept.iter().take(MAX_LISTED) {
            warnings.push(format!("preservado: {}", path.display()));
        }
        if kept.len() > MAX_LISTED {
            warnings.push(format!("e mais {} itens", kept.len() - MAX_LISTED));
        }
    }
    step();

    // O estado sai por último: se algo falhar antes, a desinstalação pode ser repetida.
    for name in ["current", CURRENT_VERSION_FILE, INSTALL_STATE_FILE] {
        if name == "current" && !guard::is_current_link(install_dir) {
            continue;
        }
        let path = install_dir.join(name);
        match remove_file_with_retry(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(InstallerError::io(&path, error)),
        }
        step();
    }
    if state.data_dir.is_absolute() {
        // Por último: enquanto o estado existir, o registro protege o cofre. Um que sobre
        // depois de uma queda não bloqueia ninguém, porque a instalação já não existe.
        if let Err(error) = vault_files::unregister(state.platform, install_dir, &state.data_dir) {
            warnings.push(format!("o registro no cofre não foi retirado: {error}"));
        }
    }
    drop(lock);
    let removed_install_dir = match remove_install_dir(install_dir) {
        Ok(()) => true,
        Err(error) => {
            warnings.push(preserved_install_dir_warning(install_dir, &error));
            false
        }
    };

    Ok(UninstallReport {
        install_dir: install_dir.to_path_buf(),
        data_dir: Some(state.data_dir),
        data_purged,
        removed_managed_files: removed_managed,
        removed_install_dir,
        warnings,
    })
}

/// Remove a pasta do aplicativo já esvaziada. No Windows, antivírus e indexador podem
/// segurar a pasta por instantes depois que os arquivos saem: tenta de novo antes de
/// desistir. O erro final é devolvido para o aviso dizer o motivo real.
fn remove_install_dir(install_dir: &Path) -> std::io::Result<()> {
    const ATTEMPTS: u32 = 5;
    let mut attempt = 0;
    loop {
        attempt += 1;
        match fs::remove_dir(install_dir) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                // 5 = acesso negado; 32/33 = violação de compartilhamento/arquivo em uso.
                let transient = cfg!(windows)
                    && matches!(error.raw_os_error(), Some(5 | 32 | 33))
                    && attempt < ATTEMPTS;
                if transient {
                    std::thread::sleep(std::time::Duration::from_millis(100 * u64::from(attempt)));
                    continue;
                }
                return Err(error);
            }
        }
    }
}

/// Explica por que a pasta do aplicativo ficou: com itens alheios, lista-os; vazia,
/// mostra o erro do sistema em vez de dizer que há itens inexistentes.
fn preserved_install_dir_warning(install_dir: &Path, error: &std::io::Error) -> String {
    match fs::read_dir(install_dir) {
        Ok(entries) => {
            let mut left: Vec<_> = entries
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect();
            left.sort();
            if left.is_empty() {
                format!(
                    "a pasta '{}' ficou vazia mas não pôde ser removida ({error}); feche outros \
                     programas que a estejam usando e apague-a à mão",
                    install_dir.display()
                )
            } else {
                format!(
                    "a pasta '{}' tem itens que não são do ATRIUM e foi preservada: {}",
                    install_dir.display(),
                    left.join(", ")
                )
            }
        }
        Err(read_error) => format!(
            "a pasta '{}' não pôde ser removida ({error}) nem lida ({read_error}); confira à mão \
             antes de apagar",
            install_dir.display()
        ),
    }
}

/// Sobe a partir de um arquivo removido apagando só diretórios vazios, até a raiz `.app`.
fn remove_empty_app_bundle_dirs(file: &Path) {
    let is_app = |dir: &Path| dir.extension().is_some_and(|ext| ext == "app");
    if !file.ancestors().skip(1).any(is_app) {
        return;
    }
    for dir in file.ancestors().skip(1) {
        if remove_dir_with_retry(dir).is_err() || is_app(dir) {
            break;
        }
    }
}

/// Remove atalhos, início automático e registro desta instalação com o mesmo
/// `uninstall-atrium.ps1` do desinstalador `.cmd`, gerado agora: a cópia em disco pode
/// ser de uma versão antiga.
fn remove_windows_integration(checked: &Checked, state: &InstallState) -> Result<()> {
    let script = render_os_integration(&IntegrationSpec {
        platform: state.platform,
        version: state.active_version.clone(),
        paths: state_paths(state)?,
        create_shortcuts: false,
        install_service: false,
    })?
    .into_iter()
    .find(|file| file.path.ends_with(WINDOWS_UNINSTALL_PS1))
    .ok_or_else(|| InstallerError::InvalidState("desinstalador não gerado".to_string()))?;
    let workdir = Workdir::Uninstall.create(checked)?;
    let path = workdir.join(WINDOWS_UNINSTALL_PS1);
    write_file_atomic(&path, script.content.as_bytes(), Some(0o600))?;
    let powershell = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .map(|root| root.join(r"System32\WindowsPowerShell\v1.0\powershell.exe"))
        .unwrap_or_else(|| PathBuf::from("powershell.exe"));
    let output = std::process::Command::new(&powershell)
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&path)
        .arg("-IntegrationOnly")
        .output();
    remove_workdir(&workdir);
    let output = output.map_err(|e| InstallerError::io(powershell, e))?;
    if output.status.success() {
        return Ok(());
    }
    Err(InstallerError::InvalidState(format!(
        "não foi possível remover todos os atalhos e o registro; o aplicativo continua \
         instalado, tente de novo: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    )))
}

/// Resolve o diretório padrão de instalação. Uma beta.1/beta.2 no caminho antigo
/// continua valendo enquanto não houver instalação no caminho novo.
pub fn resolve_default_install_dir(platform: TargetPlatform) -> Result<PathBuf> {
    Ok(resolve_install_paths(platform, None)?.install_dir)
}

/// Resolve os diretórios de uma instalação: os da instalação existente em
/// `install_dir` (ou no padrão novo, ou no antigo), com o cofre registrado nela, ou os
/// padrões novos quando não há instalação. Nada é movido.
pub fn resolve_install_paths(
    platform: TargetPlatform,
    install_dir: Option<&Path>,
) -> Result<PlatformPaths> {
    let defaults = platform.default_paths()?;
    let legacy = platform.legacy_paths()?;
    let dir = match install_dir {
        Some(dir) => dir.to_path_buf(),
        None if !has_installation(&defaults.install_dir)
            && has_installation(&legacy.install_dir) =>
        {
            legacy.install_dir
        }
        None => defaults.install_dir.clone(),
    };
    if has_installation(&dir) {
        let state = load_install_state(&dir)?;
        check_anchor(&state, &dir)?;
        return state_paths(&state);
    }
    Ok(PlatformPaths {
        install_dir: dir,
        ..defaults
    })
}

/// Cofre deixado por uma beta.1/beta.2 já desinstalada, quando uma instalação nova no
/// caminho padrão o ignoraria.
pub fn orphan_legacy_data_dir(platform: TargetPlatform) -> Result<Option<PathBuf>> {
    let new = platform.default_paths()?.data_dir;
    let old = platform.legacy_paths()?.data_dir;
    let found = !new.join(INITIAL_ENV_FILE).exists() && vault_files::is_vault(&old);
    Ok(found.then_some(old))
}

fn ensure_initial_env_file(env_path: &Path, install_dir: &Path, data_dir: &Path) -> Result<bool> {
    if let Ok(meta) = fs::symlink_metadata(env_path) {
        if meta.file_type().is_symlink() {
            return Err(InstallerError::UnsafePath {
                path: env_path.display().to_string(),
                reason: "atrium.env não pode ser um link simbólico".to_string(),
            });
        }
        if !meta.is_file() {
            return Err(InstallerError::UnsafePath {
                path: env_path.display().to_string(),
                reason: "atrium.env existente não é um arquivo regular".to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o7777 != 0o600 {
                crate::fs_safe::set_unix_permissions(env_path, 0o600)?;
            }
        }
        // Já existe: preserva chaves e cofre existentes sem sobrescrever!
        return Ok(false);
    }

    let install_dir_str = install_dir.display().to_string();
    let data_dir_str = data_dir.display().to_string();
    for (label, value) in [
        ("install_dir", &install_dir_str),
        ("data_dir", &data_dir_str),
    ] {
        if value.chars().any(|c| c.is_control()) {
            return Err(InstallerError::UnsafePath {
                path: value.clone(),
                reason: format!("caracteres de controle não são permitidos em {label}"),
            });
        }
    }

    let encryption_key = random_hex(32)?;
    let session_secret = random_hex(32)?;
    let content = format!(
        "{}\
         # NÃO compartilhe este arquivo nem o versione no git.\n\
         ATRIUM_HOST=127.0.0.1\n\
         ATRIUM_INSTALL_DIR={install_dir_str}\n\
         ATRIUM_DATA_DIR={data_dir_str}\n\
         ATRIUM_ENCRYPTION_KEY={encryption_key}\n\
         ATRIUM_SESSION_SECRET={session_secret}\n",
        vault_files::ENV_HEADER
    );
    write_file_atomic(env_path, content.as_bytes(), Some(0o600))?;
    Ok(true)
}

fn verify_release_files(release_dir: &Path, binary_rel: &str, ui_rel: &str) -> Result<()> {
    for path in [
        release_dir.join(binary_rel),
        release_dir.join(ui_rel).join("index.html"),
    ] {
        if !fs::symlink_metadata(&path).is_ok_and(|meta| meta.is_file()) {
            return Err(InstallerError::Archive(format!(
                "pacote incompleto: '{}' ausente",
                path.strip_prefix(release_dir).unwrap_or(&path).display()
            )));
        }
    }
    Ok(())
}

/// Atualiza o link `install_dir/current` atomicamente em Unix (no-op em Windows, onde
/// `current-version.txt` + `install-state.json` + launcher garantem troca sem lock NTFS).
#[cfg(unix)]
pub(crate) fn update_current_link(install_dir: &Path, active_version: &str) -> Result<()> {
    use std::os::unix::fs::symlink;
    let target = PathBuf::from("releases").join(active_version);
    let tmp_link = install_dir.join(format!(".current.tmp-{}", random_hex(6)?));
    let final_link = install_dir.join("current");
    symlink(&target, &tmp_link).map_err(|e| InstallerError::io(&tmp_link, e))?;
    if let Err(err) = fs::rename(&tmp_link, &final_link) {
        let _ = fs::remove_file(&tmp_link);
        return Err(InstallerError::io(&final_link, err));
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn update_current_link(_install_dir: &Path, _active_version: &str) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aviso_de_pasta_preservada_distingue_vazia_de_itens_alheios() {
        let tmp = tempfile::tempdir().unwrap();
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "acesso negado");

        let vazia = preserved_install_dir_warning(tmp.path(), &error);
        assert!(vazia.contains("ficou vazia"), "{vazia}");
        assert!(vazia.contains("acesso negado"), "{vazia}");
        assert!(!vazia.contains("tem itens"), "{vazia}");
        assert!(!vazia.ends_with(": "), "{vazia}");

        fs::write(tmp.path().join("notas.txt"), "do usuario").unwrap();
        fs::write(tmp.path().join("foto.jpg"), "do usuario").unwrap();
        let alheia = preserved_install_dir_warning(tmp.path(), &error);
        assert!(
            alheia.contains("tem itens que não são do ATRIUM"),
            "{alheia}"
        );
        assert!(alheia.contains("foto.jpg, notas.txt"), "{alheia}");
        assert!(!alheia.contains("ficou vazia"), "{alheia}");
    }

    #[test]
    fn remover_pasta_ja_ausente_conta_como_removida() {
        let tmp = tempfile::tempdir().unwrap();
        let ausente = tmp.path().join("ja-foi");
        assert!(remove_install_dir(&ausente).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn env_existente_com_permissao_aberta_e_restrito_a_0600() {
        use std::os::unix::fs::PermissionsExt;
        let original = "ATRIUM_ENCRYPTION_KEY=valor-sintetico\n";
        for mode in [0o644, 0o666, 0o700, 0o400, 0o1600] {
            let tmp = tempfile::tempdir().unwrap();
            let env = tmp.path().join("atrium.env");
            fs::write(&env, original).unwrap();
            fs::set_permissions(&env, fs::Permissions::from_mode(mode)).unwrap();

            let created = ensure_initial_env_file(&env, tmp.path(), tmp.path()).unwrap();
            assert!(!created);
            assert_eq!(fs::read_to_string(&env).unwrap(), original);
            assert_eq!(
                fs::metadata(&env).unwrap().permissions().mode() & 0o7777,
                0o600,
                "modo inicial {mode:o}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn env_existente_que_e_symlink_e_recusado() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real.env");
        fs::write(&real, "ATRIUM_ENCRYPTION_KEY=valor-sintetico\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
        let link = tmp.path().join("atrium.env");
        symlink(&real, &link).unwrap();

        let err = ensure_initial_env_file(&link, tmp.path(), tmp.path())
            .expect_err("symlink deve ser recusado");
        assert!(matches!(err, InstallerError::UnsafePath { .. }), "{err:?}");
        assert_eq!(
            fs::metadata(&real).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }
}
