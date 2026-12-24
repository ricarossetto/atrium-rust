//! Motor de instalação ponta a ponta, estado persistido e desinstalação limpa.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::archive::{extract_bundle_unchecked_hash, extract_verified_bundle};
use crate::error::{InstallerError, Result};
use crate::fs_safe::{
    ensure_dir_no_symlink, random_hex, reject_symlinks_in_path, utc_now_iso8601,
    validate_safe_rel_path, write_file_atomic,
};
use crate::manifest::{validate_sha256_hex, TrustedPublicKey, EMBEDDED_RELEASE_PUBLIC_KEYS};
use crate::os_integration::{
    commit_integration, plan_integration, render_os_integration, GeneratedIntegrationFile,
    IntegrationPlan, IntegrationSpec, LINUX_DESKTOP_FILE, LINUX_SERVICE_FILE,
    WINDOWS_AUTOSTART_PS1, WINDOWS_REGISTER_PS1, WINDOWS_START_CMD, WINDOWS_UNINSTALL_PS1,
};
use crate::ownership::{Owner, Ownership};
use crate::platform::{same_path, OsFamily, PlatformPaths, TargetPlatform};
use crate::timestamp::sanitize_iso8601_utc;
use crate::updater::{
    clamp_check_interval_minutes, default_binary_health_probe, download_artifact_bytes,
    fetch_and_verify_manifest, update_feed_for_channel, DEFAULT_CHECK_INTERVAL_MINUTES,
};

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
    let existing = config.paths.install_dir.join(INSTALL_STATE_FILE).exists();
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
pub fn load_install_state(install_dir: &Path) -> Result<InstallState> {
    let state_path = install_dir.join(INSTALL_STATE_FILE);
    reject_symlinks_in_path(&state_path)?;
    let bytes = match fs::read(&state_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(InstallerError::NotInstalled(install_dir.to_path_buf()));
        }
        Err(error) => return Err(InstallerError::io(&state_path, error)),
    };
    let mut state: InstallState = serde_json::from_slice(&bytes)
        .map_err(|e| InstallerError::json("install-state.json", e))?;
    if state.schema_version != INSTALL_STATE_SCHEMA_VERSION {
        return Err(InstallerError::InvalidState(format!(
            "schema_version '{}' não suportada em install-state.json",
            state.schema_version
        )));
    }
    // Datas inválidas não podem derrubar status/update/uninstall: voltam ao instante
    // real quando possível ou assumem a outra data do estado.
    let installed_at = sanitize_iso8601_utc(&state.installed_at);
    let updated_at = sanitize_iso8601_utc(&state.updated_at);
    state.installed_at = installed_at
        .clone()
        .or_else(|| updated_at.clone())
        .unwrap_or_else(utc_now_iso8601);
    state.updated_at = updated_at.unwrap_or_else(|| state.installed_at.clone());
    Ok(state)
}

/// Persiste `InstallState` e o ponteiro `current-version.txt` atomicamente.
pub fn save_install_state_atomic(install_dir: &Path, state: &InstallState) -> Result<()> {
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
    if same_path(
        config.platform,
        &config.paths.install_dir,
        &config.paths.data_dir,
    ) {
        return Err(InstallerError::Config(
            "install_dir e data_dir devem ser diretórios separados para proteger o cofre"
                .to_string(),
        ));
    }

    // Estado ilegível interrompe: tratá-lo como instalação nova perderia o histórico.
    let existing_state = match load_install_state(&config.paths.install_dir) {
        Ok(state) => Some(state),
        Err(InstallerError::NotInstalled(_)) => None,
        Err(error) => return Err(error),
    };
    let mut paths = config.paths.clone();
    if let Some(state) = &existing_state {
        if !same_path(config.platform, &state.data_dir, &paths.data_dir) {
            return Err(InstallerError::Config(format!(
                "a instalação em '{}' usa os dados de '{}'; informe esse --data-dir ou escolha \
                 outro --install-dir",
                state.install_dir.display(),
                state.data_dir.display()
            )));
        }
        if same_path(config.platform, &state.install_dir, &paths.install_dir) {
            paths.install_dir.clone_from(&state.install_dir);
        }
        paths.data_dir.clone_from(&state.data_dir);
    }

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

    let install_dir_existed = paths.install_dir.exists();
    let result = install_verified(config, &paths, existing_state.as_ref(), local_sha256);
    if result.is_err() && !install_dir_existed {
        // Recusada antes de instalar: remove só os diretórios vazios criados agora.
        for dir in [
            paths.install_dir.join("updates"),
            paths.install_dir.join("releases"),
            paths.install_dir.clone(),
        ] {
            let _ = fs::remove_dir(dir);
        }
    }
    result
}

fn install_verified(
    config: &InstallConfig,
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
    let updates_dir = paths.install_dir.join("updates");
    ensure_dir_no_symlink(&updates_dir, None)?;
    let staging = RemoveOnDrop(updates_dir.join(format!("install-staging-{}", random_hex(6)?)));
    let staging_dir = &staging.0;
    ensure_dir_no_symlink(staging_dir, None)?;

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
        paths,
        existing_state,
        staging_dir,
        version,
        final_binary_rel,
        final_ui_rel,
        writes,
        carried,
        warnings,
    } = finish;
    let state = next_state(config, paths, existing_state, &version, &writes, carried);

    // 4. Trocar a versão. A pasta substituída (reinstalação) fica guardada até o fim.
    ensure_dir_no_symlink(&paths.install_dir.join("releases"), None)?;
    let release_dir = release_dir_for(&paths.install_dir, &version);
    let replaced = RemoveOnDrop(staging_dir.with_extension("replaced"));
    let had_release = release_dir.exists();
    if had_release {
        reject_symlinks_in_path(&release_dir)?;
        fs::rename(&release_dir, &replaced.0).map_err(|e| InstallerError::io(&release_dir, e))?;
    }
    let restore_release = || {
        let _ = fs::remove_dir_all(&release_dir);
        if had_release {
            let _ = fs::rename(&replaced.0, &release_dir);
        }
    };
    if let Err(error) = fs::rename(staging_dir, &release_dir) {
        restore_release();
        return Err(InstallerError::io(&release_dir, error));
    }

    // 5. Configuração inicial, integração e, por último, o estado que ativa a versão.
    let env_file_path = paths.data_dir.join(INITIAL_ENV_FILE);
    let data_dir_existed = paths.data_dir.exists();
    let mut env_file_created = false;
    let outcome = (|| {
        ensure_dir_no_symlink(&paths.data_dir, Some(0o700))?;
        env_file_created =
            ensure_initial_env_file(&env_file_path, &paths.install_dir, &paths.data_dir)?;
        let undo = commit_integration(&writes)?;
        let saved = save_install_state_atomic(&paths.install_dir, &state)
            .and_then(|()| load_install_state(&paths.install_dir).map(|_| ()));
        if saved.is_err() {
            undo.rollback();
            match existing_state {
                Some(previous) => {
                    let _ = save_install_state_atomic(&paths.install_dir, previous);
                }
                None => {
                    for name in [INSTALL_STATE_FILE, CURRENT_VERSION_FILE, "current"] {
                        let _ = fs::remove_file(paths.install_dir.join(name));
                    }
                }
            }
        }
        saved
    })();
    if let Err(error) = outcome {
        restore_release();
        if env_file_created {
            let _ = fs::remove_file(&env_file_path);
        }
        if !data_dir_existed {
            let _ = fs::remove_dir(&paths.data_dir);
        }
        return Err(error);
    }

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
    let plan = plan_script_refresh(&state, running_version)?;
    let undo = commit_integration(&plan.writes)?;
    if state.track_managed(&plan.writes) {
        if let Err(error) = save_install_state_atomic(install_dir, &state) {
            undo.rollback();
            return Err(error);
        }
    }
    Ok(plan
        .conflicts
        .into_iter()
        .map(|conflict| conflict.into_warning())
        .collect())
}

impl InstallState {
    /// Registra os artefatos gravados; devolve se algo mudou.
    pub(crate) fn track_managed(&mut self, files: &[GeneratedIntegrationFile]) -> bool {
        let before = self.managed_files.len();
        for file in files {
            if !self.managed_files.contains(&file.path) {
                self.managed_files.push(file.path.clone());
            }
        }
        self.managed_files.len() != before
    }
}

/// Apaga o diretório ao sair de escopo, inclusive em erro.
struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Remove a instalação do ATRIUM. Preserva `data_dir` (cofre e banco do usuário) por
/// padrão; só o apaga quando `purge_data == true` for informado explicitamente.
///
/// Remove apenas o que o instalador criou: artefatos com posse comprovada e as entradas
/// conhecidas de `install_dir`. Qualquer outro arquivo é preservado e vira aviso.
pub fn uninstall(install_dir: &Path, purge_data: bool) -> Result<UninstallReport> {
    reject_symlinks_in_path(install_dir)?;
    let state = load_install_state(install_dir)?;
    if !same_path(state.platform, &state.install_dir, install_dir) {
        return Err(InstallerError::InvalidState(format!(
            "estado de instalação aponta para outro diretório ('{}')",
            state.install_dir.display()
        )));
    }
    if purge_data && same_path(state.platform, &state.data_dir, install_dir) {
        return Err(InstallerError::InvalidState(
            "diretório de dados não pode ser o mesmo da instalação".to_string(),
        ));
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
    let removing = install_dir.join(format!("{REMOVING_PREFIX}{}", random_hex(6)?));
    let renamed = releases.exists();
    if renamed {
        fs::rename(&releases, &removing).map_err(|error| {
            InstallerError::InvalidState(format!(
                "não foi possível remover '{}' ({error}); feche o ATRIUM e tente de novo. Nada \
                 foi removido",
                releases.display()
            ))
        })?;
    }
    if cfg!(windows) && state.platform.os_family() == OsFamily::Windows {
        if let Err(error) = remove_windows_integration(&state) {
            if renamed {
                let _ = fs::rename(&removing, &releases);
            }
            return Err(error);
        }
    }

    let mut removed_managed = Vec::new();
    for path in owned {
        if let Some(parent) = path.parent() {
            reject_symlinks_in_path(parent)?;
        }
        fs::remove_file(&path).map_err(|e| InstallerError::io(&path, e))?;
        remove_empty_app_bundle_dirs(&path);
        removed_managed.push(path);
    }

    // O estado sai por último: se algo falhar antes, a desinstalação pode ser repetida.
    for entry in fs::read_dir(install_dir).map_err(|e| InstallerError::io(install_dir, e))? {
        let entry = entry.map_err(|e| InstallerError::io(install_dir, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if name == "updates" || name.starts_with(REMOVING_PREFIX) {
            reject_symlinks_in_path(&path)?;
            fs::remove_dir_all(&path).map_err(|e| InstallerError::io(&path, e))?;
        }
    }
    for name in ["current", CURRENT_VERSION_FILE, INSTALL_STATE_FILE] {
        let path = install_dir.join(name);
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(InstallerError::io(&path, error)),
        }
    }
    let removed_install_dir = fs::remove_dir(install_dir).is_ok();
    if !removed_install_dir {
        warnings.push(format!(
            "a pasta '{}' tem arquivos que não são do ATRIUM e foi preservada",
            install_dir.display()
        ));
    }

    let mut data_purged = false;
    if purge_data && state.data_dir.exists() {
        reject_symlinks_in_path(&state.data_dir)?;
        fs::remove_dir_all(&state.data_dir).map_err(|e| InstallerError::io(&state.data_dir, e))?;
        data_purged = true;
    }

    Ok(UninstallReport {
        install_dir: install_dir.to_path_buf(),
        data_dir: Some(state.data_dir),
        data_purged,
        removed_managed_files: removed_managed,
        removed_install_dir,
        warnings,
    })
}

/// Prefixo da pasta de versões já separada para remoção.
const REMOVING_PREFIX: &str = "releases.removing-";

/// Sobe a partir de um arquivo removido apagando só diretórios vazios, até a raiz `.app`.
fn remove_empty_app_bundle_dirs(file: &Path) {
    let is_app = |dir: &Path| dir.extension().is_some_and(|ext| ext == "app");
    if !file.ancestors().skip(1).any(is_app) {
        return;
    }
    for dir in file.ancestors().skip(1) {
        if fs::remove_dir(dir).is_err() || is_app(dir) {
            break;
        }
    }
}

/// Remove atalhos, início automático e registro desta instalação com o mesmo
/// `uninstall-atrium.ps1` do desinstalador `.cmd`, gerado agora: a cópia em disco pode
/// ser de uma versão antiga.
fn remove_windows_integration(state: &InstallState) -> Result<()> {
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
    let path = state
        .install_dir
        .join("updates")
        .join(format!("uninstall-{}.ps1", random_hex(6)?));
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
    let _ = fs::remove_file(&path);
    let output = output.map_err(|e| InstallerError::io(powershell, e))?;
    if output.status.success() {
        return Ok(());
    }
    Err(InstallerError::InvalidState(format!(
        "não foi possível remover atalhos e registro; nada foi removido: {}",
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
    let has_state = |dir: &Path| dir.join(INSTALL_STATE_FILE).exists();
    let dir = match install_dir {
        Some(dir) => dir.to_path_buf(),
        None if !has_state(&defaults.install_dir) && has_state(&legacy.install_dir) => {
            legacy.install_dir
        }
        None => defaults.install_dir.clone(),
    };
    if has_state(&dir) {
        return state_paths(&load_install_state(&dir)?);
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
    let found = !new.join(INITIAL_ENV_FILE).exists() && old.join(INITIAL_ENV_FILE).exists();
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
        "# Configuração local gerada automaticamente pelo instalador ATRIUM\n\
         # NÃO compartilhe este arquivo nem o versione no git.\n\
         ATRIUM_HOST=127.0.0.1\n\
         ATRIUM_INSTALL_DIR={install_dir_str}\n\
         ATRIUM_DATA_DIR={data_dir_str}\n\
         ATRIUM_ENCRYPTION_KEY={encryption_key}\n\
         ATRIUM_SESSION_SECRET={session_secret}\n"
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
