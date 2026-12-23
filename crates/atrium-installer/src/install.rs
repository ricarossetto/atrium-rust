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
use crate::os_integration::{apply_os_integration, IntegrationSpec};
use crate::platform::{PlatformPaths, TargetPlatform};
use crate::updater::{
    clamp_check_interval_minutes, download_artifact_bytes, fetch_and_verify_manifest,
    DEFAULT_CHECK_INTERVAL_MINUTES,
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
    pub installed_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back_from: Option<String>,
    #[serde(default)]
    pub managed_files: Vec<PathBuf>,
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
    let bytes = fs::read(&state_path).map_err(|e| InstallerError::io(&state_path, e))?;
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
pub fn install(config: &InstallConfig) -> Result<InstallReport> {
    if config.paths.install_dir == config.paths.data_dir {
        return Err(InstallerError::Config(
            "install_dir e data_dir devem ser diretórios separados para proteger o cofre"
                .to_string(),
        ));
    }
    if config.channel != "stable" && config.channel != "beta" {
        return Err(InstallerError::Config(format!(
            "canal inválido '{}': use 'stable' ou 'beta'",
            config.channel
        )));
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

    // Passo 1: validar e criar diretórios com proteção anti-symlink e permissões estritas em data_dir.
    ensure_dir_no_symlink(&config.paths.install_dir, None)?;
    ensure_dir_no_symlink(&config.paths.install_dir.join("releases"), None)?;
    ensure_dir_no_symlink(&config.paths.install_dir.join("updates"), None)?;
    ensure_dir_no_symlink(&config.paths.data_dir, Some(0o700))?;

    let existing_state = load_install_state(&config.paths.install_dir).ok();

    // Passo 2: obter payload e extrair em `install_dir/releases/<version>/`.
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

    // Extrai primeiro em staging isolado para descobrir versão de `bundle-meta.json` se necessário.
    let staging_name = format!("install-staging-{}", random_hex(6)?);
    let staging_dir = config.paths.install_dir.join("updates").join(staging_name);
    ensure_dir_no_symlink(&staging_dir, None)?;

    let extract_result = match expected_sha256.as_deref() {
        Some(hash) => extract_verified_bundle(&zip_bytes, hash, &staging_dir),
        None => extract_bundle_unchecked_hash(&zip_bytes, &staging_dir),
    };
    let extracted = match extract_result {
        Ok(res) => res,
        Err(err) => {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }
    };

    let version = resolved_version
        .or_else(|| extracted.metadata.as_ref().and_then(|m| m.version.clone()))
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    if Version::parse(&version).is_err() {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(InstallerError::Config(format!(
            "versão de instalação não é SemVer válido: '{version}'"
        )));
    }

    let is_remote_manifest = matches!(config.source, InstallSource::RemoteManifest { .. });
    let (final_binary_rel, final_ui_rel) = if is_remote_manifest {
        if let Some(meta) = extracted.metadata.as_ref() {
            if meta.binary_rel_path != binary_rel_path || meta.ui_dir_rel_path != ui_dir_rel_path {
                let _ = fs::remove_dir_all(&staging_dir);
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
    if let Err(err) = validate_safe_rel_path(&final_binary_rel)
        .and_then(|_| validate_safe_rel_path(&final_ui_rel))
    {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(err);
    }

    let release_dir = release_dir_for(&config.paths.install_dir, &version);
    if release_dir.exists() {
        reject_symlinks_in_path(&release_dir)?;
        fs::remove_dir_all(&release_dir).map_err(|e| InstallerError::io(&release_dir, e))?;
    }
    if let Err(err) = fs::rename(&staging_dir, &release_dir) {
        let _ = fs::remove_dir_all(&staging_dir);
        return Err(InstallerError::io(&release_dir, err));
    }

    // Passo 4: gerar configuração inicial em `data_dir/atrium.env` sem jamais sobrescrever existente!
    let env_file_path = config.paths.data_dir.join(INITIAL_ENV_FILE);
    let env_file_created = ensure_initial_env_file(
        &env_file_path,
        &config.paths.install_dir,
        &config.paths.data_dir,
    )?;

    // Passo 5: instalar integração nativa do SO.
    let integration_spec = IntegrationSpec {
        platform: config.platform,
        version: version.clone(),
        paths: config.paths.clone(),
        create_shortcuts: config.create_shortcuts,
        install_service: config.install_service,
    };
    let managed_files = apply_os_integration(&integration_spec)?;

    // Passo 3 + estado: trocar ponteiro de versão ativa atomicamente.
    let now = utc_now_iso8601();
    let previous_version = existing_state.as_ref().and_then(|prev| {
        if prev.active_version != version {
            Some(prev.active_version.clone())
        } else {
            prev.previous_version.clone()
        }
    });
    let installed_at = existing_state
        .as_ref()
        .map(|prev| prev.installed_at.clone())
        .unwrap_or_else(|| now.clone());

    let feed_url = config
        .update_feed_url
        .clone()
        .or_else(|| match &config.source {
            InstallSource::RemoteManifest { feed_url, .. } => Some(feed_url.clone()),
            InstallSource::LocalBundle { .. } => existing_state
                .as_ref()
                .and_then(|s| s.update_feed_url.clone()),
        });
    let trusted_keys = if !config.trusted_public_keys.is_empty() {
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
            .as_ref()
            .map(|s| s.trusted_public_keys.clone())
            .unwrap_or_default()
    };

    let check_interval = if config.check_interval_minutes == 0 {
        DEFAULT_CHECK_INTERVAL_MINUTES
    } else {
        clamp_check_interval_minutes(config.check_interval_minutes)
    };

    let state = InstallState {
        schema_version: INSTALL_STATE_SCHEMA_VERSION,
        platform: config.platform,
        active_version: version.clone(),
        previous_version,
        channel: config.channel.clone(),
        auto_update_enabled: config.auto_update_enabled,
        update_feed_url: feed_url,
        check_interval_minutes: check_interval,
        trusted_public_keys: trusted_keys,
        install_dir: config.paths.install_dir.clone(),
        data_dir: config.paths.data_dir.clone(),
        installed_at,
        updated_at: now,
        last_error: None,
        rolled_back_from: None,
        managed_files: managed_files.clone(),
    };
    save_install_state_atomic(&config.paths.install_dir, &state)?;

    // Passo 6: verificação pós-instalação.
    let binary_path = release_dir.join(&final_binary_rel);
    let ui_index_path = release_dir.join(&final_ui_rel).join("index.html");
    verify_post_install(&config.paths.install_dir, &binary_path, &ui_index_path)?;

    Ok(InstallReport {
        version,
        platform: config.platform,
        install_dir: config.paths.install_dir.clone(),
        data_dir: config.paths.data_dir.clone(),
        release_dir,
        binary_path,
        ui_index_path,
        env_file_path,
        env_file_created,
        managed_files,
        state,
    })
}

/// Remove a instalação do ATRIUM. Preserva `data_dir` (cofre e banco do usuário) por padrão;
/// só remove `data_dir` quando `purge_data == true` for informado explicitamente.
pub fn uninstall(install_dir: &Path, purge_data: bool) -> Result<UninstallReport> {
    reject_symlinks_in_path(install_dir)?;
    let state = load_install_state(install_dir).ok();
    let mut removed_managed = Vec::new();

    if let Some(ref st) = state {
        for managed in &st.managed_files {
            if let Ok(meta) = fs::symlink_metadata(managed) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    reject_symlinks_in_path(managed)?;
                    let _ = fs::remove_dir_all(managed);
                } else {
                    if let Some(parent) = managed.parent() {
                        reject_symlinks_in_path(parent)?;
                    }
                    let _ = fs::remove_file(managed);
                }
                removed_managed.push(managed.clone());
            }
        }
    }

    let removed_install_dir = if install_dir.exists() {
        fs::remove_dir_all(install_dir).map_err(|e| InstallerError::io(install_dir, e))?;
        true
    } else {
        false
    };

    let data_dir = state.as_ref().map(|s| s.data_dir.clone());
    let mut data_purged = false;
    if purge_data {
        if let Some(ref dir) = data_dir {
            if dir.exists() {
                reject_symlinks_in_path(dir)?;
                fs::remove_dir_all(dir).map_err(|e| InstallerError::io(dir, e))?;
                data_purged = true;
            }
        }
    }

    Ok(UninstallReport {
        install_dir: install_dir.to_path_buf(),
        data_dir,
        data_purged,
        removed_managed_files: removed_managed,
        removed_install_dir,
    })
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

fn verify_post_install(install_dir: &Path, binary_path: &Path, ui_index_path: &Path) -> Result<()> {
    let bin_meta =
        fs::symlink_metadata(binary_path).map_err(|e| InstallerError::io(binary_path, e))?;
    if !bin_meta.is_file() {
        return Err(InstallerError::InvalidState(format!(
            "verificação pós-instalação falhou: binário ausente em {}",
            binary_path.display()
        )));
    }
    let ui_meta =
        fs::symlink_metadata(ui_index_path).map_err(|e| InstallerError::io(ui_index_path, e))?;
    if !ui_meta.is_file() {
        return Err(InstallerError::InvalidState(format!(
            "verificação pós-instalação falhou: ui-dist/index.html ausente em {}",
            ui_index_path.display()
        )));
    }
    let _ = load_install_state(install_dir)?;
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
