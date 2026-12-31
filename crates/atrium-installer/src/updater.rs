//! Subsistema de auto-updater fail-closed com troca atômica de versão e rollback automático.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::archive::extract_verified_bundle;
use crate::error::{sanitize_url_for_display, sanitize_urls_in_text, InstallerError, Result};
use crate::fs_safe::{
    ensure_dir_no_symlink, reject_symlinks_in_path, remove_dir_all_with_retry, rename_with_retry,
    utc_now_iso8601, write_file_atomic,
};
use crate::guard;
use crate::install::{
    load_install_state, plan_script_refresh, release_dir_for, write_install_state, InstallState,
};
use crate::manifest::{
    extract_url_host_and_port, is_forbidden_ip, validate_release_url,
    verify_signed_manifest_with_options, ArtifactEntry, ReleaseManifest, SignedReleaseManifest,
    TrustedPublicKey, VerifyOptions, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
};
use crate::os_integration::commit_integration;
use crate::platform::TargetPlatform;
use crate::recovery::{self, OperationLock, Workdir};

/// Intervalo mínimo permitido entre verificações automáticas (15 minutos).
pub const MIN_CHECK_INTERVAL_MINUTES: u64 = 15;

/// Intervalo máximo permitido entre verificações automáticas (7 dias = 10080 minutos).
pub const MAX_CHECK_INTERVAL_MINUTES: u64 = 10_080;

/// Intervalo padrão de verificação automática (6 horas = 360 minutos).
pub const DEFAULT_CHECK_INTERVAL_MINUTES: u64 = 360;

/// Feed fixo do canal estável (aponta para o último release estável publicado).
pub const DEFAULT_STABLE_UPDATE_FEED_URL: &str =
    "https://github.com/ricarossetto/atrium-rust/releases/latest/download/manifest.signed.json";

/// API pública de releases do GitHub usada para descobrir a release móvel mais
/// recente (em especial pré-releases beta, sem pinar a tag instalada). A resposta
/// da API é apenas usada para escolher uma tag SemVer e montar a URL oficial do
/// manifesto; a autenticidade continua vindo da assinatura Ed25519 do manifesto.
pub const OFFICIAL_RELEASES_API_URL: &str =
    "https://api.github.com/repos/ricarossetto/atrium-rust/releases?per_page=5";

const RELEASES_API_PAGE_SIZE: usize = 5;
const MAX_RELEASES_API_PAGES: usize = 6;
const MAX_RELEASES_API_PAGE_BYTES: u64 = 1024 * 1024;
const MAX_RELEASES_API_TOTAL_BYTES: u64 = 4 * 1024 * 1024;
const RELEASES_API_TIMEOUT: Duration = Duration::from_secs(30);

/// Feed oficial da versão/canal instalado. No canal beta (pré-release), o
/// manifesto fica preso à tag da versão; no estável, usa o endereço fixo
/// `releases/latest`. A verificação continua exigindo assinatura Ed25519 válida.
pub fn default_update_feed_url(channel: &str, version: &str) -> Option<String> {
    match channel {
        "stable" => Some(DEFAULT_STABLE_UPDATE_FEED_URL.to_string()),
        "beta" => {
            let parsed = Version::parse(version).ok()?;
            if parsed.pre.is_empty() {
                Some(DEFAULT_STABLE_UPDATE_FEED_URL.to_string())
            } else {
                Some(format!(
                    "https://github.com/ricarossetto/atrium-rust/releases/download/v{version}/manifest.signed.json"
                ))
            }
        }
        _ => None,
    }
}

/// Indica se o endereço é um feed oficial do projeto (e não um escolhido pelo usuário).
pub fn is_official_update_feed_url(url: &str) -> bool {
    url == DEFAULT_STABLE_UPDATE_FEED_URL
        || url
            .strip_prefix("https://github.com/ricarossetto/atrium-rust/releases/download/v")
            .and_then(|rest| rest.strip_suffix("/manifest.signed.json"))
            .is_some_and(|version| Version::parse(version).is_ok())
}

/// Feed a usar em `channel`: um feed próprio do usuário é mantido; um feed oficial (ou
/// ausente) passa a ser o oficial do canal.
pub fn update_feed_for_channel(
    current: Option<&str>,
    channel: &str,
    version: &str,
) -> Option<String> {
    match current.map(str::trim).filter(|url| !url.is_empty()) {
        Some(url) if !is_official_update_feed_url(url) => Some(url.to_string()),
        _ => default_update_feed_url(channel, version),
    }
}

#[derive(Debug, serde::Deserialize)]
struct GitHubReleaseEntry {
    tag_name: String,
    #[serde(default)]
    draft: bool,
}

fn release_best_from_body(body: &[u8], best: &mut Option<(Version, String)>) -> Result<usize> {
    let entries: Vec<GitHubReleaseEntry> = serde_json::from_slice(body)
        .map_err(|e| InstallerError::json("API de releases do GitHub", e))?;
    let count = entries.len();
    for entry in entries {
        if entry.draft {
            continue;
        }
        let Some(version_str) = entry.tag_name.strip_prefix('v') else {
            continue;
        };
        let Ok(version) = Version::parse(version_str) else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|(best_version, _)| version > *best_version)
        {
            *best = Some((version, entry.tag_name));
        }
    }
    Ok(count)
}

fn best_release_manifest_url(best: Option<(Version, String)>) -> Result<String> {
    let Some((_, tag)) = best else {
        return Err(InstallerError::InvalidManifest(
            "API de releases não retornou nenhuma release publicada com tag SemVer válida"
                .to_string(),
        ));
    };
    let url = format!(
        "https://github.com/ricarossetto/atrium-rust/releases/download/{tag}/manifest.signed.json"
    );
    validate_release_url(&url, false)?;
    Ok(url)
}

/// Interpreta a lista JSON de releases de uma página e devolve a URL oficial do
/// `manifest.signed.json` da release publicada com maior versão SemVer elegível
/// (ignora rascunhos e tags fora do padrão `v<SemVer>`). A lista não é
/// assinada; serve só para descoberta — o manifesto baixado depois ainda
/// precisa de Ed25519.
pub fn parse_latest_release_manifest_url(body: &[u8]) -> Result<String> {
    let mut best = None;
    release_best_from_body(body, &mut best)?;
    best_release_manifest_url(best)
}

fn releases_api_page_url(api_url: &str, page: usize) -> String {
    if page <= 1 {
        return api_url.to_string();
    }
    let (base, query) = match api_url.split_once('?') {
        Some((base, query)) => (base, query),
        None => (api_url, ""),
    };
    let mut pairs: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("page="))
        .collect();
    let page_pair = format!("page={page}");
    pairs.push(&page_pair);
    format!("{base}?{}", pairs.join("&"))
}

/// Resolve o manifesto da release publicada com maior SemVer elegível a partir
/// de uma URL de API compatível com a lista de releases do GitHub (loopback só
/// em testes). A listagem é paginada em lotes pequenos com tetos por página,
/// total e tempo, para não falhar com descrições/anexos volumosos.
pub fn resolve_latest_release_manifest_url_from_api(
    api_url: &str,
    allow_insecure_loopback_for_tests: bool,
) -> Result<String> {
    validate_release_url(api_url, allow_insecure_loopback_for_tests)?;
    let deadline = Instant::now() + RELEASES_API_TIMEOUT;
    let mut best: Option<(Version, String)> = None;
    let mut total_bytes: u64 = 0;
    for page in 1..=MAX_RELEASES_API_PAGES {
        let page_url = releases_api_page_url(api_url, page);
        validate_release_url(&page_url, allow_insecure_loopback_for_tests)?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(InstallerError::Network {
                url: sanitize_url_for_display(&page_url),
                reason: "tempo limite esgotado ao paginar a lista de releases".to_string(),
            });
        }
        let bytes = http_get_bytes(
            &page_url,
            MAX_RELEASES_API_PAGE_BYTES,
            remaining,
            allow_insecure_loopback_for_tests,
            &[],
        )?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > MAX_RELEASES_API_TOTAL_BYTES {
            return Err(InstallerError::Network {
                url: sanitize_url_for_display(&page_url),
                reason: format!(
                    "listagem de releases excedeu o limite total de {MAX_RELEASES_API_TOTAL_BYTES} bytes"
                ),
            });
        }
        let count = release_best_from_body(&bytes, &mut best)?;
        if count < RELEASES_API_PAGE_SIZE {
            break;
        }
    }
    best_release_manifest_url(best)
}
/// Feed móvel oficial: resolve a release publicada mais recente via API de
/// releases do GitHub (o canal estável continua usando `releases/latest`).
pub fn resolve_latest_release_manifest_url(
    allow_insecure_loopback_for_tests: bool,
) -> Result<String> {
    resolve_latest_release_manifest_url_from_api(
        OFFICIAL_RELEASES_API_URL,
        allow_insecure_loopback_for_tests,
    )
}

/// Timeout de conexão HTTP/HTTPS (10 segundos).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout total para busca de manifesto (30 segundos).
const MANIFEST_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout total para download de artefato `.zip` (180 segundos).
const ARTIFACT_TOTAL_TIMEOUT: Duration = Duration::from_secs(180);

/// Número máximo de redirecionamentos HTTPS seguros seguidos manualmente (ex.: GitHub Releases `302`).
const MAX_REDIRECTS: usize = 5;

/// Hosts oficiais de GitHub Releases aceitos por padrão em redirecionamentos
/// quando `UpdaterConfig::allowed_release_hosts` está vazio.
const DEFAULT_GITHUB_RELEASE_HOSTS: [&str; 4] = [
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "raw.githubusercontent.com",
];

/// Timeout estrito para a sonda de saúde do novo binário (10 segundos).
const HEALTH_PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// Configuração do subsistema de auto-update.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterConfig {
    /// Diretório raiz de instalação do ATRIUM.
    pub install_dir: PathBuf,
    /// URL do feed JSON assinado (`SignedReleaseManifest`). HTTPS obrigatório em produção.
    pub feed_url: String,
    /// Canal de release esperado (`"stable"` ou `"beta"`).
    pub channel: String,
    /// Conjunto de chaves públicas Ed25519 confiáveis.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
    /// Se o auto-update automático está habilitado.
    pub auto_update_enabled: bool,
    /// Intervalo periódico em minutos (limitado entre 15 e 10080).
    pub check_interval_minutes: u64,
    /// Permite HTTP em loopback literal (`127.0.0.1` / `[::1]`) somente em testes.
    #[serde(default)]
    pub allow_insecure_loopback_for_tests: bool,
    /// Versão do atualizador para validar `min_updater_version` (padrão: `CARGO_PKG_VERSION`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater_version: Option<String>,
    /// Allowlist opcional de hosts HTTPS permitidos para feed e redirecionamentos de release.
    /// Quando vazia, aceita o host inicial da requisição e hosts oficiais de GitHub Releases.
    #[serde(default)]
    pub allowed_release_hosts: Vec<String>,
}

/// Resultado de uma verificação de atualização.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum UpdateCheckResult {
    /// Já está na versão mais recente (ou versão remota é igual/inferior — anti-downgrade).
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    /// Existe uma versão SemVer estritamente superior e verificada criptograficamente.
    UpdateAvailable {
        current_version: String,
        new_version: String,
        release_notes: String,
        published_at: String,
        artifact: Box<ArtifactEntry>,
        manifest: Box<ReleaseManifest>,
    },
}

/// Relatório de uma atualização aplicada com sucesso.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateApplyReport {
    pub previous_version: String,
    pub active_version: String,
    pub release_dir: PathBuf,
    pub binary_path: PathBuf,
    pub pruned_versions: Vec<String>,
    /// Arquivos de terceiros preservados e outros avisos para o usuário.
    pub warnings: Vec<String>,
}

/// Relatório de um rollback explícito para a versão anterior.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackReport {
    pub rolled_back_from: String,
    pub restored_version: String,
    pub reason: Option<String>,
}

/// Aplica o clamp seguro `[15, 10080]` ao intervalo de verificação em minutos.
pub const fn clamp_check_interval_minutes(minutes: u64) -> u64 {
    if minutes < MIN_CHECK_INTERVAL_MINUTES {
        MIN_CHECK_INTERVAL_MINUTES
    } else if minutes > MAX_CHECK_INTERVAL_MINUTES {
        MAX_CHECK_INTERVAL_MINUTES
    } else {
        minutes
    }
}

/// Sonda de saúde padrão: executa `<new_binary> --version` em ambiente limpo (`.env_clear()`)
/// com timeout estrito de 10 segundos e confirma saída com código 0.
pub fn default_binary_health_probe(binary_path: &Path) -> Result<()> {
    let mut cmd = Command::new(binary_path);
    cmd.arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        for var in ["SYSTEMROOT", "PATH"] {
            if let Some(val) = std::env::var_os(var) {
                cmd.env(var, val);
            }
        }
    }

    // Outro processo em criação neste instante pode ter herdado o arquivo recém-gravado
    // ainda aberto; ele o solta em seguida.
    let mut attempts = 0;
    let mut child = loop {
        match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            result => {
                break result.map_err(|e| InstallerError::HealthProbeFailed {
                    version: "binário".to_string(),
                    reason: format!("não foi possível iniciar o binário ({})", e.kind()),
                })?
            }
        }
    };

    let deadline = Instant::now() + HEALTH_PROBE_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(InstallerError::HealthProbeFailed {
                    version: "binário".to_string(),
                    reason: format!("binário retornou código de saída não-zero ({status})"),
                });
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(InstallerError::HealthProbeFailed {
                        version: "binário".to_string(),
                        reason: format!(
                            "tempo limite de {}s excedido na verificação de inicialização",
                            HEALTH_PROBE_TIMEOUT.as_secs()
                        ),
                    });
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(InstallerError::HealthProbeFailed {
                    version: "binário".to_string(),
                    reason: format!("falha ao aguardar verificação do binário ({})", e.kind()),
                });
            }
        }
    }
}

/// Valida canal, `min_updater_version`, pré-release no canal estável e
/// anti-downgrade; devolve `Some(candidate)` apenas quando há versão estritamente
/// superior à atual. Compartilhado pelo atualizador CLI e pelo desktop.
pub(crate) fn manifest_version_for_current(
    manifest: &ReleaseManifest,
    channel: &str,
    current_semver: &Version,
    updater_version: Option<&str>,
) -> Result<Option<Version>> {
    // Quem está no canal beta também recebe versões estáveis. O contrário é recusado.
    let channel_matches = channel.is_empty()
        || manifest.channel == channel
        || (channel == "beta" && manifest.channel == "stable");
    if !channel_matches {
        return Err(InstallerError::InvalidManifest(format!(
            "canal do manifesto ('{}') diverge do canal configurado ('{}')",
            manifest.channel, channel
        )));
    }

    if let Some(min_updater) = manifest.min_updater_version.as_deref() {
        let required = Version::parse(min_updater).map_err(|e| {
            InstallerError::InvalidManifest(format!("min_updater_version inválida: {e}"))
        })?;
        let self_ver_str = updater_version.unwrap_or(env!("CARGO_PKG_VERSION"));
        let self_ver = Version::parse(self_ver_str).map_err(|e| {
            InstallerError::Config(format!("updater_version inválida '{self_ver_str}': {e}"))
        })?;
        if self_ver < required {
            return Err(InstallerError::InvalidManifest(format!(
                "atualizador versão {self_ver} é inferior ao mínimo exigido ({required})"
            )));
        }
    }

    let candidate_semver = manifest.parsed_version()?;
    if manifest.channel == "stable" && !candidate_semver.pre.is_empty() {
        return Err(InstallerError::InvalidManifest(format!(
            "versão pré-release '{}' não é permitida no canal 'stable'",
            manifest.version
        )));
    }
    if candidate_semver <= *current_semver {
        Ok(None)
    } else {
        Ok(Some(candidate_semver))
    }
}

/// Consulta o feed de atualizações, verifica a assinatura Ed25519 em modo fail-closed
/// e decide se há atualização disponível (rejeitando downgrades estritamente).
pub fn check_for_update(
    current_version: &str,
    platform: TargetPlatform,
    config: &UpdaterConfig,
) -> Result<UpdateCheckResult> {
    let current_semver = Version::parse(current_version).map_err(|e| {
        InstallerError::InvalidState(format!(
            "versão atual '{current_version}' não é SemVer válido: {e}"
        ))
    })?;

    let manifest = fetch_and_verify_manifest_with_hosts(
        &config.feed_url,
        &config.trusted_public_keys,
        config.allow_insecure_loopback_for_tests,
        &config.allowed_release_hosts,
    )?;
    // Anti-downgrade estrito: somente promove quando candidate > current.
    let Some(candidate_semver) = manifest_version_for_current(
        &manifest,
        &config.channel,
        &current_semver,
        config.updater_version.as_deref(),
    )?
    else {
        let latest_version = manifest.parsed_version()?.to_string();
        return Ok(UpdateCheckResult::UpToDate {
            current_version: current_semver.to_string(),
            latest_version,
        });
    };

    let artifact = manifest
        .artifact_for(platform)
        .ok_or_else(|| {
            InstallerError::InvalidManifest(format!(
                "manifesto {} não contém artefato para plataforma '{}'",
                manifest.version,
                platform.id()
            ))
        })?
        .clone();

    Ok(UpdateCheckResult::UpdateAvailable {
        current_version: current_semver.to_string(),
        new_version: candidate_semver.to_string(),
        release_notes: manifest.release_notes.clone(),
        published_at: manifest.published_at.clone(),
        artifact: Box::new(artifact),
        manifest: Box::new(manifest),
    })
}

/// Remove a release nova (se existir) e devolve ao lugar a pasta que ela substituiu.
/// Retorna `true` quando é seguro apagar o workdir de staging.
fn restore_replaced_release(discarded: Option<&Path>, release_dir: &Path) -> bool {
    match discarded {
        Some(saved) => {
            let _ = remove_dir_all_with_retry(release_dir);
            rename_with_retry(saved, release_dir).is_ok()
        }
        None => {
            let _ = remove_dir_all_with_retry(release_dir);
            true
        }
    }
}

/// Baixa, verifica SHA-256, extrai em `releases/<new_version>`, executa `health_probe`
/// e promove atomicamente. Em caso de falha na sonda de saúde, mantém a versão atual
/// ativa (rollback automático) e registra o erro em `install-state.json`. No Windows, os
/// scripts da pasta do aplicativo são renovados só depois da sonda, com reversão se a
/// promoção falhar.
/// **Nunca** toca em `data_dir`.
pub fn apply_update<F>(
    check_result: &UpdateCheckResult,
    config: &UpdaterConfig,
    health_probe: F,
) -> Result<UpdateApplyReport>
where
    F: Fn(&Path) -> Result<()>,
{
    let (current_version, new_version, artifact) = match check_result {
        UpdateCheckResult::UpToDate {
            current_version, ..
        } => {
            return Err(InstallerError::InvalidState(format!(
                "nenhuma atualização pendente (versão atual: {current_version})"
            )));
        }
        UpdateCheckResult::UpdateAvailable {
            current_version,
            new_version,
            artifact,
            ..
        } => (current_version, new_version, artifact),
    };

    let mut state = load_install_state(&config.install_dir)?;
    let checked = guard::check_installation(&state, &config.install_dir)?;
    let _lock = OperationLock::acquire(&checked)?;
    recovery::recover(&checked)?;
    if state.active_version != *current_version {
        return Err(InstallerError::InvalidState(format!(
            "versão ativa em disco ('{}') diverge da versão verificada ('{current_version}')",
            state.active_version
        )));
    }

    let staging_dir = Workdir::Update(new_version).create(&checked)?;
    let extract_dir = staging_dir.join("extracted");
    ensure_dir_no_symlink(&extract_dir, None)?;
    recovery::step();

    // 1. Download seguro com teto MAX_ARTIFACT_BYTES e validação exata de tamanho.
    let zip_bytes = match download_artifact_bytes_with_hosts(
        &artifact.url,
        artifact.size_bytes,
        config.allow_insecure_loopback_for_tests,
        &config.allowed_release_hosts,
    ) {
        Ok(b) => b,
        Err(err) => {
            recovery::remove_workdir(&staging_dir);
            return Err(err);
        }
    };

    let staged_zip = staging_dir.join("bundle.zip");
    if let Err(err) = write_file_atomic(&staged_zip, &zip_bytes, Some(0o600)) {
        recovery::remove_workdir(&staging_dir);
        return Err(err);
    }

    // 2. Extração verificada (SHA-256 em tempo constante antes de gravar qualquer byte).
    if let Err(err) = extract_verified_bundle(&zip_bytes, &artifact.sha256, &extract_dir) {
        recovery::remove_workdir(&staging_dir);
        return Err(err);
    }

    // 3. Confirma presença de binário e ui-dist/index.html antes da sonda de saúde.
    let staged_binary = extract_dir.join(&artifact.binary_rel_path);
    let staged_ui_index = extract_dir
        .join(&artifact.ui_dir_rel_path)
        .join("index.html");
    if !staged_binary.is_file() || !staged_ui_index.is_file() {
        recovery::remove_workdir(&staging_dir);
        return Err(InstallerError::Archive(format!(
            "bundle da versão {new_version} incompleto (binário ou ui-dist/index.html ausente)"
        )));
    }

    // 4. Move para `install_dir/releases/<new_version>/` e executa health_probe antes de promover.
    let release_dir = release_dir_for(&config.install_dir, new_version);
    let mut discarded = None;
    if release_dir.exists() {
        reject_symlinks_in_path(&release_dir)?;
        // Sai inteira, por `rename`: ela pode ser a versão anterior, usada no rollback.
        let saved = staging_dir.join("substituida");
        rename_with_retry(&release_dir, &saved).map_err(|e| InstallerError::io(&release_dir, e))?;
        discarded = Some(saved);
    }
    recovery::step();
    ensure_dir_no_symlink(&config.install_dir.join("releases"), None)?;
    if let Err(err) = rename_with_retry(&extract_dir, &release_dir) {
        if restore_replaced_release(discarded.as_deref(), &release_dir) {
            recovery::remove_workdir(&staging_dir);
        }
        return Err(InstallerError::io(&release_dir, err));
    }
    recovery::step();

    let new_binary_path = release_dir.join(&artifact.binary_rel_path);
    if let Err(probe_err) = health_probe(&new_binary_path) {
        // Rollback automático: mantém active_version anterior, remove release reprovada,
        // restaura a pasta substituída (se havia) e registra motivo sanitizado.
        if restore_replaced_release(discarded.as_deref(), &release_dir) {
            recovery::remove_workdir(&staging_dir);
        }
        let sanitized_reason = format!(
            "A versão {new_version} não passou na verificação de inicialização; a versão anterior foi mantida."
        );
        let probe_detail = match &probe_err {
            InstallerError::HealthProbeFailed { reason, .. } => reason.clone(),
            _ => sanitized_reason.clone(),
        };
        state.last_error = Some(sanitized_reason);
        state.rolled_back_from = Some(new_version.clone());
        state.updated_at = utc_now_iso8601();
        let _ = write_install_state(&config.install_dir, &state);
        return Err(InstallerError::HealthProbeFailed {
            version: new_version.clone(),
            reason: probe_detail,
        });
    }

    // 5. Scripts do Windows e promoção atômica (nunca toca em data_dir!).
    let committed = plan_script_refresh(&state, new_version)
        .and_then(|plan| commit_integration(&plan.writes).map(|undo| (plan, undo)));
    let (plan, undo) = match committed {
        Ok(done) => done,
        Err(error) => {
            if restore_replaced_release(discarded.as_deref(), &release_dir) {
                recovery::remove_workdir(&staging_dir);
            }
            return Err(error);
        }
    };
    let before = state.clone();
    state.track_managed(&plan.writes);
    let previous = state.active_version.clone();
    state.previous_version = Some(previous.clone());
    state.active_version = new_version.clone();
    state.updated_at = utc_now_iso8601();
    state.last_error = None;
    state.rolled_back_from = None;
    state.auto_update_enabled = config.auto_update_enabled;
    state.check_interval_minutes = clamp_check_interval_minutes(config.check_interval_minutes);
    state.update_feed_url = Some(config.feed_url.clone());

    if let Err(save_err) = write_install_state(&config.install_dir, &state) {
        // Se a promoção falhar, desfaz os scripts e restaura o estado anterior.
        undo.rollback();
        state = before;
        state.last_error = Some(format!(
            "Falha ao promover a versão {new_version}; estado anterior restaurado."
        ));
        state.rolled_back_from = Some(new_version.clone());
        let _ = write_install_state(&config.install_dir, &state);
        if restore_replaced_release(discarded.as_deref(), &release_dir) {
            recovery::remove_workdir(&staging_dir);
        }
        return Err(save_err);
    }

    let pruned_versions = prune_old_releases(&config.install_dir, &state)?;
    recovery::clean_updates(&checked);

    Ok(UpdateApplyReport {
        previous_version: previous,
        active_version: new_version.clone(),
        release_dir,
        binary_path: new_binary_path,
        pruned_versions,
        warnings: plan
            .conflicts
            .into_iter()
            .map(|conflict| conflict.into_warning())
            .collect(),
    })
}

/// Restaura atomicamente a versão anterior registrada em `install-state.json`.
pub fn rollback_to_previous(install_dir: &Path, reason: Option<&str>) -> Result<RollbackReport> {
    let mut state = load_install_state(install_dir)?;
    let checked = guard::check_installation(&state, install_dir)?;
    // A beta.2 não limpa trava de PID morto no Windows: depois de um encerramento
    // forçado, o rollback precisa devolver o cofre sem essa sobra para que ela abra.
    // Falha fechada: conteúdo inválido, link ou takeover ocupado abortam antes de
    // trocar a versão ativa.
    crate::vault_files::cleanup_dead_lock(&state.data_dir)?;
    let _lock = OperationLock::acquire(&checked)?;
    recovery::recover(&checked)?;
    let previous = state.previous_version.clone().ok_or_else(|| {
        InstallerError::InvalidState("não há versão anterior registrada para rollback".to_string())
    })?;

    let prev_dir = release_dir_for(install_dir, &previous);
    reject_symlinks_in_path(&prev_dir)?;
    if !prev_dir.is_dir() {
        return Err(InstallerError::InvalidState(format!(
            "diretório da versão anterior '{previous}' não encontrado"
        )));
    }

    let failed_version = state.active_version.clone();
    state.active_version = previous.clone();
    state.previous_version = Some(failed_version.clone());
    state.rolled_back_from = Some(failed_version.clone());
    state.last_error = reason.map(ToOwned::to_owned);
    state.updated_at = utc_now_iso8601();

    write_install_state(install_dir, &state)?;

    Ok(RollbackReport {
        rolled_back_from: failed_version,
        restored_version: previous,
        reason: reason.map(ToOwned::to_owned),
    })
}

/// Remove versões antigas em `install_dir/releases/` mantendo sempre `active_version`
/// e `previous_version` para garantir rollback seguro.
pub fn prune_old_releases(install_dir: &Path, state: &InstallState) -> Result<Vec<String>> {
    let releases_root = install_dir.join("releases");
    if !releases_root.exists() {
        return Ok(Vec::new());
    }
    reject_symlinks_in_path(&releases_root)?;

    let mut pruned = Vec::new();
    for entry in fs::read_dir(&releases_root).map_err(|e| InstallerError::io(&releases_root, e))? {
        let entry = entry.map_err(|e| InstallerError::io(&releases_root, e))?;
        let path = entry.path();
        let name = match path.file_name().and_then(|n| n.to_str()) {
            Some(n) => n.to_string(),
            None => continue,
        };
        if name == state.active_version {
            continue;
        }
        if state.previous_version.as_deref() == Some(name.as_str()) {
            continue;
        }
        // Só pastas de versão; qualquer outra coisa não foi criada aqui.
        if !recovery::is_release_dir(&path) {
            continue;
        }
        recovery::step();
        remove_dir_all_with_retry(&path).map_err(|e| InstallerError::io(&path, e))?;
        pruned.push(name);
    }
    pruned.sort();
    Ok(pruned)
}

/// Baixa e verifica um `SignedReleaseManifest` via HTTPS sem proxy implícito de ambiente.
pub fn fetch_and_verify_manifest(
    feed_url: &str,
    trusted_public_keys: &[TrustedPublicKey],
    allow_insecure_loopback_for_tests: bool,
) -> Result<ReleaseManifest> {
    fetch_and_verify_manifest_with_hosts(
        feed_url,
        trusted_public_keys,
        allow_insecure_loopback_for_tests,
        &[],
    )
}

fn fetch_and_verify_manifest_with_hosts(
    feed_url: &str,
    trusted_public_keys: &[TrustedPublicKey],
    allow_insecure_loopback_for_tests: bool,
    allowed_release_hosts: &[String],
) -> Result<ReleaseManifest> {
    validate_release_url(feed_url, allow_insecure_loopback_for_tests)?;
    let bytes = http_get_bytes(
        feed_url,
        MAX_MANIFEST_BYTES as u64,
        MANIFEST_TOTAL_TIMEOUT,
        allow_insecure_loopback_for_tests,
        allowed_release_hosts,
    )?;
    let signed: SignedReleaseManifest =
        serde_json::from_slice(&bytes).map_err(|e| InstallerError::json("feed assinado", e))?;
    verify_signed_manifest_with_options(
        &signed,
        trusted_public_keys,
        VerifyOptions {
            allow_insecure_loopback_for_tests,
        },
    )
}

/// Baixa os bytes de um artefato `.zip` validando URL, teto `MAX_ARTIFACT_BYTES` e tamanho exato.
pub fn download_artifact_bytes(
    artifact_url: &str,
    expected_size_bytes: u64,
    allow_insecure_loopback_for_tests: bool,
) -> Result<Vec<u8>> {
    download_artifact_bytes_with_hosts(
        artifact_url,
        expected_size_bytes,
        allow_insecure_loopback_for_tests,
        &[],
    )
}

fn download_artifact_bytes_with_hosts(
    artifact_url: &str,
    expected_size_bytes: u64,
    allow_insecure_loopback_for_tests: bool,
    allowed_release_hosts: &[String],
) -> Result<Vec<u8>> {
    validate_release_url(artifact_url, allow_insecure_loopback_for_tests)?;
    if expected_size_bytes == 0 || expected_size_bytes > MAX_ARTIFACT_BYTES {
        return Err(InstallerError::InvalidManifest(format!(
            "tamanho esperado do artefato fora do limite (1..={MAX_ARTIFACT_BYTES}): {expected_size_bytes}"
        )));
    }
    let bytes = http_get_bytes(
        artifact_url,
        MAX_ARTIFACT_BYTES,
        ARTIFACT_TOTAL_TIMEOUT,
        allow_insecure_loopback_for_tests,
        allowed_release_hosts,
    )?;
    if bytes.len() as u64 != expected_size_bytes {
        return Err(InstallerError::Archive(format!(
            "tamanho do artefato baixado ({}) diverge do declarado no manifesto ({expected_size_bytes})",
            bytes.len()
        )));
    }
    Ok(bytes)
}

#[derive(Debug)]
struct GuardedResolver {
    allow_insecure_loopback_for_tests: bool,
    allowed_release_hosts: Vec<String>,
}

fn resolver_error(message: String) -> ureq::Error {
    ureq::Error::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        message,
    ))
}

fn host_for_match(host: &str) -> &str {
    host.trim_start_matches('[').trim_end_matches(']')
}

impl ureq::unversioned::resolver::Resolver for GuardedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let raw_host = uri
            .host()
            .ok_or_else(|| ureq::Error::BadUri("URI sem host para resolução DNS".to_string()))?;
        let host = host_for_match(raw_host);
        if !self
            .allowed_release_hosts
            .iter()
            .any(|allowed| host_for_match(allowed).eq_ignore_ascii_case(host))
        {
            return Err(resolver_error(format!(
                "host '{host}' fora da allowlist de release permitida"
            )));
        }
        let resolved = ureq::unversioned::resolver::DefaultResolver::default()
            .resolve(uri, config, timeout)
            .map_err(|err| match err {
                ureq::Error::Timeout(t) => ureq::Error::Timeout(t),
                other => resolver_error(format!("falha ao resolver DNS para '{host}': {other}")),
            })?;
        let literal_loopback = matches!(host, "127.0.0.1" | "::1");
        let allow_loopback = self.allow_insecure_loopback_for_tests && literal_loopback;
        validate_resolved_addrs(
            &uri.to_string(),
            host,
            resolved.iter().copied(),
            allow_loopback,
        )
        .map_err(|err| match err {
            InstallerError::Network { reason, .. } => resolver_error(reason),
            other => resolver_error(other.to_string()),
        })?;
        Ok(resolved)
    }
}

fn build_http_agent(total_timeout: Duration, resolver: GuardedResolver) -> ureq::Agent {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(provider)
        .build();

    let cfg = ureq::config::Config::builder()
        .tls_config(tls)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(format!("atrium-installer/{}", env!("CARGO_PKG_VERSION")))
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_resolve(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(total_timeout))
        .timeout_per_call(Some(total_timeout))
        .max_response_header_size(64 * 1024)
        .build();

    ureq::Agent::with_parts(
        cfg,
        ureq::unversioned::transport::DefaultConnector::default(),
        resolver,
    )
}

fn effective_allowed_release_hosts(
    initial_url: &str,
    configured: &[String],
) -> Result<Vec<String>> {
    if !configured.is_empty() {
        return Ok(configured.to_vec());
    }
    let (initial_host, _) = extract_url_host_and_port(initial_url)?;
    let mut hosts = Vec::with_capacity(1 + DEFAULT_GITHUB_RELEASE_HOSTS.len());
    hosts.push(initial_host);
    for official in DEFAULT_GITHUB_RELEASE_HOSTS {
        if !hosts.iter().any(|h| h.eq_ignore_ascii_case(official)) {
            hosts.push(official.to_string());
        }
    }
    Ok(hosts)
}

fn validate_resolved_addrs(
    url: &str,
    host: &str,
    addrs: impl IntoIterator<Item = std::net::SocketAddr>,
    allow_insecure_loopback_for_tests: bool,
) -> Result<()> {
    let mut count: usize = 0;
    for addr in addrs {
        count += 1;
        let ip = addr.ip();
        if is_forbidden_ip(ip) && !(allow_insecure_loopback_for_tests && ip.is_loopback()) {
            return Err(InstallerError::Network {
                url: sanitize_url_for_display(url),
                reason: format!("IP de destino bloqueado por política anti-SSRF: {ip}"),
            });
        }
    }
    if count == 0 {
        return Err(InstallerError::Network {
            url: sanitize_url_for_display(url),
            reason: format!("resolução DNS para '{host}' retornou zero endereços"),
        });
    }
    Ok(())
}

fn validate_hop_host(url: &str, allowed_release_hosts: &[String]) -> Result<()> {
    let (host, _) = extract_url_host_and_port(url)?;
    if !allowed_release_hosts
        .iter()
        .any(|allowed| host_for_match(allowed).eq_ignore_ascii_case(&host))
    {
        return Err(InstallerError::Network {
            url: sanitize_url_for_display(url),
            reason: format!("host '{host}' fora da allowlist de release permitida"),
        });
    }
    Ok(())
}

fn ureq_error_reason(error: &ureq::Error) -> String {
    // Não reutiliza o Display de BadUri: ele pode carregar a URL completa com
    // query/fragmento. Os demais erros também passam pelo sanitizador.
    match error {
        ureq::Error::Timeout(_) => "tempo limite esgotado".to_string(),
        ureq::Error::HostNotFound => "host não encontrado".to_string(),
        ureq::Error::ConnectionFailed => "falha de conexão".to_string(),
        ureq::Error::BadUri(_) => "URL inválida para requisição HTTP".to_string(),
        ureq::Error::TooManyRedirects => "redirecionamentos demais".to_string(),
        ureq::Error::Io(_) => "erro de E/S de rede".to_string(),
        ureq::Error::Protocol(_) => "erro de protocolo HTTP".to_string(),
        ureq::Error::Tls(_) => "erro de TLS".to_string(),
        other => sanitize_urls_in_text(&other.to_string()),
    }
}

fn http_get_bytes(
    url: &str,
    max_bytes: u64,
    total_timeout: Duration,
    allow_insecure_loopback_for_tests: bool,
    allowed_release_hosts: &[String],
) -> Result<Vec<u8>> {
    let mut current_url = url.to_string();
    validate_release_url(&current_url, allow_insecure_loopback_for_tests)?;
    let effective_hosts = effective_allowed_release_hosts(&current_url, allowed_release_hosts)?;
    let agent = build_http_agent(
        total_timeout,
        GuardedResolver {
            allow_insecure_loopback_for_tests,
            allowed_release_hosts: effective_hosts.clone(),
        },
    );
    let mut hops: usize = 0;

    loop {
        validate_release_url(&current_url, allow_insecure_loopback_for_tests)?;
        validate_hop_host(&current_url, &effective_hosts)?;
        let response = agent
            .get(&current_url)
            .call()
            .map_err(|e| InstallerError::Network {
                url: sanitize_url_for_display(&current_url),
                reason: ureq_error_reason(&e),
            })?;

        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hops >= MAX_REDIRECTS {
                return Err(InstallerError::Network {
                    url: sanitize_url_for_display(&current_url),
                    reason: format!(
                        "número máximo de redirecionamentos ({MAX_REDIRECTS}) excedido"
                    ),
                });
            }
            let location = response
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| InstallerError::Network {
                    url: sanitize_url_for_display(&current_url),
                    reason: format!("redirecionamento HTTP {status} sem cabeçalho Location válido"),
                })?;
            let next_url = resolve_redirect_url(&current_url, location)?;
            validate_release_url(&next_url, allow_insecure_loopback_for_tests)?;
            current_url = next_url;
            hops += 1;
            continue;
        }

        if status != 200 {
            return Err(InstallerError::Network {
                url: sanitize_url_for_display(&current_url),
                reason: format!("resposta HTTP inesperada: {status}"),
            });
        }

        let mut reader = response
            .into_body()
            .into_reader()
            .take(max_bytes.saturating_add(1));
        let mut buf = Vec::new();
        reader
            .read_to_end(&mut buf)
            .map_err(|e| InstallerError::Network {
                url: sanitize_url_for_display(&current_url),
                reason: format!("erro ao ler corpo da resposta: {e}"),
            })?;

        if buf.len() as u64 > max_bytes {
            return Err(InstallerError::Network {
                url: sanitize_url_for_display(&current_url),
                reason: format!("corpo da resposta excedeu o limite máximo de {max_bytes} bytes"),
            });
        }

        return Ok(buf);
    }
}

fn resolve_redirect_url(base_url: &str, location: &str) -> Result<String> {
    if location.contains("://")
        || location.starts_with("javascript:")
        || location.starts_with("data:")
    {
        return Ok(location.to_string());
    }
    let Some(scheme_end) = base_url.find("://") else {
        return Err(InstallerError::InvalidManifest(format!(
            "URL base inválida ao resolver redirecionamento: {}",
            sanitize_url_for_display(base_url)
        )));
    };
    let scheme = &base_url[..scheme_end];
    let after_scheme = &base_url[scheme_end + 3..];
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let origin = format!("{scheme}://{authority}");

    if location.starts_with("//") {
        return Ok(format!("{scheme}:{location}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{origin}{location}"));
    }
    let path_part = &after_scheme[authority_end..];
    let path_only = path_part.split(['?', '#']).next().unwrap_or("");
    let base_dir = match path_only.rfind('/') {
        Some(idx) => &path_only[..=idx],
        None => "/",
    };
    Ok(format!("{origin}{base_dir}{location}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_so_permite_loopback_literal_e_falha_fechado_em_dns() {
        use ureq::unversioned::resolver::Resolver;
        let resolver = GuardedResolver {
            allow_insecure_loopback_for_tests: true,
            allowed_release_hosts: vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "nao-existe.invalid".to_string(),
            ],
        };
        let cfg = ureq::config::Config::builder()
            .timeout_resolve(Some(Duration::from_secs(2)))
            .build();
        let timeout = ureq::unversioned::transport::NextTimeout {
            after: ureq::unversioned::transport::time::Duration::from_secs(2),
            reason: ureq::Timeout::Resolve,
            ..Default::default()
        };
        let uri_localhost: ureq::http::Uri = "http://localhost:80/".parse().unwrap();
        let err = resolver
            .resolve(&uri_localhost, &cfg, timeout)
            .expect_err("hostname que resolve loopback não pode ser liberado como literal");
        assert!(err.to_string().contains("anti-SSRF"), "{err}");

        let uri_literal: ureq::http::Uri = "http://127.0.0.1:80/".parse().unwrap();
        resolver
            .resolve(&uri_literal, &cfg, timeout)
            .expect("literal 127.0.0.1 continua permitido em teste");

        let uri_dns: ureq::http::Uri = "http://nao-existe.invalid:80/".parse().unwrap();
        let err = resolver
            .resolve(&uri_dns, &cfg, timeout)
            .expect_err("erro de DNS deve falhar fechado");
        assert!(err.to_string().contains("falha ao resolver DNS"), "{err}");
    }

    #[test]
    fn erro_de_uri_nao_propaga_url_com_query_para_a_mensagem() {
        let err = ureq::Error::BadUri("HTTPS://example.test/a,b?token=TESTE#frag".to_string());
        let reason = ureq_error_reason(&err);
        assert!(!reason.contains("TESTE"), "{reason}");
        assert!(!reason.contains("example.test"), "{reason}");
        assert_eq!(reason, "URL inválida para requisição HTTP");

        let io = ureq::Error::Io(std::io::Error::new(
            std::io::ErrorKind::Other,
            "falha em https://example.test/x(y)?token=TESTE",
        ));
        let reason = ureq_error_reason(&io);
        assert_eq!(reason, "erro de E/S de rede");
        assert!(!reason.contains("TESTE"), "{reason}");

        let tls = ureq::Error::Tls("https://example.test/x(y)?token=TESTE");
        let reason = ureq_error_reason(&tls);
        assert_eq!(reason, "erro de TLS");
        assert!(!reason.contains("TESTE"), "{reason}");
    }

    #[test]
    fn validate_resolved_addrs_rejeita_lista_dns_vazia_fail_closed() {
        let err = validate_resolved_addrs(
            "https://github.com/org/repo/releases/latest/feed.json",
            "github.com",
            std::iter::empty(),
            false,
        )
        .expect_err("DNS vazio deve falhar fail-closed");
        match err {
            InstallerError::Network { reason, .. } => {
                assert!(
                    reason.contains("zero endereços"),
                    "motivo inesperado: {reason}"
                );
            }
            other => panic!("esperado InstallerError::Network, obtido {other:?}"),
        }
    }

    #[test]
    fn effective_allowed_release_hosts_deriva_host_inicial_e_github_quando_vazia() {
        let hosts = effective_allowed_release_hosts("https://releases.atrium.test/feed.json", &[])
            .expect("derivação válida");
        assert!(hosts.iter().any(|h| h == "releases.atrium.test"));
        for official in DEFAULT_GITHUB_RELEASE_HOSTS {
            assert!(
                hosts.iter().any(|h| h == official),
                "host oficial {official} deve constar na allowlist efetiva"
            );
        }

        let explicit = vec!["custom.example.com".to_string()];
        let kept =
            effective_allowed_release_hosts("https://releases.atrium.test/feed.json", &explicit)
                .expect("allowlist explícita");
        assert_eq!(kept, explicit);
    }
}
