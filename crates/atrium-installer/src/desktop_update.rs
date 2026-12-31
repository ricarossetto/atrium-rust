//! Atualização verificável do aplicativo desktop Windows x64 (instalador NSIS).
//!
//! Reaproveita o mesmo manifesto assinado Ed25519 (`manifest.signed.json`), a
//! mesma chave pública embutida e o mesmo feed do CLI. O instalador desktop fica
//! no campo opcional `desktop_windows_x64` do manifesto (aditivo: clientes CLI
//! anteriores ignoram o campo). O download usa HTTPS/anti-SSRF/timeout do
//! módulo `updater`; tamanho e SHA-256 são conferidos contra o manifesto
//! assinado antes de gravar o arquivo em diretório privado.

use std::fs;
use std::path::{Path, PathBuf};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::archive::verify_sha256_bytes;
use crate::error::{InstallerError, Result};
use crate::fs_safe::{ensure_dir_no_symlink, write_file_atomic};
use crate::manifest::{DesktopArtifact, TrustedPublicKey};
use crate::updater::{
    download_artifact_bytes, fetch_and_verify_manifest, manifest_version_for_current,
    resolve_latest_release_manifest_url, resolve_latest_release_manifest_url_from_api,
    DEFAULT_STABLE_UPDATE_FEED_URL, OFFICIAL_RELEASES_API_URL,
};

/// Nome fixo do instalador baixado no diretório privado de atualizações do desktop.
pub const DESKTOP_INSTALLER_FILE_NAME: &str = "atrium-desktop-windows-x64-setup.exe";

/// Configuração da verificação de atualização do aplicativo desktop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopUpdaterConfig {
    /// URL do feed JSON assinado (`SignedReleaseManifest`). HTTPS obrigatório em produção.
    pub feed_url: String,
    /// Canal esperado (`"stable"` ou `"beta"`).
    pub channel: String,
    /// Chaves públicas Ed25519 confiáveis.
    pub trusted_public_keys: Vec<TrustedPublicKey>,
    /// Permite HTTP em loopback literal somente em testes.
    #[serde(default)]
    pub allow_insecure_loopback_for_tests: bool,
    /// Versão do aplicativo/atualizador para validar `min_updater_version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updater_version: Option<String>,
}

/// Resultado de uma verificação de atualização do desktop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "kebab-case")]
pub enum DesktopUpdateCheck {
    /// Já está na versão mais recente (ou a publicada é igual/inferior).
    UpToDate {
        current_version: String,
        latest_version: String,
    },
    /// Há versão SemVer estritamente superior com instalador desktop no manifesto assinado.
    UpdateAvailable {
        current_version: String,
        new_version: String,
        release_notes: String,
        published_at: String,
        artifact: DesktopArtifact,
    },
}

/// Canal padrão derivado da versão do app: pré-release => `beta`; senão `stable`.
pub fn desktop_channel_for_version(version: &str) -> Result<&'static str> {
    let parsed = Version::parse(version).map_err(|e| {
        InstallerError::InvalidState(format!("versão atual '{version}' não é SemVer válido: {e}"))
    })?;
    Ok(if parsed.pre.is_empty() {
        "stable"
    } else {
        "beta"
    })
}

/// Feed oficial móvel para a versão atual: estável em
/// `releases/latest/download/manifest.signed.json`; beta (pré-release) resolve
/// a release publicada mais recente pela API de releases do GitHub, para que
/// uma beta nova em outra tag seja encontrada sem editar configuração. A
/// assinatura Ed25519 do manifesto continua obrigatória.
pub fn resolve_desktop_update_feed_url(
    version: &str,
    allow_insecure_loopback_for_tests: bool,
) -> Result<String> {
    resolve_desktop_update_feed_url_with_api(
        version,
        OFFICIAL_RELEASES_API_URL,
        allow_insecure_loopback_for_tests,
    )
}

/// Variante testável com URL da API de releases (loopback somente em testes).
pub fn resolve_desktop_update_feed_url_with_api(
    version: &str,
    api_url: &str,
    allow_insecure_loopback_for_tests: bool,
) -> Result<String> {
    let channel = desktop_channel_for_version(version)?;
    match channel {
        "stable" => Ok(DEFAULT_STABLE_UPDATE_FEED_URL.to_string()),
        "beta" => {
            if api_url == OFFICIAL_RELEASES_API_URL {
                resolve_latest_release_manifest_url(allow_insecure_loopback_for_tests)
            } else {
                resolve_latest_release_manifest_url_from_api(
                    api_url,
                    allow_insecure_loopback_for_tests,
                )
            }
        }
        other => Err(InstallerError::Config(format!(
            "canal '{other}' sem feed oficial padrão"
        ))),
    }
}

/// Consulta o feed assinado, verifica Ed25519/canal/versão (anti-downgrade) e
/// devolve o instalador desktop Windows x64 apenas quando há versão nova.
pub fn check_for_desktop_update(
    current_version: &str,
    config: &DesktopUpdaterConfig,
) -> Result<DesktopUpdateCheck> {
    let current_semver = Version::parse(current_version).map_err(|e| {
        InstallerError::InvalidState(format!(
            "versão atual '{current_version}' não é SemVer válido: {e}"
        ))
    })?;

    let manifest = fetch_and_verify_manifest(
        &config.feed_url,
        &config.trusted_public_keys,
        config.allow_insecure_loopback_for_tests,
    )?;

    let Some(candidate_semver) = manifest_version_for_current(
        &manifest,
        &config.channel,
        &current_semver,
        config.updater_version.as_deref(),
    )?
    else {
        return Ok(DesktopUpdateCheck::UpToDate {
            current_version: current_semver.to_string(),
            latest_version: manifest.parsed_version()?.to_string(),
        });
    };

    let artifact = manifest.desktop_windows_x64.clone().ok_or_else(|| {
        InstallerError::InvalidManifest(format!(
            "manifesto {} não contém o instalador desktop Windows x64 (desktop_windows_x64)",
            manifest.version
        ))
    })?;

    Ok(DesktopUpdateCheck::UpdateAvailable {
        current_version: current_semver.to_string(),
        new_version: candidate_semver.to_string(),
        release_notes: manifest.release_notes.clone(),
        published_at: manifest.published_at.clone(),
        artifact,
    })
}

/// Baixa o instalador do artefato já verificado no manifesto assinado, confere
/// tamanho exato e SHA-256 em tempo constante, grava atomicamente em `dest_path`
/// (permissão 0600 no Unix) e relê o arquivo gravado para conferir o hash antes
/// de devolver o caminho. Em qualquer falha, o destino não é devolvido.
pub fn stage_desktop_installer(
    artifact: &DesktopArtifact,
    allow_insecure_loopback_for_tests: bool,
    dest_path: &Path,
) -> Result<PathBuf> {
    let bytes = download_artifact_bytes(
        &artifact.url,
        artifact.size_bytes,
        allow_insecure_loopback_for_tests,
    )?;
    verify_sha256_bytes(&bytes, &artifact.sha256)?;

    let parent = dest_path
        .parent()
        .ok_or_else(|| InstallerError::UnsafePath {
            path: dest_path.display().to_string(),
            reason: "arquivo sem diretório pai".to_string(),
        })?;
    ensure_dir_no_symlink(parent, Some(0o700))?;
    write_file_atomic(dest_path, &bytes, Some(0o600))?;

    let written = fs::read(dest_path).map_err(|e| InstallerError::io(dest_path, e))?;
    if let Err(err) = verify_sha256_bytes(&written, &artifact.sha256) {
        let _ = fs::remove_file(dest_path);
        return Err(err);
    }
    Ok(dest_path.to_path_buf())
}
