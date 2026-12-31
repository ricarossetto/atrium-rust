//! Biblioteca `atrium-installer`: instalador personalizado multiplataforma em Rust
//! e subsistema de auto-updater fail-closed (Ed25519 + SHA-256 + troca atômica + rollback).

#[cfg(test)]
extern crate self as atrium_installer;

pub mod archive;
pub mod desktop_update;
pub mod error;
pub mod fs_safe;
mod guard;
pub mod install;
pub mod manifest;
pub mod os_integration;
mod ownership;
pub mod platform;
mod recovery;
pub mod timestamp;
pub mod updater;
mod vault_files;

pub use archive::{
    extract_bundle_unchecked_hash, extract_bundle_with_limits, extract_verified_bundle,
    pack_release_bundle, pack_release_bundle_with_files, pack_release_bundle_with_version,
    sha256_hex, verify_sha256_bytes, BundleMetadata, ExtractedBundle, PackedArtifact,
    BUNDLE_META_FILE, MAX_ARCHIVE_ENTRIES, MAX_EXTRACTED_BYTES,
};
pub use desktop_update::{
    check_for_desktop_update, desktop_channel_for_version, resolve_desktop_update_feed_url,
    resolve_desktop_update_feed_url_with_api, stage_desktop_installer, DesktopUpdateCheck,
    DesktopUpdaterConfig, DESKTOP_INSTALLER_FILE_NAME,
};
pub use error::{sanitize_url_for_display, sanitize_urls_in_text, InstallerError, Result};
pub use install::{
    build_install_plan, has_installation, install, load_install_state, orphan_legacy_data_dir,
    refresh_installed_scripts, release_dir_for, resolve_default_install_dir, resolve_install_paths,
    resolve_local_bundle_sha256, save_install_state_atomic, uninstall, InstallConfig, InstallPlan,
    InstallReport, InstallSource, InstallState, UninstallReport, CURRENT_VERSION_FILE,
    INITIAL_ENV_FILE, INSTALL_STATE_FILE, INSTALL_STATE_SCHEMA_VERSION, SHA256SUMS_FILE,
};
pub use manifest::{
    compute_key_id, generate_release_keypair, is_forbidden_ip, sign_manifest, validate_release_url,
    validate_sha256_hex, verify_signed_manifest, verify_signed_manifest_with_options,
    with_embedded_release_keys, ArtifactEntry, DesktopArtifact, GeneratedReleaseKeypair,
    ReleaseManifest, SignedReleaseManifest, TrustedPublicKey, VerifyOptions,
    EMBEDDED_RELEASE_PUBLIC_KEYS, MANIFEST_SCHEMA_VERSION, MANIFEST_SIGNATURE_DOMAIN,
    MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
};
pub use os_integration::{
    apply_os_integration, installation_id, render_os_integration, GeneratedIntegrationFile,
    IntegrationKind, IntegrationSpec, LINUX_DESKTOP_FILE, LINUX_SERVICE_FILE,
    MACOS_APP_BUNDLE_NAME, MACOS_LAUNCH_AGENT_FILE, MANAGED_MARKER_PREFIX, WINDOWS_SHORTCUT_NAME,
    WINDOWS_UNINSTALL_KEY,
};
pub use platform::{same_path, OsFamily, PlatformPaths, TargetPlatform};
pub use updater::{
    apply_update, check_for_update, clamp_check_interval_minutes, default_binary_health_probe,
    default_update_feed_url, download_artifact_bytes, fetch_and_verify_manifest,
    is_official_update_feed_url, parse_latest_release_manifest_url, prune_old_releases,
    resolve_latest_release_manifest_url, resolve_latest_release_manifest_url_from_api,
    rollback_to_previous, update_feed_for_channel, RollbackReport, UpdateApplyReport,
    UpdateCheckResult, UpdaterConfig, DEFAULT_CHECK_INTERVAL_MINUTES,
    DEFAULT_STABLE_UPDATE_FEED_URL, MAX_CHECK_INTERVAL_MINUTES, MIN_CHECK_INTERVAL_MINUTES,
    OFFICIAL_RELEASES_API_URL,
};
pub use vault_files::{unrecognized_data_files, VaultOrigin};
