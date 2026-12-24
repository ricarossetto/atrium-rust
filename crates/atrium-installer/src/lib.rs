//! Biblioteca `atrium-installer`: instalador personalizado multiplataforma em Rust
//! e subsistema de auto-updater fail-closed (Ed25519 + SHA-256 + troca atômica + rollback).

pub mod archive;
pub mod error;
pub mod fs_safe;
pub mod install;
pub mod manifest;
pub mod os_integration;
pub mod platform;
pub mod updater;

pub use archive::{
    extract_bundle_unchecked_hash, extract_bundle_with_limits, extract_verified_bundle,
    pack_release_bundle, pack_release_bundle_with_files, pack_release_bundle_with_version,
    sha256_hex, verify_sha256_bytes, BundleMetadata, ExtractedBundle, PackedArtifact,
    BUNDLE_META_FILE, MAX_ARCHIVE_ENTRIES, MAX_EXTRACTED_BYTES,
};
pub use error::{InstallerError, Result};
pub use install::{
    build_install_plan, install, load_install_state, migrate_legacy_installation, release_dir_for,
    resolve_default_install_dir, resolve_local_bundle_sha256, save_install_state_atomic, uninstall,
    InstallConfig, InstallPlan, InstallReport, InstallSource, InstallState, UninstallReport,
    CURRENT_VERSION_FILE, INITIAL_ENV_FILE, INSTALL_STATE_FILE, INSTALL_STATE_SCHEMA_VERSION,
    SHA256SUMS_FILE,
};
pub use manifest::{
    compute_key_id, generate_release_keypair, is_forbidden_ip, sign_manifest, validate_release_url,
    validate_sha256_hex, verify_signed_manifest, verify_signed_manifest_with_options,
    with_embedded_release_keys, ArtifactEntry, GeneratedReleaseKeypair, ReleaseManifest,
    SignedReleaseManifest, TrustedPublicKey, VerifyOptions, EMBEDDED_RELEASE_PUBLIC_KEYS,
    MANIFEST_SCHEMA_VERSION, MANIFEST_SIGNATURE_DOMAIN, MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES,
};
pub use os_integration::{
    apply_os_integration, render_os_integration, GeneratedIntegrationFile, IntegrationKind,
    IntegrationSpec, LINUX_DESKTOP_FILE, LINUX_SERVICE_FILE, MACOS_APP_BUNDLE_NAME,
    MACOS_LAUNCH_AGENT_FILE, MANAGED_MARKER_PREFIX, WINDOWS_SHORTCUT_NAME, WINDOWS_UNINSTALL_KEY,
};
pub use platform::{OsFamily, PlatformPaths, TargetPlatform};
pub use updater::{
    apply_update, check_for_update, clamp_check_interval_minutes, default_binary_health_probe,
    default_update_feed_url, download_artifact_bytes, fetch_and_verify_manifest,
    prune_old_releases, rollback_to_previous, RollbackReport, UpdateApplyReport, UpdateCheckResult,
    UpdaterConfig, DEFAULT_CHECK_INTERVAL_MINUTES, DEFAULT_STABLE_UPDATE_FEED_URL,
    MAX_CHECK_INTERVAL_MINUTES, MIN_CHECK_INTERVAL_MINUTES,
};
