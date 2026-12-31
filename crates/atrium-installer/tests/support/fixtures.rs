//! Instalações sintéticas compartilhadas pelos testes de posse e de segurança.
#![allow(dead_code, unused_imports)]

#[path = "beta2_integration.rs"]
pub mod beta2;

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use atrium_installer::{
    apply_update, default_binary_health_probe, install, load_install_state,
    pack_release_bundle_with_version, refresh_installed_scripts, uninstall, ArtifactEntry,
    InstallConfig, InstallReport, InstallSource, InstallState, InstallerError, IntegrationSpec,
    PlatformPaths, ReleaseManifest, TargetPlatform, UpdateCheckResult, UpdaterConfig,
    MANIFEST_SCHEMA_VERSION,
};
use tempfile::TempDir;

pub const BETA2: &str = "0.1.0-beta.2";
pub const BETA3: &str = "0.1.0-beta.3";
pub const OLD_KEY: &str = "ATRIUM_ENCRYPTION_KEY=chave-sintetica-da-beta-2";

pub fn combined(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

pub fn pack(root: &Path, platform: TargetPlatform, version: &str) -> (PathBuf, String, u64) {
    let source = root.join(format!("fonte-{version}-{platform}"));
    let ui = source.join("ui");
    fs::create_dir_all(&ui).unwrap();
    fs::write(ui.join("index.html"), format!("<!doctype html>{version}")).unwrap();
    let zip = source.join("atrium.zip");
    // Script leve no Unix; no Windows só o executável real passa na sonda de saúde.
    let binary = source.join("atrium");
    if cfg!(windows) {
        fs::copy(env!("CARGO_BIN_EXE_atrium-installer"), &binary).unwrap();
    } else {
        fs::write(&binary, format!("#!/bin/sh\necho atrium {version}\n")).unwrap();
    }
    let packed =
        pack_release_bundle_with_version(&binary, &ui, &zip, platform, Some(version)).unwrap();
    (zip, packed.sha256, packed.size_bytes)
}

pub fn shared_paths(root: &Path, name: &str) -> PlatformPaths {
    PlatformPaths {
        install_dir: root.join(name).join("app"),
        data_dir: root.join(name).join("data"),
        bin_dir: root.join("shared-bin"),
        applications_dir: root.join("shared-apps").join("ATRIUM Senda.app"),
        service_dir: root.join("shared-services"),
    }
}

pub fn config(root: &Path, platform: TargetPlatform, paths: &PlatformPaths) -> InstallConfig {
    let (zip_path, sha256, _) = pack(root, platform, BETA3);
    InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path,
            expected_sha256: Some(sha256),
            allow_unverified: false,
            version: Some(BETA3.to_string()),
        },
        paths: paths.clone(),
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: true,
        install_service: true,
    }
}

/// Monta em disco uma instalação idêntica à que o instalador da beta.2 deixava.
pub fn plant_beta2(platform: TargetPlatform, paths: &PlatformPaths) -> Vec<PathBuf> {
    let release = paths.install_dir.join("releases").join(BETA2);
    fs::create_dir_all(release.join("bin")).unwrap();
    fs::create_dir_all(release.join("ui-dist")).unwrap();
    fs::write(release.join("bin").join(platform.binary_name()), "beta2").unwrap();
    fs::write(release.join("ui-dist/index.html"), "beta2").unwrap();
    fs::write(
        paths.install_dir.join("current-version.txt"),
        format!("{BETA2}\n"),
    )
    .unwrap();
    fs::create_dir_all(&paths.data_dir).unwrap();
    fs::write(paths.data_dir.join("vault.enc"), "cofre-sintetico").unwrap();
    fs::write(
        paths.data_dir.join("atrium.env"),
        format!(
            "# Configuração local gerada automaticamente pelo instalador ATRIUM\n\
             ATRIUM_HOST=127.0.0.1\nATRIUM_INSTALL_DIR={}\nATRIUM_DATA_DIR={}\n{OLD_KEY}\n",
            paths.install_dir.display(),
            paths.data_dir.display()
        ),
    )
    .unwrap();
    let managed = beta2::apply_os_integration(&IntegrationSpec {
        platform,
        version: BETA2.to_string(),
        paths: paths.clone(),
        create_shortcuts: true,
        install_service: true,
    })
    .unwrap();
    let state = serde_json::json!({
        "schema_version": 1,
        "platform": platform.id(),
        "active_version": BETA2,
        "channel": "beta",
        "auto_update_enabled": true,
        "check_interval_minutes": 360,
        "trusted_public_keys": [],
        "install_dir": paths.install_dir,
        "data_dir": paths.data_dir,
        "installed_at": "2026-12-22T10:00:00Z",
        "updated_at": "2026-12-22T10:00:00Z",
        "managed_files": managed,
    });
    fs::write(
        paths.install_dir.join("install-state.json"),
        serde_json::to_vec_pretty(&state).unwrap(),
    )
    .unwrap();
    managed
}

pub fn assert_vault_untouched(paths: &PlatformPaths) {
    assert_eq!(
        fs::read_to_string(paths.data_dir.join("vault.enc")).unwrap(),
        "cofre-sintetico"
    );
    let env = fs::read_to_string(paths.data_dir.join("atrium.env")).unwrap();
    assert!(env.lines().any(|line| line == OLD_KEY), "chave perdida");
}

pub fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn visit(path: &Path, out: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                out.insert(path.clone(), None);
                visit(&path, out);
            } else {
                out.insert(path.clone(), fs::read(&path).ok());
            }
        }
    }
    let mut out = BTreeMap::new();
    if root.exists() {
        visit(root, &mut out);
    }
    out
}

pub fn cli_install(home: &Path, local: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_atrium-installer"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("LOCALAPPDATA", local)
        .arg("install")
        .args(args)
        .args(["--yes", "--json"])
        .output()
        .unwrap()
}

/// Serve um único arquivo por HTTP em loopback.
pub fn serve_once(body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/atrium.zip", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.read(&mut [0u8; 4096]);
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(&body);
    });
    url
}

pub fn update_to_beta3(
    root: &Path,
    platform: TargetPlatform,
    paths: &PlatformPaths,
) -> (UpdateCheckResult, UpdaterConfig) {
    let (zip, sha256, size_bytes) = pack(root, platform, BETA3);
    let url = serve_once(fs::read(zip).unwrap());
    let artifact = ArtifactEntry {
        url: url.clone(),
        sha256,
        size_bytes,
        binary_rel_path: platform.default_binary_rel_path(),
        ui_dir_rel_path: "ui-dist".to_string(),
    };
    let manifest = ReleaseManifest {
        schema_version: MANIFEST_SCHEMA_VERSION,
        channel: "beta".to_string(),
        version: BETA3.to_string(),
        published_at: "2026-12-24T00:00:00Z".to_string(),
        release_notes: String::new(),
        min_updater_version: None,
        artifacts: BTreeMap::from([(platform.id().to_string(), artifact.clone())]),
        desktop_windows_x64: None,
    };
    let check = UpdateCheckResult::UpdateAvailable {
        current_version: BETA2.to_string(),
        new_version: BETA3.to_string(),
        release_notes: String::new(),
        published_at: String::new(),
        artifact: Box::new(artifact),
        manifest: Box::new(manifest),
    };
    let updater = UpdaterConfig {
        install_dir: paths.install_dir.clone(),
        feed_url: url,
        channel: "beta".to_string(),
        trusted_public_keys: Vec::new(),
        auto_update_enabled: true,
        check_interval_minutes: 360,
        allow_insecure_loopback_for_tests: true,
        updater_version: None,
        allowed_release_hosts: Vec::new(),
    };
    (check, updater)
}

pub fn assert_safe_uninstaller(paths: &PlatformPaths) {
    let cmd = fs::read_to_string(paths.install_dir.join("uninstall-atrium.cmd")).unwrap();
    assert!(
        !cmd.contains("reg delete") && !cmd.contains("ATRIUM.lnk"),
        "desinstalador destrutivo continua no lugar:\n{cmd}"
    );
    assert!(paths.install_dir.join("uninstall-atrium.ps1").is_file());
}
