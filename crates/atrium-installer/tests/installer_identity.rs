//! Regressões do teste real do instalador no Windows e compatibilidade de identidade.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use atrium_installer::{
    install, load_install_state, pack_release_bundle_with_version, render_os_integration,
    uninstall, InstallConfig, InstallSource, InstallerError, IntegrationSpec, PlatformPaths,
    TargetPlatform,
};
use tempfile::TempDir;

fn sample_ui(root: &Path) -> PathBuf {
    let ui = root.join("ui-dist");
    fs::create_dir_all(&ui).unwrap();
    fs::write(ui.join("index.html"), "<!doctype html><html>ATRIUM</html>").unwrap();
    ui
}

fn installer_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_atrium-installer"))
}

fn pack(root: &Path, version: &str) -> (PathBuf, atrium_installer::PackedArtifact) {
    let ui = sample_ui(root);
    let zip = root.join(format!("atrium-{version}.zip"));
    let packed = pack_release_bundle_with_version(
        &installer_bin(),
        &ui,
        &zip,
        TargetPlatform::current().unwrap(),
        Some(version),
    )
    .unwrap();
    (zip, packed)
}

fn paths_with_bin(root: &Path, bin_dir: PathBuf) -> PlatformPaths {
    let platform = TargetPlatform::current().unwrap();
    let mut paths = platform.default_paths_from_home(&root.join("home"), Some(&root.join("local")));
    paths.install_dir = root.join("install");
    paths.data_dir = root.join("data");
    paths.bin_dir = bin_dir;
    paths.applications_dir = root.join("applications");
    paths.service_dir = root.join("services");
    paths
}

/// Caminhos padrão que a beta.1/beta.2 usava, reproduzidos aqui para o teste de migração.
fn legacy_paths(home: &Path, local: &Path) -> PlatformPaths {
    match TargetPlatform::current().unwrap().os_family() {
        atrium_installer::OsFamily::Windows => {
            let root = local.join("ATRIUM");
            let start_menu = home
                .join("AppData")
                .join("Roaming")
                .join("Microsoft")
                .join("Windows")
                .join("Start Menu")
                .join("Programs");
            PlatformPaths {
                install_dir: root.join("app"),
                data_dir: root.join("data"),
                bin_dir: root.join("bin"),
                applications_dir: start_menu.join("ATRIUM"),
                service_dir: start_menu.join("Startup"),
            }
        }
        atrium_installer::OsFamily::Macos => {
            let support = home
                .join("Library")
                .join("Application Support")
                .join("ATRIUM");
            PlatformPaths {
                install_dir: support.join("app"),
                data_dir: support.join("data"),
                bin_dir: home.join(".local").join("bin"),
                applications_dir: home.join("Applications").join("ATRIUM.app"),
                service_dir: home.join("Library").join("LaunchAgents"),
            }
        }
        atrium_installer::OsFamily::Linux => {
            let root = home.join(".local").join("share").join("atrium");
            PlatformPaths {
                install_dir: root.join("app"),
                data_dir: root.join("data"),
                bin_dir: home.join(".local").join("bin"),
                applications_dir: home.join(".local").join("share").join("applications"),
                service_dir: home.join(".config").join("systemd").join("user"),
            }
        }
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn caminhos_padrao_nao_ficam_dentro_do_diretorio_do_atrium_antigo() {
    let home = Path::new("/tmp/atrium-home-sintetico");
    let local = Path::new("/tmp/atrium-local-sintetico");
    for platform in TargetPlatform::ALL {
        let paths = platform.default_paths_from_home(home, Some(local));
        let legacy_roots = [
            local.join("ATRIUM"),
            home.join("Library")
                .join("Application Support")
                .join("ATRIUM"),
            home.join(".local").join("share").join("atrium"),
        ];
        for legacy in &legacy_roots {
            assert!(
                !paths.install_dir.starts_with(legacy),
                "{platform}: install_dir {} dentro de {}",
                paths.install_dir.display(),
                legacy.display()
            );
            assert!(
                !paths.data_dir.starts_with(legacy),
                "{platform}: data_dir {} dentro de {}",
                paths.data_dir.display(),
                legacy.display()
            );
        }
        assert!(
            paths.install_dir.to_string_lossy().contains("atrium-rust"),
            "{platform}: install_dir deve usar identidade própria: {}",
            paths.install_dir.display()
        );
        assert!(
            paths.data_dir.to_string_lossy().contains("atrium-rust"),
            "{platform}: data_dir deve usar identidade própria: {}",
            paths.data_dir.display()
        );
    }

    // Linux/macOS não usam ~/.local/bin compartilhado por padrão.
    for platform in [
        TargetPlatform::LinuxX64,
        TargetPlatform::LinuxArm64,
        TargetPlatform::MacosArm64,
        TargetPlatform::MacosX64,
    ] {
        let paths = platform.default_paths_from_home(home, Some(local));
        assert_ne!(
            paths.bin_dir,
            home.join(".local").join("bin"),
            "{platform}: bin_dir não pode ser o diretório compartilhado"
        );
        assert!(
            paths
                .bin_dir
                .starts_with(home.join(".local").join("share").join("atrium-rust"))
                || paths.bin_dir.starts_with(
                    home.join("Library")
                        .join("Application Support")
                        .join("atrium-rust")
                ),
            "{platform}: bin_dir deveria ficar na raiz própria: {}",
            paths.bin_dir.display()
        );
    }
}

#[test]
fn integracao_windows_usa_identidade_propria_e_verifica_dono() {
    let home = Path::new("/tmp/atrium-home-sintetico");
    let local = Path::new("/tmp/atrium-local-sintetico");
    for platform in [TargetPlatform::WindowsX64, TargetPlatform::WindowsArm64] {
        let paths = platform.default_paths_from_home(home, Some(local));
        let spec = IntegrationSpec {
            platform,
            version: "0.1.0-beta.2".to_string(),
            paths: paths.clone(),
            create_shortcuts: true,
            install_service: true,
        };
        let files = render_os_integration(&spec).unwrap();
        let names: Vec<String> = files.iter().map(|f| f.path.display().to_string()).collect();
        let all: String = files.iter().map(|f| f.content.as_str()).collect();

        assert!(
            !all.contains("Uninstall\\ATRIUM'")
                && !all.contains("Uninstall\\ATRIUM\"")
                && !all.contains("Uninstall\\ATRIUM\r"),
            "{platform}: não pode usar a chave de desinstalação do ATRIUM antigo"
        );
        assert!(
            !all.contains("ATRIUM.lnk"),
            "{platform}: não pode usar o atalho do ATRIUM antigo"
        );
        assert!(
            all.contains("ATRIUM Senda.lnk"),
            "{platform}: deve usar atalho com nome próprio"
        );
        assert!(
            all.contains("Uninstall\\br.adv.atrium.rust"),
            "{platform}: deve usar chave de desinstalação própria"
        );
        assert!(
            !all.to_ascii_lowercase().contains("reg delete"),
            "{platform}: desinstalador não pode apagar registro direto sem verificar dono"
        );
        assert!(
            all.contains("InstallLocation") && all.contains("TargetPath"),
            "{platform}: scripts devem conferir dono do registro e do atalho"
        );
        assert!(
            names.iter().any(|p| p.ends_with("uninstall-atrium.ps1")),
            "{platform}: desinstalador deve ter rotina de verificação de dono"
        );
        assert!(
            !paths.install_dir.to_string_lossy().contains("\\ATRIUM\\"),
            "{platform}: install_dir deve ficar fora da pasta do ATRIUM antigo"
        );
    }
}

#[test]
fn integracao_unix_usa_nomes_proprios_e_marcador_de_dono() {
    let home = Path::new("/tmp/atrium-home-sintetico");
    let local = Path::new("/tmp/atrium-local-sintetico");

    for platform in [TargetPlatform::LinuxX64, TargetPlatform::LinuxArm64] {
        let paths = platform.default_paths_from_home(home, Some(local));
        let files = render_os_integration(&IntegrationSpec {
            platform,
            version: "0.1.0-beta.2".to_string(),
            paths: paths.clone(),
            create_shortcuts: true,
            install_service: true,
        })
        .unwrap();
        let names: Vec<String> = files.iter().map(|f| f.path.display().to_string()).collect();
        let all: String = files.iter().map(|f| f.content.as_str()).collect();
        assert!(
            names.iter().any(|p| p.ends_with("atrium-senda.desktop")),
            "{platform}: desktop deve ter nome próprio"
        );
        assert!(
            names.iter().any(|p| p.ends_with("atrium-senda.service")),
            "{platform}: serviço deve ter nome próprio"
        );
        assert!(all.contains("ATRIUM-MANAGED"));
        assert!(!names.iter().any(|p| p.ends_with("/atrium.desktop")));
        assert!(!names.iter().any(|p| p.ends_with("/atrium.service")));
        assert!(!paths.bin_dir.ends_with(".local/bin"));
    }

    for platform in [TargetPlatform::MacosArm64, TargetPlatform::MacosX64] {
        let paths = platform.default_paths_from_home(home, Some(local));
        let files = render_os_integration(&IntegrationSpec {
            platform,
            version: "0.1.0-beta.2".to_string(),
            paths: paths.clone(),
            create_shortcuts: true,
            install_service: true,
        })
        .unwrap();
        let names: Vec<String> = files.iter().map(|f| f.path.display().to_string()).collect();
        let all: String = files.iter().map(|f| f.content.as_str()).collect();
        assert!(
            names.iter().any(|p| p.contains("ATRIUM Senda.app")),
            "{platform}: bundle deve ter nome próprio"
        );
        assert!(
            names
                .iter()
                .any(|p| p.ends_with("br.adv.atrium.rust.plist")),
            "{platform}: LaunchAgent próprio"
        );
        assert!(all.contains("ATRIUM-MANAGED"));
        assert!(!names.iter().any(|p| p.contains("/ATRIUM.app/")));
        assert!(!paths.bin_dir.ends_with(".local/bin"));
    }
}

#[test]
fn instalacao_recusa_sobrescrever_wrapper_externo_sem_tocar_nele() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let (zip, packed) = pack(tmp.path(), "0.1.0-beta.2");
    let bin_dir = tmp.path().join("bin-compartilhado");
    fs::create_dir_all(&bin_dir).unwrap();
    let wrapper = bin_dir.join(platform.binary_name().replace("atrium.exe", "atrium"));
    let foreign = "#!/bin/sh\necho outro-app\n";
    fs::write(&wrapper, foreign).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let paths = paths_with_bin(tmp.path(), bin_dir);
    let err = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0-beta.2".to_string()),
        },
        paths,
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap_err();
    assert!(
        matches!(
            err,
            InstallerError::UnsafePath { .. } | InstallerError::Config(_)
        ),
        "erro inesperado: {err:?}"
    );
    assert_eq!(
        fs::read_to_string(&wrapper).unwrap(),
        foreign,
        "arquivo externo não pode ser alterado"
    );
}

#[test]
fn desinstalacao_preserva_arquivo_externo_colocado_no_lugar_do_wrapper() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let (zip, packed) = pack(tmp.path(), "0.1.0-beta.2");
    let bin_dir = tmp.path().join("bin");
    let paths = paths_with_bin(tmp.path(), bin_dir);
    let report = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0-beta.2".to_string()),
        },
        paths: paths.clone(),
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap();

    let wrapper = paths.bin_dir.join("atrium");
    let foreign = "#!/bin/sh\necho arquivo-de-outro-programa\n";
    fs::write(&wrapper, foreign).unwrap();
    let report_uninstall = uninstall(&report.install_dir, false).unwrap();
    assert!(report_uninstall.removed_install_dir);
    assert!(
        wrapper.exists(),
        "desinstalação não pode apagar arquivo que não pertence à instalação"
    );
    assert_eq!(fs::read_to_string(&wrapper).unwrap(), foreign);
}

#[test]
fn atualizacao_de_instalacao_legada_migra_para_raiz_propria_sem_perder_cofre() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let home = tmp.path().join("home");
    let local = tmp.path().join("local");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&local).unwrap();

    let (zip_old, packed_old) = pack(tmp.path(), "0.1.0-beta.2");
    let ui_new_root = tmp.path().join("novo");
    fs::create_dir_all(&ui_new_root).unwrap();
    let ui_new = sample_ui(&ui_new_root);
    let zip_new = tmp.path().join("atrium-0.1.0-beta.3.zip");
    let packed_new = pack_release_bundle_with_version(
        &installer_bin(),
        &ui_new,
        &zip_new,
        platform,
        Some("0.1.0-beta.3"),
    )
    .unwrap();

    // Instala a beta.2 no layout antigo.
    let legacy = legacy_paths(&home, &local);
    let old_install = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip_old,
            expected_sha256: Some(packed_old.sha256),
            allow_unverified: false,
            version: Some("0.1.0-beta.2".to_string()),
        },
        paths: legacy.clone(),
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap();
    let vault_sentinel = legacy.data_dir.join("vault-sentinel.enc");
    fs::write(&vault_sentinel, b"cofre-sintetico-intocado").unwrap();
    let old_env = fs::read_to_string(&old_install.env_file_path).unwrap();
    let legacy_root = legacy.install_dir.parent().unwrap().to_path_buf();
    let foreign_sentinel = legacy_root.join("atrium-electron-antigo.bin");
    fs::write(&foreign_sentinel, b"instalacao-antiga-intocada").unwrap();

    // O novo instalador, sem diretórios explícitos, encontra a beta.2 legada e migra.
    let output = Command::new(installer_bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("LOCALAPPDATA", &local)
        .arg("install")
        .arg("--bundle")
        .arg(&zip_new)
        .arg("--sha256")
        .arg(&packed_new.sha256)
        .arg("--bundle-version")
        .arg("0.1.0-beta.3")
        .args([
            "--channel",
            "beta",
            "--no-shortcuts",
            "--no-service",
            "--yes",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", combined(&output));

    let new_paths = platform.default_paths_from_home(&home, Some(&local));
    assert_ne!(
        new_paths.install_dir, legacy.install_dir,
        "os caminhos padrão novos devem ser próprios, fora da raiz antiga"
    );
    let new_state = load_install_state(&new_paths.install_dir)
        .expect("estado no novo diretório próprio depois da migração");
    assert_eq!(new_state.active_version, "0.1.0-beta.3");
    assert_eq!(new_state.install_dir, new_paths.install_dir);
    assert_eq!(new_state.data_dir, new_paths.data_dir);
    assert_eq!(
        fs::read(new_paths.data_dir.join("vault-sentinel.enc")).unwrap(),
        b"cofre-sintetico-intocado"
    );
    let new_env = fs::read_to_string(new_paths.data_dir.join("atrium.env")).unwrap();
    for line in old_env
        .lines()
        .filter(|l| l.starts_with("ATRIUM_ENCRYPTION_KEY="))
    {
        assert!(new_env.lines().any(|l| l == line), "chave do cofre perdida");
    }
    assert!(new_env
        .lines()
        .any(|l| l == format!("ATRIUM_INSTALL_DIR={}", new_paths.install_dir.display())));
    assert!(new_env
        .lines()
        .any(|l| l == format!("ATRIUM_DATA_DIR={}", new_paths.data_dir.display())));
    assert_eq!(
        fs::read(&foreign_sentinel).unwrap(),
        b"instalacao-antiga-intocada",
        "arquivo de outra instalação na raiz antiga não pode ser tocado"
    );
}

#[test]
fn instalacao_por_bundle_sem_feed_configura_feed_oficial() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let (zip, packed) = pack(tmp.path(), "0.1.0-beta.2");
    let paths = paths_with_bin(tmp.path(), tmp.path().join("bin"));
    let report = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0-beta.2".to_string()),
        },
        paths,
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap();
    assert_eq!(
        report.state.update_feed_url.as_deref(),
        Some(
            "https://github.com/ricarossetto/atrium-rust/releases/download/v0.1.0-beta.2/manifest.signed.json"
        )
    );

    let tmp2 = TempDir::new().unwrap();
    let (zip2, packed2) = pack(tmp2.path(), "0.2.0");
    let report2 = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip2,
            expected_sha256: Some(packed2.sha256),
            allow_unverified: false,
            version: Some("0.2.0".to_string()),
        },
        paths: paths_with_bin(tmp2.path(), tmp2.path().join("bin")),
        channel: "stable".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap();
    assert_eq!(
        report2.state.update_feed_url.as_deref(),
        Some("https://github.com/ricarossetto/atrium-rust/releases/latest/download/manifest.signed.json")
    );
}

#[test]
fn estado_com_timestamp_invalido_e_corrigido_ao_carregar() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let (zip, packed) = pack(tmp.path(), "0.1.0-beta.2");
    let paths = paths_with_bin(tmp.path(), tmp.path().join("bin"));
    let report = install(&InstallConfig {
        platform,
        source: InstallSource::LocalBundle {
            zip_path: zip,
            expected_sha256: Some(packed.sha256),
            allow_unverified: false,
            version: Some("0.1.0-beta.2".to_string()),
        },
        paths,
        channel: "beta".to_string(),
        auto_update_enabled: true,
        update_feed_url: None,
        trusted_public_keys: Vec::new(),
        check_interval_minutes: 360,
        create_shortcuts: false,
        install_service: false,
    })
    .unwrap();
    let state_path = report.install_dir.join("install-state.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    state["updated_at"] = serde_json::Value::String("58950-11-10T22:53:47Z".to_string());
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    let loaded = load_install_state(&report.install_dir).unwrap();
    assert!(
        !loaded.updated_at.starts_with("58950")
            && loaded.updated_at.len() == 20
            && loaded.updated_at.ends_with('Z'),
        "updated_at inválido não foi tratado: {}",
        loaded.updated_at
    );
    let year: i32 = loaded.updated_at[..4].parse().unwrap_or_default();
    assert!(
        (2024..=2100).contains(&year),
        "ano inválido: {}",
        loaded.updated_at
    );
}

#[test]
fn status_sem_instalacao_mostra_mensagem_clara() {
    let tmp = TempDir::new().unwrap();
    let missing = tmp.path().join("sem-instalacao");
    let output = Command::new(installer_bin())
        .arg("status")
        .arg("--install-dir")
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = combined(&output);
    assert!(
        text.contains("Nenhuma instalação do ATRIUM encontrada"),
        "mensagem pouco clara: {text}"
    );
    assert!(!text.contains("erro de E/S"), "erro cru vazou: {text}");
    assert!(!text.contains("os error"), "erro cru vazou: {text}");
}
