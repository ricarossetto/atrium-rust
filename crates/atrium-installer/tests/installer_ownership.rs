//! Posse dos artefatos, atualização no lugar das betas antigas, reversão e
//! desinstalação. As instalações antigas usam o gerador congelado da beta.2.

#[path = "support/fixtures.rs"]
mod fixtures;

use std::fs;
#[cfg(unix)]
use std::process::Command;

use atrium_installer::{
    apply_update, default_binary_health_probe, install, load_install_state,
    pack_release_bundle_with_version, refresh_installed_scripts, uninstall, InstallReport,
    InstallSource, InstallState, InstallerError, TargetPlatform,
};
use fixtures::*;
use tempfile::TempDir;

// --- Bloqueio 1 -----------------------------------------------------------

#[test]
fn segunda_instalacao_nao_toma_nem_apaga_integracao_da_primeira() {
    for platform in [TargetPlatform::LinuxX64, TargetPlatform::MacosArm64] {
        let tmp = TempDir::new().unwrap();
        let a = shared_paths(tmp.path(), "a");
        let b = shared_paths(tmp.path(), "b");
        let report_a = install(&config(tmp.path(), platform, &a)).unwrap();
        let before: Vec<_> = report_a
            .managed_files
            .iter()
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect();

        let error = install(&config(tmp.path(), platform, &b)).unwrap_err();
        assert!(
            matches!(error, InstallerError::UnsafePath { .. }),
            "{platform}: {error:?}"
        );
        for (path, content) in &before {
            assert_eq!(&fs::read(path).unwrap(), content, "{}", path.display());
        }
        assert!(
            !b.install_dir.exists() && !b.data_dir.exists(),
            "{platform}: instalação recusada não pode deixar resíduos"
        );
        uninstall(&a.install_dir, false).unwrap();
        for (path, _) in &before {
            assert!(!path.exists(), "{platform}: sobrou {}", path.display());
        }
        assert!(
            !a.applications_dir.exists() || platform == TargetPlatform::LinuxX64,
            "bundle .app vazio não pode ficar para trás"
        );
    }
}

#[test]
fn desinstalar_nao_apaga_artefato_de_outra_instalacao_mesmo_listado_no_estado() {
    for platform in [TargetPlatform::LinuxX64, TargetPlatform::MacosArm64] {
        for legacy_owner in [false, true] {
            let tmp = TempDir::new().unwrap();
            let a = shared_paths(tmp.path(), "a");
            let b = shared_paths(tmp.path(), "b");
            install(&config(tmp.path(), platform, &a)).unwrap();
            // B assume os caminhos compartilhados depois de A (como fazia a beta.2).
            let theirs = if legacy_owner {
                plant_beta2(platform, &b)
            } else {
                for path in load_install_state(&a.install_dir).unwrap().managed_files {
                    fs::remove_file(path).unwrap();
                }
                install(&config(tmp.path(), platform, &b))
                    .unwrap()
                    .managed_files
            };
            uninstall(&a.install_dir, false).unwrap();
            for path in theirs {
                assert!(
                    path.exists(),
                    "{platform} legado={legacy_owner}: apagou {}",
                    path.display()
                );
            }
        }
    }
}

// --- Bloqueio 2 -----------------------------------------------------------

#[cfg(unix)] // no Windows não há wrapper em bin_dir
#[test]
fn reinstalar_preserva_arquivo_externo_que_tomou_o_lugar_do_wrapper() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let cfg = config(tmp.path(), platform, &paths);
    install(&cfg).unwrap();
    let wrapper = paths.bin_dir.join("atrium");
    let foreign = format!(
        "#!/bin/sh\n# usa o ATRIUM de {}\necho outro-programa\n",
        paths.install_dir.display()
    );
    fs::write(&wrapper, &foreign).unwrap();
    let report = install(&cfg).unwrap();
    assert_eq!(fs::read_to_string(&wrapper).unwrap(), foreign);
    assert!(!report.managed_files.contains(&wrapper));
    uninstall(&paths.install_dir, false).unwrap();
    assert_eq!(fs::read_to_string(&wrapper).unwrap(), foreign);
}

// --- Bloqueio 3 -----------------------------------------------------------

#[test]
fn falha_de_validacao_nao_altera_a_instalacao_antiga() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let home = tmp.path().join("home");
    let local = tmp.path().join("local");
    let legacy = platform.legacy_paths_from_home(&home, Some(&local));
    plant_beta2(platform, &legacy);
    let (zip, _, _) = pack(tmp.path(), platform, BETA3);
    let before = tree(&home);
    let output = cli_install(
        &home,
        &local,
        &[
            "--bundle",
            zip.to_str().unwrap(),
            "--sha256",
            &"0".repeat(64),
        ],
    );
    assert!(!output.status.success());
    assert_eq!(before, tree(&home));
}

#[test]
fn falha_na_sonda_de_saude_mantem_a_versao_e_a_integracao_anteriores() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(platform, &paths);
    let before = tree(tmp.path());

    let source = tmp.path().join("quebrado");
    fs::create_dir_all(source.join("ui")).unwrap();
    fs::write(source.join("ui/index.html"), "x").unwrap();
    fs::write(source.join("atrium"), "#!/bin/sh\nexit 3\n").unwrap();
    let zip = source.join("quebrado.zip");
    let packed = pack_release_bundle_with_version(
        &source.join("atrium"),
        &source.join("ui"),
        &zip,
        platform,
        Some(BETA3),
    )
    .unwrap();
    let mut cfg = config(tmp.path(), platform, &paths);
    cfg.source = InstallSource::LocalBundle {
        zip_path: zip,
        expected_sha256: Some(packed.sha256),
        allow_unverified: false,
        version: Some(BETA3.to_string()),
    };
    let error = install(&cfg).unwrap_err();
    assert!(
        matches!(error, InstallerError::HealthProbeFailed { .. }),
        "{error:?}"
    );
    let after = tree(tmp.path());
    for (path, content) in &before {
        assert_eq!(after.get(path), Some(content), "{}", path.display());
    }
    assert_eq!(
        load_install_state(&paths.install_dir)
            .unwrap()
            .active_version,
        BETA2
    );
}

#[cfg(unix)]
#[test]
fn falha_ao_gravar_integracao_reverte_tudo_o_que_ja_mudou() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(platform, &paths);
    let watched = [&paths.install_dir, &paths.data_dir, &paths.bin_dir];
    let before: Vec<_> = watched.iter().map(|dir| tree(dir)).collect();
    // O último artefato gravado (serviço) falha por falta de permissão.
    fs::set_permissions(&paths.service_dir, fs::Permissions::from_mode(0o555)).unwrap();
    if fs::write(paths.service_dir.join("probe"), "x").is_ok() {
        fs::set_permissions(&paths.service_dir, fs::Permissions::from_mode(0o755)).unwrap();
        return; // root ignora permissões; nada a verificar aqui.
    }
    let result = install(&config(tmp.path(), platform, &paths));
    fs::set_permissions(&paths.service_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(result.is_err());
    let after: Vec<_> = watched.iter().map(|dir| tree(dir)).collect();
    assert_eq!(before, after);
}

// --- Bloqueio 4 -----------------------------------------------------------

#[test]
fn beta2_no_caminho_padrao_e_atualizada_no_lugar_sem_mover_o_cofre() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let home = tmp.path().join("home");
    let local = tmp.path().join("local");
    let legacy = platform.legacy_paths_from_home(&home, Some(&local));
    let old_files = plant_beta2(platform, &legacy);
    let neighbour = legacy.install_dir.parent().unwrap().join("atrium-antigo");
    fs::write(&neighbour, "eletron").unwrap();
    let (zip, sha, _) = pack(tmp.path(), platform, BETA3);
    let args = ["--bundle", zip.to_str().unwrap(), "--sha256", &sha];
    // Duas execuções: a segunda também precisa cair no mesmo lugar.
    for _ in 0..2 {
        let output = cli_install(&home, &local, &args);
        assert!(output.status.success(), "{}", combined(&output));
        let state = load_install_state(&legacy.install_dir).unwrap();
        assert_eq!(state.active_version, BETA3);
        assert_eq!(state.data_dir, legacy.data_dir);
        assert_eq!(state.channel, "beta", "canal escolhido antes foi trocado");
        assert_vault_untouched(&legacy);
        let new = platform.default_paths_from_home(&home, Some(&local));
        assert!(!new.install_dir.exists() && !new.data_dir.exists());
        // Atalho e serviço já ativados pelo usuário seguem nos mesmos nomes.
        for path in &old_files {
            assert!(path.exists(), "sumiu {}", path.display());
            assert!(state.managed_files.contains(path), "{}", path.display());
        }
    }
    assert_eq!(fs::read_to_string(&neighbour).unwrap(), "eletron");
    uninstall(&legacy.install_dir, false).unwrap();
    for path in &old_files {
        assert!(!path.exists(), "sobrou {}", path.display());
    }
    assert_vault_untouched(&legacy);
    assert_eq!(fs::read_to_string(&neighbour).unwrap(), "eletron");
}

#[test]
fn beta2_personalizada_informada_por_install_dir_usa_o_cofre_registrado() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let home = tmp.path().join("home");
    let local = tmp.path().join("local");
    let mut paths = platform.legacy_paths_from_home(&home, Some(&local));
    paths.install_dir = tmp.path().join("meu app");
    paths.data_dir = tmp.path().join("meu cofre");
    plant_beta2(platform, &paths);
    let (zip, sha, _) = pack(tmp.path(), platform, BETA3);
    let install_dir = paths.install_dir.to_str().unwrap();
    let base = [
        "--bundle",
        zip.to_str().unwrap(),
        "--sha256",
        &sha,
        "--install-dir",
        install_dir,
    ];
    let output = cli_install(&home, &local, &base);
    assert!(output.status.success(), "{}", combined(&output));
    let state = load_install_state(&paths.install_dir).unwrap();
    assert_eq!(state.data_dir, paths.data_dir);
    assert_vault_untouched(&paths);
    let new = platform.default_paths_from_home(&home, Some(&local));
    assert!(!new.data_dir.exists(), "criou cofre vazio em silêncio");

    // Apontar outro cofre para a mesma instalação é recusado, sem efeito.
    let other = tmp.path().join("outro cofre");
    let mut args = base.to_vec();
    args.extend(["--data-dir", other.to_str().unwrap()]);
    let output = cli_install(&home, &local, &args);
    assert!(!output.status.success());
    assert!(!other.exists());
}

#[test]
fn cofre_antigo_sem_aplicativo_nao_e_ignorado_em_silencio() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let home = tmp.path().join("home");
    let local = tmp.path().join("local");
    let legacy = platform.legacy_paths_from_home(&home, Some(&local));
    plant_beta2(platform, &legacy);
    fs::remove_dir_all(&legacy.install_dir).unwrap();
    let (zip, sha, _) = pack(tmp.path(), platform, BETA3);
    let base = ["--bundle", zip.to_str().unwrap(), "--sha256", &sha];
    let output = cli_install(&home, &local, &base);
    assert!(!output.status.success());
    assert!(
        combined(&output).contains("--data-dir"),
        "{}",
        combined(&output)
    );
    let new = platform.default_paths_from_home(&home, Some(&local));
    assert!(!new.data_dir.exists());
    // Reaproveitando o cofre antigo de forma explícita.
    let mut args = base.to_vec();
    let data = legacy.data_dir.to_str().unwrap().to_string();
    args.extend(["--data-dir", &data]);
    let output = cli_install(&home, &local, &args);
    assert!(output.status.success(), "{}", combined(&output));
    assert_vault_untouched(&legacy);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // O `atrium.env` antigo cita outro install_dir; vale o do wrapper.
        let binary = new
            .install_dir
            .join("releases")
            .join(BETA3)
            .join("bin/atrium");
        fs::write(
            &binary,
            "#!/bin/sh\nprintf '%s|%s' \"$ATRIUM_INSTALL_DIR\" \"$ATRIUM_DATA_DIR\"\n",
        )
        .unwrap();
        fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
        let output = Command::new(new.bin_dir.join("atrium")).output().unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!("{}|{data}", new.install_dir.display())
        );
    }
}

// --- Bloqueio 6 -----------------------------------------------------------

#[test]
fn desinstalar_preserva_arquivos_desconhecidos_e_dados_dentro_da_pasta() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let mut paths = shared_paths(tmp.path(), "a");
    paths.data_dir = paths.install_dir.join("dados");
    install(&config(tmp.path(), platform, &paths)).unwrap();
    fs::write(paths.data_dir.join("vault.enc"), "cofre").unwrap();
    fs::write(paths.install_dir.join("anotacoes.txt"), "do usuario").unwrap();
    let report = uninstall(&paths.install_dir, false).unwrap();
    assert!(!report.removed_install_dir);
    let aviso = report.warnings.join("\n");
    assert!(aviso.contains("tem itens que não são do ATRIUM"), "{aviso}");
    assert!(aviso.contains("anotacoes.txt"), "{aviso}");
    assert!(!paths.install_dir.join("releases").exists());
    assert!(!paths.install_dir.join("install-state.json").exists());
    assert_eq!(
        fs::read_to_string(paths.data_dir.join("vault.enc")).unwrap(),
        "cofre"
    );
    assert_eq!(
        fs::read_to_string(paths.install_dir.join("anotacoes.txt")).unwrap(),
        "do usuario"
    );
}

// --- Achado 8 -------------------------------------------------------------

#[test]
fn atualizar_beta2_do_windows_troca_o_desinstalador_destrutivo() {
    let platform = TargetPlatform::WindowsX64;
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(platform, &paths);
    let start = paths.install_dir.join("atrium-start.cmd");
    let old_start = fs::read(&start).unwrap();
    let (check, updater) = update_to_beta3(tmp.path(), platform, &paths);
    apply_update(&check, &updater, default_binary_health_probe).unwrap();
    assert_safe_uninstaller(&paths);
    // O launcher antigo pode estar em execução: o cmd.exe relê o arquivo pela
    // posição, então trocá-lo aqui faria rodar um trecho qualquer.
    assert_eq!(fs::read(&start).unwrap(), old_start);
    let state = load_install_state(&paths.install_dir).unwrap();
    assert_eq!(state.active_version, BETA3);
    assert!(state
        .managed_files
        .contains(&paths.install_dir.join("uninstall-atrium.ps1")));
    assert_vault_untouched(&paths);
}

/// O atualizador da beta.2 promove a versão nova sem tocar nos scripts; quem os troca é
/// a beta.3, na primeira execução.
#[test]
fn primeira_execucao_apos_atualizador_da_beta2_troca_o_desinstalador() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(TargetPlatform::WindowsX64, &paths);
    let uninstaller = paths.install_dir.join("uninstall-atrium.cmd");
    let old = fs::read(&uninstaller).unwrap();

    // Enquanto a versão ativa for outra, nada muda.
    refresh_installed_scripts(&paths.install_dir, BETA3).unwrap();
    assert_eq!(fs::read(&uninstaller).unwrap(), old);

    let state_path = paths.install_dir.join("install-state.json");
    let state = fs::read_to_string(&state_path).unwrap().replace(
        &format!("\"active_version\": \"{BETA2}\""),
        &format!("\"active_version\": \"{BETA3}\""),
    );
    fs::write(&state_path, state).unwrap();
    fs::write(paths.install_dir.join("current-version.txt"), BETA3).unwrap();
    assert!(refresh_installed_scripts(&paths.install_dir, BETA3)
        .unwrap()
        .is_empty());
    assert_safe_uninstaller(&paths);
    assert_vault_untouched(&paths);

    // Rodar de novo a cada início não muda mais nada.
    let settled = tree(&paths.install_dir);
    refresh_installed_scripts(&paths.install_dir, BETA3).unwrap();
    assert_eq!(tree(&paths.install_dir), settled);

    // Um arquivo de outra origem no mesmo lugar é preservado, com aviso.
    fs::write(&uninstaller, "@echo off\r\nrem script de terceiro\r\n").unwrap();
    let warnings = refresh_installed_scripts(&paths.install_dir, BETA3).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(fs::read_to_string(&uninstaller)
        .unwrap()
        .contains("terceiro"));
}

#[test]
fn atualizacao_reprovada_na_sonda_nao_toca_na_integracao() {
    let platform = TargetPlatform::WindowsX64;
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let managed = plant_beta2(platform, &paths);
    let before: Vec<_> = managed.iter().map(|path| fs::read(path).unwrap()).collect();
    let (check, updater) = update_to_beta3(tmp.path(), platform, &paths);
    let error = apply_update(&check, &updater, |_| {
        Err(InstallerError::HealthProbeFailed {
            version: BETA3.to_string(),
            reason: "simulada".to_string(),
        })
    })
    .unwrap_err();
    assert!(matches!(error, InstallerError::HealthProbeFailed { .. }));
    let after: Vec<_> = managed.iter().map(|path| fs::read(path).unwrap()).collect();
    assert_eq!(before, after);
    assert!(!paths.install_dir.join("uninstall-atrium.ps1").exists());
}

// --- Achado 9 -------------------------------------------------------------

fn with_timestamps(installed: serde_json::Value, updated: serde_json::Value) -> InstallState {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(TargetPlatform::LinuxX64, &paths);
    let file = paths.install_dir.join("install-state.json");
    let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    for (key, value) in [("installed_at", installed), ("updated_at", updated)] {
        if value == "AUSENTE" {
            state.as_object_mut().unwrap().remove(key);
        } else {
            state[key] = value;
        }
    }
    fs::write(&file, serde_json::to_vec(&state).unwrap()).unwrap();
    load_install_state(&paths.install_dir).unwrap()
}

#[test]
fn datas_do_estado_voltam_ao_instante_real_ou_caem_no_valor_vizinho() {
    let valid = "2025-01-01T00:00:00Z";
    // 1.798.149.227 s gravados como ms: o instante real é recuperado.
    let state = with_timestamps(valid.into(), "58951-01-30T08:23:20Z".into());
    assert_eq!(state.updated_at, "2026-12-24T21:53:47Z");
    for bad in [
        serde_json::json!("2026-02-31T12:00:00Z"),
        serde_json::json!("2025-02-29T12:00:00Z"),
        serde_json::json!("10000-01-01T00:00:00Z"),
        serde_json::json!("lixo"),
        serde_json::Value::Null,
        serde_json::json!("AUSENTE"),
    ] {
        let state = with_timestamps(valid.into(), bad.clone());
        assert_eq!(state.updated_at, valid, "updated_at = {bad}");
        let state = with_timestamps(bad.clone(), valid.into());
        assert_eq!(state.installed_at, valid, "installed_at = {bad}");
        assert_eq!(state.updated_at, valid);
    }
}

#[test]
fn estado_ilegivel_interrompe_a_reinstalacao_em_vez_de_virar_instalacao_nova() {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(platform, &paths);
    fs::write(paths.install_dir.join("install-state.json"), "{ruim").unwrap();
    let before = tree(&paths.install_dir);
    assert!(install(&config(tmp.path(), platform, &paths)).is_err());
    assert_eq!(before, tree(&paths.install_dir));
}

// --- Achado 10 ------------------------------------------------------------

fn reinstall_with(channel: &str, feed: Option<&str>) -> InstallReport {
    let tmp = TempDir::new().unwrap();
    let platform = TargetPlatform::current().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let mut cfg = config(tmp.path(), platform, &paths);
    cfg.update_feed_url = feed.map(str::to_string);
    install(&cfg).unwrap();
    cfg.update_feed_url = None;
    cfg.channel = channel.to_string();
    install(&cfg).unwrap()
}

#[test]
fn reinstalar_em_outro_canal_troca_so_o_feed_oficial() {
    assert_eq!(
        reinstall_with("stable", None)
            .state
            .update_feed_url
            .as_deref(),
        Some(atrium_installer::DEFAULT_STABLE_UPDATE_FEED_URL)
    );
    let mine = "https://atualizacoes.exemplo.test/manifest.signed.json";
    assert_eq!(
        reinstall_with("stable", Some(mine))
            .state
            .update_feed_url
            .as_deref(),
        Some(mine)
    );
}
