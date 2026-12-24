//! Posse dos artefatos, atualização no lugar das betas antigas, reversão e
//! desinstalação. As instalações antigas usam o gerador congelado da beta.2.

#[path = "support/beta2_integration.rs"]
mod beta2;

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

const BETA2: &str = "0.1.0-beta.2";
const BETA3: &str = "0.1.0-beta.3";
const OLD_KEY: &str = "ATRIUM_ENCRYPTION_KEY=chave-sintetica-da-beta-2";

fn combined(output: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn pack(root: &Path, platform: TargetPlatform, version: &str) -> (PathBuf, String, u64) {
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

fn shared_paths(root: &Path, name: &str) -> PlatformPaths {
    PlatformPaths {
        install_dir: root.join(name).join("app"),
        data_dir: root.join(name).join("data"),
        bin_dir: root.join("shared-bin"),
        applications_dir: root.join("shared-apps").join("ATRIUM Senda.app"),
        service_dir: root.join("shared-services"),
    }
}

fn config(root: &Path, platform: TargetPlatform, paths: &PlatformPaths) -> InstallConfig {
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
fn plant_beta2(platform: TargetPlatform, paths: &PlatformPaths) -> Vec<PathBuf> {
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

fn assert_vault_untouched(paths: &PlatformPaths) {
    assert_eq!(
        fs::read_to_string(paths.data_dir.join("vault.enc")).unwrap(),
        "cofre-sintetico"
    );
    let env = fs::read_to_string(paths.data_dir.join("atrium.env")).unwrap();
    assert!(env.lines().any(|line| line == OLD_KEY), "chave perdida");
}

fn tree(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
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

fn cli_install(home: &Path, local: &Path, args: &[&str]) -> Output {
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
    let mut after = tree(&home);
    // `updates/` é a área de preparo do próprio instalador.
    after.remove(&legacy.install_dir.join("updates"));
    assert_eq!(before, after);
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
    let after: Vec<_> = watched
        .iter()
        .map(|dir| {
            let mut tree = tree(dir);
            tree.remove(&paths.install_dir.join("updates"));
            tree
        })
        .collect();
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

/// Serve um único arquivo por HTTP em loopback.
fn serve_once(body: Vec<u8>) -> String {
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

fn update_to_beta3(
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

fn assert_safe_uninstaller(paths: &PlatformPaths) {
    let cmd = fs::read_to_string(paths.install_dir.join("uninstall-atrium.cmd")).unwrap();
    assert!(
        !cmd.contains("reg delete") && !cmd.contains("ATRIUM.lnk"),
        "desinstalador destrutivo continua no lugar:\n{cmd}"
    );
    assert!(paths.install_dir.join("uninstall-atrium.ps1").is_file());
}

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
