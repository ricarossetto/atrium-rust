//! Caminhos relativos de betas antigas, pastas que nunca podem ser destino,
//! `--purge-data` seletivo e recuperação de interrupções em cada etapa.

#[path = "support/fixtures.rs"]
mod fixtures;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use atrium_installer::{
    install, load_install_state, refresh_installed_scripts, uninstall, InstallState,
    InstallerError, PlatformPaths, TargetPlatform,
};
use fixtures::*;
use tempfile::TempDir;

fn current() -> TargetPlatform {
    TargetPlatform::current().unwrap()
}

fn installer(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_atrium-installer"))
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("LOCALAPPDATA", home.join("local"))
        .current_dir(cwd)
        .args(args)
        .args(["--yes", "--json"])
        .output()
        .unwrap()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

// --- B1: caminhos relativos -------------------------------------------------

struct Relative {
    tmp: TempDir,
    home: PathBuf,
    old: PathBuf,
    elsewhere: PathBuf,
    app: PathBuf,
    data: PathBuf,
    wrapper: PathBuf,
    bundle: (PathBuf, String),
}

/// Beta.2 instalada de dentro de `antigo/` com `--install-dir legacyapp --data-dir
/// legacydata`: o estado e o wrapper guardam os textos relativos.
fn plant_relative(platform: TargetPlatform) -> Relative {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let old = tmp.path().join("antigo");
    let elsewhere = tmp.path().join("novo");
    for dir in [&home, &old, &elsewhere] {
        fs::create_dir_all(dir).unwrap();
    }
    let mut paths = platform.legacy_paths_from_home(&home, None);
    paths.install_dir = old.join("legacyapp");
    paths.data_dir = old.join("legacydata");
    plant_beta2(platform, &paths);
    let prefix = format!("{}/", old.display());
    let state = paths.install_dir.join("install-state.json");
    let wrapper = paths.bin_dir.join("atrium");
    for file in [&state, &paths.data_dir.join("atrium.env"), &wrapper] {
        if file.exists() {
            let content = fs::read_to_string(file).unwrap().replace(&prefix, "");
            fs::write(file, content).unwrap();
        }
    }
    let (zip, sha, _) = pack(tmp.path(), platform, BETA3);
    Relative {
        home,
        old,
        elsewhere,
        app: paths.install_dir,
        data: paths.data_dir,
        wrapper,
        bundle: (zip, sha),
        tmp,
    }
}

impl Relative {
    fn install(&self, cwd: &Path, install_dir: &str, extra: &[&str]) -> Output {
        let mut args = vec![
            "install",
            "--bundle",
            text(&self.bundle.0),
            "--sha256",
            &self.bundle.1,
            "--install-dir",
            install_dir,
        ];
        args.extend(extra);
        installer(&self.home, cwd, &args)
    }
}

#[test]
fn beta_com_caminhos_relativos_e_atualizada_onde_o_estado_foi_achado() {
    for from_old_dir in [false, true] {
        let old = plant_relative(current());
        let output = if from_old_dir {
            old.install(&old.old, "legacyapp", &[])
        } else {
            old.install(&old.elsewhere, text(&old.app), &[])
        };
        assert!(output.status.success(), "{}", combined(&output));
        assert!(fs::read_dir(&old.elsewhere).unwrap().next().is_none());
        let raw: InstallState =
            serde_json::from_slice(&fs::read(old.app.join("install-state.json")).unwrap()).unwrap();
        assert_eq!(raw.active_version, BETA3);
        assert_eq!((&raw.install_dir, &raw.data_dir), (&old.app, &old.data));
        assert_eq!(
            fs::read_to_string(old.data.join("vault.enc")).unwrap(),
            "cofre-sintetico"
        );
        // Quem escreveu o wrapper relativo é incerto: fica como está, com aviso.
        if cfg!(unix) {
            let content = fs::read_to_string(&old.wrapper).unwrap();
            assert!(content.contains("INSTALL_DIR='legacyapp'"));
            assert!(combined(&output).contains("caminho relativo"));
            fs::remove_file(&old.wrapper).unwrap();
            let output = old.install(&old.elsewhere, text(&old.app), &[]);
            assert!(output.status.success(), "{}", combined(&output));
            let content = fs::read_to_string(&old.wrapper).unwrap();
            let id = atrium_installer::installation_id(current(), &old.app);
            assert!(content.contains(&id), "ID não vem do caminho absoluto");
        }
        let output = installer(
            &old.home,
            &old.elsewhere,
            &["uninstall", "--install-dir", text(&old.app)],
        );
        assert!(output.status.success(), "{}", combined(&output));
        assert!(!old.app.exists() && old.data.join("vault.enc").exists());
    }
}

#[test]
fn cofre_relativo_nao_localizado_recusa_sem_criar_outro() {
    let old = plant_relative(current());
    let moved = old.tmp.path().join("cofre-movido");
    fs::rename(&old.data, &moved).unwrap();
    let before = tree(old.tmp.path());
    let output = old.install(&old.elsewhere, text(&old.app), &[]);
    assert!(!output.status.success());
    let message = combined(&output);
    assert!(
        message.contains("--data-dir") && message.contains("legacydata"),
        "{message}"
    );
    let empty = old.tmp.path().join("vazio");
    let output = old.install(
        &old.elsewhere,
        text(&old.app),
        &["--data-dir", text(&empty)],
    );
    assert!(!output.status.success(), "aceitou pasta sem cofre");
    assert_eq!(before, tree(old.tmp.path()));

    let output = old.install(
        &old.elsewhere,
        text(&old.app),
        &["--data-dir", text(&moved)],
    );
    assert!(output.status.success(), "{}", combined(&output));
    assert_eq!(load_install_state(&old.app).unwrap().data_dir, moved);
}

#[test]
fn scripts_do_windows_com_caminho_relativo_sao_renovados_na_pasta_certa() {
    let old = plant_relative(TargetPlatform::WindowsX64);
    let state = fs::read_to_string(old.app.join("install-state.json")).unwrap();
    fs::write(old.app.join("current-version.txt"), BETA3).unwrap();
    fs::create_dir_all(old.app.join("releases").join(BETA3)).unwrap();
    assert!(state.contains("\"legacyapp\""));
    refresh_installed_scripts(&old.app, BETA3).unwrap();
    let cmd = fs::read_to_string(old.app.join("uninstall-atrium.cmd")).unwrap();
    assert!(!cmd.contains("reg delete"), "{cmd}");
}

// --- B2: pastas proibidas e purge seletivo ------------------------------------

#[test]
fn pastas_perigosas_sao_recusadas_na_instalacao() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("casa/usuario");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("documento.txt"), "do usuario").unwrap();
    let cwd = tmp.path().join("cwd");
    fs::create_dir_all(&cwd).unwrap();
    let (zip, sha, _) = pack(tmp.path(), current(), BETA3);
    let app = tmp.path().join("x/app");
    let data = tmp.path().join("x/dados");
    let parent = home.parent().unwrap().to_path_buf();
    let dotted = home.join("sub/..");
    let before = tree(tmp.path());
    for (install_dir, data_dir) in [
        (&app, &home),
        (&app, &parent),
        (&app, &dotted),
        (&home, &data),
        (&parent, &data),
        (&app, &app),
        (&app, &tmp.path().join("x")),
        (&app, &app.join("releases/dados")),
        (&app, &app.join("updates")),
        (&app, &PathBuf::new()),
        (&PathBuf::new(), &data),
    ] {
        let output = installer(
            &home,
            &cwd,
            &[
                "install",
                "--bundle",
                text(&zip),
                "--sha256",
                &sha,
                "--install-dir",
                text(install_dir),
                "--data-dir",
                text(data_dir),
            ],
        );
        assert!(
            !output.status.success(),
            "aceitou {install_dir:?} + {data_dir:?}"
        );
        assert_eq!(before, tree(tmp.path()), "{install_dir:?} + {data_dir:?}");
    }
}

fn set_state(install_dir: &Path, edit: impl Fn(&mut serde_json::Value)) {
    let path = install_dir.join("install-state.json");
    let mut state: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    edit(&mut state);
    fs::write(path, serde_json::to_vec(&state).unwrap()).unwrap();
}

#[test]
fn purge_recusa_estado_que_aponta_para_pasta_perigosa() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("casa/usuario");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join("documento.txt"), "do usuario").unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let app = text(&paths.install_dir);
    for dir in [
        home.clone(),
        home.parent().unwrap().to_path_buf(),
        PathBuf::new(),
        PathBuf::from("dados"),
        paths.install_dir.parent().unwrap().to_path_buf(),
    ] {
        set_state(&paths.install_dir, |state| {
            state["data_dir"] = text(&dir).into()
        });
        let before = tree(tmp.path());
        let output = installer(
            &home,
            tmp.path(),
            &["uninstall", "--install-dir", app, "--purge-data"],
        );
        assert!(!output.status.success(), "aceitou {dir:?}");
        assert_eq!(before, tree(tmp.path()), "{dir:?}");
    }

    // O próprio aplicativo registrado na pasta do usuário.
    fs::copy(
        paths.install_dir.join("install-state.json"),
        home.join("install-state.json"),
    )
    .unwrap();
    fs::create_dir_all(home.join("releases")).unwrap();
    fs::write(home.join("releases/foto.txt"), "do usuario").unwrap();
    set_state(&home, |state| state["install_dir"] = text(&home).into());
    let before = tree(tmp.path());
    let output = installer(
        &home,
        tmp.path(),
        &["uninstall", "--install-dir", text(&home)],
    );
    assert!(!output.status.success());
    assert_eq!(before, tree(tmp.path()));
}

#[test]
fn purge_apaga_so_o_que_o_atrium_criou() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let data = &paths.data_dir;
    let workspace = "workspaces/ws-12345678-1234-1234-1234-123456789012";
    let ours = vault_files();
    write_all(data, &ours);
    let theirs = [
        "contrato.docx",
        "documents/peticao.pdf",
        "backups/foto.jpg",
        "projetos/app-state.json",
        &format!("{workspace}/nota.txt"),
    ];
    for name in &theirs {
        let path = data.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "x").unwrap();
    }
    #[cfg(unix)]
    let outside = {
        let outside = tmp.path().join("fora");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("app-state.json"), "x").unwrap();
        std::os::unix::fs::symlink(&outside, data.join("workspaces/ws-link")).unwrap();
        outside
    };
    let report = uninstall(&paths.install_dir, true).unwrap();
    for (name, _) in &ours {
        assert!(!data.join(name).exists(), "sobrou {name}");
    }
    assert!(!data.join("atrium.env").exists());
    for name in theirs {
        assert!(data.join(name).exists(), "apagou {name}");
        let file = Path::new(name).file_name().unwrap().to_str().unwrap();
        // Dentro de uma pasta desconhecida, o aviso cita a pasta.
        assert!(
            report
                .warnings
                .iter()
                .any(|line| line.contains(file) || line.contains("projetos")),
            "{name} sem aviso: {:?}",
            report.warnings
        );
    }
    assert!(!data.join("migrations").exists() && !data.join("recovery").exists());
    #[cfg(unix)]
    assert!(outside.join("app-state.json").exists());

    // Só com arquivos do ATRIUM, a pasta inteira some.
    let clean = shared_paths(tmp.path(), "b");
    install(&config(tmp.path(), current(), &clean)).unwrap();
    let report = uninstall(&clean.install_dir, true).unwrap();
    assert!(report.data_purged && !clean.data_dir.exists());
}

#[cfg(unix)]
#[test]
fn permissao_so_muda_em_pasta_nova_ou_vazia() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let tmp = TempDir::new().unwrap();
    for (name, vault, expected) in [("a", true, 0o755), ("b", false, 0o700)] {
        let mut paths = shared_paths(tmp.path(), name);
        paths.bin_dir = tmp.path().join(name).join("bin");
        let mut cfg = config(tmp.path(), current(), &paths);
        cfg.create_shortcuts = false;
        cfg.install_service = false;
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        if vault {
            // Cofre de uma instalação removida, com um arquivo do usuário ao lado.
            let env = format!("{OLD_KEY}\n");
            write_all(&paths.data_dir, &[("atrium.env", &*env), ("nota.txt", "x")]);
        }
        let report = install(&cfg).unwrap();
        assert_eq!(mode(&paths.data_dir), expected, "{name}");
        assert_eq!(
            report.warnings.iter().any(|line| line.contains("permiss")),
            expected == 0o755
        );
    }
}

/// Uma falha depois de assumir a pasta vazia devolve a permissão e não deixa marcador.
#[cfg(unix)]
#[test]
fn falha_na_instalacao_devolve_a_pasta_vazia_como_estava() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    fs::create_dir_all(&paths.data_dir).unwrap();
    fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o755)).unwrap();
    // `Applications` como arquivo: a integração falha depois da pasta de dados.
    fs::write(tmp.path().join("shared-services"), "x").unwrap();
    let cfg = config(tmp.path(), current(), &paths);
    let before = tree(tmp.path());
    assert!(install(&cfg).is_err());
    assert_eq!(before, tree(tmp.path()));
    let mode = fs::metadata(&paths.data_dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o755);
}

/// Reinstalar sem a pasta de dados criaria um cofre vazio no lugar do verdadeiro.
#[test]
fn reinstalar_com_o_cofre_ausente_recusa_sem_criar_outro() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let cfg = config(tmp.path(), current(), &paths);
    install(&cfg).unwrap();
    fs::rename(&paths.data_dir, tmp.path().join("desmontado")).unwrap();
    let before = tree(tmp.path());
    let error = install(&cfg).unwrap_err().to_string();
    assert!(error.contains("Nenhum cofre novo"), "{error}");
    assert_eq!(before, tree(tmp.path()));
}

#[test]
fn versoes_e_preparo_so_perdem_o_que_e_do_atrium() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let mine = [
        paths.install_dir.join("releases/fotos/ferias.jpg"),
        paths.install_dir.join("updates/rascunho.txt"),
    ];
    for path in &mine {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "do usuario").unwrap();
    }
    let report = uninstall(&paths.install_dir, false).unwrap();
    for path in &mine {
        assert!(path.exists(), "apagou {}", path.display());
    }
    assert!(!paths.install_dir.join("releases").join(BETA3).exists());
    assert!(!report.warnings.is_empty());
}

// --- B3: interrupções ----------------------------------------------------------

/// O atualizador da beta.2 caiu depois do ponteiro e antes do estado.
#[test]
fn queda_no_atualizador_da_beta2_ainda_troca_o_desinstalador() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(TargetPlatform::WindowsX64, &paths);
    fs::create_dir_all(paths.install_dir.join("releases").join(BETA3).join("bin")).unwrap();
    fs::write(paths.install_dir.join("current-version.txt"), BETA3).unwrap();
    refresh_installed_scripts(&paths.install_dir, BETA3).unwrap();
    assert_safe_uninstaller(&paths);
    let raw: InstallState =
        serde_json::from_slice(&fs::read(paths.install_dir.join("install-state.json")).unwrap())
            .unwrap();
    assert_eq!(raw.active_version, BETA3);
    assert_eq!(raw.previous_version.as_deref(), Some(BETA2));
}

/// No Windows a beta.2 apagava o arquivo antes de renomear o temporário.
#[test]
fn estado_perdido_na_troca_volta_do_temporario() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(current(), &paths);
    fs::rename(
        paths.install_dir.join("install-state.json"),
        paths
            .install_dir
            .join(".install-state.json.tmp-0123456789abcdef"),
    )
    .unwrap();
    let mut cfg = config(tmp.path(), current(), &paths);
    cfg.paths.data_dir = tmp.path().join("outro-cofre");
    assert!(install(&cfg).is_err(), "tratou como instalação nova");
    cfg.paths.data_dir.clone_from(&paths.data_dir);
    let report = install(&cfg).unwrap();
    assert_eq!(report.state.previous_version.as_deref(), Some(BETA2));
    assert_vault_untouched(&paths);
    assert_no_leftovers(&paths);
}

fn assert_no_leftovers(paths: &PlatformPaths) {
    let left: Vec<_> = tree(&paths.install_dir)
        .into_keys()
        .chain(tree(&paths.data_dir).into_keys())
        .chain(tree(&paths.bin_dir).into_keys())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            name.contains(".tmp-")
                || name.contains("staging")
                || name.contains("replaced")
                || name.contains("removing")
                || name == "updates"
        })
        .collect();
    assert!(left.is_empty(), "resíduos: {left:?}");
}

#[test]
fn reinstalacao_recupera_a_versao_guardada_e_limpa_as_sobras() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let cfg = config(tmp.path(), current(), &paths);
    install(&cfg).unwrap();
    let updates = paths.install_dir.join("updates");
    fs::create_dir_all(updates.join("install-staging-0123456789ab")).unwrap();
    let staging = updates.join("staging-0.1.0-beta.3-01234567");
    write_all(&staging, &[(WORK_MARKER, ""), ("extracted/x", "x")]);
    let replaced = updates.join(format!("replaced-{BETA3}-0123456789ab"));
    write_all(&replaced, &[(WORK_MARKER, "")]);
    fs::rename(
        paths.install_dir.join("releases").join(BETA3),
        replaced.join("release"),
    )
    .unwrap();
    // Basta a execução seguinte, mesmo que ela não chegue a instalar.
    let mut broken = cfg.clone();
    if let atrium_installer::InstallSource::LocalBundle {
        expected_sha256, ..
    } = &mut broken.source
    {
        *expected_sha256 = Some("0".repeat(64));
    }
    assert!(install(&broken).is_err());
    let binary = paths
        .install_dir
        .join("releases")
        .join(BETA3)
        .join("bin")
        .join(current().binary_name());
    assert!(binary.is_file(), "aplicativo continua quebrado");
    assert_no_leftovers(&paths);
}

#[test]
fn recusa_de_instalacao_nova_nao_deixa_pastas() {
    let tmp = TempDir::new().unwrap();
    let mut paths = shared_paths(tmp.path(), "a");
    paths.install_dir = tmp.path().join("raiz/nova/app");
    paths.data_dir = tmp.path().join("raiz/nova/data");
    fs::create_dir_all(&paths.bin_dir).unwrap();
    let mut cfg = config(tmp.path(), TargetPlatform::LinuxX64, &paths);
    cfg.create_shortcuts = false;
    fs::write(paths.bin_dir.join("atrium"), "outro").unwrap();
    let before = tree(tmp.path());
    let error = install(&cfg).unwrap_err();
    assert!(
        matches!(error, InstallerError::UnsafePath { .. }),
        "{error}"
    );
    assert_eq!(before, tree(tmp.path()));
}

#[cfg(unix)]
#[test]
fn desinstalar_com_versoes_ou_preparo_em_link_termina_sem_seguir_o_link() {
    for name in ["releases", "updates"] {
        let tmp = TempDir::new().unwrap();
        let paths = shared_paths(tmp.path(), "a");
        install(&config(tmp.path(), current(), &paths)).unwrap();
        let outside = tmp.path().join("fora");
        let link = paths.install_dir.join(name);
        if link.exists() {
            fs::rename(&link, &outside).unwrap();
        } else {
            fs::create_dir_all(&outside).unwrap();
        }
        fs::write(outside.join("importante.txt"), "x").unwrap();
        let before = tree(&outside);
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let report = uninstall(&paths.install_dir, false).unwrap();
        assert_eq!(before, tree(&outside));
        assert!(!paths.install_dir.join("install-state.json").exists());
        assert!(report.warnings.iter().any(|line| line.contains(name)));
    }
}

// --- B3: queda em cada etapa ---------------------------------------------------

const SWEEP_OP: &str = "ATRIUM_SWEEP_OP";
const SWEEP_ROOT: &str = "ATRIUM_SWEEP_ROOT";

/// Uma operação interrompida em cada um dos seus pontos de gravação.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Op {
    Fresh,
    OverBeta2,
    Reinstall,
    Update,
    Refresh,
    Rollback,
    Uninstall,
    Purge,
    /// Outra instalação passa a usar o cofre de `a`.
    Join,
    /// Essa outra instalação sai.
    Leave,
}

impl Op {
    const ALL: [Self; 10] = [
        Self::Fresh,
        Self::OverBeta2,
        Self::Reinstall,
        Self::Update,
        Self::Refresh,
        Self::Rollback,
        Self::Uninstall,
        Self::Purge,
        Self::Join,
        Self::Leave,
    ];

    fn prepare(self, root: &Path, platform: TargetPlatform) {
        let paths = shared_paths(root, "a");
        if self == Self::Fresh {
            return;
        }
        if matches!(self, Self::Join | Self::Leave) {
            install(&config(root, platform, &paths)).unwrap();
            if self == Self::Leave {
                install(&config(root, platform, &joined(root))).unwrap();
            }
            return;
        }
        plant_beta2(platform, &paths);
        if self == Self::Refresh {
            // O atualizador da beta.2 já promoveu a versão, com os scripts dela no lugar.
            let binary = paths.install_dir.join("releases").join(BETA3).join("bin");
            fs::create_dir_all(&binary).unwrap();
            fs::write(binary.join(platform.binary_name()), "beta3").unwrap();
            fs::write(paths.install_dir.join("current-version.txt"), BETA3).unwrap();
        }
        if matches!(
            self,
            Self::Reinstall | Self::Rollback | Self::Uninstall | Self::Purge
        ) {
            install(&config(root, platform, &paths)).unwrap();
        }
        if self == Self::Purge {
            // Só com arquivos do ATRIUM, o purge retomado precisa terminar o serviço.
            fs::remove_file(paths.data_dir.join("vault.enc")).unwrap();
            write_all(&paths.data_dir, &vault_files());
        }
        if self == Self::Reinstall {
            let page = paths.install_dir.join("releases").join(BETA3);
            fs::write(page.join("ui-dist/index.html"), "conteudo antigo").unwrap();
        }
    }

    fn run(self, root: &Path, platform: TargetPlatform) -> atrium_installer::Result<()> {
        let paths = shared_paths(root, "a");
        match self {
            Self::Fresh | Self::OverBeta2 | Self::Reinstall => {
                install(&config(root, platform, &paths)).map(drop)
            }
            Self::Update => {
                let (check, updater) = update_to_beta3(root, platform, &paths);
                atrium_installer::apply_update(&check, &updater, |_| Ok(())).map(drop)
            }
            Self::Refresh => {
                let version = std::env::var("ATRIUM_SWEEP_VERSION");
                let version = version.as_deref().unwrap_or(BETA3);
                refresh_installed_scripts(&paths.install_dir, version).map(drop)
            }
            Self::Rollback => {
                atrium_installer::rollback_to_previous(&paths.install_dir, None).map(drop)
            }
            Self::Uninstall | Self::Purge => {
                uninstall(&paths.install_dir, self == Self::Purge).map(drop)
            }
            Self::Join => install(&config(root, platform, &joined(root))).map(drop),
            Self::Leave => uninstall(&joined(root).install_dir, false).map(drop),
        }
    }

    /// O que a pessoa faria depois da queda.
    fn retry(self, root: &Path, platform: TargetPlatform) {
        let paths = shared_paths(root, "a");
        let active = load_install_state(&paths.install_dir).map(|state| state.active_version);
        match (self, active) {
            // A troca já valia: o aplicativo só abre de novo.
            (Self::Update, Ok(active)) if active == BETA3 => {
                refresh_installed_scripts(&paths.install_dir, BETA3).unwrap();
            }
            (Self::Rollback, Ok(active)) if active == BETA2 => {
                refresh_installed_scripts(&paths.install_dir, BETA2).unwrap();
            }
            // O estado sai por último: sem ele não há mais nada a remover.
            (Self::Uninstall | Self::Purge, Err(InstallerError::NotInstalled(_))) => {}
            _ => self.run(root, platform).unwrap(),
        }
    }
}

fn relative_paths(root: &Path) -> Vec<PathBuf> {
    ["a", "shared-bin", "shared-apps", "shared-services"]
        .iter()
        .flat_map(|name| tree(&root.join(name)).into_keys())
        .map(|path| path.strip_prefix(root).unwrap().to_path_buf())
        .collect()
}

/// Processo filho das varreduras: roda uma operação e cai na etapa pedida.
#[test]
fn filho_da_varredura() {
    let (Ok(op), Ok(root)) = (std::env::var(SWEEP_OP), std::env::var(SWEEP_ROOT)) else {
        return;
    };
    let (op, platform) = op.split_once(' ').unwrap();
    let op = Op::ALL
        .into_iter()
        .find(|candidate| format!("{candidate:?}") == op)
        .unwrap();
    op.run(Path::new(&root), platform.parse().unwrap()).unwrap();
}

fn crash_at(op: Op, platform: TargetPlatform, root: &Path, step: u32) -> bool {
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "filho_da_varredura", "--nocapture"])
        .env(SWEEP_OP, format!("{op:?} {}", platform.id()))
        .env(SWEEP_ROOT, root)
        .env("ATRIUM_TEST_ABORT_AT", step.to_string())
        .output()
        .unwrap();
    match output.status.code() {
        Some(0) => false,
        // Código usado só pela queda simulada.
        Some(86) => true,
        _ => panic!("{}", combined(&output)),
    }
}

fn sweep(op: Op, platform: TargetPlatform, expected_steps: u32) {
    let reference = TempDir::new().unwrap();
    op.prepare(reference.path(), platform);
    op.run(reference.path(), platform).unwrap();
    let settled = relative_paths(reference.path());

    let mut step = 1;
    loop {
        let label = format!("{op:?} {platform} etapa {step}");
        let tmp = TempDir::new().unwrap();
        let paths = shared_paths(tmp.path(), "a");
        op.prepare(tmp.path(), platform);
        if !crash_at(op, platform, tmp.path(), step) {
            break;
        }
        if !matches!(op, Op::Fresh | Op::Purge) {
            assert_vault_untouched(&paths);
        }
        if matches!(op, Op::OverBeta2 | Op::Reinstall | Op::Update | Op::Refresh) {
            load_install_state(&paths.install_dir).unwrap();
        }
        // Em três de cada quatro etapas, a retomada também cai, em um dos primeiros passos.
        let resumes = match op {
            Op::Fresh | Op::OverBeta2 | Op::Reinstall => true,
            Op::Uninstall | Op::Purge => load_install_state(&paths.install_dir).is_ok(),
            _ => false,
        };
        if resumes && step % 4 != 0 {
            crash_at(op, platform, tmp.path(), step % 4);
        }
        op.retry(tmp.path(), platform);
        let mut after = relative_paths(tmp.path());
        if matches!(op, Op::Uninstall | Op::Purge) {
            // Na última etapa só falta apagar a pasta, já vazia.
            after.retain(|path| path != Path::new("a/app") || !tree(&paths.install_dir).is_empty());
        }
        if op == Op::Uninstall {
            // O registro sai depois do estado; na última queda ele sobra, sem efeito.
            after.retain(|path| !path.ends_with(DATA_MARKER));
        }
        assert_eq!(after, settled, "{label}");
        if matches!(op, Op::Uninstall | Op::Purge) {
            assert!(tree(&paths.install_dir).is_empty(), "{label}");
        } else {
            let pointer = fs::read_to_string(paths.install_dir.join("current-version.txt"));
            let state: InstallState = serde_json::from_slice(
                &fs::read(paths.install_dir.join("install-state.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(pointer.unwrap().trim(), state.active_version, "{label}");
            let release = paths
                .install_dir
                .join("releases")
                .join(&state.active_version);
            assert!(release.join("bin").is_dir(), "{label}");
            let expected = if op == Op::Rollback { BETA2 } else { BETA3 };
            assert_eq!(state.active_version, expected, "{label}");
            if matches!(op, Op::OverBeta2 | Op::Reinstall | Op::Update | Op::Refresh) {
                assert_eq!(state.previous_version.as_deref(), Some(BETA2), "{label}");
            }
            if op == Op::Reinstall {
                let page = fs::read_to_string(release.join("ui-dist/index.html")).unwrap();
                assert_ne!(page, "conteudo antigo", "{label}");
            }
            if platform == TargetPlatform::WindowsX64 {
                assert_safe_uninstaller(&paths);
            }
        }
        if op != Op::Fresh && op != Op::Purge {
            assert_vault_untouched(&paths);
        }
        step += 1;
    }
    eprintln!("{op:?} {platform}: {} etapas", step - 1);
    assert!(
        step > expected_steps,
        "{op:?} {platform}: só {} etapas",
        step - 1
    );
}

#[test]
fn queda_em_cada_etapa_da_instalacao_nova() {
    sweep(Op::Fresh, current(), 8);
}

#[test]
fn queda_em_cada_etapa_da_instalacao_sobre_a_beta2() {
    sweep(Op::OverBeta2, current(), 8);
}

#[cfg(unix)]
#[test]
fn queda_em_cada_etapa_da_instalacao_sobre_a_beta2_do_windows() {
    sweep(Op::OverBeta2, TargetPlatform::WindowsX64, 8);
}

#[test]
fn queda_em_cada_etapa_da_reinstalacao() {
    sweep(Op::Reinstall, current(), 5);
}

#[test]
fn queda_em_cada_etapa_da_atualizacao() {
    sweep(Op::Update, current(), 8);
}

#[cfg(unix)]
#[test]
fn queda_em_cada_etapa_da_atualizacao_do_windows() {
    sweep(Op::Update, TargetPlatform::WindowsX64, 8);
}

#[test]
fn queda_em_cada_etapa_da_renovacao_dos_scripts() {
    sweep(Op::Refresh, TargetPlatform::WindowsX64, 3);
}

#[test]
fn queda_em_cada_etapa_da_reversao() {
    sweep(Op::Rollback, current(), 3);
}

#[test]
fn queda_em_cada_etapa_da_desinstalacao() {
    sweep(Op::Uninstall, current(), 4);
    sweep(Op::Purge, current(), 5);
}

// --- B4: `Exec` do `.desktop` ----------------------------------------------------

/// Primeira etapa da especificação: escape geral de valores do tipo string.
#[cfg(target_os = "linux")]
fn desktop_string(value: &str) -> String {
    let mut out = String::new();
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        out.push(match chars.next() {
            Some('\\') => '\\',
            Some('s') => ' ',
            Some('n') => '\n',
            Some('t') => '\t',
            Some('r') => '\r',
            other => panic!("escape inválido na string: \\{other:?}"),
        });
    }
    out
}

/// Segunda etapa: aspas do `Exec`; depois, os códigos de campo (`%%`).
#[cfg(target_os = "linux")]
fn desktop_exec(value: &str) -> Vec<String> {
    let mut args = vec![String::new()];
    let mut quoted = false;
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => quoted = !quoted,
            ' ' if !quoted => args.push(String::new()),
            '\\' if quoted => match chars.next() {
                Some(next @ ('"' | '`' | '$' | '\\')) => args.last_mut().unwrap().push(next),
                other => panic!("escape inválido no Exec: \\{other:?}"),
            },
            '`' | '$' | '\\' => panic!("{ch} fora de escape"),
            _ => args.last_mut().unwrap().push(ch),
        }
    }
    args.iter().map(|arg| arg.replace("%%", "%")).collect()
}

/// `$` como `\\$` e `\` como quatro barras são o formato certo: a especificação aplica o
/// escape de string antes das aspas do `Exec`.
#[cfg(target_os = "linux")]
#[test]
fn exec_do_desktop_chega_ao_caminho_exato_nas_duas_etapas() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    for (index, name) in ["d'água $HOME `id` \"x\" a\\b & c", "100% %f"]
        .iter()
        .enumerate()
    {
        let mut paths = shared_paths(tmp.path(), "a");
        paths.bin_dir = tmp.path().join(name);
        paths.applications_dir = tmp.path().join(format!("apps{index}"));
        let files = atrium_installer::render_os_integration(&atrium_installer::IntegrationSpec {
            platform: TargetPlatform::LinuxX64,
            version: BETA3.to_string(),
            paths: paths.clone(),
            create_shortcuts: true,
            install_service: false,
        })
        .unwrap();
        let desktop = files
            .iter()
            .find(|file| file.path.extension().is_some_and(|ext| ext == "desktop"))
            .unwrap();
        let exec = desktop
            .content
            .lines()
            .find_map(|line| line.strip_prefix("Exec="))
            .unwrap();
        let wrapper = paths.bin_dir.join("atrium");
        let argv = [text(&wrapper).to_string(), "serve".to_string()];
        assert_eq!(desktop_exec(&desktop_string(exec)), argv);

        // Confirmação com a implementação real (GLib), quando ela existe na máquina.
        let gio = Command::new("python3")
            .args(["-c", "from gi.repository import Gio, GLib"])
            .output();
        if !gio.is_ok_and(|output| output.status.success()) {
            eprintln!("python3 com GLib/Gio ausente: só a decodificação em Rust foi conferida");
            continue;
        }
        fs::create_dir_all(&paths.bin_dir).unwrap();
        fs::create_dir_all(&paths.applications_dir).unwrap();
        // O GLib não acha o programa quando o caminho tem `%`; só o outro caso é aberto.
        let launches = !name.contains('%');
        let probe = tmp.path().join(format!("argv{index}"));
        fs::write(
            &wrapper,
            "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" > \"$ATRIUM_PROBE.tmp\"\n\
             mv \"$ATRIUM_PROBE.tmp\" \"$ATRIUM_PROBE\"\n",
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&desktop.path, &desktop.content).unwrap();
        let output = Command::new("python3")
            .args([
                "-c",
                "import sys\n\
                 from gi.repository import Gio, GLib\n\
                 key = GLib.KeyFile()\n\
                 key.load_from_file(sys.argv[1], GLib.KeyFileFlags.NONE)\n\
                 value = key.get_string('Desktop Entry', 'Exec')\n\
                 print('\\n'.join(GLib.shell_parse_argv(value)[1]))\n\
                 if sys.argv[2] == 'abrir':\n\
                 \x20   Gio.DesktopAppInfo.new_from_filename(sys.argv[1]).launch([], None)\n",
            ])
            .arg(&desktop.path)
            .arg(if launches { "abrir" } else { "ler" })
            .env("ATRIUM_PROBE", &probe)
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", combined(&output));
        let parsed = String::from_utf8(output.stdout).unwrap().replace("%%", "%");
        assert_eq!(parsed.trim_end(), argv.join("\n"));
        if launches {
            for _ in 0..100 {
                if probe.exists() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            assert_eq!(
                fs::read_to_string(&probe).unwrap().trim_end(),
                argv.join("\n")
            );
        }
    }
}

// --- B2: posse da pasta antes de qualquer gravação ---------------------------------

const DATA_MARKER: &str = ".atrium-dados";
const WORK_MARKER: &str = ".atrium-instalador";

fn payload() -> serde_json::Value {
    serde_json::json!({
        "iv": "AAAAAAAAAAAAAAAA",
        "tag": "AAAAAAAAAAAAAAAAAAAAAA==",
        "ciphertext": "c2ludGV0aWNv",
    })
}

fn envelope(schema: &str) -> String {
    serde_json::json!({
        "version": 1, "schema": schema, "algorithm": "aes-256-gcm",
        "workspaceId": "ws-default", "updatedAt": "2026-12-24T00:00:00.000Z",
        "encrypted": payload(),
    })
    .to_string()
}

/// Um exemplar de cada arquivo que o ATRIUM grava, no formato real.
fn vault_files() -> Vec<(String, String)> {
    use sha2::{Digest, Sha256};
    let state = serde_json::json!({
        "version": 1, "schemaVersion": 12, "appVersion": "0.1.0", "algorithm": "aes-256-gcm",
        "revision": "x", "updatedAt": "2026-12-24T00:00:00.000Z", "encrypted": payload(),
    })
    .to_string();
    let security = serde_json::json!({
        "configured": true, "username": "ana", "users": [],
        "defaultWorkspaceId": "ws-default", "loginAttempts": {},
    })
    .to_string();
    let backup = serde_json::json!({
        "format": "atrium-encrypted-backup-v2", "workspaceId": "ws-default",
        "encryptedState": payload(),
    })
    .to_string();
    let runtime = serde_json::json!({
        "version": 1, "algorithm": "aes-256-gcm", "encrypted": payload(),
    })
    .to_string();
    let hash = |text: &str| {
        Sha256::digest(text.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let journal = serde_json::json!({
        "version": 1, "startedAt": "2026-12-24T00:00:00.000Z", "status": "in_progress",
        "entries": [{ "index": 0, "backupFile": "0000.orig", "originalSha256": hash(&state) }],
    })
    .to_string();
    let registry = serde_json::json!({
        "version": 1, "updatedAt": "2026-12-24T00:00:00.000Z",
        "workspaces": [{ "workspaceId": "ws-default", "displayName": "A", "status": "active", "isDefault": true }],
    })
    .to_string();
    let audit =
        "{\"action\":\"create\",\"actor\":\"ana\",\"portal\":\"eproc\",\"timestamp\":\"2026\"}\n";
    let sync = "{\"version\":1,\"captures\":0,\"lastRecebidas\":0,\"lastNormalizadas\":0}";
    let workspace = "workspaces/ws-12345678-1234-1234-1234-123456789012";
    let blob = envelope("atrium-document-blob-v1");
    [
        ("app-state.json", state.clone()),
        ("app-state.json.tmp-0123456789ab", state.clone()),
        ("runtime.json", runtime),
        ("security.json", security),
        ("sessions.enc.json", envelope("atrium-sessions-snapshot-v1")),
        (
            "collector-queue.enc.json",
            envelope("atrium-collector-queue-v1"),
        ),
        (
            "communications.enc.json",
            envelope("atrium-communications-v1"),
        ),
        (
            "judicial-credentials.json",
            envelope("atrium-judicial-credentials-v1"),
        ),
        ("judicial-credentials-audit.jsonl", audit.to_string()),
        (
            "judicial-credentials-totp.json",
            "{\"cred-1\":57}".to_string(),
        ),
        ("domicilio-sync.identidade_1.json", sync.to_string()),
        ("workspaces-registry.json", registry),
        ("atrium-instance.lock", String::new()),
        ("atrium-instance.pid", "4294967295".to_string()),
        ("backups/atrium-backup-2026.atrium-backup", backup.clone()),
        (
            "migrations/pre-migration/pre-migration-2026.atrium-backup",
            backup,
        ),
        (
            "recovery/app-state-corrupt-2026-12-24T00-00-00-000Z.json",
            "ilegível".to_string(),
        ),
        (
            &format!("recovery/security-corrupt-{}.json", &hash("lixo")[..16]),
            "lixo".to_string(),
        ),
        ("recovery/key-rotate-journal/0000.orig", state.clone()),
        ("recovery/key-rotate-journal/manifest.json", journal),
        (
            "documents/documents-index.enc.json",
            envelope("atrium-documents-index-v1"),
        ),
        (
            "documents/doc-1.0123456789abcdef.doc.enc.json",
            blob.clone(),
        ),
        (
            "recovery/orphan-blobs/doc-1.0123456789abcdef.doc.enc.json.01234567",
            blob,
        ),
        (&format!("{workspace}/app-state.json"), state),
    ]
    .into_iter()
    .map(|(name, content)| (name.to_string(), content))
    .collect()
}

fn write_all(dir: &Path, files: &[(impl AsRef<str>, impl AsRef<str>)]) {
    for (name, content) in files {
        let path = dir.join(name.as_ref());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content.as_ref()).unwrap();
    }
}

/// Uma beta antiga instalada na pasta do usuário, ou com os dados nela, não é tocada.
#[cfg(unix)]
#[test]
fn instalacao_em_pasta_perigosa_nao_e_alterada_e_continua_abrindo() {
    use std::os::unix::fs::PermissionsExt;
    for op in [
        Op::OverBeta2,
        Op::Update,
        Op::Refresh,
        Op::Rollback,
        Op::Uninstall,
    ] {
        for home_is_app in [true, false] {
            if op == Op::Uninstall && !home_is_app {
                // Sem `--purge-data` a pasta de dados não é tocada: continua permitido.
                continue;
            }
            let tmp = TempDir::new().unwrap();
            let root = tmp.path();
            let paths = shared_paths(root, "a");
            plant_beta2(current(), &paths);
            let binary = paths.install_dir.join("releases").join(BETA2);
            let binary = binary.join("bin").join(current().binary_name());
            fs::write(&binary, "#!/bin/sh\necho aberto\n").unwrap();
            fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
            set_state(&paths.install_dir, |state| {
                state["previous_version"] = BETA2.into();
                if op == Op::Refresh {
                    state["active_version"] = BETA2.into();
                }
            });
            let home = if home_is_app {
                &paths.install_dir
            } else {
                &paths.data_dir
            };
            write_all(
                &paths.install_dir,
                &[
                    ("documento.txt", "do usuario"),
                    ("updates/staging-relatorios/contrato.txt", "do usuario"),
                ],
            );
            // O pacote é montado aqui para a comparação só ver a instalação.
            config(root, current(), &paths);
            let before = tree(&root.join("a"));
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "filho_da_varredura", "--nocapture"])
                .env("HOME", home)
                .env(SWEEP_OP, format!("{op:?} {}", current().id()))
                .env(SWEEP_ROOT, root)
                .env("ATRIUM_SWEEP_VERSION", BETA2)
                .output()
                .unwrap();
            let text = combined(&output);
            assert!(!output.status.success(), "{op:?} {home_is_app}: aceitou");
            assert!(text.contains("pasta do usuário"), "{op:?}: {text}");
            assert_eq!(before, tree(&root.join("a")), "{op:?} {home_is_app}");
            let opened = Command::new(paths.bin_dir.join("atrium")).output().unwrap();
            assert!(combined(&opened).contains("aberto"), "{op:?}");
        }
    }
}

#[cfg(unix)]
#[test]
fn instalacao_nova_recusa_pasta_de_dados_com_conteudo_alheio() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let tmp = TempDir::new().unwrap();
    for (index, file) in [
        "planilha.ods",
        "documents/contrato.docx",
        "backups/foto.jpg",
        "workspaces/meu-projeto/security.json",
        "security.json",
        "app-state.json",
        "atrium.env",
        ".atrium-dados",
    ]
    .iter()
    .enumerate()
    {
        let paths = shared_paths(tmp.path(), &index.to_string());
        write_all(&paths.data_dir, &[(file, "do usuario")]);
        fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = config(tmp.path(), current(), &paths);
        let before = tree(tmp.path());
        let error = install(&cfg).expect_err(file).to_string();
        assert!(error.contains("subpasta vazia"), "{file}: {error}");
        assert_eq!(before, tree(tmp.path()), "{file}");
        assert_eq!(mode(&paths.data_dir), 0o755, "{file}");
    }
}

#[test]
fn pasta_de_dados_propria_recebe_marcador_com_o_id_da_instalacao() {
    let tmp = TempDir::new().unwrap();
    for (name, exists) in [("nova", false), ("vazia", true)] {
        let mut paths = shared_paths(tmp.path(), name);
        paths.bin_dir = tmp.path().join(name).join("bin");
        paths.applications_dir = tmp.path().join(name).join("ATRIUM Senda.app");
        paths.service_dir = tmp.path().join(name).join("svc");
        if exists {
            fs::create_dir_all(&paths.data_dir).unwrap();
        }
        install(&config(tmp.path(), current(), &paths)).unwrap();
        let id = atrium_installer::installation_id(current(), &paths.install_dir);
        let marker = fs::read_to_string(paths.data_dir.join(DATA_MARKER)).unwrap();
        assert!(marker.contains(&id), "{marker}");

        // Desinstalada sem apagar os dados, outra pasta de aplicativo pode usá-los.
        uninstall(&paths.install_dir, false).unwrap();
        paths.install_dir = tmp.path().join(name).join("app2");
        install(&config(tmp.path(), current(), &paths)).unwrap();
        let id = atrium_installer::installation_id(current(), &paths.install_dir);
        let marker = fs::read_to_string(paths.data_dir.join(DATA_MARKER)).unwrap();
        assert!(marker.contains(&id), "{marker}");
        // O cofre já existia: a segunda instalação usa, mas não apaga.
        assert!(!uninstall(&paths.install_dir, true).unwrap().data_purged);
        assert!(paths.data_dir.join("atrium.env").exists());
    }
}

/// Cofre da beta.2, sem marcador, dividindo a pasta com arquivos de nome igual.
#[test]
fn purge_preserva_arquivo_do_usuario_com_nome_do_atrium() {
    for upgraded in [false, true] {
        let tmp = TempDir::new().unwrap();
        let paths = shared_paths(tmp.path(), "a");
        plant_beta2(current(), &paths);
        if upgraded {
            install(&config(tmp.path(), current(), &paths)).unwrap();
        }
        let ours = vault_files();
        write_all(&paths.data_dir, &ours);
        // O mesmo nome, em outro escritório e com conteúdo de outro programa.
        let other = "workspaces/ws-aaaaaaaa-1234-1234-1234-123456789012";
        let theirs: Vec<(String, String)> = ours
            .iter()
            .filter(|(name, _)| !name.contains('/'))
            .map(|(name, _)| format!("{other}/{name}"))
            .chain(
                [
                    "workspaces/meu-projeto/security.json",
                    "documents/contrato.docx",
                    "documents/meu.doc.enc.json",
                    "backups/atrium-backup-meu.atrium-backup",
                    "recovery/security-corrupt-0123456789abcdef.json",
                    "recovery/app-state-corrupt-minha-nota.json",
                    "recovery/key-rotate-journal/0001.orig",
                    "nota.txt",
                ]
                .map(str::to_string),
            )
            .map(|name| (name, "{\"config\": \"de outro programa\"}".to_string()))
            .collect();
        write_all(&paths.data_dir, &theirs);
        let report = uninstall(&paths.install_dir, true).unwrap();
        for (name, content) in &theirs {
            let kept = fs::read_to_string(paths.data_dir.join(name));
            assert_eq!(kept.as_ref().ok(), Some(content), "apagou {name}");
        }
        for (name, _) in &ours {
            assert!(!paths.data_dir.join(name).exists(), "sobrou {name}");
        }
        for name in ["atrium.env", DATA_MARKER] {
            assert!(!paths.data_dir.join(name).exists(), "sobrou {name}");
        }
        assert!(!report.data_purged && !report.warnings.is_empty());
    }
}

/// Instala, põe `ours` e `theirs` na pasta de dados, desinstala apagando os dados e exige que
/// só `theirs` fique, com o mesmo conteúdo.
fn assert_purge(ours: &[(String, String)], theirs: &[(String, String)]) {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    write_all(&paths.data_dir, ours);
    write_all(&paths.data_dir, theirs);
    let report = uninstall(&paths.install_dir, true).unwrap();
    for (name, _) in ours {
        assert!(!paths.data_dir.join(name).exists(), "sobrou {name}");
    }
    for (name, content) in theirs {
        let kept = fs::read_to_string(paths.data_dir.join(name));
        assert_eq!(kept.as_ref().ok(), Some(content), "apagou {name}");
    }
    assert_eq!(report.data_purged, theirs.is_empty());
    assert_eq!(paths.data_dir.exists(), !theirs.is_empty());
}

/// Conteúdo real de um arquivo de [`vault_files`].
fn sample(name: &str) -> String {
    let files = vault_files();
    let found = files.into_iter().find(|(found, _)| found == name);
    found.unwrap_or_else(|| panic!("sem exemplo de {name}")).1
}

fn named(files: &[(&str, &str)]) -> Vec<(String, String)> {
    files
        .iter()
        .map(|(name, content)| (name.to_string(), content.to_string()))
        .collect()
}

const FOREIGN: &str = "{\"config\": \"de outro programa\"}";

#[test]
fn purge_apaga_a_quarentena_de_documentos_no_lugar_em_que_o_servidor_grava() {
    let blob = envelope("atrium-document-blob-v1");
    let ours = named(&[
        (
            "recovery/orphan-blobs/doc-1.0123456789abcdef.doc.enc.json",
            &blob,
        ),
        (
            "recovery/orphan-blobs/doc-1.0123456789abcdef.doc.enc.json.01234567",
            &blob,
        ),
    ]);
    assert_purge(&ours, &[]);
    let theirs = named(&[
        ("recovery/orphan-blobs/meu.doc.enc.json", FOREIGN),
        ("recovery/orphan-blobs/foto.jpg", "x"),
        // Nenhuma versão gravou aqui.
        (
            "documents/orphan-blobs/doc-1.0123456789abcdef.doc.enc.json",
            &blob,
        ),
    ]);
    assert_purge(&ours, &theirs);
}

#[test]
fn purge_apaga_a_copia_bruta_da_rotacao_de_chave() {
    let state = sample("app-state.json");
    let ours = named(&[
        ("backups/pre-rotate-raw-ws-default-2026-12-24T00-00-00-000Z.json", &state),
        ("backups/pre-rotate-raw-filial-sul-2026-12-24T00-00-00-000Z.json", &state),
        (
            "backups/pre-rotate-raw-ws-12345678-1234-1234-1234-123456789012-2026-12-24T00-00-00-000Z.json",
            &state,
        ),
    ]);
    assert_purge(&ours, &[]);
    let theirs = named(&[
        (
            "backups/pre-rotate-raw-ws-default-2026-12-25T00-00-00-000Z.json",
            FOREIGN,
        ),
        (
            "backups/pre-rotate-raw-ws-default-2026-12-25T00-00-00-000Z.txt",
            &state,
        ),
        ("backups/pre-rotate-raw-ws-default.json", &state),
        (
            "backups/pre-rotate-raw-2026-12-25T00-00-00-000Z.json",
            &state,
        ),
        (
            "backups/pre-rotate-raw-Minha Cópia-2026-12-25T00-00-00-000Z.json",
            &state,
        ),
        ("backups/pre-rotate-raw-é.json", &state),
    ]);
    assert_purge(&ours, &theirs);
}

/// A rotação caiu antes de gravar o `manifest.json`, ou enquanto apagava o diário.
#[test]
fn purge_apaga_o_diario_de_rotacao_sem_manifesto() {
    let mut ours = Vec::new();
    for (index, name) in [
        "app-state.json",
        "security.json",
        "sessions.enc.json",
        "judicial-credentials.json",
        "collector-queue.enc.json",
        "communications.enc.json",
        "documents/documents-index.enc.json",
        "documents/doc-1.0123456789abcdef.doc.enc.json",
    ]
    .into_iter()
    .enumerate()
    {
        let copy = format!("recovery/key-rotate-journal/{index:04}.orig");
        ours.push((format!("{copy}.tmp-0123456789ab"), sample(name)));
        ours.push((copy, sample(name)));
    }
    assert_purge(&ours, &[]);
    let theirs = named(&[
        ("recovery/key-rotate-journal/0100.orig", FOREIGN),
        (
            "recovery/key-rotate-journal/nota.orig",
            &sample("app-state.json"),
        ),
    ]);
    assert_purge(&ours, &theirs);
}

#[test]
fn purge_apaga_escritorio_com_nome_livre() {
    let registry = sample("workspaces-registry.json").replace("ws-default", "filial-sul");
    let state = sample("app-state.json");
    let queue = sample("collector-queue.enc.json");
    let ours = named(&[
        ("workspaces-registry.json", &registry),
        ("workspaces/filial-sul/app-state.json", &state),
        // Fora do registro: a linha de comando aceita `--workspace` com qualquer nome válido.
        ("workspaces/avulso_2/collector-queue.enc.json", &queue),
        (
            "workspaces/avulso_3/recovery/app-state-corrupt-2026-12-24T00-00-00-000Z.json",
            "x",
        ),
    ]);
    assert_purge(&ours, &[]);
    let theirs = named(&[
        ("workspaces/filial-sul/nota.txt", "x"),
        ("workspaces/meu-projeto/security.json", FOREIGN),
        ("workspaces/meu-projeto/backups/foto.jpg", "x"),
        ("workspaces/Meu Projeto/app-state.json", &state),
    ]);
    assert_purge(&ours, &theirs);
}

/// Uma pasta vazia da pessoa, com nome que serviria a um escritório, não é apagada.
#[test]
fn purge_preserva_pasta_vazia_que_nao_e_de_escritorio() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let folder = paths.data_dir.join("workspaces/meu-projeto/backups");
    fs::create_dir_all(&folder).unwrap();
    let report = uninstall(&paths.install_dir, true).unwrap();
    assert!(folder.is_dir() && !report.data_purged);
    assert!(report
        .warnings
        .iter()
        .any(|line| line.contains("meu-projeto")));
}

#[test]
fn purge_apaga_a_sonda_esquecida_do_doctor() {
    let ours = named(&[(".atrium-doctor-4321-1766534400000000000", "")]);
    assert_purge(&ours, &[]);
    let theirs = named(&[
        (".atrium-doctor-4321-1766534400000000001", "x"),
        (".atrium-doctor-notas", ""),
        (".atrium-doctor-4321-", ""),
    ]);
    assert_purge(&ours, &theirs);
}

/// As pastas novas também não são seguidas quando são links.
#[cfg(unix)]
#[test]
fn purge_nao_segue_link_nas_pastas_de_quarentena_e_de_escritorio() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let outside = tmp.path().join("fora");
    let files = named(&[
        (
            "quarentena/doc-1.0123456789abcdef.doc.enc.json",
            &envelope("atrium-document-blob-v1"),
        ),
        ("escritorio/app-state.json", &sample("app-state.json")),
        ("estado.json", &sample("app-state.json")),
    ]);
    write_all(&outside, &files);
    let data = &paths.data_dir;
    for (link, target) in [
        ("recovery/orphan-blobs", "quarentena"),
        ("workspaces/filial-sul", "escritorio"),
        ("workspaces/filial-norte/recovery", "quarentena"),
        (
            "backups/pre-rotate-raw-ws-default-2026-12-24T00-00-00-000Z.json",
            "estado.json",
        ),
    ] {
        fs::create_dir_all(data.join(link).parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(outside.join(target), data.join(link)).unwrap();
    }
    let before = tree(&outside);
    let report = uninstall(&paths.install_dir, true).unwrap();
    assert_eq!(before, tree(&outside));
    assert!(!report.data_purged);
    assert!(data.join("recovery/orphan-blobs").is_symlink());
}

/// Sem marcador desta instalação nem `atrium.env`, nada é apagado.
#[test]
fn purge_sem_prova_de_posse_nao_apaga_nada() {
    let tmp = TempDir::new().unwrap();
    for (name, marker) in [
        ("a", None),
        (
            "b",
            Some("ATRIUM-MANAGED: 0123456789abcdef0123456789abcdef\n"),
        ),
    ] {
        let mut paths = shared_paths(tmp.path(), name);
        paths.bin_dir = tmp.path().join(name).join("bin");
        paths.applications_dir = tmp.path().join(name).join("ATRIUM Senda.app");
        paths.service_dir = tmp.path().join(name).join("svc");
        install(&config(tmp.path(), current(), &paths)).unwrap();
        write_all(&paths.data_dir, &vault_files());
        match marker {
            Some(text) => fs::write(paths.data_dir.join(DATA_MARKER), text).unwrap(),
            None => {
                fs::remove_file(paths.data_dir.join(DATA_MARKER)).unwrap();
                fs::remove_file(paths.data_dir.join("atrium.env")).unwrap();
            }
        }
        let before = tree(&paths.data_dir);
        let report = uninstall(&paths.install_dir, true).unwrap();
        assert_eq!(before, tree(&paths.data_dir), "{name}");
        assert!(!report.data_purged);
        assert!(report.warnings.iter().any(|line| line.contains("posse")));
        assert!(!paths.install_dir.exists());
    }
}

/// `updates/` só perde pastas com o nome exato e a marca do instalador.
#[test]
fn sobra_sem_a_marca_do_instalador_e_preservada() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let cfg = config(tmp.path(), current(), &paths);
    install(&cfg).unwrap();
    let updates = paths.install_dir.join("updates");
    let theirs = [
        "staging-relatorios/contrato.txt",
        "staging-0.1.0-beta.3-01234567/contrato.txt",
        "install-staging-0123456789ab/contrato.txt",
        "replaced-fotos/ferias.jpg",
        "uninstall-notas.ps1",
    ]
    .map(|name| (name, "do usuario"));
    write_all(&updates, &theirs);
    let ours = [
        "install-staging-ba9876543210",
        "staging-0.1.0-beta.3-76543210",
    ];
    for name in ours {
        write_all(
            &updates.join(name),
            &[(WORK_MARKER, ""), ("extracted/x", "x")],
        );
    }
    install(&cfg).unwrap();
    for name in ours {
        assert!(!updates.join(name).exists(), "sobrou {name}");
    }
    uninstall(&paths.install_dir, false).unwrap();
    for (name, _) in theirs {
        assert!(updates.join(name).exists(), "apagou {name}");
    }
}

#[test]
fn instalacao_nova_nao_sobrescreve_arquivos_do_usuario_na_pasta_do_aplicativo() {
    let tmp = TempDir::new().unwrap();
    for name in ["current-version.txt", "current"] {
        let paths = shared_paths(tmp.path(), name);
        write_all(&paths.install_dir, &[(name, "do usuario")]);
        let cfg = config(tmp.path(), current(), &paths);
        let before = tree(tmp.path());
        assert!(install(&cfg).is_err(), "sobrescreveu {name}");
        assert_eq!(before, tree(tmp.path()));
    }
}

// --- Cofre usado por mais de uma instalação ---------------------------------------

/// Instalação `name` com pastas próprias e o cofre `data_dir`.
fn beside(root: &Path, name: &str, data_dir: &Path) -> PlatformPaths {
    let dir = root.join(name);
    PlatformPaths {
        install_dir: dir.join("app"),
        data_dir: data_dir.to_path_buf(),
        bin_dir: dir.join("bin"),
        applications_dir: dir.join("ATRIUM Senda.app"),
        service_dir: dir.join("svc"),
    }
}

/// `b`, sobre o cofre de `a`.
fn joined(root: &Path) -> PlatformPaths {
    beside(root, "b", &shared_paths(root, "a").data_dir)
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Era {
    Beta1,
    Beta2,
    Now,
}

/// Instalação `a` da época, com um cofre completo e só com arquivos do ATRIUM.
fn plant(era: Era, root: &Path) -> PlatformPaths {
    let paths = shared_paths(root, "a");
    if era == Era::Now {
        install(&config(root, current(), &paths)).unwrap();
    } else {
        plant_beta2(current(), &paths);
        fs::remove_file(paths.data_dir.join("vault.enc")).unwrap();
    }
    if era == Era::Beta1 {
        // A beta.1 não gravava `ATRIUM_INSTALL_DIR`.
        let env = paths.data_dir.join("atrium.env");
        let text = fs::read_to_string(&env).unwrap();
        let lines = text
            .lines()
            .filter(|line| !line.starts_with("ATRIUM_INSTALL_DIR="));
        let text = lines.map(|line| format!("{line}\n")).collect::<String>();
        fs::write(env, text).unwrap();
    }
    write_all(&paths.data_dir, &vault_files());
    paths
}

/// O cofre, sem o marcador, que muda quando uma instalação entra ou sai.
fn vault(paths: &PlatformPaths) -> std::collections::BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut files = tree(&paths.data_dir);
    files.remove(&paths.data_dir.join(DATA_MARKER));
    files
}

fn assert_refused(paths: &PlatformPaths, label: &str) {
    let before = vault(paths);
    let report = uninstall(&paths.install_dir, true).unwrap();
    assert_eq!(before, vault(paths), "{label}: o cofre mudou");
    assert!(!report.data_purged, "{label}");
    let text = report.warnings.join("\n");
    assert!(
        text.contains("posse") && text.contains("apagar à mão"),
        "{label}: {text}"
    );
    assert!(!paths.install_dir.exists(), "{label}");
}

/// Recusa por outra instalação: para antes de mudar qualquer coisa, para A poder repetir.
fn assert_blocked(paths: &PlatformPaths, other: &PlatformPaths, label: &str) {
    let trees = || {
        let dirs = [&paths.install_dir, &paths.data_dir, &other.install_dir];
        dirs.map(|dir| tree(dir))
    };
    let (before, cofre) = (trees(), vault(paths));
    let result = uninstall(&paths.install_dir, true);
    assert_eq!(cofre, vault(paths), "{label}: o cofre mudou");
    assert_eq!(before, trees(), "{label}: algo mudou");
    let text = result.expect_err(label).to_string();
    for part in ["reinstale-a", "apague a pasta dela", "Nada foi removido"] {
        assert!(text.contains(part), "{label}: {text}");
    }
    assert!(
        text.contains(other.install_dir.to_str().unwrap()),
        "{label}: {text}"
    );
}

fn assert_purged(paths: &PlatformPaths, label: &str) {
    let report = uninstall(&paths.install_dir, true).unwrap();
    assert!(report.data_purged, "{label}: {:?}", report.warnings);
    assert!(!paths.data_dir.exists(), "{label}");
}

#[test]
fn purge_da_dona_e_recusado_enquanto_outra_usa_o_cofre() {
    for era in [Era::Now, Era::Beta1, Era::Beta2] {
        let label = format!("{era:?}");
        let tmp = TempDir::new().unwrap();
        let first = plant(era, tmp.path());
        let second = joined(tmp.path());
        install(&config(tmp.path(), current(), &second)).unwrap();
        assert_blocked(&first, &second, &label);
        uninstall(&first.install_dir, false).unwrap();
        // A que sobrou nunca foi a dona.
        assert_refused(&second, &label);
    }
}

#[test]
fn purge_de_quem_chegou_depois_e_recusado_e_o_da_dona_volta_a_valer() {
    for era in [Era::Now, Era::Beta1, Era::Beta2] {
        let label = format!("{era:?}");
        let tmp = TempDir::new().unwrap();
        let first = plant(era, tmp.path());
        let second = joined(tmp.path());
        let report = install(&config(tmp.path(), current(), &second)).unwrap();
        let text = report.warnings.join("\n");
        assert!(text.contains("--purge-data"), "{label} sem aviso: {text}");
        assert_eq!(text.contains("também é usado"), era != Era::Beta1, "{text}");
        if era == Era::Beta1 {
            // A beta.1 não deixa rastro, mas a origem é desconhecida.
            assert_refused(&second, &label);
        } else {
            assert_blocked(&second, &first, &label);
            uninstall(&second.install_dir, false).unwrap();
        }
        assert_purged(&first, &label);
    }
}

/// `b` perdeu só o `install-state.json`: o aplicativo dela ainda abre com o cofre.
#[test]
fn outra_instalacao_sem_estado_bloqueia_e_a_recusa_tem_saida() {
    for exit in ["reinstalar", "apagar a pasta"] {
        for left in ["tudo", "releases", "current", "current-version.txt"] {
            let label = format!("{exit}, sobrou {left}");
            if left == "current" && cfg!(windows) {
                continue;
            }
            let tmp = TempDir::new().unwrap();
            let first = plant(Era::Now, tmp.path());
            let second = joined(tmp.path());
            let cfg = config(tmp.path(), current(), &second);
            install(&cfg).unwrap();
            let app = &second.install_dir;
            fs::remove_file(app.join("install-state.json")).unwrap();
            for name in ["releases", "current", "current-version.txt"] {
                if left != "tudo" && left != name {
                    let _ = fs::remove_file(app.join(name));
                    let _ = fs::remove_dir_all(app.join(name));
                }
            }
            assert_blocked(&first, &second, &label);
            if exit == "apagar a pasta" {
                fs::remove_dir_all(app).unwrap();
            } else if left == "current-version.txt" {
                // Sem a versão que ele cita, o arquivo não é aceito: resta apagar a pasta.
                assert!(install(&cfg).is_err(), "{label}");
                continue;
            } else {
                install(&cfg).unwrap();
                assert_blocked(&first, &second, &label);
                uninstall(app, false).unwrap();
            }
            assert_purged(&first, &label);
        }
    }
}

/// O que sobra na pasta de `b` depois de removida pode ser só da pessoa.
#[test]
fn pasta_da_outra_so_com_arquivos_da_pessoa_nao_bloqueia() {
    let tmp = TempDir::new().unwrap();
    let first = plant(Era::Now, tmp.path());
    let second = joined(tmp.path());
    install(&config(tmp.path(), current(), &second)).unwrap();
    fs::remove_dir_all(&second.install_dir).unwrap();
    let theirs = [
        ("notas.txt", "x"),
        ("releases/fotos/ferias.jpg", "x"),
        ("current-version.txt", "minhas notas"),
        ("current/rascunho.txt", "x"),
    ];
    write_all(&second.install_dir, &theirs);
    assert_purged(&first, "arquivos da pessoa");
    for (name, _) in theirs {
        assert!(second.install_dir.join(name).exists(), "{name}");
    }
}

/// Reinstalar quem chegou depois não a torna dona, nem se o marcador ou o campo do
/// estado se perder.
#[test]
fn quem_chegou_depois_nunca_vira_dona() {
    for lost in ["nada", "marcador", "estado"] {
        let tmp = TempDir::new().unwrap();
        plant(Era::Beta1, tmp.path());
        let second = joined(tmp.path());
        let cfg = config(tmp.path(), current(), &second);
        install(&cfg).unwrap();
        match lost {
            "marcador" => fs::remove_file(second.data_dir.join(DATA_MARKER)).unwrap(),
            // O que um servidor da beta.2 faz ao gravar o estado.
            "estado" => set_state(&second.install_dir, |state| {
                state.as_object_mut().unwrap().remove("vault_origin");
            }),
            _ => {}
        }
        install(&cfg).unwrap();
        assert_refused(&second, lost);
    }
}

#[test]
fn outra_instalacao_apagada_a_mao_nao_bloqueia_e_ilegivel_bloqueia() {
    let tmp = TempDir::new().unwrap();
    let first = plant(Era::Now, tmp.path());
    let second = joined(tmp.path());
    install(&config(tmp.path(), current(), &second)).unwrap();
    fs::remove_dir_all(&second.install_dir).unwrap();
    assert_purged(&first, "apagada");

    let tmp = TempDir::new().unwrap();
    let first = plant(Era::Now, tmp.path());
    let second = joined(tmp.path());
    install(&config(tmp.path(), current(), &second)).unwrap();
    fs::write(second.install_dir.join("install-state.json"), "{").unwrap();
    assert_blocked(&first, &second, "ilegível");
    fs::remove_dir_all(&second.install_dir).unwrap();
    assert_purged(&first, "ilegível e depois apagada");
}

#[test]
fn beta_atualizada_no_lugar_continua_podendo_apagar_o_proprio_cofre() {
    for era in [Era::Beta1, Era::Beta2] {
        for way in [
            "nenhuma",
            "instalador",
            "atualizador",
            "os dois",
            "duas vezes",
        ] {
            let label = format!("{era:?} {way}");
            let tmp = TempDir::new().unwrap();
            let paths = plant(era, tmp.path());
            if ["atualizador", "os dois"].contains(&way) {
                let (check, updater) = update_to_beta3(tmp.path(), current(), &paths);
                atrium_installer::apply_update(&check, &updater, |_| Ok(())).unwrap();
            }
            let times = match way {
                "instalador" | "os dois" => 1,
                "duas vezes" => 2,
                _ => 0,
            };
            for _ in 0..times {
                let report = install(&config(tmp.path(), current(), &paths)).unwrap();
                let text = report.warnings.join("\n");
                assert!(!text.contains("--purge-data"), "{label}: {text}");
            }
            assert_purged(&paths, &label);
        }
    }
}

/// Regressão do Windows real: atualizar a beta.2 no mesmo install_dir reconhece o
/// cofre legado como próprio (sem aviso e podendo purgar) e regrava os scripts com o
/// marcador da instalação, incluso o desinstalador `.ps1` que a beta.2 não tinha.
#[test]
fn beta2_do_windows_atualizada_no_mesmo_install_dir_vira_dona_e_scripts_tem_marcador() {
    let platform = TargetPlatform::WindowsX64;
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(platform, &paths);
    // Como nas demais instalações da época: só arquivos que o ATRIUM reconhece no cofre.
    fs::remove_file(paths.data_dir.join("vault.enc")).unwrap();

    let report = install(&config(tmp.path(), platform, &paths)).unwrap();
    let avisos = report.warnings.join("\n");
    assert!(!avisos.contains("--purge-data"), "{avisos}");
    assert!(!avisos.contains("não há registro"), "{avisos}");
    assert_eq!(
        report.state.vault_origin,
        Some(atrium_installer::VaultOrigin::Own)
    );
    let marcador = format!(
        "ATRIUM-MANAGED: {}",
        atrium_installer::installation_id(platform, &paths.install_dir)
    );
    for name in [
        "atrium-start.cmd",
        "uninstall-atrium.cmd",
        "uninstall-atrium.ps1",
        "register-windows-integration.ps1",
        "register-windows-autostart.ps1",
    ] {
        let content = fs::read_to_string(paths.install_dir.join(name)).unwrap();
        assert!(content.contains(&marcador), "{name}: {content}");
    }
    assert_purged(&paths, "beta2 Windows");
}

/// O marcador vai junto na cópia. Nem na mesma pasta de aplicativo ele vale como prova.
#[test]
fn cofre_copiado_de_outro_computador_e_usado_mas_nao_apagado() {
    for era in [Era::Now, Era::Beta1, Era::Beta2] {
        for same_path in [true, false] {
            let label = format!("{era:?} {same_path}");
            let tmp = TempDir::new().unwrap();
            let first = plant(era, tmp.path());
            fs::remove_dir_all(&first.install_dir).unwrap();
            for name in ["shared-bin", "shared-apps", "shared-services"] {
                let _ = fs::remove_dir_all(tmp.path().join(name));
            }
            let mut here = first;
            if !same_path {
                here.install_dir = tmp.path().join("c/app");
            }
            let before = vault(&here);
            let report = install(&config(tmp.path(), current(), &here)).unwrap();
            assert_eq!(before, vault(&here), "{label}");
            assert!(
                report.warnings.join("\n").contains("--purge-data"),
                "{label}"
            );
            assert_refused(&here, &label);
        }
    }
}

/// Sem um marcador legível não se sabe quem mais usa o cofre.
#[test]
fn marcador_perdido_ou_ilegivel_nao_autoriza_apagar() {
    for content in [None, Some(""), Some("minhas notas\n")] {
        for reinstall in [false, true] {
            let label = format!("{content:?} {reinstall}");
            let tmp = TempDir::new().unwrap();
            let paths = plant(Era::Now, tmp.path());
            let marker = paths.data_dir.join(DATA_MARKER);
            match content {
                None => fs::remove_file(&marker).unwrap(),
                Some(text) => fs::write(&marker, text).unwrap(),
            }
            if reinstall {
                install(&config(tmp.path(), current(), &paths)).unwrap();
                if let Some(text) = content {
                    assert_eq!(fs::read_to_string(&marker).unwrap(), text);
                }
            }
            assert_refused(&paths, &label);
        }
    }
}

/// Queda em cada etapa em que `b` entra no cofre de `a`, ou sai dele.
#[test]
fn queda_no_registro_nao_apaga_nem_prende_o_cofre() {
    for op in [Op::Join, Op::Leave] {
        for retry in [false, true] {
            let mut step = 1;
            loop {
                let label = format!("{op:?} {retry} etapa {step}");
                let tmp = TempDir::new().unwrap();
                op.prepare(tmp.path(), current());
                let first = shared_paths(tmp.path(), "a");
                let second = joined(tmp.path());
                write_all(&first.data_dir, &vault_files());
                let before = vault(&first);
                if !crash_at(op, current(), tmp.path(), step) {
                    break;
                }
                let temporary = |path: &PathBuf| path.to_string_lossy().contains(".tmp-");
                let mut after = vault(&first);
                after.retain(|path, _| !temporary(path) || before.contains_key(path));
                assert_eq!(before, after, "{label}");
                let exists = atrium_installer::has_installation(&second.install_dir);
                if retry && (op == Op::Join || exists) {
                    op.run(tmp.path(), current()).unwrap();
                }
                // Registrada e com uma versão na pasta, `b` já conta, mesmo sem estado.
                let marker = fs::read_to_string(first.data_dir.join(DATA_MARKER)).unwrap();
                let exists = marker.contains(text(&second.install_dir))
                    && (atrium_installer::has_installation(&second.install_dir)
                        || second.install_dir.join("releases").join(BETA3).exists());
                if op == Op::Join && retry {
                    assert_eq!(before, vault(&first), "{label}: sobra");
                    assert_blocked(&second, &first, &label);
                    uninstall(&second.install_dir, false).unwrap();
                    assert_purged(&first, &label);
                } else if exists {
                    assert_blocked(&first, &second, &label);
                    fs::remove_dir_all(&second.install_dir).unwrap();
                    assert_purged(&first, &label);
                } else {
                    assert_purged(&first, &label);
                }
                step += 1;
            }
            eprintln!("{op:?} retomada={retry}: {} etapas", step - 1);
            assert!(step > 3, "{op:?}: só {} etapas", step - 1);
        }
    }
}

/// A instalação que caiu no meio e foi repetida continua dona do cofre.
#[test]
fn queda_no_registro_nao_tira_a_posse_de_quem_criou_o_cofre() {
    for op in [Op::Fresh, Op::OverBeta2, Op::Reinstall] {
        let mut step = 1;
        loop {
            let tmp = TempDir::new().unwrap();
            let paths = shared_paths(tmp.path(), "a");
            op.prepare(tmp.path(), current());
            if !crash_at(op, current(), tmp.path(), step) {
                break;
            }
            op.run(tmp.path(), current()).unwrap();
            let _ = fs::remove_file(paths.data_dir.join("vault.enc"));
            write_all(&paths.data_dir, &vault_files());
            assert_purged(&paths, &format!("{op:?} etapa {step}"));
            step += 1;
        }
    }
}

/// Regressão das etapas 8 e 10 no Windows: `uninstall` sem `--purge-data` precisa
/// recusar antes de renomear `releases`, deixando `releases.removing-*` pela metade.
#[test]
fn uninstall_sem_purge_recusa_com_servidor_aberto_antes_de_apagar() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let mut lock = atrium_security::InstanceLock::acquire(&paths.data_dir).unwrap();
    let before = tree(&paths.install_dir);

    let err = uninstall(&paths.install_dir, false).unwrap_err();
    assert!(err.to_string().contains("o ATRIUM está aberto"), "{err}");
    assert_eq!(
        tree(&paths.install_dir),
        before,
        "removeu algo antes de recusar"
    );
    assert!(
        !fs::read_dir(&paths.install_dir).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("releases.removing-")),
        "deixou releases.removing"
    );
    assert!(paths.data_dir.join("atrium.env").exists());

    lock.release().unwrap();
    drop(lock);
    let report = uninstall(&paths.install_dir, false).unwrap();
    assert!(!report.data_purged);
    assert!(paths.data_dir.join("atrium.env").exists());
}

/// A beta.2 oficial só grava o lock compatível de PID no `%TEMP%`. Ele também precisa
/// impedir a desinstalação sem apagar, mas uma sobra de PID morto não pode impedir.
#[test]
fn uninstall_sem_purge_ve_trava_compativel_viva_e_ignora_pid_morto() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let compat = atrium_security::instance_lock_path(&paths.data_dir);
    let before = tree(&paths.install_dir);

    fs::write(&compat, std::process::id().to_string()).unwrap();
    let err = uninstall(&paths.install_dir, false).unwrap_err();
    assert!(err.to_string().contains("o ATRIUM está aberto"), "{err}");
    assert_eq!(tree(&paths.install_dir), before);
    assert_eq!(
        fs::read_to_string(&compat).unwrap(),
        std::process::id().to_string()
    );

    fs::write(&compat, "4294967295").unwrap();
    let report = uninstall(&paths.install_dir, false).unwrap();
    assert!(!report.data_purged);
    assert!(!compat.exists(), "uninstall deixou trava de PID morto");
    assert!(paths.data_dir.join("atrium.env").exists());
}

/// Trava compatível vazia ou sem PID positivo não é prova de processo morto: a
/// desinstalação recusa antes de remover qualquer coisa e preserva cofre e atrium.env.
#[test]
fn uninstall_recusa_trava_invalida_ou_vazia_e_preserva_cofre_e_atrium_env() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let compat = atrium_security::instance_lock_path(&paths.data_dir);
    let app_before = tree(&paths.install_dir);
    let vault_before = vault(&paths);

    for invalid in ["", "abc", "0"] {
        fs::write(&compat, invalid).unwrap();
        for purge in [false, true] {
            let err = uninstall(&paths.install_dir, purge).unwrap_err();
            let text = err.to_string();
            assert!(
                text.contains("o ATRIUM está aberto"),
                "{invalid:?} purge={purge}: {text}"
            );
            assert_eq!(
                tree(&paths.install_dir),
                app_before,
                "{invalid:?} purge={purge}: removeu algo antes de recusar"
            );
            assert_eq!(
                vault(&paths),
                vault_before,
                "{invalid:?} purge={purge}: o cofre mudou"
            );
            assert!(paths.data_dir.join("atrium.env").exists());
            assert_eq!(fs::read_to_string(&compat).unwrap(), invalid);
        }
        fs::remove_file(&compat).unwrap();
    }

    // Sem a trava inválida, a desinstalação sem purge preserva o cofre.
    let report = uninstall(&paths.install_dir, false).unwrap();
    assert!(!report.data_purged);
    assert_eq!(vault(&paths), vault_before);
    assert!(paths.data_dir.join("atrium.env").exists());
}

/// A desinstalação também remove a trava de PID morto (sem tocar em PID vivo), para
/// a beta.2 oficial abrir o cofre direto depois sem passar por install/rollback.
#[test]
fn uninstall_limpa_trava_de_pid_morto_e_deixa_beta2_abrir_direto() {
    for dead in ["4294967295", "4294967295\n \n\t\n"] {
        let tmp = TempDir::new().unwrap();
        let paths = shared_paths(tmp.path(), "a");
        install(&config(tmp.path(), current(), &paths)).unwrap();
        let compat = atrium_security::instance_lock_path(&paths.data_dir);
        let takeover = atrium_security::instance_takeover_path(&paths.data_dir);
        let vault_before = vault(&paths);

        fs::write(&compat, dead).unwrap();
        let report = uninstall(&paths.install_dir, false).unwrap();
        assert!(!report.data_purged);
        assert!(!compat.exists(), "uninstall deixou trava morta: {dead:?}");
        assert!(!takeover.exists());
        assert_eq!(vault(&paths), vault_before);
        assert!(paths.data_dir.join("atrium.env").exists());
        // A beta.2 consegue abrir o cofre direto depois da desinstalação.
        let mut lock =
            atrium_security::InstanceLock::acquire(&paths.data_dir).expect("beta.2 abre");
        lock.release().unwrap();
        drop(lock);
    }
}

/// Regressão da trava velha depois de encerramento forçado e do rollback: instalar e
/// reverter limpam trava de PID morto (da beta.2 ou desta versão), deixando o cofre
/// pronto para a beta.2 abrir, sem liberar trava de processo vivo.
#[test]
fn install_e_rollback_limpam_trava_de_pid_morto_e_preservam_a_de_pid_vivo() {
    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    plant_beta2(current(), &paths);
    install(&config(tmp.path(), current(), &paths)).unwrap();
    let compat = atrium_security::instance_lock_path(&paths.data_dir);
    let takeover = atrium_security::instance_takeover_path(&paths.data_dir);
    for dead in ["4294967295", "4294967295\n \n\t\n"] {
        fs::write(&compat, dead).unwrap();
        let report = atrium_installer::rollback_to_previous(&paths.install_dir, None).unwrap();
        assert_eq!(report.restored_version, BETA2);
        assert!(!compat.exists(), "rollback deixou trava morta: {dead:?}");
        assert!(!takeover.exists());
        // A beta.2 consegue abrir o cofre depois do rollback.
        let mut beta2_lock =
            atrium_security::InstanceLock::acquire(&paths.data_dir).expect("beta.2 abre");
        beta2_lock.release().unwrap();
        drop(beta2_lock);

        assert_eq!(
            load_install_state(&paths.install_dir)
                .unwrap()
                .active_version,
            BETA2
        );
        fs::write(&compat, dead).unwrap();
        install(&config(tmp.path(), current(), &paths)).unwrap();
        assert_eq!(
            load_install_state(&paths.install_dir)
                .unwrap()
                .active_version,
            BETA3
        );
        assert!(!compat.exists(), "install deixou trava morta: {dead:?}");
    }

    // Trava de PID vivo continua recusando a segunda abertura e não é removida.
    fs::write(&compat, std::process::id().to_string()).unwrap();
    let err = atrium_security::InstanceLock::acquire(&paths.data_dir).unwrap_err();
    assert!(matches!(
        err,
        atrium_security::SecurityError::InstanceLocked { .. }
    ));
    atrium_installer::rollback_to_previous(&paths.install_dir, None).unwrap();
    assert_eq!(
        fs::read_to_string(&compat).unwrap(),
        std::process::id().to_string()
    );
    install(&config(tmp.path(), current(), &paths)).unwrap();
    assert_eq!(
        fs::read_to_string(&compat).unwrap(),
        std::process::id().to_string()
    );
    let _ = fs::remove_file(&compat);
}

/// Erro da limpeza da trava compatível não pode ser ignorado: install e rollback
/// abortam sem trocar `active_version` nem tocar na instalação quando a trava tem
/// conteúdo inválido/vazio, é link/junction ou o `.takeover` está ocupado.
#[test]
fn install_e_rollback_falham_fechado_em_trava_invalida_ou_takeover_ocupado() {
    fn remove_lock_artifact(path: &Path) {
        if fs::symlink_metadata(path).is_err() {
            return;
        }
        if fs::remove_file(path).is_ok() {
            return;
        }
        if fs::remove_dir(path).is_err() {
            #[cfg(windows)]
            {
                let _ = Command::new("cmd").args(["/C", "rmdir"]).arg(path).status();
            }
        }
    }

    let tmp = TempDir::new().unwrap();
    let paths = shared_paths(tmp.path(), "a");
    let cfg = config(tmp.path(), current(), &paths);
    plant_beta2(current(), &paths);
    install(&cfg).unwrap();
    assert_eq!(
        load_install_state(&paths.install_dir)
            .unwrap()
            .active_version,
        BETA3
    );
    let compat = atrium_security::instance_lock_path(&paths.data_dir);
    let takeover = atrium_security::instance_takeover_path(&paths.data_dir);
    let app_before = tree(&paths.install_dir);

    for (label, content) in [
        ("conteudo abc", "abc"),
        ("vazio", ""),
        ("zero", "0"),
        ("link/junction", ""),
    ] {
        remove_lock_artifact(&takeover);
        remove_lock_artifact(&compat);
        if label == "link/junction" {
            #[cfg(unix)]
            {
                let target = tmp.path().join("alvo-lock.txt");
                fs::write(&target, "4294967295").unwrap();
                std::os::unix::fs::symlink(&target, &compat).unwrap();
            }
            #[cfg(windows)]
            {
                let target = tmp.path().join("alvo-lock");
                fs::create_dir_all(&target).unwrap();
                let status = Command::new("cmd")
                    .args(["/C", "mklink", "/J"])
                    .arg(&compat)
                    .arg(&target)
                    .status()
                    .unwrap();
                assert!(status.success(), "falha ao criar junction para o teste");
            }
        } else {
            fs::write(&compat, content).unwrap();
        }
        assert!(fs::symlink_metadata(&compat).is_ok());

        let err = install(&cfg).expect_err(label);
        assert!(
            err.to_string().contains("trava de instância"),
            "{label}: {err}"
        );
        assert_eq!(
            tree(&paths.install_dir),
            app_before,
            "{label}: install alterou a instalação"
        );
        assert_eq!(
            load_install_state(&paths.install_dir)
                .unwrap()
                .active_version,
            BETA3,
            "{label}: install mudou active_version"
        );
        assert!(
            fs::symlink_metadata(&compat).is_ok(),
            "{label}: install removeu a trava suspeita"
        );

        let err = atrium_installer::rollback_to_previous(&paths.install_dir, Some("teste"))
            .expect_err(label);
        assert!(
            err.to_string().contains("trava de instância"),
            "{label}: {err}"
        );
        assert_eq!(
            tree(&paths.install_dir),
            app_before,
            "{label}: rollback alterou a instalação"
        );
        assert_eq!(
            load_install_state(&paths.install_dir)
                .unwrap()
                .active_version,
            BETA3,
            "{label}: rollback mudou active_version"
        );
        assert!(
            fs::symlink_metadata(&compat).is_ok(),
            "{label}: rollback removeu a trava suspeita"
        );
    }

    // `.takeover` ocupado: também falha fechado e preserva tudo.
    remove_lock_artifact(&takeover);
    remove_lock_artifact(&compat);
    fs::write(&compat, "4294967295").unwrap();
    fs::create_dir(&takeover).unwrap();
    let err = install(&cfg).expect_err("takeover ocupado");
    assert!(
        err.to_string().contains("trava de instância"),
        "install takeover: {err}"
    );
    assert_eq!(tree(&paths.install_dir), app_before);
    assert_eq!(
        load_install_state(&paths.install_dir)
            .unwrap()
            .active_version,
        BETA3
    );
    assert_eq!(fs::read_to_string(&compat).unwrap(), "4294967295");
    let err = atrium_installer::rollback_to_previous(&paths.install_dir, Some("teste"))
        .expect_err("takeover ocupado");
    assert!(
        err.to_string().contains("trava de instância"),
        "rollback takeover: {err}"
    );
    assert_eq!(tree(&paths.install_dir), app_before);
    assert_eq!(
        load_install_state(&paths.install_dir)
            .unwrap()
            .active_version,
        BETA3
    );
    assert_eq!(fs::read_to_string(&compat).unwrap(), "4294967295");
    remove_lock_artifact(&takeover);
    remove_lock_artifact(&compat);
}

#[test]
fn purge_com_a_pasta_de_dados_ausente_nao_cita_avisos() {
    let tmp = TempDir::new().unwrap();
    let paths = plant(Era::Now, tmp.path());
    fs::remove_dir_all(&paths.data_dir).unwrap();
    let home = tmp.path().join("casa");
    fs::create_dir_all(&home).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_atrium-installer"))
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("LOCALAPPDATA", &home)
        .args(["uninstall", "--purge-data", "--yes", "--install-dir"])
        .arg(&paths.install_dir)
        .output()
        .unwrap();
    let text = combined(&output);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("já não existia"), "{text}");
    assert!(!text.contains("avisos"), "{text}");
}

#[test]
fn filho_da_atualizacao_com_queda() {
    let Ok(root) = std::env::var("ATRIUM_TEST_UPDATE_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let platform = current();
    let paths = shared_paths(&root, "a");
    let (check, updater) = update_to_beta3(&root, platform, &paths);
    atrium_installer::apply_update(&check, &updater, |_| Ok(())).unwrap();
}

#[test]
fn queda_antes_da_promocao_restaura_release_substituida_e_retry_funciona() {
    let platform = current();
    let mut covered = false;
    for step in 1..=80 {
        let tmp = TempDir::new().unwrap();
        let paths = shared_paths(tmp.path(), "a");
        plant_beta2(platform, &paths);
        let release = paths.install_dir.join("releases").join(BETA3);
        fs::create_dir_all(&release).unwrap();
        fs::write(release.join("anterior.txt"), "anterior").unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "filho_da_atualizacao_com_queda", "--nocapture"])
            .env("ATRIUM_TEST_UPDATE_ROOT", tmp.path())
            .env("ATRIUM_TEST_ABORT_AT", step.to_string())
            .output()
            .unwrap();
        if output.status.code() == Some(0) {
            break;
        }
        assert_eq!(
            output.status.code(),
            Some(86),
            "passo {step}: {}",
            combined(&output)
        );
        let updates = paths.install_dir.join("updates");
        let has_substituida = fs::read_dir(&updates).is_ok_and(|entries| {
            entries
                .flatten()
                .any(|entry| entry.path().join("substituida").is_dir())
        });
        let state = load_install_state(&paths.install_dir).unwrap();
        if has_substituida && state.active_version == BETA2 {
            // A release antiga está preservada no staging; a recuperação precisa
            // devolvê-la antes de qualquer limpeza (aqui via rollback sem anterior,
            // que adquire trava, roda recover() e retorna InvalidState).
            let err = atrium_installer::rollback_to_previous(&paths.install_dir, None).unwrap_err();
            assert!(matches!(err, InstallerError::InvalidState(_)), "{err:?}");
            assert_eq!(
                fs::read_to_string(release.join("anterior.txt")).unwrap(),
                "anterior",
                "release substituída deve ser restaurada na recuperação (passo {step})"
            );
            let still_saved = fs::read_dir(&updates).is_ok_and(|entries| {
                entries
                    .flatten()
                    .any(|entry| entry.path().join("substituida").is_dir())
            });
            assert!(!still_saved, "staging restaurado deve ser limpo");

            // Retry completo após a queda funciona e promove a versão nova.
            let (check, updater) = update_to_beta3(tmp.path(), platform, &paths);
            atrium_installer::apply_update(&check, &updater, |_| Ok(())).unwrap();
            let final_state = load_install_state(&paths.install_dir).unwrap();
            assert_eq!(final_state.active_version, BETA3);
            assert!(paths
                .install_dir
                .join("releases")
                .join(BETA3)
                .join(platform.default_binary_rel_path())
                .is_file());
            covered = true;
            break;
        }
    }
    assert!(
        covered,
        "nenhum passo de queda cobriu staging com substituída antes da promoção"
    );
}
