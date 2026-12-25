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
    let ours = [
        "app-state.json",
        "security.json",
        "sessions.enc.json",
        "app-state.json.tmp-0123456789ab",
        "atrium-instance.lock",
        "judicial-credentials-audit.jsonl",
        "domicilio-sync.identidade_1.json",
        "backups/atrium-backup-2026.atrium-backup",
        "migrations/pre-migration/pre-migration-2026.atrium-backup",
        "recovery/app-state-corrupt-2026.json",
        "recovery/key-rotate-journal/0001.orig",
        "documents/documents-index.enc.json",
        "documents/doc-1.0123456789abcdef.doc.enc.json",
        "documents/orphan-blobs/doc-1.0123456789abcdef.doc.enc.json.01234567",
        &format!("{workspace}/app-state.json"),
    ];
    let theirs = [
        "contrato.docx",
        "documents/peticao.pdf",
        "backups/foto.jpg",
        "projetos/app-state.json",
        &format!("{workspace}/nota.txt"),
    ];
    for name in ours.iter().chain(&theirs) {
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
    for name in ours {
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
fn instalar_nao_muda_permissao_de_pasta_com_conteudo_alheio() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let tmp = TempDir::new().unwrap();
    for (name, file, expected) in [
        ("a", Some("planilha.ods"), 0o755),
        ("b", None, 0o700),
        ("c", Some("app-state.json"), 0o700),
    ] {
        let mut paths = shared_paths(tmp.path(), name);
        paths.bin_dir = tmp.path().join(name).join("bin");
        let mut cfg = config(tmp.path(), current(), &paths);
        cfg.create_shortcuts = false;
        cfg.install_service = false;
        fs::create_dir_all(&paths.data_dir).unwrap();
        fs::set_permissions(&paths.data_dir, fs::Permissions::from_mode(0o755)).unwrap();
        if let Some(file) = file {
            fs::write(paths.data_dir.join(file), "x").unwrap();
        }
        let report = install(&cfg).unwrap();
        assert_eq!(mode(&paths.data_dir), expected, "{name}");
        assert_eq!(mode(&paths.data_dir.join("atrium.env")), 0o600);
        assert_eq!(
            report.warnings.iter().any(|line| line.contains("permiss")),
            expected == 0o755
        );
    }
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
    fs::create_dir_all(updates.join("staging-0.1.0-beta.3-01234567/extracted")).unwrap();
    fs::rename(
        paths.install_dir.join("releases").join(BETA3),
        updates.join(format!("replaced-{BETA3}-0123456789ab")),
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
}

impl Op {
    const ALL: [Self; 8] = [
        Self::Fresh,
        Self::OverBeta2,
        Self::Reinstall,
        Self::Update,
        Self::Refresh,
        Self::Rollback,
        Self::Uninstall,
        Self::Purge,
    ];

    fn prepare(self, root: &Path, platform: TargetPlatform) {
        let paths = shared_paths(root, "a");
        if self == Self::Fresh {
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
            fs::create_dir_all(paths.data_dir.join("documents")).unwrap();
            for name in ["app-state.json", "documents/documents-index.enc.json"] {
                fs::write(paths.data_dir.join(name), "x").unwrap();
            }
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
            Self::Refresh => refresh_installed_scripts(&paths.install_dir, BETA3).map(drop),
            Self::Rollback => {
                atrium_installer::rollback_to_previous(&paths.install_dir, None).map(drop)
            }
            Self::Uninstall | Self::Purge => {
                uninstall(&paths.install_dir, self == Self::Purge).map(drop)
            }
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
        op.retry(tmp.path(), platform);
        let mut after = relative_paths(tmp.path());
        if matches!(op, Op::Uninstall | Op::Purge) {
            // Na última etapa só falta apagar a pasta, já vazia.
            after.retain(|path| path != Path::new("a/app") || !tree(&paths.install_dir).is_empty());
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
