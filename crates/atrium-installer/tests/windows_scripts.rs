//! Executa os `.ps1` gerados em um PowerShell real, com `WScript.Shell` e registro
//! simulados. Não substitui o teste em Windows: cobre sintaxe, codificação, posse e o
//! que é removido ou preservado. Sem PowerShell na máquina, os testes não rodam nada;
//! `ATRIUM_TEST_PWSH` indica o executável.
#![cfg(unix)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use atrium_installer::{render_os_integration, IntegrationSpec, PlatformPaths, TargetPlatform};
use tempfile::TempDir;

fn powershell() -> Option<PathBuf> {
    let candidate =
        std::env::var_os("ATRIUM_TEST_PWSH").map_or_else(|| PathBuf::from("pwsh"), PathBuf::from);
    let works = Command::new(&candidate)
        .args(["-NoProfile", "-Command", "exit 0"])
        .env("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT", "1")
        .status()
        .is_ok_and(|status| status.success());
    if !works {
        eprintln!("PowerShell ausente: teste não executado");
    }
    works.then_some(candidate)
}

/// Registro em memória e atalho como arquivo de texto com o destino.
const PRELUDE: &str = r#"
$global:Reg = @{}
function New-Object([string]$ComObject) {
  $Shell = [pscustomobject]@{}
  $Shell | Add-Member ScriptMethod CreateShortcut {
    param($Path)
    $Target = if ([IO.File]::Exists($Path)) { [IO.File]::ReadAllText($Path) } else { '' }
    $Link = [pscustomobject]@{ FullName = $Path; TargetPath = $Target; Arguments = ''; WorkingDirectory = ''; Description = '' }
    $Link | Add-Member ScriptMethod Save { [IO.File]::WriteAllText($this.FullName, $this.TargetPath) }
    return $Link
  }
  return $Shell
}
function Test-Path([string]$LiteralPath) {
  if ($LiteralPath -like 'HKCU:*') { return $Reg.ContainsKey($LiteralPath) }
  return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
function Get-ItemProperty { param($LiteralPath, $ErrorAction) return [pscustomobject]$Reg[$LiteralPath] }
function Remove-Item { param($LiteralPath, [switch]$Recurse, [switch]$Force)
  if ($LiteralPath -like 'HKCU:*') { $Reg.Remove($LiteralPath); return }
  Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force
}
function New-Item { param($Path, $ItemType, [switch]$Force)
  if ($Path -like 'HKCU:*') { $Reg[$Path] = @{}; return }
  Microsoft.PowerShell.Management\New-Item -ItemType $ItemType -Path $Path -Force:$Force
}
function Set-ItemProperty { param($Path, $Name, $Value, $Type) $Reg[$Path][$Name] = $Value }
$env:SystemRoot = '/'
"#;

const UNINSTALL: &str = r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall";

struct Fixture {
    _tmp: TempDir,
    paths: PlatformPaths,
    pwsh: PathBuf,
}

impl Fixture {
    /// Pasta com acento, espaço e os caracteres especiais dos dois interpretadores.
    fn new() -> Option<Self> {
        let pwsh = powershell()?;
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("João & D’Ávila's 100% $HOME (x) ^!");
        let paths = PlatformPaths {
            install_dir: root.join("app"),
            data_dir: root.join("data"),
            bin_dir: root.join("bin"),
            applications_dir: root.join("Programs/ATRIUM Senda"),
            service_dir: root.join("Programs/Startup"),
        };
        for dir in [
            paths.install_dir.join("releases/0.1.0/bin"),
            paths.install_dir.join("updates"),
            paths.data_dir.clone(),
            paths.applications_dir.clone(),
            paths.service_dir.clone(),
            root.join("Programs/ATRIUM"),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(paths.data_dir.join("vault.enc"), "cofre").unwrap();
        fs::write(paths.install_dir.join("install-state.json"), "{}").unwrap();
        fs::write(paths.install_dir.join("current-version.txt"), "0.1.0").unwrap();
        let fixture = Self {
            _tmp: tmp,
            paths,
            pwsh,
        };
        for file in render_os_integration(&IntegrationSpec {
            platform: TargetPlatform::WindowsX64,
            version: "0.1.0".to_string(),
            paths: fixture.paths.clone(),
            create_shortcuts: true,
            install_service: true,
        })
        .unwrap()
        {
            // Só as barras dos caminhos mudam, para o script rodar neste sistema.
            let windows_root = root.display().to_string().replace('/', "\\");
            let quoted = windows_root.replace('\'', "''").replace('’', "’’");
            let unix = quoted.replace('\\', "/");
            let mut content = file.content;
            for sub in ["app", "data", "Programs\\ATRIUM Senda", "Programs\\Startup"] {
                content = content.replace(
                    &format!("{quoted}\\{sub}"),
                    &format!("{unix}/{}", sub.replace('\\', "/")),
                );
            }
            fs::write(&file.path, content).unwrap();
        }
        Some(fixture)
    }

    fn start_cmd(&self) -> String {
        self.paths
            .install_dir
            .join("atrium-start.cmd")
            .display()
            .to_string()
    }

    /// Roda `script` e imprime as chaves de registro restantes.
    fn run(&self, setup: &str, script: &str, args: &str) -> Output {
        let quote = |text: &str| text.replace('\'', "''").replace('’', "’’");
        let script = self.paths.install_dir.join(script);
        let command = format!(
            "{PRELUDE}\n$App = '{}'\n{setup}\n& '{}' {args}\n$Code = $LASTEXITCODE\n\
             $Reg.GetEnumerator() | ForEach-Object {{ \"REG=$($_.Key)|$($_.Value.InstallLocation)\" }}\n\
             exit $Code",
            quote(&self.paths.install_dir.display().to_string()),
            quote(&script.display().to_string()),
        );
        Command::new(&self.pwsh)
            .args(["-NoProfile", "-Command", &command])
            .env("DOTNET_SYSTEM_GLOBALIZATION_INVARIANT", "1")
            .output()
            .unwrap()
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn plant_links(fixture: &Fixture, target: &str) -> Vec<PathBuf> {
    let programs = fixture.paths.applications_dir.parent().unwrap();
    let links = vec![
        fixture.paths.applications_dir.join("ATRIUM Senda.lnk"),
        fixture.paths.service_dir.join("ATRIUM Senda.lnk"),
        programs.join("ATRIUM/ATRIUM.lnk"),
        fixture.paths.service_dir.join("ATRIUM.lnk"),
    ];
    for link in &links {
        fs::write(link, target).unwrap();
    }
    links
}

fn registry(location: &str) -> String {
    format!(
        "$Reg['{UNINSTALL}\\br.adv.atrium.rust'] = @{{ InstallLocation = {location} }}\n\
         $Reg['{UNINSTALL}\\ATRIUM'] = @{{ InstallLocation = {location} }}"
    )
}

#[test]
fn desinstalador_remove_so_esta_instalacao_e_preserva_os_dados() {
    for args in ["-FromCmd", ""] {
        let Some(fixture) = Fixture::new() else {
            return;
        };
        let links = plant_links(&fixture, &fixture.start_cmd());
        let output = fixture.run(&registry("$App"), "uninstall-atrium.ps1", args);
        assert!(output.status.success(), "{}", text(&output));
        assert!(!text(&output).contains("REG="), "{}", text(&output));
        for link in links {
            assert!(!link.exists(), "sobrou {}", link.display());
        }
        assert!(!fixture.paths.applications_dir.exists());
        assert!(fixture.paths.service_dir.exists());
        assert_eq!(
            fs::read(fixture.paths.data_dir.join("vault.enc")).unwrap(),
            b"cofre"
        );
        let app = &fixture.paths.install_dir;
        if args.is_empty() {
            assert!(!app.exists(), "{}", text(&output));
        } else {
            // O `.cmd` em execução apaga a si mesmo e a pasta depois.
            let left: Vec<_> = fs::read_dir(app)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(left, ["uninstall-atrium.cmd"]);
        }
    }
}

#[test]
fn desinstalador_preserva_atalhos_registro_e_arquivos_de_terceiros() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    // Destino e pasta que contêm o caminho desta instalação, mas não são ela.
    let links = plant_links(&fixture, &format!("{}.outro", fixture.start_cmd()));
    let app = &fixture.paths.install_dir;
    fs::write(app.join("anotacoes.txt"), "do usuario").unwrap();
    fs::write(app.join("atrium-start.cmd"), "@echo off\r\nREM meu\r\n").unwrap();
    let outside = fixture.paths.data_dir.join("fora");
    let mine = [
        app.join("releases/fotos/ferias.jpg"),
        app.join("updates/rascunho.txt"),
        app.join("updates/staging-relatorios/contrato.txt"),
        app.join("updates/install-staging-ffffffffffff/contrato.txt"),
        app.join("releases.removing-fotos/1.2.3/ferias.jpg"),
        outside.join("importante.txt"),
    ];
    for path in &mine {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "do usuario").unwrap();
    }
    std::os::unix::fs::symlink(&outside, app.join("releases/0.0.9")).unwrap();
    // Só o nome exato com a marca do instalador, ou a pasta vazia, autoriza a limpeza.
    let ours = [
        "updates/install-staging-0123456789ab",
        "updates/staging-0.1.0-beta.3-01234567",
        "updates/replaced-0.1.0-beta.3-0123456789ab",
        "updates/uninstall-0123456789ab",
    ];
    for name in ours {
        fs::create_dir_all(app.join(name)).unwrap();
        fs::write(app.join(name).join(".atrium-instalador"), "").unwrap();
        fs::write(app.join(name).join("x"), "x").unwrap();
    }
    fs::create_dir_all(app.join("updates/install-staging-ba9876543210")).unwrap();
    let output = fixture.run(&registry("($App + '2')"), "uninstall-atrium.ps1", "");
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        text(&output).matches("REG=").count(),
        2,
        "{}",
        text(&output)
    );
    for link in links {
        assert!(link.exists(), "apagou {}", link.display());
    }
    assert!(app.join("anotacoes.txt").exists() && app.join("atrium-start.cmd").exists());
    for path in mine {
        assert!(path.exists(), "apagou {}", path.display());
    }
    assert!(!app.join("releases/0.1.0").exists() && !app.join("install-state.json").exists());
    for name in ours {
        assert!(!app.join(name).exists(), "sobrou {name}");
    }
    assert!(!app.join("updates/install-staging-ba9876543210").exists());
}

#[test]
fn modo_do_instalador_remove_so_a_integracao() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let links = plant_links(&fixture, &fixture.start_cmd());
    let output = fixture.run(
        &registry("$App"),
        "uninstall-atrium.ps1",
        "-IntegrationOnly",
    );
    assert!(output.status.success(), "{}", text(&output));
    assert!(!text(&output).contains("REG="));
    assert!(links.iter().all(|link| !link.exists()));
    assert!(fixture.paths.install_dir.join("releases/0.1.0").exists());
    assert!(fixture
        .paths
        .install_dir
        .join("install-state.json")
        .exists());
}

#[test]
fn registro_e_inicio_automatico_respeitam_o_dono() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    let programs = fixture.paths.applications_dir.parent().unwrap();
    let menu = fixture.paths.applications_dir.join("ATRIUM Senda.lnk");
    let startup = fixture.paths.service_dir.join("ATRIUM Senda.lnk");
    let foreign = programs.join("ATRIUM/ATRIUM.lnk");
    fs::write(&foreign, "/outro/atrium.exe").unwrap();

    let output = fixture.run("", "register-windows-integration.ps1", "");
    let location = format!(
        "REG={UNINSTALL}\\br.adv.atrium.rust|{}",
        fixture.paths.install_dir.display()
    );
    assert!(text(&output).contains(&location), "{}", text(&output));
    assert_eq!(fs::read_to_string(&menu).unwrap(), fixture.start_cmd());
    fixture.run("", "register-windows-autostart.ps1", "");
    assert_eq!(fs::read_to_string(&startup).unwrap(), fixture.start_cmd());
    assert!(foreign.exists());

    // Nome ocupado por outro programa: recusa sem alterar.
    fs::write(&menu, "/outro/atrium.exe").unwrap();
    let output = fixture.run("", "register-windows-integration.ps1", "");
    assert!(!text(&output).contains("REG="), "{}", text(&output));
    assert_eq!(fs::read_to_string(&menu).unwrap(), "/outro/atrium.exe");
}

#[test]
fn powershell_le_os_scripts_como_utf8() {
    let Some(fixture) = Fixture::new() else {
        return;
    };
    for name in [
        "uninstall-atrium.ps1",
        "register-windows-integration.ps1",
        "register-windows-autostart.ps1",
    ] {
        let bytes = fs::read(fixture.paths.install_dir.join(name)).unwrap();
        assert!(bytes.starts_with(b"\xef\xbb\xbf"), "{name}");
        assert!(!bytes[3..].starts_with(b"\xef\xbb\xbf"), "{name}");
    }
    assert!(Path::new(&fixture.start_cmd()).exists());
}

/// Com `cmd /V:ON` ou a chave `DelayedExpansion`, um `!` do caminho sumiria.
#[test]
fn cmd_desliga_a_expansao_atrasada_antes_de_ler_caminhos() {
    let paths = TargetPlatform::WindowsX64.default_paths_from_home(Path::new("C:\\Ana!"), None);
    let files = render_os_integration(&IntegrationSpec {
        platform: TargetPlatform::WindowsX64,
        version: "0.1.0".to_string(),
        paths,
        create_shortcuts: true,
        install_service: true,
    })
    .unwrap();
    let scripts: Vec<_> = files
        .iter()
        .filter(|file| file.path.extension().is_some_and(|ext| ext == "cmd"))
        .collect();
    assert_eq!(scripts.len(), 2);
    for script in scripts {
        let (before, _) = script
            .content
            .split_once("setlocal DisableDelayedExpansion\r\n")
            .unwrap();
        assert!(!before.contains("Ana") && !before.contains("set "));
    }
}
