//! Geradores determinísticos de integração nativa com o SO para os 6 alvos:
//! - Linux (`linux-x64`, `linux-arm64`): wrapper CLI, `.desktop` XDG e unit `systemd --user`;
//! - macOS (`macos-arm64`, `macos-x64`): bundle `ATRIUM.app` (`Info.plist` + launcher), wrapper CLI e `LaunchAgent`;
//! - Windows (`windows-x64`, `windows-arm64`): `atrium-start.cmd`, `uninstall-atrium.cmd`, scripts PowerShell
//!   de atalho no Menu Iniciar/Desktop, registro per-user `HKCU\...\Uninstall\ATRIUM` e autostart opcional.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::fs_safe::write_file_atomic;
use crate::platform::{OsFamily, PlatformPaths, TargetPlatform};

/// Arquivo de integração gerado para uma plataforma alvo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedIntegrationFile {
    /// Caminho de destino completo onde o arquivo deve ser gravado.
    pub path: PathBuf,
    /// Conteúdo textual UTF-8 determinístico do arquivo.
    pub content: String,
    /// Permissões Unix desejadas (ex.: `0o755` para scripts/launchers, `0o644` para plists/units).
    pub unix_mode: u32,
    /// Categoria para fins de diagnóstico/relatório.
    pub kind: IntegrationKind,
}

/// Categoria do artefato de integração com o SO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntegrationKind {
    CliWrapper,
    DesktopShortcut,
    AppBundle,
    UserService,
    Uninstaller,
}

/// Parâmetros de geração da integração com o SO.
#[derive(Debug, Clone)]
pub struct IntegrationSpec {
    pub platform: TargetPlatform,
    pub version: String,
    pub paths: PlatformPaths,
    pub create_shortcuts: bool,
    pub install_service: bool,
}

/// Gera a lista completa e determinística de arquivos de integração para qualquer um dos 6 alvos.
/// Função pura (sem efeitos colaterais em disco), testável em qualquer host.
pub fn render_os_integration(spec: &IntegrationSpec) -> Vec<GeneratedIntegrationFile> {
    match spec.platform.os_family() {
        OsFamily::Linux => render_linux_integration(spec),
        OsFamily::Macos => render_macos_integration(spec),
        OsFamily::Windows => render_windows_integration(spec),
    }
}

/// Grava em disco todos os arquivos de integração gerados e devolve os caminhos gravados.
pub fn apply_os_integration(spec: &IntegrationSpec) -> Result<Vec<PathBuf>> {
    let files = render_os_integration(spec);
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        write_file_atomic(&file.path, file.content.as_bytes(), Some(file.unix_mode))?;
        written.push(file.path);
    }
    Ok(written)
}

fn render_linux_integration(spec: &IntegrationSpec) -> Vec<GeneratedIntegrationFile> {
    let mut out = Vec::new();
    let install_dir = spec.paths.install_dir.display();
    let data_dir = spec.paths.data_dir.display();
    let wrapper_path = spec.paths.bin_dir.join("atrium");

    let wrapper = format!(
        "#!/usr/bin/env sh\n\
         # Wrapper oficial ATRIUM ({platform})\n\
         set -eu\n\
         INSTALL_DIR=\"{install_dir}\"\n\
         DATA_DIR=\"{data_dir}\"\n\
         if [ ! -f \"$INSTALL_DIR/current-version.txt\" ]; then\n\
           echo \"ATRIUM: arquivo current-version.txt não encontrado em $INSTALL_DIR\" >&2\n\
           exit 1\n\
         fi\n\
         ACTIVE_VER=\"$(tr -d '\\r\\n' < \"$INSTALL_DIR/current-version.txt\")\"\n\
         BIN=\"$INSTALL_DIR/releases/$ACTIVE_VER/bin/atrium\"\n\
         export ATRIUM_DATA_DIR=\"$DATA_DIR\"\n\
         export ATRIUM_STATIC_DIR=\"$INSTALL_DIR/releases/$ACTIVE_VER/ui-dist\"\n\
         if [ -f \"$DATA_DIR/atrium.env\" ]; then\n\
           set -a\n\
           # shellcheck disable=SC1091\n\
           . \"$DATA_DIR/atrium.env\"\n\
           set +a\n\
         fi\n\
         exec \"$BIN\" \"$@\"\n",
        platform = spec.platform.id(),
    );

    out.push(GeneratedIntegrationFile {
        path: wrapper_path.clone(),
        content: wrapper,
        unix_mode: 0o755,
        kind: IntegrationKind::CliWrapper,
    });

    if spec.create_shortcuts {
        let desktop = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Version=1.0\n\
             Name=ATRIUM\n\
             GenericName=Gestão Jurídica Local\n\
             Comment=ATRIUM {version} ({platform})\n\
             Exec={exec_path} serve\n\
             Terminal=false\n\
             Categories=Office;Utility;\n\
             StartupNotify=true\n",
            version = spec.version,
            platform = spec.platform.id(),
            exec_path = wrapper_path.display(),
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.applications_dir.join("atrium.desktop"),
            content: desktop,
            unix_mode: 0o644,
            kind: IntegrationKind::DesktopShortcut,
        });
    }

    if spec.install_service {
        let unit = format!(
            "[Unit]\n\
             Description=ATRIUM Servidor Local ({platform})\n\
             After=network.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             Environment=ATRIUM_HOST=127.0.0.1\n\
             Environment=ATRIUM_DATA_DIR={data_dir}\n\
             EnvironmentFile=-{data_dir}/atrium.env\n\
             ExecStart={exec_path} serve\n\
             Restart=on-failure\n\
             RestartSec=5\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            platform = spec.platform.id(),
            exec_path = wrapper_path.display(),
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.service_dir.join("atrium.service"),
            content: unit,
            unix_mode: 0o644,
            kind: IntegrationKind::UserService,
        });
    }

    out
}

fn render_macos_integration(spec: &IntegrationSpec) -> Vec<GeneratedIntegrationFile> {
    let mut out = Vec::new();
    let install_dir = spec.paths.install_dir.display();
    let data_dir = spec.paths.data_dir.display();
    let wrapper_path = spec.paths.bin_dir.join("atrium");

    let launcher_script = format!(
        "#!/usr/bin/env sh\n\
         # Launcher oficial ATRIUM ({platform})\n\
         set -eu\n\
         INSTALL_DIR=\"{install_dir}\"\n\
         DATA_DIR=\"{data_dir}\"\n\
         ACTIVE_VER=\"$(tr -d '\\r\\n' < \"$INSTALL_DIR/current-version.txt\")\"\n\
         BIN=\"$INSTALL_DIR/releases/$ACTIVE_VER/bin/atrium\"\n\
         export ATRIUM_DATA_DIR=\"$DATA_DIR\"\n\
         export ATRIUM_STATIC_DIR=\"$INSTALL_DIR/releases/$ACTIVE_VER/ui-dist\"\n\
         if [ -f \"$DATA_DIR/atrium.env\" ]; then\n\
           set -a\n\
           . \"$DATA_DIR/atrium.env\"\n\
           set +a\n\
         fi\n\
         exec \"$BIN\" \"$@\"\n",
        platform = spec.platform.id(),
    );

    out.push(GeneratedIntegrationFile {
        path: wrapper_path,
        content: launcher_script.clone(),
        unix_mode: 0o755,
        kind: IntegrationKind::CliWrapper,
    });

    let contents_dir = spec.paths.applications_dir.join("Contents");
    let app_launcher_path = contents_dir.join("MacOS").join("atrium-launcher");

    if spec.create_shortcuts {
        let arch = match spec.platform {
            TargetPlatform::MacosArm64 => "arm64",
            _ => "x86_64",
        };
        let info_plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
               <key>CFBundleDevelopmentRegion</key>\n\
               <string>pt-BR</string>\n\
               <key>CFBundleExecutable</key>\n\
               <string>atrium-launcher</string>\n\
               <key>CFBundleIdentifier</key>\n\
               <string>br.adv.atrium.rust</string>\n\
               <key>CFBundleInfoDictionaryVersion</key>\n\
               <string>6.0</string>\n\
               <key>CFBundleName</key>\n\
               <string>ATRIUM</string>\n\
               <key>CFBundlePackageType</key>\n\
               <string>APPL</string>\n\
               <key>CFBundleShortVersionString</key>\n\
               <string>{version}</string>\n\
               <key>CFBundleVersion</key>\n\
               <string>{version}</string>\n\
               <key>LSArchitecturePriority</key>\n\
               <array><string>{arch}</string></array>\n\
               <key>LSMinimumSystemVersion</key>\n\
               <string>12.0</string>\n\
             </dict>\n\
             </plist>\n",
            version = xml_escape(&spec.version),
        );

        out.push(GeneratedIntegrationFile {
            path: contents_dir.join("Info.plist"),
            content: info_plist,
            unix_mode: 0o644,
            kind: IntegrationKind::AppBundle,
        });
        out.push(GeneratedIntegrationFile {
            path: app_launcher_path.clone(),
            content: launcher_script,
            unix_mode: 0o755,
            kind: IntegrationKind::AppBundle,
        });
        out.push(GeneratedIntegrationFile {
            path: contents_dir.join("Resources").join("ATRIUM-BUNDLE.txt"),
            content: format!("ATRIUM {} ({})\n", spec.version, spec.platform.id()),
            unix_mode: 0o644,
            kind: IntegrationKind::AppBundle,
        });
    }

    if spec.install_service {
        let launch_agent = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
               <key>Label</key>\n\
               <string>br.adv.atrium.rust</string>\n\
               <key>ProgramArguments</key>\n\
               <array>\n\
                 <string>{launcher}</string>\n\
                 <string>serve</string>\n\
               </array>\n\
               <key>EnvironmentVariables</key>\n\
               <dict>\n\
                 <key>ATRIUM_HOST</key>\n\
                 <string>127.0.0.1</string>\n\
                 <key>ATRIUM_DATA_DIR</key>\n\
                 <string>{data_dir_xml}</string>\n\
               </dict>\n\
               <key>RunAtLoad</key>\n\
               <true/>\n\
               <key>KeepAlive</key>\n\
               <dict>\n\
                 <key>SuccessfulExit</key>\n\
                 <false/>\n\
               </dict>\n\
             </dict>\n\
             </plist>\n",
            launcher = xml_escape(&app_launcher_path.display().to_string()),
            data_dir_xml = xml_escape(&spec.paths.data_dir.display().to_string()),
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.service_dir.join("br.adv.atrium.rust.plist"),
            content: launch_agent,
            unix_mode: 0o644,
            kind: IntegrationKind::UserService,
        });
    }

    out
}

fn render_windows_integration(spec: &IntegrationSpec) -> Vec<GeneratedIntegrationFile> {
    let mut out = Vec::new();
    let install_dir = path_windows_display(&spec.paths.install_dir);
    let data_dir = path_windows_display(&spec.paths.data_dir);
    let start_cmd_path = spec.paths.install_dir.join("atrium-start.cmd");
    let uninstall_cmd_path = spec.paths.install_dir.join("uninstall-atrium.cmd");

    let start_cmd = format!(
        "@echo off\r\n\
         REM Launcher oficial ATRIUM ({platform})\r\n\
         setlocal enabledelayedexpansion\r\n\
         set \"INSTALL_DIR={install_dir}\"\r\n\
         set \"DATA_DIR={data_dir}\"\r\n\
         if not exist \"%INSTALL_DIR%\\current-version.txt\" (\r\n\
           echo ATRIUM: current-version.txt nao encontrado em %INSTALL_DIR%\r\n\
           exit /b 1\r\n\
         )\r\n\
         set /p ACTIVE_VER=<\"%INSTALL_DIR%\\current-version.txt\"\r\n\
         set \"ATRIUM_DATA_DIR=%DATA_DIR%\"\r\n\
         set \"ATRIUM_STATIC_DIR=%INSTALL_DIR%\\releases\\%ACTIVE_VER%\\ui-dist\"\r\n\
         if exist \"%DATA_DIR%\\atrium.env\" (\r\n\
           for /f \"usebackq tokens=1,* delims==\" %%A in (\"%DATA_DIR%\\atrium.env\") do (\r\n\
             if not \"%%A\"==\"\" if not \"%%A:~0,1%%\"==\"#\" set \"%%A=%%B\"\r\n\
           )\r\n\
         )\r\n\
         \"%INSTALL_DIR%\\releases\\%ACTIVE_VER%\\bin\\atrium.exe\" %*\r\n",
        platform = spec.platform.id(),
    );

    out.push(GeneratedIntegrationFile {
        path: start_cmd_path.clone(),
        content: start_cmd,
        unix_mode: 0o755,
        kind: IntegrationKind::CliWrapper,
    });

    let uninstall_cmd = format!(
        "@echo off\r\n\
         REM Desinstalador per-user ATRIUM ({platform}) - preserva dados do usuario por padrao\r\n\
         setlocal\r\n\
         reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ATRIUM\" /f >nul 2>&1\r\n\
         if exist \"{start_menu}\\ATRIUM.lnk\" del /f /q \"{start_menu}\\ATRIUM.lnk\"\r\n\
         if exist \"{startup}\\ATRIUM.lnk\" del /f /q \"{startup}\\ATRIUM.lnk\"\r\n\
         echo ATRIUM removido. Seus dados do cofre em {data_dir} foram preservados.\r\n",
        platform = spec.platform.id(),
        start_menu = path_windows_display(&spec.paths.applications_dir),
        startup = path_windows_display(&spec.paths.service_dir),
    );

    out.push(GeneratedIntegrationFile {
        path: uninstall_cmd_path.clone(),
        content: uninstall_cmd,
        unix_mode: 0o755,
        kind: IntegrationKind::Uninstaller,
    });

    if spec.create_shortcuts {
        let ps_register = format!(
            "# Registro per-user ATRIUM ({platform}) - sem privilegios de Administrador\r\n\
             $ErrorActionPreference = 'Stop'\r\n\
             $StartMenuDir = '{start_menu}'\r\n\
             New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null\r\n\
             $WshShell = New-Object -ComObject WScript.Shell\r\n\
             $Shortcut = $WshShell.CreateShortcut((Join-Path $StartMenuDir 'ATRIUM.lnk'))\r\n\
             $Shortcut.TargetPath = '{start_cmd}'\r\n\
             $Shortcut.Arguments = 'serve'\r\n\
             $Shortcut.WorkingDirectory = '{install_dir}'\r\n\
             $Shortcut.Description = 'ATRIUM {version}'\r\n\
             $Shortcut.Save()\r\n\
             $RegPath = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ATRIUM'\r\n\
             New-Item -Path $RegPath -Force | Out-Null\r\n\
             Set-ItemProperty -Path $RegPath -Name 'DisplayName' -Value 'ATRIUM'\r\n\
             Set-ItemProperty -Path $RegPath -Name 'DisplayVersion' -Value '{version}'\r\n\
             Set-ItemProperty -Path $RegPath -Name 'Publisher' -Value 'ATRIUM'\r\n\
             Set-ItemProperty -Path $RegPath -Name 'InstallLocation' -Value '{install_dir}'\r\n\
             Set-ItemProperty -Path $RegPath -Name 'UninstallString' -Value '\"{uninstall_cmd}\"'\r\n\
             Set-ItemProperty -Path $RegPath -Name 'NoModify' -Value 1 -Type DWord\r\n\
             Set-ItemProperty -Path $RegPath -Name 'NoRepair' -Value 1 -Type DWord\r\n",
            platform = spec.platform.id(),
            version = ps_single_quote_escape(&spec.version),
            start_menu = ps_single_quote_escape(&path_windows_display(&spec.paths.applications_dir)),
            start_cmd = ps_single_quote_escape(&path_windows_display(&start_cmd_path)),
            install_dir = ps_single_quote_escape(&install_dir),
            uninstall_cmd = ps_single_quote_escape(&path_windows_display(&uninstall_cmd_path)),
        );

        out.push(GeneratedIntegrationFile {
            path: spec
                .paths
                .install_dir
                .join("register-windows-integration.ps1"),
            content: ps_register,
            unix_mode: 0o644,
            kind: IntegrationKind::DesktopShortcut,
        });
    }

    if spec.install_service {
        let ps_autostart = format!(
            "# Autostart per-user ATRIUM ({platform})\r\n\
             $ErrorActionPreference = 'Stop'\r\n\
             $StartupDir = '{startup}'\r\n\
             New-Item -ItemType Directory -Force -Path $StartupDir | Out-Null\r\n\
             $WshShell = New-Object -ComObject WScript.Shell\r\n\
             $Shortcut = $WshShell.CreateShortcut((Join-Path $StartupDir 'ATRIUM.lnk'))\r\n\
             $Shortcut.TargetPath = '{start_cmd}'\r\n\
             $Shortcut.Arguments = 'serve'\r\n\
             $Shortcut.WorkingDirectory = '{install_dir}'\r\n\
             $Shortcut.Save()\r\n",
            platform = spec.platform.id(),
            startup = ps_single_quote_escape(&path_windows_display(&spec.paths.service_dir)),
            start_cmd = ps_single_quote_escape(&path_windows_display(&start_cmd_path)),
            install_dir = ps_single_quote_escape(&install_dir),
        );

        out.push(GeneratedIntegrationFile {
            path: spec
                .paths
                .install_dir
                .join("register-windows-autostart.ps1"),
            content: ps_autostart,
            unix_mode: 0o644,
            kind: IntegrationKind::UserService,
        });
    }

    out
}

fn path_windows_display(path: &Path) -> String {
    path.display().to_string().replace('/', "\\")
}

fn ps_single_quote_escape(input: &str) -> String {
    input.replace('\'', "''")
}

fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
