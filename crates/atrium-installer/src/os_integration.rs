//! Geradores determinísticos de integração nativa com o SO para os 6 alvos:
//! - Linux (`linux-x64`, `linux-arm64`): wrapper CLI, `.desktop` XDG e unit `systemd --user`;
//! - macOS (`macos-arm64`, `macos-x64`): bundle `ATRIUM.app` (`Info.plist` + launcher), wrapper CLI e `LaunchAgent`;
//! - Windows (`windows-x64`, `windows-arm64`): `atrium-start.cmd`, `uninstall-atrium.cmd`, scripts PowerShell
//!   de atalho no Menu Iniciar/Desktop, registro per-user `HKCU\...\Uninstall\ATRIUM` e autostart opcional.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{InstallerError, Result};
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
/// Rejeita caracteres de controle (`\r`, `\n`, `\0`, etc.) em qualquer caminho ou versão.
pub fn render_os_integration(spec: &IntegrationSpec) -> Result<Vec<GeneratedIntegrationFile>> {
    validate_integration_spec(spec)?;
    Ok(match spec.platform.os_family() {
        OsFamily::Linux => render_linux_integration(spec),
        OsFamily::Macos => render_macos_integration(spec),
        OsFamily::Windows => render_windows_integration(spec),
    })
}

/// Grava em disco todos os arquivos de integração gerados e devolve os caminhos gravados.
pub fn apply_os_integration(spec: &IntegrationSpec) -> Result<Vec<PathBuf>> {
    let files = render_os_integration(spec)?;
    let mut written = Vec::with_capacity(files.len());
    for file in files {
        write_file_atomic(&file.path, file.content.as_bytes(), Some(file.unix_mode))?;
        written.push(file.path);
    }
    Ok(written)
}

fn validate_no_control_chars(value: &str, label: &str) -> Result<()> {
    if value.chars().any(|c| c.is_control()) {
        return Err(InstallerError::UnsafePath {
            path: value.to_string(),
            reason: format!(
                "caracteres de controle não são permitidos em {label} para integração do SO"
            ),
        });
    }
    Ok(())
}

fn validate_integration_spec(spec: &IntegrationSpec) -> Result<()> {
    validate_no_control_chars(&spec.version, "version")?;
    validate_no_control_chars(&spec.paths.install_dir.display().to_string(), "install_dir")?;
    validate_no_control_chars(&spec.paths.data_dir.display().to_string(), "data_dir")?;
    validate_no_control_chars(&spec.paths.bin_dir.display().to_string(), "bin_dir")?;
    validate_no_control_chars(
        &spec.paths.applications_dir.display().to_string(),
        "applications_dir",
    )?;
    validate_no_control_chars(&spec.paths.service_dir.display().to_string(), "service_dir")?;
    Ok(())
}

/// Bloco POSIX `sh` seguro para carregar `KEY=VALUE` de `$DATA_DIR/atrium.env` sem `eval` e sem `.`.
/// Suporta caminhos com espaços (ex.: `~/Library/Application Support/ATRIUM/data`), ignora linhas
/// vazias e comentários `#`, valida nomes `[A-Za-z_][A-Za-z0-9_]*` e remove aspas externas opcionais.
const POSIX_SAFE_ENV_LOADER: &str = "\
if [ -f \"$DATA_DIR/atrium.env\" ]; then\n\
  _atrium_cr=\"$(printf '\\r')\"\n\
  while IFS= read -r _atrium_line || [ -n \"$_atrium_line\" ]; do\n\
    _atrium_line=\"${_atrium_line%$_atrium_cr}\"\n\
    case \"$_atrium_line\" in\n\
      ''|'#'*) continue ;;\n\
      *=*) ;;\n\
      *) continue ;;\n\
    esac\n\
    _atrium_key=\"${_atrium_line%%=*}\"\n\
    _atrium_val=\"${_atrium_line#*=}\"\n\
    case \"$_atrium_key\" in\n\
      ''|[0-9]*|*[!A-Za-z0-9_]*) continue ;;\n\
    esac\n\
    case \"$_atrium_val\" in\n\
      \\\"*\\\")\n\
        _atrium_val=\"${_atrium_val#\\\"}\"\n\
        _atrium_val=\"${_atrium_val%\\\"}\"\n\
        ;;\n\
      \\'*\\')\n\
        _atrium_val=\"${_atrium_val#\\'}\"\n\
        _atrium_val=\"${_atrium_val%\\'}\"\n\
        ;;\n\
    esac\n\
    export \"$_atrium_key=$_atrium_val\"\n\
  done < \"$DATA_DIR/atrium.env\"\n\
fi\n";

fn render_linux_integration(spec: &IntegrationSpec) -> Vec<GeneratedIntegrationFile> {
    let mut out = Vec::new();
    let install_dir_str = spec.paths.install_dir.display().to_string();
    let data_dir_str = spec.paths.data_dir.display().to_string();
    let wrapper_path = spec.paths.bin_dir.join("atrium");
    let wrapper_path_str = wrapper_path.display().to_string();

    let wrapper = format!(
        "#!/usr/bin/env sh\n\
         # Wrapper oficial ATRIUM ({platform})\n\
         set -eu\n\
         INSTALL_DIR={install_dir_sh}\n\
         DATA_DIR={data_dir_sh}\n\
         if [ ! -f \"$INSTALL_DIR/current-version.txt\" ]; then\n\
           echo \"ATRIUM: arquivo current-version.txt não encontrado em $INSTALL_DIR\" >&2\n\
           exit 1\n\
         fi\n\
         ACTIVE_VER=\"$(tr -d '\\r\\n' < \"$INSTALL_DIR/current-version.txt\")\"\n\
         BIN=\"$INSTALL_DIR/releases/$ACTIVE_VER/bin/atrium\"\n\
         export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\"\n\
         export ATRIUM_DATA_DIR=\"$DATA_DIR\"\n\
         export ATRIUM_STATIC_DIR=\"$INSTALL_DIR/releases/$ACTIVE_VER/ui-dist\"\n\
         {env_loader}\
         exec \"$BIN\" \"$@\"\n",
        platform = spec.platform.id(),
        install_dir_sh = sh_single_quote(&install_dir_str),
        data_dir_sh = sh_single_quote(&data_dir_str),
        env_loader = POSIX_SAFE_ENV_LOADER,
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
            exec_path = xdg_desktop_exec_quote(&wrapper_path_str),
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.applications_dir.join("atrium.desktop"),
            content: desktop,
            unix_mode: 0o644,
            kind: IntegrationKind::DesktopShortcut,
        });
    }

    if spec.install_service {
        let env_install_dir = systemd_quote(&format!("ATRIUM_INSTALL_DIR={install_dir_str}"));
        let env_data_dir = systemd_quote(&format!("ATRIUM_DATA_DIR={data_dir_str}"));
        let env_file = systemd_quote(&format!("{data_dir_str}/atrium.env"));
        let exec_start = systemd_quote(&wrapper_path_str);
        let unit = format!(
            "[Unit]\n\
             Description=ATRIUM Servidor Local ({platform})\n\
             After=network.target\n\
             \n\
             [Service]\n\
             Type=simple\n\
             Environment=ATRIUM_HOST=127.0.0.1\n\
             Environment={env_install_dir}\n\
             Environment={env_data_dir}\n\
             EnvironmentFile=-{env_file}\n\
             ExecStart={exec_start} serve\n\
             Restart=on-failure\n\
             RestartSec=5\n\
             \n\
             [Install]\n\
             WantedBy=default.target\n",
            platform = spec.platform.id(),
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
    let install_dir_str = spec.paths.install_dir.display().to_string();
    let data_dir_str = spec.paths.data_dir.display().to_string();
    let wrapper_path = spec.paths.bin_dir.join("atrium");

    let common_header = format!(
        "#!/usr/bin/env sh\n\
         # Launcher oficial ATRIUM ({platform})\n\
         set -eu\n\
         INSTALL_DIR={install_dir_sh}\n\
         DATA_DIR={data_dir_sh}\n\
         if [ ! -f \"$INSTALL_DIR/current-version.txt\" ]; then\n\
           echo \"ATRIUM: arquivo current-version.txt não encontrado em $INSTALL_DIR\" >&2\n\
           exit 1\n\
         fi\n\
         ACTIVE_VER=\"$(tr -d '\\r\\n' < \"$INSTALL_DIR/current-version.txt\")\"\n\
         BIN=\"$INSTALL_DIR/releases/$ACTIVE_VER/bin/atrium\"\n\
         export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\"\n\
         export ATRIUM_DATA_DIR=\"$DATA_DIR\"\n\
         export ATRIUM_STATIC_DIR=\"$INSTALL_DIR/releases/$ACTIVE_VER/ui-dist\"\n\
         {env_loader}",
        platform = spec.platform.id(),
        install_dir_sh = sh_single_quote(&install_dir_str),
        data_dir_sh = sh_single_quote(&data_dir_str),
        env_loader = POSIX_SAFE_ENV_LOADER,
    );

    let cli_wrapper_script = format!("{common_header}exec \"$BIN\" \"$@\"\n");
    let app_launcher_script = format!(
        "{common_header}\
         if [ \"$#\" -eq 0 ]; then\n\
           exec \"$BIN\" serve\n\
         else\n\
           exec \"$BIN\" \"$@\"\n\
         fi\n"
    );

    out.push(GeneratedIntegrationFile {
        path: wrapper_path.clone(),
        content: cli_wrapper_script,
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
            path: app_launcher_path,
            content: app_launcher_script,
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
                 <key>ATRIUM_INSTALL_DIR</key>\n\
                 <string>{install_dir_xml}</string>\n\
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
            launcher = xml_escape(&wrapper_path.display().to_string()),
            install_dir_xml = xml_escape(&install_dir_str),
            data_dir_xml = xml_escape(&data_dir_str),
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
    let start_menu = path_windows_display(&spec.paths.applications_dir);
    let startup = path_windows_display(&spec.paths.service_dir);
    let start_cmd_path = spec.paths.install_dir.join("atrium-start.cmd");
    let uninstall_cmd_path = spec.paths.install_dir.join("uninstall-atrium.cmd");

    let start_cmd = format!(
        "@echo off\r\n\
         REM Launcher oficial ATRIUM ({platform})\r\n\
         setlocal\r\n\
         set INSTALL_DIR={install_dir_cmd}\r\n\
         set DATA_DIR={data_dir_cmd}\r\n\
         if not exist \"%INSTALL_DIR%\\current-version.txt\" (\r\n\
           echo ATRIUM: current-version.txt nao encontrado em \"%INSTALL_DIR%\"\r\n\
           exit /b 1\r\n\
         )\r\n\
         set /p ACTIVE_VER=<\"%INSTALL_DIR%\\current-version.txt\"\r\n\
         set \"ATRIUM_INSTALL_DIR=%INSTALL_DIR%\"\r\n\
         set \"ATRIUM_DATA_DIR=%DATA_DIR%\"\r\n\
         set \"ATRIUM_STATIC_DIR=%INSTALL_DIR%\\releases\\%ACTIVE_VER%\\ui-dist\"\r\n\
         if exist \"%DATA_DIR%\\atrium.env\" (\r\n\
           for /f \"usebackq eol=# tokens=1,* delims==\" %%A in (\"%DATA_DIR%\\atrium.env\") do (\r\n\
             if not \"%%A\"==\"\" set \"%%A=%%B\"\r\n\
           )\r\n\
         )\r\n\
         \"%INSTALL_DIR%\\releases\\%ACTIVE_VER%\\bin\\atrium.exe\" %*\r\n",
        platform = spec.platform.id(),
        install_dir_cmd = cmd_escape(&install_dir),
        data_dir_cmd = cmd_escape(&data_dir),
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
         set START_MENU={start_menu_cmd}\r\n\
         set STARTUP={startup_cmd}\r\n\
         set DATA_DIR={data_dir_cmd}\r\n\
         reg delete \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\ATRIUM\" /f >nul 2>&1\r\n\
         if exist \"%START_MENU%\\ATRIUM.lnk\" del /f /q \"%START_MENU%\\ATRIUM.lnk\"\r\n\
         if exist \"%STARTUP%\\ATRIUM.lnk\" del /f /q \"%STARTUP%\\ATRIUM.lnk\"\r\n\
         echo ATRIUM removido. Seus dados do cofre em {data_dir_cmd} foram preservados.\r\n",
        platform = spec.platform.id(),
        start_menu_cmd = cmd_escape(&start_menu),
        startup_cmd = cmd_escape(&startup),
        data_dir_cmd = cmd_escape(&data_dir),
    );

    out.push(GeneratedIntegrationFile {
        path: uninstall_cmd_path.clone(),
        content: uninstall_cmd,
        unix_mode: 0o755,
        kind: IntegrationKind::Uninstaller,
    });

    if spec.create_shortcuts {
        let uninstall_cmd_display = path_windows_display(&uninstall_cmd_path);
        let uninstall_string_escaped =
            ps_single_quote_escape(&uninstall_cmd_display.replace('"', "\\\""));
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
            start_menu = ps_single_quote_escape(&start_menu),
            start_cmd = ps_single_quote_escape(&path_windows_display(&start_cmd_path)),
            install_dir = ps_single_quote_escape(&install_dir),
            uninstall_cmd = uninstall_string_escaped,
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
            startup = ps_single_quote_escape(&startup),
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

fn sh_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\\''"))
}

fn xdg_desktop_exec_quote(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\\\\\"),
            '"' => out.push_str("\\\\\""),
            '$' => out.push_str("\\\\$"),
            '`' => out.push_str("\\\\`"),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

fn systemd_quote(input: &str) -> String {
    let escaped = input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

fn cmd_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '^' => out.push_str("^^"),
            '%' => out.push_str("%%"),
            '&' => out.push_str("^&"),
            '|' => out.push_str("^|"),
            '<' => out.push_str("^<"),
            '>' => out.push_str("^>"),
            '!' => out.push_str("^!"),
            '"' => out.push_str("^\""),
            _ => out.push(ch),
        }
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
