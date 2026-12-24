//! Geradores determinísticos de integração nativa com o SO para os 6 alvos:
//! - Linux (`linux-x64`, `linux-arm64`): wrapper CLI, `.desktop` XDG e unit `systemd --user`;
//! - macOS (`macos-arm64`, `macos-x64`): bundle `ATRIUM Senda.app` (`Info.plist` + launcher), wrapper CLI e `LaunchAgent`;
//! - Windows (`windows-x64`, `windows-arm64`): `atrium-start.cmd`, `uninstall-atrium.cmd`/`.ps1`, scripts PowerShell
//!   de atalho no Menu Iniciar/Desktop, registro per-user `HKCU\...\Uninstall\br.adv.atrium.rust` e autostart opcional.
//!
//! Todos os artefatos usam identidade própria (`atrium-rust` / `br.adv.atrium.rust` / `ATRIUM Senda`)
//! e carregam o marcador `ATRIUM-MANAGED` com o diretório da instalação. Arquivos existentes que
//! não pertençam a esta instalação nunca são sobrescritos nem removidos.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{InstallerError, Result};
use crate::fs_safe::write_file_atomic;
use crate::platform::{OsFamily, PlatformPaths, TargetPlatform};

/// Prefixo do marcador de dono gravado nos arquivos gerados.
pub const MANAGED_MARKER_PREFIX: &str = "ATRIUM-MANAGED";
/// Nome do atalho Windows próprio desta instalação.
pub const WINDOWS_SHORTCUT_NAME: &str = "ATRIUM Senda.lnk";
/// Chave de desinstalação per-user própria (distinta de `Uninstall\ATRIUM`).
pub const WINDOWS_UNINSTALL_KEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\br.adv.atrium.rust";
/// Nome do arquivo `.desktop` próprio no Linux.
pub const LINUX_DESKTOP_FILE: &str = "atrium-senda.desktop";
/// Nome da unit systemd própria no Linux.
pub const LINUX_SERVICE_FILE: &str = "atrium-senda.service";
/// Nome do bundle `.app` próprio no macOS.
pub const MACOS_APP_BUNDLE_NAME: &str = "ATRIUM Senda.app";
/// Nome do LaunchAgent próprio no macOS.
pub const MACOS_LAUNCH_AGENT_FILE: &str = "br.adv.atrium.rust.plist";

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
/// Recusa sobrescrever arquivo existente que não tenha o marcador desta instalação.
pub fn apply_os_integration(spec: &IntegrationSpec) -> Result<Vec<PathBuf>> {
    apply_os_integration_with_owned(spec, &[])
}

/// Variante usada pela instalação: arquivos listados em `owned_existing` (do estado
/// persistido desta instalação) podem ser atualizados mesmo que tenham sido gerados
/// por uma versão anterior sem marcador.
pub(crate) fn apply_os_integration_with_owned(
    spec: &IntegrationSpec,
    owned_existing: &[PathBuf],
) -> Result<Vec<PathBuf>> {
    let files = render_os_integration(spec)?;

    // Pré-valida todos os destinos antes de escrever qualquer um deles.
    for file in &files {
        match fs::symlink_metadata(&file.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(InstallerError::UnsafePath {
                        path: file.path.display().to_string(),
                        reason: "destino de integração é um link simbólico".to_string(),
                    });
                }
                if !meta.is_file() {
                    return Err(InstallerError::UnsafePath {
                        path: file.path.display().to_string(),
                        reason: "destino de integração existe e não é arquivo regular".to_string(),
                    });
                }
                if owned_existing.iter().any(|owned| owned == &file.path) {
                    continue;
                }
                let content = fs::read_to_string(&file.path).unwrap_or_default();
                if !integration_content_belongs_to_install(&content, &spec.paths.install_dir) {
                    return Err(InstallerError::UnsafePath {
                        path: file.path.display().to_string(),
                        reason: "arquivo já existe e não pertence a esta instalação".to_string(),
                    });
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(InstallerError::io(&file.path, error)),
        }
    }

    let mut written = Vec::with_capacity(files.len());
    for file in files {
        write_file_atomic(&file.path, file.content.as_bytes(), Some(file.unix_mode))?;
        written.push(file.path);
    }
    Ok(written)
}

/// Verifica se o conteúdo de um arquivo gerado pertence à instalação indicada
/// (marcador novo ou marcadores conhecidos das betas.1/beta.2).
pub(crate) fn integration_content_belongs_to_install(content: &str, install_dir: &Path) -> bool {
    let raw = install_dir.display().to_string();
    let windows = path_windows_display(install_dir);
    let cmd_windows = cmd_escape(&windows);
    let xml_raw = xml_escape(&raw);
    let xml_windows = xml_escape(&windows);
    if content.contains(MANAGED_MARKER_PREFIX)
        && (content.contains(&raw)
            || content.contains(&windows)
            || content.contains(&cmd_windows)
            || content.contains(&xml_raw)
            || content.contains(&xml_windows))
    {
        return true;
    }
    // Compatibilidade com betas.1/beta.2 (antes do marcador): o conteúdo
    // gerado citava o diretório de instalação ou tinha cabeçalho característico.
    if content.contains("ATRIUM") && (content.contains(&raw) || content.contains(&windows)) {
        return true;
    }
    const LEGACY_MARKERS: &[&str] = &[
        "# Wrapper oficial ATRIUM",
        "# Launcher oficial ATRIUM",
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=ATRIUM\n",
        "Description=ATRIUM Servidor Local",
        "CFBundleIdentifier</key>\n<string>br.adv.atrium.rust</string>",
        "<key>Label</key>\n<string>br.adv.atrium.rust</string>",
        "REM Launcher oficial ATRIUM",
        "REM Desinstalador per-user ATRIUM",
        "# Registro per-user ATRIUM",
        "# Autostart per-user ATRIUM",
    ];
    if LEGACY_MARKERS.iter().any(|marker| content.contains(marker)) {
        return true;
    }
    content.starts_with("ATRIUM ") && content.contains('(')
}

/// Verifica no disco se um arquivo pertence a uma instalação antes de removê-lo.
pub(crate) fn existing_file_belongs_to_install(path: &Path, install_dir: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 1024 * 1024 {
        return false;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return false;
    };
    integration_content_belongs_to_install(&content, install_dir)
}

fn managed_marker(install_dir: &str) -> String {
    format!("{MANAGED_MARKER_PREFIX}: {install_dir}")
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
    let marker = managed_marker(&install_dir_str);
    let wrapper_path = spec.paths.bin_dir.join("atrium");
    let wrapper_path_str = wrapper_path.display().to_string();

    let wrapper = format!(
        "#!/usr/bin/env sh\n\
         # {marker}\n\
         # Wrapper oficial ATRIUM Senda ({platform})\n\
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
        marker = marker,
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
            "# {marker}\n\
             [Desktop Entry]\n\
             Type=Application\n\
             Version=1.0\n\
             Name=ATRIUM Senda\n\
             GenericName=Gestão Jurídica Local\n\
             Comment=ATRIUM Senda {version} ({platform})\n\
             Exec={exec_path} serve\n\
             Terminal=false\n\
             Categories=Office;Utility;\n\
             StartupNotify=true\n",
            marker = marker,
            version = spec.version,
            platform = spec.platform.id(),
            exec_path = xdg_desktop_exec_quote(&wrapper_path_str),
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.applications_dir.join(LINUX_DESKTOP_FILE),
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
            "# {marker}\n\
             [Unit]\n\
             Description=ATRIUM Senda Servidor Local ({platform})\n\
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
            marker = marker,
            platform = spec.platform.id(),
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.service_dir.join(LINUX_SERVICE_FILE),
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
    let marker = managed_marker(&install_dir_str);
    let marker_xml = xml_escape(&marker);
    let wrapper_path = spec.paths.bin_dir.join("atrium");

    let common_header = format!(
        "#!/usr/bin/env sh\n\
         # {marker}\n\
         # Launcher oficial ATRIUM Senda ({platform})\n\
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
        marker = marker,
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
               <string>ATRIUM Senda</string>\n\
               <key>CFBundlePackageType</key>\n\
               <string>APPL</string>\n\
               <key>CFBundleShortVersionString</key>\n\
               <string>{version}</string>\n\
               <key>CFBundleVersion</key>\n\
               <string>{version}</string>\n\
               <key>ATRIUMManaged</key>\n\
               <string>{marker_xml}</string>\n\
               <key>LSArchitecturePriority</key>\n\
               <array><string>{arch}</string></array>\n\
               <key>LSMinimumSystemVersion</key>\n\
               <string>12.0</string>\n\
             </dict>\n\
             </plist>\n",
            version = xml_escape(&spec.version),
            marker_xml = marker_xml,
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
            content: format!(
                "ATRIUM Senda {} ({})\n{marker}\n",
                spec.version,
                spec.platform.id()
            ),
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
               <key>ATRIUMManaged</key>\n\
               <string>{marker_xml}</string>\n\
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
            marker_xml = marker_xml,
        );
        out.push(GeneratedIntegrationFile {
            path: spec.paths.service_dir.join(MACOS_LAUNCH_AGENT_FILE),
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
    let marker = managed_marker(&install_dir);
    let cmd_marker = cmd_escape(&marker);
    let start_cmd_path = spec.paths.install_dir.join("atrium-start.cmd");
    let uninstall_cmd_path = spec.paths.install_dir.join("uninstall-atrium.cmd");
    let uninstall_ps1_path = spec.paths.install_dir.join("uninstall-atrium.ps1");
    let start_cmd_display = path_windows_display(&start_cmd_path);
    let uninstall_cmd_display = path_windows_display(&uninstall_cmd_path);

    let start_cmd = crlf(
        &WINDOWS_START_CMD_TEMPLATE
            .replace("__MARKER__", &cmd_marker)
            .replace("__PLATFORM__", spec.platform.id())
            .replace("__INSTALL_DIR__", &cmd_escape(&install_dir))
            .replace("__DATA_DIR__", &cmd_escape(&data_dir)),
    );
    out.push(GeneratedIntegrationFile {
        path: start_cmd_path.clone(),
        content: start_cmd,
        unix_mode: 0o755,
        kind: IntegrationKind::CliWrapper,
    });

    let uninstall_cmd = crlf(
        &WINDOWS_UNINSTALL_CMD_TEMPLATE
            .replace("__MARKER__", &cmd_marker)
            .replace("__PLATFORM__", spec.platform.id())
            .replace("__INSTALL_DIR__", &cmd_escape(&install_dir))
            .replace("__DATA_DIR__", &cmd_escape(&data_dir)),
    );
    out.push(GeneratedIntegrationFile {
        path: uninstall_cmd_path.clone(),
        content: uninstall_cmd,
        unix_mode: 0o755,
        kind: IntegrationKind::Uninstaller,
    });

    let uninstall_ps1 = crlf(
        &WINDOWS_UNINSTALL_PS1_TEMPLATE
            .replace("__MARKER__", &marker)
            .replace("__PLATFORM__", spec.platform.id())
            .replace("__INSTALL_DIR__", &ps_single_quote_escape(&install_dir))
            .replace("__START_MENU__", &ps_single_quote_escape(&start_menu))
            .replace("__STARTUP__", &ps_single_quote_escape(&startup))
            .replace("__SHORTCUT__", WINDOWS_SHORTCUT_NAME),
    );
    out.push(GeneratedIntegrationFile {
        path: uninstall_ps1_path,
        content: uninstall_ps1,
        unix_mode: 0o644,
        kind: IntegrationKind::Uninstaller,
    });

    if spec.create_shortcuts {
        let ps_register = crlf(
            &WINDOWS_REGISTER_PS1_TEMPLATE
                .replace("__MARKER__", &marker)
                .replace("__PLATFORM__", spec.platform.id())
                .replace("__VERSION__", &ps_single_quote_escape(&spec.version))
                .replace("__START_MENU__", &ps_single_quote_escape(&start_menu))
                .replace(
                    "__SHORTCUT__",
                    &ps_single_quote_escape(WINDOWS_SHORTCUT_NAME),
                )
                .replace("__START_CMD__", &ps_single_quote_escape(&start_cmd_display))
                .replace("__INSTALL_DIR__", &ps_single_quote_escape(&install_dir))
                .replace(
                    "__UNINSTALL_CMD__",
                    &ps_single_quote_escape(&uninstall_cmd_display),
                ),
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
        let ps_autostart = crlf(
            &WINDOWS_AUTOSTART_PS1_TEMPLATE
                .replace("__MARKER__", &marker)
                .replace("__PLATFORM__", spec.platform.id())
                .replace("__STARTUP__", &ps_single_quote_escape(&startup))
                .replace(
                    "__SHORTCUT__",
                    &ps_single_quote_escape(WINDOWS_SHORTCUT_NAME),
                )
                .replace("__START_CMD__", &ps_single_quote_escape(&start_cmd_display))
                .replace("__INSTALL_DIR__", &ps_single_quote_escape(&install_dir)),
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

fn crlf(text: &str) -> String {
    text.replace('\n', "\r\n")
}

const WINDOWS_START_CMD_TEMPLATE: &str = "\
@echo off
REM __MARKER__
REM Launcher oficial ATRIUM Senda (__PLATFORM__)
setlocal
set INSTALL_DIR=__INSTALL_DIR__
set DATA_DIR=__DATA_DIR__
if not exist \"%INSTALL_DIR%\\current-version.txt\" (
  echo ATRIUM: current-version.txt nao encontrado em \"%INSTALL_DIR%\"
  exit /b 1
)
set /p ACTIVE_VER=<\"%INSTALL_DIR%\\current-version.txt\"
set \"ATRIUM_INSTALL_DIR=%INSTALL_DIR%\"
set \"ATRIUM_DATA_DIR=%DATA_DIR%\"
set \"ATRIUM_STATIC_DIR=%INSTALL_DIR%\\releases\\%ACTIVE_VER%\\ui-dist\"
if exist \"%DATA_DIR%\\atrium.env\" (
  for /f \"usebackq eol=# tokens=1,* delims==\" %%A in (\"%DATA_DIR%\\atrium.env\") do (
    if not \"%%A\"==\"\" set \"%%A=%%B\"
  )
)
\"%INSTALL_DIR%\\releases\\%ACTIVE_VER%\\bin\\atrium.exe\" %*
";

const WINDOWS_UNINSTALL_CMD_TEMPLATE: &str = "\
@echo off
REM __MARKER__
REM Desinstalador per-user ATRIUM Senda (__PLATFORM__) - preserva dados e so remove o que pertence a esta instalacao
setlocal
set \"INSTALL_DIR=__INSTALL_DIR__\"
if not exist \"%INSTALL_DIR%\\uninstall-atrium.ps1\" (
  echo ATRIUM: uninstall-atrium.ps1 nao encontrado em \"%INSTALL_DIR%\"
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File \"%INSTALL_DIR%\\uninstall-atrium.ps1\"
if errorlevel 1 exit /b %errorlevel%
echo ATRIUM removido. Seus dados do cofre em __DATA_DIR__ foram preservados.
";

const WINDOWS_UNINSTALL_PS1_TEMPLATE: &str = "\
# __MARKER__
# Desinstalador per-user ATRIUM Senda (__PLATFORM__) - remove so o que pertence a esta instalacao
$ErrorActionPreference = 'Stop'
$InstallDir = '__INSTALL_DIR__'
$StartMenuDir = '__START_MENU__'
$StartupDir = '__STARTUP__'
$ShortcutName = '__SHORTCUT__'
$RegPath = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\br.adv.atrium.rust'
$StartCmd = Join-Path $InstallDir 'atrium-start.cmd'
$UninstallCmd = Join-Path $InstallDir 'uninstall-atrium.cmd'
$ExpectedInstall = [IO.Path]::GetFullPath($InstallDir)
$ExpectedStart = [IO.Path]::GetFullPath($StartCmd)
$WshShell = New-Object -ComObject WScript.Shell

function Remove-AtriumShortcut([string]$Dir) {
  if (-not $Dir) { return }
  $Path = Join-Path $Dir $ShortcutName
  if (-not (Test-Path -LiteralPath $Path)) { return }
  $Target = ''
  try {
    $Shortcut = $WshShell.CreateShortcut($Path)
    if ($Shortcut.TargetPath) { $Target = [IO.Path]::GetFullPath($Shortcut.TargetPath) }
  } catch { return }
  if ($Target -ieq $ExpectedStart) {
    Remove-Item -LiteralPath $Path -Force
  }
}
Remove-AtriumShortcut $StartMenuDir
Remove-AtriumShortcut $StartupDir

if (Test-Path -LiteralPath $RegPath) {
  $Props = Get-ItemProperty -LiteralPath $RegPath -ErrorAction SilentlyContinue
  $Owned = $false
  if ($Props -and $Props.InstallLocation) {
    try {
      if ([IO.Path]::GetFullPath($Props.InstallLocation) -ieq $ExpectedInstall) { $Owned = $true }
    } catch {}
  }
  if ($Props -and $Props.UninstallString) {
    if ($Props.UninstallString.ToLowerInvariant().Contains($UninstallCmd.ToLowerInvariant())) { $Owned = $true }
  }
  if ($Owned) {
    Remove-Item -LiteralPath $RegPath -Recurse -Force
  }
}
";

const WINDOWS_REGISTER_PS1_TEMPLATE: &str = "\
# __MARKER__
# Registro per-user ATRIUM Senda (__PLATFORM__) - sem privilegios de Administrador
$ErrorActionPreference = 'Stop'
$StartMenuDir = '__START_MENU__'
$ShortcutPath = Join-Path $StartMenuDir '__SHORTCUT__'
$StartCmd = '__START_CMD__'
$InstallDir = '__INSTALL_DIR__'
$UninstallCmd = '__UNINSTALL_CMD__'
$RegPath = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\br.adv.atrium.rust'
$ExpectedStart = [IO.Path]::GetFullPath($StartCmd)
$ExpectedInstall = [IO.Path]::GetFullPath($InstallDir)
$WshShell = New-Object -ComObject WScript.Shell

if (Test-Path -LiteralPath $ShortcutPath) {
  $Existing = $WshShell.CreateShortcut($ShortcutPath)
  $ExistingTarget = ''
  try {
    if ($Existing.TargetPath) { $ExistingTarget = [IO.Path]::GetFullPath($Existing.TargetPath) }
  } catch { $ExistingTarget = '' }
  if ($ExistingTarget -ine $ExpectedStart) {
    throw \"Atalho existente nao pertence a esta instalacao: $ShortcutPath\"
  }
}

if (Test-Path -LiteralPath $RegPath) {
  $Props = Get-ItemProperty -LiteralPath $RegPath -ErrorAction SilentlyContinue
  $Owned = $false
  if ($Props -and $Props.InstallLocation) {
    try {
      if ([IO.Path]::GetFullPath($Props.InstallLocation) -ieq $ExpectedInstall) { $Owned = $true }
    } catch {}
  }
  if ($Props -and $Props.UninstallString) {
    if ($Props.UninstallString.ToLowerInvariant().Contains($UninstallCmd.ToLowerInvariant())) { $Owned = $true }
  }
  if (-not $Owned) {
    throw \"Registro existente nao pertence a esta instalacao: $RegPath\"
  }
}

New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $StartCmd
$Shortcut.Arguments = 'serve'
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.Description = 'ATRIUM Senda __VERSION__'
$Shortcut.Save()

New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name 'DisplayName' -Value 'ATRIUM Senda'
Set-ItemProperty -Path $RegPath -Name 'DisplayVersion' -Value '__VERSION__'
Set-ItemProperty -Path $RegPath -Name 'Publisher' -Value 'ATRIUM Senda'
Set-ItemProperty -Path $RegPath -Name 'InstallLocation' -Value $InstallDir
Set-ItemProperty -Path $RegPath -Name 'UninstallString' -Value ('\"' + $UninstallCmd + '\"')
Set-ItemProperty -Path $RegPath -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -Path $RegPath -Name 'NoRepair' -Value 1 -Type DWord
";

const WINDOWS_AUTOSTART_PS1_TEMPLATE: &str = "\
# __MARKER__
# Autostart per-user ATRIUM Senda (__PLATFORM__)
$ErrorActionPreference = 'Stop'
$StartupDir = '__STARTUP__'
$ShortcutPath = Join-Path $StartupDir '__SHORTCUT__'
$StartCmd = '__START_CMD__'
$InstallDir = '__INSTALL_DIR__'
$ExpectedStart = [IO.Path]::GetFullPath($StartCmd)
$WshShell = New-Object -ComObject WScript.Shell

if (Test-Path -LiteralPath $ShortcutPath) {
  $Existing = $WshShell.CreateShortcut($ShortcutPath)
  $ExistingTarget = ''
  try {
    if ($Existing.TargetPath) { $ExistingTarget = [IO.Path]::GetFullPath($Existing.TargetPath) }
  } catch { $ExistingTarget = '' }
  if ($ExistingTarget -ine $ExpectedStart) {
    throw \"Atalho de inicio automatico existente nao pertence a esta instalacao: $ShortcutPath\"
  }
}

New-Item -ItemType Directory -Force -Path $StartupDir | Out-Null
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.TargetPath = $StartCmd
$Shortcut.Arguments = 'serve'
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.Save()
";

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
