//! Geradores determinísticos de integração nativa com o SO para os 6 alvos:
//! - Linux (`linux-x64`, `linux-arm64`): wrapper CLI, `.desktop` XDG e unit `systemd --user`;
//! - macOS (`macos-arm64`, `macos-x64`): bundle `ATRIUM Senda.app` (`Info.plist` + launcher), wrapper CLI e `LaunchAgent`;
//! - Windows (`windows-x64`, `windows-arm64`): `atrium-start.cmd`, `uninstall-atrium.cmd`/`.ps1`, scripts PowerShell
//!   de atalho no Menu Iniciar/Desktop, registro per-user `HKCU\...\Uninstall\br.adv.atrium.rust` e autostart opcional.
//!
//! Todos os artefatos usam identidade própria (`atrium-rust` / `br.adv.atrium.rust` / `ATRIUM Senda`)
//! e carregam o marcador `ATRIUM-MANAGED: <id>`, em que o ID é derivado do diretório de instalação
//! normalizado ([`installation_id`]). A posse é decidida só por esse ID; os artefatos da beta.1 e da
//! beta.2, que não têm ID, são reconhecidos em [`crate::ownership`]. Arquivo sem posse comprovada
//! nunca é sobrescrito nem removido.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::sha256_hex;
use crate::error::{InstallerError, Result};
use crate::fs_safe::write_file_atomic;
use crate::ownership::{Owner, Ownership};
use crate::platform::{normalized_path_text, OsFamily, PlatformPaths, TargetPlatform};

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
/// Recusa, sem escrever nada, se algum destino existir e não for desta instalação.
pub fn apply_os_integration(spec: &IntegrationSpec) -> Result<Vec<PathBuf>> {
    let owner = Owner::new(spec.platform, &spec.paths.install_dir, &[]);
    let plan = plan_integration(render_os_integration(spec)?, &owner);
    if let Some(conflict) = plan.conflicts.into_iter().next() {
        return Err(conflict.into_error());
    }
    let paths = plan.writes.iter().map(|file| file.path.clone()).collect();
    let _ = commit_integration(&plan.writes)?;
    Ok(paths)
}

/// Destino ocupado por algo que não é desta instalação.
#[derive(Debug, Clone)]
pub(crate) struct Conflict {
    pub path: PathBuf,
    pub reason: &'static str,
}

impl Conflict {
    pub fn into_error(self) -> InstallerError {
        InstallerError::UnsafePath {
            path: self.path.display().to_string(),
            reason: self.reason.to_string(),
        }
    }

    pub fn into_warning(self) -> String {
        format!(
            "arquivo preservado, não foi alterado ({}): {}",
            self.reason,
            self.path.display()
        )
    }
}

/// O que pode ser gravado e o que precisa ser preservado, sem tocar no disco.
pub(crate) struct IntegrationPlan {
    pub writes: Vec<GeneratedIntegrationFile>,
    pub conflicts: Vec<Conflict>,
}

pub(crate) fn plan_integration(
    files: Vec<GeneratedIntegrationFile>,
    owner: &Owner<'_>,
) -> IntegrationPlan {
    let mut plan = IntegrationPlan {
        writes: Vec::new(),
        conflicts: Vec::new(),
    };
    for file in files {
        match owner.check(&file.path) {
            Ownership::Absent | Ownership::Ours => plan.writes.push(file),
            Ownership::Foreign(reason) => plan.conflicts.push(Conflict {
                path: file.path,
                reason,
            }),
        }
    }
    plan
}

/// Conteúdo anterior dos artefatos gravados, para desfazer se um passo seguinte falhar.
#[must_use]
pub(crate) struct IntegrationUndo(Vec<(GeneratedIntegrationFile, Option<Vec<u8>>)>);

impl IntegrationUndo {
    pub fn rollback(self) {
        for (file, previous) in self.0.into_iter().rev() {
            let _ = match previous {
                Some(bytes) => write_file_atomic(&file.path, &bytes, Some(file.unix_mode)),
                None => fs::remove_file(&file.path).map_err(|e| InstallerError::io(&file.path, e)),
            };
        }
    }
}

/// Grava os artefatos planejados. Em falha, restaura os que já tinham sido trocados.
pub(crate) fn commit_integration(files: &[GeneratedIntegrationFile]) -> Result<IntegrationUndo> {
    let mut undo = IntegrationUndo(Vec::new());
    for file in files {
        let previous = match fs::read(&file.path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                undo.rollback();
                return Err(InstallerError::io(&file.path, error));
            }
        };
        if previous.as_deref() == Some(file.content.as_bytes()) {
            continue;
        }
        undo.0.push((file.clone(), previous));
        if let Err(error) =
            write_file_atomic(&file.path, file.content.as_bytes(), Some(file.unix_mode))
        {
            undo.rollback();
            return Err(error);
        }
    }
    Ok(undo)
}

/// ID estável da instalação: SHA-256 (32 hex) do `install_dir` normalizado.
pub fn installation_id(platform: TargetPlatform, install_dir: &Path) -> String {
    let normalized = normalized_path_text(platform, install_dir);
    sha256_hex(normalized.as_bytes())[..32].to_string()
}

/// Linha de marcador gravada em todos os artefatos desta instalação.
pub(crate) fn managed_marker(platform: TargetPlatform, install_dir: &Path) -> String {
    format!(
        "{MANAGED_MARKER_PREFIX}: {}",
        installation_id(platform, install_dir)
    )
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
    let marker = managed_marker(spec.platform, &spec.paths.install_dir);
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
         export ATRIUM_STATIC_DIR=\"$INSTALL_DIR/releases/$ACTIVE_VER/ui-dist\"\n\
         {env_loader}\
         export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\"\n\
         export ATRIUM_DATA_DIR=\"$DATA_DIR\"\n\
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
        // O wrapper lê o `atrium.env`. `EnvironmentFile=` não aceita aspas e faria
        // uma segunda leitura, com regras diferentes.
        let env_install_dir = systemd_quote(&format!("ATRIUM_INSTALL_DIR={install_dir_str}"));
        let env_data_dir = systemd_quote(&format!("ATRIUM_DATA_DIR={data_dir_str}"));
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
    let marker = managed_marker(spec.platform, &spec.paths.install_dir);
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
         export ATRIUM_STATIC_DIR=\"$INSTALL_DIR/releases/$ACTIVE_VER/ui-dist\"\n\
         {env_loader}\
         export ATRIUM_INSTALL_DIR=\"$INSTALL_DIR\"\n\
         export ATRIUM_DATA_DIR=\"$DATA_DIR\"\n",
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

/// Scripts do Windows gravados em `install_dir`.
pub(crate) const WINDOWS_START_CMD: &str = "atrium-start.cmd";
pub(crate) const WINDOWS_UNINSTALL_CMD: &str = "uninstall-atrium.cmd";
pub(crate) const WINDOWS_UNINSTALL_PS1: &str = "uninstall-atrium.ps1";
pub(crate) const WINDOWS_REGISTER_PS1: &str = "register-windows-integration.ps1";
pub(crate) const WINDOWS_AUTOSTART_PS1: &str = "register-windows-autostart.ps1";
pub(crate) const WINDOWS_SCRIPTS: [&str; 5] = [
    WINDOWS_START_CMD,
    WINDOWS_UNINSTALL_CMD,
    WINDOWS_UNINSTALL_PS1,
    WINDOWS_REGISTER_PS1,
    WINDOWS_AUTOSTART_PS1,
];

fn render_windows_integration(spec: &IntegrationSpec) -> Vec<GeneratedIntegrationFile> {
    let mut out = Vec::new();
    let mut push = |name: &str, content: String, unix_mode: u32, kind: IntegrationKind| {
        out.push(GeneratedIntegrationFile {
            path: spec.paths.install_dir.join(name),
            content,
            unix_mode,
            kind,
        });
    };

    push(
        WINDOWS_START_CMD,
        windows_cmd(WINDOWS_START_CMD_TEMPLATE, spec),
        0o755,
        IntegrationKind::CliWrapper,
    );
    push(
        WINDOWS_UNINSTALL_CMD,
        windows_cmd(WINDOWS_UNINSTALL_CMD_TEMPLATE, spec),
        0o755,
        IntegrationKind::Uninstaller,
    );
    push(
        WINDOWS_UNINSTALL_PS1,
        windows_ps1(WINDOWS_UNINSTALL_PS1_TEMPLATE, spec),
        0o644,
        IntegrationKind::Uninstaller,
    );
    if spec.create_shortcuts {
        push(
            WINDOWS_REGISTER_PS1,
            windows_ps1(WINDOWS_REGISTER_PS1_TEMPLATE, spec),
            0o644,
            IntegrationKind::DesktopShortcut,
        );
    }
    if spec.install_service {
        push(
            WINDOWS_AUTOSTART_PS1,
            windows_ps1(WINDOWS_AUTOSTART_PS1_TEMPLATE, spec),
            0o644,
            IntegrationKind::UserService,
        );
    }
    out
}

/// `.cmd`: UTF-8 sem BOM (o cmd.exe não aceita BOM). O modelo só usa ASCII antes do
/// `chcp 65001`, e o caminho da instalação vem de `%~dp0`, não do texto do arquivo.
fn windows_cmd(template: &str, spec: &IntegrationSpec) -> String {
    let data_dir = path_windows_display(&spec.paths.data_dir);
    crlf(
        &template
            .replace(
                "__MARKER__",
                &managed_marker(spec.platform, &spec.paths.install_dir),
            )
            .replace("__PLATFORM__", spec.platform.id())
            .replace("__DATA_DIR__", &cmd_quoted_escape(&data_dir)),
    )
}

/// `.ps1`: UTF-8 com BOM, sem o qual o Windows PowerShell 5.1 lê o arquivo em ANSI.
fn windows_ps1(template: &str, spec: &IntegrationSpec) -> String {
    let marker = managed_marker(spec.platform, &spec.paths.install_dir);
    let quoted = |path: &Path| ps_single_quote_escape(&path_windows_display(path));
    let body = template
        .replace("__COMMON__", WINDOWS_PS1_COMMON)
        .replace("__MARKER__", &marker)
        .replace("__PLATFORM__", spec.platform.id())
        .replace("__VERSION__", &ps_single_quote_escape(&spec.version))
        .replace("__SHORTCUT__", WINDOWS_SHORTCUT_NAME)
        .replace("__REG_KEY__", WINDOWS_UNINSTALL_KEY)
        .replace("__START_MENU__", &quoted(&spec.paths.applications_dir))
        .replace("__STARTUP__", &quoted(&spec.paths.service_dir))
        .replace("__DATA_DIR__", &quoted(&spec.paths.data_dir))
        .replace("__INSTALL_DIR__", &quoted(&spec.paths.install_dir));
    format!("\u{feff}{}", crlf(&body))
}

fn crlf(text: &str) -> String {
    text.replace('\n', "\r\n")
}

// A última linha concentra a chamada do executável e a saída num único comando: o
// cmd.exe relê o .cmd pela posição a cada linha, então o arquivo pode ser trocado com
// segurança enquanto o servidor roda. `%%errorlevel%%` vira `%errorlevel%` na primeira
// expansão e o `call` expande de novo depois que o atrium.exe termina, preservando o
// código exato sem depender de expansão atrasada (que quebraria caminhos com `!`).
// Não trocar por `exit /b` sem argumento: isso zera o ERRORLEVEL e devolve 0.
const WINDOWS_START_CMD_TEMPLATE: &str = r#"@echo off
REM __MARKER__
REM Launcher oficial ATRIUM Senda (__PLATFORM__)
setlocal DisableDelayedExpansion
chcp 65001 >nul
for %%I in ("%~dp0.") do set "INSTALL_DIR=%%~fI"
set "DATA_DIR=__DATA_DIR__"
if not exist "%INSTALL_DIR%\current-version.txt" (
  echo ATRIUM: current-version.txt nao encontrado em "%INSTALL_DIR%"
  exit /b 1
)
set /p ACTIVE_VER=<"%INSTALL_DIR%\current-version.txt"
set "ATRIUM_STATIC_DIR=%INSTALL_DIR%\releases\%ACTIVE_VER%\ui-dist"
if exist "%DATA_DIR%\atrium.env" (
  for /f "usebackq eol=# tokens=1,* delims==" %%A in ("%DATA_DIR%\atrium.env") do (
    if not "%%A"=="" set "%%A=%%B"
  )
)
set "ATRIUM_INSTALL_DIR=%INSTALL_DIR%"
set "ATRIUM_DATA_DIR=%DATA_DIR%"
"%INSTALL_DIR%\releases\%ACTIVE_VER%\bin\atrium.exe" %* & call exit /b %%errorlevel%%
"#;

// O PowerShell remove tudo menos este .cmd; a última linha encerra o lote com
// `(goto)` e só então apaga o próprio arquivo e a pasta, se ela ficou vazia.
// O `cd` vem antes do `setlocal`: ao fim do lote ele devolve o diretório daquele
// momento, que não pode ser a pasta apagada. Sem expansão atrasada, `!` no caminho é
// preservado mesmo com `cmd /V:ON`.
const WINDOWS_UNINSTALL_CMD_TEMPLATE: &str = r#"@echo off
REM __MARKER__
REM Desinstalador per-user ATRIUM Senda (__PLATFORM__) - preserva os dados
cd /d "%SystemRoot%"
setlocal DisableDelayedExpansion
if not exist "%~dp0uninstall-atrium.ps1" (
  echo ATRIUM: uninstall-atrium.ps1 nao encontrado em "%~dp0"
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall-atrium.ps1" -FromCmd
if errorlevel 1 exit /b 1
(goto) 2>nul & del /f /q "%~f0" & rmdir "%~dp0." 2>nul
"#;

/// Trecho comum aos `.ps1`: posse de atalho pelo destino exato e do registro pelo
/// `InstallLocation` exato, inclusive nos nomes usados pela beta.1 e pela beta.2.
const WINDOWS_PS1_COMMON: &str = r#"$ErrorActionPreference = 'Stop'
$InstallDir = [IO.Path]::GetFullPath('__INSTALL_DIR__').TrimEnd('\')
$StartCmd = Join-Path $InstallDir 'atrium-start.cmd'
$StartMenuDir = '__START_MENU__'
$StartupDir = '__STARTUP__'
$ShortcutName = '__SHORTCUT__'
$RegPath = 'HKCU:\__REG_KEY__'
$LegacyRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ATRIUM'
$LegacyMenuDir = Join-Path (Split-Path -Parent $StartMenuDir) 'ATRIUM'
$WshShell = New-Object -ComObject WScript.Shell

function Test-SamePath([string]$Left, [string]$Right) {
  if (-not $Left -or -not $Right) { return $false }
  try {
    return [IO.Path]::GetFullPath($Left).TrimEnd('\') -ieq [IO.Path]::GetFullPath($Right).TrimEnd('\')
  } catch { return $false }
}
function Test-OwnShortcut([string]$Path) {
  try { return Test-SamePath ($WshShell.CreateShortcut($Path).TargetPath) $StartCmd } catch { return $false }
}
function Test-OwnRegistry([string]$Path) {
  $Props = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
  return [bool]($Props -and (Test-SamePath $Props.InstallLocation $InstallDir))
}
function Remove-OwnShortcut([string]$Dir, [string]$Name) {
  $Path = Join-Path $Dir $Name
  if (-not (Test-Path -LiteralPath $Path)) { return }
  if (Test-OwnShortcut $Path) {
    Remove-Item -LiteralPath $Path -Force
  } else {
    Write-Warning "Atalho de outro programa preservado: $Path"
  }
}
function Remove-OwnRegistry([string]$Path) {
  if ((Test-Path -LiteralPath $Path) -and (Test-OwnRegistry $Path)) {
    Remove-Item -LiteralPath $Path -Recurse -Force
  }
}
function New-OwnShortcut([string]$Dir) {
  $Path = Join-Path $Dir $ShortcutName
  if ((Test-Path -LiteralPath $Path) -and -not (Test-OwnShortcut $Path)) {
    throw "Atalho existente nao pertence a esta instalacao: $Path"
  }
  New-Item -ItemType Directory -Force -Path $Dir | Out-Null
  $Shortcut = $WshShell.CreateShortcut($Path)
  $Shortcut.TargetPath = $StartCmd
  $Shortcut.Arguments = 'serve'
  $Shortcut.WorkingDirectory = $InstallDir
  $Shortcut.Description = 'ATRIUM Senda __VERSION__'
  $Shortcut.Save()
}
"#;

const WINDOWS_UNINSTALL_PS1_TEMPLATE: &str = r#"# __MARKER__
# Desinstalador per-user ATRIUM Senda (__PLATFORM__) - remove so o que pertence a esta instalacao
param([switch]$IntegrationOnly, [switch]$FromCmd)
__COMMON__
$DataDir = '__DATA_DIR__'
$Releases = Join-Path $InstallDir 'releases'
$Updates = Join-Path $InstallDir 'updates'
$Removing = Join-Path $InstallDir ('releases.removing-' + [Guid]::NewGuid().ToString('N'))

# Com o ATRIUM aberto o Windows recusa renomear a pasta: para antes de mudar algo.
# Pasta que e link ou junction pertence a outro lugar: fica como esta.
function Test-RealDir([string]$Path) {
  return [IO.Directory]::Exists($Path) -and -not ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)
}
if (-not $IntegrationOnly -and (Test-RealDir $Releases)) {
  try { [IO.Directory]::Move($Releases, $Removing) } catch {
    [Console]::Error.WriteLine('Feche o ATRIUM e tente de novo. Nada foi removido.')
    exit 1
  }
}

foreach ($Dir in @($StartMenuDir, $LegacyMenuDir, $StartupDir)) {
  Remove-OwnShortcut $Dir $ShortcutName
  Remove-OwnShortcut $Dir 'ATRIUM.lnk'
}
foreach ($Dir in @($StartMenuDir, $LegacyMenuDir)) {
  if ((Test-Path -LiteralPath $Dir) -and -not (Get-ChildItem -LiteralPath $Dir -Force)) {
    Remove-Item -LiteralPath $Dir -Force
  }
}
Remove-OwnRegistry $RegPath
Remove-OwnRegistry $LegacyRegPath
if ($IntegrationOnly) { exit 0 }

# So versoes e sobras do instalador; o que mais houver e preservado.
foreach ($Dir in @(Get-ChildItem -LiteralPath $InstallDir -Directory -Force | Where-Object { $_.Name -match '^releases\.removing-([0-9a-f]{12}|[0-9a-f]{32})$' })) {
  if (-not (Test-RealDir $Dir.FullName)) { continue }
  Get-ChildItem -LiteralPath $Dir.FullName -Directory -Force |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?$' -and (Test-RealDir $_.FullName) } |
    ForEach-Object { [IO.Directory]::Delete($_.FullName, $true) }
  if (@(Get-ChildItem -LiteralPath $Dir.FullName -Force).Count -eq 0) {
    [IO.Directory]::Delete($Dir.FullName)
  } elseif (-not (Test-Path -LiteralPath $Releases)) {
    [IO.Directory]::Move($Dir.FullName, $Releases)
  }
}
if (Test-RealDir $Updates) {
  $Version = '\d+\.\d+\.\d+([-+][0-9A-Za-z.+-]+)?'
  Get-ChildItem -LiteralPath $Updates -Directory -Force |
    Where-Object { $_.Name -match "^((install-staging|uninstall|replaced-$Version)-[0-9a-f]{12}|staging-$Version-[0-9a-f]{8})`$" -and (Test-RealDir $_.FullName) } |
    Where-Object { [IO.File]::Exists((Join-Path $_.FullName '.atrium-instalador')) -or @(Get-ChildItem -LiteralPath $_.FullName -Force).Count -eq 0 } |
    ForEach-Object { [IO.Directory]::Delete($_.FullName, $true) }
  if (@(Get-ChildItem -LiteralPath $Updates -Force).Count -eq 0) { [IO.Directory]::Delete($Updates) }
}
$Scripts = @('atrium-start.cmd', 'register-windows-integration.ps1', 'register-windows-autostart.ps1', 'uninstall-atrium.ps1')
if (-not $FromCmd) { $Scripts += 'uninstall-atrium.cmd' }
foreach ($Name in $Scripts) {
  $Path = Join-Path $InstallDir $Name
  if (-not (Test-Path -LiteralPath $Path)) { continue }
  $Text = [IO.File]::ReadAllText($Path)
  if ($Text.Contains('__MARKER__') -or $Text.StartsWith("@echo off`r`nREM Launcher oficial ATRIUM (")) {
    Remove-Item -LiteralPath $Path -Force
  } else {
    Write-Warning "Arquivo alterado preservado: $Path"
  }
}
foreach ($Name in @('current-version.txt', 'install-state.json')) {
  $Path = Join-Path $InstallDir $Name
  if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
}
$Left = @(Get-ChildItem -LiteralPath $InstallDir -Force | Where-Object { -not ($FromCmd -and $_.Name -eq 'uninstall-atrium.cmd') })
if ($Left.Count -gt 0) {
  Write-Warning "Arquivos que nao sao do ATRIUM foram preservados em $InstallDir"
} elseif (-not $FromCmd) {
  Set-Location -LiteralPath $env:SystemRoot
  try { [IO.Directory]::Delete($InstallDir) } catch { Write-Warning "Pasta vazia nao removida: $InstallDir" }
}
Write-Host "ATRIUM removido. Seus dados foram preservados em $DataDir"
exit 0
"#;

const WINDOWS_REGISTER_PS1_TEMPLATE: &str = r#"# __MARKER__
# Registro per-user ATRIUM Senda (__PLATFORM__) - sem privilegios de Administrador
__COMMON__
if ((Test-Path -LiteralPath $RegPath) -and -not (Test-OwnRegistry $RegPath)) {
  throw "Registro existente nao pertence a esta instalacao: $RegPath"
}
New-OwnShortcut $StartMenuDir
New-Item -Path $RegPath -Force | Out-Null
Set-ItemProperty -Path $RegPath -Name 'DisplayName' -Value 'ATRIUM Senda'
Set-ItemProperty -Path $RegPath -Name 'DisplayVersion' -Value '__VERSION__'
Set-ItemProperty -Path $RegPath -Name 'Publisher' -Value 'ATRIUM Senda'
Set-ItemProperty -Path $RegPath -Name 'InstallLocation' -Value $InstallDir
Set-ItemProperty -Path $RegPath -Name 'UninstallString' -Value ('"' + (Join-Path $InstallDir 'uninstall-atrium.cmd') + '"')
Set-ItemProperty -Path $RegPath -Name 'NoModify' -Value 1 -Type DWord
Set-ItemProperty -Path $RegPath -Name 'NoRepair' -Value 1 -Type DWord
# Troca a entrada criada pela beta.1/beta.2 para esta mesma instalacao, se houver.
Remove-OwnShortcut $StartMenuDir 'ATRIUM.lnk'
Remove-OwnRegistry $LegacyRegPath
"#;

const WINDOWS_AUTOSTART_PS1_TEMPLATE: &str = r#"# __MARKER__
# Autostart per-user ATRIUM Senda (__PLATFORM__)
__COMMON__
New-OwnShortcut $StartupDir
Remove-OwnShortcut $StartupDir 'ATRIUM.lnk'
"#;

pub(crate) fn sh_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\\''"))
}

/// `Exec=` é lido em duas etapas: primeiro o escape geral de string (`\\` vira `\`), depois
/// as aspas do próprio `Exec`. Por isso `$` é gravado como `\\$` e uma barra invertida como
/// quatro (Desktop Entry Specification, "The Exec key").
pub(crate) fn xdg_desktop_exec_quote(input: &str) -> String {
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

/// Aspas do systemd. `$` fica literal de propósito: em `Environment=` ele não é
/// especial e, no caminho do executável, `$$` viraria um arquivo inexistente. Só nos
/// argumentos depois do executável o systemd expande `$`, e não há caminho neles.
fn systemd_quote(input: &str) -> String {
    let escaped = input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    format!("\"{escaped}\"")
}

/// Valor dentro de `set "X=..."`: entre aspas só `%` é especial para o cmd.exe
/// (`^` viraria parte do caminho). Aspas não existem em caminhos do Windows.
fn cmd_quoted_escape(input: &str) -> String {
    input.replace('%', "%%")
}

pub(crate) fn path_windows_display(path: &Path) -> String {
    path.display().to_string().replace('/', "\\")
}

/// Texto entre aspas simples no PowerShell, que também trata as aspas tipográficas
/// (`‘ ’ ‚ ‛`) como delimitador.
fn ps_single_quote_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\'' | '\u{2018}'..='\u{201b}') {
            out.push(ch);
        }
        out.push(ch);
    }
    out
}

pub(crate) fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
