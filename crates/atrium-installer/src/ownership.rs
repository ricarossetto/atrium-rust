//! Decide se um artefato de integração pertence a uma instalação.
//!
//! Artefatos atuais trazem o ID da instalação. Os da beta.1 e da beta.2 não têm ID:
//! só são aceitos quando seguem o modelo publicado **e** apontam para esta
//! instalação. Na dúvida o arquivo é tratado como alheio.

use std::fs;
use std::path::{Path, PathBuf};

use crate::os_integration::{
    managed_marker, path_windows_display, sh_single_quote, xdg_desktop_exec_quote, xml_escape,
    WINDOWS_AUTOSTART_PS1, WINDOWS_REGISTER_PS1, WINDOWS_START_CMD, WINDOWS_UNINSTALL_CMD,
};
use crate::platform::{OsFamily, TargetPlatform};

const MAX_ARTIFACT_TEXT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ownership {
    Absent,
    Ours,
    Foreign(&'static str),
}

/// Instalação contra a qual a posse é verificada.
pub(crate) struct Owner<'a> {
    platform: TargetPlatform,
    install_dir: &'a Path,
    /// Caminhos registrados no estado. Servem de pista para achar o wrapper antigo,
    /// nunca de prova.
    managed_files: &'a [PathBuf],
}

impl<'a> Owner<'a> {
    pub fn new(
        platform: TargetPlatform,
        install_dir: &'a Path,
        managed_files: &'a [PathBuf],
    ) -> Self {
        Self {
            platform,
            install_dir,
            managed_files,
        }
    }

    pub fn check(&self, path: &Path) -> Ownership {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ownership::Absent,
            Err(_) => return Ownership::Foreign("não foi possível ler o destino"),
        };
        if meta.file_type().is_symlink() {
            return Ownership::Foreign("destino é um link simbólico");
        }
        if !meta.is_file() || meta.len() > MAX_ARTIFACT_TEXT_BYTES {
            return Ownership::Foreign("destino existe e não é um arquivo do ATRIUM");
        }
        match fs::read_to_string(path) {
            Ok(content) if self.has_marker(&content) || self.is_legacy(path, &content) => {
                Ownership::Ours
            }
            _ => Ownership::Foreign("arquivo já existe e não pertence a esta instalação"),
        }
    }

    pub fn owns(&self, path: &Path) -> bool {
        self.check(path) == Ownership::Ours
    }

    /// O launcher da beta.1/beta.2 não pode ser trocado enquanto roda (ver
    /// `WINDOWS_START_CMD_TEMPLATE`).
    pub fn is_legacy_artifact(&self, path: &Path) -> bool {
        fs::read_to_string(path)
            .is_ok_and(|content| !self.has_marker(&content) && self.is_legacy(path, &content))
    }

    fn has_marker(&self, content: &str) -> bool {
        let marker = managed_marker(self.platform, self.install_dir);
        content.lines().any(|line| {
            let line = line.trim().trim_start_matches('\u{feff}');
            let line = line
                .strip_prefix("# ")
                .or_else(|| line.strip_prefix("REM "))
                .or_else(|| {
                    line.strip_prefix("<string>")
                        .and_then(|rest| rest.strip_suffix("</string>"))
                })
                .unwrap_or(line);
            line == marker
        })
    }

    fn is_legacy(&self, path: &Path, content: &str) -> bool {
        let has_line = |expected: &str| content.lines().any(|line| line == expected);
        let platform = self.platform.id();
        let install_dir = self.install_dir.display().to_string();
        let install_dir_line = format!("INSTALL_DIR={}", sh_single_quote(&install_dir));
        match self.platform.os_family() {
            OsFamily::Linux => match path.extension().and_then(|ext| ext.to_str()) {
                Some("desktop") => {
                    content.starts_with("[Desktop Entry]\n")
                        && has_line("Name=ATRIUM")
                        && self.legacy_wrapper().is_some_and(|wrapper| {
                            has_line(&format!("Exec={} serve", xdg_desktop_exec_quote(&wrapper)))
                        })
                }
                Some("service") => {
                    has_line(&format!("Description=ATRIUM Servidor Local ({platform})"))
                        && self.legacy_wrapper().is_some_and(|wrapper| {
                            let quoted = wrapper
                                .replace('\\', "\\\\")
                                .replace('"', "\\\"")
                                .replace('%', "%%");
                            has_line(&format!("ExecStart=\"{quoted}\" serve"))
                        })
                }
                _ => {
                    has_line(&format!("# Wrapper oficial ATRIUM ({platform})"))
                        && has_line(&install_dir_line)
                }
            },
            OsFamily::Macos => {
                let header = format!("# Launcher oficial ATRIUM ({platform})");
                if has_line(&header) {
                    return has_line(&install_dir_line);
                }
                // `Info.plist` e `ATRIUM-BUNDLE.txt` não citam a instalação: quem prova
                // a posse é o launcher dentro do mesmo bundle.
                let launcher = path
                    .ancestors()
                    .find(|dir| dir.ends_with("Contents"))
                    .map(|contents| contents.join("MacOS").join("atrium-launcher"));
                if let Some(launcher) = launcher {
                    let template = if path.ends_with("Info.plist") {
                        has_line("<string>br.adv.atrium.rust</string>")
                    } else {
                        content.starts_with("ATRIUM ")
                            && content.ends_with(&format!(" ({platform})\n"))
                    };
                    return template && launcher != path && self.owns(&launcher);
                }
                has_line("<string>br.adv.atrium.rust</string>")
                    && self.legacy_wrapper().is_some_and(|wrapper| {
                        has_line(&format!("<string>{}</string>", xml_escape(&wrapper)))
                    })
            }
            OsFamily::Windows => {
                // Os scripts antigos ficam dentro da própria pasta da instalação.
                if path.parent() != Some(self.install_dir) {
                    return false;
                }
                let second = content.lines().nth(1).unwrap_or_default();
                let first = content.lines().next().unwrap_or_default();
                let working_dir = format!(
                    "$Shortcut.WorkingDirectory = '{}'",
                    path_windows_display(self.install_dir).replace('\'', "''")
                );
                match path.file_name().and_then(|name| name.to_str()) {
                    Some(WINDOWS_START_CMD) => {
                        second == format!("REM Launcher oficial ATRIUM ({platform})")
                    }
                    Some(WINDOWS_UNINSTALL_CMD) => second
                        .starts_with(&format!("REM Desinstalador per-user ATRIUM ({platform})")),
                    Some(WINDOWS_REGISTER_PS1) => {
                        first.starts_with(&format!("# Registro per-user ATRIUM ({platform})"))
                            && has_line(&working_dir)
                    }
                    Some(WINDOWS_AUTOSTART_PS1) => {
                        first == format!("# Autostart per-user ATRIUM ({platform})")
                            && has_line(&working_dir)
                    }
                    _ => false,
                }
            }
        }
    }

    /// Wrapper `atrium` registrado no estado, se comprovadamente desta instalação.
    fn legacy_wrapper(&self) -> Option<String> {
        self.managed_files
            .iter()
            .find(|path| path.file_name().is_some_and(|name| name == "atrium") && self.owns(path))
            .map(|path| path.display().to_string())
    }
}
