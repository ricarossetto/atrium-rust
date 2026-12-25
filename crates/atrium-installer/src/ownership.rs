//! Decide se um artefato de integração pertence a uma instalação.
//!
//! Artefatos atuais trazem o ID da instalação. Os da beta.1 e da beta.2 não têm ID:
//! só são aceitos quando seguem o modelo publicado **e** apontam para esta
//! instalação. Na dúvida o arquivo é tratado como alheio.

use std::fs;
use std::path::{Path, PathBuf};

use crate::archive::sha256_hex;
use crate::os_integration::{
    managed_marker, path_windows_display, sh_single_quote, xdg_desktop_exec_quote, xml_escape,
    WINDOWS_AUTOSTART_PS1, WINDOWS_REGISTER_PS1, WINDOWS_START_CMD, WINDOWS_UNINSTALL_CMD,
};
use crate::platform::{OsFamily, TargetPlatform};

/// Linhas dos modelos antigos cujo valor muda de uma instalação para outra.
const VARIABLE_LINES: [&str; 26] = [
    "INSTALL_DIR=",
    "DATA_DIR=",
    "Exec=",
    "Comment=ATRIUM ",
    "Environment=\"ATRIUM_INSTALL_DIR=",
    "Environment=\"ATRIUM_DATA_DIR=",
    "EnvironmentFile=-",
    "ExecStart=",
    "<string>",
    "<array><string>",
    "ATRIUM ",
    "set INSTALL_DIR=",
    "set DATA_DIR=",
    "set START_MENU=",
    "set STARTUP=",
    "echo ATRIUM removido.",
    "$StartMenuDir = ",
    "$StartupDir = ",
    "$Shortcut.TargetPath = ",
    "$Shortcut.WorkingDirectory = ",
    "$Shortcut.Description = ",
    "Set-ItemProperty -Path $RegPath -Name 'DisplayVersion'",
    "Set-ItemProperty -Path $RegPath -Name 'InstallLocation'",
    "Set-ItemProperty -Path $RegPath -Name 'UninstallString'",
    "REM Launcher oficial ATRIUM (",
    "REM Desinstalador per-user ATRIUM (",
];

/// Impressões digitais de todos os artefatos gerados pela beta.1 e pela beta.2.
const LEGACY_TEMPLATES: [&str; 18] = [
    "1fb78099f324cfa819f8d5c26c382dff",
    "2acd1a1ea56ef772262d5e8d125b4040",
    "4135308e042e935f21aedafc9024d0fd",
    "54cc28aca583f9a7c33aa9913c8b8825",
    "5eb000fe45a45e69677cd611fcf51e9c",
    "61f6f9382a87a58cfebcd95c65cd8c16",
    "76439a367e6fc23c946ed0843baf853e",
    "8a79a0ca0c48066e21f3fdc4bf9cd59b",
    "8c0b12264c252e4e019398fce9164351",
    "95911894de2edd03c805cf6fb10107fd",
    "aec32b52237291856ffec5b0a9d1ec07",
    "af2d6100164a89e0b854b4418207fe53",
    "c0d7cd82030e7b9d407f64549124caf1",
    "c85e480deb8cf31661bca816c5b5f353",
    "d42bf45fb5ea6f2ea036038f17e96f1a",
    "d6a05561f45e7f15bf787d70e0099e3a",
    "dec163986e2248b2ce4fae71afb04458",
    "ff2e607ed5840c49a724b4ca4f1ee9c0",
];

/// Hash do modelo: as linhas variáveis entram só com o prefixo, e a plataforma entre
/// parênteses é ignorada.
fn template_fingerprint(content: &str) -> String {
    let mut shape = String::with_capacity(content.len());
    for line in content.lines() {
        let line = match VARIABLE_LINES
            .iter()
            .find(|prefix| line.starts_with(**prefix))
        {
            Some(prefix) => prefix,
            None => line,
        };
        match TargetPlatform::ALL
            .iter()
            .find_map(|platform| line.split_once(&format!("({})", platform.id())))
        {
            Some((before, after)) => {
                shape.push_str(before);
                shape.push_str(after);
            }
            None => shape.push_str(line),
        }
        shape.push('\n');
    }
    sha256_hex(shape.as_bytes())[..32].to_string()
}

fn is_relative_legacy_wrapper(content: &str) -> bool {
    LEGACY_TEMPLATES.contains(&template_fingerprint(content).as_str())
        && content
            .lines()
            .any(|line| line.starts_with("INSTALL_DIR='") && !line.starts_with("INSTALL_DIR='/"))
}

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
            Ok(content) if is_relative_legacy_wrapper(&content) => Ownership::Foreign(
                "criado por uma beta com caminho relativo, pode ser de outra instalação; se for \
                 desta, apague-o e repita a instalação para recriá-lo",
            ),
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

    /// Texto idêntico ao que a beta.1/beta.2 publicou, com os caminhos desta instalação.
    /// Um arquivo editado depois disso é tratado como alheio.
    fn is_legacy(&self, path: &Path, content: &str) -> bool {
        LEGACY_TEMPLATES.contains(&template_fingerprint(content).as_str())
            && self.cites_this_install(path, content)
    }

    fn cites_this_install(&self, path: &Path, content: &str) -> bool {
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
                let here = path_windows_display(self.install_dir).replace('\'', "''");
                // Dentro da própria pasta, um caminho relativo só pode ser o dela.
                let cites_here = content
                    .lines()
                    .filter_map(|line| line.strip_prefix("$Shortcut.WorkingDirectory = '"))
                    .filter_map(|rest| rest.strip_suffix('\''))
                    .any(|dir| dir == here || !(dir.contains(':') || dir.starts_with('\\')));
                match path.file_name().and_then(|name| name.to_str()) {
                    Some(WINDOWS_START_CMD) => {
                        second == format!("REM Launcher oficial ATRIUM ({platform})")
                    }
                    Some(WINDOWS_UNINSTALL_CMD) => second
                        .starts_with(&format!("REM Desinstalador per-user ATRIUM ({platform})")),
                    Some(WINDOWS_REGISTER_PS1) => {
                        first.starts_with(&format!("# Registro per-user ATRIUM ({platform})"))
                            && cites_here
                    }
                    Some(WINDOWS_AUTOSTART_PS1) => {
                        first == format!("# Autostart per-user ATRIUM ({platform})") && cites_here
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

#[cfg(test)]
#[path = "../tests/support/beta2_integration.rs"]
mod beta2;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os_integration::{GeneratedIntegrationFile, IntegrationSpec};
    use crate::platform::PlatformPaths;
    use std::collections::BTreeSet;

    fn published(platform: TargetPlatform, root: &str) -> Vec<GeneratedIntegrationFile> {
        let root = Path::new(root);
        beta2::render_os_integration(&IntegrationSpec {
            platform,
            version: "0.1.0-beta.2".into(),
            paths: PlatformPaths {
                install_dir: root.join("app"),
                data_dir: root.join("dados"),
                bin_dir: root.join("bin"),
                applications_dir: root.join("apps"),
                service_dir: root.join("svc"),
            },
            create_shortcuts: true,
            install_service: true,
        })
        .unwrap()
    }

    /// A beta.1 só não citava `ATRIUM_INSTALL_DIR`.
    fn as_beta1(content: &str) -> String {
        let mut out = String::new();
        let mut lines = content.split_inclusive('\n');
        while let Some(line) = lines.next() {
            if line.contains("<key>ATRIUM_INSTALL_DIR</key>") {
                lines.next();
            } else if !line.contains("ATRIUM_INSTALL_DIR=") {
                out.push_str(line);
            }
        }
        out
    }

    #[test]
    fn modelos_antigos_sao_reconhecidos_em_qualquer_caminho() {
        let mut seen = BTreeSet::new();
        for platform in TargetPlatform::ALL {
            for root in ["/r", "relativo", "/com espaço/d'água & <x>/100%$(id)!^"] {
                for file in published(platform, root) {
                    for content in [as_beta1(&file.content), file.content.clone()] {
                        seen.insert(template_fingerprint(&content));
                    }
                }
            }
        }
        let known: BTreeSet<String> = LEGACY_TEMPLATES.iter().map(|id| id.to_string()).collect();
        assert_eq!(seen, known);
    }

    #[test]
    fn artefato_antigo_editado_nao_e_reconhecido() {
        for platform in TargetPlatform::ALL {
            for file in published(platform, "/r") {
                let edited = format!("{}minha linha\n", file.content);
                assert!(!LEGACY_TEMPLATES.contains(&template_fingerprint(&edited).as_str()));
            }
        }
    }
}
