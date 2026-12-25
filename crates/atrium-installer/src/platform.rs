//! Plataformas suportadas e resolução determinística de diretórios padrão por SO.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{InstallerError, Result};

/// Os 6 alvos oficiais suportados pelo instalador e auto-updater do ATRIUM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetPlatform {
    /// Windows x86_64 (`x86_64-pc-windows-msvc`).
    WindowsX64,
    /// Windows ARM64 (`aarch64-pc-windows-msvc`).
    WindowsArm64,
    /// macOS Apple Silicon (`aarch64-apple-darwin`).
    MacosArm64,
    /// macOS Intel (`x86_64-apple-darwin`).
    MacosX64,
    /// Linux x86_64 (`x86_64-unknown-linux-gnu`).
    LinuxX64,
    /// Linux ARM64 (`aarch64-unknown-linux-gnu`).
    LinuxArm64,
}

/// Família do sistema operacional associada a um `TargetPlatform`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OsFamily {
    Windows,
    Macos,
    Linux,
}

/// Diretórios padrão resolvidos para uma plataforma.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformPaths {
    /// Diretório raiz da instalação do aplicativo (releases, ponteiro `current`, estado).
    pub install_dir: PathBuf,
    /// Diretório isolado de dados e cofre do usuário (nunca tocado em updates; preservado no uninstall padrão).
    pub data_dir: PathBuf,
    /// Diretório onde wrappers/atalhos executáveis de CLI são colocados (ex.: `<raiz>/bin`).
    pub bin_dir: PathBuf,
    /// Diretório para atalhos de desktop/menu ou bundle `.app`.
    pub applications_dir: PathBuf,
    /// Diretório para serviço de usuário (systemd user, LaunchAgents ou pasta Startup/Task).
    pub service_dir: PathBuf,
}

impl TargetPlatform {
    /// Lista completa de todos os 6 alvos suportados.
    pub const ALL: [Self; 6] = [
        Self::WindowsX64,
        Self::WindowsArm64,
        Self::MacosArm64,
        Self::MacosX64,
        Self::LinuxX64,
        Self::LinuxArm64,
    ];

    /// Detecta a plataforma do host atual em tempo de compilação.
    pub fn current() -> Result<Self> {
        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            Ok(Self::WindowsX64)
        }
        #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
        {
            Ok(Self::WindowsArm64)
        }
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            Ok(Self::MacosArm64)
        }
        #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
        {
            Ok(Self::MacosX64)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            Ok(Self::LinuxX64)
        }
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        {
            Ok(Self::LinuxArm64)
        }
        #[cfg(not(any(
            all(target_os = "windows", target_arch = "x86_64"),
            all(target_os = "windows", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "aarch64"),
            all(target_os = "macos", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "x86_64"),
            all(target_os = "linux", target_arch = "aarch64"),
        )))]
        {
            Err(InstallerError::UnsupportedPlatform(format!(
                "{}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            )))
        }
    }

    /// Identificador curto estável usado como chave em `ReleaseManifest.artifacts`.
    pub const fn id(self) -> &'static str {
        match self {
            Self::WindowsX64 => "windows-x64",
            Self::WindowsArm64 => "windows-arm64",
            Self::MacosArm64 => "macos-arm64",
            Self::MacosX64 => "macos-x64",
            Self::LinuxX64 => "linux-x64",
            Self::LinuxArm64 => "linux-arm64",
        }
    }

    /// Target triple oficial do Rust correspondente ao alvo.
    pub const fn rust_triple(self) -> &'static str {
        match self {
            Self::WindowsX64 => "x86_64-pc-windows-msvc",
            Self::WindowsArm64 => "aarch64-pc-windows-msvc",
            Self::MacosArm64 => "aarch64-apple-darwin",
            Self::MacosX64 => "x86_64-apple-darwin",
            Self::LinuxX64 => "x86_64-unknown-linux-gnu",
            Self::LinuxArm64 => "aarch64-unknown-linux-gnu",
        }
    }

    /// Família de SO deste alvo.
    pub const fn os_family(self) -> OsFamily {
        match self {
            Self::WindowsX64 | Self::WindowsArm64 => OsFamily::Windows,
            Self::MacosArm64 | Self::MacosX64 => OsFamily::Macos,
            Self::LinuxX64 | Self::LinuxArm64 => OsFamily::Linux,
        }
    }

    /// Nome do executável principal do ATRIUM nesta plataforma.
    pub const fn binary_name(self) -> &'static str {
        match self.os_family() {
            OsFamily::Windows => "atrium.exe",
            OsFamily::Macos | OsFamily::Linux => "atrium",
        }
    }

    /// Caminho relativo padrão do binário dentro do pacote `.zip` de release.
    pub fn default_binary_rel_path(self) -> String {
        format!("bin/{}", self.binary_name())
    }

    /// Diretórios padrão da instalação (identidade própria `atrium-rust`, separada
    /// da raiz `ATRIUM`/`atrium` usada pelo ATRIUM antigo em Electron).
    pub fn default_paths_from_home(
        self,
        home_dir: &Path,
        local_app_data: Option<&Path>,
    ) -> PlatformPaths {
        match self.os_family() {
            OsFamily::Windows => {
                let base = local_app_data_dir(home_dir, local_app_data);
                let root = base.join("atrium-rust");
                let start_menu = windows_start_menu_dir(home_dir);
                PlatformPaths {
                    install_dir: root.join("app"),
                    data_dir: root.join("data"),
                    bin_dir: root.join("bin"),
                    applications_dir: start_menu.join("ATRIUM Senda"),
                    service_dir: start_menu.join("Startup"),
                }
            }
            OsFamily::Macos => {
                let app_support = home_dir
                    .join("Library")
                    .join("Application Support")
                    .join("atrium-rust");
                PlatformPaths {
                    install_dir: app_support.join("app"),
                    data_dir: app_support.join("data"),
                    bin_dir: app_support.join("bin"),
                    applications_dir: home_dir.join("Applications").join("ATRIUM Senda.app"),
                    service_dir: home_dir.join("Library").join("LaunchAgents"),
                }
            }
            OsFamily::Linux => {
                let root = home_dir.join(".local").join("share").join("atrium-rust");
                PlatformPaths {
                    install_dir: root.join("app"),
                    data_dir: root.join("data"),
                    bin_dir: root.join("bin"),
                    applications_dir: home_dir.join(".local").join("share").join("applications"),
                    service_dir: home_dir.join(".config").join("systemd").join("user"),
                }
            }
        }
    }

    /// Diretórios padrão das versões beta.1/beta.2 (layout antigo, dentro de
    /// `%LOCALAPPDATA%\ATRIUM` / `Application Support/ATRIUM` / `share/atrium`).
    /// Usados apenas para reconhecer e preservar instalações legadas na atualização.
    pub fn legacy_paths_from_home(
        self,
        home_dir: &Path,
        local_app_data: Option<&Path>,
    ) -> PlatformPaths {
        match self.os_family() {
            OsFamily::Windows => {
                let base = local_app_data_dir(home_dir, local_app_data);
                let root = base.join("ATRIUM");
                let start_menu = windows_start_menu_dir(home_dir);
                PlatformPaths {
                    install_dir: root.join("app"),
                    data_dir: root.join("data"),
                    bin_dir: root.join("bin"),
                    applications_dir: start_menu.join("ATRIUM"),
                    service_dir: start_menu.join("Startup"),
                }
            }
            OsFamily::Macos => {
                let app_support = home_dir
                    .join("Library")
                    .join("Application Support")
                    .join("ATRIUM");
                PlatformPaths {
                    install_dir: app_support.join("app"),
                    data_dir: app_support.join("data"),
                    bin_dir: home_dir.join(".local").join("bin"),
                    applications_dir: home_dir.join("Applications").join("ATRIUM.app"),
                    service_dir: home_dir.join("Library").join("LaunchAgents"),
                }
            }
            OsFamily::Linux => {
                let root = home_dir.join(".local").join("share").join("atrium");
                PlatformPaths {
                    install_dir: root.join("app"),
                    data_dir: root.join("data"),
                    bin_dir: home_dir.join(".local").join("bin"),
                    applications_dir: home_dir.join(".local").join("share").join("applications"),
                    service_dir: home_dir.join(".config").join("systemd").join("user"),
                }
            }
        }
    }

    /// Resolve os diretórios padrão usando as variáveis de ambiente do usuário atual.
    pub fn default_paths(self) -> Result<PlatformPaths> {
        let home = resolve_user_home()?;
        let local_app_data = resolve_local_app_data();
        Ok(self.default_paths_from_home(&home, local_app_data.as_deref()))
    }

    /// Resolve os diretórios legados (beta.1/beta.2) usando o ambiente atual.
    pub fn legacy_paths(self) -> Result<PlatformPaths> {
        let home = resolve_user_home()?;
        let local_app_data = resolve_local_app_data();
        Ok(self.legacy_paths_from_home(&home, local_app_data.as_deref()))
    }
}

impl fmt::Display for TargetPlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.id())
    }
}

impl FromStr for TargetPlatform {
    type Err = InstallerError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "windows-x64" | "x86_64-pc-windows-msvc" => Ok(Self::WindowsX64),
            "windows-arm64" | "aarch64-pc-windows-msvc" => Ok(Self::WindowsArm64),
            "macos-arm64" | "aarch64-apple-darwin" => Ok(Self::MacosArm64),
            "macos-x64" | "x86_64-apple-darwin" => Ok(Self::MacosX64),
            "linux-x64" | "x86_64-unknown-linux-gnu" => Ok(Self::LinuxX64),
            "linux-arm64" | "aarch64-unknown-linux-gnu" => Ok(Self::LinuxArm64),
            other => Err(InstallerError::UnsupportedPlatform(other.to_string())),
        }
    }
}

/// Texto normalizado de um caminho, para comparar e identificar instalações. No
/// Windows ignora caixa, tipo de barra, barras sobrando, `.` e o prefixo `\\\\?\\`.
pub fn normalized_path_text(platform: TargetPlatform, path: &Path) -> String {
    if platform.os_family() == OsFamily::Windows {
        let text = path.display().to_string().replace('/', "\\");
        let (root, rest) = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
            (r"\\", rest)
        } else if let Some(rest) = text.strip_prefix(r"\\?\") {
            ("", rest)
        } else if let Some(rest) = text.strip_prefix(r"\\") {
            (r"\\", rest)
        } else if let Some(rest) = text.strip_prefix('\\') {
            ("\\", rest)
        } else {
            ("", text.as_str())
        };
        let parts: Vec<&str> = rest
            .split('\\')
            .filter(|part| !part.is_empty() && *part != ".")
            .collect();
        return format!("{root}{}", parts.join("\\")).to_lowercase();
    }
    // `components()` descarta barras repetidas, `.` e a barra final.
    path.components()
        .collect::<PathBuf>()
        .to_string_lossy()
        .into_owned()
}

/// Compara dois caminhos segundo as regras da plataforma.
pub fn same_path(platform: TargetPlatform, left: &Path, right: &Path) -> bool {
    normalized_path_text(platform, left) == normalized_path_text(platform, right)
}

fn local_app_data_dir(home_dir: &Path, local_app_data: Option<&Path>) -> PathBuf {
    local_app_data
        .map(PathBuf::from)
        .unwrap_or_else(|| home_dir.join("AppData").join("Local"))
}

fn windows_start_menu_dir(home_dir: &Path) -> PathBuf {
    home_dir
        .join("AppData")
        .join("Roaming")
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
}

fn resolve_local_app_data() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn resolve_user_home() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(profile));
    }
    Err(InstallerError::Config(
        "não foi possível determinar o diretório home do usuário (HOME/USERPROFILE ausentes)"
            .to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_six_platforms_roundtrip_id_and_triple() {
        for platform in TargetPlatform::ALL {
            assert_eq!(platform.id().parse::<TargetPlatform>().ok(), Some(platform));
            assert_eq!(
                platform.rust_triple().parse::<TargetPlatform>().ok(),
                Some(platform)
            );
        }
    }

    #[test]
    fn comparacao_de_caminhos_segue_a_plataforma() {
        let same = |platform, left: &str, right: &str| {
            same_path(platform, Path::new(left), Path::new(right))
        };
        let windows = TargetPlatform::WindowsX64;
        assert!(same(windows, r"C:\Users\João\app", r"c:/users/JOÃO/App/"));
        assert!(same(windows, r"\\?\C:\x\app", r"C:\x\app"));
        assert!(!same(windows, r"C:\x\app", r"C:\x\app2"));
        assert!(same(TargetPlatform::LinuxX64, "/a//b/./c/", "/a/b/c"));
        assert!(!same(TargetPlatform::LinuxX64, "/a/B", "/a/b"));
    }

    #[test]
    fn default_paths_separate_install_and_data_dirs_for_all_platforms() {
        let home = Path::new("/tmp/fake-home");
        let local = Path::new("/tmp/fake-local");
        for platform in TargetPlatform::ALL {
            let paths = platform.default_paths_from_home(home, Some(local));
            assert_ne!(paths.install_dir, paths.data_dir);
            assert!(paths.install_dir.starts_with(home) || paths.install_dir.starts_with(local));
            assert!(paths.data_dir.starts_with(home) || paths.data_dir.starts_with(local));
        }
    }

    #[test]
    fn caminho_do_windows_ignora_barras_repetidas_e_ponto() {
        let same = |left: &str, right: &str| {
            same_path(
                TargetPlatform::WindowsX64,
                Path::new(left),
                Path::new(right),
            )
        };
        assert!(same(r"C:\Apps\\ATRIUM\.\", r"c:/apps/atrium"));
        assert!(same(r"\\?\C:\Apps", r"C:\Apps"));
        assert!(same(r"\\?\UNC\srv\pasta", r"\\srv\pasta"));
        assert!(!same(r"\\srv\pasta", r"srv\pasta"));
        assert!(!same(r"\Apps", r"Apps"));
    }
}
