//! Preferências do aplicativo desktop gravadas pelo instalador NSIS.
//!
//! O instalador grava `Autostart` e `MinimizeToTray` em
//! `HKCU\Software\br.adv.atrium.rust\Desktop` (mesmo caminho lido aqui),
//! separado do registro legado do ATRIUM/ATRIUM Pro. O shell só precisa
//! consultar `MinimizeToTray` e detectar o argumento `--autostart` usado pelo
//! atalho de inicialização automática; não há dependência externa nem código
//! inseguro.

use std::ffi::OsStr;

/// Argumento passado pelo atalho de autostart do Windows (`Run`/atalho).
pub const AUTOSTART_ARG: &str = "--autostart";

/// Variável de ambiente opcional para desligar/ligar a checagem no início
/// (`0`/`false`/`off` desliga; ausente usa o registro ou o padrão ligado).
pub const UPDATE_CHECK_ENV: &str = "ATRIUM_DESKTOP_UPDATE_CHECK";

/// O `reg.exe` exige a colmeia explícita no nome da chave (`HKCU\...`).
#[cfg(any(windows, test))]
const REGISTRY_KEY: &str = r"HKCU\Software\br.adv.atrium.rust\Desktop";
#[cfg(windows)]
const MINIMIZE_VALUE: &str = "MinimizeToTray";
#[cfg(any(windows, test))]
const CHECK_UPDATES_VALUE: &str = "CheckUpdatesOnStartup";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `true` quando o processo foi iniciado pelo atalho de autostart.
pub fn launched_by_autostart() -> bool {
    args_have_autostart(std::env::args_os().skip(1))
}

/// Versão testável da detecção do argumento `--autostart` (sem o executável).
pub fn args_have_autostart<I, S>(args: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    args.into_iter()
        .any(|arg| arg.as_ref() == OsStr::new(AUTOSTART_ARG))
}

/// Lê a preferência "Manter na bandeja ao fechar" gravada pelo instalador.
/// Ausente ou em erro: mantém o comportamento padrão (minimizar para a bandeja).
pub fn minimize_to_tray_on_close() -> bool {
    #[cfg(windows)]
    {
        query_reg_dword(REGISTRY_KEY, MINIMIZE_VALUE)
            .map(|value| value != 0)
            .unwrap_or(true)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Lê a preferência "Verificar atualizações ao iniciar" (padrão: ligada).
/// Variável `ATRIUM_DESKTOP_UPDATE_CHECK` tem precedência; no Windows o valor
/// `CheckUpdatesOnStartup` (REG_DWORD) em `HKCU\Software\br.adv.atrium.rust\Desktop`
/// permite desligar sem editar o app. Ausente/erro mantém ligado.
pub fn check_updates_on_startup() -> bool {
    if let Some(value) = std::env::var(UPDATE_CHECK_ENV).ok() {
        if let Some(parsed) = parse_env_bool(&value) {
            return parsed;
        }
    }
    #[cfg(windows)]
    {
        query_reg_dword(REGISTRY_KEY, CHECK_UPDATES_VALUE)
            .map(|value| value != 0)
            .unwrap_or(true)
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Converte `1/true/sim/yes/on` e `0/false/nao/não/no/off`; outros valores
/// são ignorados (mantém o padrão/registro).
pub(crate) fn parse_env_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "sim" | "yes" | "on" => Some(true),
        "0" | "false" | "nao" | "não" | "no" | "off" => Some(false),
        _ => None,
    }
}

#[cfg(windows)]
fn query_reg_dword(key: &str, value_name: &str) -> Option<u32> {
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::Command;

    let reg_exe = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
        .join("System32")
        .join("reg.exe");
    let output = Command::new(reg_exe)
        .args(["query", key, "/v", value_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_reg_dword(&String::from_utf8_lossy(&output.stdout), value_name)
}

/// Extrai o valor de uma linha `REG_DWORD` do `reg query` (hex `0x...` ou decimal).
#[cfg(any(windows, test))]
fn parse_reg_dword(output: &str, value_name: &str) -> Option<u32> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        if parts.next() != Some(value_name) {
            continue;
        }
        if parts.next() != Some("REG_DWORD") {
            continue;
        }
        let Some(raw) = parts.next() else {
            continue;
        };
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).ok();
        }
        return raw.parse().ok();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    #[test]
    fn detects_autostart_argument_exactly() {
        assert!(args_have_autostart(["--autostart"]));
        assert!(args_have_autostart([
            OsString::from("--outro"),
            OsString::from("--autostart")
        ]));
        assert!(!args_have_autostart(["--autostart=false"]));
        assert!(!args_have_autostart(["--sem-autostart"]));
        assert!(!args_have_autostart(Vec::<OsString>::new()));
    }

    #[test]
    fn registry_key_includes_explicit_hive_for_reg_exe() {
        assert_eq!(REGISTRY_KEY, r"HKCU\Software\br.adv.atrium.rust\Desktop");
        assert_eq!(CHECK_UPDATES_VALUE, "CheckUpdatesOnStartup");
    }

    #[test]
    fn parses_update_check_env_bool() {
        for raw in ["1", "true", "TRUE", "sim", "yes", "on", " 1 "] {
            assert_eq!(parse_env_bool(raw), Some(true), "{raw}");
        }
        for raw in ["0", "false", "False", "nao", "não", "no", "off"] {
            assert_eq!(parse_env_bool(raw), Some(false), "{raw}");
        }
        for raw in ["", "talvez", "2"] {
            assert_eq!(parse_env_bool(raw), None, "{raw}");
        }
    }

    #[test]
    fn parses_reg_dword_hex_and_decimal() {
        let output = "\r\nHKEY_CURRENT_USER\\Software\\br.adv.atrium.rust\\Desktop\r\n    MinimizeToTray    REG_DWORD    0x1\r\n";
        assert_eq!(parse_reg_dword(output, "MinimizeToTray"), Some(1));
        assert_eq!(
            parse_reg_dword(
                "    MinimizeToTray    REG_DWORD    0x0\r\n",
                "MinimizeToTray"
            ),
            Some(0)
        );
        assert_eq!(
            parse_reg_dword("    Autostart    REG_DWORD    1\r\n", "Autostart"),
            Some(1)
        );
        assert_eq!(
            parse_reg_dword("    Outro    REG_DWORD    0x1\r\n", "Autostart"),
            None
        );
        assert_eq!(
            parse_reg_dword(
                "    MinimizeToTray\r\n    MinimizeToTray    REG_DWORD    0x1\r\n",
                "MinimizeToTray"
            ),
            Some(1)
        );
        assert_eq!(
            parse_reg_dword(
                "    MinimizeToTray    REG_SZ    texto\r\n",
                "MinimizeToTray"
            ),
            None
        );
        assert_eq!(parse_reg_dword("", "Autostart"), None);
    }
}
