//! Configuração do servidor, resolvida de argumentos explícitos e do ambiente.
//!
//! Variáveis reconhecidas (todas com prefixo `ATRIUM_`):
//! - `ATRIUM_HOST` (padrão `127.0.0.1`)
//! - `ATRIUM_PORT` (padrão: `PORT`, depois `4173`, como no Senda)
//! - `ATRIUM_DATA_DIR` (padrão: `JURISFLOW_DATA_DIR`/`KELLER_DATA_DIR`, depois `./data`)
//! - `ATRIUM_STATIC_DIR` (padrão: `crates/atrium-ui/dist`)
//! - `ATRIUM_COMMIT_SHA` (padrão: `COMMIT_SHA`/`GIT_SHA`, depois `unknown`)
//! - `ATRIUM_SECURE_COOKIE` (`1`/`true`/`sim`): adiciona `Secure` ao cookie de sessão
//! - `ATRIUM_MAX_STATE_BYTES`: limite do corpo de `POST /api/state`
//! - `ATRIUM_ENV`: ambiente lógico exposto em `/api/health` (padrão `local`)

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use thiserror::Error;

/// Erro de configuração inválida. A mensagem é segura para exibição ao operador.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Host não é um endereço IP válido.
    #[error("ATRIUM_HOST inválido: '{0}'. Informe um endereço IP, por exemplo 127.0.0.1.")]
    InvalidHost(String),
    /// Porta não numérica ou fora do intervalo.
    #[error("Porta inválida: '{0}'. Informe um número entre 0 e 65535.")]
    InvalidPort(String),
}

fn value_first<F>(lookup: &F, keys: &[&str]) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    keys.iter()
        .find_map(|key| lookup(key))
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

/// Diretório de dados padrão a partir do ambiente (`ATRIUM_DATA_DIR` e aliases
/// históricos do Senda), com `./data` como último recurso. Usado também pela CLI.
pub fn default_data_dir() -> PathBuf {
    value_first(
        &|key| std::env::var(key).ok(),
        &["ATRIUM_DATA_DIR", "JURISFLOW_DATA_DIR", "KELLER_DATA_DIR"],
    )
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from("data"))
}

/// Diretório de estáticos padrão a partir do ambiente, com
/// `crates/atrium-ui/dist` como último recurso.
pub fn default_static_dir() -> PathBuf {
    value_first(
        &|key| std::env::var(key).ok(),
        &["ATRIUM_STATIC_DIR", "ATRIUM_UI_DIR"],
    )
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from("crates/atrium-ui/dist"))
}

fn parse_env<F>(lookup: &F) -> Result<ServerConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let host_raw = value_first(lookup, &["ATRIUM_HOST"]).unwrap_or_else(|| "127.0.0.1".to_string());
    let host: IpAddr = host_raw
        .parse()
        .map_err(|_| ConfigError::InvalidHost(host_raw.clone()))?;

    let port_raw =
        value_first(lookup, &["ATRIUM_PORT", "PORT"]).unwrap_or_else(|| "4173".to_string());
    let port: u16 = port_raw
        .parse()
        .map_err(|_| ConfigError::InvalidPort(port_raw.clone()))?;

    let data_dir = value_first(
        lookup,
        &["ATRIUM_DATA_DIR", "JURISFLOW_DATA_DIR", "KELLER_DATA_DIR"],
    )
    .map(PathBuf::from)
    .unwrap_or_else(|| PathBuf::from("data"));
    let static_dir = value_first(lookup, &["ATRIUM_STATIC_DIR", "ATRIUM_UI_DIR"])
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("crates/atrium-ui/dist"));

    let secure_cookie = value_first(lookup, &["ATRIUM_SECURE_COOKIE"])
        .map(|value| {
            matches!(
                value.to_ascii_lowercase().as_str(),
                "1" | "true" | "sim" | "yes"
            )
        })
        .unwrap_or(false);

    let max_state_bytes = value_first(lookup, &["ATRIUM_MAX_STATE_BYTES"])
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(ServerConfig::DEFAULT_MAX_STATE_BYTES);

    let environment = value_first(lookup, &["ATRIUM_ENV"]).unwrap_or_else(|| "local".to_string());

    Ok(ServerConfig {
        bind_addr: SocketAddr::new(host, port),
        data_dir,
        static_dir,
        commit_sha: value_first(lookup, &["ATRIUM_COMMIT_SHA", "COMMIT_SHA", "GIT_SHA"])
            .unwrap_or_else(|| "unknown".to_string()),
        version: env!("CARGO_PKG_VERSION").to_string(),
        secure_cookie,
        max_state_bytes,
        environment,
    })
}

/// Configuração completa do servidor.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Endereço de escuta (host + porta).
    pub bind_addr: SocketAddr,
    /// Diretório de dados (estado e autenticação de referência).
    pub data_dir: PathBuf,
    /// Diretório de estáticos da interface, servido com allowlist.
    pub static_dir: PathBuf,
    /// SHA do commit do artefato em execução (`unknown` quando não informado).
    pub commit_sha: String,
    /// Versão do artefato (`CARGO_PKG_VERSION` deste crate).
    pub version: String,
    /// Se `true`, o cookie de sessão recebe o atributo `Secure`.
    pub secure_cookie: bool,
    /// Limite de bytes do corpo aceito em `POST /api/state`.
    pub max_state_bytes: usize,
    /// Ambiente lógico exposto em `/api/health` (padrão `local`).
    pub environment: String,
}

impl ServerConfig {
    /// Limite padrão do corpo de `POST /api/state` (10 MiB).
    pub const DEFAULT_MAX_STATE_BYTES: usize = 10 * 1024 * 1024;

    /// Configuração mínima a partir de diretórios explícitos (testes, CLI).
    /// Não lê o ambiente: os campos podem ser ajustados diretamente.
    pub fn new(data_dir: impl Into<PathBuf>, static_dir: impl Into<PathBuf>) -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 4173),
            data_dir: data_dir.into(),
            static_dir: static_dir.into(),
            commit_sha: "unknown".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            secure_cookie: false,
            max_state_bytes: Self::DEFAULT_MAX_STATE_BYTES,
            environment: "local".to_string(),
        }
    }

    /// Configuração resolvida do ambiente (`ATRIUM_*`, com compatibilidade do Senda).
    pub fn from_env() -> Result<Self, ConfigError> {
        parse_env(&|key| std::env::var(key).ok())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        move |key: &str| map.get(key).cloned()
    }

    #[test]
    fn padroes_sao_locais_e_do_senda() {
        let config = parse_env(&lookup(&[]))
            .unwrap_or_else(|error| panic!("configuração padrão deveria ser válida: {error}"));
        assert_eq!(config.bind_addr.to_string(), "127.0.0.1:4173");
        assert_eq!(config.data_dir, PathBuf::from("data"));
        assert_eq!(config.static_dir, PathBuf::from("crates/atrium-ui/dist"));
        assert_eq!(config.commit_sha, "unknown");
        assert_eq!(config.environment, "local");
        assert!(!config.secure_cookie);
        assert_eq!(
            config.max_state_bytes,
            ServerConfig::DEFAULT_MAX_STATE_BYTES
        );
    }

    #[test]
    fn le_variaveis_atrium_e_aliases() {
        let config = parse_env(&lookup(&[
            ("ATRIUM_HOST", "127.0.0.2"),
            ("ATRIUM_PORT", "0"),
            ("ATRIUM_DATA_DIR", "/tmp/dados"),
            ("ATRIUM_STATIC_DIR", "/tmp/ui"),
            ("ATRIUM_COMMIT_SHA", "abc123"),
            ("ATRIUM_SECURE_COOKIE", "sim"),
            ("ATRIUM_MAX_STATE_BYTES", "2048"),
            ("ATRIUM_ENV", "beta"),
        ]))
        .unwrap_or_else(|error| panic!("configuração deveria ser válida: {error}"));
        assert_eq!(config.bind_addr.to_string(), "127.0.0.2:0");
        assert_eq!(config.data_dir, PathBuf::from("/tmp/dados"));
        assert_eq!(config.static_dir, PathBuf::from("/tmp/ui"));
        assert_eq!(config.commit_sha, "abc123");
        assert!(config.secure_cookie);
        assert_eq!(config.max_state_bytes, 2048);
        assert_eq!(config.environment, "beta");
    }

    #[test]
    fn rejeita_porta_e_host_invalidos() {
        assert!(matches!(
            parse_env(&lookup(&[("ATRIUM_PORT", "nao-e-numero")])),
            Err(ConfigError::InvalidPort(_))
        ));
        assert!(matches!(
            parse_env(&lookup(&[("ATRIUM_HOST", "localhost")])),
            Err(ConfigError::InvalidHost(_))
        ));
    }
}
