//! Parsing de configuração do servidor a partir do ambiente.
//!
//! Este arquivo é um binário de teste próprio (processo isolado), então as
//! variáveis de ambiente não interferem nos demais testes; ainda assim tudo é
//! salvo e restaurado no `Drop`.

use atrium_server::{ConfigError, ServerConfig};

const KEYS: &[&str] = &[
    "ATRIUM_HOST",
    "ATRIUM_PORT",
    "PORT",
    "ATRIUM_DATA_DIR",
    "JURISFLOW_DATA_DIR",
    "KELLER_DATA_DIR",
    "ATRIUM_STATIC_DIR",
    "ATRIUM_UI_DIR",
    "ATRIUM_COMMIT_SHA",
    "COMMIT_SHA",
    "GIT_SHA",
    "ATRIUM_SECURE_COOKIE",
    "ATRIUM_MAX_STATE_BYTES",
    "ATRIUM_ENV",
];

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
}

impl EnvGuard {
    fn new() -> Self {
        let saved = KEYS
            .iter()
            .map(|key| (*key, std::env::var(key).ok()))
            .collect();
        let guard = Self { saved };
        guard.clear();
        guard
    }

    fn clear(&self) {
        for key in KEYS {
            std::env::remove_var(key);
        }
    }

    fn set(&self, key: &str, value: &str) {
        std::env::set_var(key, value);
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

#[test]
fn config_do_ambiente_respeita_aliases_e_recusa_invalidos() {
    let env = EnvGuard::new();

    // Padrões: local, porta do Senda, diretórios relativos.
    let config = ServerConfig::from_env().expect("padrões válidos");
    assert_eq!(config.bind_addr.to_string(), "127.0.0.1:4173");
    assert_eq!(config.data_dir, std::path::PathBuf::from("data"));
    assert_eq!(
        config.static_dir,
        std::path::PathBuf::from("crates/atrium-ui/dist")
    );
    assert_eq!(config.commit_sha, "unknown");
    assert_eq!(config.environment, "local");
    assert!(!config.secure_cookie);
    assert_eq!(
        config.max_state_bytes,
        ServerConfig::DEFAULT_MAX_STATE_BYTES
    );

    // Variáveis explícitas do ATRIUM.
    env.set("ATRIUM_HOST", "127.0.0.2");
    env.set("ATRIUM_PORT", "0");
    env.set("ATRIUM_DATA_DIR", "/tmp/dados-qa");
    env.set("ATRIUM_STATIC_DIR", "/tmp/ui-qa");
    env.set("ATRIUM_COMMIT_SHA", "abc123");
    env.set("ATRIUM_SECURE_COOKIE", "sim");
    env.set("ATRIUM_MAX_STATE_BYTES", "2048");
    env.set("ATRIUM_ENV", "beta");
    let config = ServerConfig::from_env().expect("configuração válida");
    assert_eq!(config.bind_addr.to_string(), "127.0.0.2:0");
    assert_eq!(config.data_dir, std::path::PathBuf::from("/tmp/dados-qa"));
    assert_eq!(config.static_dir, std::path::PathBuf::from("/tmp/ui-qa"));
    assert_eq!(config.commit_sha, "abc123");
    assert!(config.secure_cookie);
    assert_eq!(config.max_state_bytes, 2048);
    assert_eq!(config.environment, "beta");

    // Aliases históricos do Senda são lidos quando o ATRIUM_* não existe.
    env.clear();
    env.set("PORT", "4444");
    env.set("JURISFLOW_DATA_DIR", "/tmp/jurisflow");
    env.set("ATRIUM_UI_DIR", "/tmp/ui-legado");
    env.set("GIT_SHA", "def456");
    env.set("ATRIUM_SECURE_COOKIE", "0");
    env.set("ATRIUM_MAX_STATE_BYTES", "0");
    let config = ServerConfig::from_env().expect("aliases válidos");
    assert_eq!(config.bind_addr.to_string(), "127.0.0.1:4444");
    assert_eq!(config.data_dir, std::path::PathBuf::from("/tmp/jurisflow"));
    assert_eq!(
        config.static_dir,
        std::path::PathBuf::from("/tmp/ui-legado")
    );
    assert_eq!(config.commit_sha, "def456");
    assert!(!config.secure_cookie);
    assert_eq!(
        config.max_state_bytes,
        ServerConfig::DEFAULT_MAX_STATE_BYTES,
        "limite inválido cai no padrão"
    );

    // ATRIUM_* tem precedência sobre os aliases.
    env.set("ATRIUM_PORT", "5555");
    env.set("ATRIUM_DATA_DIR", "/tmp/atrium");
    env.set("ATRIUM_COMMIT_SHA", "aaa111");
    let config = ServerConfig::from_env().expect("precedência válida");
    assert_eq!(config.bind_addr.to_string(), "127.0.0.1:5555");
    assert_eq!(config.data_dir, std::path::PathBuf::from("/tmp/atrium"));
    assert_eq!(config.commit_sha, "aaa111");

    // Valores inválidos são recusados com erro tipado.
    env.clear();
    env.set("ATRIUM_PORT", "nao-e-numero");
    assert!(matches!(
        ServerConfig::from_env(),
        Err(ConfigError::InvalidPort(_))
    ));
    env.clear();
    env.set("ATRIUM_HOST", "localhost");
    assert!(matches!(
        ServerConfig::from_env(),
        Err(ConfigError::InvalidHost(_))
    ));
    env.clear();
    env.set("ATRIUM_PORT", "70000");
    assert!(matches!(
        ServerConfig::from_env(),
        Err(ConfigError::InvalidPort(_))
    ));
}
