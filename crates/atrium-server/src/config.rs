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
//! - `ATRIUM_ENCRYPTION_KEY` (ou o alias compatível `AUTH_ENCRYPTION_KEY`):
//!   chave de workspace de exatamente 32 bytes em base64, base64url ou
//!   hexadecimal (64 caracteres). Sem ela o servidor falha fechado; nunca é
//!   registrada em log nem exibida em `Debug`.
//! - `ATRIUM_SESSION_SECRET` (ou `AUTH_SESSION_SECRET`): segredo de HMAC dos
//!   tokens de setup, convites, resets de senha e desafios de ativação/rotação
//!   de MFA em base64url com ao menos 32 bytes. Quando ausente, o servidor gera
//!   um segredo efêmero em memória (nunca impresso) e registra aviso no
//!   startup; defini-lo preserva desafios, convites e resets pendentes entre
//!   reinícios.
//! - `ATRIUM_BOOT_TOKEN`: token opcional de abertura passado pelo shell
//!   desktop; quando definido e não vazio, é devolvido em `bootToken` por
//!   `GET /api/health` (nunca registrado em log nem exibido em `Debug`).
//! - `SETUP_BOOTSTRAP_TOKEN` (ou `ATRIUM_SETUP_BOOTSTRAP_TOKEN`): token
//!   opcional exigido em `POST /api/auth/setup` (`bootstrapToken`); quando
//!   ausente, o setup inicial só é aceito de endereços loopback e o campo
//!   `bootstrapToken` é recusado explicitamente se enviado.
//!
//! A chave sintética de testes nunca vive no repositório fora de testes: os
//! testes de integração usam valores fixos apenas em diretórios temporários.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use atrium_security::{base64_decode, base64url_decode, EncryptionKey};
use thiserror::Error;

/// Erro de configuração inválida. A mensagem é segura para exibição ao operador
/// e nunca inclui o valor de segredos.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Host não é um endereço IP válido.
    #[error("ATRIUM_HOST inválido: '{0}'. Informe um endereço IP, por exemplo 127.0.0.1.")]
    InvalidHost(String),
    /// Porta não numérica ou fora do intervalo.
    #[error("Porta inválida: '{0}'. Informe um número entre 0 e 65535.")]
    InvalidPort(String),
    /// Chave de workspace ausente.
    #[error(
        "ATRIUM_ENCRYPTION_KEY ausente. Defina uma chave de 32 bytes em base64url, \
         base64 ou hexadecimal (64 caracteres) antes de iniciar o servidor."
    )]
    MissingEncryptionKey,
    /// Chave de workspace inválida (sem ecoar o valor recebido).
    #[error(
        "ATRIUM_ENCRYPTION_KEY inválida: informe exatamente 32 bytes em base64url, \
         base64 ou hexadecimal (64 caracteres)."
    )]
    InvalidEncryptionKey,
    /// Segredo de sessão inválido (sem ecoar o valor recebido).
    #[error("AUTH_SESSION_SECRET inválida: informe ao menos 32 bytes em base64url.")]
    InvalidSessionSecret,
}

/// Bytes sensíveis com `Debug` redigido. Usado para chave de workspace e
/// segredo de sessão na configuração.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Acesso ao material bruto (somente para construção das primitivas).
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretBytes(***)")
    }
}

/// Texto sensível com `Debug` redigido (ex.: token de abertura do desktop).
#[derive(Clone, PartialEq, Eq)]
pub struct SecretText(String);

impl SecretText {
    fn new(value: String) -> Self {
        Self(value)
    }

    /// Conteúdo do segredo (usado somente para o contrato de `/api/health`).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecretText(***)")
    }
}

/// Lê a chave de workspace das variáveis de ambiente (`ATRIUM_ENCRYPTION_KEY`
/// ou `AUTH_ENCRYPTION_KEY`) e a converte em [`EncryptionKey`]. Devolve
/// `Ok(None)` quando nenhuma variável está definida; falhas fecham com
/// [`ConfigError`] sem ecoar o valor. Usado pela CLI para operações de estado.
pub fn encryption_key_from_env() -> Result<Option<EncryptionKey>, ConfigError> {
    let Some(raw) = value_first(
        &|key| std::env::var(key).ok(),
        &["ATRIUM_ENCRYPTION_KEY", "AUTH_ENCRYPTION_KEY"],
    ) else {
        return Ok(None);
    };
    let secret = parse_encryption_key(&raw)?;
    EncryptionKey::from_slice(secret.expose())
        .map(Some)
        .map_err(|_| ConfigError::InvalidEncryptionKey)
}

fn parse_encryption_key(raw: &str) -> Result<SecretBytes, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(32);
        let text = trimmed.as_bytes();
        let mut index = 0;
        while index < text.len() {
            let pair = std::str::from_utf8(&text[index..index + 2])
                .map_err(|_| ConfigError::InvalidEncryptionKey)?;
            let byte =
                u8::from_str_radix(pair, 16).map_err(|_| ConfigError::InvalidEncryptionKey)?;
            bytes.push(byte);
            index += 2;
        }
        if bytes.len() == 32 {
            return Ok(SecretBytes::new(bytes));
        }
        return Err(ConfigError::InvalidEncryptionKey);
    }
    if let Ok(bytes) = base64_decode(trimmed) {
        if bytes.len() == 32 {
            return Ok(SecretBytes::new(bytes));
        }
    }
    if let Ok(bytes) = base64url_decode(trimmed) {
        if bytes.len() == 32 {
            return Ok(SecretBytes::new(bytes));
        }
    }
    Err(ConfigError::InvalidEncryptionKey)
}

fn parse_session_secret(raw: &str) -> Result<SecretBytes, ConfigError> {
    let trimmed = raw.trim();
    match EncryptionKey::parse_session_secret(trimmed) {
        Ok(secret) => Ok(SecretBytes::new(secret.to_vec())),
        Err(_) => Err(ConfigError::InvalidSessionSecret),
    }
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

    let encryption_key =
        match value_first(lookup, &["ATRIUM_ENCRYPTION_KEY", "AUTH_ENCRYPTION_KEY"]) {
            Some(raw) => Some(parse_encryption_key(&raw)?),
            None => None,
        };
    let session_secret =
        match value_first(lookup, &["ATRIUM_SESSION_SECRET", "AUTH_SESSION_SECRET"]) {
            Some(raw) => Some(parse_session_secret(&raw)?),
            None => None,
        };
    let boot_token = value_first(lookup, &["ATRIUM_BOOT_TOKEN"]).map(SecretText::new);
    let setup_bootstrap_token = value_first(
        lookup,
        &["SETUP_BOOTSTRAP_TOKEN", "ATRIUM_SETUP_BOOTSTRAP_TOKEN"],
    )
    .map(SecretText::new);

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
        encryption_key,
        session_secret,
        boot_token,
        setup_bootstrap_token,
    })
}

/// Configuração completa do servidor.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Endereço de escuta (host + porta).
    pub bind_addr: SocketAddr,
    /// Diretório de dados (estado e autenticação reais).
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
    /// Material da chave de workspace (32 bytes; `Debug` redigido).
    encryption_key: Option<SecretBytes>,
    /// Material do segredo HMAC dos tokens de setup (`Debug` redigido).
    session_secret: Option<SecretBytes>,
    /// Token opcional de abertura do shell desktop (`Debug` redigido).
    boot_token: Option<SecretText>,
    /// Token opcional de bootstrap exigido no setup inicial (`Debug` redigido).
    setup_bootstrap_token: Option<SecretText>,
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
            encryption_key: None,
            session_secret: None,
            boot_token: None,
            setup_bootstrap_token: None,
        }
    }

    /// Configuração resolvida do ambiente (`ATRIUM_*`, com compatibilidade do Senda).
    pub fn from_env() -> Result<Self, ConfigError> {
        parse_env(&|key| std::env::var(key).ok())
    }

    /// Define a chave de workspace a partir de base64, base64url ou hex.
    pub fn with_encryption_key(mut self, value: &str) -> Result<Self, ConfigError> {
        self.encryption_key = Some(parse_encryption_key(value)?);
        Ok(self)
    }

    /// Define o segredo HMAC de setup a partir de base64url (mínimo 32 bytes).
    pub fn with_session_secret(mut self, value: &str) -> Result<Self, ConfigError> {
        self.session_secret = Some(parse_session_secret(value)?);
        Ok(self)
    }

    /// Define o token de abertura (`bootToken` de `/api/health`). Valores
    /// vazios ou só com espaços são ignorados, preservando o payload sem o campo.
    pub fn with_boot_token(mut self, value: &str) -> Self {
        let trimmed = value.trim();
        self.boot_token = (!trimmed.is_empty()).then(|| SecretText::new(trimmed.to_string()));
        self
    }

    /// Token de abertura a devolver em `/api/health`, quando configurado.
    pub fn boot_token(&self) -> Option<&str> {
        self.boot_token.as_ref().map(SecretText::expose)
    }

    /// Define o token de bootstrap exigido em `POST /api/auth/setup` (vazio
    /// remove a exigência e volta à restrição de loopback).
    pub fn with_setup_bootstrap_token(mut self, value: &str) -> Self {
        let trimmed = value.trim();
        self.setup_bootstrap_token =
            (!trimmed.is_empty()).then(|| SecretText::new(trimmed.to_string()));
        self
    }

    /// Token de bootstrap exigido no setup inicial, quando configurado.
    pub fn setup_bootstrap_token(&self) -> Option<&str> {
        self.setup_bootstrap_token.as_ref().map(SecretText::expose)
    }

    /// `true` quando há uma chave de workspace configurada (sem expor o valor).
    pub fn has_encryption_key(&self) -> bool {
        self.encryption_key.is_some()
    }

    /// `true` quando há segredo de sessão explícito (sem expor o valor).
    pub fn has_session_secret(&self) -> bool {
        self.session_secret.is_some()
    }

    /// Constrói uma instância de `EncryptionKey` (cópia em memória do material
    /// de 32 bytes). Falha fechado quando a chave não foi configurada.
    pub fn encryption_key(&self) -> Result<EncryptionKey, ConfigError> {
        let secret = self
            .encryption_key
            .as_ref()
            .ok_or(ConfigError::MissingEncryptionKey)?;
        EncryptionKey::from_slice(secret.expose()).map_err(|_| ConfigError::InvalidEncryptionKey)
    }

    /// Bytes do segredo de sessão explícito, quando configurado.
    pub fn session_secret_bytes(&self) -> Option<&[u8]> {
        self.session_secret.as_ref().map(SecretBytes::expose)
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

    const SYNTHETIC_KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const SYNTHETIC_KEY_HEX: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const SYNTHETIC_KEY_URL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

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
        assert!(!config.has_encryption_key());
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
            ("ATRIUM_ENCRYPTION_KEY", SYNTHETIC_KEY_B64),
            (
                "ATRIUM_SESSION_SECRET",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ),
            ("ATRIUM_BOOT_TOKEN", "token-abertura-sintetico"),
            ("SETUP_BOOTSTRAP_TOKEN", "token-bootstrap-sintetico"),
        ]))
        .unwrap_or_else(|error| panic!("configuração deveria ser válida: {error}"));
        assert_eq!(config.bind_addr.to_string(), "127.0.0.2:0");
        assert_eq!(config.data_dir, PathBuf::from("/tmp/dados"));
        assert_eq!(config.static_dir, PathBuf::from("/tmp/ui"));
        assert_eq!(config.commit_sha, "abc123");
        assert!(config.secure_cookie);
        assert_eq!(config.max_state_bytes, 2048);
        assert_eq!(config.environment, "beta");
        assert!(config.has_encryption_key());
        assert!(config.has_session_secret());
        assert_eq!(config.boot_token(), Some("token-abertura-sintetico"));
        assert_eq!(
            config.setup_bootstrap_token(),
            Some("token-bootstrap-sintetico")
        );
        let debug = format!("{config:?}");
        assert!(!debug.contains("AAECAwQ"));
        assert!(!debug.contains("token-abertura-sintetico"));
        assert!(!debug.contains("token-bootstrap-sintetico"));
    }

    #[test]
    fn boot_token_vazio_ou_ausente_preserva_payload_sem_campo() {
        let absent = parse_env(&lookup(&[])).expect("padrão");
        assert_eq!(absent.boot_token(), None);
        let empty =
            parse_env(&lookup(&[("ATRIUM_BOOT_TOKEN", "   ")])).expect("token vazio é ignorado");
        assert_eq!(empty.boot_token(), None);
        let explicit = ServerConfig::new("d", "s")
            .with_boot_token("  sintetico  ")
            .with_boot_token("");
        assert_eq!(explicit.boot_token(), None);
        let explicit = ServerConfig::new("d", "s").with_boot_token("  sintetico  ");
        assert_eq!(explicit.boot_token(), Some("sintetico"));
        assert!(!format!("{explicit:?}").contains("sintetico"));
    }

    #[test]
    fn aceita_chave_em_tres_formatos_e_rejeita_invalida() {
        for raw in [SYNTHETIC_KEY_B64, SYNTHETIC_KEY_HEX, SYNTHETIC_KEY_URL] {
            let config = parse_env(&lookup(&[("ATRIUM_ENCRYPTION_KEY", raw)]))
                .unwrap_or_else(|error| panic!("chave {raw} deveria ser aceita: {error}"));
            assert!(config.has_encryption_key());
            let key = config
                .encryption_key()
                .unwrap_or_else(|error| panic!("chave deveria abrir: {error}"));
            let payload = atrium_security::encrypt_text(&key, "sintetico")
                .unwrap_or_else(|error| panic!("cifrar: {error}"));
            assert_eq!(
                atrium_security::decrypt_text(&key, &payload)
                    .unwrap_or_else(|error| panic!("abrir: {error}")),
                "sintetico"
            );
        }
        for raw in ["curta", "nao-e-chave", &"00".repeat(33)] {
            let error = parse_env(&lookup(&[("ATRIUM_ENCRYPTION_KEY", raw)]))
                .expect_err("chave inválida deve falhar");
            assert!(matches!(error, ConfigError::InvalidEncryptionKey));
            assert!(!error.to_string().contains(raw));
        }
        let missing = ServerConfig::new("d", "s")
            .encryption_key()
            .expect_err("chave ausente");
        assert!(matches!(missing, ConfigError::MissingEncryptionKey));
        let invalid_secret = parse_env(&lookup(&[
            ("ATRIUM_ENCRYPTION_KEY", SYNTHETIC_KEY_B64),
            ("AUTH_SESSION_SECRET", "YQ=="),
        ]))
        .expect_err("segredo curto");
        assert!(matches!(invalid_secret, ConfigError::InvalidSessionSecret));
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
