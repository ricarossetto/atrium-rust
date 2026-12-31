//! Bootstrap seguro de diretórios isolados, chaves locais, `ATRIUM_BOOT_TOKEN`
//! e resolução de `ATRIUM_STATIC_DIR` para a casca desktop, sem dependência do
//! Tauri nem código inseguro.
//!
//! Este módulo garante que o `atrium-rust` não compartilhe caminhos de dados nem
//! configuração com o Atrium-Senda, persiste `ATRIUM_ENCRYPTION_KEY` e
//! `ATRIUM_SESSION_SECRET` em `runtime.env` (`0700`/`0600` no Unix, escrita
//! atômica temporário + `sync_all` + `rename`), gera `ATRIUM_BOOT_TOKEN`
//! efêmero via CSPRNG do sistema operacional (nunca gravado em disco) e impede
//! vazamento de segredos em `Debug`, mensagens de erro ou logs.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Nome próprio da pasta de dados/configuração do `atrium-rust`, separado do
/// `ATRIUM`/`atrium` usado pelo Atrium-Senda (inclusive em sistemas de arquivos
/// insensíveis a maiúsculas/minúsculas).
pub const APP_DIR_NAME: &str = "atrium-rust";

/// Nome do arquivo de chaves locais dentro do diretório de dados isolado.
pub const RUNTIME_ENV_FILE_NAME: &str = "runtime.env";

/// Tamanho exato exigido pelo `atrium-server` para `ATRIUM_ENCRYPTION_KEY`.
pub const ENCRYPTION_KEY_BYTES: usize = 32;

/// Tamanho mínimo aceito pelo `atrium-server` para `ATRIUM_SESSION_SECRET`.
pub const SESSION_SECRET_MIN_BYTES: usize = 32;

/// Tamanho gerado para `ATRIUM_SESSION_SECRET` (alinhado ao servidor).
pub const SESSION_SECRET_GENERATED_BYTES: usize = 48;

/// Entropia do `ATRIUM_BOOT_TOKEN` efêmero por abertura.
pub const BOOT_TOKEN_BYTES: usize = 32;

/// Limite defensivo para leitura de `runtime.env` (64 KiB).
const MAX_RUNTIME_ENV_BYTES: u64 = 64 * 1024;

/// Atrasos entre tentativas de `rename` (padrão de `atrium-storage::atomic`).
const RENAME_RETRY_DELAYS_MS: [u64; 5] = [25, 50, 100, 200, 400];

/// Texto sensível com `Debug` redigido e sem `Display`/`PartialEq` para evitar
/// impressão acidental ou comparação direta fora de tempo constante.
#[derive(Clone)]
pub struct SecretString(String);

impl SecretString {
    fn new(value: String) -> Self {
        Self(value)
    }

    /// Acesso explícito ao valor bruto (usar apenas ao configurar o processo
    /// filho, validar `/api/health` ou alimentar o redator de logs).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretString(***)")
    }
}

/// Origem efetiva de uma chave/segredo usada na inicialização do servidor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSource {
    /// Override explícito recebido do ambiente do processo pai.
    ParentEnv,
    /// Lido do arquivo restrito `runtime.env` já existente.
    RuntimeFile,
    /// Gerado via CSPRNG do SO e persistido atomicamente em `runtime.env`.
    GeneratedPersisted,
    /// Gerado via CSPRNG do SO apenas em memória para esta execução.
    GeneratedEphemeral,
}

impl SecretSource {
    /// Descrição curta e segura para registro em `server.log`.
    pub fn label(self) -> &'static str {
        match self {
            SecretSource::ParentEnv => "ambiente do processo pai",
            SecretSource::RuntimeFile => "runtime.env existente",
            SecretSource::GeneratedPersisted => "gerado e salvo em runtime.env",
            SecretSource::GeneratedEphemeral => "gerado em memória (efêmero)",
        }
    }
}

/// Erro de bootstrap seguro. Nenhuma variante armazena ou ecoa valores de
/// chave, segredo, `bootToken` ou linhas cruas de `runtime.env`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeEnvError {
    InvalidEnvEncryptionKey,
    InvalidEnvSessionSecret,
    MissingRuntimeEnvForExistingData {
        data_dir: PathBuf,
        runtime_env_path: PathBuf,
    },
    InvalidRuntimeEnv {
        path: PathBuf,
        reason: String,
    },
    InvalidStaticDir {
        path: PathBuf,
    },
    RandomSource(String),
    Io {
        action: &'static str,
        path: PathBuf,
        detail: String,
    },
}

impl fmt::Display for RuntimeEnvError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuntimeEnvError::InvalidEnvEncryptionKey => formatter.write_str(
                "ATRIUM_ENCRYPTION_KEY inválida no ambiente: informe exatamente 32 bytes em base64url, base64 ou hexadecimal (64 caracteres).",
            ),
            RuntimeEnvError::InvalidEnvSessionSecret => formatter.write_str(
                "ATRIUM_SESSION_SECRET inválido no ambiente: informe ao menos 32 bytes em base64url.",
            ),
            RuntimeEnvError::MissingRuntimeEnvForExistingData {
                data_dir,
                runtime_env_path,
            } => write!(
                formatter,
                "Já existem dados do ATRIUM em {} sem {}. Para evitar perder acesso ao estado cifrado, restaure esse arquivo ou defina ATRIUM_ENCRYPTION_KEY antes de iniciar.",
                data_dir.display(),
                runtime_env_path.display()
            ),
            RuntimeEnvError::InvalidRuntimeEnv { path, reason } => write!(
                formatter,
                "Arquivo de chaves inválido ({}): {reason}. Restaure o arquivo ou defina ATRIUM_ENCRYPTION_KEY explicitamente.",
                path.display()
            ),
            RuntimeEnvError::InvalidStaticDir { path } => write!(
                formatter,
                "ATRIUM_STATIC_DIR inválido ({}): diretório inexistente ou sem index.html.",
                path.display()
            ),
            RuntimeEnvError::RandomSource(detail) => {
                write!(formatter, "Falha ao obter entropia criptográfica do sistema: {detail}")
            }
            RuntimeEnvError::Io {
                action,
                path,
                detail,
            } => write!(
                formatter,
                "Falha ao {action} ({}): {detail}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RuntimeEnvError {}

/// Plataforma alvo para resolução pura e testável dos diretórios padrão.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsPlatform {
    Windows,
    Macos,
    Unix,
}

impl OsPlatform {
    pub fn current() -> Self {
        #[cfg(windows)]
        {
            OsPlatform::Windows
        }
        #[cfg(target_os = "macos")]
        {
            OsPlatform::Macos
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            OsPlatform::Unix
        }
    }
}

/// Caminhos isolados usados pela casca desktop do `atrium-rust`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopPaths {
    pub config_root: PathBuf,
    pub data_dir: PathBuf,
    pub logs_dir: PathBuf,
    pub server_record_path: PathBuf,
    pub runtime_env_path: PathBuf,
}

impl DesktopPaths {
    /// Resolve os caminhos reais a partir do ambiente atual.
    pub fn resolve() -> Self {
        let cwd = std::env::current_dir().ok();
        Self::resolve_with_lookup(
            OsPlatform::current(),
            &|key| std::env::var(key).ok(),
            cwd.as_deref(),
        )
    }

    /// Versão pura para testes de coexistência entre plataformas e overrides.
    pub fn resolve_with_lookup<F>(os: OsPlatform, lookup: &F, cwd: Option<&Path>) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let config_root = default_config_root(os, lookup);
        let data_dir = match value_first(lookup, &["ATRIUM_DATA_DIR"]) {
            Some(raw) => resolve_against_cwd(PathBuf::from(raw), cwd),
            None => config_root.join("data"),
        };
        let logs_dir = config_root.join("logs");
        let server_record_path = config_root.join("server.pid");
        let runtime_env_path = data_dir.join(RUNTIME_ENV_FILE_NAME);
        Self {
            config_root,
            data_dir,
            logs_dir,
            server_record_path,
            runtime_env_path,
        }
    }

    /// Caminho completo de `logs/server.log`.
    pub fn server_log_path(&self) -> PathBuf {
        self.logs_dir.join("server.log")
    }
}

fn default_config_root<F>(os: OsPlatform, lookup: &F) -> PathBuf
where
    F: Fn(&str) -> Option<String>,
{
    match os {
        OsPlatform::Windows => value_first(lookup, &["APPDATA"])
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(APP_DIR_NAME),
        OsPlatform::Macos => value_first(lookup, &["HOME"])
            .map(|home| {
                PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
            })
            .unwrap_or_else(std::env::temp_dir)
            .join(APP_DIR_NAME),
        OsPlatform::Unix => value_first(lookup, &["XDG_DATA_HOME"])
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .or_else(|| {
                value_first(lookup, &["HOME"])
                    .map(|home| PathBuf::from(home).join(".local").join("share"))
            })
            .unwrap_or_else(std::env::temp_dir)
            .join(APP_DIR_NAME),
    }
}

fn resolve_against_cwd(path: PathBuf, cwd: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        return path;
    }
    if let Some(cwd) = cwd {
        return cwd.join(path);
    }
    std::path::absolute(&path).unwrap_or(path)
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

/// Chaves de ambiente efetivas para iniciar o `atrium-server`.
/// O `Debug` derivado redige automaticamente `encryption_key` e
/// `session_secret`.
#[derive(Debug, Clone)]
pub struct RuntimeEnv {
    encryption_key: SecretString,
    session_secret: SecretString,
    pub encryption_key_source: SecretSource,
    pub session_secret_source: SecretSource,
    pub runtime_env_path: PathBuf,
    pub created_file: bool,
}

impl RuntimeEnv {
    /// Acesso à chave de criptografia validada (somente para repasse ao filho e
    /// redator de logs).
    pub fn encryption_key(&self) -> &SecretString {
        &self.encryption_key
    }

    /// Acesso ao segredo de sessão validado (somente para repasse ao filho e
    /// redator de logs).
    pub fn session_secret(&self) -> &SecretString {
        &self.session_secret
    }

    /// Monta as variáveis explícitas repassadas exclusivamente ao processo
    /// filho `atrium-server`.
    pub fn apply_to_command(
        &self,
        command: &mut Command,
        boot_token: &SecretString,
        host: &str,
        port: u16,
        data_dir: &Path,
        static_dir: Option<&Path>,
    ) {
        for legacy in LEGACY_ENV_VARS_TO_REMOVE {
            command.env_remove(legacy);
        }
        command
            .env("ATRIUM_HOST", host)
            .env("ATRIUM_PORT", port.to_string())
            .env("ATRIUM_DATA_DIR", data_dir)
            .env("ATRIUM_ENCRYPTION_KEY", self.encryption_key.expose())
            .env("ATRIUM_SESSION_SECRET", self.session_secret.expose())
            .env("ATRIUM_BOOT_TOKEN", boot_token.expose());
        match static_dir {
            Some(dir) => {
                command.env("ATRIUM_STATIC_DIR", dir);
            }
            None => {
                command.env_remove("ATRIUM_STATIC_DIR");
            }
        }
    }
}

/// Aliases legados removidos do ambiente do filho para evitar que valores
/// herdados do shell pai sobrescrevam ou poluam a configuração resolvida.
pub const LEGACY_ENV_VARS_TO_REMOVE: &[&str] = &[
    "HOST",
    "PORT",
    "JURISFLOW_DATA_DIR",
    "KELLER_DATA_DIR",
    "AUTH_ENCRYPTION_KEY",
    "AUTH_SESSION_SECRET",
    "ATRIUM_UI_DIR",
];

/// Redator defensivo para impedir que valores sensíveis apareçam em
/// `server.log`, `output_tail` ou `startup-error.log`, mesmo se um binário
/// defeituoso ecoar uma variável de ambiente.
#[derive(Clone)]
pub struct SecretRedactor {
    secrets: Vec<String>,
}

impl SecretRedactor {
    pub fn new(values: &[&SecretString]) -> Self {
        let mut secrets: Vec<String> = values
            .iter()
            .map(|secret| secret.expose())
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
        secrets.dedup();
        Self { secrets }
    }

    /// Maior comprimento em bytes entre os segredos registrados (0 se vazio).
    pub fn max_secret_len(&self) -> usize {
        self.secrets.first().map_or(0, String::len)
    }

    pub fn redact(&self, text: &str) -> String {
        let mut output = text.to_owned();
        for secret in &self.secrets {
            if output.contains(secret.as_str()) {
                output = output.replace(secret.as_str(), "[redigido]");
            }
        }
        output
    }

    /// Redige qualquer segredo que comece antes de `max_bytes` usando o restante
    /// de `text` como janela de sobreposição (overlap), e nunca emite bytes
    /// originais a partir de `max_bytes`.
    pub fn redact_prefix(&self, text: &str, max_bytes: usize) -> String {
        let mut limit = max_bytes.min(text.len());
        while limit > 0 && !text.is_char_boundary(limit) {
            limit -= 1;
        }
        let mut output = String::with_capacity(limit);
        let mut cursor = 0usize;
        while cursor < limit {
            let next_match = self
                .secrets
                .iter()
                .filter_map(|secret| {
                    let rest = &text[cursor..];
                    let offset = rest.find(secret.as_str())?;
                    let start = cursor + offset;
                    if start < limit {
                        Some((start, secret.len()))
                    } else {
                        None
                    }
                })
                .min_by_key(|&(start, len)| (start, std::cmp::Reverse(len)));
            match next_match {
                Some((start, len)) => {
                    output.push_str(&text[cursor..start]);
                    output.push_str("[redigido]");
                    cursor = start + len;
                }
                None => {
                    output.push_str(&text[cursor..limit]);
                    break;
                }
            }
        }
        output
    }
}

impl fmt::Debug for SecretRedactor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretRedactor(***)")
    }
}

/// Carrega ou gera de forma atômica `runtime.env` em `data_dir`, respeitando
/// overrides explícitos válidos no ambiente do processo pai.
pub fn bootstrap_runtime_env(data_dir: &Path) -> Result<RuntimeEnv, RuntimeEnvError> {
    let mut rng = fill_csprng;
    bootstrap_runtime_env_with(data_dir, &|key| std::env::var(key).ok(), &mut rng)
}

/// Versão testável sem depender de variáveis globais ou entropia real fixa.
pub fn bootstrap_runtime_env_with<F, R>(
    data_dir: &Path,
    lookup: &F,
    fill_random: &mut R,
) -> Result<RuntimeEnv, RuntimeEnvError>
where
    F: Fn(&str) -> Option<String>,
    R: FnMut(&mut [u8]) -> Result<(), RuntimeEnvError>,
{
    let env_encryption_key =
        match value_first(lookup, &["ATRIUM_ENCRYPTION_KEY", "AUTH_ENCRYPTION_KEY"]) {
            Some(raw) => Some(
                validate_encryption_key(&raw)
                    .map_err(|()| RuntimeEnvError::InvalidEnvEncryptionKey)?,
            ),
            None => None,
        };
    let env_session_secret =
        match value_first(lookup, &["ATRIUM_SESSION_SECRET", "AUTH_SESSION_SECRET"]) {
            Some(raw) => Some(
                validate_session_secret(&raw)
                    .map_err(|()| RuntimeEnvError::InvalidEnvSessionSecret)?,
            ),
            None => None,
        };

    let runtime_env_path = data_dir.join(RUNTIME_ENV_FILE_NAME);
    match (env_encryption_key, env_session_secret) {
        (Some(encryption_key), Some(session_secret)) => Ok(RuntimeEnv {
            encryption_key,
            session_secret,
            encryption_key_source: SecretSource::ParentEnv,
            session_secret_source: SecretSource::ParentEnv,
            runtime_env_path,
            created_file: false,
        }),
        (Some(encryption_key), None) => {
            if path_entry_exists(&runtime_env_path) {
                let parsed = load_runtime_env_file(&runtime_env_path)?;
                Ok(RuntimeEnv {
                    encryption_key,
                    session_secret: parsed.session_secret,
                    encryption_key_source: SecretSource::ParentEnv,
                    session_secret_source: SecretSource::RuntimeFile,
                    runtime_env_path,
                    created_file: false,
                })
            } else {
                // Não persiste chave vinda do ambiente externo; gera apenas
                // segredo de sessão efêmero em memória.
                let session_secret =
                    generate_secret_base64url(SESSION_SECRET_GENERATED_BYTES, fill_random)?;
                Ok(RuntimeEnv {
                    encryption_key,
                    session_secret,
                    encryption_key_source: SecretSource::ParentEnv,
                    session_secret_source: SecretSource::GeneratedEphemeral,
                    runtime_env_path,
                    created_file: false,
                })
            }
        }
        (None, maybe_env_session) => {
            if path_entry_exists(&runtime_env_path) {
                let parsed = load_runtime_env_file(&runtime_env_path)?;
                let (session_secret, session_secret_source) = match maybe_env_session {
                    Some(secret) => (secret, SecretSource::ParentEnv),
                    None => (parsed.session_secret, SecretSource::RuntimeFile),
                };
                Ok(RuntimeEnv {
                    encryption_key: parsed.encryption_key,
                    session_secret,
                    encryption_key_source: SecretSource::RuntimeFile,
                    session_secret_source,
                    runtime_env_path,
                    created_file: false,
                })
            } else {
                if has_existing_workspace_data(data_dir) {
                    return Err(RuntimeEnvError::MissingRuntimeEnvForExistingData {
                        data_dir: data_dir.to_path_buf(),
                        runtime_env_path,
                    });
                }
                let generated_key = generate_secret_base64url(ENCRYPTION_KEY_BYTES, fill_random)?;
                let generated_session =
                    generate_secret_base64url(SESSION_SECRET_GENERATED_BYTES, fill_random)?;
                let suffix = random_hex_suffix(6, fill_random)?;
                let contents = format_runtime_env_content(&generated_key, &generated_session);
                match atomic_create_private_file(&runtime_env_path, contents.as_bytes(), &suffix) {
                    Ok(()) => {
                        let (session_secret, session_secret_source) = match maybe_env_session {
                            Some(secret) => (secret, SecretSource::ParentEnv),
                            None => (generated_session, SecretSource::GeneratedPersisted),
                        };
                        Ok(RuntimeEnv {
                            encryption_key: generated_key,
                            session_secret,
                            encryption_key_source: SecretSource::GeneratedPersisted,
                            session_secret_source,
                            runtime_env_path,
                            created_file: true,
                        })
                    }
                    // Se outro processo criou `runtime.env` entre a checagem e
                    // a gravação, preserva o arquivo existente e relê com todas
                    // as validações fail-closed em vez de sobrescrever chaves.
                    Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                        let parsed = load_runtime_env_file(&runtime_env_path)?;
                        let (session_secret, session_secret_source) = match maybe_env_session {
                            Some(secret) => (secret, SecretSource::ParentEnv),
                            None => (parsed.session_secret, SecretSource::RuntimeFile),
                        };
                        Ok(RuntimeEnv {
                            encryption_key: parsed.encryption_key,
                            session_secret,
                            encryption_key_source: SecretSource::RuntimeFile,
                            session_secret_source,
                            runtime_env_path,
                            created_file: false,
                        })
                    }
                    Err(error) => Err(RuntimeEnvError::Io {
                        action: "gravar arquivo de chaves",
                        path: runtime_env_path,
                        detail: error.to_string(),
                    }),
                }
            }
        }
    }
}

fn path_entry_exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

const EXISTING_WORKSPACE_DATA_ENTRIES: &[&str] = &[
    "app-state.json",
    "security.json",
    "runtime.json",
    "sessions.enc.json",
    "workspaces",
    "backups",
    "documents",
];

fn has_existing_workspace_data(data_dir: &Path) -> bool {
    EXISTING_WORKSPACE_DATA_ENTRIES
        .iter()
        .any(|name| path_entry_exists(&data_dir.join(name)))
}

struct ParsedRuntimeEnv {
    encryption_key: SecretString,
    session_secret: SecretString,
}

fn format_runtime_env_content(
    encryption_key: &SecretString,
    session_secret: &SecretString,
) -> String {
    format!(
        "# Chaves locais do atrium-rust (geradas automaticamente, permissao 0600).\n\
         # Nao compartilhe, nao versione e nao copie para o Atrium-Senda.\n\
         ATRIUM_ENCRYPTION_KEY={}\n\
         ATRIUM_SESSION_SECRET={}\n",
        encryption_key.expose(),
        session_secret.expose()
    )
}

fn load_runtime_env_file(path: &Path) -> Result<ParsedRuntimeEnv, RuntimeEnvError> {
    let meta = fs::symlink_metadata(path).map_err(|error| RuntimeEnvError::Io {
        action: "inspecionar arquivo de chaves",
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "link simbólico não é aceito para chaves locais".to_string(),
        });
    }
    if !meta.file_type().is_file() {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "o caminho não é um arquivo regular".to_string(),
        });
    }
    if meta.len() > MAX_RUNTIME_ENV_BYTES {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "arquivo excede o tamanho máximo esperado".to_string(),
        });
    }
    let file = File::open(path).map_err(|error| RuntimeEnvError::Io {
        action: "abrir arquivo de chaves",
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    let opened_meta = file.metadata().map_err(|error| RuntimeEnvError::Io {
        action: "ler metadados do arquivo de chaves",
        path: path.to_path_buf(),
        detail: error.to_string(),
    })?;
    if !opened_meta.file_type().is_file() {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "o destino aberto não é um arquivo regular".to_string(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.dev() != opened_meta.dev() || meta.ino() != opened_meta.ino() {
            return Err(RuntimeEnvError::InvalidRuntimeEnv {
                path: path.to_path_buf(),
                reason: "o arquivo foi alterado durante a abertura".to_string(),
            });
        }
        if (opened_meta.permissions().mode() & 0o077) != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|error| RuntimeEnvError::Io {
                    action: "restringir permissão do arquivo de chaves para 0600",
                    path: path.to_path_buf(),
                    detail: error.to_string(),
                })?;
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_RUNTIME_ENV_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| RuntimeEnvError::Io {
            action: "ler arquivo de chaves",
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;
    if bytes.len() as u64 > MAX_RUNTIME_ENV_BYTES {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "arquivo excede o tamanho máximo esperado".to_string(),
        });
    }
    let text = String::from_utf8(bytes).map_err(|_| RuntimeEnvError::InvalidRuntimeEnv {
        path: path.to_path_buf(),
        reason: "conteúdo não é UTF-8 válido".to_string(),
    })?;
    parse_runtime_env_content(&text, path)
}

fn parse_runtime_env_content(
    content: &str,
    path: &Path,
) -> Result<ParsedRuntimeEnv, RuntimeEnvError> {
    if content.contains('\0') {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "conteúdo contém caractere nulo".to_string(),
        });
    }
    let mut encryption_key: Option<SecretString> = None;
    let mut session_secret: Option<SecretString> = None;
    for (index, raw_line) in content.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            return Err(RuntimeEnvError::InvalidRuntimeEnv {
                path: path.to_path_buf(),
                reason: format!("linha {line_no} malformada (esperado CHAVE=VALOR)"),
            });
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        match key {
            "ATRIUM_ENCRYPTION_KEY" => {
                if encryption_key.is_some() {
                    return Err(RuntimeEnvError::InvalidRuntimeEnv {
                        path: path.to_path_buf(),
                        reason: format!("ATRIUM_ENCRYPTION_KEY duplicada na linha {line_no}"),
                    });
                }
                let parsed = validate_encryption_key(value).map_err(|()| {
                    RuntimeEnvError::InvalidRuntimeEnv {
                        path: path.to_path_buf(),
                        reason: "ATRIUM_ENCRYPTION_KEY inválida ou curta (esperado exatamente 32 bytes em base64url, base64 ou hex)".to_string(),
                    }
                })?;
                encryption_key = Some(parsed);
            }
            "ATRIUM_SESSION_SECRET" => {
                if session_secret.is_some() {
                    return Err(RuntimeEnvError::InvalidRuntimeEnv {
                        path: path.to_path_buf(),
                        reason: format!("ATRIUM_SESSION_SECRET duplicado na linha {line_no}"),
                    });
                }
                let parsed = validate_session_secret(value).map_err(|()| {
                    RuntimeEnvError::InvalidRuntimeEnv {
                        path: path.to_path_buf(),
                        reason: "ATRIUM_SESSION_SECRET inválido ou curto (esperado ao menos 32 bytes em base64url)".to_string(),
                    }
                })?;
                session_secret = Some(parsed);
            }
            "ATRIUM_BOOT_TOKEN" => {
                return Err(RuntimeEnvError::InvalidRuntimeEnv {
                    path: path.to_path_buf(),
                    reason: format!(
                        "ATRIUM_BOOT_TOKEN não pode ser persistido em arquivo (linha {line_no})"
                    ),
                });
            }
            _ => {
                return Err(RuntimeEnvError::InvalidRuntimeEnv {
                    path: path.to_path_buf(),
                    reason: format!("entrada não permitida na linha {line_no}"),
                });
            }
        }
    }
    let Some(encryption_key) = encryption_key else {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "ATRIUM_ENCRYPTION_KEY ausente".to_string(),
        });
    };
    let Some(session_secret) = session_secret else {
        return Err(RuntimeEnvError::InvalidRuntimeEnv {
            path: path.to_path_buf(),
            reason: "ATRIUM_SESSION_SECRET ausente".to_string(),
        });
    };
    Ok(ParsedRuntimeEnv {
        encryption_key,
        session_secret,
    })
}

/// Resolve o diretório de estáticos da UI WASM para repassar em
/// `ATRIUM_STATIC_DIR`.
///
/// Ordem de busca:
/// 1. `ATRIUM_STATIC_DIR` explícito (falha fechado se inexistente/sem `index.html`);
/// 2. `<resource_dir>/ui-dist`;
/// 3. `desktop/ui-dist` (em dev via `manifest_dir/../ui-dist`, ou irmão do exe);
/// 4. `../../crates/atrium-ui/dist` (somente em builds debug/dev).
pub fn resolve_static_dir(
    explicit_env: Option<&str>,
    resource_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    manifest_dir: Option<&Path>,
    is_debug: bool,
    cwd: Option<&Path>,
) -> Result<Option<PathBuf>, RuntimeEnvError> {
    if let Some(raw) = explicit_env
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let candidate = absolute_or_original(resolve_against_cwd(PathBuf::from(raw), cwd));
        if is_usable_static_dir(&candidate) {
            return Ok(Some(candidate));
        }
        return Err(RuntimeEnvError::InvalidStaticDir { path: candidate });
    }
    if let Some(res) = resource_dir {
        let candidate = res.join("ui-dist");
        if is_usable_static_dir(&candidate) {
            return Ok(Some(absolute_or_original(candidate)));
        }
    }
    if is_debug {
        if let Some(manifest) = manifest_dir {
            let candidate = manifest.join("..").join("ui-dist");
            if is_usable_static_dir(&candidate) {
                return Ok(Some(absolute_or_original(candidate)));
            }
        }
    }
    if let Some(exe) = exe_dir {
        let candidate = exe.join("ui-dist");
        if is_usable_static_dir(&candidate) {
            return Ok(Some(absolute_or_original(candidate)));
        }
    }
    if is_debug {
        if let Some(manifest) = manifest_dir {
            let candidate = manifest
                .join("..")
                .join("..")
                .join("crates")
                .join("atrium-ui")
                .join("dist");
            if is_usable_static_dir(&candidate) {
                return Ok(Some(absolute_or_original(candidate)));
            }
        }
    }
    Ok(None)
}

fn is_usable_static_dir(dir: &Path) -> bool {
    dir.is_dir() && dir.join("index.html").is_file()
}

fn absolute_or_original(path: PathBuf) -> PathBuf {
    use std::path::Component;
    let abs = std::path::absolute(&path).unwrap_or(path);
    let mut clean = PathBuf::new();
    for component in abs.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(clean.components().next_back(), Some(Component::Normal(_))) {
                    clean.pop();
                } else {
                    clean.push(component.as_os_str());
                }
            }
            other => clean.push(other.as_os_str()),
        }
    }
    clean
}

/// Cria diretório com permissão restrita ao usuário (`0700` no Unix).
pub fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(path)
    }
}

fn temp_file_path(parent: &Path, target: &Path, unique_suffix: &str) -> PathBuf {
    let file_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "runtime.env".to_string());
    parent.join(format!(
        ".{file_name}.tmp-{}-{unique_suffix}",
        std::process::id()
    ))
}

fn write_private_new_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let result = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(contents)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(error) = result {
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(())
}

fn sync_parent_dir(parent: &Path) {
    #[cfg(unix)]
    {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = parent;
}

/// Cria arquivo privado (`0600` no Unix) de forma atômica e exclusiva:
/// falha com `ErrorKind::AlreadyExists` sem sobrescrever caso o destino já
/// exista (inclusive em corrida concorrente ou se for link simbólico).
pub fn atomic_create_private_file(
    target: &Path,
    contents: &[u8],
    unique_suffix: &str,
) -> std::io::Result<()> {
    let Some(parent) = target.parent() else {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "caminho de destino sem diretório pai",
        ));
    };
    ensure_private_dir(parent)?;
    let tmp = temp_file_path(parent, target, unique_suffix);
    write_private_new_file(&tmp, contents)?;
    match fs::hard_link(&tmp, target) {
        Ok(()) => {
            let _ = fs::remove_file(&tmp);
            sync_parent_dir(parent);
            Ok(())
        }
        // Fallback para sistemas de arquivos sem suporte a hard link: `create_new`
        // (O_CREAT | O_EXCL) continua impedindo sobrescrita em corrida.
        Err(error) if error.kind() == ErrorKind::Unsupported => {
            let _ = fs::remove_file(&tmp);
            write_private_new_file(target, contents)?;
            sync_parent_dir(parent);
            Ok(())
        }
        Err(error) => {
            let _ = fs::remove_file(&tmp);
            Err(error)
        }
    }
}

/// Grava arquivo privado (`0600` no Unix) de forma atômica:
/// temporário exclusivo no mesmo diretório + `write_all` + `sync_all` +
/// `rename` (com tentativas curtas no Windows) + `fsync` do diretório pai.
pub fn atomic_write_private_file(
    target: &Path,
    contents: &[u8],
    unique_suffix: &str,
) -> std::io::Result<()> {
    let Some(parent) = target.parent() else {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "caminho de destino sem diretório pai",
        ));
    };
    ensure_private_dir(parent)?;
    let tmp = temp_file_path(parent, target, unique_suffix);
    write_private_new_file(&tmp, contents)?;
    let result = rename_with_retry(&tmp, target);
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return result;
    }
    sync_parent_dir(parent);
    Ok(())
}

/// Grava arquivo privado gerando sufixo aleatório do CSPRNG.
pub fn write_private_file_atomic(target: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut rng = fill_csprng;
    let suffix =
        random_hex_suffix(6, &mut rng).map_err(|error| std::io::Error::other(error.to_string()))?;
    atomic_write_private_file(target, contents, &suffix)
}

fn is_retryable_rename_error(error: &std::io::Error) -> bool {
    if error.kind() == ErrorKind::PermissionDenied || error.kind() == ErrorKind::Interrupted {
        return true;
    }
    #[cfg(windows)]
    {
        if error.kind() == ErrorKind::AlreadyExists {
            return true;
        }
    }
    matches!(error.raw_os_error(), Some(1 | 13 | 16))
}

fn rename_with_retry(source: &Path, target: &Path) -> std::io::Result<()> {
    let mut attempt = 0usize;
    loop {
        match fs::rename(source, target) {
            Ok(()) => return Ok(()),
            Err(error) => {
                if !is_retryable_rename_error(&error) || attempt >= RENAME_RETRY_DELAYS_MS.len() {
                    return Err(error);
                }
                let delay = RENAME_RETRY_DELAYS_MS.get(attempt).copied().unwrap_or(400);
                std::thread::sleep(Duration::from_millis(delay));
                attempt += 1;
            }
        }
    }
}

/// Gera `ATRIUM_BOOT_TOKEN` efêmero por inicialização usando CSPRNG do SO.
/// Nunca é persistido em disco.
pub fn generate_boot_token() -> Result<SecretString, RuntimeEnvError> {
    let mut rng = fill_csprng;
    generate_secret_base64url(BOOT_TOKEN_BYTES, &mut rng)
}

fn generate_secret_base64url<R>(
    byte_len: usize,
    fill_random: &mut R,
) -> Result<SecretString, RuntimeEnvError>
where
    R: FnMut(&mut [u8]) -> Result<(), RuntimeEnvError>,
{
    let mut bytes = vec![0u8; byte_len];
    fill_random(&mut bytes)?;
    Ok(SecretString::new(base64url_encode_no_pad(&bytes)))
}

fn random_hex_suffix<R>(byte_len: usize, fill_random: &mut R) -> Result<String, RuntimeEnvError>
where
    R: FnMut(&mut [u8]) -> Result<(), RuntimeEnvError>,
{
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut bytes = vec![0u8; byte_len];
    fill_random(&mut bytes)?;
    let mut out = String::with_capacity(byte_len * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Preenche `buffer` com bytes do CSPRNG nativo do sistema operacional.
pub fn fill_csprng(buffer: &mut [u8]) -> Result<(), RuntimeEnvError> {
    #[cfg(unix)]
    {
        let mut file = File::open("/dev/urandom")
            .map_err(|error| RuntimeEnvError::RandomSource(format!("/dev/urandom: {error}")))?;
        file.read_exact(buffer)
            .map_err(|error| RuntimeEnvError::RandomSource(format!("/dev/urandom: {error}")))?;
        Ok(())
    }
    #[cfg(windows)]
    {
        crate::process_guard::fill_os_random(buffer).map_err(RuntimeEnvError::RandomSource)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = buffer;
        Err(RuntimeEnvError::RandomSource(
            "plataforma sem fonte CSPRNG configurada".to_string(),
        ))
    }
}

/// Valida `ATRIUM_ENCRYPTION_KEY`: exatamente 32 bytes em hex (64 chars),
/// base64 padrão ou base64url (mesmo contrato de `atrium-server`).
pub fn validate_encryption_key(raw: &str) -> Result<SecretString, ()> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Ok(SecretString::new(trimmed.to_owned()));
    }
    if let Ok(bytes) = base64_decode_standard_flexible(trimmed) {
        if bytes.len() == ENCRYPTION_KEY_BYTES {
            return Ok(SecretString::new(trimmed.to_owned()));
        }
    }
    if let Ok(bytes) = base64url_decode_flexible(trimmed) {
        if bytes.len() == ENCRYPTION_KEY_BYTES {
            return Ok(SecretString::new(trimmed.to_owned()));
        }
    }
    Err(())
}

/// Valida `ATRIUM_SESSION_SECRET`: base64url com ao menos 32 bytes (mesmo
/// contrato de `atrium-security::EncryptionKey::parse_session_secret`).
pub fn validate_session_secret(raw: &str) -> Result<SecretString, ()> {
    let trimmed = raw.trim();
    let bytes = base64url_decode_flexible(trimmed)?;
    if bytes.len() < SESSION_SECRET_MIN_BYTES {
        return Err(());
    }
    Ok(SecretString::new(trimmed.to_owned()))
}

const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Codifica bytes em base64url sem padding (RFC 4648 §5).
pub fn base64url_encode_no_pad(bytes: &[u8]) -> String {
    let mut output = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let (chunks, remainder) = bytes.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        output.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        output.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        output.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        output.push(BASE64URL_ALPHABET[(n & 0x3f) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            output.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            output.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            output.push(BASE64URL_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            output.push(BASE64URL_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            output.push(BASE64URL_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        }
        [] | [_, _, _, ..] => {}
    }
    output
}

/// Decodifica base64url (com ou sem padding final), recusando caracteres fora
/// do alfabeto, padding malformado e bits residuais diferentes de zero.
pub fn base64url_decode_flexible(input: &str) -> Result<Vec<u8>, ()> {
    decode_base64_with(input, true)
}

fn base64_decode_standard_flexible(input: &str) -> Result<Vec<u8>, ()> {
    decode_base64_with(input, false)
}

fn decode_base64_sextet(byte: u8, url_safe: bool) -> Result<u8, ()> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'-' if url_safe => Ok(62),
        b'_' if url_safe => Ok(63),
        b'+' if !url_safe => Ok(62),
        b'/' if !url_safe => Ok(63),
        _ => Err(()),
    }
}

fn decode_base64_with(input: &str, url_safe: bool) -> Result<Vec<u8>, ()> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let unpadded = trimmed.trim_end_matches('=');
    let pad_count = trimmed.len() - unpadded.len();
    if pad_count > 2 || unpadded.contains('=') {
        return Err(());
    }
    if pad_count > 0 && !trimmed.len().is_multiple_of(4) {
        return Err(());
    }
    if unpadded.len() % 4 == 1 {
        return Err(());
    }
    let bytes = unpadded.as_bytes();
    let mut output = Vec::with_capacity((bytes.len() * 3) / 4);
    let (chunks, remainder) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let a = u32::from(decode_base64_sextet(chunk[0], url_safe)?);
        let b = u32::from(decode_base64_sextet(chunk[1], url_safe)?);
        let c = u32::from(decode_base64_sextet(chunk[2], url_safe)?);
        let d = u32::from(decode_base64_sextet(chunk[3], url_safe)?);
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        output.push(((n >> 16) & 0xff) as u8);
        output.push(((n >> 8) & 0xff) as u8);
        output.push((n & 0xff) as u8);
    }
    match remainder {
        [] => {}
        [x, y] => {
            let a = u32::from(decode_base64_sextet(*x, url_safe)?);
            let b = u32::from(decode_base64_sextet(*y, url_safe)?);
            if (b & 0x0f) != 0 {
                return Err(());
            }
            let n = (a << 18) | (b << 12);
            output.push(((n >> 16) & 0xff) as u8);
        }
        [x, y, z] => {
            let a = u32::from(decode_base64_sextet(*x, url_safe)?);
            let b = u32::from(decode_base64_sextet(*y, url_safe)?);
            let c = u32::from(decode_base64_sextet(*z, url_safe)?);
            if (c & 0x03) != 0 {
                return Err(());
            }
            let n = (a << 18) | (b << 12) | (c << 6);
            output.push(((n >> 16) & 0xff) as u8);
            output.push(((n >> 8) & 0xff) as u8);
        }
        _ => return Err(()),
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "atrium-desktop-runtime-env-test-{}-{}-{seq}",
                std::process::id(),
                label
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).expect("cria tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn lookup_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = pairs.iter().copied().collect();
        move |key| map.get(key).map(|value| (*value).to_owned())
    }

    fn deterministic_rng(seed: u8) -> impl FnMut(&mut [u8]) -> Result<(), RuntimeEnvError> {
        let mut state = seed;
        move |buf: &mut [u8]| {
            for byte in buf.iter_mut() {
                state = state.wrapping_mul(31).wrapping_add(17);
                *byte = state;
            }
            Ok(())
        }
    }

    const SYNTHETIC_KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const SYNTHETIC_KEY_URL: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
    const SYNTHETIC_KEY_HEX: &str =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn base64url_roundtrip_and_rejections() {
        for len in [0usize, 1, 2, 3, 4, 18, 32, 48] {
            let raw: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let encoded = base64url_encode_no_pad(&raw);
            assert!(!encoded.contains('='));
            assert!(!encoded.contains('+'));
            assert!(!encoded.contains('/'));
            assert_eq!(base64url_decode_flexible(&encoded), Ok(raw.clone()));
        }
        assert_eq!(
            base64url_decode_flexible("YXRyaXVt"),
            Ok(b"atrium".to_vec())
        );
        assert_eq!(base64url_decode_flexible("YXRyaXVt=="), Err(()));
        assert_eq!(base64url_decode_flexible("YQ=="), Ok(b"a".to_vec()));
        assert_eq!(base64url_decode_flexible("YQ"), Ok(b"a".to_vec()));
        let key_bytes = [0xabu8; 32];
        let key_unpadded = base64url_encode_no_pad(&key_bytes);
        let key_padded = format!("{key_unpadded}=");
        assert_eq!(key_unpadded.len(), 43);
        assert_eq!(key_padded.len(), 44);
        assert_eq!(
            base64url_decode_flexible(&key_padded),
            Ok(key_bytes.to_vec())
        );
        assert_eq!(base64url_decode_flexible("YR"), Err(()));
        assert_eq!(base64url_decode_flexible("abcde"), Err(()));
        assert_eq!(base64url_decode_flexible("ab+d"), Err(()));
        assert_eq!(base64url_decode_flexible("ab=d"), Err(()));
    }

    #[test]
    fn validates_encryption_key_and_session_secret_formats() {
        for raw in [SYNTHETIC_KEY_B64, SYNTHETIC_KEY_URL, SYNTHETIC_KEY_HEX] {
            assert!(validate_encryption_key(raw).is_ok());
        }
        for bad in ["", "curta", "YQ==", &"00".repeat(31), &"00".repeat(33)] {
            assert!(validate_encryption_key(bad).is_err());
        }
        let valid_session = base64url_encode_no_pad(&[9u8; 32]);
        assert!(validate_session_secret(&valid_session).is_ok());
        let short_session = base64url_encode_no_pad(&[9u8; 31]);
        assert!(validate_session_secret(&short_session).is_err());
        // Caracteres exclusivos de base64 padrão ('+' e '/') não valem em base64url.
        let std_only_session = "ab+cd/ef".repeat(8);
        assert!(validate_session_secret(&std_only_session).is_err());
        // 64 dígitos hex pertencem ao alfabeto base64url e decodificam 48 bytes (>= 32).
        assert!(validate_session_secret(SYNTHETIC_KEY_HEX).is_ok());
    }

    #[test]
    fn desktop_paths_are_isolated_from_senda_and_honor_override() {
        let win = DesktopPaths::resolve_with_lookup(
            OsPlatform::Windows,
            &lookup_map(&[("APPDATA", "/Users/dev/AppData/Roaming")]),
            None,
        );
        assert_eq!(
            win.config_root,
            PathBuf::from("/Users/dev/AppData/Roaming").join("atrium-rust")
        );
        assert_ne!(
            win.data_dir,
            PathBuf::from("/Users/dev/AppData/Roaming/ATRIUM/data")
        );
        assert_eq!(win.runtime_env_path, win.data_dir.join("runtime.env"));

        let mac = DesktopPaths::resolve_with_lookup(
            OsPlatform::Macos,
            &lookup_map(&[("HOME", "/Users/dev")]),
            None,
        );
        assert_eq!(
            mac.config_root,
            PathBuf::from("/Users/dev/Library/Application Support/atrium-rust")
        );

        let linux_xdg = DesktopPaths::resolve_with_lookup(
            OsPlatform::Unix,
            &lookup_map(&[("XDG_DATA_HOME", "/custom/xdg"), ("HOME", "/home/dev")]),
            None,
        );
        assert_eq!(
            linux_xdg.config_root,
            PathBuf::from("/custom/xdg/atrium-rust")
        );

        let linux_rel_xdg = DesktopPaths::resolve_with_lookup(
            OsPlatform::Unix,
            &lookup_map(&[("XDG_DATA_HOME", "relative/xdg"), ("HOME", "/home/dev")]),
            None,
        );
        assert_eq!(
            linux_rel_xdg.config_root,
            PathBuf::from("/home/dev/.local/share/atrium-rust")
        );
        assert!(!linux_rel_xdg
            .data_dir
            .to_string_lossy()
            .ends_with("/atrium/data"));

        let overridden = DesktopPaths::resolve_with_lookup(
            OsPlatform::Unix,
            &lookup_map(&[
                ("HOME", "/home/dev"),
                ("ATRIUM_DATA_DIR", "dados-relativos"),
            ]),
            Some(Path::new("/srv/instancia")),
        );
        assert_eq!(
            overridden.data_dir,
            PathBuf::from("/srv/instancia/dados-relativos")
        );
        assert_eq!(
            overridden.runtime_env_path,
            PathBuf::from("/srv/instancia/dados-relativos/runtime.env")
        );
    }

    #[test]
    fn generates_atomic_0600_runtime_env_and_reloads_idempotently() {
        let temp = TempDirGuard::new("atomic-create");
        let data_dir = temp.path().join("atrium-rust").join("data");
        let mut rng = deterministic_rng(5);
        let first = bootstrap_runtime_env_with(&data_dir, &lookup_map(&[]), &mut rng)
            .expect("primeira inicialização");
        assert!(first.created_file);
        assert_eq!(
            first.encryption_key_source,
            SecretSource::GeneratedPersisted
        );
        assert_eq!(
            first.session_secret_source,
            SecretSource::GeneratedPersisted
        );

        let key_bytes = base64url_decode_flexible(first.encryption_key().expose()).unwrap();
        assert_eq!(key_bytes.len(), 32);
        let session_bytes = base64url_decode_flexible(first.session_secret().expose()).unwrap();
        assert!(session_bytes.len() >= 32);
        assert_eq!(session_bytes.len(), SESSION_SECRET_GENERATED_BYTES);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&data_dir).unwrap().permissions().mode() & 0o777;
            let file_mode = fs::metadata(&first.runtime_env_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }

        // Nenhum arquivo temporário deve sobrar no diretório de dados.
        let entries: Vec<String> = fs::read_dir(&data_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![RUNTIME_ENV_FILE_NAME.to_string()]);

        // Releitura idempotente preserva exatamente as mesmas chaves.
        let mut rng2 = deterministic_rng(99);
        let second = bootstrap_runtime_env_with(&data_dir, &lookup_map(&[]), &mut rng2)
            .expect("segunda inicialização");
        assert!(!second.created_file);
        assert_eq!(second.encryption_key_source, SecretSource::RuntimeFile);
        assert_eq!(second.session_secret_source, SecretSource::RuntimeFile);
        assert_eq!(
            second.encryption_key().expose(),
            first.encryption_key().expose()
        );
        assert_eq!(
            second.session_secret().expose(),
            first.session_secret().expose()
        );
    }

    #[test]
    fn rejects_corrupt_short_duplicate_symlink_and_boot_token_in_file() {
        let temp = TempDirGuard::new("corrupt");
        let data_dir = temp.path();
        let path = data_dir.join(RUNTIME_ENV_FILE_NAME);
        let valid_session = base64url_encode_no_pad(&[7u8; 32]);
        let short_key = "curta-demais-123";
        let cases = vec![
            "linha_sem_igual\n".to_string(),
            format!("ATRIUM_ENCRYPTION_KEY={short_key}\nATRIUM_SESSION_SECRET={valid_session}\n"),
            format!("ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\n"),
            format!("ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_SESSION_SECRET=curto\n"),
            format!("ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_SESSION_SECRET={valid_session}\n"),
            format!("ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_SESSION_SECRET={valid_session}\nATRIUM_BOOT_TOKEN=nao-salvar\n"),
            format!("ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_SESSION_SECRET={valid_session}\nDESCONHECIDA=1\n"),
        ];
        for content in cases {
            fs::write(&path, &content).unwrap();
            let mut rng = deterministic_rng(1);
            let err = bootstrap_runtime_env_with(data_dir, &lookup_map(&[]), &mut rng)
                .expect_err("arquivo corrompido deve falhar fechado");
            let msg = err.to_string();
            assert!(!msg.contains(SYNTHETIC_KEY_URL));
            assert!(!msg.contains(&valid_session));
            assert!(!msg.contains(short_key));
            assert!(!msg.contains("nao-salvar"));
        }

        #[cfg(unix)]
        {
            let target = temp.path().join("alvo.env");
            fs::write(
                &target,
                format!("ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_SESSION_SECRET={valid_session}\n"),
            )
            .unwrap();
            let _ = fs::remove_file(&path);
            std::os::unix::fs::symlink(&target, &path).unwrap();
            let mut rng = deterministic_rng(2);
            let err = bootstrap_runtime_env_with(data_dir, &lookup_map(&[]), &mut rng)
                .expect_err("symlink deve ser rejeitado");
            assert!(err.to_string().contains("link simbólico"));
        }
    }

    #[test]
    fn refuses_to_generate_new_key_when_existing_workspace_data_present() {
        for (name, is_dir) in [
            ("app-state.json", false),
            ("security.json", false),
            ("runtime.json", false),
            ("sessions.enc.json", false),
            ("workspaces", true),
            ("backups", true),
            ("documents", true),
        ] {
            let temp = TempDirGuard::new(&format!("existing-data-{name}"));
            let entry = temp.path().join(name);
            if is_dir {
                fs::create_dir_all(&entry).unwrap();
            } else {
                fs::write(&entry, b"{}").unwrap();
            }
            let mut rng = deterministic_rng(3);
            let err = bootstrap_runtime_env_with(temp.path(), &lookup_map(&[]), &mut rng)
                .expect_err("não deve gerar chave nova sobre dados existentes sem runtime.env");
            assert!(
                matches!(
                    err,
                    RuntimeEnvError::MissingRuntimeEnvForExistingData { .. }
                ),
                "esperado MissingRuntimeEnvForExistingData para {name}, obteve {err:?}"
            );
            assert!(
                !temp.path().join(RUNTIME_ENV_FILE_NAME).exists(),
                "runtime.env não deveria ser criado quando {name} existe"
            );
        }
    }

    #[test]
    fn atomic_create_private_file_never_overwrites_existing_or_symlink() {
        let temp = TempDirGuard::new("atomic-create-excl");
        let target = temp.path().join(RUNTIME_ENV_FILE_NAME);
        atomic_create_private_file(&target, b"original", "sufixo1")
            .expect("primeira criação deve ter sucesso");
        assert_eq!(fs::read(&target).unwrap(), b"original");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let err = atomic_create_private_file(&target, b"sobrescrito", "sufixo2")
            .expect_err("não deve sobrescrever arquivo existente");
        assert_eq!(err.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"original");

        let entries: Vec<String> = fs::read_dir(temp.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec![RUNTIME_ENV_FILE_NAME.to_string()]);

        #[cfg(unix)]
        {
            let link_target = temp.path().join("alvo.txt");
            fs::write(&link_target, b"intacto").unwrap();
            let link_path = temp.path().join("link.env");
            std::os::unix::fs::symlink(&link_target, &link_path).unwrap();
            let err = atomic_create_private_file(&link_path, b"novo", "sufixo3")
                .expect_err("não deve seguir nem sobrescrever symlink");
            assert_eq!(err.kind(), ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&link_target).unwrap(), b"intacto");
            assert!(fs::symlink_metadata(&link_path)
                .unwrap()
                .file_type()
                .is_symlink());

            let dangling_target = temp.path().join("inexistente.txt");
            let dangling_link = temp.path().join("quebrado.env");
            std::os::unix::fs::symlink(&dangling_target, &dangling_link).unwrap();
            let err = atomic_create_private_file(&dangling_link, b"novo", "sufixo4")
                .expect_err("não deve gravar através de symlink quebrado");
            assert_eq!(err.kind(), ErrorKind::AlreadyExists);
            assert!(!dangling_target.exists());
        }
    }

    #[test]
    fn write_private_file_atomic_fails_with_running_child_and_keeps_target_absent() {
        let temp = TempDirGuard::new("write-fail-running-child");
        let blocker = temp.path().join("nao-e-diretorio");
        fs::write(&blocker, b"arquivo comum").unwrap();
        let target = blocker.join("server.pid");
        #[cfg(windows)]
        let mut child = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("inicia processo de teste");
        #[cfg(not(windows))]
        let mut child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("inicia processo de teste");
        assert!(
            child.try_wait().unwrap().is_none(),
            "processo de teste precisa estar em execução"
        );
        let error = write_private_file_atomic(&target, b"pid=42\n")
            .expect_err("destino sob arquivo comum deve falhar");
        assert!(
            matches!(
                error.kind(),
                ErrorKind::NotADirectory | ErrorKind::AlreadyExists
            ) || error.raw_os_error().is_some(),
            "erro inesperado: {error:?}"
        );
        assert!(!target.exists(), "registro não pode existir após falha");
        assert_eq!(fs::read(&blocker).unwrap(), b"arquivo comum");
        assert!(
            child.try_wait().unwrap().is_none(),
            "falha de escrita não encerra o filho por si só"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    #[test]
    fn redactor_prefix_handles_boundary_overlap_and_utf8() {
        let empty = SecretRedactor::new(&[]);
        assert_eq!(empty.max_secret_len(), 0);
        assert_eq!(empty.redact_prefix("abcdef", 4), "abcd");

        let secret_a = SecretString::new("SEGREDOLONGO_ABCDEFGHIJKL".to_string());
        let secret_b = SecretString::new("OUTRO_SEGREDO_1234567890".to_string());
        let redactor = SecretRedactor::new(&[&secret_a, &secret_b]);
        assert_eq!(redactor.max_secret_len(), secret_a.expose().len());

        // Segredo começando antes do limite e cruzando `max_bytes`.
        let crossed = format!("0123456789{}tail", secret_a.expose());
        let out = redactor.redact_prefix(&crossed, 16);
        assert_eq!(out, "0123456789[redigido]");
        assert!(!out.contains("SEGREDO"));

        // Segredo começando exatamente no limite: não emite nada de `>= max_bytes`.
        let at_limit = format!("0123456789{}", secret_a.expose());
        assert_eq!(redactor.redact_prefix(&at_limit, 10), "0123456789");

        // Substituição mais curta que o segredo não deve puxar um segundo segredo
        // parcial que começou em índice >= max_bytes.
        let shifted = format!("01234{}{}", secret_a.expose(), secret_b.expose());
        let shifted_out = redactor.redact_prefix(&shifted, 18);
        assert_eq!(shifted_out, "01234[redigido]");
        assert!(!shifted_out.contains("OUTRO"));

        // Fronteira UTF-8 multibyte não deve entrar em pânico.
        let utf8 = format!("ação{}fim", secret_a.expose());
        let utf8_out = redactor.redact_prefix(&utf8, 3);
        assert_eq!(utf8_out, "aç");
    }

    #[test]
    fn respects_parent_env_overrides_without_persisting_external_key() {
        let temp = TempDirGuard::new("env-override");
        let valid_session = base64url_encode_no_pad(&[4u8; 32]);
        let mut rng = deterministic_rng(7);
        let both = bootstrap_runtime_env_with(
            temp.path(),
            &lookup_map(&[
                ("ATRIUM_ENCRYPTION_KEY", SYNTHETIC_KEY_HEX),
                ("ATRIUM_SESSION_SECRET", &valid_session),
            ]),
            &mut rng,
        )
        .expect("override completo válido");
        assert!(!both.created_file);
        assert_eq!(both.encryption_key_source, SecretSource::ParentEnv);
        assert_eq!(both.session_secret_source, SecretSource::ParentEnv);
        assert!(!temp.path().join(RUNTIME_ENV_FILE_NAME).exists());

        let key_only = bootstrap_runtime_env_with(
            temp.path(),
            &lookup_map(&[("ATRIUM_ENCRYPTION_KEY", SYNTHETIC_KEY_B64)]),
            &mut rng,
        )
        .expect("override só da chave");
        assert!(!key_only.created_file);
        assert_eq!(key_only.encryption_key_source, SecretSource::ParentEnv);
        assert_eq!(
            key_only.session_secret_source,
            SecretSource::GeneratedEphemeral
        );
        assert!(!temp.path().join(RUNTIME_ENV_FILE_NAME).exists());

        let invalid_key = bootstrap_runtime_env_with(
            temp.path(),
            &lookup_map(&[("ATRIUM_ENCRYPTION_KEY", "segredo-invalido-xyz")]),
            &mut rng,
        )
        .expect_err("chave inválida deve falhar");
        assert!(!invalid_key.to_string().contains("segredo-invalido-xyz"));

        let invalid_session = bootstrap_runtime_env_with(
            temp.path(),
            &lookup_map(&[
                ("ATRIUM_ENCRYPTION_KEY", SYNTHETIC_KEY_B64),
                ("ATRIUM_SESSION_SECRET", "YQ=="),
            ]),
            &mut rng,
        )
        .expect_err("segredo curto deve falhar");
        assert!(!invalid_session.to_string().contains("YQ=="));
    }

    #[test]
    fn debug_and_redactor_never_leak_secrets() {
        let temp = TempDirGuard::new("redact");
        let mut rng = deterministic_rng(11);
        let env =
            bootstrap_runtime_env_with(temp.path(), &lookup_map(&[]), &mut rng).expect("bootstrap");
        let boot_token = generate_boot_token().expect("boot token CSPRNG");
        let boot_token_2 = generate_boot_token().expect("segundo boot token");
        assert_eq!(
            base64url_decode_flexible(boot_token.expose())
                .unwrap()
                .len(),
            32
        );
        assert_ne!(boot_token.expose(), boot_token_2.expose());

        let debug_env = format!("{env:?}");
        let debug_token = format!("{boot_token:?}");
        assert!(!debug_env.contains(env.encryption_key().expose()));
        assert!(!debug_env.contains(env.session_secret().expose()));
        assert!(!debug_token.contains(boot_token.expose()));
        assert!(debug_env.contains("SecretString(***)"));
        assert!(debug_token.contains("SecretString(***)"));

        let redactor =
            SecretRedactor::new(&[env.encryption_key(), env.session_secret(), &boot_token]);
        assert!(!format!("{redactor:?}").contains(boot_token.expose()));
        let leaky = format!(
            "key={} session={} token={}",
            env.encryption_key().expose(),
            env.session_secret().expose(),
            boot_token.expose()
        );
        let cleaned = redactor.redact(&leaky);
        assert!(!cleaned.contains(env.encryption_key().expose()));
        assert!(!cleaned.contains(env.session_secret().expose()));
        assert!(!cleaned.contains(boot_token.expose()));
        assert_eq!(
            cleaned,
            "key=[redigido] session=[redigido] token=[redigido]"
        );
    }

    #[test]
    fn resolves_static_dir_in_priority_order() {
        let temp = TempDirGuard::new("static-dir");
        let explicit = temp.path().join("explicit");
        let resource = temp.path().join("res");
        let resource_ui = resource.join("ui-dist");
        let manifest = temp.path().join("desktop").join("src-tauri");
        let desktop_ui = temp.path().join("desktop").join("ui-dist");
        let crate_dist = temp.path().join("crates").join("atrium-ui").join("dist");
        let exe_dir = temp.path().join("bin");
        let exe_ui = exe_dir.join("ui-dist");

        for dir in [&explicit, &resource_ui, &desktop_ui, &crate_dist, &exe_ui] {
            fs::create_dir_all(dir).unwrap();
            fs::write(dir.join("index.html"), "<html></html>").unwrap();
        }
        fs::create_dir_all(&manifest).unwrap();

        // 1. ATRIUM_STATIC_DIR explícito vence tudo.
        assert_eq!(
            resolve_static_dir(
                Some(&explicit.to_string_lossy()),
                Some(&resource),
                Some(&exe_dir),
                Some(&manifest),
                true,
                None,
            )
            .unwrap(),
            Some(explicit)
        );
        // 2. Explicit inválido falha fechado.
        let missing = temp.path().join("nao-existe");
        assert!(resolve_static_dir(
            Some(&missing.to_string_lossy()),
            Some(&resource),
            Some(&exe_dir),
            Some(&manifest),
            true,
            None,
        )
        .is_err());
        // 3. resource_dir/ui-dist.
        assert_eq!(
            resolve_static_dir(
                None,
                Some(&resource),
                Some(&exe_dir),
                Some(&manifest),
                true,
                None
            )
            .unwrap(),
            Some(std::path::absolute(&resource_ui).unwrap())
        );
        // 4. desktop/ui-dist em dev.
        fs::remove_dir_all(&resource_ui).unwrap();
        assert_eq!(
            resolve_static_dir(
                None,
                Some(&resource),
                Some(&exe_dir),
                Some(&manifest),
                true,
                None
            )
            .unwrap(),
            Some(std::path::absolute(&desktop_ui).unwrap())
        );
        // 5. crates/atrium-ui/dist em dev quando ui-dist não existe.
        fs::remove_dir_all(&desktop_ui).unwrap();
        fs::remove_dir_all(&exe_ui).unwrap();
        assert_eq!(
            resolve_static_dir(
                None,
                Some(&resource),
                Some(&exe_dir),
                Some(&manifest),
                true,
                None
            )
            .unwrap(),
            Some(std::path::absolute(&crate_dist).unwrap())
        );
        // 6. Em release, não consulta ../../crates/atrium-ui/dist.
        assert_eq!(
            resolve_static_dir(
                None,
                Some(&resource),
                Some(&exe_dir),
                Some(&manifest),
                false,
                None
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn apply_to_command_sets_only_child_env_and_strips_legacy_aliases() {
        let temp = TempDirGuard::new("child-env");
        let mut rng = deterministic_rng(21);
        let env =
            bootstrap_runtime_env_with(temp.path(), &lookup_map(&[]), &mut rng).expect("bootstrap");
        let boot_token = generate_boot_token().expect("boot token");
        let static_dir = temp.path().join("ui-dist");
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf '%s\\n' \"$ATRIUM_HOST\" \"$ATRIUM_PORT\" \"$ATRIUM_DATA_DIR\" \"$ATRIUM_STATIC_DIR\" \"$ATRIUM_ENCRYPTION_KEY\" \"$ATRIUM_SESSION_SECRET\" \"$ATRIUM_BOOT_TOKEN\" \"${HOST:-}\" \"${PORT:-}\" \"${AUTH_ENCRYPTION_KEY:-}\" \"${AUTH_SESSION_SECRET:-}\"",
        ]);
        command
            .env("HOST", "legado")
            .env("PORT", "9999")
            .env("AUTH_ENCRYPTION_KEY", "legado-chave")
            .env("AUTH_SESSION_SECRET", "legado-sessao");
        env.apply_to_command(
            &mut command,
            &boot_token,
            "127.0.0.1",
            45123,
            temp.path(),
            Some(&static_dir),
        );
        #[cfg(unix)]
        {
            let output = command.output().expect("executa sh");
            assert!(output.status.success());
            let stdout = String::from_utf8(output.stdout).expect("utf-8");
            let lines: Vec<&str> = stdout.lines().collect();
            assert_eq!(lines[0], "127.0.0.1");
            assert_eq!(lines[1], "45123");
            assert_eq!(lines[2], temp.path().to_string_lossy());
            assert_eq!(lines[3], static_dir.to_string_lossy());
            assert_eq!(lines[4], env.encryption_key().expose());
            assert_eq!(lines[5], env.session_secret().expose());
            assert_eq!(lines[6], boot_token.expose());
            assert_eq!(lines.get(7).copied().unwrap_or(""), "");
            assert_eq!(lines.get(8).copied().unwrap_or(""), "");
            assert_eq!(lines.get(9).copied().unwrap_or(""), "");
            assert_eq!(lines.get(10).copied().unwrap_or(""), "");
        }
        assert!(std::env::var_os("ATRIUM_ENCRYPTION_KEY").is_none());
        assert!(std::env::var_os("ATRIUM_BOOT_TOKEN").is_none());
    }

    #[test]
    fn tightens_loose_permissions_on_existing_runtime_env() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let temp = TempDirGuard::new("tighten");
            let path = temp.path().join(RUNTIME_ENV_FILE_NAME);
            let session = base64url_encode_no_pad(&[3u8; 32]);
            fs::write(
                &path,
                format!(
                    "ATRIUM_ENCRYPTION_KEY={SYNTHETIC_KEY_URL}\nATRIUM_SESSION_SECRET={session}\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            let mut rng = deterministic_rng(13);
            let loaded = bootstrap_runtime_env_with(temp.path(), &lookup_map(&[]), &mut rng)
                .expect("deve ajustar permissão para 0600");
            assert_eq!(loaded.encryption_key_source, SecretSource::RuntimeFile);
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
