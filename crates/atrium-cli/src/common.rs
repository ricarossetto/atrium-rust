//! Utilitários compartilhados da CLI `atrium` (chaves, leitura segura de segredos,
//! trava de instância e formatação JSON/tempo). Nenhum segredo é aceito em
//! argumentos posicionais ou ecoado em stdout/stderr/logs.

use std::fs::{self, File};
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_security::{
    base64_decode, base64url_decode, constant_time_eq, EncryptionKey, SecretBytes, SecretString,
    SecurityError,
};
use atrium_server::encryption_key_from_env;
use atrium_storage::WorkspaceLock;

pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 8 * 1024;
pub(crate) const MAX_QR_INPUT_BYTES: u64 = 16 * 1024;

pub(crate) fn require_key(operation: &str) -> Result<EncryptionKey, ExitCode> {
    match encryption_key_from_env() {
        Ok(Some(key)) => Ok(key),
        Ok(None) => {
            eprintln!(
                "[falha] ATRIUM_ENCRYPTION_KEY ausente; defina uma chave de 32 bytes em \
                 base64/base64url/hexadecimal para {operation}."
            );
            Err(ExitCode::from(1))
        }
        Err(error) => {
            eprintln!("[falha] {error}");
            Err(ExitCode::from(1))
        }
    }
}

/// Lê a chave atual do ambiente (`ATRIUM_ENCRYPTION_KEY` ou `AUTH_ENCRYPTION_KEY`)
/// devolvendo os 32 bytes em [`SecretBytes`] (zeroizados no `Drop`) para permitir
/// comparação em tempo constante com a nova chave e reconstrução controlada de
/// [`EncryptionKey`] durante a rotação.
pub(crate) fn require_key_bytes_from_env(operation: &str) -> Result<SecretBytes, ExitCode> {
    let raw = match std::env::var("ATRIUM_ENCRYPTION_KEY")
        .ok()
        .map(|value| SecretString::new(value.trim().to_string()))
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("AUTH_ENCRYPTION_KEY")
                .ok()
                .map(|value| SecretString::new(value.trim().to_string()))
                .filter(|value| !value.is_empty())
        }) {
        Some(value) => value,
        None => {
            eprintln!(
                "[falha] ATRIUM_ENCRYPTION_KEY ausente; defina uma chave de 32 bytes em \
                 base64/base64url/hexadecimal para {operation}."
            );
            return Err(ExitCode::from(1));
        }
    };
    parse_encryption_key_bytes(raw.expose_secret()).map_err(|message| {
        eprintln!("[falha] {message}");
        ExitCode::from(1)
    })
}

/// Valida e decodifica uma chave AES-256 de 32 bytes em hex (64 chars), base64
/// padrão ou base64url, sem jamais ecoar o valor informado.
pub(crate) fn parse_encryption_key_bytes(raw: &str) -> Result<SecretBytes, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Chave de criptografia vazia; informe 32 bytes em hex, base64 ou base64url.");
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(32);
        let raw_bytes = trimmed.as_bytes();
        let mut idx = 0;
        while idx < raw_bytes.len() {
            let pair = std::str::from_utf8(&raw_bytes[idx..idx + 2])
                .map_err(|_| "Chave de criptografia hexadecimal inválida.")?;
            let byte = u8::from_str_radix(pair, 16)
                .map_err(|_| "Chave de criptografia hexadecimal inválida.")?;
            bytes.push(byte);
            idx += 2;
        }
        if bytes.len() == 32 {
            return Ok(SecretBytes::new(bytes));
        }
    }
    if let Ok(decoded) = base64_decode(trimmed) {
        if decoded.len() == 32 {
            return Ok(SecretBytes::new(decoded));
        }
    }
    if let Ok(decoded) = base64url_decode(trimmed) {
        if decoded.len() == 32 {
            return Ok(SecretBytes::new(decoded));
        }
    }
    Err("Chave de criptografia inválida; informe exatamente 32 bytes em hexadecimal (64 chars), base64 ou base64url.")
}

pub(crate) fn encryption_key_from_secret(bytes: &SecretBytes) -> Result<EncryptionKey, String> {
    EncryptionKey::from_slice(bytes.expose_secret())
        .map_err(|_| "Chave de criptografia inválida.".to_string())
}

pub(crate) fn secret_bytes_equal(left: &SecretBytes, right: &SecretBytes) -> bool {
    constant_time_eq(left.expose_secret(), right.expose_secret())
}

pub(crate) fn acquire_lock_creating(data_dir: &Path) -> Result<WorkspaceLock, ExitCode> {
    if let Err(error) = fs::create_dir_all(data_dir) {
        eprintln!("[falha] Não foi possível criar o diretório de dados: {error}");
        return Err(ExitCode::from(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700)) {
            eprintln!(
                "[falha] Não foi possível ajustar permissão 0700 no diretório de dados: {error}"
            );
            return Err(ExitCode::from(1));
        }
    }
    acquire_workspace_lock(data_dir)
}

pub(crate) fn acquire_lock_existing(data_dir: &Path) -> Result<WorkspaceLock, ExitCode> {
    if !data_dir.exists() {
        eprintln!(
            "[falha] Diretório de dados não encontrado: {}",
            data_dir.display()
        );
        return Err(ExitCode::from(1));
    }
    if !data_dir.is_dir() {
        eprintln!(
            "[falha] O caminho informado não é um diretório: {}",
            data_dir.display()
        );
        return Err(ExitCode::from(1));
    }
    acquire_workspace_lock(data_dir)
}

fn acquire_workspace_lock(data_dir: &Path) -> Result<WorkspaceLock, ExitCode> {
    match WorkspaceLock::acquire(data_dir) {
        Ok(lock) => Ok(lock),
        Err(SecurityError::InstanceLocked { holder_pid }) => {
            eprintln!("[ATRIUM_INSTANCE_LOCKED] pid={holder_pid}");
            eprintln!(
                "[falha] ATRIUM já está em execução neste diretório de dados (PID {holder_pid}). \
                 Encerrando para evitar perda de dados."
            );
            Err(ExitCode::from(1))
        }
        Err(error) => {
            eprintln!("[falha] Não foi possível adquirir a trava de instância: {error}");
            Err(ExitCode::from(1))
        }
    }
}

pub(crate) fn warn_if_loose_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            if (meta.permissions().mode() & 0o077) != 0 {
                eprintln!(
                    "[aviso] O arquivo '{}' permite acesso a grupo/outros; recomende chmod 600.",
                    path.display()
                );
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

pub(crate) fn read_secret_file_limited(
    path: &Path,
    field: &str,
    max_bytes: u64,
) -> Result<SecretString, String> {
    let file =
        File::open(path).map_err(|_| format!("Não foi possível acessar o arquivo de {field}."))?;
    let meta = file
        .metadata()
        .map_err(|_| format!("Não foi possível inspecionar o arquivo de {field}."))?;
    if !meta.is_file() {
        return Err(format!(
            "O caminho informado para {field} não é um arquivo."
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!("O arquivo de {field} excede o limite de tamanho."));
    }
    warn_if_loose_permissions(path);
    let mut content = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut content)
        .map_err(|_| format!("Não foi possível ler o arquivo de {field}."))?;
    if content.len() as u64 > max_bytes {
        return Err(format!("O arquivo de {field} excede o limite de tamanho."));
    }
    let trimmed = content.trim_end_matches(['\r', '\n']).to_string();
    Ok(SecretString::new(trimmed))
}

pub(crate) fn read_secret_env(var_name: &str, field: &str) -> Result<SecretString, String> {
    let trimmed = var_name.trim();
    if trimmed.is_empty() {
        return Err(format!("Nome de variável vazio para {field}."));
    }
    std::env::var(trimmed)
        .map(SecretString::new)
        .map_err(|_| format!("Variável de ambiente '{trimmed}' ausente para {field}."))
}

#[cfg(unix)]
struct EchoGuard {
    active: bool,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable_echo() -> Self {
        let status = Command::new("stty").arg("-echo").status();
        Self {
            active: status.is_ok_and(|exit| exit.success()),
        }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new("stty").arg("echo").status();
        }
    }
}

pub(crate) fn read_secret_stdin_limited(
    prompt: &str,
    max_bytes: u64,
) -> Result<SecretString, String> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let mut line = String::new();
    if is_tty {
        let mut stderr = io::stderr();
        let _ = write!(stderr, "{prompt}");
        let _ = stderr.flush();
        #[cfg(unix)]
        let _guard = EchoGuard::disable_echo();
        let read_result = stdin.read_line(&mut line);
        let _ = writeln!(stderr);
        read_result.map_err(|_| "Falha ao ler segredo da entrada padrão.".to_string())?;
        if line.len() as u64 > max_bytes {
            return Err("Conteúdo recebido pela entrada padrão excede o limite.".to_string());
        }
    } else {
        let mut limited = stdin.take(max_bytes.saturating_add(1));
        limited
            .read_to_string(&mut line)
            .map_err(|_| "Falha ao ler segredo da entrada padrão.".to_string())?;
        if line.len() as u64 > max_bytes {
            return Err("Conteúdo recebido pela entrada padrão excede o limite.".to_string());
        }
    }
    let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
    Ok(SecretString::new(trimmed))
}

pub(crate) fn resolve_optional_secret(
    file: Option<&Path>,
    env_var: Option<&str>,
    use_stdin: bool,
    prompt: &str,
    field: &str,
    stdin_used: &mut bool,
    max_bytes: u64,
) -> Result<Option<SecretString>, String> {
    if let Some(path) = file {
        return read_secret_file_limited(path, field, max_bytes).map(Some);
    }
    if let Some(var) = env_var {
        return read_secret_env(var, field).map(Some);
    }
    if use_stdin {
        if *stdin_used {
            return Err("Apenas um segredo pode ser lido via stdin por execução.".to_string());
        }
        *stdin_used = true;
        return read_secret_stdin_limited(prompt, max_bytes).map(Some);
    }
    Ok(None)
}

pub(crate) fn print_json(value: &serde_json::Value) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        println!("{text}");
    }
}

pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

pub(crate) fn now_unix_ms_u64() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

pub(crate) fn now_iso8601_ms() -> String {
    atrium_storage::format_iso8601_ms(now_unix_ms())
}
