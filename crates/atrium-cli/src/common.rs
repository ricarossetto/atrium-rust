//! Utilitários compartilhados da CLI `atrium` (chaves, leitura segura de segredos,
//! trava de instância, validação anti-symlink e formatação JSON/tempo). Nenhum
//! segredo é aceito em argumentos posicionais ou ecoado em stdout/stderr/logs.

use std::fs::{self, File};
use std::io::{self, IsTerminal, Read};
#[cfg(unix)]
use std::io::{BufRead, Write};
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_security::{
    base64_decode, base64url_decode, constant_time_eq, lexical_absolute_path, EncryptionKey,
    SecretBytes, SecretString, SecurityError,
};
use atrium_storage::atomic::check_dir_not_symlink_if_exists;
use atrium_storage::WorkspaceLock;

pub(crate) const MAX_SECRET_FILE_BYTES: u64 = 8 * 1024;
pub(crate) const MAX_QR_INPUT_BYTES: u64 = 16 * 1024;

pub(crate) fn require_key(operation: &str) -> Result<EncryptionKey, ExitCode> {
    let bytes = require_key_bytes_from_env(operation)?;
    encryption_key_from_secret(&bytes).map_err(|message| {
        eprintln!("[falha] {message}");
        ExitCode::from(1)
    })
}

/// Lê a chave atual do ambiente (`ATRIUM_ENCRYPTION_KEY` ou `AUTH_ENCRYPTION_KEY`)
/// alinhado ao comportamento de `atrium_server::encryption_key_from_env`: se
/// `ATRIUM_ENCRYPTION_KEY` estiver definida (mesmo vazia), não faz fallback para
/// `AUTH_ENCRYPTION_KEY`. Os bytes são devolvidos em [`SecretBytes`] (zeroizados
/// no `Drop`).
pub(crate) fn require_key_bytes_from_env(operation: &str) -> Result<SecretBytes, ExitCode> {
    let raw = ["ATRIUM_ENCRYPTION_KEY", "AUTH_ENCRYPTION_KEY"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .map(SecretString::new)
        .and_then(|value| {
            let trimmed = value.expose_secret().trim();
            (!trimmed.is_empty()).then(|| SecretString::new(trimmed.to_string()))
        });
    let Some(secret) = raw else {
        eprintln!(
            "[falha] ATRIUM_ENCRYPTION_KEY ausente; defina uma chave de 32 bytes em \
             base64/base64url/hexadecimal para {operation}."
        );
        return Err(ExitCode::from(1));
    };
    parse_encryption_key_bytes(secret.expose_secret()).map_err(|message| {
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

/// Recusa fail-closed quando `data_dir` existir como link simbólico ou objeto
/// não-diretório, impedindo bypass de `WorkspaceLock` por hash lexical e
/// redirecionamento de leituras/gravações.
pub(crate) fn reject_data_dir_symlink(data_dir: &Path) -> Result<(), ExitCode> {
    let normalized = lexical_absolute_path(data_dir);
    check_dir_not_symlink_if_exists(&normalized, "data_dir").map_err(|_| {
        eprintln!(
            "[falha] Diretório de dados inválido (link simbólico ou não-diretório recusado): {}",
            data_dir.display()
        );
        ExitCode::from(1)
    })
}

pub(crate) fn acquire_lock_creating(data_dir: &Path) -> Result<WorkspaceLock, ExitCode> {
    let normalized = lexical_absolute_path(data_dir);
    reject_data_dir_symlink(&normalized)?;
    if let Err(error) = fs::create_dir_all(&normalized) {
        eprintln!("[falha] Não foi possível criar o diretório de dados: {error}");
        return Err(ExitCode::from(1));
    }
    reject_data_dir_symlink(&normalized)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = fs::set_permissions(&normalized, fs::Permissions::from_mode(0o700)) {
            eprintln!(
                "[falha] Não foi possível ajustar permissão 0700 no diretório de dados: {error}"
            );
            return Err(ExitCode::from(1));
        }
    }
    acquire_workspace_lock(&normalized)
}

pub(crate) fn acquire_lock_existing(data_dir: &Path) -> Result<WorkspaceLock, ExitCode> {
    let normalized = lexical_absolute_path(data_dir);
    reject_data_dir_symlink(&normalized)?;
    match fs::symlink_metadata(&normalized) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            eprintln!(
                "[falha] Diretório de dados inválido (link simbólico ou não-diretório recusado): {}",
                data_dir.display()
            );
            return Err(ExitCode::from(1));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            eprintln!(
                "[falha] Diretório de dados não encontrado: {}",
                data_dir.display()
            );
            return Err(ExitCode::from(1));
        }
        Err(_) => {
            eprintln!(
                "[falha] Não foi possível inspecionar o diretório de dados: {}",
                data_dir.display()
            );
            return Err(ExitCode::from(1));
        }
    }
    acquire_workspace_lock(&normalized)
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

pub(crate) fn warn_if_loose_permissions_meta(path: &Path, meta: &fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o077) != 0 {
            eprintln!(
                "[aviso] O arquivo '{}' permite acesso a grupo/outros; recomende chmod 600.",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta);
}

fn bytes_to_trimmed_secret_string(mut raw: Vec<u8>, field: &str) -> Result<SecretString, String> {
    while raw
        .last()
        .is_some_and(|byte| matches!(*byte, b'\r' | b'\n'))
    {
        if let Some(last) = raw.last_mut() {
            *last = 0;
        }
        raw.pop();
    }
    match String::from_utf8(raw) {
        Ok(text) => Ok(SecretString::new(text)),
        Err(error) => {
            let _wipe = SecretBytes::new(error.into_bytes());
            Err(format!("Conteúdo de {field} não está em UTF-8 válido."))
        }
    }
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
    warn_if_loose_permissions_meta(path, &meta);
    let mut raw = Vec::new();
    if file
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        let _wipe = SecretBytes::new(raw);
        return Err(format!("Não foi possível ler o arquivo de {field}."));
    }
    if raw.len() as u64 > max_bytes {
        let _wipe = SecretBytes::new(raw);
        return Err(format!("O arquivo de {field} excede o limite de tamanho."));
    }
    bytes_to_trimmed_secret_string(raw, field)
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
    stty_bin: &'static str,
}

#[cfg(unix)]
impl EchoGuard {
    fn disable_echo() -> Self {
        let stty_bin = if Path::new("/bin/stty").is_file() {
            "/bin/stty"
        } else {
            "stty"
        };
        let status = Command::new(stty_bin).arg("-echo").status();
        Self {
            active: status.is_ok_and(|exit| exit.success()),
            stty_bin,
        }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = Command::new(self.stty_bin).arg("echo").status();
        }
    }
}

#[cfg(any(not(unix), test))]
fn tty_secret_fail_closed() -> Result<SecretString, String> {
    Err(
        "Leitura interativa de segredo em TTY no Windows não oculta eco com segurança; \
         use --*-file, --*-env ou redirecione via stdin (pipe)."
            .to_string(),
    )
}

#[cfg(unix)]
fn read_secret_tty_line_limited<R: BufRead + ?Sized>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<SecretString, String> {
    let mut raw = Vec::new();
    let mut limited = reader.take(max_bytes.saturating_add(1));
    let read_result = limited.read_until(b'\n', &mut raw);
    if read_result.is_err() {
        let _wipe = SecretBytes::new(raw);
        return Err("Falha ao ler segredo da entrada padrão.".to_string());
    }
    if raw.len() as u64 > max_bytes {
        let _wipe = SecretBytes::new(raw);
        return Err("Conteúdo recebido pela entrada padrão excede o limite.".to_string());
    }
    bytes_to_trimmed_secret_string(raw, "entrada padrão")
}

pub(crate) fn read_secret_stdin_limited(
    prompt: &str,
    max_bytes: u64,
) -> Result<SecretString, String> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    if is_tty {
        #[cfg(not(unix))]
        {
            let _ = (prompt, max_bytes);
            return tty_secret_fail_closed();
        }
        #[cfg(unix)]
        {
            let mut stderr = io::stderr();
            let _ = write!(stderr, "{prompt}");
            let _ = stderr.flush();
            let _guard = EchoGuard::disable_echo();
            let mut stdin_locked = stdin.lock();
            let result = read_secret_tty_line_limited(&mut stdin_locked, max_bytes);
            let _ = writeln!(stderr);
            result
        }
    } else {
        let mut raw = Vec::new();
        let mut limited = stdin.take(max_bytes.saturating_add(1));
        if limited.read_to_end(&mut raw).is_err() {
            let _wipe = SecretBytes::new(raw);
            return Err("Falha ao ler segredo da entrada padrão.".to_string());
        }
        if raw.len() as u64 > max_bytes {
            let _wipe = SecretBytes::new(raw);
            return Err("Conteúdo recebido pela entrada padrão excede o limite.".to_string());
        }
        bytes_to_trimmed_secret_string(raw, "entrada padrão")
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::io::Cursor;

    #[test]
    fn i3_tty_falha_fechada_instrui_alternativas() {
        let message =
            tty_secret_fail_closed().expect_err("TTY sem ocultação de eco deve falhar fechada");
        assert!(message.contains("--*-file"));
        assert!(message.contains("--*-env"));
        assert!(message.contains("pipe"));
        assert!(message.contains("TTY"));
    }

    #[cfg(unix)]
    #[test]
    fn i3_leitura_tty_limita_bytes_antes_de_alocar() {
        let max = 16u64;
        let mut exact = Cursor::new(vec![b'a'; max as usize]);
        let text = read_secret_tty_line_limited(&mut exact, max).expect("no limite");
        assert_eq!(text.expose_secret(), "aaaaaaaaaaaaaaaa");

        let mut over = Cursor::new(vec![b'b'; max as usize + 1]);
        assert!(read_secret_tty_line_limited(&mut over, max).is_err());

        let mut over_with_newline = Cursor::new(b"12345678901234567\n".to_vec());
        assert!(read_secret_tty_line_limited(&mut over_with_newline, max).is_err());
    }
}
