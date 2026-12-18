//! Subcomandos `atrium judicial` (cofre de credenciais e diagnóstico somente
//! leitura dos coletores).
//!
//! Reutiliza diretamente [`atrium_server::JudicialVaultService`] e
//! [`atrium_server::run_collector_diagnose`], adquirindo [`WorkspaceLock`] em
//! toda mutação do cofre e exigindo `ATRIUM_ENCRYPTION_KEY`. Nenhum segredo é
//! aceito em argumentos da linha de comando nem impresso em stdout/stderr.

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;

use atrium_server::{
    default_data_dir, encryption_key_from_env, mask_oab, run_collector_diagnose, CollectorRuntime,
    DiagnoseRequest, EncryptionKey, JudicialVaultService, SystemClock, UpsertCredentialInput,
    VaultError, WorkspaceLock, DEFAULT_WORKSPACE_ID,
};
use clap::{Args, Subcommand};

const MAX_PFX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_SECRET_FILE_BYTES: u64 = 8 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum JudicialCommands {
    #[command(about = "Gerencia credenciais judiciais no cofre cifrado", subcommand)]
    Credentials(CredentialsCommands),
    #[command(about = "Executa diagnóstico estritamente somente leitura de um coletor")]
    Diagnose(Box<DiagnoseArgs>),
}

#[derive(Debug, Subcommand)]
pub(crate) enum CredentialsCommands {
    #[command(about = "Lista somente metadados redigidos das credenciais")]
    List(CredentialsListArgs),
    #[command(about = "Cadastra ou atualiza credencial judicial (sem ecoar segredos)")]
    Add(Box<CredentialsAddArgs>),
    #[command(about = "Remove/revoga uma credencial judicial do cofre")]
    Remove(CredentialsRemoveArgs),
    #[command(about = "Verifica um código TOTP contra o cofre com anti-replay")]
    VerifyTotp(CredentialsVerifyTotpArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CredentialsListArgs {
    #[arg(long, value_name = "DIR", help = "Diretório de dados do ATRIUM")]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(long, help = "Emite a saída em JSON (apenas metadados redigidos)")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialsAddArgs {
    #[arg(long, value_name = "DIR", help = "Diretório de dados do ATRIUM")]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(
        long,
        value_name = "ID",
        help = "Identificador (opcional; gera um novo se omitido)"
    )]
    id: Option<String>,
    #[arg(
        long,
        value_name = "PORTAL",
        help = "Portal judicial: tjrs, eproc, pje ou domicilio"
    )]
    portal: String,
    #[arg(long, value_name = "ROTULO", help = "Rótulo humano da credencial")]
    label: String,
    #[arg(
        long,
        value_name = "OAB",
        help = "Número da OAB (usado junto com --uf)"
    )]
    oab: Option<String>,
    #[arg(long, value_name = "UF", help = "UF da OAB (ex.: RS)")]
    uf: Option<String>,
    #[arg(long, value_name = "NOME", help = "Nome do titular (opcional)")]
    holder: Option<String>,
    #[arg(
        long,
        value_name = "ARQUIVO",
        help = "Caminho do certificado A1 (.pfx/.p12)"
    )]
    pfx_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["password_env", "password_stdin"],
        help = "Lê a senha do certificado A1 a partir de arquivo"
    )]
    password_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["password_file", "password_stdin"],
        help = "Lê a senha do certificado A1 de uma variável de ambiente"
    )]
    password_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["password_file", "password_env"],
        help = "Lê a senha do certificado A1 da entrada padrão (stdin)"
    )]
    password_stdin: bool,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["totp_secret_env", "totp_secret_stdin"],
        help = "Lê o segredo TOTP (base32) a partir de arquivo"
    )]
    totp_secret_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["totp_secret_file", "totp_secret_stdin"],
        help = "Lê o segredo TOTP (base32) de uma variável de ambiente"
    )]
    totp_secret_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["totp_secret_file", "totp_secret_env"],
        help = "Lê o segredo TOTP (base32) da entrada padrão (stdin)"
    )]
    totp_secret_stdin: bool,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["totp_uri_env", "totp_uri_stdin"],
        help = "Lê a URI otpauth://totp/... a partir de arquivo"
    )]
    totp_uri_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["totp_uri_file", "totp_uri_stdin"],
        help = "Lê a URI otpauth://totp/... de uma variável de ambiente"
    )]
    totp_uri_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["totp_uri_file", "totp_uri_env"],
        help = "Lê a URI otpauth://totp/... da entrada padrão (stdin)"
    )]
    totp_uri_stdin: bool,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["qr_payload_env", "qr_payload_stdin"],
        help = "Lê o payload de QR (otpauth:// ou base32) a partir de arquivo"
    )]
    qr_payload_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["qr_payload_file", "qr_payload_stdin"],
        help = "Lê o payload de QR de uma variável de ambiente"
    )]
    qr_payload_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["qr_payload_file", "qr_payload_env"],
        help = "Lê o payload de QR da entrada padrão (stdin)"
    )]
    qr_payload_stdin: bool,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["totp_code_env", "totp_code_stdin"],
        help = "Lê um código TOTP inicial para validação a partir de arquivo"
    )]
    totp_code_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["totp_code_file", "totp_code_stdin"],
        help = "Lê um código TOTP inicial de uma variável de ambiente"
    )]
    totp_code_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["totp_code_file", "totp_code_env"],
        help = "Lê um código TOTP inicial da entrada padrão (stdin)"
    )]
    totp_code_stdin: bool,
    #[arg(long, help = "Emite a saída em JSON (apenas metadados redigidos)")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialsRemoveArgs {
    #[arg(long, value_name = "DIR", help = "Diretório de dados do ATRIUM")]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(
        long,
        value_name = "ID",
        help = "Identificador da credencial a remover"
    )]
    id: String,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CredentialsVerifyTotpArgs {
    #[arg(long, value_name = "DIR", help = "Diretório de dados do ATRIUM")]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(long, value_name = "ID", help = "Identificador da credencial")]
    id: String,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["code_env", "code_stdin"],
        help = "Lê o código TOTP a partir de arquivo"
    )]
    code_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["code_file", "code_stdin"],
        help = "Lê o código TOTP de uma variável de ambiente"
    )]
    code_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["code_file", "code_env"],
        help = "Lê o código TOTP da entrada padrão (stdin)"
    )]
    code_stdin: bool,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DiagnoseArgs {
    #[arg(long, value_name = "DIR", help = "Diretório de dados do ATRIUM")]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "WORKSPACE",
        default_value = DEFAULT_WORKSPACE_ID,
        help = "Identificador do workspace"
    )]
    workspace: String,
    #[arg(
        long,
        value_name = "PORTAL",
        help = "Portal: tjrs, eproc, pje, djen, datajud ou domicilio"
    )]
    portal: String,
    #[arg(
        long,
        value_name = "PORTAL_ID",
        help = "Identificador específico de portal eproc/PJe (ex.: tjrs-eproc-1g, pje-trt4-1g)"
    )]
    portal_id: Option<String>,
    #[arg(
        long,
        value_name = "ID",
        help = "Credencial do cofre a carregar somente em memória"
    )]
    credential_id: Option<String>,
    #[arg(long, value_name = "OAB", help = "Número da OAB (opcional)")]
    oab: Option<String>,
    #[arg(long, value_name = "UF", help = "UF da OAB (opcional)")]
    uf: Option<String>,
    #[arg(long, value_name = "CNJ", help = "Número CNJ do processo (opcional)")]
    cnj: Option<String>,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["access_key_env", "access_key_stdin"],
        help = "Lê a chave pública de acesso do processo (eproc) a partir de arquivo"
    )]
    access_key_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["access_key_file", "access_key_stdin"],
        help = "Lê a chave pública de acesso (eproc) de variável de ambiente"
    )]
    access_key_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["access_key_file", "access_key_env"],
        help = "Lê a chave pública de acesso (eproc) da entrada padrão (stdin)"
    )]
    access_key_stdin: bool,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["totp_code_env", "totp_code_stdin"],
        help = "Lê o código TOTP a partir de arquivo"
    )]
    totp_code_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["totp_code_file", "totp_code_stdin"],
        help = "Lê o código TOTP de variável de ambiente"
    )]
    totp_code_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["totp_code_file", "totp_code_env"],
        help = "Lê o código TOTP da entrada padrão (stdin)"
    )]
    totp_code_stdin: bool,
    #[arg(long, help = "Valida apenas localmente sem enviar requisições HTTP")]
    dry_run: bool,
    #[arg(long, help = "Emite a saída em JSON")]
    json: bool,
}

pub(crate) fn run(command: JudicialCommands) -> ExitCode {
    match command {
        JudicialCommands::Credentials(CredentialsCommands::List(args)) => run_list(args),
        JudicialCommands::Credentials(CredentialsCommands::Add(args)) => run_add(*args),
        JudicialCommands::Credentials(CredentialsCommands::Remove(args)) => run_remove(args),
        JudicialCommands::Credentials(CredentialsCommands::VerifyTotp(args)) => {
            run_verify_totp(args)
        }
        JudicialCommands::Diagnose(args) => run_diagnose(*args),
    }
}

fn require_key(operation: &str) -> Result<EncryptionKey, ExitCode> {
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

fn acquire_lock(data_dir: &Path) -> Result<WorkspaceLock, ExitCode> {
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
    match WorkspaceLock::acquire(data_dir) {
        Ok(lock) => Ok(lock),
        Err(error) => {
            let text = error.to_string();
            if let Some(pid) = extract_locked_pid(&error) {
                eprintln!("[ATRIUM_INSTANCE_LOCKED] pid={pid}");
            }
            eprintln!("[falha] {text}");
            Err(ExitCode::from(1))
        }
    }
}

fn extract_locked_pid(error: &impl std::fmt::Debug) -> Option<i64> {
    let text = format!("{error:?}");
    let marker = "holder_pid: ";
    let start = text.find(marker)? + marker.len();
    let digits: String = text[start..]
        .chars()
        .take_while(|ch| ch.is_ascii_digit() || *ch == '-')
        .collect();
    digits.parse::<i64>().ok()
}

fn warn_if_loose_permissions(path: &Path) {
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

fn read_secret_file(path: &Path, field: &str) -> Result<String, String> {
    let meta = fs::metadata(path)
        .map_err(|_| format!("Não foi possível acessar o arquivo de {field}."))?;
    if !meta.is_file() {
        return Err(format!(
            "O caminho informado para {field} não é um arquivo."
        ));
    }
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(format!("O arquivo de {field} excede o limite de tamanho."));
    }
    warn_if_loose_permissions(path);
    let content = fs::read_to_string(path)
        .map_err(|_| format!("Não foi possível ler o arquivo de {field}."))?;
    Ok(content.trim_end_matches(['\r', '\n']).to_string())
}

fn read_secret_env(var_name: &str, field: &str) -> Result<String, String> {
    let trimmed = var_name.trim();
    if trimmed.is_empty() {
        return Err(format!("Nome de variável vazio para {field}."));
    }
    std::env::var(trimmed)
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

fn read_secret_stdin(prompt: &str) -> Result<String, String> {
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
    } else {
        let mut limited = stdin.take(MAX_SECRET_FILE_BYTES + 1);
        limited
            .read_to_string(&mut line)
            .map_err(|_| "Falha ao ler segredo da entrada padrão.".to_string())?;
        if line.len() as u64 > MAX_SECRET_FILE_BYTES {
            return Err("Conteúdo recebido pela entrada padrão excede o limite.".to_string());
        }
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn resolve_optional_secret(
    file: Option<&Path>,
    env_var: Option<&str>,
    use_stdin: bool,
    prompt: &str,
    field: &str,
    stdin_used: &mut bool,
) -> Result<Option<String>, String> {
    if let Some(path) = file {
        return read_secret_file(path, field).map(Some);
    }
    if let Some(var) = env_var {
        return read_secret_env(var, field).map(Some);
    }
    if use_stdin {
        if *stdin_used {
            return Err("Apenas um segredo pode ser lido via stdin por execução.".to_string());
        }
        *stdin_used = true;
        return read_secret_stdin(prompt).map(Some);
    }
    Ok(None)
}

fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        out.push(char::from(ALPHABET[(first >> 2) as usize]));
        out.push(char::from(
            ALPHABET[(((first & 0b11) << 4) | (second >> 4)) as usize],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[(((second & 0b1111) << 2) | (third >> 6)) as usize],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[(third & 0b11_1111) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn read_pfx_base64(path: &Path) -> Result<String, String> {
    let meta =
        fs::metadata(path).map_err(|_| "Não foi possível acessar o arquivo PFX.".to_string())?;
    if !meta.is_file() {
        return Err("O caminho informado para --pfx-file não é um arquivo.".to_string());
    }
    if meta.len() == 0 {
        return Err("O arquivo PFX informado está vazio.".to_string());
    }
    if meta.len() > MAX_PFX_FILE_BYTES {
        return Err("O arquivo PFX excede o limite de 1 MiB.".to_string());
    }
    warn_if_loose_permissions(path);
    let bytes = fs::read(path).map_err(|_| "Não foi possível ler o arquivo PFX.".to_string())?;
    Ok(encode_base64(&bytes))
}

fn print_vault_error(prefix: &str, error: &VaultError) {
    eprintln!("[falha] {prefix}: {error}");
}

fn print_json(value: &serde_json::Value) {
    if let Ok(text) = serde_json::to_string_pretty(value) {
        println!("{text}");
    }
}

fn run_list(args: CredentialsListArgs) -> ExitCode {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let key = match require_key("listar credenciais judiciais") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let service = JudicialVaultService::new(&data_dir, key, Arc::new(SystemClock));
    match service.list(&args.workspace) {
        Ok(items) => {
            if args.json {
                print_json(&serde_json::json!({ "ok": true, "credentials": items }));
            } else if items.is_empty() {
                println!(
                    "Nenhuma credencial cadastrada no workspace '{}'.",
                    args.workspace
                );
            } else {
                for item in items {
                    let oab = {
                        let masked = mask_oab(&item.oab, &item.oab_uf);
                        if masked.is_empty() {
                            "sem OAB".to_string()
                        } else {
                            masked
                        }
                    };
                    let cert_note = if !item.certificate.is_empty() {
                        let alg = item.certificate.algorithm.as_deref().unwrap_or("A1");
                        let until = item.certificate.not_after.as_deref().unwrap_or("n/d");
                        format!("  cert={alg} ate={until}")
                    } else {
                        String::new()
                    };
                    println!(
                        "{}  portal={}  label={}  {}  a1={}  totp={}{cert_note}",
                        item.id,
                        item.portal,
                        item.label,
                        oab,
                        if item.has_pfx { "sim" } else { "nao" },
                        if item.has_totp { "sim" } else { "nao" },
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            print_vault_error("Não foi possível listar credenciais", &error);
            ExitCode::from(1)
        }
    }
}

fn run_add(args: CredentialsAddArgs) -> ExitCode {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let key = match require_key("salvar credencial judicial") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };

    let mut stdin_used = false;
    let pfx_base64 = match args.pfx_file.as_deref() {
        Some(path) => match read_pfx_base64(path) {
            Ok(encoded) => Some(encoded),
            Err(message) => {
                eprintln!("[falha] {message}");
                return ExitCode::from(1);
            }
        },
        None => None,
    };

    let mut certificate_password = match resolve_optional_secret(
        args.password_file.as_deref(),
        args.password_env.as_deref(),
        args.password_stdin,
        "Senha do certificado A1: ",
        "senha do certificado",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    if pfx_base64.is_some() && certificate_password.is_none() && io::stdin().is_terminal() {
        match read_secret_stdin("Senha do certificado A1 (vazia se sem senha): ") {
            Ok(value) => certificate_password = Some(value),
            Err(message) => {
                eprintln!("[falha] {message}");
                return ExitCode::from(1);
            }
        }
    }

    let totp_secret = match resolve_optional_secret(
        args.totp_secret_file.as_deref(),
        args.totp_secret_env.as_deref(),
        args.totp_secret_stdin,
        "Segredo TOTP (base32): ",
        "segredo TOTP",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let totp_uri = match resolve_optional_secret(
        args.totp_uri_file.as_deref(),
        args.totp_uri_env.as_deref(),
        args.totp_uri_stdin,
        "URI otpauth://totp/...: ",
        "URI otpauth",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let qr_payload = match resolve_optional_secret(
        args.qr_payload_file.as_deref(),
        args.qr_payload_env.as_deref(),
        args.qr_payload_stdin,
        "Payload do QR Code: ",
        "payload de QR",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let totp_code = match resolve_optional_secret(
        args.totp_code_file.as_deref(),
        args.totp_code_env.as_deref(),
        args.totp_code_stdin,
        "Código TOTP inicial (6 dígitos): ",
        "código TOTP",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };

    let input = UpsertCredentialInput {
        id: args.id,
        label: args.label,
        portal: args.portal,
        oab: args.oab.unwrap_or_default(),
        oab_uf: args.uf.unwrap_or_default(),
        holder_name: args.holder,
        pfx_base64,
        pfx_file_name: args
            .pfx_file
            .as_deref()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .map(str::to_string),
        certificate_password,
        totp_secret,
        totp_uri,
        qr_payload,
        totp_code,
        metadata: None,
    };

    let service = JudicialVaultService::new(&data_dir, key, Arc::new(SystemClock));
    match service.upsert(&args.workspace, input, "atrium-cli") {
        Ok((meta, created)) => {
            if args.json {
                print_json(&serde_json::json!({
                    "ok": true,
                    "created": created,
                    "credential": meta,
                }));
            } else {
                println!(
                    "Credencial {}: id={} portal={} label={} a1={} totp={}",
                    if created { "criada" } else { "atualizada" },
                    meta.id,
                    meta.portal,
                    meta.label,
                    if meta.has_pfx { "sim" } else { "nao" },
                    if meta.has_totp { "sim" } else { "nao" },
                );
                if !meta.certificate.is_empty() {
                    println!(
                        "Certificado A1 (mascarado): algoritmo={} valido_ate={} titular={} emissor={} fingerprint={}",
                        meta.certificate.algorithm.as_deref().unwrap_or("n/d"),
                        meta.certificate.not_after.as_deref().unwrap_or("n/d"),
                        meta.certificate.holder_masked.as_deref().unwrap_or("n/d"),
                        meta.certificate.issuer.as_deref().unwrap_or("n/d"),
                        meta.certificate
                            .fingerprint_sha256_masked
                            .as_deref()
                            .unwrap_or("n/d"),
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            print_vault_error("Não foi possível salvar a credencial", &error);
            ExitCode::from(1)
        }
    }
}

fn run_remove(args: CredentialsRemoveArgs) -> ExitCode {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let key = match require_key("remover credencial judicial") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let service = JudicialVaultService::new(&data_dir, key, Arc::new(SystemClock));
    match service.remove(&args.workspace, &args.id, "atrium-cli") {
        Ok(true) => {
            if args.json {
                print_json(&serde_json::json!({ "ok": true, "deleted": true, "id": args.id }));
            } else {
                println!("Credencial removida: {}", args.id);
            }
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("[falha] Credencial não encontrada: {}", args.id);
            ExitCode::from(1)
        }
        Err(error) => {
            print_vault_error("Não foi possível remover a credencial", &error);
            ExitCode::from(1)
        }
    }
}

fn run_verify_totp(args: CredentialsVerifyTotpArgs) -> ExitCode {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let key = match require_key("verificar código TOTP") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock(&data_dir) {
        Ok(lock) => lock,
        Err(code) => return code,
    };
    let mut stdin_used = false;
    let code = match resolve_optional_secret(
        args.code_file.as_deref(),
        args.code_env.as_deref(),
        args.code_stdin || (args.code_file.is_none() && args.code_env.is_none()),
        "Código TOTP (6 dígitos): ",
        "código TOTP",
        &mut stdin_used,
    ) {
        Ok(Some(value)) => value,
        Ok(None) => {
            eprintln!("[falha] Informe o código TOTP via --code-stdin, --code-env ou --code-file.");
            return ExitCode::from(1);
        }
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let service = JudicialVaultService::new(&data_dir, key, Arc::new(SystemClock));
    match service.verify_totp(&args.workspace, &args.id, &code, "atrium-cli") {
        Ok(valid) => {
            if args.json {
                print_json(&serde_json::json!({ "valid": valid }));
            } else if valid {
                println!("Código TOTP válido.");
            } else {
                println!("Código TOTP inválido ou já utilizado.");
            }
            if valid {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            print_vault_error("Não foi possível verificar o código TOTP", &error);
            ExitCode::from(1)
        }
    }
}

fn run_diagnose(args: DiagnoseArgs) -> ExitCode {
    let data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let key = match encryption_key_from_env() {
        Ok(key) => key,
        Err(error) => {
            eprintln!("[falha] {error}");
            return ExitCode::from(1);
        }
    };
    if args.credential_id.is_some() && key.is_none() {
        eprintln!(
            "[falha] ATRIUM_ENCRYPTION_KEY ausente; necessária para carregar --credential-id."
        );
        return ExitCode::from(1);
    }

    let mut stdin_used = false;
    let access_key = match resolve_optional_secret(
        args.access_key_file.as_deref(),
        args.access_key_env.as_deref(),
        args.access_key_stdin,
        "Chave de acesso do processo: ",
        "chave de acesso",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let totp_code = match resolve_optional_secret(
        args.totp_code_file.as_deref(),
        args.totp_code_env.as_deref(),
        args.totp_code_stdin,
        "Código TOTP (6 dígitos): ",
        "código TOTP",
        &mut stdin_used,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };

    let clock = SystemClock;
    let vault = key.map(|k| JudicialVaultService::new(&data_dir, k, Arc::new(SystemClock)));
    let runtime = CollectorRuntime::from_env();
    let request = DiagnoseRequest {
        portal: args.portal,
        portal_id: args.portal_id,
        credential_id: args.credential_id,
        oab_number: args.oab,
        oab_uf: args.uf,
        cnj: args.cnj,
        access_key,
        totp_code,
        dry_run: args.dry_run,
    };
    let outcome =
        run_collector_diagnose(vault.as_ref(), &args.workspace, &request, &runtime, &clock);

    if args.json {
        if let Ok(value) = serde_json::to_value(&outcome) {
            print_json(&value);
        }
    } else {
        println!(
            "Portal: {}  Status: {}  Somente leitura: sim  Itens: {}",
            outcome.portal,
            outcome.status.as_str(),
            outcome.items_found
        );
        println!("Resumo: {}", outcome.summary);
        if let Some(summary) = &outcome.credential_summary {
            println!(
                "Credencial: {} ({})  A1={}  TOTP={}  {}",
                summary.id,
                summary.portal,
                if summary.has_certificate {
                    "sim"
                } else {
                    "nao"
                },
                if summary.has_totp { "sim" } else { "nao" },
                if summary.oab_masked.is_empty() {
                    "sem OAB"
                } else {
                    summary.oab_masked.as_str()
                }
            );
            if let Some(cert) = &summary.certificate {
                println!(
                    "Certificado A1 (mascarado): algoritmo={} valido_ate={} emissor={} fingerprint={}",
                    cert.algorithm.as_deref().unwrap_or("n/d"),
                    cert.not_after.as_deref().unwrap_or("n/d"),
                    cert.issuer.as_deref().unwrap_or("n/d"),
                    cert.fingerprint_sha256_masked.as_deref().unwrap_or("n/d"),
                );
            }
        }
        for step in &outcome.diagnostics {
            let tag = match step.status {
                atrium_server::StepStatus::Ok => "ok",
                atrium_server::StepStatus::Warn => "aviso",
                atrium_server::StepStatus::Error => "erro",
                atrium_server::StepStatus::Skipped => "ignorado",
            };
            println!("  [{tag}] {}: {}", step.step, step.detail);
        }
    }

    if outcome.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
