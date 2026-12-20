//! Subcomandos `atrium judicial` (cofre de credenciais, fila durável de coleta e
//! diagnóstico somente leitura dos coletores).
//!
//! Reutiliza diretamente [`atrium_server::JudicialVaultService`],
//! [`atrium_server::run_collector_diagnose`] e
//! [`atrium_security::parse_otpauth_migration_uri`], adquirindo
//! [`WorkspaceLock`] em toda mutação do cofre e exigindo
//! `ATRIUM_ENCRYPTION_KEY` quando necessário. Nenhum segredo é aceito em
//! argumentos da linha de comando nem impresso em stdout/stderr.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use atrium_security::{
    constant_time_eq_str, parse_otpauth_migration_uri, select_migration_entry_by_index,
    SecretString, TotpCredential,
};
use atrium_server::{
    default_data_dir, encryption_key_from_env, mask_oab, run_collector_diagnose, CollectorRuntime,
    DiagnoseRequest, JudicialVaultService, SystemClock, UpsertCredentialInput, VaultError,
    DEFAULT_WORKSPACE_ID,
};
use clap::{Args, Subcommand};
use serde_json::{json, Value};

use crate::common::{
    acquire_lock_creating, print_json, read_secret_stdin_limited, reject_data_dir_symlink,
    require_key, resolve_optional_secret, warn_if_loose_permissions_meta, MAX_QR_INPUT_BYTES,
    MAX_SECRET_FILE_BYTES,
};
use crate::queue;

const MAX_PFX_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum JudicialCommands {
    #[command(about = "Gerencia credenciais judiciais no cofre cifrado", subcommand)]
    Credentials(CredentialsCommands),
    #[command(
        about = "Inspeciona e enfileira jobs na fila durável cifrada de coletores",
        subcommand
    )]
    Queue(queue::QueueCommands),
    #[command(about = "Executa diagnóstico estritamente somente leitura de um coletor")]
    Diagnose(Box<DiagnoseArgs>),
}

#[derive(Debug, Subcommand)]
pub(crate) enum CredentialsCommands {
    #[command(about = "Lista somente metadados redigidos das credenciais")]
    List(CredentialsListArgs),
    #[command(about = "Inspeciona contas de um QR otpauth-migration:// sem expor segredos")]
    InspectQr(CredentialsInspectQrArgs),
    #[command(about = "Cadastra ou atualiza credencial judicial (sem ecoar segredos)")]
    Add(Box<CredentialsAddArgs>),
    #[command(about = "Remove/revoga uma credencial judicial do cofre")]
    Remove(CredentialsRemoveArgs),
    #[command(about = "Verifica um código TOTP contra o cofre com anti-replay")]
    VerifyTotp(CredentialsVerifyTotpArgs),
}

#[derive(Debug, Args)]
pub(crate) struct CredentialsInspectQrArgs {
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with_all = ["qr_payload_env", "qr_payload_stdin"],
        help = "Lê a URI otpauth-migration:// a partir de arquivo"
    )]
    qr_payload_file: Option<PathBuf>,
    #[arg(
        long,
        value_name = "VAR",
        conflicts_with_all = ["qr_payload_file", "qr_payload_stdin"],
        help = "Lê a URI otpauth-migration:// de uma variável de ambiente"
    )]
    qr_payload_env: Option<String>,
    #[arg(
        long,
        conflicts_with_all = ["qr_payload_file", "qr_payload_env"],
        help = "Lê a URI otpauth-migration:// da entrada padrão (stdin)"
    )]
    qr_payload_stdin: bool,
    #[arg(long, help = "Emite a saída em JSON (sem segredos)")]
    json: bool,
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
        value_name = "INDICE",
        help = "Índice (0..N-1) da conta a importar de um QR otpauth-migration:// com múltiplas contas"
    )]
    qr_account_index: Option<usize>,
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
        JudicialCommands::Credentials(CredentialsCommands::InspectQr(args)) => run_inspect_qr(args),
        JudicialCommands::Credentials(CredentialsCommands::Add(args)) => run_add(*args),
        JudicialCommands::Credentials(CredentialsCommands::Remove(args)) => run_remove(args),
        JudicialCommands::Credentials(CredentialsCommands::VerifyTotp(args)) => {
            run_verify_totp(args)
        }
        JudicialCommands::Queue(command) => queue::run(command),
        JudicialCommands::Diagnose(args) => run_diagnose(*args),
    }
}

fn run_inspect_qr(args: CredentialsInspectQrArgs) -> ExitCode {
    let mut stdin_used = false;
    let use_stdin =
        args.qr_payload_stdin || (args.qr_payload_file.is_none() && args.qr_payload_env.is_none());
    let payload = match resolve_optional_secret(
        args.qr_payload_file.as_deref(),
        args.qr_payload_env.as_deref(),
        use_stdin,
        "URI otpauth-migration://offline?data=...: ",
        "payload de QR",
        &mut stdin_used,
        MAX_QR_INPUT_BYTES,
    ) {
        Ok(Some(value)) => value,
        Ok(None) => {
            eprintln!(
                "[falha] Informe a URI otpauth-migration:// via --qr-payload-file, --qr-payload-env ou --qr-payload-stdin."
            );
            return ExitCode::from(1);
        }
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };

    let entries = match parse_otpauth_migration_uri(payload.expose_secret()) {
        Ok(entries) => entries,
        Err(error) => {
            eprintln!("[falha] {error}");
            return ExitCode::from(1);
        }
    };

    if args.json {
        let accounts: Vec<Value> = entries
            .iter()
            .map(|entry| {
                json!({
                    "index": entry.index(),
                    "issuer": entry.resolved_issuer(),
                    "accountMasked": entry.masked_name(),
                    "algorithm": entry.algorithm().as_str(),
                    "digits": entry.digits().as_u32(),
                    "otpType": entry.otp_type().as_str(),
                    "totpCompatible": entry.is_totp_compatible(),
                })
            })
            .collect();
        print_json(&json!({
            "ok": true,
            "count": accounts.len(),
            "accounts": accounts,
        }));
    } else if entries.is_empty() {
        println!("Nenhuma conta encontrada no QR de migração.");
    } else {
        println!("Contas encontradas no QR de migração: {}", entries.len());
        for entry in entries {
            println!(
                "[{}] emissor={}  conta={}  algoritmo={}  digitos={}  tipo={}  compativel_totp={}",
                entry.index(),
                entry.resolved_issuer().unwrap_or("(ausente)"),
                entry.masked_name(),
                entry.algorithm().as_str(),
                entry.digits().as_u32(),
                entry.otp_type().as_str(),
                if entry.is_totp_compatible() {
                    "sim"
                } else {
                    "nao"
                },
            );
        }
    }
    ExitCode::SUCCESS
}

fn starts_with_migration_scheme(raw: &str) -> bool {
    let prefix = "otpauth-migration://";
    raw.trim()
        .get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn select_migration_totp_uri(qr_payload: &str, index: usize) -> Result<TotpCredential, String> {
    if !starts_with_migration_scheme(qr_payload) {
        return Err(
            "--qr-account-index exige um payload no formato otpauth-migration://.".to_string(),
        );
    }
    let entries = parse_otpauth_migration_uri(qr_payload).map_err(|error| error.to_string())?;
    let selected =
        select_migration_entry_by_index(&entries, index).map_err(|error| error.to_string())?;
    selected
        .to_totp_credential()
        .map_err(|error| error.to_string())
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
    let file =
        File::open(path).map_err(|_| "Não foi possível acessar o arquivo PFX.".to_string())?;
    let meta = file
        .metadata()
        .map_err(|_| "Não foi possível inspecionar o arquivo PFX.".to_string())?;
    if !meta.is_file() {
        return Err("O caminho informado para --pfx-file não é um arquivo.".to_string());
    }
    if meta.len() == 0 {
        return Err("O arquivo PFX informado está vazio.".to_string());
    }
    if meta.len() > MAX_PFX_FILE_BYTES {
        return Err("O arquivo PFX excede o limite de 1 MiB.".to_string());
    }
    warn_if_loose_permissions_meta(path, &meta);
    let mut bytes = Vec::new();
    file.take(MAX_PFX_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| "Não foi possível ler o arquivo PFX.".to_string())?;
    if bytes.len() as u64 > MAX_PFX_FILE_BYTES {
        return Err("O arquivo PFX excede o limite de 1 MiB.".to_string());
    }
    Ok(encode_base64(&bytes))
}

fn print_vault_error(prefix: &str, error: &VaultError) {
    eprintln!("[falha] {prefix}: {error}");
}

fn run_list(args: CredentialsListArgs) -> ExitCode {
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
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
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match require_key("salvar credencial judicial") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock_creating(&data_dir) {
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
        MAX_SECRET_FILE_BYTES,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    if pfx_base64.is_some() && certificate_password.is_none() && io::stdin().is_terminal() {
        match read_secret_stdin_limited(
            "Senha do certificado A1 (vazia se sem senha): ",
            MAX_SECRET_FILE_BYTES,
        ) {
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
        MAX_SECRET_FILE_BYTES,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let mut totp_uri = match resolve_optional_secret(
        args.totp_uri_file.as_deref(),
        args.totp_uri_env.as_deref(),
        args.totp_uri_stdin,
        "URI otpauth://totp/...: ",
        "URI otpauth",
        &mut stdin_used,
        MAX_SECRET_FILE_BYTES,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };
    let mut qr_payload = match resolve_optional_secret(
        args.qr_payload_file.as_deref(),
        args.qr_payload_env.as_deref(),
        args.qr_payload_stdin,
        "Payload do QR Code: ",
        "payload de QR",
        &mut stdin_used,
        MAX_QR_INPUT_BYTES,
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
        MAX_SECRET_FILE_BYTES,
    ) {
        Ok(value) => value,
        Err(message) => {
            eprintln!("[falha] {message}");
            return ExitCode::from(1);
        }
    };

    if let Some(account_index) = args.qr_account_index {
        let Some(raw_qr) = qr_payload.take() else {
            eprintln!(
                "[falha] --qr-account-index exige --qr-payload-file, --qr-payload-env ou --qr-payload-stdin."
            );
            return ExitCode::from(1);
        };
        let selected = match select_migration_totp_uri(raw_qr.expose_secret(), account_index) {
            Ok(cred) => cred,
            Err(message) => {
                eprintln!("[falha] {message}");
                return ExitCode::from(1);
            }
        };
        if let Some(ref existing_uri) = totp_uri {
            let parsed_existing =
                match TotpCredential::from_otpauth_uri(existing_uri.expose_secret()) {
                    Ok(cred) => cred,
                    Err(error) => {
                        eprintln!("[falha] {error}");
                        return ExitCode::from(1);
                    }
                };
            if !constant_time_eq_str(parsed_existing.secret_base32(), selected.secret_base32()) {
                eprintln!("[falha] URI otpauth informada diverge da conta selecionada no QR.");
                return ExitCode::from(1);
            }
        } else if let Some(uri) = selected.otpauth_uri() {
            totp_uri = Some(uri.clone());
        } else {
            totp_uri = None;
            if let Some(ref existing_secret) = totp_secret {
                let parsed_existing =
                    match TotpCredential::from_secret(existing_secret.expose_secret()) {
                        Ok(cred) => cred,
                        Err(error) => {
                            eprintln!("[falha] {error}");
                            return ExitCode::from(1);
                        }
                    };
                if !constant_time_eq_str(parsed_existing.secret_base32(), selected.secret_base32())
                {
                    eprintln!("[falha] Segredo TOTP informado diverge da conta selecionada no QR.");
                    return ExitCode::from(1);
                }
            } else {
                qr_payload = Some(SecretString::new(selected.secret_base32().to_string()));
            }
        }
    }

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
        certificate_password: certificate_password.map(|s| s.expose_secret().to_string()),
        totp_secret: totp_secret.map(|s| s.expose_secret().to_string()),
        totp_uri: totp_uri.map(|s| s.expose_secret().to_string()),
        qr_payload: qr_payload.map(|s| s.expose_secret().to_string()),
        totp_code: totp_code.map(|s| s.expose_secret().to_string()),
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
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match require_key("remover credencial judicial") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock_creating(&data_dir) {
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
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match require_key("verificar código TOTP") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let _lock = match acquire_lock_creating(&data_dir) {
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
        MAX_SECRET_FILE_BYTES,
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
    match service.verify_totp(
        &args.workspace,
        &args.id,
        code.expose_secret(),
        "atrium-cli",
    ) {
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
    let raw_data_dir = args.data_dir.unwrap_or_else(default_data_dir);
    let data_dir = match reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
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
        MAX_SECRET_FILE_BYTES,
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
        MAX_SECRET_FILE_BYTES,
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
        access_key: access_key.map(|s| s.expose_secret().to_string()),
        totp_code: totp_code.map(|s| s.expose_secret().to_string()),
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
