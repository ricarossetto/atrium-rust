//! CLI `atrium` para operação local (inspeção de estado, diagnóstico e
//! inicialização do servidor). Usa a biblioteca `atrium-server` sem duplicar
//! regras de rede, sessão ou persistência.

mod common;
mod judicial;
mod key;
mod queue;
mod update;
mod user;

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_server::{
    encryption_key_from_env, ops, ConfigError, EncryptionKey, ServerConfig, APP_STATE_FILE_NAME,
    SCHEMA_VERSION,
};
use clap::{Arg, ArgAction, Args, CommandFactory, FromArgMatches, Parser, Subcommand};

/// Nome lógico do crate, usado em diagnósticos.
pub const CRATE_NAME: &str = "atrium-cli";

const ROOT_HELP_TEMPLATE: &str = "\
{about-with-newline}
Uso: {usage}

Comandos:
{subcommands}

Opções:
{options}
";

const LEAF_HELP_TEMPLATE: &str = "\
{about-with-newline}
Uso: {usage}

Opções:
{options}
";

#[derive(Debug, Parser)]
#[command(
    name = "atrium",
    version,
    about = "ATRIUM — operação local do servidor e dos dados"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    #[command(about = "Exibe a versão do atrium e o schema de estado suportado")]
    Version,
    #[command(about = "Verifica configuração, diretório de dados, estáticos e porta")]
    Doctor,
    #[command(about = "Inicia o servidor HTTP local do ATRIUM")]
    Serve(ServeArgs),
    #[command(about = "Operações sobre o estado persistido", subcommand)]
    State(StateCommands),
    #[command(about = "Backups cifrados .atrium-backup", subcommand)]
    Backup(BackupCommands),
    #[command(about = "Rotação segura da chave AES-256-GCM", subcommand)]
    Key(key::KeyCommands),
    #[command(
        about = "Inspeção e recuperação local de contas de usuário",
        subcommand
    )]
    User(user::UserCommands),
    #[command(
        about = "Cofre judicial, fila de coleta e diagnóstico somente leitura",
        subcommand
    )]
    Judicial(judicial::JudicialCommands),
    #[command(
        about = "Consulta, aplica ou reverte atualizações da instalação",
        subcommand
    )]
    Update(update::UpdateCommands),
}

#[derive(Debug, Args)]
struct ServeArgs {
    #[arg(
        long,
        value_name = "IP",
        help = "Endereço IP de escuta (padrão: ATRIUM_HOST ou 127.0.0.1)"
    )]
    host: Option<IpAddr>,
    #[arg(
        long,
        value_name = "PORTA",
        help = "Porta de escuta (padrão: ATRIUM_PORT/PORT ou 4173)"
    )]
    port: Option<u16>,
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório dos estáticos da interface (padrão: crates/atrium-ui/dist)"
    )]
    static_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum StateCommands {
    #[command(about = "Lê metadados do estado sem imprimir o conteúdo")]
    Inspect(StateInspectArgs),
    #[command(about = "Executa o boot/migrações 1→12 do store real (com backup/quarentena)")]
    Migrate(StateMigrateArgs),
}

#[derive(Debug, Args)]
struct StateInspectArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct StateMigrateArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
enum BackupCommands {
    #[command(about = "Cria um backup cifrado do estado atual em backups/")]
    Create(BackupCreateArgs),
    #[command(about = "Lista backups cifrados em backups/")]
    List(BackupListArgs),
    #[command(about = "Restaura um backup cifrado (por nome em backups/ ou caminho)")]
    Restore(BackupRestoreArgs),
}

#[derive(Debug, Args)]
struct BackupCreateArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "AUTOR",
        help = "Autor registrado no backup (padrão: atrium-cli)"
    )]
    created_by: Option<String>,
}

#[derive(Debug, Args)]
struct BackupListArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct BackupRestoreArgs {
    #[arg(
        long,
        value_name = "DIR",
        help = "Diretório de dados do ATRIUM (padrão: ATRIUM_DATA_DIR ou ./data)"
    )]
    data_dir: Option<PathBuf>,
    #[arg(
        long,
        value_name = "ARQUIVO",
        conflicts_with = "path",
        help = "Nome do arquivo em backups/ (somente nome, sem barras)"
    )]
    file: Option<String>,
    #[arg(
        long,
        value_name = "CAMINHO",
        conflicts_with = "file",
        help = "Caminho de um arquivo .atrium-backup externo"
    )]
    path: Option<PathBuf>,
    #[arg(
        long,
        value_name = "AUTOR",
        help = "Ator registrado no snapshot pré-restauração (padrão: atrium-cli)"
    )]
    actor: Option<String>,
}

/// Aplica o template de ajuda em pt-BR e os textos dos sinalizadores embutidos
/// (`--help`/`--version`) em todos os subcomandos.
fn localized_command() -> clap::Command {
    localize(Cli::command(), true)
}

fn localize(mut command: clap::Command, root: bool) -> clap::Command {
    let has_subcommands = command.get_subcommands().next().is_some();
    let template = if has_subcommands {
        ROOT_HELP_TEMPLATE
    } else {
        LEAF_HELP_TEMPLATE
    };
    command = command
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .help_template(template)
        .arg(
            Arg::new("ajuda")
                .short('h')
                .long("help")
                .action(ArgAction::Help)
                .help("Exibe esta ajuda"),
        );
    if root {
        command = command.disable_version_flag(true).arg(
            Arg::new("versao")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .help("Exibe a versão do atrium"),
        );
    }
    command.mut_subcommands(|subcommand| localize(subcommand, false))
}

/// Executa a CLI a partir dos argumentos do processo.
pub async fn run() -> ExitCode {
    let matches = localized_command().get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    match cli.command {
        Commands::Version => {
            println!("atrium {}", env!("CARGO_PKG_VERSION"));
            println!("schema de estado: {SCHEMA_VERSION}");
            println!("persistência: app-state.json cifrado AES-256-GCM (atrium-storage)");
            println!("segurança: security.json com scrypt/TOTP/RBAC/throttle (atrium-security)");
            ExitCode::SUCCESS
        }
        Commands::Doctor => run_doctor(),
        Commands::Serve(args) => run_serve(args).await,
        Commands::State(StateCommands::Inspect(args)) => run_state_inspect(args),
        Commands::State(StateCommands::Migrate(args)) => run_state_migrate(args),
        Commands::Backup(BackupCommands::Create(args)) => run_backup_create(args),
        Commands::Backup(BackupCommands::List(args)) => run_backup_list(args),
        Commands::Backup(BackupCommands::Restore(args)) => run_backup_restore(args),
        Commands::Key(command) => key::run(command),
        Commands::User(command) => user::run(command),
        Commands::Judicial(command) => judicial::run(command),
        Commands::Update(command) => update::run(command),
    }
}

fn config_with_overrides(
    host: Option<IpAddr>,
    port: Option<u16>,
    data_dir: Option<&Path>,
    static_dir: Option<&Path>,
) -> Result<ServerConfig, ConfigError> {
    let mut config = ServerConfig::from_env()?;
    if let Some(host) = host {
        config.bind_addr.set_ip(host);
    }
    if let Some(port) = port {
        config.bind_addr.set_port(port);
    }
    if let Some(data_dir) = data_dir {
        config.data_dir = data_dir.to_path_buf();
    }
    if let Some(static_dir) = static_dir {
        config.static_dir = static_dir.to_path_buf();
    }
    Ok(config)
}

enum Check {
    Ok(String),
    Warn(String),
    Fail(String),
}

fn print_check(label: &str, check: Check) -> bool {
    match check {
        Check::Ok(detail) => {
            println!("[ok] {label}: {detail}");
            false
        }
        Check::Warn(detail) => {
            println!("[aviso] {label}: {detail}");
            false
        }
        Check::Fail(detail) => {
            println!("[falha] {label}: {detail}");
            true
        }
    }
}

/// Arquivo vazio que o `doctor` cria e apaga para testar a gravação. Se ele for encerrado no
/// meio, o arquivo fica; o `--purge-data` do instalador reconhece este nome.
fn doctor_probe_name() -> String {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!(".atrium-doctor-{}-{nonce}", std::process::id())
}

fn check_data_directory(path: &Path) -> Check {
    let normalized = match atrium_storage::atomic::validate_and_normalize_dir_no_symlink(
        path, "data_dir",
    ) {
        Ok(normalized) => normalized,
        Err(_) => {
            return Check::Fail(
                "caminho contém link simbólico ou componente que não é um diretório (recusado por segurança para evitar bypass de trava)".to_string(),
            );
        }
    };
    match std::fs::symlink_metadata(&normalized) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() {
                return Check::Fail(
                    "é um link simbólico (recusado por segurança para evitar bypass de trava)"
                        .to_string(),
                );
            }
            if !metadata.is_dir() {
                return Check::Fail("existe, mas não é um diretório".to_string());
            }
            let probe = normalized.join(doctor_probe_name());
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&probe) {
                Ok(_) => {
                    let _ = std::fs::remove_file(&probe);
                    Check::Ok("existe e é gravável".to_string())
                }
                Err(_) => Check::Fail("existe, mas não foi possível gravar".to_string()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = normalized.parent() {
                if !parent.as_os_str().is_empty() && parent.exists() && !parent.is_dir() {
                    return Check::Fail(
                        "caminho pai não é um diretório; não será possível criá-lo".to_string(),
                    );
                }
            }
            Check::Warn("ausente; será criado ao iniciar o servidor".to_string())
        }
        Err(_) => Check::Fail("não foi possível acessar o diretório".to_string()),
    }
}

fn check_static_directory(path: &Path) -> Check {
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_dir() => Check::Ok("existe".to_string()),
        Ok(_) => Check::Warn(
            "existe, mas não é um diretório; estáticos ficarão indisponíveis".to_string(),
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Check::Warn("ausente; estáticos responderão 404 até a UI ser compilada".to_string())
        }
        Err(_) => Check::Warn("não foi possível acessar o diretório".to_string()),
    }
}

fn check_port(address: SocketAddr) -> Check {
    match TcpListener::bind(address) {
        Ok(listener) => {
            let bound = listener
                .local_addr()
                .map(|value| value.to_string())
                .unwrap_or_else(|_| address.to_string());
            drop(listener);
            Check::Ok(format!("disponível em {bound}"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            Check::Fail(format!("{address} já está em uso"))
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Check::Fail(format!("{address} sem permissão para abrir a porta"))
        }
        Err(_) => Check::Fail(format!("{address} indisponível")),
    }
}

fn run_doctor() -> ExitCode {
    println!("ATRIUM — diagnóstico local");
    println!("Versão: {}", env!("CARGO_PKG_VERSION"));
    let config = match ServerConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            println!("[falha] Configuração: {error}");
            println!("Diagnóstico concluído com falhas.");
            return ExitCode::from(1);
        }
    };
    println!(
        "[ok] Configuração: host {}, porta {}, ambiente {}",
        config.bind_addr.ip(),
        config.bind_addr.port(),
        config.environment
    );
    println!("[ok] Schema de estado: {SCHEMA_VERSION}");
    let mut failures = 0usize;
    let validated_data_dir =
        atrium_storage::atomic::validate_and_normalize_dir_no_symlink(&config.data_dir, "data_dir")
            .ok();
    if let Some(ref safe_data_dir) = validated_data_dir {
        let journal_dir = safe_data_dir
            .join("recovery")
            .join(key::KEY_ROTATE_JOURNAL_DIR_NAME);
        match std::fs::symlink_metadata(&journal_dir) {
            Ok(_) => {
                println!(
                    "[falha] Rotação de chave interrompida detectada em {}: conclua a recuperação antes de iniciar o servidor.",
                    journal_dir.display()
                );
                failures += 1;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                println!(
                    "[falha] Não foi possível inspecionar journal de rotação em {}.",
                    journal_dir.display()
                );
                failures += 1;
            }
        }
    }
    match config.encryption_key() {
        Ok(key) => {
            println!("[ok] Chave de criptografia: configurada (32 bytes)");
            if let Some(ref safe_data_dir) = validated_data_dir {
                match ops::inspect_state(safe_data_dir, Some(&key)) {
                    Ok(summary) if !summary.exists => {
                        println!(
                            "[ok] Estado persistido ({}): nenhum estado salvo (instalação nova)",
                            summary.path.display()
                        );
                    }
                    Ok(summary) if summary.decryptable == Some(true) => {
                        let schema = summary.schema_version.unwrap_or(SCHEMA_VERSION);
                        let path = summary.path.display();
                        let revision = summary.revision.as_deref().unwrap_or("(ausente)");
                        if schema > SCHEMA_VERSION {
                            println!(
                                "[falha] Estado persistido ({path}): cifrado AES-256-GCM, \
                                 schema futuro {schema} > {SCHEMA_VERSION}; o servidor bloqueará \
                                 leitura/escrita até o ATRIUM ser atualizado"
                            );
                            failures += 1;
                        } else if schema < SCHEMA_VERSION {
                            println!(
                                "[aviso] Estado persistido ({path}): cifrado AES-256-GCM, \
                                 schema {schema} < {SCHEMA_VERSION} será migrado no próximo boot \
                                 (backup pré-migração automático), revisão {revision}"
                            );
                        } else {
                            println!(
                                "[ok] Estado persistido ({path}): cifrado AES-256-GCM, \
                                 schema {schema}, revisão {revision}"
                            );
                        }
                    }
                    Ok(summary) => {
                        println!(
                            "[falha] Estado persistido ({}): não foi possível abrir o conteúdo com a chave configurada",
                            summary.path.display()
                        );
                        failures += 1;
                    }
                    Err(atrium_server::ports::StateRepositoryError::PayloadTooLarge { .. }) => {
                        println!(
                            "[falha] Estado persistido ({}): arquivo acima do limite de inspeção",
                            safe_data_dir.join(APP_STATE_FILE_NAME).display()
                        );
                        failures += 1;
                    }
                    Err(_) => {
                        println!(
                            "[falha] Estado persistido ({}): arquivo inválido ou corrompido",
                            safe_data_dir.join(APP_STATE_FILE_NAME).display()
                        );
                        failures += 1;
                    }
                }
            }
        }
        Err(error) => {
            println!("[falha] Chave de criptografia: {error}");
            failures += 1;
        }
    }
    if print_check(
        &format!("Diretório de dados ({})", config.data_dir.display()),
        check_data_directory(&config.data_dir),
    ) {
        failures += 1;
    }
    if print_check(
        &format!("Diretório de estáticos ({})", config.static_dir.display()),
        check_static_directory(&config.static_dir),
    ) {
        failures += 1;
    }
    if print_check(
        &format!("Porta ({})", config.bind_addr),
        check_port(config.bind_addr),
    ) {
        failures += 1;
    }
    if failures == 0 {
        println!("Diagnóstico concluído sem falhas.");
        ExitCode::SUCCESS
    } else {
        println!("Diagnóstico concluído com {failures} falha(s).");
        ExitCode::from(1)
    }
}

fn load_encryption_key(operation: &str) -> Result<EncryptionKey, ExitCode> {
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

fn run_state_inspect(args: StateInspectArgs) -> ExitCode {
    let raw_data_dir = args
        .data_dir
        .unwrap_or_else(atrium_server::default_data_dir);
    let data_dir = match common::reject_data_dir_symlink(&raw_data_dir) {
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
    match ops::inspect_state(&data_dir, key.as_ref()) {
        Ok(summary) => {
            println!("Diretório de dados: {}", data_dir.display());
            println!("Arquivo de estado: {}", summary.path.display());
            if !summary.exists {
                println!("Situação: nenhum estado salvo (instalação nova).");
                return ExitCode::SUCCESS;
            }
            println!(
                "Schema: {}",
                summary
                    .schema_version
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| SCHEMA_VERSION.to_string())
            );
            println!(
                "Revisão: {}",
                summary.revision.as_deref().unwrap_or("(ausente)")
            );
            println!(
                "Atualizado em: {}",
                summary
                    .updated_at
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .unwrap_or("(não informado)")
            );
            println!(
                "Estado presente: {}",
                if summary.state_present { "sim" } else { "não" }
            );
            println!("Tamanho do arquivo: {} bytes", summary.file_bytes);
            if summary.legacy_envelope {
                println!("Envelope: legado de tenant (será regravado no formato atual)");
            } else {
                println!("Envelope: cifrado AES-256-GCM (formato atual)");
                if let Some(algorithm) = &summary.algorithm {
                    println!("Algoritmo: {algorithm}");
                }
                if let Some(app_version) = &summary.app_version {
                    println!("Versão do app: {app_version}");
                }
            }
            match summary.decryptable {
                Some(true) => println!("Decifrável com a chave configurada: sim"),
                Some(false) => println!("Decifrável com a chave configurada: não"),
                None => {
                    println!("Decifrável com a chave configurada: não verificada (chave ausente)")
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            let detail = match error {
                atrium_server::ports::StateRepositoryError::Corrupt => {
                    "arquivo inválido ou corrompido"
                }
                atrium_server::ports::StateRepositoryError::PayloadTooLarge { .. } => {
                    "arquivo de estado excede o limite de inspeção"
                }
                _ => "não foi possível ler o arquivo de estado",
            };
            eprintln!(
                "[falha] {detail} em {}.",
                data_dir.join(APP_STATE_FILE_NAME).display()
            );
            ExitCode::from(1)
        }
    }
}

fn report_ops_error(prefix: &str, error: &ops::OpsError) {
    if let Some(pid) = error.locked_holder_pid() {
        eprintln!("[ATRIUM_INSTANCE_LOCKED] pid={pid}");
    }
    eprintln!("[falha] {prefix}: {error}");
}

fn run_state_migrate(args: StateMigrateArgs) -> ExitCode {
    let raw_data_dir = args
        .data_dir
        .unwrap_or_else(atrium_server::default_data_dir);
    let data_dir = match common::reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match load_encryption_key("executar o boot/migração do estado") {
        Ok(key) => key,
        Err(code) => return code,
    };
    match ops::migrate_state(
        &data_dir,
        key,
        env!("CARGO_PKG_VERSION"),
        Default::default(),
    ) {
        Ok(report) => {
            println!("Diretório de dados: {}", data_dir.display());
            println!("Status do store: {}", report.status);
            match (report.from_version, report.to_version) {
                (Some(from), Some(to)) => {
                    println!("Migração de schema: {from} -> {to}");
                    println!(
                        "Passos aplicados: {}",
                        if report.migrations_applied.is_empty() {
                            "nenhum".to_string()
                        } else {
                            report.migrations_applied.join(", ")
                        }
                    );
                }
                _ => println!("Migração de schema: nenhuma pendente"),
            }
            if let Some(revision) = report.revision.as_deref() {
                println!("Revisão: {revision}");
            }
            if let Some(updated_at) = report.updated_at.as_deref() {
                println!("Atualizado em: {updated_at}");
            }
            if let Some(reason) = report.recovery_reason.as_deref() {
                eprintln!("[falha] Recuperação exigida: {reason}");
                if let Some(message) = report.recovery_message.as_deref() {
                    eprintln!("{message}");
                }
            }
            if report.status == "READY" || report.status == "NEW_INSTALL" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(error) => {
            report_ops_error("Não foi possível migrar/abrir o estado", &error);
            ExitCode::from(1)
        }
    }
}

fn run_backup_create(args: BackupCreateArgs) -> ExitCode {
    let raw_data_dir = args
        .data_dir
        .unwrap_or_else(atrium_server::default_data_dir);
    let data_dir = match common::reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match load_encryption_key("criar backup") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let created_by = args.created_by.as_deref().unwrap_or("atrium-cli");
    match ops::create_backup_file(
        &data_dir,
        key,
        env!("CARGO_PKG_VERSION"),
        Default::default(),
        created_by,
    ) {
        Ok(summary) => {
            println!("Backup criado: {}", summary.file_name);
            println!("Caminho: {}", summary.path.display());
            println!("Tamanho: {} bytes", summary.size_bytes);
            println!("Criado em: {}", summary.created_at);
            if let Some(checksum) = summary.checksum.as_deref() {
                println!("Checksum SHA-256: {checksum}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_ops_error("Não foi possível criar o backup", &error);
            ExitCode::from(1)
        }
    }
}

fn run_backup_list(args: BackupListArgs) -> ExitCode {
    let raw_data_dir = args
        .data_dir
        .unwrap_or_else(atrium_server::default_data_dir);
    let data_dir = match common::reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    match ops::list_backup_files(&data_dir) {
        Ok(backups) => {
            println!("Diretório de dados: {}", data_dir.display());
            if backups.is_empty() {
                println!("Nenhum backup encontrado.");
            } else {
                for backup in backups {
                    println!("{} ({} bytes)", backup.file_name, backup.size_bytes);
                }
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_ops_error("Não foi possível listar backups", &error);
            ExitCode::from(1)
        }
    }
}

fn run_backup_restore(args: BackupRestoreArgs) -> ExitCode {
    let raw_data_dir = args
        .data_dir
        .unwrap_or_else(atrium_server::default_data_dir);
    let data_dir = match common::reject_data_dir_symlink(&raw_data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    let key = match load_encryption_key("restaurar backup") {
        Ok(key) => key,
        Err(code) => return code,
    };
    let actor = args.actor.as_deref().unwrap_or("atrium-cli");
    let result = match (args.file.as_deref(), args.path.as_deref()) {
        (Some(file), None) => ops::restore_backup_by_name(
            &data_dir,
            key,
            env!("CARGO_PKG_VERSION"),
            Default::default(),
            file,
            actor,
        ),
        (None, Some(path)) => ops::restore_backup_from_path(
            &data_dir,
            key,
            env!("CARGO_PKG_VERSION"),
            Default::default(),
            path,
            actor,
        ),
        _ => {
            eprintln!("[falha] Informe --file (nome em backups/) ou --path (arquivo externo).");
            return ExitCode::from(1);
        }
    };
    match result {
        Ok(outcome) => {
            println!("Backup restaurado.");
            println!("Revisão: {}", outcome.revision);
            println!("Schema: {}", outcome.schema_version);
            println!("Atualizado em: {}", outcome.updated_at);
            if let Some(from) = outcome.migrated_from {
                println!("Migrado do schema: {from}");
            }
            if let Some(snapshot) = outcome.safety_snapshot.as_deref() {
                println!("Snapshot pré-restauração: {snapshot}");
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            report_ops_error("Não foi possível restaurar o backup", &error);
            ExitCode::from(1)
        }
    }
}

async fn run_serve(args: ServeArgs) -> ExitCode {
    let mut config = match config_with_overrides(
        args.host,
        args.port,
        args.data_dir.as_deref(),
        args.static_dir.as_deref(),
    ) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Configuração inválida: {error}");
            return ExitCode::from(2);
        }
    };
    config.data_dir = match common::reject_data_dir_symlink(&config.data_dir) {
        Ok(path) => path,
        Err(code) => return code,
    };
    match atrium_server::serve(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is_addr_in_use() => {
            eprintln!("[ATRIUM_PORT_IN_USE] {error}");
            ExitCode::from(98)
        }
        Err(error) if error.locked_holder_pid().is_some() => {
            if let Some(pid) = error.locked_holder_pid() {
                eprintln!("[ATRIUM_INSTANCE_LOCKED] pid={pid}");
            }
            eprintln!("{error}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("Não foi possível executar o servidor: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    /// Encerrado no meio, o `doctor` deixa a sonda na pasta de dados.
    #[test]
    fn sonda_do_doctor_e_reconhecida_pelo_instalador() {
        let dir = tempfile::tempdir().expect("pasta");
        std::fs::write(dir.path().join(super::doctor_probe_name()), "").expect("sonda");
        let kept = atrium_installer::unrecognized_data_files(dir.path()).expect("lê");
        assert!(kept.is_empty(), "{kept:?}");
    }
}
