//! CLI `atrium` para operação local (inspeção de estado, diagnóstico e
//! inicialização do servidor). Usa a biblioteca `atrium-server` sem duplicar
//! regras de rede, sessão ou persistência.

use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_server::{ConfigError, ServerConfig, SCHEMA_VERSION};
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
            ExitCode::SUCCESS
        }
        Commands::Doctor => run_doctor(),
        Commands::Serve(args) => run_serve(args).await,
        Commands::State(StateCommands::Inspect(args)) => run_state_inspect(args),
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

fn check_data_directory(path: &Path) -> Check {
    match std::fs::metadata(path) {
        Ok(metadata) => {
            if !metadata.is_dir() {
                return Check::Fail("existe, mas não é um diretório".to_string());
            }
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0);
            let probe = path.join(format!(".atrium-doctor-{}-{nonce}", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&probe)
            {
                Ok(_) => {
                    let _ = std::fs::remove_file(&probe);
                    Check::Ok("existe e é gravável".to_string())
                }
                Err(_) => Check::Fail("existe, mas não foi possível gravar".to_string()),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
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

fn run_state_inspect(args: StateInspectArgs) -> ExitCode {
    let data_dir = args
        .data_dir
        .unwrap_or_else(atrium_server::default_data_dir);
    match atrium_server::inspect_state_file(&data_dir) {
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
            ExitCode::SUCCESS
        }
        Err(error) => {
            let detail = match error {
                atrium_server::ports::StateRepositoryError::Corrupt => {
                    "arquivo inválido ou corrompido"
                }
                _ => "não foi possível ler o arquivo de estado",
            };
            eprintln!(
                "[falha] {detail} em {}.",
                data_dir.join(atrium_server::STATE_FILE_NAME).display()
            );
            ExitCode::from(1)
        }
    }
}

async fn run_serve(args: ServeArgs) -> ExitCode {
    let config = match config_with_overrides(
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
    match atrium_server::serve(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if error.is_addr_in_use() => {
            eprintln!("[ATRIUM_PORT_IN_USE] {error}");
            ExitCode::from(98)
        }
        Err(error) => {
            eprintln!("Não foi possível executar o servidor: {error}");
            ExitCode::FAILURE
        }
    }
}
