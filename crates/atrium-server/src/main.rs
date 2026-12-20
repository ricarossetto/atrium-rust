//! Binário `atrium-server`: sobe o servidor HTTP com a configuração do ambiente.

use std::process::ExitCode;

use atrium_server::{serve, ServerConfig};

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    if matches!(std::env::args().nth(1).as_deref(), Some("--version" | "-V")) {
        println!("atrium-server {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let config = match ServerConfig::from_env() {
        Ok(config) => config,
        Err(error) => {
            eprintln!("Configuração inválida: {error}");
            return ExitCode::from(2);
        }
    };
    match serve(config).await {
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
