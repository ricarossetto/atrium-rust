//! Binário `atrium`: operação local do ATRIUM.

use std::process::ExitCode;

#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    atrium_cli::run().await
}
