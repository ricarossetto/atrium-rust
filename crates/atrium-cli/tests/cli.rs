use std::fs;
use std::net::TcpListener;
use std::process::Command;

use atrium_server::{FileStateRepository, StateRepository, STATE_FILE_NAME};
use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_atrium");

fn clean_command() -> Command {
    let mut command = Command::new(BIN);
    for key in [
        "ATRIUM_HOST",
        "ATRIUM_PORT",
        "PORT",
        "ATRIUM_DATA_DIR",
        "JURISFLOW_DATA_DIR",
        "KELLER_DATA_DIR",
        "ATRIUM_STATIC_DIR",
        "ATRIUM_UI_DIR",
        "ATRIUM_SECURE_COOKIE",
        "ATRIUM_MAX_STATE_BYTES",
        "ATRIUM_COMMIT_SHA",
        "COMMIT_SHA",
        "GIT_SHA",
        "ATRIUM_ENV",
    ] {
        command.env_remove(key);
    }
    command
}

fn combined(output: &std::process::Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn help_e_version_em_portugues() {
    let root_help = clean_command()
        .arg("--help")
        .output()
        .expect("executa atrium --help");
    assert!(root_help.status.success());
    let stdout = String::from_utf8_lossy(&root_help.stdout);
    assert!(stdout.contains("ATRIUM — operação local"));
    assert!(stdout.contains("Uso:"));
    assert!(stdout.contains("Comandos:"));
    assert!(stdout.contains("Opções:"));
    assert!(stdout.contains("version"));
    assert!(stdout.contains("doctor"));
    assert!(stdout.contains("serve"));
    assert!(stdout.contains("state"));
    assert!(!stdout.contains("Usage:"));
    assert!(!stdout.contains("Commands:"));
    assert!(!stdout.contains("Print this message"));

    let state_help = clean_command()
        .args(["state", "--help"])
        .output()
        .expect("executa atrium state --help");
    assert!(state_help.status.success());
    let stdout = String::from_utf8_lossy(&state_help.stdout);
    assert!(stdout.contains("Uso:"));
    assert!(stdout.contains("Comandos:"));
    assert!(stdout.contains("inspect"));
    assert!(stdout.contains("Opções:"));
    assert!(!stdout.contains("Usage:"));
    assert!(!stdout.contains("Options:"));

    let inspect_help = clean_command()
        .args(["state", "inspect", "--help"])
        .output()
        .expect("executa atrium state inspect --help");
    assert!(inspect_help.status.success());
    let stdout = String::from_utf8_lossy(&inspect_help.stdout);
    assert!(stdout.contains("Uso:"));
    assert!(stdout.contains("Opções:"));
    assert!(stdout.contains("--data-dir"));
    assert!(stdout.contains("metadados"));
    assert!(!stdout.contains("Usage:"));
    assert!(!stdout.contains("Options:"));

    let serve_help = clean_command()
        .args(["serve", "--help"])
        .output()
        .expect("executa atrium serve --help");
    assert!(serve_help.status.success());
    let stdout = String::from_utf8_lossy(&serve_help.stdout);
    assert!(stdout.contains("Uso:"));
    assert!(stdout.contains("Opções:"));
    assert!(stdout.contains("--host"));
    assert!(stdout.contains("--port"));
    assert!(stdout.contains("--data-dir"));
    assert!(stdout.contains("--static-dir"));
    assert!(!stdout.contains("Usage:"));
    assert!(!stdout.contains("Options:"));

    let version_flag = clean_command()
        .arg("--version")
        .output()
        .expect("executa atrium --version");
    assert!(version_flag.status.success());
    let stdout = String::from_utf8_lossy(&version_flag.stdout);
    assert!(stdout.contains(&format!("atrium {}", env!("CARGO_PKG_VERSION"))));

    let version = clean_command()
        .arg("version")
        .output()
        .expect("executa atrium version");
    assert!(version.status.success());
    let stdout = String::from_utf8_lossy(&version.stdout);
    assert!(stdout.contains(&format!("atrium {}", env!("CARGO_PKG_VERSION"))));
    assert!(stdout.contains("schema de estado: 12"));
}

#[test]
fn doctor_ok_invalido_porta_ocupada_e_avisos() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    let static_dir = temp.path().join("ui");
    fs::create_dir_all(&data_dir).expect("data dir");
    fs::create_dir_all(&static_dir).expect("ui dir");

    let ok = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_HOST", "127.0.0.1")
        .env("ATRIUM_PORT", "0")
        .output()
        .expect("executa atrium doctor");
    assert!(
        ok.status.success(),
        "doctor deveria passar: {}",
        combined(&ok)
    );
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("ATRIUM — diagnóstico local"));
    assert!(stdout.contains("Schema de estado: 12"));
    assert!(stdout.contains("Diretório de dados"));
    assert!(stdout.contains("existe e é gravável"));
    assert!(stdout.contains("Diretório de estáticos"));
    assert!(stdout.contains("Porta (127.0.0.1:0)"));
    assert!(stdout.contains("disponível"));
    assert!(stdout.contains("sem falhas"));

    let invalid_port = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_PORT", "nao-e-numero")
        .output()
        .expect("executa atrium doctor com porta inválida");
    assert!(!invalid_port.status.success());
    assert_eq!(invalid_port.status.code(), Some(1));
    let output = combined(&invalid_port);
    assert!(output.contains("Porta inválida"));
    assert!(output.contains("nao-e-numero"));

    let listener = TcpListener::bind("127.0.0.1:0").expect("porta efêmera");
    let occupied_port = listener.local_addr().expect("endereço").port();
    let occupied = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_PORT", occupied_port.to_string())
        .output()
        .expect("executa atrium doctor com porta ocupada");
    drop(listener);
    assert!(!occupied.status.success());
    assert_eq!(occupied.status.code(), Some(1));
    let output = combined(&occupied);
    assert!(output.contains("já está em uso"));
    assert!(output.contains("[falha] Porta"));

    let missing_dir = temp.path().join("data-nova");
    let missing = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &missing_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_PORT", "0")
        .output()
        .expect("executa atrium doctor com diretório ausente");
    assert!(
        missing.status.success(),
        "diretório ausente é aviso: {}",
        combined(&missing)
    );
    let stdout = String::from_utf8_lossy(&missing.stdout);
    assert!(stdout.contains("[aviso]"));
    assert!(stdout.contains("será criado ao iniciar o servidor"));

    let file_as_dir = temp.path().join("arquivo-solto");
    fs::write(&file_as_dir, b"nao-e-diretorio").expect("arquivo");
    let not_a_dir = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &file_as_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_PORT", "0")
        .output()
        .expect("executa atrium doctor com arquivo no lugar do diretório");
    assert!(!not_a_dir.status.success());
    assert!(combined(&not_a_dir).contains("não é um diretório"));
}

#[test]
fn state_inspect_mostra_metadados_sem_conteudo_sensivel() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let state_path = data_dir.join(STATE_FILE_NAME);
    let repository = FileStateRepository::new(&state_path);
    let secret = "CONTEUDO-SINTETICO-NAO-EXIBIR";
    let saved = repository
        .save(
            None,
            json!({
                "schemaVersion": 12,
                "settings": { "officeName": secret },
                "tasks": [{ "id": "t-1", "title": secret }],
            }),
        )
        .expect("grava estado sintético");
    let revision = saved.revision.expect("revisão");

    let inspect = clean_command()
        .args(["state", "inspect", "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("executa atrium state inspect");
    assert!(
        inspect.status.success(),
        "inspect deveria passar: {}",
        combined(&inspect)
    );
    let stdout = String::from_utf8_lossy(&inspect.stdout);
    assert!(stdout.contains("Schema: 12"));
    assert!(stdout.contains(&format!("Revisão: {revision}")));
    assert!(stdout.contains("Atualizado em:"));
    assert!(stdout.contains("Estado presente: sim"));
    assert!(stdout.contains("Tamanho do arquivo:"));
    assert!(!stdout.contains(secret));
    assert!(!stdout.contains("officeName"));
    assert!(!stdout.contains("tasks"));

    let via_env = clean_command()
        .args(["state", "inspect"])
        .env("ATRIUM_DATA_DIR", &data_dir)
        .output()
        .expect("executa atrium state inspect via ambiente");
    assert!(via_env.status.success());
    let stdout_env = String::from_utf8_lossy(&via_env.stdout);
    assert!(stdout_env.contains(&format!("Revisão: {revision}")));
    assert!(!stdout_env.contains(secret));

    let empty_dir = temp.path().join("vazio");
    fs::create_dir_all(&empty_dir).expect("vazio");
    let missing = clean_command()
        .args(["state", "inspect", "--data-dir"])
        .arg(&empty_dir)
        .output()
        .expect("executa inspect sem estado");
    assert!(missing.status.success());
    let stdout_missing = String::from_utf8_lossy(&missing.stdout);
    assert!(stdout_missing.contains("nenhum estado salvo"));
    assert!(stdout_missing.contains("instalação nova"));

    let corrupt_dir = temp.path().join("corrompido");
    fs::create_dir_all(&corrupt_dir).expect("corrompido");
    fs::write(corrupt_dir.join(STATE_FILE_NAME), b"isto-nao-e-json").expect("arquivo corrompido");
    let corrupt = clean_command()
        .args(["state", "inspect", "--data-dir"])
        .arg(&corrupt_dir)
        .output()
        .expect("executa inspect corrompido");
    assert!(!corrupt.status.success());
    assert_eq!(corrupt.status.code(), Some(1));
    let output = combined(&corrupt);
    assert!(output.contains("corrompido"));
    assert!(!output.contains("isto-nao-e-json"));
}

#[test]
fn serve_porta_em_uso_retorna_codigo_98() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    let static_dir = temp.path().join("ui");
    let listener = TcpListener::bind("127.0.0.1:0").expect("porta efêmera");
    let port = listener.local_addr().expect("endereço").port();
    let output = clean_command()
        .arg("serve")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_HOST", "127.0.0.1")
        .env("ATRIUM_PORT", port.to_string())
        .output()
        .expect("executa atrium serve");
    drop(listener);
    assert_eq!(
        output.status.code(),
        Some(98),
        "saída: {}",
        combined(&output)
    );
    let combined_output = combined(&output);
    assert!(combined_output.contains("ATRIUM_PORT_IN_USE"));
    assert!(
        data_dir.is_dir(),
        "serve cria o diretório de dados antes de escutar"
    );

    let invalid = clean_command()
        .arg("serve")
        .env("ATRIUM_PORT", "nao-e-numero")
        .output()
        .expect("executa atrium serve inválido");
    assert_eq!(invalid.status.code(), Some(2));
    assert!(combined(&invalid).contains("Configuração inválida"));
    assert!(combined(&invalid).contains("Porta inválida"));
}
