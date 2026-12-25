use std::fs;
use std::net::TcpListener;
use std::process::Command;

use atrium_server::{ServerConfig, StateRepository, StorageStateRepository, APP_STATE_FILE_NAME};
use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_atrium");
const TEST_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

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
        "ATRIUM_ENCRYPTION_KEY",
        "AUTH_ENCRYPTION_KEY",
        "ATRIUM_SESSION_SECRET",
        "AUTH_SESSION_SECRET",
        "ATRIUM_BOOT_TOKEN",
        "SETUP_BOOTSTRAP_TOKEN",
        "ATRIUM_SETUP_BOOTSTRAP_TOKEN",
    ] {
        command.env_remove(key);
    }
    command
}

fn test_key() -> atrium_server::EncryptionKey {
    ServerConfig::new("dados-sinteticos", "ui-sintetica")
        .with_encryption_key(TEST_KEY)
        .expect("chave sintética")
        .encryption_key()
        .expect("chave sintética abre")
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
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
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
    assert!(stdout.contains("Chave de criptografia: configurada"));
    assert!(stdout.contains("Nenhum estado salvo") || stdout.contains("nenhum estado salvo"));
    assert!(stdout.contains("Diretório de dados"));
    assert!(stdout.contains("existe e é gravável"));
    assert!(stdout.contains("Diretório de estáticos"));
    assert!(stdout.contains("Porta (127.0.0.1:0)"));
    assert!(stdout.contains("disponível"));
    assert!(stdout.contains("sem falhas"));

    let missing_key = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_PORT", "0")
        .output()
        .expect("executa atrium doctor sem chave");
    assert!(!missing_key.status.success());
    assert_eq!(missing_key.status.code(), Some(1));
    let output = combined(&missing_key);
    assert!(output.contains("Chave de criptografia"));
    assert!(output.contains("ATRIUM_ENCRYPTION_KEY"));

    let invalid_port = clean_command()
        .arg("doctor")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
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
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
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
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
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
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .env("ATRIUM_PORT", "0")
        .output()
        .expect("executa atrium doctor com arquivo no lugar do diretório");
    assert!(!not_a_dir.status.success());
    assert!(combined(&not_a_dir).contains("não é um diretório"));
}

#[test]
fn state_inspect_mostra_metadados_do_store_real_sem_conteudo_sensivel() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let secret = "CONTEUDO-SINTETICO-NAO-EXIBIR";
    let repository =
        StorageStateRepository::new(&data_dir, test_key(), "0.1.0-sintetico", Default::default())
            .expect("store real");
    repository.init().expect("init real");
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
    assert!(data_dir.join(APP_STATE_FILE_NAME).is_file());
    assert!(!data_dir.join("state.reference.json").exists());

    let inspect = clean_command()
        .args(["state", "inspect", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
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
    assert!(stdout.contains("cifrado AES-256-GCM"));
    assert!(stdout.contains("Decifrável com a chave configurada: sim"));
    assert!(!stdout.contains(secret));
    assert!(!stdout.contains("officeName"));
    assert!(!stdout.contains("tasks"));

    let via_env = clean_command()
        .args(["state", "inspect"])
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa atrium state inspect via ambiente");
    assert!(via_env.status.success());
    let stdout_env = String::from_utf8_lossy(&via_env.stdout);
    assert!(stdout_env.contains(&format!("Revisão: {revision}")));
    assert!(!stdout_env.contains(secret));

    let without_key = clean_command()
        .args(["state", "inspect", "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("executa inspect sem chave");
    assert!(without_key.status.success());
    let stdout_no_key = String::from_utf8_lossy(&without_key.stdout);
    assert!(stdout_no_key.contains(&format!("Revisão: {revision}")));
    assert!(stdout_no_key.contains("não verificada"));
    assert!(!stdout_no_key.contains(secret));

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
    fs::write(corrupt_dir.join(APP_STATE_FILE_NAME), b"isto-nao-e-json")
        .expect("arquivo corrompido");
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
fn state_migrate_e_backup_create_list_restore_reais() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let repository =
        StorageStateRepository::new(&data_dir, test_key(), "0.1.0-sintetico", Default::default())
            .expect("store real");
    repository.init().expect("init real");
    let original_marker = "MARCADOR-BACKUP-SINTETICO";
    let saved = repository
        .save(
            None,
            json!({
                "schemaVersion": 12,
                "settings": { "officeName": original_marker },
                "tasks": [],
            }),
        )
        .expect("grava estado inicial");
    let revision1 = saved.revision.expect("revisão 1");

    let migrate = clean_command()
        .args(["state", "migrate", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa state migrate");
    assert!(
        migrate.status.success(),
        "migrate deveria passar: {}",
        combined(&migrate)
    );
    let stdout = String::from_utf8_lossy(&migrate.stdout);
    assert!(stdout.contains("Status do store: READY"));
    assert!(stdout.contains("nenhuma pendente"));
    assert!(!stdout.contains(original_marker));

    let created = clean_command()
        .args(["backup", "create", "--data-dir"])
        .arg(&data_dir)
        .args(["--created-by", "teste-sintetico"])
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa backup create");
    assert!(
        created.status.success(),
        "backup create deveria passar: {}",
        combined(&created)
    );
    let stdout = String::from_utf8_lossy(&created.stdout);
    assert!(stdout.contains("Backup criado:"));
    assert!(stdout.contains("Checksum SHA-256:"));
    assert!(!stdout.contains(original_marker));
    let backups_dir = data_dir.join("backups");
    let backup_files: Vec<String> = fs::read_dir(&backups_dir)
        .expect("backups dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".atrium-backup"))
        .collect();
    assert_eq!(backup_files.len(), 1);
    let backup_file = backup_files[0].clone();
    assert!(backup_file.starts_with("atrium-backup-"));

    let listed = clean_command()
        .args(["backup", "list", "--data-dir"])
        .arg(&data_dir)
        .output()
        .expect("executa backup list sem chave");
    assert!(listed.status.success(), "{}", combined(&listed));
    let stdout = String::from_utf8_lossy(&listed.stdout);
    assert!(stdout.contains(&backup_file));
    assert!(stdout.contains("bytes"));

    let changed = repository
        .save(
            Some(&revision1),
            json!({
                "schemaVersion": 12,
                "settings": { "officeName": "ALTERADO-DEPOIS-BACKUP" },
                "tasks": [],
            }),
        )
        .expect("grava estado alterado");
    assert_ne!(changed.revision.as_deref(), Some(revision1.as_str()));

    let restored = clean_command()
        .args(["backup", "restore", "--data-dir"])
        .arg(&data_dir)
        .args(["--file", &backup_file])
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa backup restore");
    assert!(
        restored.status.success(),
        "backup restore deveria passar: {}",
        combined(&restored)
    );
    let stdout = String::from_utf8_lossy(&restored.stdout);
    assert!(stdout.contains("Backup restaurado."));
    assert!(stdout.contains("Revisão:"));
    assert!(stdout.contains("Snapshot pré-restauração:"));
    assert!(!stdout.contains(original_marker));

    let loaded = repository
        .load()
        .expect("load pós-restore")
        .expect("estado");
    let loaded_state = loaded.state.expect("conteúdo do estado");
    assert_eq!(
        loaded_state["settings"]["officeName"],
        json!(original_marker)
    );
    assert_ne!(loaded.revision.as_deref(), Some(revision1.as_str()));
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
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .env("ATRIUM_BOOT_TOKEN", "token-sintetico-serve")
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
    assert!(!combined_output.contains("token-sintetico-serve"));
    assert!(
        data_dir.is_dir(),
        "serve cria o diretório de dados antes de escutar"
    );

    let missing_key = clean_command()
        .arg("serve")
        .env("ATRIUM_DATA_DIR", &data_dir)
        .env("ATRIUM_STATIC_DIR", &static_dir)
        .env("ATRIUM_HOST", "127.0.0.1")
        .env("ATRIUM_PORT", "0")
        .output()
        .expect("executa atrium serve sem chave");
    assert!(!missing_key.status.success());
    let output = combined(&missing_key);
    assert!(output.contains("ATRIUM_ENCRYPTION_KEY"));
    assert!(output.contains("ausente"));

    let invalid = clean_command()
        .arg("serve")
        .env("ATRIUM_PORT", "nao-e-numero")
        .output()
        .expect("executa atrium serve inválido");
    assert_eq!(invalid.status.code(), Some(2));
    assert!(combined(&invalid).contains("Configuração inválida"));
    assert!(combined(&invalid).contains("Porta inválida"));
}

#[test]
fn cli_de_escrita_adquire_lock_de_instancia_e_falha_com_marcador() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let lock = atrium_server::WorkspaceLock::acquire(&data_dir).expect("lock de instância");
    let pid = std::process::id();

    let migrate = clean_command()
        .args(["state", "migrate", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa state migrate com lock");
    assert!(!migrate.status.success());
    assert_eq!(migrate.status.code(), Some(1));
    let out_migrate = combined(&migrate);
    assert!(out_migrate.contains("[ATRIUM_INSTANCE_LOCKED] pid="));
    assert!(out_migrate.contains(&format!("pid={pid}")));
    assert!(out_migrate.contains("já está em execução"));
    assert!(!out_migrate.contains(TEST_KEY));

    let create = clean_command()
        .args(["backup", "create", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa backup create com lock");
    assert!(!create.status.success());
    assert_eq!(create.status.code(), Some(1));
    let out_create = combined(&create);
    assert!(out_create.contains("[ATRIUM_INSTANCE_LOCKED] pid="));
    assert!(out_create.contains(&format!("pid={pid}")));
    assert!(!out_create.contains(TEST_KEY));

    let restore = clean_command()
        .args(["backup", "restore", "--data-dir"])
        .arg(&data_dir)
        .args(["--file", "atrium-backup-inexistente.atrium-backup"])
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa backup restore com lock");
    assert!(!restore.status.success());
    assert_eq!(restore.status.code(), Some(1));
    let out_restore = combined(&restore);
    assert!(out_restore.contains("[ATRIUM_INSTANCE_LOCKED] pid="));
    assert!(out_restore.contains(&format!("pid={pid}")));
    assert!(!out_restore.contains(TEST_KEY));

    drop(lock);
    let unlocked = clean_command()
        .args(["state", "migrate", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa state migrate sem lock");
    assert!(
        unlocked.status.success(),
        "migrate deveria liberar após soltar o lock: {}",
        combined(&unlocked)
    );
}

#[test]
fn backup_restore_sem_origem_e_falha_clara() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data dir");
    let output = clean_command()
        .args(["backup", "restore", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("executa backup restore sem origem");
    assert!(!output.status.success());
    assert_eq!(output.status.code(), Some(1));
    assert!(combined(&output).contains("--file"));
    assert!(combined(&output).contains("--path"));

    let list = clean_command()
        .args(["backup", "list", "--data-dir"])
        .arg(&data_dir)
        .env("ATRIUM_ENCRYPTION_KEY", TEST_KEY)
        .output()
        .expect("lista backups vazio");
    assert!(list.status.success());
    assert!(String::from_utf8_lossy(&list.stdout).contains("Nenhum backup encontrado."));
}

#[test]
fn update_status_sem_instalacao_explica_em_vez_de_erro_cru() {
    let temp = tempfile::tempdir().expect("tempdir");
    let install_dir = temp.path().join("sem-instalacao");
    let output = clean_command()
        .args(["update", "status", "--install-dir"])
        .arg(&install_dir)
        .output()
        .expect("executa update status sem instalação");
    assert!(!output.status.success());
    let text = combined(&output);
    assert!(
        text.contains("Nenhuma instalação do ATRIUM encontrada"),
        "mensagem clara ausente: {text}"
    );
    assert!(!text.contains("erro de E/S"), "erro cru vazou: {text}");
    assert!(!text.contains("os error"), "erro cru vazou: {text}");
}
