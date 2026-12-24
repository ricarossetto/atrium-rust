//! Testes de integração do lock de instância única por diretório de dados.

use atrium_security::{
    instance_guard_path, instance_lock_path, instance_takeover_path, InstanceLockOptions,
    SecurityError,
};
use atrium_storage::{FixedClock, StateStore, WorkspaceLock, WorkspacePaths};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;
use tempfile::TempDir;

const KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const EXTRA_WORKSPACE: &str = "ws-12345678-1234-1234-1234-123456789012";

fn key() -> atrium_security::EncryptionKey {
    atrium_security::EncryptionKey::from_base64(KEY_B64).expect("chave sintética")
}

fn store(directory: &Path, workspace_id: &str) -> StateStore {
    let clock = FixedClock::from_iso("2026-01-01T00:00:00.000Z").expect("iso");
    StateStore::for_workspace(directory, workspace_id, key(), "3.5.1")
        .expect("store")
        .with_clock(Arc::new(clock))
}

fn cleanup(data_directory: &Path) {
    let lock = instance_lock_path(data_directory);
    let guard = instance_guard_path(data_directory);
    let takeover = instance_takeover_path(data_directory);
    let _ = fs::remove_file(lock);
    let _ = fs::remove_file(guard);
    let _ = fs::remove_dir_all(takeover);
}

fn lock_first_line(lock_path: &Path) -> String {
    fs::read_to_string(lock_path)
        .expect("lock")
        .lines()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[test]
fn segundo_store_no_mesmo_diretorio_falha_com_pid_vivo() {
    let directory = TempDir::new().expect("tempdir");
    cleanup(directory.path());
    let first = store(directory.path(), "ws-default");
    let second = store(directory.path(), EXTRA_WORKSPACE);
    let lock_path = instance_lock_path(directory.path());

    let mut lock = first.acquire_instance_lock().expect("primeiro lock");
    assert_eq!(lock.pid(), i64::from(std::process::id()));
    assert_eq!(lock.lock_path(), lock_path.as_path());
    assert!(lock.is_held());
    assert_eq!(lock_first_line(&lock_path), std::process::id().to_string());
    assert!(fs::read_to_string(&lock_path)
        .expect("lock")
        .contains("atrium-instance-lock-v2"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&lock_path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "lock deve ser privado");
    }

    // Segundo store (inclusive de outro workspace, pois o lock é por raiz de
    // dados) falha de forma segura com o PID do dono vivo.
    let error = second
        .acquire_instance_lock()
        .expect_err("segundo lock deve falhar");
    assert!(
        matches!(
            error,
            SecurityError::InstanceLocked { holder_pid }
                if holder_pid == i64::from(std::process::id())
        ),
        "erro inesperado: {error:?}"
    );
    assert!(error
        .to_string()
        .contains("já está em execução neste diretório de dados"));
    assert_eq!(
        lock_first_line(&lock_path),
        std::process::id().to_string(),
        "tentativa recusada não pode mexer no lock"
    );
    assert!(!instance_takeover_path(directory.path()).exists());

    assert!(lock.release().expect("liberar"));
    assert!(!lock.is_held());
    assert!(!lock_path.exists());

    // Após liberar, um novo guard adquire normalmente.
    let mut second_lock = WorkspaceLock::acquire(directory.path()).expect("reaquirir");
    assert!(second_lock.is_held());
    assert!(!second_lock
        .release_with_token("token-errado")
        .expect("token errado"));
    assert!(second_lock.is_held());
    let token = second_lock.token().to_owned();
    assert!(second_lock
        .release_with_token(&token)
        .expect("token correto"));
    assert!(!lock_path.exists());
    cleanup(directory.path());
}

#[test]
fn token_local_e_liberacao_segura() {
    let directory = TempDir::new().expect("tempdir");
    cleanup(directory.path());
    let mut lock = WorkspaceLock::acquire(directory.path()).expect("lock");
    let token = lock.token().to_owned();
    assert_eq!(token.len(), 22);
    let debug = format!("{lock:?}");
    assert!(debug.contains("<redigido>"));
    assert!(!debug.contains(&token));
    // Substituição do arquivo por outro PID não é removida na liberação.
    let lock_path = instance_lock_path(directory.path());
    fs::write(&lock_path, "999999").expect("substituir");
    assert!(!lock.release().expect("não remove lock alheio"));
    assert_eq!(fs::read_to_string(&lock_path).expect("lock"), "999999");
    cleanup(directory.path());
}

#[cfg(target_os = "linux")]
#[test]
fn lock_orfao_e_recuperado_e_takeover_ocupado_falha_fechado() {
    let directory = TempDir::new().expect("tempdir");
    cleanup(directory.path());
    let lock_path = instance_lock_path(directory.path());
    let takeover = instance_takeover_path(directory.path());

    // PID inexistente: lock órfão é removido e recriado com o PID atual.
    fs::write(&lock_path, "4294967295").expect("lock órfão");
    let mut lock = WorkspaceLock::acquire_with_options(
        directory.path(),
        &InstanceLockOptions::new().with_owner("teste-sintetico"),
    )
    .expect("recuperar órfão");
    assert_eq!(lock.owner(), "teste-sintetico");
    assert_eq!(lock_first_line(&lock_path), std::process::id().to_string());
    assert!(fs::read_to_string(&lock_path)
        .expect("lock")
        .contains("atrium-instance-lock-v2"));
    assert!(!takeover.exists());
    assert!(lock.release().expect("liberar"));

    // Conteúdo sem PID verificável: falha fechado e preserva o lock.
    let fast = InstanceLockOptions::new().with_takeover_retries(2, Duration::from_millis(1));
    for invalid in ["", "abc", "0", "-12", "1.5"] {
        fs::write(&lock_path, invalid).expect("lock inválido");
        let error = WorkspaceLock::acquire_with_options(directory.path(), &fast)
            .expect_err("lock inválido");
        assert!(
            matches!(error, SecurityError::InstanceLockUnverifiable),
            "conteúdo {invalid:?}: {error:?}"
        );
        assert_eq!(fs::read_to_string(&lock_path).expect("lock"), invalid);
        assert!(!takeover.exists());
    }

    // Takeover ocupado: falha fechado após tentativas e não toca no lock.
    fs::write(&lock_path, "4294967295").expect("lock órfão");
    fs::create_dir(&takeover).expect("takeover");
    let error =
        WorkspaceLock::acquire_with_options(directory.path(), &fast).expect_err("takeover ocupado");
    assert!(matches!(error, SecurityError::InstanceLockUnavailable(_)));
    assert_eq!(lock_first_line(&lock_path), "4294967295");
    assert!(takeover.exists());
    cleanup(directory.path());
}

#[test]
fn lock_paths_sao_por_raiz_de_dados() {
    let first = TempDir::new().expect("tempdir 1");
    let second = TempDir::new().expect("tempdir 2");
    let paths_a = WorkspacePaths::resolve(first.path(), EXTRA_WORKSPACE).expect("paths a");
    let paths_b = WorkspacePaths::resolve(second.path(), "ws-default").expect("paths b");
    assert_eq!(
        atrium_storage::lock_path(paths_a.data_directory()),
        instance_lock_path(first.path())
    );
    assert_ne!(
        atrium_storage::lock_path(paths_a.data_directory()),
        atrium_storage::lock_path(paths_b.data_directory())
    );
    assert_eq!(atrium_storage::LOCK_FILE_PREFIX, "atrium-instance-");
}

/// Alvo do teste de lock entre processos reais: só executa quando o teste pai
/// define as variáveis de ambiente `ATRIUM_LOCK_CHILD_*`.
#[test]
fn filho_segura_lock_para_teste_de_processo() {
    let Ok(directory) = std::env::var("ATRIUM_LOCK_CHILD_DIR") else {
        return;
    };
    let ready = std::env::var("ATRIUM_LOCK_CHILD_READY").expect("ready path");
    let release = std::env::var("ATRIUM_LOCK_CHILD_RELEASE").expect("release path");
    let mut lock = WorkspaceLock::acquire(Path::new(&directory)).expect("lock do filho");
    assert!(lock.is_held());
    fs::write(&ready, b"ready").expect("sinalizar ready");
    for _ in 0..500 {
        if Path::new(&release).exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(lock.release().expect("liberar no filho"));
}

#[test]
fn segundo_processo_no_mesmo_diretorio_falha_fechado() {
    let directory = TempDir::new().expect("tempdir");
    cleanup(directory.path());
    let ready = directory.path().join("lock-ready");
    let release = directory.path().join("lock-release");
    let executable = std::env::current_exe().expect("test binary");
    let mut child = Command::new(executable)
        .arg("--exact")
        .arg("filho_segura_lock_para_teste_de_processo")
        .arg("--nocapture")
        .env("ATRIUM_LOCK_CHILD_DIR", directory.path())
        .env("ATRIUM_LOCK_CHILD_READY", &ready)
        .env("ATRIUM_LOCK_CHILD_RELEASE", &release)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn filho");

    let mut ready_seen = false;
    for _ in 0..500 {
        if ready.exists() {
            ready_seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !ready_seen {
        let _ = child.kill();
        let _ = child.wait();
        panic!("filho não sinalizou aquisição do lock");
    }
    let holder_pid = i64::from(child.id());
    let error = WorkspaceLock::acquire(directory.path()).expect_err("segundo processo");
    assert!(
        matches!(
            error,
            SecurityError::InstanceLocked { holder_pid: pid } if pid == holder_pid
        ),
        "erro inesperado: {error:?}"
    );
    assert_eq!(
        lock_first_line(&instance_lock_path(directory.path())),
        holder_pid.to_string()
    );
    fs::write(&release, b"release").expect("liberar filho");
    let status = child.wait().expect("aguardar filho");
    assert!(status.success(), "filho terminou com {status:?}");
    assert!(
        !instance_lock_path(directory.path()).exists(),
        "filho deve liberar o lock no Drop"
    );
    cleanup(directory.path());
}
