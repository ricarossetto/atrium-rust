//! Lock de instância entre processos reais: `%TEMP%` diferente, arquivos
//! removidos, encerramento forçado e convivência com a beta.1/beta.2.

use atrium_security::{instance_lock_path, InstanceLock, SecurityError};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use tempfile::{tempdir, TempDir};

/// Processo auxiliar: só age quando chamado pelos testes abaixo.
#[test]
fn auxiliar_segura_o_lock() {
    let Ok(data) = std::env::var("ATRIUM_TEST_LOCK_DATA") else {
        return;
    };
    let outcome = InstanceLock::acquire(Path::new(&data));
    let text = match &outcome {
        Ok(_) => "ok".to_string(),
        Err(SecurityError::InstanceLocked { holder_pid }) => format!("locked {holder_pid}"),
        Err(error) => format!("erro {error}"),
    };
    let result = PathBuf::from(std::env::var("ATRIUM_TEST_LOCK_RESULT").unwrap());
    fs::write(result.with_extension("tmp"), text).unwrap();
    fs::rename(result.with_extension("tmp"), &result).unwrap();
    if outcome.is_ok() {
        std::thread::sleep(Duration::from_secs(60));
    }
}

struct Contender {
    child: Child,
    outcome: String,
}

impl Drop for Contender {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn contend(root: &TempDir, data: &Path, temp: &Path, label: &str) -> Contender {
    let result = root.path().join(label);
    let mut contender = Contender {
        child: Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "auxiliar_segura_o_lock"])
            .env("ATRIUM_TEST_LOCK_DATA", data)
            .env("ATRIUM_TEST_LOCK_RESULT", &result)
            .env("TMPDIR", temp)
            .env("TEMP", temp)
            .env("TMP", temp)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
        outcome: String::new(),
    };
    for _ in 0..1000 {
        if let Ok(outcome) = fs::read_to_string(&result) {
            contender.outcome = outcome;
            return contender;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("processo auxiliar não respondeu");
}

fn fixture() -> (TempDir, PathBuf) {
    let root = tempdir().unwrap();
    fs::create_dir(root.path().join("t1")).unwrap();
    fs::create_dir(root.path().join("t2")).unwrap();
    let data = root.path().join("dados");
    fs::create_dir(&data).unwrap();
    (root, data)
}

#[test]
fn temp_diferente_nao_permite_segunda_instancia() {
    let (root, data) = fixture();
    let first = contend(&root, &data, &root.path().join("t1"), "r1");
    assert_eq!(first.outcome, "ok");
    let second = contend(&root, &data, &root.path().join("t2"), "r2");
    assert_eq!(second.outcome, format!("locked {}", first.child.id()));
}

#[test]
fn temp_inexistente_nao_impede_nem_enfraquece_a_trava() {
    let (root, data) = fixture();
    let first = contend(&root, &data, &root.path().join("ausente"), "r1");
    assert_eq!(first.outcome, "ok");
    let second = contend(&root, &data, &root.path().join("t2"), "r2");
    assert_eq!(second.outcome, format!("locked {}", first.child.id()));
}

#[cfg(unix)]
#[test]
fn apagar_os_arquivos_do_lock_nao_permite_segunda_instancia() {
    let (root, data) = fixture();
    let temp = root.path().join("t1");
    let first = contend(&root, &data, &temp, "r1");
    assert_eq!(first.outcome, "ok");
    for dir in [&temp, &data] {
        for entry in fs::read_dir(dir).unwrap() {
            fs::remove_file(entry.unwrap().path()).unwrap();
        }
    }
    let second = contend(&root, &data, &temp, "r2");
    assert_ne!(second.outcome, "ok");
}

#[test]
fn encerramento_forcado_libera_o_lock() {
    let (root, data) = fixture();
    let temp = root.path().join("t1");
    let mut first = contend(&root, &data, &temp, "r1");
    assert_eq!(first.outcome, "ok");
    first.child.kill().unwrap();
    first.child.wait().unwrap();
    assert_eq!(contend(&root, &data, &temp, "r2").outcome, "ok");
}

/// Lê o arquivo de `%TEMP%` como a beta.1/beta.2 faz.
fn beta2_pid(lock_file: &Path) -> Option<i64> {
    let content = fs::read_to_string(lock_file).unwrap();
    assert!(content.len() <= 64, "beta.2 lê no máximo 64 bytes");
    let text = content.trim();
    text.bytes()
        .all(|byte| byte.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

#[test]
fn beta2_reconhece_o_lock_novo_e_o_lock_novo_respeita_a_beta2() {
    let data = tempdir().unwrap();
    let compat = instance_lock_path(data.path());
    let lock = InstanceLock::acquire(data.path()).unwrap();
    assert_eq!(beta2_pid(&compat), Some(i64::from(std::process::id())));
    drop(lock);
    assert!(!compat.exists());

    // Uma beta.2 viva grava apenas o PID.
    fs::write(&compat, std::process::id().to_string()).unwrap();
    assert!(matches!(
        InstanceLock::acquire(data.path()),
        Err(SecurityError::InstanceLocked { .. })
    ));
    fs::remove_file(&compat).unwrap();
}

#[test]
fn sobra_do_lock_novo_e_recuperada_mesmo_com_pid_reutilizado() {
    let data = tempdir().unwrap();
    let compat = instance_lock_path(data.path());
    let lock = InstanceLock::acquire(data.path()).unwrap();
    let content = fs::read(&compat).unwrap();
    drop(lock);
    // Sobra de um processo morto cujo PID hoje é de um processo vivo (este).
    fs::write(&compat, content).unwrap();
    let lock = InstanceLock::acquire(data.path()).expect("recupera a sobra");
    drop(lock);
    assert!(!compat.exists());
}
