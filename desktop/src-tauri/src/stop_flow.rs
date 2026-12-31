//! Estado compartilhado do shell e posse exclusiva da parada do servidor local.
//!
//! A retirada do `Child` e a confirmação de término ocorrem fora do mutex; a
//! posse exclusiva (`StopOwner`) permanece ativa até o término ser confirmado
//! ou a pendência ser publicada, impedindo que uma saída/atualização concorrente
//! apague `server.pid` e declare o servidor encerrado com o filho ainda vivo.

use std::fs;
use std::path::Path;
use std::process::Child;
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::boot_gate::{BootGate, ServerRecordState, StopOwner};
use crate::runtime_env::{self, DesktopPaths, SecretString};
use crate::startup::{ServerRecord, StartupStatus};

/// Estado da abertura e do servidor local desta sessão.
pub(crate) struct ShellState {
    pub child: Option<Child>,
    /// Token de criação do filho atual em `child` (usado se a parada falhar).
    pub child_creation: Option<u64>,
    /// Handle de filho cujo término não foi confirmado; preserva a identidade
    /// exata (evita matar PID reciclado) até o retry/limpeza.
    pub pending_child: Option<Child>,
    /// Token de criação do PID pendente vindo de server.pid ou do filho atual
    /// (sem handle em memória, ex.: após reabrir o app ou perder o handle).
    pub pending_creation: Option<u64>,
    /// Porta do filho pendente quando conhecida (para persistir recuperação).
    pub pending_port: Option<u16>,
    /// Registro de server.pid correspondente ao nosso filho/órfão assumido;
    /// só removemos o arquivo se ele ainda corresponder a este registro.
    pub owned_record: Option<ServerRecord>,
    pub status: StartupStatus,
    /// Porta da tentativa atual, quando há um servidor iniciado.
    pub port: Option<u16>,
    /// Token efêmero gerado por tentativa via CSPRNG e exigido no corpo de
    /// `/api/health` (nunca gravado em disco nem exibido em `Debug`).
    pub boot_token: Option<SecretString>,
    /// Coordenação testável de geração/busy/boot em andamento/bloqueio de update.
    pub gate: BootGate,
    /// Preferência do instalador: fechar a janela apenas esconde para a bandeja.
    pub minimize_to_tray: bool,
    /// `true` quando "Sair de verdade" foi pedido (não minimizar ao fechar).
    pub quitting: bool,
    /// `true` depois que a parada/persistência foi confirmada para sair.
    pub exit_prepared: bool,
    /// Sucesso da parada atual já emitido (uma única linha por ciclo do filho).
    pub stop_reported: bool,
}

impl ShellState {
    pub fn with_paths(paths: &DesktopPaths) -> Self {
        let log_path = paths.server_log_path().display().to_string();
        let gate = BootGate::with_record_path(&paths.server_record_path);
        Self {
            child: None,
            child_creation: None,
            pending_child: None,
            pending_creation: None,
            pending_port: None,
            owned_record: None,
            status: StartupStatus::starting(log_path, 0),
            port: None,
            boot_token: None,
            gate,
            minimize_to_tray: true,
            quitting: false,
            exit_prepared: false,
            stop_reported: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StopOutcome {
    pub all_stopped: bool,
    pub boot_worker_running: bool,
}

fn lock(state: &Mutex<ShellState>) -> MutexGuard<'_, ShellState> {
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn remove_record_checked(path: &Path) -> bool {
    match fs::remove_file(path) {
        Ok(()) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Remove server.pid somente se a ausência for confirmada ou se o conteúdo ainda
/// corresponder exatamente ao registro que este shell gravou/assumiu.
pub(crate) fn remove_owned_record_checked(path: &Path, expected: Option<ServerRecord>) -> bool {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
    };
    let Some(expected) = expected else {
        return false;
    };
    match ServerRecord::parse_strict(&text) {
        Ok(found) if found == expected => remove_record_checked(path),
        _ => false,
    }
}

/// Reconfirma e tenta encerrar o filho pendente usando o handle preservado (ou,
/// na falta dele, a identidade fornecida pelo chamador). Só limpa o registro se
/// o PID verificado ainda for o mesmo.
pub(crate) fn retry_pending_child_core(
    state: &Mutex<ShellState>,
    terminate: &mut dyn FnMut(&mut Child) -> bool,
    terminate_by_identity: &mut dyn FnMut(u32, Option<u64>) -> bool,
) -> bool {
    crate::boot_gate::confirm_unterminated_child(
        || lock(state).gate.unterminated_child(),
        |pid| {
            let pending_child = { lock(state).pending_child.take() };
            match pending_child {
                Some(mut child) => {
                    let ok = terminate(&mut child);
                    if !ok {
                        lock(state).pending_child = Some(child);
                    }
                    ok
                }
                None => {
                    let creation_token = lock(state).pending_creation;
                    terminate_by_identity(pid, creation_token)
                }
            }
        },
        |pid| {
            let mut guard = lock(state);
            if guard.gate.unterminated_child() == Some(pid) {
                guard.gate.clear_unterminated_child();
                guard.pending_creation = None;
                guard.pending_port = None;
                guard.gate.record_state = ServerRecordState::ConfirmedAbsent;
                true
            } else {
                false
            }
        },
    )
}

/// Para o servidor com a posse exclusiva já adquirida pelo chamador. Retira o
/// Child sob o lock, confirma o término fora dele e só então deixa a decisão
/// final remover `server.pid` e emitir a linha de sucesso.
pub(crate) fn stop_server_owned_core(
    state: &Mutex<ShellState>,
    wait_boot_worker: bool,
    terminate: &mut dyn FnMut(&mut Child) -> bool,
    retry_pending: &mut dyn FnMut() -> bool,
    log: &dyn Fn(&str),
) -> StopOutcome {
    let (child, child_creation, child_port) = {
        let mut guard = lock(state);
        guard.boot_token = None;
        let port = guard.port.take();
        (guard.child.take(), guard.child_creation.take(), port)
    };
    let mut all_stopped = true;
    if let Some(mut child) = child {
        let pid = child.id();
        if !terminate(&mut child) {
            all_stopped = false;
            let mut guard = lock(state);
            guard.gate.record_unterminated_child(pid);
            guard.pending_child = Some(child);
            guard.pending_creation = child_creation.or(guard.pending_creation);
            guard.pending_port = child_port.or(guard.pending_port);
            drop(guard);
            log(&format!(
                "Aviso: o servidor local (processo {pid}) não confirmou término."
            ));
        }
    }
    if wait_boot_worker {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let running = lock(state).gate.boot_running;
            if !running {
                break;
            }
            if Instant::now() >= deadline {
                all_stopped = false;
                log("Aviso: worker de abertura não terminou em 10 s após cancelamento para saída/atualização.");
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        // Um worker cancelado não deve mais deixar filho; garante a limpeza caso
        // tenha atribuído o filho pouco antes da troca de geração.
        let (late_child, late_creation, late_port) = {
            let mut guard = lock(state);
            (
                guard.child.take(),
                guard.child_creation.take(),
                guard.port.take(),
            )
        };
        if let Some(mut child) = late_child {
            let pid = child.id();
            if !terminate(&mut child) {
                all_stopped = false;
                let mut guard = lock(state);
                guard.gate.record_unterminated_child(pid);
                guard.pending_child = Some(child);
                guard.pending_creation = late_creation.or(guard.pending_creation);
                guard.pending_port = late_port.or(guard.pending_port);
                drop(guard);
                log(&format!(
                    "Aviso: servidor tardio (processo {pid}) não confirmou término."
                ));
            }
        }
    }
    // Se o worker terminou depois do timeout, recolhe filho tardio que tenha
    // sido atribuído nesse intervalo antes de avaliar a parada.
    if !lock(state).gate.boot_running {
        let (late_child, late_creation, late_port) = {
            let mut guard = lock(state);
            (
                guard.child.take(),
                guard.child_creation.take(),
                guard.port.take(),
            )
        };
        if let Some(mut child) = late_child {
            let pid = child.id();
            if !terminate(&mut child) {
                all_stopped = false;
                let mut guard = lock(state);
                guard.gate.record_unterminated_child(pid);
                guard.pending_child = Some(child);
                guard.pending_creation = late_creation.or(guard.pending_creation);
                guard.pending_port = late_port.or(guard.pending_port);
                drop(guard);
                log(&format!(
                    "Aviso: servidor tardio (processo {pid}) não confirmou término."
                ));
            }
        }
    }
    // Se algum cancelamento não confirmou término, tenta novamente usando o
    // handle preservado/identidade, sem reter o mutex durante a espera.
    if lock(state).gate.unterminated_child().is_some() && !retry_pending() {
        all_stopped = false;
        log("Aviso: processo pendente da parada anterior não confirmou término.");
    }
    let (record_state, boot_worker_running) = {
        let guard = lock(state);
        (guard.gate.record_state, guard.gate.boot_running)
    };
    if record_state.blocks_stop_and_update() {
        all_stopped = false;
        log(match record_state {
            ServerRecordState::Unexamined => {
                "Aviso: server.pid ainda não foi examinado/confirmado; registro preservado e saída/atualização não liberadas."
            }
            ServerRecordState::Pending => {
                "Aviso: server.pid pendente não pôde ser validado/encerrado; registro preservado."
            }
            ServerRecordState::ConfirmedAbsent => unreachable!(),
        });
    }
    if boot_worker_running {
        all_stopped = false;
        log("Aviso: worker de abertura ainda em execução; saída/atualização bloqueadas até concluir.");
    }
    if !all_stopped {
        log("Aviso: servidor local não confirmou término; registro de PID preservado.");
    }
    StopOutcome {
        all_stopped,
        boot_worker_running,
    }
}

struct StopFinalize {
    ok: bool,
    emit_success: bool,
    warning: Option<&'static str>,
}

/// Remove o registro de uma parada já confirmada e decide se esta é a primeira
/// (e única) emissão do sucesso para o ciclo atual. Chamado sob o lock que
/// decide saída/atualização, depois de confirmar o término.
fn finalize_confirmed_stop_locked(guard: &mut ShellState, paths: &DesktopPaths) -> StopFinalize {
    // Com owned_record=None a ausência precisa ser reconfirmada (NotFound):
    // registro inesperado ou ilegível surgido depois veta a atualização/saída.
    let record_ok = remove_owned_record_checked(&paths.server_record_path, guard.owned_record);
    if !record_ok {
        return StopFinalize {
            ok: false,
            emit_success: false,
            warning: Some(
                "Aviso: server.pid não corresponde ao filho encerrado ou não pôde ser removido; registro preservado.",
            ),
        };
    }
    let _ = guard.owned_record.take();
    let emit_success = !guard.stop_reported;
    if emit_success {
        guard.stop_reported = true;
    }
    StopFinalize {
        ok: true,
        emit_success,
        warning: None,
    }
}

fn emit_stop_finalize(result: StopFinalize, log: &dyn Fn(&str)) {
    if let Some(warning) = result.warning {
        log(warning);
    }
    if result.ok && result.emit_success {
        log("ATRIUM encerrado; servidor local finalizado.");
    }
}

/// Grava em server.pid o PID/token do filho pendente quando não há confirmação
/// de término nem registro correspondente em disco; só retorna true após
/// confirmar que o arquivo existe e corresponde à pendência (ou que uma
/// pendência opaca já estava preservada em disco).
pub(crate) fn persist_pending_recovery_core(
    state: &Mutex<ShellState>,
    paths: &DesktopPaths,
) -> bool {
    let (pid, creation, port, record_state, boot_worker_running) = {
        let guard = lock(state);
        (
            guard.gate.unterminated_child(),
            guard.pending_creation.or(guard.child_creation),
            guard.pending_port.or(guard.port),
            guard.gate.record_state,
            guard.gate.boot_running,
        )
    };
    if boot_worker_running {
        return false;
    }
    if let Some(pid) = pid {
        let record = ServerRecord {
            pid,
            port: port.unwrap_or(0),
            creation_token: creation,
        };
        let expected = record.to_text();
        let ok = crate::boot_gate::ensure_pending_record(
            &paths.server_record_path,
            &expected,
            |text| {
                matches!(
                    ServerRecord::parse_strict(text),
                    Ok(existing) if existing.pid == pid && existing.creation_token == creation
                )
            },
            |path, bytes| runtime_env::write_private_file_atomic(path, bytes).is_ok(),
        );
        if ok {
            let adopted = fs::read_to_string(&paths.server_record_path)
                .ok()
                .and_then(|text| ServerRecord::parse_strict(&text).ok())
                .unwrap_or(record);
            let mut guard = lock(state);
            guard.owned_record = Some(adopted);
            guard.pending_port = Some(adopted.port);
            guard.gate.record_state = ServerRecordState::Pending;
        }
        ok
    } else {
        match record_state {
            ServerRecordState::Pending | ServerRecordState::Unexamined => {
                fs::metadata(&paths.server_record_path).is_ok()
            }
            ServerRecordState::ConfirmedAbsent => matches!(
                fs::metadata(&paths.server_record_path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            ),
        }
    }
}

enum ExitStop {
    Acquired,
    AlreadyPrepared,
    Blocked,
}

fn wait_acquire_exit_stop_core(state: &Mutex<ShellState>, log: &dyn Fn(&str)) -> ExitStop {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let mut guard = lock(state);
        if !guard.gate.reserve_exit() {
            return ExitStop::Blocked;
        }
        if guard.exit_prepared && !guard.gate.boot_running && guard.gate.stop_owner().is_none() {
            return ExitStop::AlreadyPrepared;
        }
        if guard.gate.try_acquire_exit_stop() {
            return ExitStop::Acquired;
        }
        if Instant::now() >= deadline {
            drop(guard);
            log("Aviso: outra parada ainda está em andamento; saída não autorizada e registro preservado.");
            return ExitStop::Blocked;
        }
        drop(guard);
        thread::sleep(Duration::from_millis(25));
    }
}

fn release_exit_reservation_core(state: &Mutex<ShellState>) {
    let mut guard = lock(state);
    guard.quitting = false;
    guard.exit_prepared = false;
    guard.gate.release_exit_reservation();
}

fn finish_exit_stop(
    state: &Mutex<ShellState>,
    paths: &DesktopPaths,
    terminate: &mut dyn FnMut(&mut Child) -> bool,
    retry_pending: &mut dyn FnMut() -> bool,
    log: &dyn Fn(&str),
    final_shutdown: bool,
) -> bool {
    let mut outcome = stop_server_owned_core(state, true, terminate, retry_pending, log);
    if outcome.all_stopped {
        let finalized = {
            let mut guard = lock(state);
            finalize_confirmed_stop_locked(&mut guard, paths)
        };
        let ok = finalized.ok;
        emit_stop_finalize(finalized, log);
        if ok {
            return true;
        }
        log("Aviso: servidor local não confirmou término; registro de PID preservado.");
        outcome.all_stopped = false;
    }
    if outcome.boot_worker_running {
        if final_shutdown {
            log("ERRO: encerramento final com worker de abertura ainda ativo; não há garantia de recuperação.");
        } else {
            log("ERRO: worker de abertura ainda ativo; saída voluntária bloqueada até o worker concluir.");
        }
        return false;
    }
    let persisted = persist_pending_recovery_core(state, paths);
    if crate::boot_gate::exit_recovery_allowed(
        outcome.all_stopped,
        outcome.boot_worker_running,
        persisted,
    ) {
        if final_shutdown {
            log("Aviso: encerramento com pendência de servidor persistida em server.pid para recuperação na próxima abertura.");
        } else {
            log("Aviso: saída solicitada com pendência de servidor; PID/token persistentes em server.pid para recuperação na próxima abertura.");
        }
        true
    } else {
        if final_shutdown {
            log("ERRO: encerramento sem confirmação de término do servidor e sem persistir a pendência em server.pid.");
        } else {
            log("ERRO: não foi possível confirmar o término do servidor nem persistir a pendência em server.pid; saída bloqueada.");
        }
        false
    }
}

/// Reserva a saída, aguarda posse exclusiva, executa a parada/persistência e,
/// em veto, libera a reserva. Devolve true só para o fluxo autorizado a sair.
pub(crate) fn prepare_exit_with_reservation_core(
    state: &Mutex<ShellState>,
    paths: &DesktopPaths,
    terminate: &mut dyn FnMut(&mut Child) -> bool,
    retry_pending: &mut dyn FnMut() -> bool,
    log: &dyn Fn(&str),
) -> bool {
    {
        let mut guard = lock(state);
        if guard.exit_prepared
            && guard.quitting
            && guard.gate.exit_reserved
            && !guard.gate.boot_running
        {
            return true;
        }
        if !guard.gate.reserve_exit() {
            return false;
        }
        guard.quitting = true;
        guard.exit_prepared = false;
    }
    match wait_acquire_exit_stop_core(state, log) {
        ExitStop::AlreadyPrepared => return true,
        ExitStop::Blocked => {
            release_exit_reservation_core(state);
            return false;
        }
        ExitStop::Acquired => {}
    }
    let ok = finish_exit_stop(state, paths, terminate, retry_pending, log, false);
    {
        let mut guard = lock(state);
        if ok {
            guard.exit_prepared = true;
        }
        guard.gate.release_stop(StopOwner::Exit);
    }
    if !ok {
        release_exit_reservation_core(state);
    }
    ok
}

/// Encerramento final (RunEvent::Exit): adquire a posse, tenta parar/persistir
/// e registra o resultado sem descartar falha.
pub(crate) fn shutdown_server_core(
    state: &Mutex<ShellState>,
    paths: &DesktopPaths,
    terminate: &mut dyn FnMut(&mut Child) -> bool,
    retry_pending: &mut dyn FnMut() -> bool,
    log: &dyn Fn(&str),
) -> bool {
    {
        let mut guard = lock(state);
        if guard.exit_prepared && !guard.gate.boot_running && guard.gate.stop_owner().is_none() {
            return true;
        }
        if !guard.gate.reserve_exit() {
            return false;
        }
        guard.quitting = true;
    }
    match wait_acquire_exit_stop_core(state, log) {
        ExitStop::AlreadyPrepared => return true,
        ExitStop::Blocked => return false,
        ExitStop::Acquired => {}
    }
    let ok = finish_exit_stop(state, paths, terminate, retry_pending, log, true);
    lock(state).gate.release_stop(StopOwner::Exit);
    ok
}

/// Serializa a instalação de atualização com a saída/boot: toma a posse da
/// parada, encerra o servidor, aguarda o worker e só então decide sob o mesmo
/// lock se pode prosseguir para o spawn do setup. Em negação/falha libera a
/// posse sem remover o registro de um filho ainda vivo.
pub(crate) fn prepare_for_update_install_core(
    state: &Mutex<ShellState>,
    paths: &DesktopPaths,
    terminate: &mut dyn FnMut(&mut Child) -> bool,
    retry_pending: &mut dyn FnMut() -> bool,
    log: &dyn Fn(&str),
) -> bool {
    {
        let mut guard = lock(state);
        if !guard.gate.begin_update_install() {
            return false;
        }
    }
    let outcome = stop_server_owned_core(state, true, terminate, retry_pending, log);
    let mut guard = lock(state);
    let confirmed = outcome.all_stopped && !outcome.boot_worker_running;
    let cancelled = guard.gate.exit_reserved || guard.quitting || guard.exit_prepared;
    let mut authorized = false;
    let mut finalized = None;
    if confirmed && !cancelled {
        let result = finalize_confirmed_stop_locked(&mut guard, paths);
        if result.ok && guard.gate.commit_update_launch() {
            authorized = true;
        }
        finalized = Some(result);
    }
    if !authorized {
        guard.gate.release_stop(StopOwner::Update);
    }
    drop(guard);
    if let Some(result) = finalized {
        emit_stop_finalize(result, log);
    }
    authorized
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_guard;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Barrier};

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: std::path::PathBuf,
    }

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "atrium-stop-flow-test-{}-{label}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn paths(&self) -> DesktopPaths {
            DesktopPaths {
                config_root: self.path.clone(),
                data_dir: self.path.join("data"),
                logs_dir: self.path.join("logs"),
                server_record_path: self.path.join("server.pid"),
                runtime_env_path: self.path.join("data").join("runtime.env"),
            }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn long_child() -> Child {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            Command::new("ping")
                .args(["-n", "60", "127.0.0.1"])
                .creation_flags(0x0800_0000)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        }
        #[cfg(unix)]
        {
            Command::new("sleep")
                .arg("60")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        }
    }

    struct Fixture {
        _temp: TempDirGuard,
        paths: DesktopPaths,
        state: Arc<Mutex<ShellState>>,
        log_lines: Arc<Mutex<Vec<String>>>,
        record: ServerRecord,
    }

    impl Fixture {
        fn new(label: &str) -> Self {
            let temp = TempDirGuard::new(label);
            let paths = temp.paths();
            let mut child = long_child();
            let pid = child.id();
            assert!(child.try_wait().unwrap().is_none());
            let record = ServerRecord {
                pid,
                port: 51515,
                creation_token: Some(987654321),
            };
            fs::write(&paths.server_record_path, record.to_text()).unwrap();
            let mut state = ShellState::with_paths(&paths);
            state.gate.record_state = ServerRecordState::ConfirmedAbsent;
            state.owned_record = Some(record);
            state.child_creation = record.creation_token;
            state.port = Some(record.port);
            state.child = Some(child);
            Self {
                _temp: temp,
                paths,
                state: Arc::new(Mutex::new(state)),
                log_lines: Arc::new(Mutex::new(Vec::new())),
                record,
            }
        }

        fn log_text(&self) -> String {
            self.log_lines.lock().unwrap().join("\n")
        }

        fn success_logs(&self) -> usize {
            self.log_lines
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.contains("ATRIUM encerrado; servidor local finalizado."))
                .count()
        }

        fn record_exists(&self) -> bool {
            self.paths.server_record_path.exists()
        }

        fn record_pid(&self) -> Option<u32> {
            fs::read_to_string(&self.paths.server_record_path)
                .ok()
                .and_then(|text| ServerRecord::parse_strict(&text).ok())
                .map(|record| record.pid)
        }

        fn log_fn(lines: &Arc<Mutex<Vec<String>>>) -> impl Fn(&str) + 'static {
            let lines = Arc::clone(lines);
            move |line: &str| lines.lock().unwrap().push(line.to_string())
        }

        fn wait_exit_reserved(&self) {
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                if lock(&self.state).gate.exit_reserved {
                    return;
                }
                assert!(
                    Instant::now() < deadline,
                    "saída concorrente não reservou o gate a tempo"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }

        fn cleanup(&self) {
            let mut guard = lock(&self.state);
            for child in [guard.child.take(), guard.pending_child.take()]
                .into_iter()
                .flatten()
            {
                let mut child = child;
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn updater_retira_child_primeiro_e_saida_aguarda_sem_remover_registro() {
        let fixture = Fixture::new("update-first-ok");
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let state = Arc::clone(&fixture.state);
        let paths = fixture.paths.clone();
        let log_lines = Arc::clone(&fixture.log_lines);
        let entered_u = Arc::clone(&entered);
        let release_u = Arc::clone(&release);
        let updater = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines);
            let mut terminate = move |child: &mut Child| {
                entered_u.wait();
                release_u.wait();
                process_guard::terminate_child(child)
            };
            let mut retry = || false;
            prepare_for_update_install_core(&state, &paths, &mut terminate, &mut retry, &log)
        });
        entered.wait();
        let state_e = Arc::clone(&fixture.state);
        let paths_e = fixture.paths.clone();
        let log_lines_e = Arc::clone(&fixture.log_lines);
        let mut exit_terminate_called = false;
        let exit = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines_e);
            let mut terminate = |_child: &mut Child| {
                exit_terminate_called = true;
                false
            };
            let mut retry = || false;
            prepare_exit_with_reservation_core(&state_e, &paths_e, &mut terminate, &mut retry, &log)
        });
        fixture.wait_exit_reserved();
        // Janela entre a retirada do Child e a confirmação: o filho segue vivo,
        // o registro existe e nenhum sucesso pode ter sido registrado.
        assert_eq!(fixture.success_logs(), 0);
        assert!(fixture.record_exists());
        assert_eq!(fixture.record_pid(), Some(fixture.record.pid));
        assert!(process_guard::process_alive(fixture.record.pid));
        assert!(!fixture.log_text().contains("ATRIUM encerrado"));
        release.wait();
        let update_authorized = updater.join().unwrap();
        let exit_authorized = exit.join().unwrap();
        assert!(
            !update_authorized,
            "updater deve cancelar quando a saída pediu posse"
        );
        assert!(exit_authorized, "somente a saída deve ser autorizada");
        assert_eq!(fixture.success_logs(), 1, "um único log de sucesso final");
        assert!(!fixture.record_exists(), "registro só sai após confirmação");
        assert!(process_guard::wait_until_gone(
            fixture.record.pid,
            Duration::from_secs(2)
        ));
        let _ = exit_terminate_called;
        fixture.cleanup();
    }

    #[test]
    fn updater_retira_child_primeiro_e_falha_de_termino_preserva_registro() {
        let fixture = Fixture::new("update-first-fail");
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let state = Arc::clone(&fixture.state);
        let paths = fixture.paths.clone();
        let log_lines = Arc::clone(&fixture.log_lines);
        let entered_u = Arc::clone(&entered);
        let release_u = Arc::clone(&release);
        let updater = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines);
            let mut terminate = move |_child: &mut Child| {
                entered_u.wait();
                release_u.wait();
                false
            };
            let mut retry = || false;
            prepare_for_update_install_core(&state, &paths, &mut terminate, &mut retry, &log)
        });
        entered.wait();
        let state_e = Arc::clone(&fixture.state);
        let paths_e = fixture.paths.clone();
        let log_lines_e = Arc::clone(&fixture.log_lines);
        let exit = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines_e);
            let mut terminate = |_child: &mut Child| false;
            let mut retry = || false;
            prepare_exit_with_reservation_core(&state_e, &paths_e, &mut terminate, &mut retry, &log)
        });
        fixture.wait_exit_reserved();
        assert_eq!(fixture.success_logs(), 0);
        assert!(fixture.record_exists());
        assert!(process_guard::process_alive(fixture.record.pid));
        release.wait();
        let update_authorized = updater.join().unwrap();
        let exit_authorized = exit.join().unwrap();
        assert!(!update_authorized);
        assert!(
            exit_authorized,
            "saída pode seguir com pendência persistida"
        );
        assert_eq!(
            fixture.success_logs(),
            0,
            "sem término não pode logar sucesso"
        );
        assert!(fixture.record_exists(), "registro preservado enquanto vivo");
        assert_eq!(fixture.record_pid(), Some(fixture.record.pid));
        assert!(process_guard::process_alive(fixture.record.pid));
        assert!(lock(&fixture.state).pending_child.is_some());
        assert!(fixture.log_text().contains("não confirmou término"));
        fixture.cleanup();
    }

    #[test]
    fn saida_retira_child_primeiro_e_updater_e_vetado_sem_tocar_registro() {
        let fixture = Fixture::new("exit-first-ok");
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let state_e = Arc::clone(&fixture.state);
        let paths_e = fixture.paths.clone();
        let log_lines_e = Arc::clone(&fixture.log_lines);
        let entered_e = Arc::clone(&entered);
        let release_e = Arc::clone(&release);
        let exit = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines_e);
            let mut terminate = move |child: &mut Child| {
                entered_e.wait();
                release_e.wait();
                process_guard::terminate_child(child)
            };
            let mut retry = || false;
            prepare_exit_with_reservation_core(&state_e, &paths_e, &mut terminate, &mut retry, &log)
        });
        entered.wait();
        let state_u = Arc::clone(&fixture.state);
        let paths_u = fixture.paths.clone();
        let log_lines_u = Arc::clone(&fixture.log_lines);
        let updater = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines_u);
            let mut terminate = |_child: &mut Child| false;
            let mut retry = || false;
            prepare_for_update_install_core(&state_u, &paths_u, &mut terminate, &mut retry, &log)
        });
        let update_authorized = updater.join().unwrap();
        assert!(
            !update_authorized,
            "updater não pode entrar durante parada de saída"
        );
        assert_eq!(fixture.success_logs(), 0);
        assert!(fixture.record_exists());
        assert!(process_guard::process_alive(fixture.record.pid));
        release.wait();
        let exit_authorized = exit.join().unwrap();
        assert!(exit_authorized);
        assert_eq!(fixture.success_logs(), 1);
        assert!(!fixture.record_exists());
        assert!(process_guard::wait_until_gone(
            fixture.record.pid,
            Duration::from_secs(2)
        ));
        fixture.cleanup();
    }

    #[test]
    fn saida_retira_child_primeiro_e_falha_de_termino_preserva_registro() {
        let fixture = Fixture::new("exit-first-fail");
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let state_e = Arc::clone(&fixture.state);
        let paths_e = fixture.paths.clone();
        let log_lines_e = Arc::clone(&fixture.log_lines);
        let entered_e = Arc::clone(&entered);
        let release_e = Arc::clone(&release);
        let exit = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines_e);
            let mut terminate = move |_child: &mut Child| {
                entered_e.wait();
                release_e.wait();
                false
            };
            let mut retry = || false;
            prepare_exit_with_reservation_core(&state_e, &paths_e, &mut terminate, &mut retry, &log)
        });
        entered.wait();
        let state_u = Arc::clone(&fixture.state);
        let paths_u = fixture.paths.clone();
        let log_lines_u = Arc::clone(&fixture.log_lines);
        let updater = thread::spawn(move || {
            let log = Fixture::log_fn(&log_lines_u);
            let mut terminate = |_child: &mut Child| false;
            let mut retry = || false;
            prepare_for_update_install_core(&state_u, &paths_u, &mut terminate, &mut retry, &log)
        });
        assert!(!updater.join().unwrap());
        assert_eq!(fixture.success_logs(), 0);
        assert!(fixture.record_exists());
        assert!(process_guard::process_alive(fixture.record.pid));
        release.wait();
        assert!(exit.join().unwrap());
        assert_eq!(fixture.success_logs(), 0);
        assert!(fixture.record_exists());
        assert_eq!(fixture.record_pid(), Some(fixture.record.pid));
        assert!(process_guard::process_alive(fixture.record.pid));
        assert!(lock(&fixture.state).pending_child.is_some());
        fixture.cleanup();
    }

    #[test]
    fn confirmado_ausente_sem_arquivo_autoriza_e_registro_tardio_veta() {
        let temp = TempDirGuard::new("late-record");
        let paths = temp.paths();
        let log_lines = Arc::new(Mutex::new(Vec::new()));
        let log = Fixture::log_fn(&log_lines);

        // Ausência real: atualização e saída autorizam, com um único sucesso.
        let state = Arc::new(Mutex::new(ShellState::with_paths(&paths)));
        let mut terminate = |_child: &mut Child| panic!("sem filho para parar");
        let mut retry = || panic!("sem pendência para persistir");
        assert_eq!(
            lock(&state).gate.record_state,
            ServerRecordState::ConfirmedAbsent
        );
        assert!(prepare_for_update_install_core(
            &state,
            &paths,
            &mut terminate,
            &mut retry,
            &log,
        ));
        lock(&state).gate.end_update_install();
        assert!(prepare_exit_with_reservation_core(
            &state,
            &paths,
            &mut terminate,
            &mut retry,
            &log,
        ));
        let success = |lines: &Arc<Mutex<Vec<String>>>| {
            lines
                .lock()
                .unwrap()
                .iter()
                .filter(|line| line.contains("ATRIUM encerrado; servidor local finalizado."))
                .count()
        };
        assert_eq!(success(&log_lines), 1);
        assert!(!paths.server_record_path.exists());

        // Registro inválido inesperado após ConfirmedAbsent veta ambos e fica intacto.
        for invalid in [b"invalido\n".as_slice(), b"999999 51515\n".as_slice()] {
            let state = Arc::new(Mutex::new(ShellState::with_paths(&paths)));
            assert_eq!(
                lock(&state).gate.record_state,
                ServerRecordState::ConfirmedAbsent
            );
            fs::write(&paths.server_record_path, invalid).unwrap();
            let moved = {
                let state = Arc::clone(&state);
                let paths = paths.clone();
                let log_lines = Arc::clone(&log_lines);
                let log = Fixture::log_fn(&log_lines);
                let mut terminate = |_child: &mut Child| panic!("sem filho para parar");
                let mut retry = || panic!("sem pendência para persistir");
                prepare_for_update_install_core(&state, &paths, &mut terminate, &mut retry, &log)
            };
            assert!(!moved, "atualização deve vetar registro inesperado");
            assert_eq!(fs::read(&paths.server_record_path).unwrap(), invalid);
            let exited = {
                let state = Arc::clone(&state);
                let paths = paths.clone();
                let log_lines = Arc::clone(&log_lines);
                let log = Fixture::log_fn(&log_lines);
                let mut terminate = |_child: &mut Child| panic!("sem filho para parar");
                let mut retry = || panic!("sem pendência para persistir");
                prepare_exit_with_reservation_core(&state, &paths, &mut terminate, &mut retry, &log)
            };
            assert!(!exited, "saída deve vetar registro inesperado");
            assert_eq!(fs::read(&paths.server_record_path).unwrap(), invalid);
            assert!(!lock(&state).gate.exit_reserved);
            fs::remove_file(&paths.server_record_path).unwrap();
        }

        // Leitura impossível (diretório no lugar do arquivo) também veta e preserva.
        let state = Arc::new(Mutex::new(ShellState::with_paths(&paths)));
        fs::create_dir(&paths.server_record_path).unwrap();
        let mut terminate = |_child: &mut Child| panic!("sem filho para parar");
        let mut retry = || panic!("sem pendência para persistir");
        assert!(!prepare_for_update_install_core(
            &state,
            &paths,
            &mut terminate,
            &mut retry,
            &log,
        ));
        lock(&state).gate.end_update_install();
        assert!(!prepare_exit_with_reservation_core(
            &state,
            &paths,
            &mut terminate,
            &mut retry,
            &log,
        ));
        assert!(paths.server_record_path.is_dir());
        fs::remove_dir(&paths.server_record_path).unwrap();
        assert_eq!(success(&log_lines), 1);
    }

    #[test]
    fn saida_apos_parada_confirmada_nao_duplica_log_de_sucesso() {
        let fixture = Fixture::new("no-dup-log");
        let state = Arc::clone(&fixture.state);
        let paths = fixture.paths.clone();
        let log_lines = Arc::clone(&fixture.log_lines);
        let log = Fixture::log_fn(&log_lines);
        let mut terminate = |child: &mut Child| process_guard::terminate_child(child);
        let mut retry = || false;
        assert!(prepare_for_update_install_core(
            &state,
            &paths,
            &mut terminate,
            &mut retry,
            &log,
        ));
        assert_eq!(fixture.success_logs(), 1);
        assert!(!fixture.record_exists());
        // Simula o bloqueio de atualização encerrado sem novo filho: a saída
        // encontra o registro já removido e não pode repetir a linha de sucesso.
        lock(&state).gate.end_update_install();
        let mut terminate_exit = |_child: &mut Child| panic!("sem filho para parar");
        let mut retry_exit = || panic!("sem pendência para persistir");
        assert!(prepare_exit_with_reservation_core(
            &state,
            &paths,
            &mut terminate_exit,
            &mut retry_exit,
            &log,
        ));
        assert_eq!(
            fixture.success_logs(),
            1,
            "sucesso final emitido uma única vez"
        );
        assert!(!fixture.record_exists());
        fixture.cleanup();
    }

    #[test]
    fn update_autorizado_veta_saida_concorrente_antes_do_spawn_do_setup() {
        let fixture = Fixture::new("commit-launch");
        let state = Arc::clone(&fixture.state);
        let paths = fixture.paths.clone();
        let log_lines = Arc::clone(&fixture.log_lines);
        let log = Fixture::log_fn(&log_lines);
        let mut terminate = |child: &mut Child| process_guard::terminate_child(child);
        let mut retry = || false;
        let authorized =
            prepare_for_update_install_core(&state, &paths, &mut terminate, &mut retry, &log);
        assert!(authorized);
        {
            let guard = lock(&state);
            assert!(guard.gate.update_launch_committed());
            assert_eq!(guard.gate.stop_owner(), Some(StopOwner::Update));
        }
        assert_eq!(fixture.success_logs(), 1);
        assert!(!fixture.record_exists());
        let mut terminate_exit = |_child: &mut Child| panic!("saída vetada não pode parar");
        let mut retry_exit = || panic!("saída vetada não pode persistir");
        let exit_authorized = prepare_exit_with_reservation_core(
            &state,
            &paths,
            &mut terminate_exit,
            &mut retry_exit,
            &log,
        );
        assert!(
            !exit_authorized,
            "saída concorrente deve ser vetada após o commit"
        );
        assert_eq!(fixture.success_logs(), 1);
        {
            let guard = lock(&state);
            assert!(!guard.gate.exit_reserved);
            assert_eq!(guard.gate.stop_owner(), Some(StopOwner::Update));
        }
        lock(&state).gate.end_update_install();
        fixture.cleanup();
    }
}
