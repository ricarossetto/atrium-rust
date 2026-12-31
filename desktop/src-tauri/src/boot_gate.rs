//! Transições puras de abertura/atualização do servidor local.
//!
//! Serializa o boot com a instalação de atualização: um worker de abertura em
//! andamento é cancelado pela geração antes de o servidor ser encerrado, e o
//! bloqueio de atualização impede nova abertura até que o spawn do instalador
//! falhe (quando o bloqueio é liberado e o boot é reiniciado) ou o app saia.

/// Estado de exame do registro `server.pid` nesta instância do shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ServerRecordState {
    /// Ainda não examinado (ex.: boot falhou antes de cleanup_recorded_orphan)
    /// ou falha de metadata; um arquivo existente não pode ser apagado.
    #[default]
    Unexamined,
    /// Ausência/remoção confirmada nesta instância.
    ConfirmedAbsent,
    /// Órfão/registro conhecido porém ainda pendente de término/revalidação.
    Pending,
}

impl ServerRecordState {
    pub fn initial_from_path(path: &std::path::Path) -> Self {
        match std::fs::metadata(path) {
            Ok(_) => Self::Unexamined,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::ConfirmedAbsent,
            Err(_) => Self::Unexamined,
        }
    }

    pub fn blocks_stop_and_update(self) -> bool {
        !matches!(self, Self::ConfirmedAbsent)
    }
}

/// Dono da posse exclusiva da parada do servidor local. Só um fluxo pode
/// retirar o Child e esperar o término por vez; os demais aguardam ou vetam.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopOwner {
    Update,
    Exit,
}

/// Estado de coordenação entre boot do servidor e instalação de atualização.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BootGate {
    pub busy: bool,
    pub boot_running: bool,
    pub update_locked: bool,
    /// Reserva ativa de saída: cancela a geração e bloqueia novo boot/update
    /// enquanto a parada é preparada; liberada apenas se a saída for vetada.
    pub exit_reserved: bool,
    pub generation: u64,
    /// PID de filho cujo término não foi confirmado; impede relatar parada limpa
    /// e apagar o registro de PID enquanto o processo pode continuar vivo.
    unterminated_child: Option<u32>,
    /// Exame de `server.pid`; novo shell começa Unexamined se o arquivo existe.
    pub record_state: ServerRecordState,
    /// Posse exclusiva da parada: enquanto `Some`, outra parada não pode
    /// retirar o Child nem declarar o servidor encerrado.
    stop_owner: Option<StopOwner>,
    /// Atualização já decidiu prosseguir para o spawn do setup sob o lock; a
    /// partir daí uma saída concorrente é vetada em vez de cancelar no meio.
    update_launch_committed: bool,
}

impl BootGate {
    /// Cria o gate de um novo shell distinguindo ausência confirmada de um
    /// `server.pid` ainda não examinado.
    pub fn with_record_path(path: &std::path::Path) -> Self {
        Self {
            record_state: ServerRecordState::initial_from_path(path),
            ..Self::default()
        }
    }

    /// Transição quando a persistência de `server.pid` para um novo filho falha:
    /// se o término pelo handle não foi confirmado, mantém o PID pendente.
    pub fn on_record_persist_failure(&mut self, pid: u32, termination_confirmed: bool) {
        if termination_confirmed {
            self.record_state = ServerRecordState::ConfirmedAbsent;
        } else {
            self.record_unterminated_child(pid);
            self.record_state = ServerRecordState::Pending;
        }
    }

    /// Só remove `server.pid` na parada quando os filhos pararam e o registro
    /// não está unexamined/pending (evita usar exists() como prova de ausência).
    pub fn may_remove_record_on_stop(&self, all_stopped: bool) -> bool {
        all_stopped && !self.record_state.blocks_stop_and_update()
    }

    /// Confirma ausência do registro do PID recém-removido, inclusive quando
    /// não havia PID pendente em memória. Se houver pendência de OUTRO PID,
    /// preserva esse estado e devolve false.
    pub fn confirm_record_absent(&mut self, pid: u32) -> bool {
        if let Some(pending) = self.unterminated_child {
            if pending != pid {
                return false;
            }
            self.unterminated_child = None;
        }
        self.record_state = ServerRecordState::ConfirmedAbsent;
        true
    }

    /// Inicia uma geração de abertura se não houver boot/instalação/saída em curso.
    pub fn try_begin_boot(&mut self) -> Option<u64> {
        if self.busy
            || self.boot_running
            || self.update_locked
            || self.exit_reserved
            || self.stop_owner.is_some()
        {
            return None;
        }
        self.busy = true;
        self.boot_running = true;
        self.generation = self.generation.wrapping_add(1);
        Some(self.generation)
    }

    /// Sinaliza que o worker de abertura da geração atual terminou (inclusive
    /// quando cancelado por uma geração mais nova).
    pub fn finish_boot_worker(&mut self) {
        self.boot_running = false;
    }

    /// Confirma se a geração ainda é a atual.
    pub fn is_current(&self, generation: u64) -> bool {
        self.generation == generation
    }

    /// Finaliza a tentativa de abertura se ela ainda for a geração atual.
    pub fn finish_attempt(&mut self, generation: u64) -> bool {
        if self.generation != generation {
            return false;
        }
        self.busy = false;
        true
    }

    /// Cancela a geração em andamento, bloqueia novas aberturas e toma a posse
    /// exclusiva da parada enquanto a instalação silenciosa é preparada.
    pub fn begin_update_install(&mut self) -> bool {
        if self.update_locked || self.exit_reserved || self.stop_owner.is_some() {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.busy = false;
        self.update_locked = true;
        self.update_launch_committed = false;
        self.stop_owner = Some(StopOwner::Update);
        true
    }

    /// Decide, sob o lock, que a atualização pode prosseguir para o spawn do
    /// instalador; depois disso uma saída concorrente é vetada.
    pub fn commit_update_launch(&mut self) -> bool {
        if !self.update_locked || self.stop_owner != Some(StopOwner::Update) || self.exit_reserved {
            return false;
        }
        self.update_launch_committed = true;
        true
    }

    pub fn update_launch_committed(&self) -> bool {
        self.update_launch_committed
    }

    /// Libera o bloqueio de atualização (usado quando o spawn do instalador
    /// falha antes de o app sair, permitindo religar o servidor local).
    pub fn end_update_install(&mut self) {
        if self.stop_owner == Some(StopOwner::Update) {
            self.stop_owner = None;
        }
        self.update_locked = false;
        self.update_launch_committed = false;
    }

    /// Reserva a saída antes da parada: cancela a geração, libera busy e
    /// impede novo boot/update até a saída ou liberação explícita em veto.
    /// Devolve false quando a atualização já foi autorizada a iniciar o setup.
    pub fn reserve_exit(&mut self) -> bool {
        if self.update_launch_committed {
            return false;
        }
        if !self.exit_reserved {
            self.generation = self.generation.wrapping_add(1);
        }
        self.busy = false;
        if self.stop_owner != Some(StopOwner::Update) {
            self.update_locked = false;
        }
        self.exit_reserved = true;
        true
    }

    /// Toma a posse exclusiva da parada de saída, se ninguém a detiver.
    pub fn try_acquire_exit_stop(&mut self) -> bool {
        if self.update_launch_committed || !self.exit_reserved {
            return false;
        }
        if self.stop_owner.is_none() {
            self.stop_owner = Some(StopOwner::Exit);
            true
        } else {
            false
        }
    }

    /// Libera a posse exclusiva da parada detida por `owner`.
    pub fn release_stop(&mut self, owner: StopOwner) {
        if self.stop_owner == Some(owner) {
            self.stop_owner = None;
        }
    }

    pub fn stop_owner(&self) -> Option<StopOwner> {
        self.stop_owner
    }

    /// Libera a reserva de saída quando a parada/persistência é vetada.
    pub fn release_exit_reservation(&mut self) {
        if self.stop_owner == Some(StopOwner::Exit) {
            self.stop_owner = None;
        }
        self.exit_reserved = false;
    }

    /// Registra que um filho cancelado não confirmou término; a rotina de
    /// parada deve tentar novamente e só então limpar o registro.
    pub fn record_unterminated_child(&mut self, pid: u32) {
        self.unterminated_child = Some(pid);
    }

    pub fn unterminated_child(&self) -> Option<u32> {
        self.unterminated_child
    }

    pub fn clear_unterminated_child(&mut self) {
        self.unterminated_child = None;
    }

    pub fn termination_confirmed(&self) -> bool {
        self.unterminated_child.is_none()
    }
}

/// Confirma o término de um PID pendente sem manter o mutex durante a espera.
/// `read_pid` roda com qualquer lock interno liberado ao retornar; `resolve`
/// tenta encerrar/confirmar o processo; `clear_if` só limpa se o PID ainda for o
/// mesmo verificado. Devolve `true` somente quando o registro foi resolvido.
pub(crate) fn confirm_unterminated_child<R, E, C>(read_pid: R, resolve: E, clear_if: C) -> bool
where
    R: FnOnce() -> Option<u32>,
    E: FnOnce(u32) -> bool,
    C: FnOnce(u32) -> bool,
{
    let Some(pid) = read_pid() else {
        return true;
    };
    if !resolve(pid) {
        return false;
    }
    clear_if(pid)
}

/// Garante que `path` contenha um registro que satisfaça `matches` (pid/token
/// da pendência); se ausente, grava `expected` via `write` e relê para
/// confirmar. Registro existente diferente/inválido não é sobrescrito.
pub(crate) fn ensure_pending_record<M, W>(
    path: &std::path::Path,
    expected: &str,
    matches: M,
    write: W,
) -> bool
where
    M: Fn(&str) -> bool,
    W: FnOnce(&std::path::Path, &[u8]) -> bool,
{
    match std::fs::read_to_string(path) {
        Ok(text) => matches(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !write(path, expected.as_bytes()) {
                return false;
            }
            std::fs::read_to_string(path)
                .map(|text| matches(&text))
                .unwrap_or(false)
        }
        Err(_) => false,
    }
}

/// Decide se a saída pode prosseguir: exige parada completa OU uma pendência
/// de filho conhecida efetivamente persistida, nunca com worker ainda ativo.
pub(crate) fn exit_recovery_allowed(
    all_stopped: bool,
    boot_worker_running: bool,
    persisted: bool,
) -> bool {
    if all_stopped {
        true
    } else if boot_worker_running {
        false
    } else {
        persisted
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    #[test]
    fn boot_lento_cancelado_por_update_e_falha_de_spawn_religa_servidor() {
        let mut gate = BootGate::default();
        let slow_generation = gate.try_begin_boot().expect("boot inicial");
        assert_eq!(
            gate.try_begin_boot(),
            None,
            "boot concorrente deve ser recusado"
        );

        // Usuário aceita atualizar durante o boot lento.
        assert!(gate.begin_update_install());
        assert!(!gate.is_current(slow_generation));
        assert!(gate.update_locked);
        assert!(
            !gate.busy,
            "shutdown da atualização não pode deixar busy preso"
        );
        assert_eq!(
            gate.try_begin_boot(),
            None,
            "boot não pode correr durante a instalação"
        );
        assert!(
            !gate.finish_attempt(slow_generation),
            "worker antigo não pode finalizar a geração cancelada"
        );
        gate.finish_boot_worker();

        // Spawn do instalador falha: libera o bloqueio e religa o servidor.
        gate.end_update_install();
        let restarted_generation = gate
            .try_begin_boot()
            .expect("boot deve reiniciar após falha do spawn");
        assert_ne!(slow_generation, restarted_generation);
        assert!(gate.finish_attempt(restarted_generation));
        gate.finish_boot_worker();
        assert!(!gate.busy && !gate.boot_running && !gate.update_locked);
    }

    #[test]
    fn reserva_de_saida_cancela_geracao_bloqueia_boot_e_libera_no_veto() {
        let mut gate = BootGate::default();
        let generation = gate.try_begin_boot().unwrap();
        gate.reserve_exit();
        assert!(!gate.busy);
        assert!(!gate.update_locked);
        assert!(gate.exit_reserved);
        assert!(!gate.is_current(generation));
        assert!(!gate.finish_attempt(generation));
        assert_eq!(
            gate.try_begin_boot(),
            None,
            "saída reservada não pode abrir nova geração"
        );
        assert!(
            !gate.begin_update_install(),
            "saída reservada não pode iniciar atualização"
        );
        gate.finish_boot_worker();
        assert_eq!(
            gate.try_begin_boot(),
            None,
            "worker antigo terminar não abre gate durante reserva de saída"
        );
        // Veto da saída libera a reserva e permite reabrir normalmente.
        gate.release_exit_reservation();
        assert!(gate.try_begin_boot().is_some());
    }

    #[test]
    fn religamento_concorrente_do_updater_e_bloqueado_pela_reserva_de_saida() {
        let mut gate = BootGate::default();
        // Updater bloqueou o boot e terminou a tentativa sem iniciar o setup.
        assert!(gate.begin_update_install());
        gate.end_update_install();
        // Uma saída concorrente reserva a parada antes do religamento.
        gate.reserve_exit();
        assert_eq!(
            gate.try_begin_boot(),
            None,
            "religamento do updater não pode abrir boot após reserva de saída"
        );
        // Se a reserva for vetada, o religamento deixa de ser bloqueado.
        gate.release_exit_reservation();
        let relaunch = gate
            .try_begin_boot()
            .expect("religamento após veto da saída");
        assert!(gate.finish_attempt(relaunch));
        gate.finish_boot_worker();

        // Ordem inversa: updater religa primeiro; a saída reserva depois e
        // cancela a geração sem permitir outro boot até o veto/liberação.
        assert!(gate.begin_update_install());
        gate.end_update_install();
        let updater_generation = gate.try_begin_boot().expect("religamento do updater");
        gate.reserve_exit();
        assert!(!gate.is_current(updater_generation));
        assert_eq!(gate.try_begin_boot(), None);
        gate.finish_boot_worker();
        assert_eq!(
            gate.try_begin_boot(),
            None,
            "mesmo após o worker do updater terminar, a reserva mantém o boot fechado"
        );
        gate.release_exit_reservation();
        assert!(gate.try_begin_boot().is_some());
    }

    #[test]
    fn cancelamento_entre_spawn_e_registro_preserva_filho_nao_confirmado() {
        let mut gate = BootGate::default();
        let generation = gate.try_begin_boot().unwrap();
        assert!(gate.begin_update_install());
        // Cancelamento chega depois do spawn e antes do registro; terminate_child
        // falhou e o worker termina sem o handle no estado.
        gate.record_unterminated_child(4242);
        gate.finish_boot_worker();
        assert!(!gate.boot_running);
        assert!(!gate.termination_confirmed());
        assert_eq!(gate.unterminated_child(), Some(4242));

        // A rotina de parada não pode considerar all_stopped enquanto o PID não
        // for confirmado ausente; só depois de confirmar limpa o registro.
        gate.clear_unterminated_child();
        assert!(gate.termination_confirmed());
        gate.end_update_install();
        let restarted = gate.try_begin_boot().expect("novo boot após limpar");
        assert_ne!(generation, restarted);
    }

    #[test]
    fn confirmacao_repetida_libera_mutex_antes_de_esperar_e_so_limpa_pid_verificado() {
        let state = Arc::new(Mutex::new(BootGate::default()));
        state.lock().unwrap().record_unterminated_child(4242);

        let state_read = Arc::clone(&state);
        let state_resolve = Arc::clone(&state);
        let state_clear = Arc::clone(&state);
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let ok = confirm_unterminated_child(
                || state_read.lock().unwrap().unterminated_child(),
                |pid| {
                    // Simula a espera pela saída do processo enquanto o mutex
                    // precisa estar livre para a limpeza posterior.
                    assert_eq!(pid, 4242);
                    assert!(
                        state_resolve.try_lock().is_ok(),
                        "mutex não pode ficar retido durante a confirmação"
                    );
                    std::thread::sleep(Duration::from_millis(20));
                    true
                },
                |pid| {
                    let mut gate = state_clear.lock().unwrap();
                    if gate.unterminated_child() == Some(pid) {
                        gate.clear_unterminated_child();
                        true
                    } else {
                        false
                    }
                },
            );
            tx.send(ok).unwrap();
        });
        let ok = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("confirmação de término não pode travar no mutex");
        assert!(ok);
        handle.join().unwrap();
        assert!(state.lock().unwrap().termination_confirmed());

        // Se outro PID substituir o registro durante a confirmação, não limpa o
        // PID novo nem informa parada limpa.
        state.lock().unwrap().record_unterminated_child(7);
        let state_read = Arc::clone(&state);
        let state_clear = Arc::clone(&state);
        let ok = confirm_unterminated_child(
            || state_read.lock().unwrap().unterminated_child(),
            |_pid| {
                state_clear.lock().unwrap().record_unterminated_child(99);
                true
            },
            |pid| {
                let mut gate = state_clear.lock().unwrap();
                if gate.unterminated_child() == Some(pid) {
                    gate.clear_unterminated_child();
                    true
                } else {
                    false
                }
            },
        );
        assert!(!ok);
        assert_eq!(state.lock().unwrap().unterminated_child(), Some(99));

        // Falha ao resolver mantém o PID intacto.
        assert!(!confirm_unterminated_child(
            || Some(99),
            |_pid| false,
            |_pid| {
                state.lock().unwrap().clear_unterminated_child();
                true
            },
        ));
        assert_eq!(state.lock().unwrap().unterminated_child(), Some(99));
    }

    #[test]
    fn pendencia_de_orfao_externo_sobrevive_shutdown_reabertura_e_update() {
        let mut gate = BootGate::default();
        gate.record_unterminated_child(4242);
        // Saída normal não pode descartar a pendência nem abrir boot concorrente.
        gate.reserve_exit();
        assert!(!gate.termination_confirmed());
        assert_eq!(gate.unterminated_child(), Some(4242));
        assert_eq!(gate.try_begin_boot(), None);
        // Veto/liberação permite reabertura que falha e termina sem limpar a pendência.
        gate.release_exit_reservation();
        let generation = gate.try_begin_boot().expect("reabertura");
        assert!(gate.finish_attempt(generation));
        gate.finish_boot_worker();
        gate.end_update_install();
        assert_eq!(gate.unterminated_child(), Some(4242));
        // Preparação de atualização também mantém o registro até confirmação.
        assert!(gate.begin_update_install());
        assert_eq!(gate.unterminated_child(), Some(4242));
        assert!(!gate.termination_confirmed());
        // Só a limpeza após reconfirmação real remove o PID.
        gate.clear_unterminated_child();
        assert!(gate.termination_confirmed());
    }

    #[test]
    fn falha_de_bootstrap_antes_da_consulta_preserva_registro_em_saida_e_update() {
        use std::fs;
        let path =
            std::env::temp_dir().join(format!("atrium-r7-record-{}.pid", std::process::id()));
        let _ = fs::remove_file(&path);
        fs::write(&path, "pid=42\nport=51515\ncreation=345\n").unwrap();
        let mut gate = BootGate::with_record_path(&path);
        assert_eq!(gate.record_state, ServerRecordState::Unexamined);
        assert!(gate.record_state.blocks_stop_and_update());
        assert!(!gate.may_remove_record_on_stop(true));

        // Boot falha antes de cleanup_recorded_orphan: tenta e encerra worker
        // sem consultar/remover server.pid. A parada não pode apagar o arquivo.
        let generation = gate.try_begin_boot().unwrap();
        assert!(gate.finish_attempt(generation));
        gate.finish_boot_worker();
        assert!(gate.record_state.blocks_stop_and_update());
        assert!(!gate.may_remove_record_on_stop(true));
        assert!(path.exists(), "registro deve permanecer no disco");
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "pid=42\nport=51515\ncreation=345\n"
        );

        // Preparação de atualização também precisa recusar enquanto não examinado.
        assert!(gate.begin_update_install());
        assert!(gate.record_state.blocks_stop_and_update());
        assert!(!gate.may_remove_record_on_stop(true));

        // Reabertura cria um novo shell/gate com o mesmo arquivo real ainda
        // presente: continua não confirmado (não é ausência provada).
        assert!(path.exists());
        let reopened = BootGate::with_record_path(&path);
        assert_eq!(reopened.record_state, ServerRecordState::Unexamined);
        assert!(reopened.record_state.blocks_stop_and_update());
        assert!(!reopened.may_remove_record_on_stop(true));
        assert!(path.exists(), "reabertura não pode apagar o registro");

        // Só depois de remover/confirmar a ausência o estado libera stop/update.
        fs::remove_file(&path).unwrap();
        let confirmed = BootGate::with_record_path(&path);
        assert_eq!(confirmed.record_state, ServerRecordState::ConfirmedAbsent);
        assert!(!confirmed.record_state.blocks_stop_and_update());
        assert!(confirmed.may_remove_record_on_stop(true));
        assert!(!confirmed.may_remove_record_on_stop(false));
    }

    #[test]
    fn falha_ao_persistir_registro_mantem_pendencia_se_handle_nao_confirmar() {
        let mut gate = BootGate::default();
        gate.on_record_persist_failure(77, false);
        assert_eq!(gate.unterminated_child(), Some(77));
        assert_eq!(gate.record_state, ServerRecordState::Pending);
        assert!(gate.record_state.blocks_stop_and_update());

        let mut confirmed = BootGate::default();
        confirmed.on_record_persist_failure(77, true);
        assert_eq!(confirmed.unterminated_child(), None);
        assert_eq!(confirmed.record_state, ServerRecordState::ConfirmedAbsent);
        assert!(!confirmed.record_state.blocks_stop_and_update());
    }

    #[test]
    fn recuperacao_de_saida_persiste_registro_e_proximo_gate_bloqueia() {
        use std::fs;
        use std::process::{Command, Stdio};
        let path =
            std::env::temp_dir().join(format!("atrium-r8-exit-record-{}.pid", std::process::id()));
        let _ = fs::remove_file(&path);
        #[cfg(windows)]
        let mut child = Command::new("ping")
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("inicia filho real de teste");
        #[cfg(not(windows))]
        let mut child = Command::new("sleep")
            .arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("inicia filho real de teste");
        let pid = child.id();
        assert!(child.try_wait().unwrap().is_none());
        let mut gate = BootGate::with_record_path(&path);
        assert_eq!(gate.record_state, ServerRecordState::ConfirmedAbsent);
        gate.on_record_persist_failure(pid, false);
        assert_eq!(gate.record_state, ServerRecordState::Pending);
        assert_eq!(gate.unterminated_child(), Some(pid));

        // Shutdown/exit persiste PID/token em arquivo real quando não confirma término.
        let expected = format!("pid={pid}\nport=51515\ncreation=987654321\n");
        assert!(ensure_pending_record(
            &path,
            &expected,
            |text| text == expected,
            |p, bytes| fs::write(p, bytes).is_ok()
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), expected);

        // Próxima abertura vê o arquivo (Unexamined), não ausência confirmada.
        let next = BootGate::with_record_path(&path);
        assert_eq!(next.record_state, ServerRecordState::Unexamined);
        assert!(next.record_state.blocks_stop_and_update());
        assert!(!next.may_remove_record_on_stop(true));

        // Reexecução com mesmo registro é idempotente e não reescreve.
        assert!(ensure_pending_record(
            &path,
            &expected,
            |text| text == expected,
            |_, _| panic!("não deve reescrever registro correspondente")
        ));
        assert!(child.try_wait().unwrap().is_none());

        // Registro diferente preservado (não é sobrescrito pelo exit).
        fs::write(&path, "pid=99\nport=1\n").unwrap();
        assert!(!ensure_pending_record(
            &path,
            &expected,
            |text| text == expected,
            |_, _| panic!("não deve sobrescrever registro alheio")
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), "pid=99\nport=1\n");
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn limpeza_sem_pendencia_confirma_ausencia_e_libera_update_sem_apagar_outro_pid() {
        use std::fs;
        let path =
            std::env::temp_dir().join(format!("atrium-r9-clean-absent-{}.pid", std::process::id()));
        let _ = fs::remove_file(&path);
        fs::write(&path, "pid=42\nport=51515\ncreation=345\n").unwrap();
        let mut gate = BootGate::with_record_path(&path);
        assert_eq!(gate.record_state, ServerRecordState::Unexamined);
        assert!(gate.unterminated_child().is_none());
        // Sem a limpeza confirmada (regressão R9 #1/5.6), a parada normal
        // ficava bloqueada e não removia server.pid nem registrava o sucesso.
        assert!(gate.record_state.blocks_stop_and_update());
        assert!(!gate.may_remove_record_on_stop(true));
        fs::remove_file(&path).unwrap();
        // Primeira limpeza com gate recriado e sem PID pendente em memória.
        assert!(gate.confirm_record_absent(42));
        assert_eq!(gate.record_state, ServerRecordState::ConfirmedAbsent);
        assert!(!gate.record_state.blocks_stop_and_update());
        assert!(gate.may_remove_record_on_stop(true));
        // Falha de boot posterior não pode reintroduzir bloqueio.
        let generation = gate.try_begin_boot().unwrap();
        assert!(gate.finish_attempt(generation));
        gate.finish_boot_worker();
        assert!(gate.may_remove_record_on_stop(true));
        // Novo filho registrado mantém ConfirmedAbsent e permite preparar update.
        assert!(gate.begin_update_install());
        assert!(gate.may_remove_record_on_stop(true));
        gate.end_update_install();
        // Boot normal até atualizar continua liberado.
        let generation = gate.try_begin_boot().unwrap();
        assert!(gate.finish_attempt(generation));
        gate.finish_boot_worker();
        assert_eq!(gate.record_state, ServerRecordState::ConfirmedAbsent);
        assert!(gate.may_remove_record_on_stop(true));
        assert!(gate.begin_update_install());
        assert_eq!(gate.record_state, ServerRecordState::ConfirmedAbsent);

        // Pendência de PID distinto não pode ser limpa por engano.
        let mut other = BootGate::default();
        other.on_record_persist_failure(77, false);
        assert_eq!(other.record_state, ServerRecordState::Pending);
        assert!(!other.confirm_record_absent(42));
        assert_eq!(other.record_state, ServerRecordState::Pending);
        assert_eq!(other.unterminated_child(), Some(77));
        assert!(other.confirm_record_absent(77));
        assert_eq!(other.record_state, ServerRecordState::ConfirmedAbsent);
        assert_eq!(other.unterminated_child(), None);
    }

    #[test]
    fn timeout_do_worker_bloqueia_saida_mesmo_com_recuperacao() {
        let mut gate = BootGate::default();
        let generation = gate.try_begin_boot().unwrap();
        gate.reserve_exit();
        assert!(!gate.is_current(generation));
        assert!(gate.boot_running, "worker simulado ainda ativo");
        // Mesmo que houvesse arquivo persistido, worker ativo veta a saída.
        assert!(!exit_recovery_allowed(false, gate.boot_running, true));
        assert!(!exit_recovery_allowed(false, gate.boot_running, false));
        gate.finish_boot_worker();
        assert!(!gate.boot_running);
        // Sem worker ativo, pendência persistida permite; sem persistência não.
        assert!(exit_recovery_allowed(false, false, true));
        assert!(!exit_recovery_allowed(false, false, false));
        assert!(exit_recovery_allowed(true, false, false));
        assert!(!exit_recovery_allowed(false, true, false));
    }
}
