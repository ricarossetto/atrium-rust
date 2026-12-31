//! Transições puras de abertura/atualização do servidor local.
//!
//! Serializa o boot com a instalação de atualização: um worker de abertura em
//! andamento é cancelado pela geração antes de o servidor ser encerrado, e o
//! bloqueio de atualização impede nova abertura até que o spawn do instalador
//! falhe (quando o bloqueio é liberado e o boot é reiniciado) ou o app saia.

/// Estado de coordenação entre boot do servidor e instalação de atualização.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct BootGate {
    pub busy: bool,
    pub boot_running: bool,
    pub update_locked: bool,
    pub generation: u64,
}

impl BootGate {
    /// Inicia uma geração de abertura se não houver boot/instalação em curso.
    pub fn try_begin_boot(&mut self) -> Option<u64> {
        if self.busy || self.boot_running || self.update_locked {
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

    /// Cancela a geração em andamento e bloqueia novas aberturas enquanto a
    /// instalação silenciosa é preparada/executada.
    pub fn begin_update_install(&mut self) -> bool {
        if self.update_locked {
            return false;
        }
        self.generation = self.generation.wrapping_add(1);
        self.busy = false;
        self.update_locked = true;
        true
    }

    /// Libera o bloqueio de atualização (usado quando o spawn do instalador
    /// falha antes de o app sair, permitindo religar o servidor local).
    pub fn end_update_install(&mut self) {
        self.update_locked = false;
    }

    /// Encerramento normal/forçado do app: cancela a geração e libera busy.
    pub fn shutdown(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.busy = false;
        self.update_locked = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn shutdown_cancela_geracao_e_nao_deixa_busy() {
        let mut gate = BootGate::default();
        let generation = gate.try_begin_boot().unwrap();
        gate.shutdown();
        assert!(!gate.busy);
        assert!(!gate.update_locked);
        assert!(!gate.is_current(generation));
        assert!(!gate.finish_attempt(generation));
        gate.finish_boot_worker();
        assert!(gate.try_begin_boot().is_some());
    }
}
