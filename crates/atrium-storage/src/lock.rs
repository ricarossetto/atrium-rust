//! Integração com o lock de instância única do `atrium-security`.
//!
//! O lock fica FORA do diretório de dados (em `temp_dir()`, com hash do
//! caminho absoluto do diretório raiz), no arquivo `0600` `.lock` cuja primeira
//! linha é o PID decimal (formato v2 inclui token local) e usa também um
//! arquivo persistente `.guard` com trava exclusiva do SO, liberada
//! automaticamente quando o processo morre. A política completa (takeover,
//! recuperação de lock órfão segura contra reutilização de PID, fail-closed
//! para conteúdo inválido) está em `atrium-security`.
//!
//! O armazenamento apenas reexporta um guard fino [`WorkspaceLock`] e métodos
//! de conveniência em [`crate::StateStore::acquire_instance_lock`]; o servidor
//! deve adquirir o lock antes de abrir sockets, registrar `[ATRIUM_INSTANCE_LOCKED]`
//! em `InstanceLocked` e chamar [`WorkspaceLock::release`] em SIGINT/SIGTERM.

use atrium_security::instance_lock::INSTANCE_LOCK_PREFIX;
use atrium_security::{InstanceLock, InstanceLockOptions, SecurityError};
use std::path::{Path, PathBuf};

/// Guarda do lock de instância por diretório de dados (wrapper do
/// [`InstanceLock`] do crate de segurança). Libera no `Drop`.
#[derive(Debug)]
pub struct WorkspaceLock {
    inner: InstanceLock,
}

impl WorkspaceLock {
    /// Adquire o lock com as opções padrão do Senda.
    pub fn acquire(data_directory: &Path) -> std::result::Result<Self, SecurityError> {
        InstanceLock::acquire(data_directory).map(|inner| Self { inner })
    }

    /// Adquire o lock com opções explícitas (dono lógico/tentativas de takeover).
    pub fn acquire_with_options(
        data_directory: &Path,
        options: &InstanceLockOptions,
    ) -> std::result::Result<Self, SecurityError> {
        InstanceLock::acquire_with_options(data_directory, options).map(|inner| Self { inner })
    }

    /// PID gravado no lock (o do próprio processo).
    pub fn pid(&self) -> i64 {
        self.inner.pid()
    }

    /// Rótulo lógico do dono.
    pub fn owner(&self) -> &str {
        self.inner.owner()
    }

    /// Token local de ownership do guard (redigido em `Debug`).
    pub fn token(&self) -> &str {
        self.inner.token()
    }

    /// Caminho do arquivo de lock em `temp_dir()`.
    pub fn lock_path(&self) -> &Path {
        self.inner.lock_path()
    }

    /// Caminho do diretório `.takeover`.
    pub fn takeover_path(&self) -> &Path {
        self.inner.takeover_path()
    }

    /// `true` enquanto o guard detém o lock.
    pub fn is_held(&self) -> bool {
        self.inner.is_held()
    }

    /// Libera o lock de forma segura e idempotente.
    pub fn release(&mut self) -> std::result::Result<bool, SecurityError> {
        self.inner.release()
    }

    /// Libera somente se o token apresentado coincidir com o do guard.
    pub fn release_with_token(&mut self, token: &str) -> std::result::Result<bool, SecurityError> {
        self.inner.release_with_token(token)
    }

    /// Acesso direto ao guard subjacente.
    pub fn inner(&self) -> &InstanceLock {
        &self.inner
    }

    /// Acesso mutável ao guard subjacente.
    pub fn inner_mut(&mut self) -> &mut InstanceLock {
        &mut self.inner
    }
}

/// Prefixo dos arquivos de lock do Senda (`atrium-instance-`).
pub const LOCK_FILE_PREFIX: &str = INSTANCE_LOCK_PREFIX;

/// Caminho do lock para um diretório de dados (reexportação de conveniência).
pub fn lock_path(data_directory: &Path) -> PathBuf {
    atrium_security::instance_lock_path(data_directory)
}
