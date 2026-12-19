//! Adaptador real de persistência: [`atrium_storage::StateStore`].
//!
//! Encapsula o store oficial (envelope AES-256-GCM, revisão/409, migrações
//! 1→12, quarentena/recuperação, backups e saúde) atrás de
//! [`crate::ports::StateRepository`]. As operações fazem E/S e criptografia;
//! os handlers assíncronos as executam em `tokio::task::spawn_blocking`.

use std::fs;
use std::sync::Arc;

use atrium_core::CoreError;
use atrium_security::SecurityError;
use atrium_storage::{StateStore, StorageError, StorageLimits, WorkspacePaths};
use serde_json::Value;

use crate::ports::{
    BackupEntryDto, BackupError, BackupRestoreDto, StateEnvelope, StateRepository,
    StateRepositoryError, StoreHealthInfo,
};

/// Repositório de estado real usando `atrium-storage`.
pub struct StorageStateRepository {
    store: Arc<StateStore>,
}

impl StorageStateRepository {
    /// Cria o store no workspace padrão (`ws-default`) do diretório de dados.
    pub fn new(
        data_dir: impl AsRef<std::path::Path>,
        key: atrium_security::EncryptionKey,
        app_version: impl Into<String>,
        limits: StorageLimits,
    ) -> Result<Self, StorageError> {
        let paths = WorkspacePaths::default_workspace(data_dir.as_ref())?;
        let store = StateStore::new(paths, key, app_version)?.with_limits(limits);
        Ok(Self {
            store: Arc::new(store),
        })
    }

    /// Envolve um `StateStore` já construído.
    pub fn from_store(store: Arc<StateStore>) -> Self {
        Self { store }
    }

    /// Acesso ao store subjacente (backups, lock, testes).
    pub fn store(&self) -> &StateStore {
        &self.store
    }

    /// Executa o boot (`init`) no store real, incluindo migrações/quarentena.
    pub fn init(&self) -> Result<atrium_storage::InitOutcome, StorageError> {
        self.store.init()
    }
}

fn map_storage_error(error: StorageError) -> StateRepositoryError {
    match error {
        StorageError::RevisionConflict { current_revision } => {
            StateRepositoryError::Conflict { current_revision }
        }
        StorageError::FutureSchema { found, current } => StateRepositoryError::FutureSchema {
            found_version: u64::from(found),
            current_version: current,
        },
        StorageError::PayloadTooLarge { limit_bytes } => {
            StateRepositoryError::PayloadTooLarge { limit_bytes }
        }
        StorageError::RecoveryRequired(_) => StateRepositoryError::RecoveryRequired,
        StorageError::InvalidState(message) => StateRepositoryError::InvalidState(message),
        StorageError::Core(CoreError::FutureSchema { found, current }) => {
            StateRepositoryError::FutureSchema {
                found_version: u64::from(found),
                current_version: current,
            }
        }
        StorageError::Core(CoreError::InvalidState(message)) => {
            StateRepositoryError::InvalidState(message)
        }
        StorageError::CorruptedState(_)
        | StorageError::StateUnreadable
        | StorageError::Core(_)
        | StorageError::Security(_) => StateRepositoryError::Corrupt,
        StorageError::Io { .. } | StorageError::LockPoisoned => StateRepositoryError::Io,
        StorageError::InvalidWorkspaceId(_)
        | StorageError::InvalidWorkspacePath(_)
        | StorageError::BackupInvalid(_)
        | StorageError::BackupNotFound(_)
        | StorageError::InvalidFileName(_) => StateRepositoryError::Io,
    }
}

impl StateRepository for StorageStateRepository {
    fn load(&self) -> Result<Option<StateEnvelope>, StateRepositoryError> {
        let loaded = self.store.load().map_err(map_storage_error)?;
        Ok(loaded.map(|item| StateEnvelope {
            revision: Some(item.revision),
            schema_version: item.schema_version,
            updated_at: item.updated_at,
            state: Some(item.state),
        }))
    }

    fn save(
        &self,
        expected_revision: Option<&str>,
        next_state: Value,
    ) -> Result<StateEnvelope, StateRepositoryError> {
        let outcome = self
            .store
            .save(&next_state, expected_revision)
            .map_err(map_storage_error)?;
        Ok(StateEnvelope {
            revision: Some(outcome.revision),
            schema_version: outcome.schema_version,
            updated_at: outcome.updated_at,
            state: Some(next_state),
        })
    }

    fn health(&self) -> Result<StoreHealthInfo, StateRepositoryError> {
        let health = self.store.health().map_err(map_storage_error)?;
        Ok(StoreHealthInfo {
            store_status: health.store_status().to_string(),
            store_integrity: health.store_integrity().to_string(),
            recovery_details: health
                .recovery_details
                .as_ref()
                .and_then(|details| serde_json::to_value(details).ok()),
            last_migration_at: health.last_migration_at.clone(),
        })
    }

    fn list_backups(&self) -> Result<Vec<BackupEntryDto>, BackupError> {
        let files = self.store.list_backups().map_err(map_backup_error)?;
        let mut entries: Vec<BackupEntryDto> = files
            .into_iter()
            .map(|info| {
                let created_at = self
                    .store
                    .read_backup_file(&info.file_name)
                    .map(|record| record.created_at)
                    .unwrap_or_default();
                BackupEntryDto {
                    name: info.file_name,
                    size_bytes: info.size_bytes,
                    created_at,
                }
            })
            .collect();
        entries.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| right.name.cmp(&left.name))
        });
        Ok(entries)
    }

    fn create_backup(&self, created_by: &str) -> Result<BackupEntryDto, BackupError> {
        let record = self
            .store
            .create_backup(created_by)
            .map_err(map_backup_error)?;
        let size_bytes = fs::metadata(&record.path)
            .map(|meta| meta.len())
            .unwrap_or(0);
        Ok(BackupEntryDto {
            name: record.file_name,
            size_bytes,
            created_at: record.created_at,
        })
    }

    fn restore_backup_file(
        &self,
        file_name: &str,
        actor: &str,
    ) -> Result<BackupRestoreDto, BackupError> {
        let outcome = self
            .store
            .restore_backup_file(file_name, actor)
            .map_err(map_backup_error)?;
        Ok(BackupRestoreDto {
            restored_from: file_name.to_string(),
            revision: outcome.revision,
            safety_snapshot: outcome.safety_snapshot,
        })
    }
}

fn map_backup_error(error: StorageError) -> BackupError {
    match error {
        StorageError::BackupNotFound(_) => BackupError::NotFound,
        StorageError::InvalidFileName(_) => {
            BackupError::InvalidName("Nome de backup inválido.".to_string())
        }
        StorageError::BackupInvalid(message) => BackupError::Invalid(message),
        StorageError::InvalidState(message) => BackupError::Invalid(message),
        StorageError::Security(SecurityError::WorkspaceMismatch) => BackupError::WorkspaceMismatch,
        StorageError::PayloadTooLarge { .. } => BackupError::PayloadTooLarge,
        StorageError::FutureSchema { found, current } => BackupError::FutureSchema {
            found_version: u64::from(found),
            current_version: current,
        },
        StorageError::Core(CoreError::FutureSchema { found, current }) => {
            BackupError::FutureSchema {
                found_version: u64::from(found),
                current_version: current,
            }
        }
        StorageError::RecoveryRequired(_) => BackupError::RecoveryRequired,
        _ => BackupError::Io,
    }
}
