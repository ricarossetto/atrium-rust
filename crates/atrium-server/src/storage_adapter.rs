//! Adaptador real de persistência: [`atrium_storage::StateStore`].
//!
//! Encapsula o store oficial (envelope AES-256-GCM, revisão/409, migrações
//! 1→12, quarentena/recuperação, backups e saúde) atrás de
//! [`crate::ports::StateRepository`]. As operações fazem E/S e criptografia;
//! os handlers assíncronos as executam em `tokio::task::spawn_blocking`.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use atrium_core::CoreError;
use atrium_security::SecurityError;
use atrium_storage::{
    format_iso8601_ms, StateStore, StorageError, StorageLimits, WorkspacePaths, BACKUP_FILE_PREFIX,
    BACKUP_SUFFIX, SAFETY_SNAPSHOT_PREFIX,
};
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

    fn current_revision(&self) -> Result<Option<String>, StateRepositoryError> {
        self.store.current_revision().map_err(map_storage_error)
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

    fn workspace_id(&self) -> Option<&str> {
        Some(self.store.workspace_id())
    }

    fn list_backups(&self) -> Result<Vec<BackupEntryDto>, BackupError> {
        const MAX_LISTED_BACKUPS: usize = 500;
        let mut files = self.store.list_backups().map_err(map_backup_error)?;
        // Ordena decrescente por nome antes de truncar para preservar os mais recentes (I-R2-02).
        files.sort_by(|left, right| right.file_name.cmp(&left.file_name));
        let backups_dir = self.store.paths().backups_dir();
        let mut entries: Vec<BackupEntryDto> = files
            .into_iter()
            .take(MAX_LISTED_BACKUPS)
            .map(|info| {
                let path = backups_dir.join(&info.file_name);
                let created_at = extract_backup_created_at(&path, &info.file_name);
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

/// Extrai `createdAt` lendo apenas o cabeçalho (máx. 512 bytes) do arquivo
/// `.atrium-backup` para evitar carregar/parsear ciphertexts multi-megabyte em
/// `GET /api/system/backups`; recorre ao timestamp do nome ou mtime se ausente.
fn extract_backup_created_at(path: &Path, file_name: &str) -> String {
    const HEAD_LIMIT_BYTES: u64 = 512;
    if let Ok(file) = File::open(path) {
        let mut buf = Vec::with_capacity(HEAD_LIMIT_BYTES as usize);
        if file.take(HEAD_LIMIT_BYTES).read_to_end(&mut buf).is_ok() {
            let head = String::from_utf8_lossy(&buf);
            if let Some(ts) = parse_json_string_field(&head, "createdAt") {
                return ts;
            }
        }
    }
    if let Some(ts) = parse_backup_slug_timestamp(file_name) {
        return ts;
    }
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|mtime| mtime.duration_since(UNIX_EPOCH).ok())
        .map(|dur| format_iso8601_ms(dur.as_millis().min(i64::MAX as u128) as i64))
        .unwrap_or_default()
}

fn parse_json_string_field(head: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = head.find(&needle)?;
    let after_key = head.get(pos + needle.len()..)?;
    let after_colon = after_key.trim_start().strip_prefix(':')?;
    let after_quote = after_colon.trim_start().strip_prefix('"')?;
    let end = after_quote.find('"')?;
    let value = after_quote.get(..end)?.trim();
    if value.is_empty() || value.len() > 64 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_string())
}

fn parse_backup_slug_timestamp(file_name: &str) -> Option<String> {
    let stem = file_name.strip_suffix(BACKUP_SUFFIX)?;
    let raw = stem
        .strip_prefix(BACKUP_FILE_PREFIX)
        .or_else(|| stem.strip_prefix(SAFETY_SNAPSHOT_PREFIX))?;
    // Formato gerado por timestamp_slug: YYYY-MM-DDTHH-MM-SS-mmmZ
    let bytes = raw.as_bytes();
    if bytes.len() < 24 || bytes[10] != b'T' || bytes[23] != b'Z' {
        return None;
    }
    let date = raw.get(0..10)?;
    let hh = raw.get(11..13)?;
    let mm = raw.get(14..16)?;
    let ss = raw.get(17..19)?;
    let ms = raw.get(20..23)?;
    if ![hh, mm, ss, ms]
        .iter()
        .all(|part| part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(format!("{date}T{hh}:{mm}:{ss}.{ms}Z"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_backup_created_at_tolera_corte_utf8_multibyte() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file_name = "atrium-backup-2026-01-01T00-00-00-000Z.atrium-backup";
        let path = dir.path().join(file_name);
        let prefix = r#"{"createdAt":"2026-12-19T05:00:00.123Z","createdBy":""#;
        let pad_len = 511 - prefix.len();
        let mut raw = Vec::new();
        raw.extend_from_slice(prefix.as_bytes());
        raw.extend(std::iter::repeat_n(b'a', pad_len));
        // Caractere UTF-8 de 2 bytes ("é") cruzando exatamente o byte 512.
        raw.extend_from_slice("é".as_bytes());
        raw.extend_from_slice(br#"","payload":"..."}"#);
        fs::write(&path, &raw).expect("write backup fixture");

        assert_eq!(
            extract_backup_created_at(&path, file_name),
            "2026-12-19T05:00:00.123Z"
        );
    }

    #[test]
    fn list_backups_ordena_decrescente_antes_de_truncar_em_500() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = atrium_security::EncryptionKey::from_bytes([7u8; 32]);
        let repo = StorageStateRepository::new(
            dir.path(),
            key,
            "0.1.0-test".to_string(),
            StorageLimits::default(),
        )
        .expect("repo");
        repo.init().expect("init");
        let backups_dir = repo.store.paths().backups_dir();
        fs::create_dir_all(&backups_dir).expect("create backups_dir");

        for i in 0..505usize {
            let day = 1 + (i % 28);
            let hh = (i / 28) % 24;
            let name = format!("atrium-backup-2026-01-{day:02}T{hh:02}-00-{i:03}Z.atrium-backup");
            let file_name = format!("atrium-backup-seq-{i:04}.atrium-backup");
            let created_at = format!("2026-01-{day:02}T{hh:02}:00:{:02}.000Z", i % 60);
            let body = format!(r#"{{"createdAt":"{created_at}","tag":"{name}"}}"#);
            fs::write(backups_dir.join(file_name), body).expect("write backup");
        }

        let listed = repo.list_backups().expect("list_backups");
        assert_eq!(listed.len(), 500);
        assert!(listed
            .iter()
            .any(|b| b.name == "atrium-backup-seq-0504.atrium-backup"));
        assert!(!listed
            .iter()
            .any(|b| b.name == "atrium-backup-seq-0000.atrium-backup"));
        assert!(!listed
            .iter()
            .any(|b| b.name == "atrium-backup-seq-0004.atrium-backup"));
    }
}
