//! Operações de alto nível sobre o armazenamento real, usadas pela CLI e pelos
//! testes de integração. Não duplicam regra de persistência: apenas orquestram
//! `StateStore` e convertem metadados para saída segura (sem conteúdo de estado
//! nem segredos).

use std::fs;
use std::path::{Path, PathBuf};

use atrium_security::{EncryptionKey, LegacyTenantStateEnvelope, SecurityError, StateEnvelope};
use atrium_storage::{
    BackupFileInfo, RestoreOutcome, StateStore, StorageError, StorageLimits, WorkspaceLock,
    WorkspacePaths, BACKUP_SUFFIX, DEFAULT_WORKSPACE_ID,
};
use serde_json::Value;
use thiserror::Error;

use crate::ports::StateRepositoryError;

/// Teto de leitura de metadados do `state inspect`/`doctor` (32 MiB), evitando
/// carregar arquivos arbitrariamente grandes só para inspecionar o envelope.
const MAX_INSPECT_BYTES: u64 = 32 * 1024 * 1024;

/// Falha das operações de estado/backup da CLI/`ops`.
#[derive(Debug, Error)]
pub enum OpsError {
    /// Falha do store real (`atrium-storage`).
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// Outra instância viva mantém o lock do diretório de dados.
    #[error(
        "ATRIUM já está em execução neste diretório de dados (PID {holder_pid}). \
         Encerrando para evitar perda de dados."
    )]
    InstanceLocked {
        /// PID do processo que segura o lock.
        holder_pid: i64,
    },
    /// Falha de lock não atribuível a outro PID vivo.
    #[error("não foi possível adquirir a trava de instância: {0}")]
    InstanceLock(String),
}

impl OpsError {
    /// PID que mantém o lock, quando houver.
    pub fn locked_holder_pid(&self) -> Option<i64> {
        match self {
            OpsError::InstanceLocked { holder_pid } => Some(*holder_pid),
            _ => None,
        }
    }
}

fn acquire_instance_lock(data_dir: &Path) -> Result<WorkspaceLock, OpsError> {
    match WorkspaceLock::acquire(data_dir) {
        Ok(lock) => Ok(lock),
        Err(SecurityError::InstanceLocked { holder_pid }) => {
            Err(OpsError::InstanceLocked { holder_pid })
        }
        Err(error) => Err(OpsError::InstanceLock(error.to_string())),
    }
}

/// Metadados públicos do estado cifrado, sem expor o conteúdo decifrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateInspectSummary {
    /// Caminho do `app-state.json`.
    pub path: PathBuf,
    /// `true` quando o arquivo existe no disco.
    pub exists: bool,
    /// Tamanho do arquivo em bytes (`0` quando ausente).
    pub file_bytes: u64,
    /// Versão de schema declarada no envelope.
    pub schema_version: Option<u32>,
    /// Revisão opaca (ou fallback `updatedAt`) do envelope.
    pub revision: Option<String>,
    /// Instante da última gravação.
    pub updated_at: Option<String>,
    /// Versão do aplicativo gravada no envelope (formato atual).
    pub app_version: Option<String>,
    /// Algoritmo declarado (`aes-256-gcm` no formato atual).
    pub algorithm: Option<String>,
    /// `true` quando o envelope está no formato legado do `TenantContext`.
    pub legacy_envelope: bool,
    /// `true` quando há payload cifrado presente.
    pub state_present: bool,
    /// Resultado da abertura com a chave fornecida: `None` quando nenhuma
    /// chave foi apresentada (metadados apenas).
    pub decryptable: Option<bool>,
}

fn default_paths(data_dir: &Path) -> Result<WorkspacePaths, StorageError> {
    WorkspacePaths::resolve(data_dir, DEFAULT_WORKSPACE_ID)
}

fn build_store(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
) -> Result<StateStore, StorageError> {
    let paths = default_paths(data_dir)?;
    StateStore::new(paths, key, app_version.to_string()).map(|store| store.with_limits(limits))
}

enum InspectedEnvelope {
    Current(StateEnvelope),
    Legacy(LegacyTenantStateEnvelope),
}

fn parse_envelope(value: &Value) -> Result<InspectedEnvelope, StateRepositoryError> {
    if let Ok(envelope) = serde_json::from_value::<StateEnvelope>(value.clone()) {
        return Ok(InspectedEnvelope::Current(envelope));
    }
    if let Ok(legacy) = serde_json::from_value::<LegacyTenantStateEnvelope>(value.clone()) {
        legacy
            .validate()
            .map_err(|_| StateRepositoryError::Corrupt)?;
        return Ok(InspectedEnvelope::Legacy(legacy));
    }
    Err(StateRepositoryError::Corrupt)
}

/// Lê apenas metadados do `app-state.json` real (formato atual ou envelope
/// legado de tenant), sem retornar nem formatar o conteúdo do estado.
///
/// Quando `key` é informada, tenta abrir o payload em memória apenas para
/// responder `decryptable`; o conteúdo aberto é descartado e nunca é impresso.
pub fn inspect_state(
    data_dir: &Path,
    key: Option<&EncryptionKey>,
) -> Result<StateInspectSummary, StateRepositoryError> {
    let paths = default_paths(data_dir).map_err(|_| StateRepositoryError::Io)?;
    let path = paths.app_state_file();
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StateInspectSummary {
                path,
                exists: false,
                file_bytes: 0,
                schema_version: None,
                revision: None,
                updated_at: None,
                app_version: None,
                algorithm: None,
                legacy_envelope: false,
                state_present: false,
                decryptable: None,
            });
        }
        Err(_) => return Err(StateRepositoryError::Io),
    };
    if !metadata.is_file() {
        return Err(StateRepositoryError::Corrupt);
    }
    if metadata.len() > MAX_INSPECT_BYTES {
        return Err(StateRepositoryError::PayloadTooLarge {
            limit_bytes: MAX_INSPECT_BYTES as usize,
        });
    }
    let raw_bytes = fs::read(&path).map_err(|_| StateRepositoryError::Io)?;
    let text = std::str::from_utf8(&raw_bytes).map_err(|_| StateRepositoryError::Corrupt)?;
    let value: Value = serde_json::from_str(text).map_err(|_| StateRepositoryError::Corrupt)?;
    let envelope = parse_envelope(&value)?;
    match envelope {
        InspectedEnvelope::Current(envelope) => {
            let decryptable = key.map(|key| {
                envelope
                    .decrypt(key)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .is_some()
            });
            let revision = envelope.revision_or_updated_at();
            Ok(StateInspectSummary {
                path,
                exists: true,
                file_bytes: metadata.len(),
                schema_version: Some(envelope.schema_version),
                revision: (!revision.is_empty()).then(|| revision.to_string()),
                updated_at: (!envelope.updated_at.is_empty()).then(|| envelope.updated_at.clone()),
                app_version: Some(envelope.app_version),
                algorithm: Some(envelope.algorithm),
                legacy_envelope: false,
                state_present: !envelope.encrypted.ciphertext.is_empty(),
                decryptable,
            })
        }
        InspectedEnvelope::Legacy(envelope) => {
            let decryptable = key.map(|key| {
                envelope
                    .decrypt(key)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                    .is_some()
            });
            let revision = envelope.revision_or_updated_at();
            Ok(StateInspectSummary {
                path,
                exists: true,
                file_bytes: metadata.len(),
                schema_version: Some(envelope.schema_version()),
                revision: (!revision.is_empty()).then(|| revision.to_string()),
                updated_at: (!envelope.updated_at.is_empty()).then(|| envelope.updated_at.clone()),
                app_version: None,
                algorithm: None,
                legacy_envelope: true,
                state_present: !envelope.encrypted.ciphertext.is_empty(),
                decryptable,
            })
        }
    }
}

/// Resumo do boot/migração real do estado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateMigrationReport {
    /// Status observável após o boot (`NEW_INSTALL`, `READY`, ...).
    pub status: String,
    /// Schema detectado antes da migração, quando houve migração.
    pub from_version: Option<u32>,
    /// Schema final (12) quando houve migração.
    pub to_version: Option<u32>,
    /// Passos aplicados (`1->2`, ...).
    pub migrations_applied: Vec<String>,
    /// Motivo de recuperação/quarentena, quando aplicável.
    pub recovery_reason: Option<String>,
    /// Mensagem apresentável de recuperação, quando aplicável.
    pub recovery_message: Option<String>,
    /// Revisão vigente ao final.
    pub revision: Option<String>,
    /// Instante da última gravação/migração ao final.
    pub updated_at: Option<String>,
}

/// Executa o boot real (`StateStore::init`), que aplica migrações 1→12 com
/// backup pré-migração e quarentena em caso de falha. Não imprime conteúdo.
pub fn migrate_state(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
) -> Result<StateMigrationReport, OpsError> {
    let _lock = acquire_instance_lock(data_dir)?;
    let store = build_store(data_dir, key, app_version, limits)?;
    let outcome = store.init()?;
    Ok(StateMigrationReport {
        status: outcome.status.as_str().to_string(),
        from_version: outcome.migration.as_ref().map(|item| item.from_version),
        to_version: outcome.migration.as_ref().map(|item| item.to_version),
        migrations_applied: outcome
            .migration
            .as_ref()
            .map(|item| item.migrations_applied.clone())
            .unwrap_or_default(),
        recovery_reason: outcome
            .recovery_details
            .as_ref()
            .map(|details| details.reason.clone()),
        recovery_message: outcome
            .recovery_details
            .as_ref()
            .and_then(|details| details.message.clone()),
        revision: outcome.revision,
        updated_at: outcome.updated_at,
    })
}

/// Metadados seguros de um backup criado pelo CLI/HTTP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFileSummary {
    /// Nome do arquivo em `backups/`.
    pub file_name: String,
    /// Caminho completo do arquivo.
    pub path: PathBuf,
    /// Tamanho do arquivo em bytes.
    pub size_bytes: u64,
    /// Instante de criação (`createdAt`).
    pub created_at: String,
    /// Checksum SHA-256 hex do texto puro do estado, quando disponível.
    pub checksum: Option<String>,
}

/// Cria um backup manual do estado atual via `StateStore::create_backup`.
pub fn create_backup_file(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
    created_by: &str,
) -> Result<BackupFileSummary, OpsError> {
    let _lock = acquire_instance_lock(data_dir)?;
    let store = build_store(data_dir, key, app_version, limits)?;
    let _ = store.init()?;
    let record = store.create_backup(created_by)?;
    let size_bytes = fs::metadata(&record.path)
        .map(|metadata| metadata.len())
        .unwrap_or(0);
    Ok(BackupFileSummary {
        file_name: record.file_name,
        path: record.path,
        size_bytes,
        created_at: record.created_at,
        checksum: record.checksum,
    })
}

/// Lista os backups presentes em `backups/` sem abrir o estado.
pub fn list_backups(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
) -> Result<Vec<BackupFileInfo>, OpsError> {
    let store = build_store(data_dir, key, app_version, limits)?;
    Ok(store.list_backups()?)
}

/// Lista backups `.atrium-backup` em `backups/` sem exigir a chave de
/// criptografia (apenas metadados de nomes/tamanhos).
pub fn list_backup_files(data_dir: &Path) -> Result<Vec<BackupFileInfo>, OpsError> {
    let paths = default_paths(data_dir)?;
    let directory = paths.backups_dir();
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(StorageError::io("listar backups", error).into()),
    };
    let mut backups = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| StorageError::io("listar backups", error))?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if !file_name.ends_with(BACKUP_SUFFIX) {
            continue;
        }
        let metadata = entry
            .metadata()
            .map_err(|error| StorageError::io("listar backups", error))?;
        if !metadata.is_file() {
            continue;
        }
        backups.push(BackupFileInfo {
            file_name,
            size_bytes: metadata.len(),
        });
    }
    backups.sort_by(|left, right| left.file_name.cmp(&right.file_name));
    Ok(backups)
}

/// Restaura um backup a partir do texto JSON (limite de transporte do store).
pub fn restore_backup_text(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
    backup_json: &str,
    actor: &str,
) -> Result<RestoreOutcome, OpsError> {
    let _lock = acquire_instance_lock(data_dir)?;
    let store = build_store(data_dir, key, app_version, limits)?;
    let _ = store.init()?;
    Ok(store.restore_backup_text(backup_json, actor)?)
}

/// Restaura um arquivo de `backups/` pelo nome.
pub fn restore_backup_by_name(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
    file_name: &str,
    actor: &str,
) -> Result<RestoreOutcome, OpsError> {
    let _lock = acquire_instance_lock(data_dir)?;
    let store = build_store(data_dir, key, app_version, limits)?;
    let _ = store.init()?;
    Ok(store.restore_backup_file(file_name, actor)?)
}

/// Lê um arquivo de backup externo com limite de bytes e restaura pelo texto.
pub fn restore_backup_from_path(
    data_dir: &Path,
    key: EncryptionKey,
    app_version: &str,
    limits: StorageLimits,
    path: &Path,
    actor: &str,
) -> Result<RestoreOutcome, OpsError> {
    let metadata = fs::metadata(path).map_err(|error| StorageError::io("ler backup", error))?;
    if !metadata.is_file() {
        return Err(StorageError::backup("Arquivo de backup inválido.").into());
    }
    if metadata.len() > limits.max_backup_bytes as u64 {
        return Err(StorageError::PayloadTooLarge {
            limit_bytes: limits.max_backup_bytes,
        }
        .into());
    }
    let text = fs::read_to_string(path).map_err(|error| StorageError::io("ler backup", error))?;
    let _lock = acquire_instance_lock(data_dir)?;
    let store = build_store(data_dir, key, app_version, limits)?;
    let _ = store.init()?;
    Ok(store.restore_backup_text(&text, actor)?)
}
