//! Backups `.atrium-backup` (formato padrão `atrium-encrypted-backup-v2` com
//! AAD de `workspaceId`), snapshot pré-restauração, restauração validada com
//! migração e backups pré-migração.
//!
//! O formato do arquivo é o do Senda (`server.mjs`/`lib/security.mjs`), com
//! `workspaceId` autenticado via AAD no v2; backups legados do Senda no
//! formato `atrium-encrypted-backup-v1` (sem AAD) continuam aceitos na leitura
//! com aviso de auditoria registrado na restauração:
//!
//! ```json
//! {
//!   "format": "atrium-encrypted-backup-v2",
//!   "createdAt": "2026-01-01T00:00:00.000Z",
//!   "createdBy": "system",
//!   "appVersion": "3.5.1",
//!   "workspaceId": "ws-default",
//!   "purpose": "...",          // opcional
//!   "sourceRevision": "...",   // opcional
//!   "encryptedState": { "iv": "...", "tag": "...", "ciphertext": "..." },
//!   "checksum": "<sha256 hex do JSON puro>"
//! }
//! ```
//!
//! A criação usa [`atrium_security::create_encrypted_backup`] (valida o
//! contrato JSON Rust→Senda: objeto compacto, inteiros seguros, sem
//! `1.0`/expoente). A restauração valida formato, vínculo de escritório,
//! decifragem, JSON, checksum, schema/estado e migra schemas antigos **antes**
//! de tocar no estado atual; qualquer recusa preserva bytes e revisão.
//!
//! Backups pré-migração (`migrations/pre-migration/pre-migration-*.atrium-backup`)
//! guardam o envelope cifrado bruto anterior à migração (formato do Senda);
//! [`StateStore::restore_pre_migration_backup`] aceita tanto esse envelope
//! (migrando-o de volta ao schema corrente) quanto um `.atrium-backup` padrão.

use crate::atomic::{create_new_durable, list_files_with_suffix};
use crate::error::{Result, StorageError};
use crate::health::reasons;
use crate::migrations::{run_state_migrations, CURRENT_DATA_VERSION, CURRENT_SCHEMA_VERSION};
use crate::store::{parse_state_schema_version, StateStore};
use crate::time::timestamp_slug;
use crate::workspace::{
    backup_file_path, pre_migration_file_path, resolve_child_file, WorkspacePaths,
};
use atrium_core::record_rules::normalize_legacy_records;
use atrium_core::state::validate_state;
use atrium_core::CoreError;
use atrium_security::{
    create_encrypted_backup, random_bytes, BackupMetadata, EncryptedBackup,
    ENCRYPTED_BACKUP_FORMAT, ENCRYPTED_BACKUP_FORMAT_V1,
};
use serde_json::Value;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Finalidade do snapshot de segurança criado antes de restaurar um backup.
pub const PRE_RESTORE_SNAPSHOT_PURPOSE: &str = "pre-restore-safety-snapshot";
/// Prefixo dos arquivos de backup manual em `backups/`.
pub const BACKUP_FILE_PREFIX: &str = "atrium-backup-";
/// Prefixo dos snapshots de segurança pré-restauração.
pub const SAFETY_SNAPSHOT_PREFIX: &str = "safety-snapshot-pre-restore-";
/// Prefixo dos backups automáticos pré-migração.
pub const PRE_MIGRATION_PREFIX: &str = "pre-migration-";
/// Sufixo de todos os arquivos de backup.
pub const BACKUP_SUFFIX: &str = ".atrium-backup";

/// Metadados de um arquivo de backup atualmente no disco.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFileInfo {
    /// Nome do arquivo no diretório de backups.
    pub file_name: String,
    /// Tamanho em bytes.
    pub size_bytes: u64,
}

/// Resultado de criar/gravar um arquivo de backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFileRecord {
    /// Nome do arquivo gravado.
    pub file_name: String,
    /// Caminho absoluto do arquivo gravado.
    pub path: PathBuf,
    /// Instante de criação (`createdAt`).
    pub created_at: String,
    /// Checksum SHA-256 hex do texto puro do estado.
    pub checksum: Option<String>,
    /// Payload cifrado completo.
    pub payload: EncryptedBackup,
}

/// Resultado de uma restauração bem-sucedida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// Nova revisão gravada no estado restaurado.
    pub revision: String,
    /// Instante da gravação do estado restaurado.
    pub updated_at: String,
    /// Versão de schema final (12).
    pub schema_version: u32,
    /// Versão de dados final (12).
    pub data_version: u32,
    /// Schema de origem quando o backup precisou ser migrado.
    pub migrated_from: Option<u32>,
    /// Nome do snapshot de segurança criado antes da restauração.
    pub safety_snapshot: Option<String>,
    /// Aviso de auditoria quando um backup legado `atrium-encrypted-backup-v1`
    /// (sem AAD de `workspaceId`) foi restaurado.
    pub legacy_v1_warning: Option<String>,
}

fn hex_suffix(bytes: usize) -> String {
    random_bytes(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn unique_backup_name(directory: &Path, base: &str) -> Result<String> {
    let stem = base.strip_suffix(BACKUP_SUFFIX).unwrap_or(base);
    for _ in 0..32 {
        let candidate = format!("{stem}-{}{BACKUP_SUFFIX}", hex_suffix(8));
        if !directory.join(&candidate).exists() {
            return Ok(candidate);
        }
    }
    Err(StorageError::io(
        "gerar nome único de backup",
        std::io::Error::new(
            ErrorKind::AlreadyExists,
            "Não foi possível gerar nome único de backup após 32 tentativas.",
        ),
    ))
}

fn write_unique_backup_json(
    directory: &Path,
    base: &str,
    value: &Value,
    max_bytes: Option<usize>,
) -> Result<(String, PathBuf)> {
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|error| {
        StorageError::InvalidState(format!("Falha ao serializar JSON: {error}"))
    })?;
    bytes.push(b'\n');
    if let Some(limit_bytes) = max_bytes {
        if bytes.len() > limit_bytes {
            return Err(StorageError::PayloadTooLarge { limit_bytes });
        }
    }
    let stem = base.strip_suffix(BACKUP_SUFFIX).unwrap_or(base);
    for _ in 0..32 {
        let candidate = format!("{stem}-{}{BACKUP_SUFFIX}", hex_suffix(8));
        let target = directory.join(&candidate);
        match create_new_durable(&target, &bytes) {
            Ok(()) => return Ok((candidate, target)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(StorageError::io("gravar arquivo de backup", error)),
        }
    }
    // Fallback defensivo: preserva `unique_backup_name` exercitada e falha fechado.
    let _ = unique_backup_name(directory, base)?;
    Err(StorageError::io(
        "criar arquivo de backup",
        std::io::Error::new(
            ErrorKind::AlreadyExists,
            "Não foi possível criar arquivo de backup exclusivo após 32 tentativas.",
        ),
    ))
}

/// Grava o backup automático pré-migração no formato `atrium-encrypted-backup-v2`
/// com `workspaceId` autenticado em AAD (`pre-migration-<timestamp>-<hex>.atrium-backup`,
/// `0600`, criação exclusiva sem sobrescrever).
pub(crate) fn write_pre_migration_envelope(
    paths: &WorkspacePaths,
    key: &atrium_security::EncryptionKey,
    app_version: &str,
    state_value: &Value,
    now_iso: &str,
    max_backup_bytes: usize,
) -> Result<PathBuf> {
    let directory = paths.ensure_pre_migration_dir()?;
    let plaintext = serde_json::to_vec(state_value).map_err(|error| {
        StorageError::InvalidState(format!("Falha ao serializar estado pré-migração: {error}"))
    })?;
    let payload = create_encrypted_backup(
        key,
        &plaintext,
        BackupMetadata {
            created_at: now_iso.to_string(),
            created_by: "system".to_string(),
            app_version: app_version.to_string(),
            workspace_id: paths.workspace_id().to_string(),
            purpose: Some("pre-migration".to_string()),
            source_revision: None,
        },
    )
    .map_err(StorageError::from_backup_security)?;
    let value = serde_json::to_value(&payload).map_err(|error| {
        StorageError::InvalidState(format!("Falha ao serializar backup pré-migração: {error}"))
    })?;
    let base = format!(
        "{PRE_MIGRATION_PREFIX}{}{BACKUP_SUFFIX}",
        timestamp_slug(now_iso)
    );
    let (_, target) = write_unique_backup_json(&directory, &base, &value, Some(max_backup_bytes))?;
    Ok(target)
}

/// Converte um nome de arquivo de backup em caminho dentro de `backups/`.
fn backup_path_in(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    backup_file_path(paths, file_name)
}

fn read_backup_file_text(store: &StateStore, path: &Path, label: &str) -> Result<String> {
    match store.read_limited_text(path, store.limits().max_backup_bytes)? {
        Some(text) => Ok(text),
        None => Err(StorageError::BackupNotFound(label.to_string())),
    }
}

impl StateStore {
    fn build_backup_payload_at(
        &self,
        state: &Value,
        created_at: &str,
        created_by: &str,
        purpose: Option<&str>,
        source_revision: Option<&str>,
    ) -> Result<EncryptedBackup> {
        let plaintext = serde_json::to_vec(state).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar o estado do backup: {error}"))
        })?;
        create_encrypted_backup(
            &self.key,
            &plaintext,
            BackupMetadata {
                created_at: created_at.to_string(),
                created_by: created_by.to_string(),
                app_version: self.app_version.clone(),
                workspace_id: self.paths().workspace_id().to_string(),
                purpose: purpose.map(str::to_string),
                source_revision: source_revision.map(str::to_string),
            },
        )
        .map_err(StorageError::from_backup_security)
    }

    /// Monta o payload `.atrium-backup` para um estado sem gravar em disco
    /// (usado por rotas HTTP que devolvem `backupData`).
    pub fn build_backup_payload(
        &self,
        state: &Value,
        created_by: &str,
        purpose: Option<&str>,
        source_revision: Option<&str>,
    ) -> Result<EncryptedBackup> {
        let created_at = self.now_iso();
        self.build_backup_payload_at(state, &created_at, created_by, purpose, source_revision)
    }

    fn write_backup_record(
        &self,
        directory: &Path,
        base_name: &str,
        payload: &EncryptedBackup,
        max_bytes: Option<usize>,
    ) -> Result<BackupFileRecord> {
        let value = serde_json::to_value(payload).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar backup: {error}"))
        })?;
        let (file_name, target) =
            write_unique_backup_json(directory, base_name, &value, max_bytes)?;
        Ok(BackupFileRecord {
            file_name,
            path: target,
            created_at: payload.created_at.clone(),
            checksum: payload.checksum.clone(),
            payload: payload.clone(),
        })
    }

    /// Cria um backup manual do estado atual em `backups/`.
    ///
    /// Em instalação nova (`NEW_INSTALL`) usa o estado vazio oficial
    /// (estado vazio de backup oficial do Senda). Em modo de recuperação/schema futuro a
    /// criação é recusada com 423.
    pub fn create_backup(&self, created_by: &str) -> Result<BackupFileRecord> {
        let _guard = self.lock_mutation()?;
        let health = self.health()?;
        if health.is_write_blocked() {
            return Err(StorageError::RecoveryRequired(Box::new(
                health.recovery_details.unwrap_or_default(),
            )));
        }
        let state = match self.read_current_envelope_locked()? {
            Some(current) => current.state,
            None => self.empty_backup_state()?,
        };
        let now_iso = self.now_iso();
        let payload = self.build_backup_payload_at(&state, &now_iso, created_by, None, None)?;
        let directory = self.paths().ensure_backups_dir()?;
        let base = format!(
            "{BACKUP_FILE_PREFIX}{}{BACKUP_SUFFIX}",
            timestamp_slug(&now_iso)
        );
        self.write_backup_record(
            &directory,
            &base,
            &payload,
            Some(self.limits().max_backup_bytes),
        )
    }

    fn create_safety_snapshot_locked(
        &self,
        state: &Value,
        created_by: &str,
        source_revision: &str,
        now_iso: &str,
    ) -> Result<BackupFileRecord> {
        let payload = self.build_backup_payload_at(
            state,
            now_iso,
            created_by,
            Some(PRE_RESTORE_SNAPSHOT_PURPOSE),
            Some(source_revision),
        )?;
        let directory = self.paths().ensure_backups_dir()?;
        let base = format!(
            "{SAFETY_SNAPSHOT_PREFIX}{}{BACKUP_SUFFIX}",
            timestamp_slug(now_iso)
        );
        self.write_backup_record(
            &directory,
            &base,
            &payload,
            Some(self.limits().max_backup_bytes),
        )
    }

    /// Lista backups (`.atrium-backup`, incluindo snapshots de segurança)
    /// presentes em `backups/`, ordenados por nome.
    pub fn list_backups(&self) -> Result<Vec<BackupFileInfo>> {
        let files = list_files_with_suffix(&self.paths().backups_dir(), BACKUP_SUFFIX)?;
        Ok(files
            .into_iter()
            .map(|(file_name, size_bytes)| BackupFileInfo {
                file_name,
                size_bytes,
            })
            .collect())
    }

    /// Lista backups automáticos pré-migração em `migrations/pre-migration/`.
    pub fn list_pre_migration_backups(&self) -> Result<Vec<BackupFileInfo>> {
        let files = list_files_with_suffix(&self.paths().pre_migration_dir(), BACKUP_SUFFIX)?;
        Ok(files
            .into_iter()
            .map(|(file_name, size_bytes)| BackupFileInfo {
                file_name,
                size_bytes,
            })
            .collect())
    }

    /// Lê e valida a forma de um arquivo `.atrium-backup` em `backups/`.
    pub fn read_backup_file(&self, file_name: &str) -> Result<BackupFileRecord> {
        let path = backup_path_in(self.paths(), file_name)?;
        let text = read_backup_file_text(self, &path, file_name)?;
        let payload =
            EncryptedBackup::parse_json(&text).map_err(StorageError::from_backup_security)?;
        Ok(BackupFileRecord {
            file_name: file_name.to_string(),
            path,
            created_at: payload.created_at.clone(),
            checksum: payload.checksum.clone(),
            payload,
        })
    }

    /// Restaura um backup a partir do texto JSON do arquivo.
    pub fn restore_backup_text(&self, backup_json: &str, actor: &str) -> Result<RestoreOutcome> {
        if backup_json.len() > self.limits().max_backup_bytes {
            return Err(StorageError::PayloadTooLarge {
                limit_bytes: self.limits().max_backup_bytes,
            });
        }
        let payload =
            EncryptedBackup::parse_json(backup_json).map_err(StorageError::from_backup_security)?;
        self.restore_backup_payload(&payload, actor)
    }

    /// Restaura um backup já parseado (`backupData` de rota HTTP).
    ///
    /// Valida estrutura, formatação, vínculo de escritório, decifragem,
    /// checksum, schema (futuro ⇒ 422) e migração **antes** de qualquer
    /// escrita; depois serializa snapshot pré-restauração (se há estado
    /// atual) e grava atomicamente com revisão otimista.
    pub fn restore_backup_payload(
        &self,
        backup: &EncryptedBackup,
        actor: &str,
    ) -> Result<RestoreOutcome> {
        let expected_workspace = self.paths().workspace_id();
        let missing_workspace = backup.workspace_id.is_empty();
        // Ordem do Senda (`decryptAndValidateBackup`): formato e vínculo
        // divergente falham cedo; backup sem `workspaceId` descriptografa,
        // valida schema/migração/estado e só então recusa a ausência de
        // origem — preservando o 422 de schema futuro e o 400 de estado
        // inválido mesmo sem vínculo declarado.
        let plaintext = if missing_workspace {
            backup
                .decrypt(&self.key, None)
                .map_err(StorageError::from_backup_security)?
        } else {
            backup
                .decrypt(&self.key, Some(expected_workspace))
                .map_err(StorageError::from_backup_security)?
        };
        let value: Value = serde_json::from_slice(&plaintext).map_err(|_| {
            StorageError::backup(
                "Falha ao descriptografar o backup. Verifique se a chave do escritório é a mesma.",
            )
        })?;
        let now_iso = self.now_iso();
        let (restored_state, migrated_from) = self.validate_backup_state(&value, &now_iso, None)?;
        if missing_workspace {
            return Err(StorageError::backup(
                "O arquivo de backup não declara o escritório de origem e não pode ser restaurado.",
            ));
        }
        let mut outcome = self.restore_validated_state(restored_state, migrated_from, actor)?;
        if backup.format == ENCRYPTED_BACKUP_FORMAT_V1 {
            let warning = format!(
                "Backup legado atrium-encrypted-backup-v1 restaurado no workspace {expected_workspace} por {actor}; o formato v1 não autentica workspaceId via AAD — valide a origem e regrave em v2."
            );
            eprintln!("[aviso] {warning}");
            outcome.legacy_v1_warning = Some(warning);
        }
        Ok(outcome)
    }

    /// Restaura um arquivo `.atrium-backup` de `backups/`.
    pub fn restore_backup_file(&self, file_name: &str, actor: &str) -> Result<RestoreOutcome> {
        let path = backup_path_in(self.paths(), file_name)?;
        let text = read_backup_file_text(self, &path, file_name)?;
        self.restore_backup_text(&text, actor)
    }

    /// Restaura um backup pré-migração de `migrations/pre-migration/`.
    ///
    /// Aceita o envelope cifrado bruto gravado no boot (schema antigo,
    /// migrado de volta ao schema corrente) ou um `.atrium-backup` padrão
    /// (validando workspace/checksum). Cria snapshot de segurança do estado
    /// atual antes de gravar.
    pub fn restore_pre_migration_backup(
        &self,
        file_name: &str,
        actor: &str,
    ) -> Result<RestoreOutcome> {
        let path = pre_migration_file_path(self.paths(), file_name)?;
        let Some(text) = self.read_limited_text(&path, self.limits().max_backup_bytes)? else {
            return Err(StorageError::BackupNotFound(file_name.to_string()));
        };
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| StorageError::backup("Formato de arquivo de backup inválido."))?;
        if let Some(format) = value.get("format").and_then(Value::as_str) {
            if format == ENCRYPTED_BACKUP_FORMAT || format == ENCRYPTED_BACKUP_FORMAT_V1 {
                let payload = EncryptedBackup::parse_json(&text)
                    .map_err(StorageError::from_backup_security)?;
                return self.restore_backup_payload(&payload, actor);
            }
        }
        let (envelope, state_value) = self.parse_pre_migration_value(&value)?;
        let now_iso = self.now_iso();
        let (restored_state, migrated_from) = self.validate_backup_state(
            &state_value,
            &now_iso,
            Some(envelope.declared_schema_version()),
        )?;
        self.restore_validated_state(restored_state, migrated_from, actor)
    }

    /// Valida schema/migração do estado contido em um backup.
    fn validate_backup_state(
        &self,
        value: &Value,
        now_iso: &str,
        declared_schema_version: Option<u32>,
    ) -> Result<(Value, Option<u32>)> {
        if let Some(declared) = declared_schema_version {
            if declared > CURRENT_SCHEMA_VERSION {
                return Err(StorageError::FutureSchema {
                    found: declared,
                    current: CURRENT_SCHEMA_VERSION,
                });
            }
        }
        let payload_version = match parse_state_schema_version(value) {
            Ok(version) => version,
            Err(message) => {
                return Err(StorageError::backup(format!(
                    "O estado contido no backup é inválido: {message}"
                )));
            }
        };
        if payload_version > CURRENT_SCHEMA_VERSION {
            return Err(StorageError::FutureSchema {
                found: payload_version,
                current: CURRENT_SCHEMA_VERSION,
            });
        }
        let mut state = value.clone();
        let mut migrated_from = None;
        if payload_version < CURRENT_SCHEMA_VERSION {
            match run_state_migrations(&state, &self.app_version, now_iso) {
                Ok(outcome) => {
                    migrated_from = Some(outcome.from_version);
                    state = outcome.state;
                }
                Err(error) => {
                    return Err(StorageError::backup(format!(
                        "O estado contido no backup não pôde ser migrado: {error}"
                    )));
                }
            }
        }
        normalize_legacy_records(&mut state);
        if let Err(error) = validate_state(&state, Some(CURRENT_SCHEMA_VERSION)) {
            return match error {
                CoreError::FutureSchema { found, current } => {
                    Err(StorageError::FutureSchema { found, current })
                }
                other => Err(StorageError::backup(format!(
                    "O estado contido no backup é inválido: {other}"
                ))),
            };
        }
        Ok((state, migrated_from))
    }

    /// Seção crítica de restauração: lê estado atual, cria snapshot de
    /// segurança e grava atomicamente com a revisão capturada dentro da fila.
    fn restore_validated_state(
        &self,
        restored_state: Value,
        migrated_from: Option<u32>,
        actor: &str,
    ) -> Result<RestoreOutcome> {
        let _guard = self.lock_mutation()?;
        let health = self.health()?;
        let current = match self.read_current_envelope_locked() {
            Ok(value) => value,
            Err(StorageError::StateUnreadable) if health.is_write_blocked() => None,
            Err(StorageError::StateUnreadable) => {
                let now_iso = self.now_iso();
                let raw = fs::read(self.paths().app_state_file()).unwrap_or_default();
                let details = self.quarantine_state_locked(
                    &raw,
                    reasons::DECRYPTION_ERROR,
                    Some("O estado criptografado não pôde ser aberto.".to_string()),
                    &now_iso,
                )?;
                self.set_health_recovery(details)?;
                None
            }
            Err(error) => return Err(error),
        };
        let now_iso = self.now_iso();
        if health.is_write_blocked() && current.is_some() {
            let raw = fs::read(self.paths().app_state_file())?;
            let reason = health
                .recovery_details
                .as_ref()
                .map(|details| details.reason.as_str())
                .unwrap_or(reasons::FUTURE_SCHEMA);
            let _ = self.quarantine_state_locked(
                &raw,
                reason,
                Some("Cópia bruta do estado anterior à restauração.".to_string()),
                &now_iso,
            )?;
        }
        let safety_snapshot = if let Some(current_ref) = current.as_ref() {
            let record = self.create_safety_snapshot_locked(
                &current_ref.state,
                actor,
                &current_ref.revision,
                &now_iso,
            )?;
            Some(record.file_name)
        } else {
            None
        };
        let expected_revision = current
            .as_ref()
            .map(|current_ref| current_ref.revision.clone());
        let persisted = self.save_locked(&restored_state, expected_revision.as_deref(), true)?;
        Ok(RestoreOutcome {
            revision: persisted.outcome.revision,
            updated_at: persisted.outcome.updated_at,
            schema_version: CURRENT_SCHEMA_VERSION,
            data_version: CURRENT_DATA_VERSION,
            migrated_from,
            safety_snapshot,
            legacy_v1_warning: None,
        })
    }
}

/// Resolve um arquivo de backup pré-migração por nome (utilitário público).
pub fn pre_migration_path(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    pre_migration_file_path(paths, file_name)
}

/// Resolve um arquivo de backup por nome (utilitário público).
pub fn backup_path(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    backup_file_path(paths, file_name)
}

/// Resolve um arquivo de recuperação por nome (utilitário público).
pub fn recovery_path(paths: &WorkspacePaths, file_name: &str) -> Result<PathBuf> {
    crate::workspace::recovery_file_path(paths, file_name)
}

/// Resolve qualquer arquivo filho direto de um diretório (utilitário).
pub fn child_file(directory: &Path, file_name: &str) -> Result<PathBuf> {
    resolve_child_file(directory, file_name)
}
