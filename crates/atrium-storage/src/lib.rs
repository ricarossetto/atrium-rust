//! Persistência do ATRIUM em Rust.
//!
//! Implementa escrita atômica do app-state JSON (temp + fsync + rename),
//! revisão otimista com conflito 409, backups `.atrium-backup` compatíveis com
//! o schema 12 do Senda, migrações determinísticas 1→12 e recuperação.
//!
//! # Layout e formatos compatíveis com o Senda
//!
//! - [`WorkspacePaths`]: `ws-default` vive na raiz de dados; demais
//!   workspaces em `DATA_DIR/workspaces/<workspaceId>`; caminhos
//!   `app-state.json`, `runtime.json`, `backups/`, `migrations/pre-migration/`
//!   e `recovery/`.
//! - [`StateStore`]: envelope [`atrium_security::StateEnvelope`] (AES-256-GCM,
//!   revisão base64url de 18 bytes), leitura de envelope legado de tenant
//!   ([`atrium_security::LegacyTenantStateEnvelope`]), migração de boot com
//!   backup automático pré-migração, quarentena em `recovery/`, saúde
//!   compatível com `/api/health` (`storeStatus`/`storeIntegrity`) e escrita
//!   atômica 0600 em diretórios 0700.
//! - [`migrations`]: passos 1→12 espelhando `lib/state-migrations.mjs`,
//!   validação via [`atrium_core::validate_state`], schema futuro ⇒ 422.
//! - [`backup`]: `.atrium-backup` no formato `atrium-encrypted-backup-v1`,
//!   snapshot pré-restauração, restauração validada com migração e restauração
//!   de backups pré-migração.
//! - [`lock`]: integração com o lock de instância única de `atrium-security`.
//!
//! A documentação detalhada de API, matriz de migrações, limites e limitações
//! está em `crates/atrium-storage/docs/API.md`.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-storage";

pub mod atomic;
pub mod backup;
pub mod error;
pub mod health;
pub mod lock;
pub mod migrations;
pub mod store;
pub mod time;
pub mod workspace;

pub use backup::{
    backup_path, child_file, pre_migration_path, recovery_path, BackupFileInfo, BackupFileRecord,
    RestoreOutcome, BACKUP_FILE_PREFIX, BACKUP_SUFFIX, PRE_MIGRATION_PREFIX,
    PRE_RESTORE_SNAPSHOT_PURPOSE, SAFETY_SNAPSHOT_PREFIX,
};
pub use error::{Result, StorageError};
pub use health::{reasons, RecoveryDetails, StoreHealth, StoreIntegrity, StoreStatus};
pub use lock::{lock_path, WorkspaceLock, LOCK_FILE_PREFIX};
pub use migrations::{
    apply_safe_defaults, backfill_duplicate_intimations, migrate_10_to_11, migrate_11_to_12,
    migrate_1_to_2, migrate_2_to_3, migrate_3_to_4, migrate_4_to_5, migrate_5_to_6, migrate_6_to_7,
    migrate_7_to_8, migrate_8_to_9, migrate_9_to_10, run_state_migrations, BackfillConflict,
    BackfillMerge, BackfillOutcome, MigrationContext, MigrationOutcome, CONFLICT_ACTION,
    CURRENT_DATA_VERSION, CURRENT_SCHEMA_VERSION, MERGE_ACTION,
};
pub use store::{
    InitOutcome, LoadedState, MigrationSummary, SaveOutcome, StateStore, StorageLimits,
    MAX_BACKUP_RESTORE_BYTES, MAX_STATE_PAYLOAD_BYTES, STATE_SCHEMA_VERSION,
};
pub use time::{
    format_iso8601_ms, now_iso8601, parse_iso8601_ms, timestamp_slug, FixedClock, StorageClock,
    SystemClock,
};
pub use workspace::{
    backup_file_path, is_additional_workspace_id, pre_migration_file_path, recovery_file_path,
    resolve_child_file, validate_file_name, validate_workspace_id, WorkspacePaths,
    APP_STATE_FILE_NAME, BACKUPS_DIR_NAME, DEFAULT_WORKSPACE_ID, MIGRATIONS_DIR_NAME,
    PRE_MIGRATION_DIR_NAME, RECOVERY_DIR_NAME, RUNTIME_FILE_NAME, WORKSPACES_DIR_NAME,
};

/// Reexporta as primitivas de validação/sanitização do estado do `atrium-core`
/// usadas na fronteira de persistência (chaves perigosas, limites de coleção).
pub use atrium_core::state::{
    sanitize_state, sanitize_value, validate_state, validate_state_current, AppState,
    ValidatedState,
};
