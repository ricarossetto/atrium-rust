//! Store JSON atômico do estado (`app-state.json`), envelope cifrado,
//! revisão otimista, quarentena e observabilidade.
//!
//! O store combina `atrium-core` (validação de estado schema 12) e
//! `atrium-security` (AES-256-GCM, `StateEnvelope`, `Revision`,
//! `LegacyTenantStateEnvelope`) com escrita atômica e serialização por
//! workspace. Ver `docs/API.md` do crate para o contrato completo.

use crate::atomic::{atomic_write_bytes, list_files_with_suffix, read_to_string_limited};
use crate::error::{Result, StorageError};
use crate::health::{reasons, RecoveryDetails, StoreHealth, StoreStatus};
use crate::migrations::{
    apply_safe_defaults, run_state_migrations, CURRENT_DATA_VERSION, CURRENT_SCHEMA_VERSION,
};
use crate::time::{now_iso8601, StorageClock, SystemClock};
use crate::workspace::WorkspacePaths;
use atrium_core::item_ids::ensure_item_ids;
use atrium_core::record_rules::normalize_legacy_records;
use atrium_core::state::validate_state;
use atrium_core::CoreError;
use atrium_security::{
    constant_time_eq_str, random_bytes, EncryptionKey, LegacyTenantStateEnvelope, Revision,
    SecurityError, StateEnvelope,
};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock, Weak};
use std::time::SystemTime;

/// Limite de transporte do flush de estado do Senda (`MAX_CLIENT_STATE_BYTES`).
pub const MAX_STATE_PAYLOAD_BYTES: usize = 16_000_000;
/// Limite de transporte do corpo de restauração de backup do Senda.
pub const MAX_BACKUP_RESTORE_BYTES: usize = 10_000_000;
/// Versão corrente do schema de estado (12).
pub const STATE_SCHEMA_VERSION: u32 = CURRENT_SCHEMA_VERSION;

/// Limites de payload configuráveis (coerentes com o Senda por padrão).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageLimits {
    /// Teto do JSON compacto do estado em bytes (padrão 16.000.000).
    pub max_state_bytes: usize,
    /// Teto do texto JSON de backup aceito na restauração (padrão 10.000.000).
    pub max_backup_bytes: usize,
}

impl StorageLimits {
    /// Teto seguro em bytes para leitura do arquivo `app-state.json` cifrado em
    /// disco (expansão base64 4/3 + folga de envelope/indentação).
    pub(crate) fn max_state_envelope_bytes(&self) -> usize {
        self.max_state_bytes
            .div_ceil(3)
            .saturating_mul(4)
            .saturating_add(256 * 1024)
    }
}

impl Default for StorageLimits {
    fn default() -> Self {
        Self {
            max_state_bytes: MAX_STATE_PAYLOAD_BYTES,
            max_backup_bytes: MAX_BACKUP_RESTORE_BYTES,
        }
    }
}

/// Resultado de abrir/validar o estado no boot ([`StateStore::init`]).
#[derive(Debug, Clone, PartialEq)]
pub struct InitOutcome {
    /// Status observável após o boot.
    pub status: StoreStatus,
    /// Estado schema 12 pronto (`None` em instalação nova/recuperação).
    pub state: Option<Value>,
    /// Revisão vigente (formato opaco do envelope; `None` sem estado).
    pub revision: Option<String>,
    /// Instante da gravação corrente (`updatedAt`).
    pub updated_at: Option<String>,
    /// Detalhes de recuperação/quarentena/schema futuro, quando aplicável.
    pub recovery_details: Option<RecoveryDetails>,
    /// Resumo da migração aplicada no boot, quando houve migração.
    pub migration: Option<MigrationSummary>,
}

impl InitOutcome {
    /// `true` quando o estado está pronto para uso.
    pub fn is_ready(&self) -> bool {
        self.status == StoreStatus::Ready && self.state.is_some()
    }
}

/// Resumo da migração de boot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationSummary {
    /// Versão detectada antes da migração.
    pub from_version: u32,
    /// Versão final (12).
    pub to_version: u32,
    /// Passos aplicados (`1->2`, ...).
    pub migrations_applied: Vec<String>,
}

/// Estado carregado para leitura/API.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedState {
    /// Conteúdo JSON do estado (schema 12).
    pub state: Value,
    /// Revisão opaca vigente (`revision` do envelope; fallback `updatedAt`).
    pub revision: String,
    /// Instante ISO 8601 da última gravação.
    pub updated_at: String,
    /// Versão de schema validada (12).
    pub schema_version: u32,
}

/// Resultado de uma gravação bem-sucedida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaveOutcome {
    /// Nova revisão gerada (`randomBytes(18)` em base64url).
    pub revision: String,
    /// Instante ISO 8601 da gravação.
    pub updated_at: String,
    /// Versão de schema gravada (12).
    pub schema_version: u32,
    /// Versão de dados gravada (12).
    pub data_version: u32,
}

/// Dados atuais lidos do disco (uso interno e de restauração).
#[derive(Debug, Clone)]
pub(crate) struct CurrentEnvelopeData {
    pub(crate) state: Value,
    pub(crate) revision: String,
    pub(crate) updated_at: String,
}

/// Envelope de estado reconhecido no disco (atual ou tenant legado).
pub(crate) enum StateEnvelopeKind {
    Current(StateEnvelope),
    Legacy(LegacyTenantStateEnvelope),
}

impl StateEnvelopeKind {
    pub(crate) fn declared_schema_version(&self) -> u32 {
        match self {
            StateEnvelopeKind::Current(envelope) => envelope.schema_version,
            StateEnvelopeKind::Legacy(envelope) => envelope.schema_version(),
        }
    }

    pub(crate) fn revision_or_updated_at(&self) -> &str {
        match self {
            StateEnvelopeKind::Current(envelope) => envelope.revision_or_updated_at(),
            StateEnvelopeKind::Legacy(envelope) => envelope.revision_or_updated_at(),
        }
    }

    pub(crate) fn updated_at(&self) -> &str {
        match self {
            StateEnvelopeKind::Current(envelope) => &envelope.updated_at,
            StateEnvelopeKind::Legacy(envelope) => &envelope.updated_at,
        }
    }

    pub(crate) fn decrypt_bytes(
        &self,
        key: &EncryptionKey,
    ) -> std::result::Result<Vec<u8>, SecurityError> {
        match self {
            StateEnvelopeKind::Current(envelope) => envelope.decrypt(key),
            StateEnvelopeKind::Legacy(envelope) => envelope.decrypt(key),
        }
    }

    pub(crate) fn decrypt_value(
        &self,
        key: &EncryptionKey,
    ) -> std::result::Result<Value, SecurityError> {
        let bytes = self.decrypt_bytes(key)?;
        serde_json::from_slice::<Value>(&bytes).map_err(|_| SecurityError::DecryptionFailed)
    }
}

fn item_id_seed(key: &EncryptionKey, revision: &str) -> [u8; 32] {
    key.derive_secret(&format!("item-ids:{revision}"))
}

/// Estado como a leitura o entrega com `key`, para gravar antes de trocar de
/// chave: os ids dados na leitura dependem dela. `None` se nada muda ou se a
/// migração, que grava os ids, ainda vai rodar.
pub fn state_with_item_ids(
    plaintext: &[u8],
    key: &EncryptionKey,
    revision_or_updated_at: &str,
) -> Option<Vec<u8>> {
    let state: Value = serde_json::from_slice(plaintext).ok()?;
    if parse_state_schema_version(&state) != Ok(CURRENT_SCHEMA_VERSION) {
        return None;
    }
    let mut adapted = state.clone();
    normalize_legacy_records(&mut adapted);
    ensure_item_ids(&mut adapted, &item_id_seed(key, revision_or_updated_at));
    (adapted != state).then(|| serde_json::to_vec(&adapted).ok())?
}

/// Reconhece o shape de envelope do Senda (atual ou tenant legado).
///
/// Preferência: [`StateEnvelope`] quando há `schemaVersion`/`algorithm`/
/// `appVersion`; fallback explícito para [`LegacyTenantStateEnvelope`] no shape
/// do `TenantContext` (`version` = schema, `revision` hex de 12 bytes).
pub(crate) fn parse_envelope_value(value: &Value) -> std::result::Result<StateEnvelopeKind, ()> {
    let object = value.as_object().ok_or(())?;
    let looks_modern = object.contains_key("schemaVersion")
        || object.contains_key("algorithm")
        || object.contains_key("appVersion");
    if looks_modern {
        if let Ok(envelope) = StateEnvelope::deserialize(value) {
            return Ok(StateEnvelopeKind::Current(envelope));
        }
    }
    if let Ok(legacy) = LegacyTenantStateEnvelope::deserialize(value) {
        if legacy.validate().is_ok() {
            return Ok(StateEnvelopeKind::Legacy(legacy));
        }
    }
    Err(())
}

fn js_value_label(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "null".to_string(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) => items
            .iter()
            .map(js_value_label)
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".to_string(),
    }
}

pub(crate) fn parse_state_schema_version(state: &Value) -> std::result::Result<u32, String> {
    let Some(object) = state.as_object() else {
        return Ok(1);
    };
    let raw = object
        .get("schemaVersion")
        .filter(|value| !value.is_null())
        .or_else(|| object.get("version").filter(|value| !value.is_null()));
    let Some(raw) = raw else {
        return Ok(1);
    };
    let parsed = match raw {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => {
            if text.trim().is_empty() {
                Some(0.0)
            } else {
                text.trim().parse::<f64>().ok()
            }
        }
        _ => None,
    };
    let label = js_value_label(raw);
    let Some(parsed) = parsed else {
        return Err(format!("Versão de schema inválida: \"{label}\"."));
    };
    if !parsed.is_finite() || parsed < 0.0 || parsed.fract() != 0.0 || parsed > f64::from(u32::MAX)
    {
        return Err(format!("Versão de schema inválida: \"{label}\"."));
    }
    let found = parsed as u32;
    Ok(if found == 0 { 1 } else { found })
}

fn detect_future_schema(input: &Value) -> Option<u32> {
    let object = input.as_object()?;
    let raw = object
        .get("schemaVersion")
        .filter(|value| !value.is_null())
        .or_else(|| object.get("version").filter(|value| !value.is_null()))?;
    let parsed = match raw {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => {
            if text.trim().is_empty() {
                Some(0.0)
            } else {
                text.trim().parse::<f64>().ok()
            }
        }
        _ => None,
    }?;
    if !parsed.is_finite() || parsed < 0.0 || parsed.fract() != 0.0 || parsed > f64::from(u32::MAX)
    {
        return None;
    }
    let found = parsed as u32;
    let normalized = if found == 0 { 1 } else { found };
    (normalized > CURRENT_SCHEMA_VERSION).then_some(normalized)
}

fn future_schema_recovery(found: u32, current: u32, now_iso: &str) -> RecoveryDetails {
    RecoveryDetails {
        reason: reasons::FUTURE_SCHEMA.to_string(),
        file: None,
        error: None,
        at: now_iso.to_string(),
        found_version: Some(found),
        expected_version: Some(current),
        message: Some(format!(
            "Estes dados foram criados por uma versão mais nova do ATRIUM \
             (schema {found} > {current}). Atualize o ATRIUM."
        )),
    }
}

fn workspace_locks_registry() -> &'static Mutex<HashMap<PathBuf, Weak<Mutex<()>>>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<Mutex<()>>>>> = OnceLock::new();
    LOCKS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn workspace_mutation_lock(paths: &WorkspacePaths) -> Result<Arc<Mutex<()>>> {
    let key = atrium_security::lexical_absolute_path(paths.workspace_directory());
    let registry = workspace_locks_registry()
        .lock()
        .map_err(|_| StorageError::LockPoisoned)?;
    if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    let lock = Arc::new(Mutex::new(()));
    drop(registry);
    let mut registry = workspace_locks_registry()
        .lock()
        .map_err(|_| StorageError::LockPoisoned)?;
    if let Some(existing) = registry.get(&key).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    registry.retain(|_, weak| weak.strong_count() > 0);
    registry.insert(key, Arc::downgrade(&lock));
    Ok(lock)
}

pub(crate) struct PersistedState {
    pub(crate) outcome: SaveOutcome,
    pub(crate) state: Value,
}

/// Converte detalhes de recuperação em erro de leitura: estado corrompido/
/// ilegível ⇒ `StateUnreadable` (500); bloqueios operacionais (backup/save
/// pré-migração) ⇒ `RecoveryRequired` (423).
fn recovery_load_error(details: RecoveryDetails) -> StorageError {
    match details.reason.as_str() {
        reasons::JSON_PARSE_ERROR
        | reasons::DECRYPTION_ERROR
        | reasons::VALIDATION_FAILED
        | reasons::MIGRATION_FAILED => StorageError::StateUnreadable,
        _ => StorageError::RecoveryRequired(Box::new(details)),
    }
}

/// Metadados de frescor do arquivo `app-state.json` para validação do cache em
/// memória contra modificações externas ao processo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Debug, Clone)]
struct CachedState {
    loaded: Arc<LoadedState>,
    stamp: FileStamp,
}

enum CurrentStateRef {
    Cached(Arc<LoadedState>),
    Disk(CurrentEnvelopeData),
}

impl CurrentStateRef {
    fn state(&self) -> &Value {
        match self {
            CurrentStateRef::Cached(loaded) => &loaded.state,
            CurrentStateRef::Disk(data) => &data.state,
        }
    }

    fn revision(&self) -> &str {
        match self {
            CurrentStateRef::Cached(loaded) => &loaded.revision,
            CurrentStateRef::Disk(data) => &data.revision,
        }
    }
}

fn read_file_stamp(path: &Path) -> Result<Option<FileStamp>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(StorageError::InvalidWorkspacePath(
                    "Link simbólico não permitido para arquivo de estado.".to_string(),
                ));
            }
            if !meta.is_file() {
                return Ok(None);
            }
            #[cfg(unix)]
            let (dev, ino) = {
                use std::os::unix::fs::MetadataExt;
                (meta.dev(), meta.ino())
            };
            Ok(Some(FileStamp {
                len: meta.len(),
                modified: meta.modified().ok(),
                #[cfg(unix)]
                dev,
                #[cfg(unix)]
                ino,
            }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(StorageError::io("inspecionar metadados do estado", error)),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AuditKey {
    Str(String),
    Json(String),
}

fn audit_key(value: &Value) -> Option<AuditKey> {
    if !is_truthy_json(value) {
        return None;
    }
    match value {
        Value::String(text) => Some(AuditKey::Str(text.clone())),
        other => serde_json::to_string(other).ok().map(AuditKey::Json),
    }
}

/// Store de estado de um workspace: leitura, migração de boot, gravação
/// atômica com revisão otimista, quarentena e backups.
pub struct StateStore {
    paths: WorkspacePaths,
    pub(crate) key: EncryptionKey,
    pub(crate) app_version: String,
    pub(crate) limits: StorageLimits,
    pub(crate) clock: Arc<dyn StorageClock>,
    mutation_lock: Arc<Mutex<()>>,
    health: Mutex<StoreHealth>,
    cache: RwLock<Option<CachedState>>,
}

impl std::fmt::Debug for StateStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StateStore")
            .field("paths", &self.paths)
            .field("app_version", &self.app_version)
            .field("limits", &self.limits)
            .field("key", &"<redigida>")
            .finish()
    }
}

impl StateStore {
    /// Cria o store para um workspace já resolvido.
    pub fn new(
        paths: WorkspacePaths,
        key: EncryptionKey,
        app_version: impl Into<String>,
    ) -> Result<Self> {
        let mutation_lock = workspace_mutation_lock(&paths)?;
        Ok(Self {
            paths,
            key,
            app_version: app_version.into(),
            limits: StorageLimits::default(),
            clock: Arc::new(SystemClock),
            mutation_lock,
            health: Mutex::new(StoreHealth::default()),
            cache: RwLock::new(None),
        })
    }

    /// Cria o store resolvendo o workspace a partir do diretório de dados
    /// (aceita `ws-default`, UUIDs legados em minúsculas e slugs registrados
    /// `ws-<slug>`).
    pub fn for_workspace(
        data_directory: impl AsRef<std::path::Path>,
        workspace_id: &str,
        key: EncryptionKey,
        app_version: impl Into<String>,
    ) -> Result<Self> {
        let paths = WorkspacePaths::for_workspace(data_directory, workspace_id)?;
        Self::new(paths, key, app_version)
    }

    /// Define limites de payload/backup (útil em testes ou configuração).
    pub fn with_limits(mut self, limits: StorageLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Define o relógio usado em gravações/migrações/backups/quarentena.
    pub fn with_clock(mut self, clock: Arc<dyn StorageClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Caminhos resolvidos do workspace.
    pub fn paths(&self) -> &WorkspacePaths {
        &self.paths
    }

    /// Diretório raiz de dados (para o lock de instância).
    pub fn data_directory(&self) -> &std::path::Path {
        self.paths.data_directory()
    }

    /// Identificador do workspace.
    pub fn workspace_id(&self) -> &str {
        self.paths.workspace_id()
    }

    /// Versão do aplicativo gravada nos envelopes.
    pub fn app_version(&self) -> &str {
        &self.app_version
    }

    /// Limites configurados.
    pub fn limits(&self) -> StorageLimits {
        self.limits
    }

    /// Snapshot da saúde observável do store.
    pub fn health(&self) -> Result<StoreHealth> {
        let guard = self.health.lock().map_err(|_| StorageError::LockPoisoned)?;
        Ok(guard.clone())
    }

    pub(crate) fn update_health(&self, update: impl FnOnce(&mut StoreHealth)) -> Result<()> {
        let mut guard = self.health.lock().map_err(|_| StorageError::LockPoisoned)?;
        update(&mut guard);
        Ok(())
    }

    pub(crate) fn set_health_ready(&self) -> Result<()> {
        self.update_health(|health| {
            health.status = StoreStatus::Ready;
            health.recovery_details = None;
        })
    }

    pub(crate) fn set_health_recovery(&self, details: RecoveryDetails) -> Result<()> {
        self.invalidate_cache();
        self.update_health(|health| {
            health.status = StoreStatus::RecoveryRequired;
            health.recovery_details = Some(details);
        })
    }

    pub(crate) fn set_health_future(&self, details: RecoveryDetails) -> Result<()> {
        self.invalidate_cache();
        self.update_health(|health| {
            health.status = StoreStatus::FutureSchemaError;
            health.recovery_details = Some(details);
        })
    }

    pub(crate) fn lock_mutation(&self) -> Result<MutexGuard<'_, ()>> {
        self.mutation_lock
            .lock()
            .map_err(|_| StorageError::LockPoisoned)
    }

    pub(crate) fn invalidate_cache(&self) {
        if let Ok(mut guard) = self.cache.write() {
            *guard = None;
        }
    }

    fn update_cache(&self, loaded: Arc<LoadedState>) {
        let stamp = match read_file_stamp(&self.paths.app_state_file()) {
            Ok(Some(stamp)) => stamp,
            _ => {
                self.invalidate_cache();
                return;
            }
        };
        if let Ok(mut guard) = self.cache.write() {
            *guard = Some(CachedState { loaded, stamp });
        }
    }

    /// Tenta obter o estado em cache sem adquirir `mutation_lock`, validando os
    /// metadados do arquivo em disco para detectar qualquer alteração externa.
    fn try_cached_loaded(&self) -> Result<Option<Arc<LoadedState>>> {
        let health = self.health()?;
        if health.status != StoreStatus::Ready {
            return Ok(None);
        }
        let Some(stamp) = read_file_stamp(&self.paths.app_state_file())? else {
            self.invalidate_cache();
            return Ok(None);
        };
        let guard = self.cache.read().map_err(|_| StorageError::LockPoisoned)?;
        if let Some(entry) = guard.as_ref() {
            if entry.stamp == stamp {
                return Ok(Some(Arc::clone(&entry.loaded)));
            }
        }
        Ok(None)
    }

    /// Devolve apenas a revisão vigente (`revision`), aproveitando o cache em
    /// memória validado contra o disco para respostas `304 Not Modified` rápidas.
    pub fn current_revision(&self) -> Result<Option<String>> {
        if let Some(cached) = self.try_cached_loaded()? {
            return Ok(Some(cached.revision.clone()));
        }
        Ok(self.load()?.map(|loaded| loaded.revision))
    }

    /// Adquire o lock de instância única do diretório de dados (política em
    /// `atrium-security`; lock órfão recuperado por PID morto).
    pub fn acquire_instance_lock(
        &self,
    ) -> std::result::Result<crate::lock::WorkspaceLock, SecurityError> {
        crate::lock::WorkspaceLock::acquire(self.paths.data_directory())
    }

    /// Lê o envelope atual sem travar; devolve `Err(StateUnreadable)` para
    /// JSON/envelope/decifragem inválidos. `Ok(None)` se o arquivo não existe.
    pub(crate) fn read_current_envelope_locked(&self) -> Result<Option<CurrentEnvelopeData>> {
        let path = self.paths.app_state_file();
        let Some(raw_bytes) = crate::atomic::read_bytes_limited_no_symlink(
            &path,
            self.limits.max_state_envelope_bytes(),
        )?
        else {
            return Ok(None);
        };
        let raw = std::str::from_utf8(&raw_bytes).map_err(|_| StorageError::StateUnreadable)?;
        let value: Value = serde_json::from_str(raw).map_err(|_| StorageError::StateUnreadable)?;
        let envelope = parse_envelope_value(&value).map_err(|_| StorageError::StateUnreadable)?;
        let mut state = envelope
            .decrypt_value(&self.key)
            .map_err(|_| StorageError::StateUnreadable)?;
        self.adapt_stored_state(&mut state, envelope.revision_or_updated_at());
        Ok(Some(CurrentEnvelopeData {
            state,
            revision: envelope.revision_or_updated_at().to_string(),
            updated_at: envelope.updated_at().to_string(),
        }))
    }

    /// Adequa o estado lido do disco. A leitura não grava, então os ids que
    /// faltam dependem da revisão do arquivo: abrir de novo dá os mesmos.
    fn adapt_stored_state(&self, state: &mut Value, revision: &str) {
        normalize_legacy_records(state);
        ensure_item_ids(state, &item_id_seed(&self.key, revision));
    }

    /// Estado inicial vazio para backup (espelho de estado vazio de backup oficial do Senda).
    pub(crate) fn empty_backup_state(&self) -> Result<Value> {
        let mut base = serde_json::Map::new();
        base.insert(
            "appVersion".to_string(),
            Value::String(self.app_version.clone()),
        );
        base.insert(
            "schemaVersion".to_string(),
            Value::from(CURRENT_SCHEMA_VERSION),
        );
        base.insert("dataVersion".to_string(), Value::from(CURRENT_DATA_VERSION));
        apply_safe_defaults(&Value::Object(base))
    }

    /// Executa o boot do estado: instalação nova, leitura/decifragem,
    /// validação, backup pré-migração, migração e quarentena em caso de falha.
    ///
    /// Não retorna `Err` para corrupção/schema futuro: o resultado descreve o
    /// status observável (`NEW_INSTALL`, `READY`, `RECOVERY_REQUIRED`,
    /// `FUTURE_SCHEMA_ERROR`) e atualiza [`StateStore::health`]. Erros de E/S
    /// inesperados continuam sendo propagados.
    pub fn init(&self) -> Result<InitOutcome> {
        let _guard = self.lock_mutation()?;
        self.init_locked()
    }

    pub(crate) fn init_locked(&self) -> Result<InitOutcome> {
        self.update_health(|health| {
            health.status = StoreStatus::Initializing;
            health.recovery_details = None;
        })?;
        let now_iso = now_iso8601(self.clock.as_ref());
        let path = self.paths.app_state_file();
        let raw_bytes = match crate::atomic::read_bytes_limited_no_symlink(
            &path,
            self.limits.max_state_envelope_bytes(),
        ) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                self.invalidate_cache();
                self.update_health(|health| {
                    health.status = StoreStatus::NewInstall;
                    health.recovery_details = None;
                })?;
                return Ok(InitOutcome {
                    status: StoreStatus::NewInstall,
                    state: None,
                    revision: None,
                    updated_at: None,
                    recovery_details: None,
                    migration: None,
                });
            }
            Err(error @ StorageError::InvalidWorkspacePath(_)) => {
                let details = RecoveryDetails::new(reasons::JSON_PARSE_ERROR, &now_iso)
                    .with_error(error.to_string());
                self.set_health_recovery(details)?;
                if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                    return Err(StorageError::io(
                        "ler estado",
                        std::io::Error::other("app-state.json é um diretório"),
                    ));
                }
                return Err(error);
            }
            Err(error @ StorageError::PayloadTooLarge { .. }) => {
                let details = RecoveryDetails::new(reasons::JSON_PARSE_ERROR, &now_iso)
                    .with_error(error.to_string());
                self.set_health_recovery(details)?;
                return Err(error);
            }
            Err(error) => {
                let details = RecoveryDetails::new(reasons::JSON_PARSE_ERROR, &now_iso)
                    .with_error(error.to_string());
                self.set_health_recovery(details)?;
                return Err(error);
            }
        };
        let raw_text = match std::str::from_utf8(&raw_bytes) {
            Ok(text) => text,
            Err(error) => {
                return self.quarantine_outcome_locked(
                    &raw_bytes,
                    reasons::JSON_PARSE_ERROR,
                    Some(format!(
                        "Arquivo de estado não contém UTF-8 válido: {error}."
                    )),
                    &now_iso,
                );
            }
        };
        let parsed_value: Value = match serde_json::from_str(raw_text) {
            Ok(value) => value,
            Err(error) => {
                return self.quarantine_outcome_locked(
                    &raw_bytes,
                    reasons::JSON_PARSE_ERROR,
                    Some(error.to_string()),
                    &now_iso,
                );
            }
        };

        let envelope = match parse_envelope_value(&parsed_value) {
            Ok(envelope) => envelope,
            Err(()) => {
                return self.quarantine_outcome_locked(
                    &raw_bytes,
                    reasons::DECRYPTION_ERROR,
                    Some("Envelope criptografado inválido ou sem payload.".to_string()),
                    &now_iso,
                );
            }
        };

        let mut decrypted = match envelope.decrypt_value(&self.key) {
            Ok(state) => state,
            Err(_) => {
                return self.quarantine_outcome_locked(
                    &raw_bytes,
                    reasons::DECRYPTION_ERROR,
                    Some("O estado criptografado não pôde ser aberto.".to_string()),
                    &now_iso,
                );
            }
        };

        let payload_version = match parse_state_schema_version(&decrypted) {
            Ok(version) => version,
            Err(message) => {
                return self.quarantine_outcome_locked(
                    &raw_bytes,
                    reasons::VALIDATION_FAILED,
                    Some(message),
                    &now_iso,
                );
            }
        };
        let declared_version = envelope.declared_schema_version();
        let max_declared = payload_version.max(declared_version);
        if max_declared > CURRENT_SCHEMA_VERSION {
            let details = future_schema_recovery(max_declared, CURRENT_SCHEMA_VERSION, &now_iso);
            self.set_health_future(details.clone())?;
            return Ok(InitOutcome {
                status: StoreStatus::FutureSchemaError,
                state: None,
                revision: None,
                updated_at: None,
                recovery_details: Some(details),
                migration: None,
            });
        }

        if payload_version < CURRENT_SCHEMA_VERSION {
            if let Err(error) = crate::backup::write_pre_migration_envelope(
                &self.paths,
                &self.key,
                &self.app_version,
                &decrypted,
                &now_iso,
                self.limits.max_backup_bytes,
            ) {
                let details = RecoveryDetails::new(reasons::PRE_MIGRATION_BACKUP_FAILED, &now_iso)
                    .with_error(error.to_string());
                self.set_health_recovery(details.clone())?;
                return Ok(InitOutcome {
                    status: StoreStatus::RecoveryRequired,
                    state: None,
                    revision: None,
                    updated_at: None,
                    recovery_details: Some(details),
                    migration: None,
                });
            }
            let migration = match run_state_migrations(&decrypted, &self.app_version, &now_iso) {
                Ok(outcome) => outcome,
                Err(error) => {
                    return self.quarantine_outcome_locked(
                        &raw_bytes,
                        reasons::MIGRATION_FAILED,
                        Some(error.to_string()),
                        &now_iso,
                    );
                }
            };
            let expected_revision = envelope.revision_or_updated_at().to_string();
            let summary = MigrationSummary {
                from_version: migration.from_version,
                to_version: migration.to_version,
                migrations_applied: migration.migrations_applied.clone(),
            };
            let migrated_at = migration
                .state
                .get("migratedAt")
                .and_then(Value::as_str)
                .map(str::to_string);
            match self.save_locked(&migration.state, Some(expected_revision.as_str()), false) {
                Ok(persisted) => {
                    self.update_health(|health| {
                        health.status = StoreStatus::Ready;
                        health.recovery_details = None;
                        health.last_migration_at = migrated_at;
                    })?;
                    Ok(InitOutcome {
                        status: StoreStatus::Ready,
                        state: Some(persisted.state),
                        revision: Some(persisted.outcome.revision),
                        updated_at: Some(persisted.outcome.updated_at),
                        recovery_details: None,
                        migration: Some(summary),
                    })
                }
                Err(_) => {
                    let details =
                        RecoveryDetails::new(reasons::STARTUP_MIGRATION_SAVE_FAILED, &now_iso);
                    self.set_health_recovery(details.clone())?;
                    Ok(InitOutcome {
                        status: StoreStatus::RecoveryRequired,
                        state: None,
                        revision: None,
                        updated_at: None,
                        recovery_details: Some(details),
                        migration: None,
                    })
                }
            }
        } else {
            self.adapt_stored_state(&mut decrypted, envelope.revision_or_updated_at());
            if let Err(error) = validate_state(&decrypted, Some(CURRENT_SCHEMA_VERSION)) {
                if let CoreError::FutureSchema { found, current } = &error {
                    let details = future_schema_recovery(*found, *current, &now_iso);
                    self.set_health_future(details.clone())?;
                    return Ok(InitOutcome {
                        status: StoreStatus::FutureSchemaError,
                        state: None,
                        revision: None,
                        updated_at: None,
                        recovery_details: Some(details),
                        migration: None,
                    });
                }
                return self.quarantine_outcome_locked(
                    &raw_bytes,
                    reasons::VALIDATION_FAILED,
                    Some(error.to_string()),
                    &now_iso,
                );
            }
            self.set_health_ready()?;
            let revision = envelope.revision_or_updated_at().to_string();
            let updated_at = envelope.updated_at().to_string();
            self.update_cache(Arc::new(LoadedState {
                state: decrypted.clone(),
                revision: revision.clone(),
                updated_at: updated_at.clone(),
                schema_version: CURRENT_SCHEMA_VERSION,
            }));
            Ok(InitOutcome {
                status: StoreStatus::Ready,
                state: Some(decrypted),
                revision: Some(revision),
                updated_at: Some(updated_at),
                recovery_details: None,
                migration: None,
            })
        }
    }

    /// Carrega o estado vigente (schema 12) para leitura.
    ///
    /// - Instalação nova sem arquivo ⇒ `Ok(None)`.
    /// - Store ainda não inicializado ⇒ executa o boot (`init`) sob demanda.
    /// - Recuperação exigida ⇒ `Err(RecoveryRequired)`.
    /// - Schema futuro ⇒ `Err(FutureSchema)` (422).
    /// - Arquivo corrompido após o boot ⇒ `Err(StateUnreadable)`.
    pub fn load(&self) -> Result<Option<LoadedState>> {
        if let Some(cached) = self.try_cached_loaded()? {
            return Ok(Some((*cached).clone()));
        }

        let _guard = self.lock_mutation()?;
        if let Some(cached) = self.try_cached_loaded()? {
            return Ok(Some((*cached).clone()));
        }

        let health = self.health()?;
        match health.status {
            StoreStatus::RecoveryRequired => {
                return Err(recovery_load_error(
                    health.recovery_details.unwrap_or_default(),
                ));
            }
            StoreStatus::FutureSchemaError => {
                let details = health.recovery_details.unwrap_or_default();
                return Err(StorageError::FutureSchema {
                    found: details.found_version.unwrap_or(CURRENT_SCHEMA_VERSION + 1),
                    current: details.expected_version.unwrap_or(CURRENT_SCHEMA_VERSION),
                });
            }
            StoreStatus::Initializing => {
                let outcome = self.init_locked()?;
                return self.loaded_from_init(outcome);
            }
            StoreStatus::NewInstall => {
                let exists = self.paths.app_state_file().exists();
                if !exists {
                    self.invalidate_cache();
                    return Ok(None);
                }
                let outcome = self.init_locked()?;
                return self.loaded_from_init(outcome);
            }
            StoreStatus::Ready => {}
        }

        let Some(current) = self.read_current_envelope_locked()? else {
            self.invalidate_cache();
            self.update_health(|health| {
                health.status = StoreStatus::NewInstall;
                health.recovery_details = None;
            })?;
            return Ok(None);
        };
        validate_state(&current.state, Some(CURRENT_SCHEMA_VERSION))
            .map_err(StorageError::from_core)?;
        let schema_version =
            parse_state_schema_version(&current.state).map_err(StorageError::corrupted)?;
        let loaded = LoadedState {
            state: current.state,
            revision: current.revision,
            updated_at: current.updated_at,
            schema_version,
        };
        self.update_cache(Arc::new(loaded.clone()));
        Ok(Some(loaded))
    }

    fn loaded_from_init(&self, outcome: InitOutcome) -> Result<Option<LoadedState>> {
        match outcome.status {
            StoreStatus::Ready => {
                let state = outcome.state.ok_or_else(|| {
                    StorageError::corrupted("Estado pronto sem conteúdo no boot.")
                })?;
                Ok(Some(LoadedState {
                    state,
                    revision: outcome.revision.unwrap_or_default(),
                    updated_at: outcome.updated_at.unwrap_or_default(),
                    schema_version: CURRENT_SCHEMA_VERSION,
                }))
            }
            StoreStatus::NewInstall => Ok(None),
            StoreStatus::RecoveryRequired => Err(recovery_load_error(
                outcome.recovery_details.unwrap_or_default(),
            )),
            StoreStatus::FutureSchemaError => {
                let details = outcome.recovery_details.unwrap_or_default();
                Err(StorageError::FutureSchema {
                    found: details.found_version.unwrap_or(CURRENT_SCHEMA_VERSION + 1),
                    current: details.expected_version.unwrap_or(CURRENT_SCHEMA_VERSION),
                })
            }
            StoreStatus::Initializing => Ok(None),
        }
    }

    /// Grava o estado de forma atômica com revisão otimista.
    ///
    /// - `expected_revision = Some(rev)` precisa coincidir com a revisão
    ///   vigente; divergência (inclusive `None` sobre estado existente) ⇒
    ///   [`StorageError::RevisionConflict`] (409) com `current_revision`, sem
    ///   tocar no disco.
    /// - Valida o schema de entrada (schema futuro ⇒ 422), normaliza
    ///   `appVersion`/`schemaVersion`/`dataVersion`, aplica defaults seguros
    ///   e preserva entradas de `audit` ainda não presentes no novo estado.
    /// - Bloqueia com 423 quando o store está em modo de recuperação ou schema
    ///   futuro no disco.
    pub fn save(&self, state: &Value, expected_revision: Option<&str>) -> Result<SaveOutcome> {
        let _guard = self.lock_mutation()?;
        let health = self.health()?;
        if health.status == StoreStatus::Initializing
            || (health.status == StoreStatus::NewInstall && self.paths.app_state_file().exists())
        {
            // Contrato de integração: mesmo sem `init()` explícito, o primeiro
            // `save` executa o boot (migração + backup pré-migração +
            // quarentena/schema futuro); a revisão migrada avança e um
            // `expected_revision` antigo conflita 409 em vez de sobrescrever.
            self.init_locked()?;
        }
        let persisted = self.save_locked(state, expected_revision, false)?;
        Ok(persisted.outcome)
    }

    pub(crate) fn save_locked(
        &self,
        input: &Value,
        expected_revision: Option<&str>,
        allow_degraded: bool,
    ) -> Result<PersistedState> {
        let health = self.health()?;
        if !allow_degraded && health.is_write_blocked() {
            return Err(StorageError::RecoveryRequired(Box::new(
                health.recovery_details.unwrap_or_default(),
            )));
        }
        if !input.is_object() {
            return Err(StorageError::InvalidState(
                "Estado da aplicação inválido.".to_string(),
            ));
        }
        if let Some(found) = detect_future_schema(input) {
            return Err(StorageError::FutureSchema {
                found,
                current: CURRENT_SCHEMA_VERSION,
            });
        }

        let mut value = input.clone();
        let Some(object) = value.as_object_mut() else {
            return Err(StorageError::InvalidState(
                "Estado da aplicação inválido.".to_string(),
            ));
        };
        object.insert(
            "appVersion".to_string(),
            Value::String(self.app_version.clone()),
        );
        object.insert(
            "schemaVersion".to_string(),
            Value::from(CURRENT_SCHEMA_VERSION),
        );
        object.insert("dataVersion".to_string(), Value::from(CURRENT_DATA_VERSION));

        if let Err(error) = validate_state(&value, Some(CURRENT_SCHEMA_VERSION)) {
            return Err(match error {
                CoreError::FutureSchema { found, current } => {
                    StorageError::FutureSchema { found, current }
                }
                other => StorageError::InvalidState(other.to_string()),
            });
        }
        value = apply_safe_defaults(&value)?;

        let current: Option<CurrentStateRef> = if health.is_write_blocked() {
            if allow_degraded {
                None
            } else {
                return Err(StorageError::RecoveryRequired(Box::new(
                    health.recovery_details.unwrap_or_default(),
                )));
            }
        } else if let Some(cached) = self.try_cached_loaded()? {
            Some(CurrentStateRef::Cached(cached))
        } else {
            self.read_current_envelope_locked()?
                .map(CurrentStateRef::Disk)
        };

        if let Some(current_ref) = current.as_ref() {
            if !current_ref.revision().is_empty() {
                let matches = expected_revision
                    .is_some_and(|expected| constant_time_eq_str(expected, current_ref.revision()));
                if !matches {
                    // Limite de transporte do Senda (413) precede conflito de revisão.
                    let probe = serde_json::to_vec(&value).map_err(|error| {
                        StorageError::InvalidState(format!("Falha ao serializar o estado: {error}"))
                    })?;
                    if probe.len() > self.limits.max_state_bytes {
                        return Err(StorageError::PayloadTooLarge {
                            limit_bytes: self.limits.max_state_bytes,
                        });
                    }
                    return Err(StorageError::RevisionConflict {
                        current_revision: Some(current_ref.revision().to_string()),
                    });
                }
            }
        }

        if let Some(current_ref) = current.as_ref() {
            if let Some(current_audit) = current_ref.state().get("audit").and_then(Value::as_array)
            {
                let mut merged: Vec<Value> = value
                    .get("audit")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut seen_ids: HashSet<AuditKey> = HashSet::with_capacity(merged.len());
                let mut seen_ats: HashSet<AuditKey> = HashSet::with_capacity(merged.len());
                for existing in &merged {
                    if let Some(id_key) = existing.get("id").and_then(audit_key) {
                        seen_ids.insert(id_key);
                    }
                    if let Some(at_key) = existing.get("at").and_then(audit_key) {
                        seen_ats.insert(at_key);
                    }
                }
                for entry in current_audit {
                    let id_key = entry.get("id").and_then(audit_key);
                    let at_key = entry.get("at").and_then(audit_key);
                    let duplicate = id_key.as_ref().is_some_and(|key| seen_ids.contains(key))
                        || at_key.as_ref().is_some_and(|key| seen_ats.contains(key));
                    if !duplicate {
                        if let Some(key) = id_key {
                            seen_ids.insert(key);
                        }
                        if let Some(key) = at_key {
                            seen_ats.insert(key);
                        }
                        merged.push(entry.clone());
                    }
                }
                merged.sort_by(|left, right| {
                    let left_ms = left
                        .get("at")
                        .and_then(Value::as_str)
                        .and_then(atrium_core::calendar::parse_iso_timestamp_ms)
                        .unwrap_or(0);
                    let right_ms = right
                        .get("at")
                        .and_then(Value::as_str)
                        .and_then(atrium_core::calendar::parse_iso_timestamp_ms)
                        .unwrap_or(0);
                    right_ms.cmp(&left_ms)
                });
                merged.truncate(1000);
                if let Some(object) = value.as_object_mut() {
                    object.insert("audit".to_string(), Value::Array(merged));
                }
            }
        }

        let revision = Revision::generate();
        ensure_item_ids(&mut value, &item_id_seed(&self.key, revision.as_str()));
        let plaintext = serde_json::to_vec(&value).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar o estado: {error}"))
        })?;
        if plaintext.len() > self.limits.max_state_bytes {
            return Err(StorageError::PayloadTooLarge {
                limit_bytes: self.limits.max_state_bytes,
            });
        }

        let updated_at = now_iso8601(self.clock.as_ref());
        let envelope = StateEnvelope::encrypt(
            &self.key,
            &plaintext,
            CURRENT_SCHEMA_VERSION,
            &self.app_version,
            revision,
            &updated_at,
        )
        .map_err(StorageError::from)?;
        self.paths.ensure_workspace_dir()?;
        let envelope_bytes = serde_json::to_vec(&envelope).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar o envelope: {error}"))
        })?;
        atomic_write_bytes(&self.paths.app_state_file(), &envelope_bytes)?;
        self.set_health_ready()?;
        let saved_revision = envelope.revision;
        self.update_cache(Arc::new(LoadedState {
            state: value.clone(),
            revision: saved_revision.clone(),
            updated_at: updated_at.clone(),
            schema_version: CURRENT_SCHEMA_VERSION,
        }));
        Ok(PersistedState {
            outcome: SaveOutcome {
                revision: saved_revision,
                updated_at,
                schema_version: CURRENT_SCHEMA_VERSION,
                data_version: CURRENT_DATA_VERSION,
            },
            state: value,
        })
    }

    /// Quarentena + saúde `RECOVERY_REQUIRED`, pré-marcando a saúde antes de
    /// escrever a cópia para que falha de E/S na quarentena não deixe o store
    /// em `INITIALIZING`/`ok`.
    fn quarantine_outcome_locked(
        &self,
        raw_bytes: &[u8],
        reason: &str,
        error: Option<String>,
        now_iso: &str,
    ) -> Result<InitOutcome> {
        self.invalidate_cache();
        let mut fallback = RecoveryDetails::new(reason, now_iso);
        if let Some(message) = error.as_ref() {
            fallback = fallback.with_error(message.clone());
        }
        self.set_health_recovery(fallback)?;
        let details = self.quarantine_state_locked(raw_bytes, reason, error, now_iso)?;
        self.set_health_recovery(details.clone())?;
        Ok(InitOutcome {
            status: StoreStatus::RecoveryRequired,
            state: None,
            revision: None,
            updated_at: None,
            recovery_details: Some(details),
            migration: None,
        })
    }

    /// Preserva os bytes brutos do estado corrompido em `recovery/` (0600) e
    /// devolve os detalhes para `recoveryDetails`. Bytes inválidos em UTF-8 são
    /// copiados sem perda.
    pub(crate) fn quarantine_state_locked(
        &self,
        raw_content: &[u8],
        reason: &str,
        error: Option<String>,
        now_iso: &str,
    ) -> Result<RecoveryDetails> {
        self.paths.ensure_recovery_dir()?;
        let slug = crate::time::timestamp_slug(now_iso);
        let mut file_name = format!("app-state-corrupt-{slug}.json");
        let mut target = self.paths.recovery_dir().join(&file_name);
        if target.exists() {
            let suffix = random_bytes(4);
            let suffix_text: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
            file_name = format!("app-state-corrupt-{slug}-{suffix_text}.json");
            target = self.paths.recovery_dir().join(&file_name);
        }
        atomic_write_bytes(&target, raw_content)?;
        let mut details =
            RecoveryDetails::new(reason, now_iso).with_file(format!("recovery/{file_name}"));
        if let Some(error) = error {
            details = details.with_error(error);
        }
        Ok(details)
    }

    /// Lê um arquivo bruto de estado com limite opcional e devolve o texto e o
    /// envelope reconhecido (usado por restauração de backup pré-migração).
    pub(crate) fn parse_pre_migration_value(
        &self,
        value: &Value,
    ) -> Result<(StateEnvelopeKind, Value)> {
        let envelope = parse_envelope_value(value)
            .map_err(|_| StorageError::backup("Formato de arquivo de backup inválido."))?;
        let state = envelope.decrypt_value(&self.key).map_err(|_| {
            StorageError::backup(
                "Falha ao descriptografar o backup. Verifique se a chave do escritório é a mesma.",
            )
        })?;
        Ok((envelope, state))
    }

    /// Lista arquivos de recuperação preservados em `recovery/`.
    pub fn list_recovery_files(&self) -> Result<Vec<String>> {
        let files = list_files_with_suffix(&self.paths.recovery_dir(), ".json")?;
        Ok(files.into_iter().map(|(name, _)| name).collect())
    }

    /// Instante atual em ISO 8601 UTC fornecido pelo relógio injetado.
    pub(crate) fn now_iso(&self) -> String {
        now_iso8601(self.clock.as_ref())
    }

    /// Lê texto limitado de um arquivo do workspace (uso em restauração).
    pub(crate) fn read_limited_text(
        &self,
        path: &std::path::Path,
        max_bytes: usize,
    ) -> Result<Option<String>> {
        read_to_string_limited(path, max_bytes)
    }
}

fn is_truthy_json(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|v| v != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::FixedClock;

    fn key() -> EncryptionKey {
        EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
            .expect("chave sintética")
    }

    fn store(directory: &std::path::Path) -> StateStore {
        let clock = FixedClock::from_iso("2026-01-01T00:00:00.000Z").expect("iso");
        StateStore::new(
            WorkspacePaths::default_workspace(directory).expect("paths"),
            key(),
            "3.5.1",
        )
        .expect("store")
        .with_clock(Arc::new(clock))
    }

    fn minimal_state() -> Value {
        serde_json::json!({
            "schemaVersion": 12,
            "dataVersion": 12,
            "terms": [],
            "sources": [],
            "intimations": [],
            "tasks": [],
            "processes": [],
            "agenda": [],
            "contacts": [],
            "documents": [],
            "calculations": [],
            "officeExpenses": [],
            "officeRecurringExpenses": [],
            "officeImportRules": [],
            "audit": [],
            "customPrompts": [],
            "customLinks": [],
            "communications": [],
            "settings": {},
            "configuration": {}
        })
    }

    #[test]
    fn boot_novo_salvar_e_carregar() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = store(directory.path());
        let outcome = store.init().expect("init");
        assert_eq!(outcome.status, StoreStatus::NewInstall);
        assert!(store.load().expect("load").is_none());
        assert_eq!(
            store.health().expect("health").store_status(),
            "NEW_INSTALL"
        );
        assert_eq!(
            store.health().expect("health").store_integrity(),
            "degraded"
        );

        let saved = store.save(&minimal_state(), None).expect("save");
        assert_eq!(saved.schema_version, 12);
        assert_eq!(saved.revision.len(), 24);
        let loaded = store.load().expect("load").expect("estado");
        assert_eq!(loaded.revision, saved.revision);
        assert_eq!(loaded.state["settings"]["officeName"], "Meu Escritório");
        assert_eq!(loaded.state["schemaVersion"], 12);

        // Revisão antiga conflita com current_revision.
        let conflict = store
            .save(&minimal_state(), Some("revisao-antiga"))
            .expect_err("conflito");
        assert_eq!(conflict.status_code(), 409);
        assert_eq!(conflict.current_revision(), Some(saved.revision.as_str()));
        // Sem expected_revision sobre estado existente também conflita.
        assert!(store.save(&minimal_state(), None).is_err());

        // Gravação com revisão correta avança a revisão.
        let mut next = minimal_state();
        next["settings"] = serde_json::json!({"officeName": "Escritório Sintético"});
        let saved2 = store
            .save(&next, Some(&saved.revision))
            .expect("segundo save");
        assert_ne!(saved2.revision, saved.revision);
    }

    #[test]
    fn schema_futuro_422_e_payload_bloqueado() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = store(directory.path());
        store.save(&minimal_state(), None).expect("save inicial");
        let mut future = minimal_state();
        future["schemaVersion"] = Value::from(13);
        let error = store.save(&future, None).expect_err("futuro");
        assert!(error.is_future_schema());
        assert_eq!(error.status_code(), 422);

        let small_limits = StorageLimits {
            max_state_bytes: 64,
            max_backup_bytes: 64,
        };
        let limited = StateStore::new(
            WorkspacePaths::default_workspace(directory.path()).expect("paths"),
            key(),
            "3.5.1",
        )
        .expect("store")
        .with_limits(small_limits);
        let error = limited
            .save(&minimal_state(), Some("x"))
            .expect_err("limite");
        assert!(matches!(
            error,
            StorageError::PayloadTooLarge { limit_bytes: 64 }
        ));
        assert_eq!(error.status_code(), 413);
    }

    #[test]
    fn conflito_concorrente_sem_lost_update() {
        let directory = tempfile::tempdir().expect("tempdir");
        let store = Arc::new(store(directory.path()));
        let saved = store.save(&minimal_state(), None).expect("save");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = (0..2)
            .map(|index| {
                let store = Arc::clone(&store);
                let barrier = Arc::clone(&barrier);
                let revision = saved.revision.clone();
                std::thread::spawn(move || {
                    let mut state = minimal_state();
                    state["settings"] = serde_json::json!({
                        "officeName": format!("Escritório {index}"),
                        "marker": index
                    });
                    barrier.wait();
                    store.save(&state, Some(&revision))
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|handle| handle.join().expect("thread"))
            .collect();
        let successes = results.iter().filter(|result| result.is_ok()).count();
        let conflicts = results
            .iter()
            .filter(|result| matches!(result, Err(StorageError::RevisionConflict { .. })))
            .count();
        assert_eq!(successes, 1);
        assert_eq!(conflicts, 1);
        let loaded = store.load().expect("load").expect("estado");
        assert!(loaded.state["settings"]["marker"].as_i64().is_some());
    }

    #[test]
    fn s4_workspace_mutation_lock_limpa_weak_expirados() {
        let dir_a = tempfile::tempdir().expect("tempdir a");
        let dir_b = tempfile::tempdir().expect("tempdir b");
        let paths_a = WorkspacePaths::default_workspace(dir_a.path()).expect("paths a");
        let paths_b = WorkspacePaths::default_workspace(dir_b.path()).expect("paths b");
        let key_a = atrium_security::lexical_absolute_path(paths_a.workspace_directory());
        let key_b = atrium_security::lexical_absolute_path(paths_b.workspace_directory());
        assert_ne!(key_a, key_b);

        {
            let _guard_a = workspace_mutation_lock(&paths_a).expect("lock a");
        }
        let guard_b = workspace_mutation_lock(&paths_b).expect("lock b");
        {
            let registry = workspace_locks_registry().lock().expect("registry");
            assert!(
                !registry.contains_key(&key_a),
                "Weak expirado de workspace A não foi removido"
            );
            let weak_b = registry.get(&key_b).expect("entrada viva de B");
            assert_eq!(weak_b.strong_count(), 1);
        }
        drop(guard_b);
        {
            let mut registry = workspace_locks_registry().lock().expect("registry");
            registry.remove(&key_a);
            registry.remove(&key_b);
        }
    }

    #[test]
    fn cache_estado_acerto_invalidacao_e_deteccao_externa() {
        let directory = tempfile::tempdir().expect("tempdir");
        let primary = store(directory.path());
        assert!(primary.current_revision().expect("rev inicial").is_none());

        let mut st1 = minimal_state();
        st1["settings"] = serde_json::json!({"officeName": "Versão 1"});
        st1["audit"] = serde_json::json!([
            {"id": "a1", "at": "2026-01-01T00:00:01.000Z", "action": "create"}
        ]);
        let saved1 = primary.save(&st1, None).expect("save 1");
        assert_eq!(
            primary.current_revision().expect("rev 1").as_deref(),
            Some(saved1.revision.as_str())
        );
        let loaded1 = primary.load().expect("load 1").expect("estado 1");
        assert_eq!(loaded1.state["settings"]["officeName"], "Versão 1");

        // Segunda escrita no mesmo store invalida/atualiza o cache e mescla audit O(N).
        let mut st2 = minimal_state();
        st2["settings"] = serde_json::json!({"officeName": "Versão 2"});
        st2["audit"] = serde_json::json!([
            {"id": "a2", "at": "2026-01-01T00:00:02.000Z", "action": "update"},
            {"id": "a1", "at": "2026-01-01T00:00:01.000Z", "action": "dup"}
        ]);
        let saved2 = primary.save(&st2, Some(&saved1.revision)).expect("save 2");
        assert_eq!(
            primary.current_revision().expect("rev 2").as_deref(),
            Some(saved2.revision.as_str())
        );
        let loaded2 = primary.load().expect("load 2").expect("estado 2");
        assert_eq!(loaded2.state["settings"]["officeName"], "Versão 2");
        assert_eq!(
            loaded2.state["audit"].as_array().map(Vec::len),
            Some(2),
            "deduplicação O(N) de audit deve preservar entradas únicas sem duplicar"
        );

        // Alteração externa em disco por outro processo/instância é detectada
        // via metadados do arquivo (dev/ino/len/mtime) sem servir dado obsoleto.
        let external = store(directory.path());
        let mut st3 = minimal_state();
        st3["settings"] = serde_json::json!({"officeName": "Versão Externa"});
        let saved3 = external
            .save(&st3, Some(&saved2.revision))
            .expect("save externo");
        assert_eq!(
            primary
                .current_revision()
                .expect("rev apos escrita externa")
                .as_deref(),
            Some(saved3.revision.as_str())
        );
        let loaded3 = primary
            .load()
            .expect("load apos escrita externa")
            .expect("estado 3");
        assert_eq!(loaded3.state["settings"]["officeName"], "Versão Externa");
    }
}
