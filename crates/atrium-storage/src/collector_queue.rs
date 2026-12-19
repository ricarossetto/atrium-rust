//! Fila durável, janelas de captura e histórico sanitizado de coletores
//! judiciais cifrados por workspace (`collector-queue.enc.json`, AES-256-GCM,
//! modo `0600`, escrita atômica).
//!
//! # Isolamento e garantias
//!
//! - Cada workspace possui seu próprio arquivo `collector-queue.enc.json`, com
//!   `workspaceId` no cabeçalho do envelope e no payload cifrado; não existe
//!   marca d'água global compartilhada entre workspaces.
//! - Tetos de bytes (envelope e plaintext) e de contagem são verificados
//!   **antes** de ler/parsear/decifrar e **antes** de gravar em disco.
//! - Divergência de `workspaceId` retorna
//!   [`StorageError::Security(SecurityError::WorkspaceMismatch)`] com
//!   precedência estrita antes de erros de versão/schema/formato, tanto antes
//!   quanto depois da decifragem.
//! - O histórico de execuções contém exclusivamente contadores, timestamps,
//!   status HTTP e enums tipados de erro — jamais credenciais, PFX, senhas,
//!   tokens Bearer, cookies ou segredos TOTP.
//! - Todos os métodos aceitam `now_ms: i64` explícito para execução e testes
//!   totalmente determinísticos.

use crate::atomic::{atomic_write_bytes, read_bytes_limited_no_symlink, with_shared_path_lock};
use crate::envelope::{
    open_workspace_json_envelope, seal_workspace_envelope, workspace_mismatch_error,
};
use crate::error::{Result, StorageError};
use crate::time::format_iso8601_ms;
use crate::workspace::WorkspacePaths;
use atrium_security::{constant_time_eq_str, random_token_base64url, sha256_hex, EncryptionKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::{Path, PathBuf};

/// Schema gravado no envelope cifrado da fila de coletores.
pub const COLLECTOR_QUEUE_SCHEMA: &str = "atrium-collector-queue-v1";
/// Janela da primeira captura de um par `(workspace, portal)`: 60 dias.
pub const FIRST_CAPTURE_WINDOW_DAYS: u32 = 60;
/// Janela de captura rotineira após a primeira captura bem-sucedida: 2 dias.
pub const ROUTINE_CAPTURE_WINDOW_DAYS: u32 = 2;
/// Milissegundos em um dia UTC fixo (24 h).
pub const MS_PER_DAY: i64 = 86_400_000;
/// Duração padrão do lease temporal por `(workspace, portal)` (2 min).
pub const DEFAULT_LEASE_DURATION_MS: i64 = 120_000;
/// Duração máxima permitida para um lease temporal (1 h).
pub const MAX_LEASE_DURATION_MS: i64 = 3_600_000;
/// Tentativas máximas padrão antes de marcar o job como falha permanente.
pub const DEFAULT_MAX_ATTEMPTS: u32 = 5;
/// Limite superior configurável de tentativas por job.
pub const MAX_ALLOWED_ATTEMPTS: u32 = 20;
/// Backoff exponencial base padrão (30 s).
pub const DEFAULT_BASE_BACKOFF_MS: i64 = 30_000;
/// Teto máximo do backoff/Retry-After (24 h).
pub const MAX_BACKOFF_MS: i64 = 86_400_000;
/// Teto padrão de jobs armazenados por workspace.
pub const MAX_QUEUE_JOBS: usize = 512;
/// Teto padrão de registros no histórico sanitizado por workspace.
pub const MAX_RUN_HISTORY: usize = 512;
/// Teto de caracteres de `dedup_key`.
pub const MAX_JOB_KEY_CHARS: usize = 128;
/// Teto de caracteres de `term_id`.
pub const MAX_TERM_ID_CHARS: usize = 128;
/// Teto de caracteres de `worker_id`.
pub const MAX_WORKER_ID_CHARS: usize = 64;
/// Teto do plaintext JSON da fila (2 MiB).
pub const MAX_QUEUE_PLAINTEXT_BYTES: usize = 2 * 1024 * 1024;
/// Teto do envelope JSON cifrado em disco (3 MiB).
pub const MAX_QUEUE_ENVELOPE_BYTES: usize = 3 * 1024 * 1024;

const LEASE_TOKEN_RANDOM_BYTES: usize = 16;
const ID_RANDOM_BYTES: usize = 12;

/// Portais judiciais suportados pela agenda/fila de coleta.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorPortal {
    /// Diário de Justiça Eletrônico Nacional.
    Djen,
    /// Base Nacional de Dados do Poder Judiciário.
    Datajud,
    /// Sistema eproc.
    Eproc,
    /// Processo Judicial Eletrônico.
    Pje,
    /// Domicílio Judicial Eletrônico.
    Domicilio,
}

impl CollectorPortal {
    /// Lista fixa de todos os portais suportados.
    pub const ALL: [CollectorPortal; 5] = [
        CollectorPortal::Djen,
        CollectorPortal::Datajud,
        CollectorPortal::Eproc,
        CollectorPortal::Pje,
        CollectorPortal::Domicilio,
    ];

    /// Nome estável em minúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            CollectorPortal::Djen => "djen",
            CollectorPortal::Datajud => "datajud",
            CollectorPortal::Eproc => "eproc",
            CollectorPortal::Pje => "pje",
            CollectorPortal::Domicilio => "domicilio",
        }
    }

    /// Converte texto exato (`djen`, `datajud`, `eproc`, `pje`, `domicilio`).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw {
            "djen" => Ok(CollectorPortal::Djen),
            "datajud" => Ok(CollectorPortal::Datajud),
            "eproc" => Ok(CollectorPortal::Eproc),
            "pje" => Ok(CollectorPortal::Pje),
            "domicilio" => Ok(CollectorPortal::Domicilio),
            _ => Err(StorageError::InvalidState(
                "Portal judicial não suportado pela fila de coleta.".to_string(),
            )),
        }
    }
}

impl fmt::Display for CollectorPortal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Modo de janela de captura por `(workspace, portal)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    /// Primeira captura do par `(workspace, portal)`: janela de 60 dias.
    FirstCapture,
    /// Captura de rotina após primeira captura concluída: janela de 2 dias.
    Routine,
}

impl CaptureMode {
    /// Tamanho da janela em dias.
    pub fn window_days(&self) -> u32 {
        match self {
            CaptureMode::FirstCapture => FIRST_CAPTURE_WINDOW_DAYS,
            CaptureMode::Routine => ROUTINE_CAPTURE_WINDOW_DAYS,
        }
    }
}

/// Janela calculada para uma execução de coleta de um `(workspace, portal)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureWindow {
    /// Workspace dono desta janela.
    pub workspace_id: String,
    /// Portal correspondente.
    pub portal: CollectorPortal,
    /// Modo aplicado (`first_capture` ou `routine`).
    pub mode: CaptureMode,
    /// Dias cobertos (60 ou 2).
    pub window_days: u32,
    /// Limite inferior da janela (Unix ms).
    pub from_ms: i64,
    /// Limite superior da janela (Unix ms).
    pub to_ms: i64,
}

/// Lease temporal exclusivo de execução para um par `(workspace, portal)`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortalLease {
    /// Job detentor do lease.
    pub job_id: String,
    /// Identificador sanitizado do worker detentor.
    pub worker_id: String,
    /// Instante de aquisição (Unix ms).
    pub acquired_at_ms: i64,
    /// Instante de expiração (Unix ms).
    pub expires_at_ms: i64,
    /// Token opaco exigido para concluir/falhar o job (redigido em `Debug`).
    lease_token: String,
}

impl PortalLease {
    /// `true` quando o lease ainda não expirou em `now_ms`.
    pub fn is_active_at(&self, now_ms: i64) -> bool {
        now_ms < self.expires_at_ms
    }
}

impl fmt::Debug for PortalLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PortalLease")
            .field("job_id", &self.job_id)
            .field("worker_id", &self.worker_id)
            .field("acquired_at_ms", &self.acquired_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("lease_token", &"[REDACTED]")
            .finish()
    }
}

/// Categoria tipada de falha do coletor (nunca armazena strings livres nem segredos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorErrorKind {
    /// Portal devolveu HTTP 429 / limitação de taxa.
    RateLimited,
    /// Tempo limite excedido ou lease expirado antes da conclusão.
    Timeout,
    /// Falha de rede/transporte.
    NetworkError,
    /// Serviço externo temporariamente indisponível (5xx).
    UpstreamUnavailable,
    /// Falha de autenticação/sessão no portal (detalhes jamais persistidos).
    AuthRequired,
    /// Falha de certificado digital (detalhes/PFX jamais persistidos).
    CertificateError,
    /// Resposta inesperada ou inválida do portal.
    InvalidResponse,
    /// Falha interna genérica do coletor.
    InternalError,
}

/// Situação de um job na fila durável.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorJobStatus {
    /// Aguardando janela `next_attempt_at_ms` e disponibilidade do portal.
    Pending,
    /// Em execução com lease temporal ativo.
    Running,
    /// Concluído com sucesso.
    Completed,
    /// Esgotou `max_attempts` e não será reagendado automaticamente.
    FailedPermanent,
}

/// Desfecho tipado registrado no histórico sanitizado de execuções.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorRunOutcome {
    /// Execução concluída com sucesso.
    Succeeded,
    /// Execução falhou e foi reagendada com backoff.
    Retried,
    /// Execução falhou permanentemente após atingir `max_attempts`.
    FailedPermanent,
}

/// Estado da janela de captura e do lock por `(workspace, portal)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortalWindowState {
    /// Workspace dono deste estado (nunca global).
    pub workspace_id: String,
    /// Portal judicial.
    pub portal: CollectorPortal,
    /// Indica se já houve ao menos uma captura concluída neste workspace+portal.
    pub first_capture_completed: bool,
    /// Última execução concluída com sucesso (Unix ms).
    pub last_success_at_ms: Option<i64>,
    /// Marca d'água monotônica exclusiva deste workspace+portal (Unix ms).
    pub watermark_ms: Option<i64>,
    /// Quantidade de falhas consecutivas desde o último sucesso.
    pub consecutive_failures: u32,
    /// Último erro tipado observado.
    pub last_error_kind: Option<CollectorErrorKind>,
    /// Lease temporal ativo, se houver worker em execução neste portal.
    pub active_lease: Option<PortalLease>,
}

impl PortalWindowState {
    fn empty(workspace_id: &str, portal: CollectorPortal) -> Self {
        Self {
            workspace_id: workspace_id.to_string(),
            portal,
            first_capture_completed: false,
            last_success_at_ms: None,
            watermark_ms: None,
            consecutive_failures: 0,
            last_error_kind: None,
            active_lease: None,
        }
    }

    fn compute_window(&self, now_ms: i64, mode_override: Option<CaptureMode>) -> CaptureWindow {
        let mode = mode_override.unwrap_or_else(|| {
            if self.first_capture_completed && self.watermark_ms.is_some() {
                CaptureMode::Routine
            } else {
                CaptureMode::FirstCapture
            }
        });
        let window_days = mode.window_days();
        let span_ms = i64::from(window_days).saturating_mul(MS_PER_DAY);
        CaptureWindow {
            workspace_id: self.workspace_id.clone(),
            portal: self.portal,
            mode,
            window_days,
            from_ms: now_ms.saturating_sub(span_ms),
            to_ms: now_ms,
        }
    }
}

/// Job durável persistido na fila cifrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectorJob {
    /// Identificador único opaco do job.
    pub job_id: String,
    /// Workspace dono deste job.
    pub workspace_id: String,
    /// Portal judicial alvo.
    pub portal: CollectorPortal,
    /// Identificador sanitizado do termo/OAB pesquisado, quando aplicável.
    pub term_id: Option<String>,
    /// Chave estável para evitar enfileirar o mesmo job pendente/em execução.
    pub dedup_key: String,
    /// Modo de captura da janela deste job.
    pub mode: CaptureMode,
    /// Início da janela (Unix ms).
    pub window_from_ms: i64,
    /// Fim da janela (Unix ms).
    pub window_to_ms: i64,
    /// Estado atual do job.
    pub status: CollectorJobStatus,
    /// Número de tentativas já iniciadas.
    pub attempts: u32,
    /// Limite máximo de tentativas.
    pub max_attempts: u32,
    /// Instante de criação (Unix ms).
    pub created_at_ms: i64,
    /// Instante da última transição (Unix ms).
    pub updated_at_ms: i64,
    /// Próximo instante elegível para claim (Unix ms).
    pub next_attempt_at_ms: i64,
    /// Último erro tipado registrado.
    pub last_error_kind: Option<CollectorErrorKind>,
    /// Último `Retry-After` respeitado (ms).
    pub last_retry_after_ms: Option<i64>,
    /// Instante de finalização (`Completed` ou `FailedPermanent`).
    pub completed_at_ms: Option<i64>,
    /// Instante de início da tentativa corrente (para histórico).
    pub last_started_at_ms: Option<i64>,
}

/// Job reservado por um worker juntamente com seu token de lease (redigido em `Debug`).
#[derive(Clone, PartialEq, Eq)]
pub struct ClaimedJob {
    /// Metadados do job reservado.
    pub job: CollectorJob,
    /// Instante de expiração do lease obtido (Unix ms).
    pub lease_expires_at_ms: i64,
    lease_token: String,
}

impl ClaimedJob {
    /// Token opaco exigido em [`CollectorQueueStore::complete_job`] e
    /// [`CollectorQueueStore::fail_job_with_backoff`].
    pub fn lease_token(&self) -> &str {
        &self.lease_token
    }
}

impl fmt::Debug for ClaimedJob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClaimedJob")
            .field("job", &self.job)
            .field("lease_expires_at_ms", &self.lease_expires_at_ms)
            .field("lease_token", &"[REDACTED]")
            .finish()
    }
}

/// Registro sanitizado de uma execução de coleta.
///
/// Contém apenas contadores, timestamps, status HTTP e enum tipado de erro:
/// é estruturalmente incapaz de armazenar credenciais, PFX, senhas, Bearer,
/// cookies ou TOTP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CollectorRunRecord {
    /// Identificador único da execução.
    pub run_id: String,
    /// Workspace dono desta execução.
    pub workspace_id: String,
    /// Portal consultado.
    pub portal: CollectorPortal,
    /// Job associado.
    pub job_id: String,
    /// Desfecho da tentativa.
    pub outcome: CollectorRunOutcome,
    /// Início da tentativa (Unix ms).
    pub started_at_ms: i64,
    /// Fim da tentativa (Unix ms).
    pub finished_at_ms: i64,
    /// Quantidade de itens obtidos do portal.
    pub items_fetched: u64,
    /// Quantidade de itens novos/efetivamente persistidos.
    pub items_ingested: u64,
    /// Código HTTP opcional.
    pub http_status: Option<u16>,
    /// Categoria tipada de erro, quando houve falha.
    pub error_kind: Option<CollectorErrorKind>,
    /// Valor de `Retry-After` aplicado em milissegundos, quando presente.
    pub retry_after_ms: Option<i64>,
}

/// Parâmetros para enfileirar um novo job de coleta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnqueueJobRequest {
    /// Portal alvo.
    pub portal: CollectorPortal,
    /// Identificador sanitizado de termo/OAB (opcional).
    pub term_id: Option<String>,
    /// Chave de deduplicação (opcional; derivada de portal + term_id se ausente).
    pub dedup_key: Option<String>,
    /// Sobrescrita opcional do modo de janela (se `None`, usa estado do portal).
    pub mode_override: Option<CaptureMode>,
    /// Máximo de tentativas (padrão [`DEFAULT_MAX_ATTEMPTS`], teto [`MAX_ALLOWED_ATTEMPTS`]).
    pub max_attempts: Option<u32>,
    /// Instante a partir do qual o job fica elegível (padrão `now_ms`).
    pub run_at_ms: Option<i64>,
}

impl EnqueueJobRequest {
    /// Cria um pedido simples para o portal informado.
    pub fn for_portal(portal: CollectorPortal) -> Self {
        Self {
            portal,
            term_id: None,
            dedup_key: None,
            mode_override: None,
            max_attempts: None,
            run_at_ms: None,
        }
    }
}

/// Métricas sanitizadas reportadas ao concluir um job com sucesso.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RunMetrics {
    /// Itens baixados nesta execução.
    pub items_fetched: u64,
    /// Itens ingeridos/deduplicados como novos.
    pub items_ingested: u64,
    /// Código HTTP opcional da resposta principal.
    pub http_status: Option<u16>,
    /// Marca d'água explícita a avançar (padrão: `job.window_to_ms`).
    pub advance_watermark_to_ms: Option<i64>,
}

/// Limites configuráveis da fila durável de coletores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CollectorQueueLimits {
    /// Teto de jobs retidos simultaneamente.
    pub max_jobs: usize,
    /// Teto de registros no histórico sanitizado.
    pub max_run_history: usize,
    /// Teto do plaintext JSON antes de cifrar e após decifrar.
    pub max_plaintext_bytes: usize,
    /// Teto do envelope JSON cifrado antes de ler/decifrar e antes de gravar.
    pub max_envelope_bytes: usize,
    /// Duração padrão do lease temporal por portal.
    pub default_lease_ms: i64,
    /// Backoff base para retentativas.
    pub base_backoff_ms: i64,
    /// Teto máximo do backoff/Retry-After.
    pub max_backoff_ms: i64,
}

impl Default for CollectorQueueLimits {
    fn default() -> Self {
        Self {
            max_jobs: MAX_QUEUE_JOBS,
            max_run_history: MAX_RUN_HISTORY,
            max_plaintext_bytes: MAX_QUEUE_PLAINTEXT_BYTES,
            max_envelope_bytes: MAX_QUEUE_ENVELOPE_BYTES,
            default_lease_ms: DEFAULT_LEASE_DURATION_MS,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            max_backoff_ms: MAX_BACKOFF_MS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct QueuePayload {
    schema: String,
    workspace_id: String,
    portal_states: BTreeMap<String, PortalWindowState>,
    jobs: Vec<CollectorJob>,
    run_history: Vec<CollectorRunRecord>,
}

impl QueuePayload {
    fn empty(workspace_id: &str) -> Self {
        let mut portal_states = BTreeMap::new();
        for portal in CollectorPortal::ALL {
            portal_states.insert(
                portal.as_str().to_string(),
                PortalWindowState::empty(workspace_id, portal),
            );
        }
        Self {
            schema: COLLECTOR_QUEUE_SCHEMA.to_string(),
            workspace_id: workspace_id.to_string(),
            portal_states,
            jobs: Vec::new(),
            run_history: Vec::new(),
        }
    }

    fn portal_state_mut(&mut self, portal: CollectorPortal) -> &mut PortalWindowState {
        let key = portal.as_str().to_string();
        let workspace_id = self.workspace_id.clone();
        self.portal_states
            .entry(key)
            .or_insert_with(|| PortalWindowState::empty(&workspace_id, portal))
    }

    fn portal_state(&self, portal: CollectorPortal) -> PortalWindowState {
        self.portal_states
            .get(portal.as_str())
            .cloned()
            .unwrap_or_else(|| PortalWindowState::empty(&self.workspace_id, portal))
    }
}

fn validate_safe_identifier(value: &str, max_len: usize, label: &str) -> Result<String> {
    if value.is_empty() || value.len() > max_len {
        return Err(StorageError::InvalidState(format!(
            "{label} deve ter entre 1 e {max_len} caracteres."
        )));
    }
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(StorageError::InvalidState(format!(
            "{label} contém caracteres não permitidos."
        )));
    }
    Ok(value.to_string())
}

fn generate_opaque_id(prefix: &str) -> Result<String> {
    let token = random_token_base64url(ID_RANDOM_BYTES)?;
    Ok(format!("{prefix}-{token}"))
}

fn check_payload_workspace_ids(raw: &Value, expected_workspace_id: &str) -> Result<()> {
    let Some(object) = raw.as_object() else {
        return Err(StorageError::corrupted(
            "Payload da fila de coletores deve ser um objeto JSON.",
        ));
    };
    if let Some(ws) = object.get("workspaceId").and_then(Value::as_str) {
        if !constant_time_eq_str(ws, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    if let Some(states) = object.get("portalStates").and_then(Value::as_object) {
        for state in states.values() {
            if let Some(ws) = state.get("workspaceId").and_then(Value::as_str) {
                if !constant_time_eq_str(ws, expected_workspace_id) {
                    return Err(workspace_mismatch_error());
                }
            }
        }
    }
    if let Some(jobs) = object.get("jobs").and_then(Value::as_array) {
        for job in jobs {
            if let Some(ws) = job.get("workspaceId").and_then(Value::as_str) {
                if !constant_time_eq_str(ws, expected_workspace_id) {
                    return Err(workspace_mismatch_error());
                }
            }
        }
    }
    if let Some(runs) = object.get("runHistory").and_then(Value::as_array) {
        for run in runs {
            if let Some(ws) = run.get("workspaceId").and_then(Value::as_str) {
                if !constant_time_eq_str(ws, expected_workspace_id) {
                    return Err(workspace_mismatch_error());
                }
            }
        }
    }
    Ok(())
}

fn validate_payload(
    payload: &QueuePayload,
    expected_workspace_id: &str,
    limits: &CollectorQueueLimits,
) -> Result<()> {
    if !constant_time_eq_str(&payload.workspace_id, expected_workspace_id) {
        return Err(workspace_mismatch_error());
    }
    for (key, state) in &payload.portal_states {
        if !constant_time_eq_str(&state.workspace_id, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
        if key != state.portal.as_str() {
            return Err(StorageError::corrupted(
                "Chave de portal divergente no estado da fila de coleta.",
            ));
        }
    }
    for job in &payload.jobs {
        if !constant_time_eq_str(&job.workspace_id, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    for run in &payload.run_history {
        if !constant_time_eq_str(&run.workspace_id, expected_workspace_id) {
            return Err(workspace_mismatch_error());
        }
    }
    if payload.schema != COLLECTOR_QUEUE_SCHEMA {
        return Err(StorageError::corrupted(
            "Schema interno da fila de coletores inesperado.",
        ));
    }
    if payload.jobs.len() > limits.max_jobs {
        return Err(StorageError::corrupted(
            "Quantidade de jobs na fila excede o limite configurado.",
        ));
    }
    if payload.run_history.len() > limits.max_run_history {
        return Err(StorageError::corrupted(
            "Histórico de execuções excede o limite configurado.",
        ));
    }
    let mut seen_job_ids = HashSet::with_capacity(payload.jobs.len());
    for job in &payload.jobs {
        if !seen_job_ids.insert(job.job_id.as_str()) {
            return Err(StorageError::corrupted(
                "Fila de coletores contém job_id duplicado.",
            ));
        }
        if job.max_attempts == 0 || job.max_attempts > MAX_ALLOWED_ATTEMPTS {
            return Err(StorageError::corrupted(
                "Job na fila possui max_attempts fora do limite permitido.",
            ));
        }
    }
    Ok(())
}

fn compute_backoff_ms(
    attempts: u32,
    retry_after_ms: Option<i64>,
    base_backoff_ms: i64,
    max_backoff_ms: i64,
) -> i64 {
    let safe_base = base_backoff_ms.max(0).min(max_backoff_ms.max(0));
    let safe_max = max_backoff_ms.max(safe_base);
    let shift = attempts.saturating_sub(1).min(20);
    let multiplier = 1i64.checked_shl(shift).unwrap_or(i64::MAX);
    let exponential = safe_base.saturating_mul(multiplier).min(safe_max);
    let retry_after = retry_after_ms.unwrap_or(0).max(0).min(safe_max);
    exponential.max(retry_after)
}

fn push_run_record(payload: &mut QueuePayload, record: CollectorRunRecord, max_history: usize) {
    if max_history == 0 {
        payload.run_history.clear();
        return;
    }
    while payload.run_history.len() >= max_history {
        payload.run_history.remove(0);
    }
    payload.run_history.push(record);
}

fn reclaim_expired_leases(payload: &mut QueuePayload, now_ms: i64, max_history: usize) -> bool {
    let mut changed = false;
    let portals: Vec<CollectorPortal> = payload
        .portal_states
        .values()
        .map(|state| state.portal)
        .collect();
    for portal in portals {
        let expired_job_id = payload
            .portal_states
            .get(portal.as_str())
            .and_then(|state| state.active_lease.as_ref())
            .filter(|lease| !lease.is_active_at(now_ms))
            .map(|lease| lease.job_id.clone());
        let Some(job_id) = expired_job_id else {
            continue;
        };
        if let Some(state) = payload.portal_states.get_mut(portal.as_str()) {
            state.active_lease = None;
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_error_kind = Some(CollectorErrorKind::Timeout);
        }
        changed = true;
        let mut run_to_append = None;
        if let Some(job) = payload.jobs.iter_mut().find(|item| item.job_id == job_id) {
            if job.status == CollectorJobStatus::Running {
                let started_at_ms = job.last_started_at_ms.unwrap_or(job.updated_at_ms);
                job.updated_at_ms = now_ms;
                job.last_error_kind = Some(CollectorErrorKind::Timeout);
                let outcome = if job.attempts >= job.max_attempts {
                    job.status = CollectorJobStatus::FailedPermanent;
                    job.completed_at_ms = Some(now_ms);
                    CollectorRunOutcome::FailedPermanent
                } else {
                    job.status = CollectorJobStatus::Pending;
                    job.next_attempt_at_ms = now_ms;
                    CollectorRunOutcome::Retried
                };
                run_to_append = Some((
                    job.workspace_id.clone(),
                    job.portal,
                    job.job_id.clone(),
                    started_at_ms,
                    outcome,
                ));
            }
        }
        if let Some((workspace_id, portal, job_id, started_at_ms, outcome)) = run_to_append {
            if let Ok(run_id) = generate_opaque_id("run") {
                push_run_record(
                    payload,
                    CollectorRunRecord {
                        run_id,
                        workspace_id,
                        portal,
                        job_id,
                        outcome,
                        started_at_ms,
                        finished_at_ms: now_ms,
                        items_fetched: 0,
                        items_ingested: 0,
                        http_status: None,
                        error_kind: Some(CollectorErrorKind::Timeout),
                        retry_after_ms: None,
                    },
                    max_history,
                );
            }
        }
    }
    changed
}

/// Store cifrado por workspace para agenda, fila durável e histórico sanitizado
/// de coletores judiciais (`collector-queue.enc.json`).
pub struct CollectorQueueStore {
    paths: WorkspacePaths,
    key: EncryptionKey,
    limits: CollectorQueueLimits,
}

impl fmt::Debug for CollectorQueueStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CollectorQueueStore")
            .field("workspace_id", &self.paths.workspace_id())
            .field("file_path", &self.file_path())
            .field("limits", &self.limits)
            .finish()
    }
}

impl CollectorQueueStore {
    /// Cria o store usando caminhos já resolvidos e a chave AES-256-GCM.
    pub fn new(paths: WorkspacePaths, key: EncryptionKey) -> Self {
        Self {
            paths,
            key,
            limits: CollectorQueueLimits::default(),
        }
    }

    /// Cria o store para um workspace validado estritamente via
    /// [`WorkspacePaths::for_workspace`].
    pub fn for_workspace(
        data_directory: impl AsRef<Path>,
        workspace_id: &str,
        key: EncryptionKey,
    ) -> Result<Self> {
        let paths = WorkspacePaths::for_workspace(data_directory, workspace_id)?;
        Ok(Self::new(paths, key))
    }

    /// Sobrescreve os limites de fila/envelope/backoff (útil em testes).
    pub fn with_limits(mut self, limits: CollectorQueueLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Caminho absoluto de `collector-queue.enc.json` deste workspace.
    pub fn file_path(&self) -> PathBuf {
        self.paths.collector_queue_file()
    }

    /// Workspace dono deste store.
    pub fn workspace_id(&self) -> &str {
        self.paths.workspace_id()
    }

    fn load_locked(&self) -> Result<QueuePayload> {
        self.paths.verify_workspace_dirs_no_symlink()?;
        let path = self.file_path();
        let Some(bytes) = read_bytes_limited_no_symlink(&path, self.limits.max_envelope_bytes)?
        else {
            return Ok(QueuePayload::empty(self.paths.workspace_id()));
        };
        let raw_payload = open_workspace_json_envelope(
            &bytes,
            &self.key,
            self.paths.workspace_id(),
            COLLECTOR_QUEUE_SCHEMA,
            self.limits.max_plaintext_bytes,
            self.limits.max_envelope_bytes,
        )?;
        // Precedência estrita pós-decifragem de WorkspaceMismatch em todo o payload.
        check_payload_workspace_ids(&raw_payload, self.paths.workspace_id())?;
        let payload: QueuePayload = serde_json::from_value(raw_payload).map_err(|_| {
            StorageError::corrupted("Estrutura interna da fila de coletores inválida.")
        })?;
        validate_payload(&payload, self.paths.workspace_id(), &self.limits)?;
        Ok(payload)
    }

    fn save_locked(&self, payload: &QueuePayload, now_ms: i64) -> Result<()> {
        validate_payload(payload, self.paths.workspace_id(), &self.limits)?;
        let plaintext = serde_json::to_vec(payload).map_err(|error| {
            StorageError::InvalidState(format!("Falha ao serializar fila de coletores: {error}"))
        })?;
        let updated_at = format_iso8601_ms(now_ms);
        let encoded = seal_workspace_envelope(
            &self.key,
            self.paths.workspace_id(),
            COLLECTOR_QUEUE_SCHEMA,
            &updated_at,
            &plaintext,
            self.limits.max_plaintext_bytes,
            self.limits.max_envelope_bytes,
        )?;
        self.paths.ensure_workspace_dir()?;
        atomic_write_bytes(&self.file_path(), &encoded)
    }

    /// Calcula a janela de captura (60 dias na primeira captura, 2 dias na
    /// rotina) exclusivamente para este `(workspace, portal)`.
    pub fn plan_capture_window(
        &self,
        portal: CollectorPortal,
        now_ms: i64,
    ) -> Result<CaptureWindow> {
        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            Ok(payload.portal_state(portal).compute_window(now_ms, None))
        })
    }

    /// Consulta o estado atual da janela/lease de um portal neste workspace.
    pub fn portal_state(&self, portal: CollectorPortal) -> Result<PortalWindowState> {
        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            Ok(payload.portal_state(portal))
        })
    }

    /// Enfileira um job durável (idempotente por `portal + dedup_key` enquanto
    /// houver job `Pending` ou `Running` correspondente). Recupera leases
    /// expirados antes da deduplicação para evitar devolver job morto como `Running`.
    pub fn enqueue_job(&self, request: &EnqueueJobRequest, now_ms: i64) -> Result<CollectorJob> {
        let term_id = match request.term_id.as_deref() {
            Some(raw) => Some(validate_safe_identifier(raw, MAX_TERM_ID_CHARS, "term_id")?),
            None => None,
        };
        let dedup_key = match request.dedup_key.as_deref() {
            Some(raw) => validate_safe_identifier(raw, MAX_JOB_KEY_CHARS, "dedup_key")?,
            None => {
                let raw_term = term_id.as_deref().unwrap_or("all");
                let candidate = format!("{}:{}", request.portal.as_str(), raw_term);
                if candidate.len() <= MAX_JOB_KEY_CHARS {
                    candidate
                } else {
                    let digest = sha256_hex(raw_term.as_bytes());
                    format!("{}:sha256:{}", request.portal.as_str(), &digest[..32])
                }
            }
        };
        let max_attempts = request.max_attempts.unwrap_or(DEFAULT_MAX_ATTEMPTS);
        if max_attempts == 0 || max_attempts > MAX_ALLOWED_ATTEMPTS {
            return Err(StorageError::InvalidState(format!(
                "max_attempts deve estar entre 1 e {MAX_ALLOWED_ATTEMPTS}."
            )));
        }
        let next_attempt_at_ms = request.run_at_ms.unwrap_or(now_ms);

        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let reclaimed =
                reclaim_expired_leases(&mut payload, now_ms, self.limits.max_run_history);
            if let Some(existing) = payload.jobs.iter().find(|job| {
                job.portal == request.portal
                    && job.dedup_key == dedup_key
                    && matches!(
                        job.status,
                        CollectorJobStatus::Pending | CollectorJobStatus::Running
                    )
            }) {
                let found = existing.clone();
                if reclaimed {
                    self.save_locked(&payload, now_ms)?;
                }
                return Ok(found);
            }
            if payload.jobs.len() >= self.limits.max_jobs {
                return Err(StorageError::InvalidState(format!(
                    "Fila de coleta atingiu o limite máximo de {} jobs.",
                    self.limits.max_jobs
                )));
            }
            let window = payload
                .portal_state(request.portal)
                .compute_window(now_ms, request.mode_override);
            let job = CollectorJob {
                job_id: generate_opaque_id("job")?,
                workspace_id: self.paths.workspace_id().to_string(),
                portal: request.portal,
                term_id,
                dedup_key,
                mode: window.mode,
                window_from_ms: window.from_ms,
                window_to_ms: window.to_ms,
                status: CollectorJobStatus::Pending,
                attempts: 0,
                max_attempts,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
                next_attempt_at_ms,
                last_error_kind: None,
                last_retry_after_ms: None,
                completed_at_ms: None,
                last_started_at_ms: None,
            };
            payload.jobs.push(job.clone());
            self.save_locked(&payload, now_ms)?;
            Ok(job)
        })
    }

    /// Reserva o próximo job vencido cujo `(workspace, portal)` não possua
    /// lease temporal ativo, recuperando leases expirados automaticamente.
    pub fn claim_next_due_job(
        &self,
        worker_id: &str,
        portal_filter: Option<CollectorPortal>,
        lease_duration_ms: Option<i64>,
        now_ms: i64,
    ) -> Result<Option<ClaimedJob>> {
        let worker_id = validate_safe_identifier(worker_id, MAX_WORKER_ID_CHARS, "worker_id")?;
        let lease_ms = lease_duration_ms.unwrap_or(self.limits.default_lease_ms);
        if lease_ms <= 0 || lease_ms > MAX_LEASE_DURATION_MS {
            return Err(StorageError::InvalidState(format!(
                "Duração do lease deve estar entre 1 e {MAX_LEASE_DURATION_MS} ms."
            )));
        }

        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let reclaimed =
                reclaim_expired_leases(&mut payload, now_ms, self.limits.max_run_history);

            let mut candidates: Vec<(i64, i64, String, usize)> = payload
                .jobs
                .iter()
                .enumerate()
                .filter(|(_, job)| {
                    job.status == CollectorJobStatus::Pending
                        && job.next_attempt_at_ms <= now_ms
                        && portal_filter.is_none_or(|filter| filter == job.portal)
                        && payload
                            .portal_states
                            .get(job.portal.as_str())
                            .and_then(|state| state.active_lease.as_ref())
                            .is_none_or(|lease| !lease.is_active_at(now_ms))
                })
                .map(|(index, job)| {
                    (
                        job.next_attempt_at_ms,
                        job.created_at_ms,
                        job.job_id.clone(),
                        index,
                    )
                })
                .collect();
            candidates.sort_by(|left, right| {
                left.0
                    .cmp(&right.0)
                    .then_with(|| left.1.cmp(&right.1))
                    .then_with(|| left.2.cmp(&right.2))
            });

            let Some((_, _, _, chosen_index)) = candidates.first() else {
                if reclaimed {
                    self.save_locked(&payload, now_ms)?;
                }
                return Ok(None);
            };
            let chosen_index = *chosen_index;

            let lease_token = random_token_base64url(LEASE_TOKEN_RANDOM_BYTES)?;
            let lease_expires_at_ms = now_ms.saturating_add(lease_ms);
            let Some(job) = payload.jobs.get_mut(chosen_index) else {
                return Ok(None);
            };
            job.status = CollectorJobStatus::Running;
            job.attempts = job.attempts.saturating_add(1);
            job.updated_at_ms = now_ms;
            job.last_started_at_ms = Some(now_ms);
            let claimed_job = job.clone();
            let portal = claimed_job.portal;
            let job_id = claimed_job.job_id.clone();

            let state = payload.portal_state_mut(portal);
            state.active_lease = Some(PortalLease {
                job_id,
                worker_id,
                acquired_at_ms: now_ms,
                expires_at_ms: lease_expires_at_ms,
                lease_token: lease_token.clone(),
            });

            self.save_locked(&payload, now_ms)?;
            Ok(Some(ClaimedJob {
                job: claimed_job,
                lease_expires_at_ms,
                lease_token,
            }))
        })
    }

    fn verify_active_lease(
        payload: &QueuePayload,
        job_id: &str,
        lease_token: &str,
        now_ms: i64,
    ) -> Result<usize> {
        let Some(index) = payload.jobs.iter().position(|job| job.job_id == job_id) else {
            return Err(StorageError::InvalidState(
                "Job de coleta não encontrado.".to_string(),
            ));
        };
        let Some(job) = payload.jobs.get(index) else {
            return Err(StorageError::InvalidState(
                "Job de coleta não encontrado.".to_string(),
            ));
        };
        if job.status != CollectorJobStatus::Running {
            return Err(StorageError::RevisionConflict {
                current_revision: None,
            });
        }
        let lease_valid = payload
            .portal_states
            .get(job.portal.as_str())
            .and_then(|state| state.active_lease.as_ref())
            .is_some_and(|lease| {
                lease.job_id == job_id
                    && lease.is_active_at(now_ms)
                    && constant_time_eq_str(&lease.lease_token, lease_token)
            });
        if !lease_valid {
            return Err(StorageError::RevisionConflict {
                current_revision: None,
            });
        }
        Ok(index)
    }

    /// Conclui um job com sucesso, libera o lease, avança a marca d'água do
    /// `(workspace, portal)` de forma monotônica e grava o histórico sanitizado.
    pub fn complete_job(
        &self,
        job_id: &str,
        lease_token: &str,
        metrics: RunMetrics,
        now_ms: i64,
    ) -> Result<CollectorJob> {
        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let index = Self::verify_active_lease(&payload, job_id, lease_token, now_ms)?;
            let Some(job) = payload.jobs.get_mut(index) else {
                return Err(StorageError::InvalidState(
                    "Job de coleta não encontrado.".to_string(),
                ));
            };
            let started_at_ms = job.last_started_at_ms.unwrap_or(job.updated_at_ms);
            job.status = CollectorJobStatus::Completed;
            job.updated_at_ms = now_ms;
            job.completed_at_ms = Some(now_ms);
            job.last_error_kind = None;
            job.last_retry_after_ms = None;
            let finished_job = job.clone();

            let target_watermark = metrics
                .advance_watermark_to_ms
                .unwrap_or(finished_job.window_to_ms);
            let state = payload.portal_state_mut(finished_job.portal);
            state.active_lease = None;
            state.first_capture_completed = true;
            state.last_success_at_ms = Some(now_ms);
            state.watermark_ms = Some(
                state
                    .watermark_ms
                    .map_or(target_watermark, |current| current.max(target_watermark)),
            );
            state.consecutive_failures = 0;
            state.last_error_kind = None;

            push_run_record(
                &mut payload,
                CollectorRunRecord {
                    run_id: generate_opaque_id("run")?,
                    workspace_id: self.paths.workspace_id().to_string(),
                    portal: finished_job.portal,
                    job_id: finished_job.job_id.clone(),
                    outcome: CollectorRunOutcome::Succeeded,
                    started_at_ms,
                    finished_at_ms: now_ms,
                    items_fetched: metrics.items_fetched,
                    items_ingested: metrics.items_ingested,
                    http_status: metrics.http_status,
                    error_kind: None,
                    retry_after_ms: None,
                },
                self.limits.max_run_history,
            );

            self.save_locked(&payload, now_ms)?;
            Ok(finished_job)
        })
    }

    /// Registra falha tipada em um job reservado, libera o lease e aplica
    /// `Retry-After` / backoff exponencial até `max_attempts`.
    pub fn fail_job_with_backoff(
        &self,
        job_id: &str,
        lease_token: &str,
        error_kind: CollectorErrorKind,
        retry_after_ms: Option<i64>,
        http_status: Option<u16>,
        now_ms: i64,
    ) -> Result<CollectorJob> {
        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let index = Self::verify_active_lease(&payload, job_id, lease_token, now_ms)?;
            let Some(job) = payload.jobs.get_mut(index) else {
                return Err(StorageError::InvalidState(
                    "Job de coleta não encontrado.".to_string(),
                ));
            };
            let started_at_ms = job.last_started_at_ms.unwrap_or(job.updated_at_ms);
            let applied_delay = compute_backoff_ms(
                job.attempts,
                retry_after_ms,
                self.limits.base_backoff_ms,
                self.limits.max_backoff_ms,
            );
            let sanitized_retry_after =
                retry_after_ms.map(|value| value.max(0).min(self.limits.max_backoff_ms.max(0)));

            job.updated_at_ms = now_ms;
            job.last_error_kind = Some(error_kind);
            job.last_retry_after_ms = sanitized_retry_after;
            let outcome = if job.attempts >= job.max_attempts {
                job.status = CollectorJobStatus::FailedPermanent;
                job.completed_at_ms = Some(now_ms);
                CollectorRunOutcome::FailedPermanent
            } else {
                job.status = CollectorJobStatus::Pending;
                job.next_attempt_at_ms = now_ms.saturating_add(applied_delay);
                CollectorRunOutcome::Retried
            };
            let updated_job = job.clone();

            let state = payload.portal_state_mut(updated_job.portal);
            state.active_lease = None;
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_error_kind = Some(error_kind);

            push_run_record(
                &mut payload,
                CollectorRunRecord {
                    run_id: generate_opaque_id("run")?,
                    workspace_id: self.paths.workspace_id().to_string(),
                    portal: updated_job.portal,
                    job_id: updated_job.job_id.clone(),
                    outcome,
                    started_at_ms,
                    finished_at_ms: now_ms,
                    items_fetched: 0,
                    items_ingested: 0,
                    http_status,
                    error_kind: Some(error_kind),
                    retry_after_ms: sanitized_retry_after,
                },
                self.limits.max_run_history,
            );

            self.save_locked(&payload, now_ms)?;
            Ok(updated_job)
        })
    }

    /// Lista jobs filtrados opcionalmente por status e portal, ordenados por
    /// `(next_attempt_at_ms, created_at_ms, job_id)`.
    pub fn list_jobs(
        &self,
        status_filter: Option<CollectorJobStatus>,
        portal_filter: Option<CollectorPortal>,
    ) -> Result<Vec<CollectorJob>> {
        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            let mut jobs: Vec<CollectorJob> = payload
                .jobs
                .into_iter()
                .filter(|job| {
                    status_filter.is_none_or(|status| job.status == status)
                        && portal_filter.is_none_or(|portal| job.portal == portal)
                })
                .collect();
            jobs.sort_by(|left, right| {
                left.next_attempt_at_ms
                    .cmp(&right.next_attempt_at_ms)
                    .then_with(|| left.created_at_ms.cmp(&right.created_at_ms))
                    .then_with(|| left.job_id.cmp(&right.job_id))
            });
            Ok(jobs)
        })
    }

    /// Lista registros do histórico sanitizado do mais recente para o mais antigo.
    pub fn list_run_history(
        &self,
        portal_filter: Option<CollectorPortal>,
        limit: usize,
    ) -> Result<Vec<CollectorRunRecord>> {
        with_shared_path_lock(&self.file_path(), || {
            let payload = self.load_locked()?;
            let effective_limit = if limit == 0 {
                self.limits.max_run_history
            } else {
                limit
            };
            Ok(payload
                .run_history
                .into_iter()
                .rev()
                .filter(|record| portal_filter.is_none_or(|portal| record.portal == portal))
                .take(effective_limit)
                .collect())
        })
    }

    /// Remove jobs finalizados (`Completed` ou `FailedPermanent`) concluídos em
    /// ou antes de `older_than_ms`. Nunca remove jobs `Pending` ou `Running`.
    pub fn prune_completed(&self, older_than_ms: i64, now_ms: i64) -> Result<usize> {
        with_shared_path_lock(&self.file_path(), || {
            let mut payload = self.load_locked()?;
            let before = payload.jobs.len();
            payload.jobs.retain(|job| {
                let terminal = matches!(
                    job.status,
                    CollectorJobStatus::Completed | CollectorJobStatus::FailedPermanent
                );
                if !terminal {
                    return true;
                }
                let finished = job.completed_at_ms.unwrap_or(job.updated_at_ms);
                finished > older_than_ms
            });
            let removed = before.saturating_sub(payload.jobs.len());
            if removed > 0 {
                self.save_locked(&payload, now_ms)?;
            }
            Ok(removed)
        })
    }
}
