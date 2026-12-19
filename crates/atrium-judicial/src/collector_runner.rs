//! Orquestrador unificado somente leitura de rodadas de coleta judicial por workspace.
//!
//! Executa sequencialmente as fontes habilitadas (`djen`, `datajud`, `eproc`,
//! `pje_sidecar`, `domicilio_sidecar`) sob orçamento global de tempo e itens,
//! **sem marca d'água global**: cada fonte carrega apenas o contexto/marcador
//! do próprio workspace.
//!
//! Garantias:
//! - Isolamento estrito de falhas por fonte: indisponibilidade, HTTP `429`
//!   (`Retry-After`), `CAPTCHA_REQUIRED`, `TOTP_REQUIRED`, `AUTH_REQUIRED` ou
//!   bloqueio somente leitura em uma fonte jamais interrompem as demais;
//! - Agregação deduplicada de comunicações/hits com `read_only: true` e
//!   `failed_sources` estruturado para persistência na fila durável do
//!   `atrium-storage`;
//! - Redação integral de segredos (`DATAJUD_API_KEY`, `totp_code`,
//!   `X-Sidecar-Token`, `Bearer`, `tenantId`) em `Debug`, erros e relatório.

use std::collections::BTreeSet;
use std::fmt;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::datajud::{
    run_datajud_batch_collection, run_datajud_batch_collection_at, DataJudBatchOptions,
    DataJudFlowErrorKind, DataJudProcess,
};
use crate::dates::DateOnly;
use crate::djen::{
    collect_djen_workspace_terms, DjenCommunication, DjenMarker, DjenWorkspaceCollectionOptions,
    DjenWorkspaceTerm,
};
use crate::domicilio::DomicilioIntimation;
use crate::eproc::{
    diagnose_eproc_portal_read_only, normalize_action_text, EprocDiagnosticOutcome,
    EprocDiagnosticStatus, EprocPortalDiagnosticOptions,
};
use crate::error::{redact_secrets, sanitize_error_message};
use crate::hash::sha256_hex_texto;
use crate::http::{redact_url_for_debug, CookieJar, HttpClient};
use crate::sidecar::{
    check_pjeoffice_read_only_health, collect_domicilio_via_sidecar_read_only,
    fetch_pje_via_sidecar_read_only, redact_domicilio_intimation, DomicilioSidecarCollectOptions,
    LoopbackSidecarClient, PjeOfficeHealthStatus, PjeSidecarFetchRequest, SidecarError,
    SidecarErrorCode,
};

/// Orçamento padrão de tempo por rodada unificada.
pub const DEFAULT_ROUND_MAX_DURATION: Duration = Duration::from_secs(120);
/// Orçamento padrão de itens agregados por rodada unificada.
pub const DEFAULT_ROUND_MAX_ITEMS: usize = 2_000;

/// Identificador estável das fontes suportadas pelo orquestrador read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorSourceKind {
    Djen,
    Datajud,
    Eproc,
    PjeSidecar,
    DomicilioSidecar,
}

impl CollectorSourceKind {
    /// Nome estável em minúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Djen => "djen",
            Self::Datajud => "datajud",
            Self::Eproc => "eproc",
            Self::PjeSidecar => "pje_sidecar",
            Self::DomicilioSidecar => "domicilio_sidecar",
        }
    }
}

impl fmt::Display for CollectorSourceKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado final isolado de cada fonte executada na rodada.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CollectorSourceStatus {
    Ok,
    Partial,
    RateLimited,
    CaptchaRequired,
    AuthRequired,
    TotpRequired,
    ReadOnlyBlocked,
    Unavailable,
    BudgetExhausted,
    Skipped,
}

/// Configuração de fonte DJEN por workspace (marcador próprio, sem global).
#[derive(Debug, Clone)]
pub struct DjenRoundSource {
    pub endpoint: Option<String>,
    pub terms: Vec<DjenWorkspaceTerm>,
    pub marker: Option<DjenMarker>,
    pub options: DjenWorkspaceCollectionOptions,
}

/// Configuração de fonte DataJud por workspace (`api_key` em `Zeroizing`).
pub struct DataJudRoundSource {
    pub api_base: Option<String>,
    pub key_page_url: Option<String>,
    pub allow_loopback_http_for_tests: bool,
    pub numbers: Vec<String>,
    pub api_key: Zeroizing<String>,
    pub options: DataJudBatchOptions,
}

impl fmt::Debug for DataJudRoundSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataJudRoundSource")
            .field(
                "api_base",
                &self.api_base.as_deref().map(redact_url_for_debug),
            )
            .field(
                "key_page_url",
                &self.key_page_url.as_deref().map(redact_url_for_debug),
            )
            .field(
                "allow_loopback_http_for_tests",
                &self.allow_loopback_http_for_tests,
            )
            .field("numbers_count", &self.numbers.len())
            .field("api_key", &"<redacted>")
            .field("options", &self.options)
            .finish()
    }
}

/// Configuração de diagnóstico autenticado/mTLS somente leitura para um portal eproc.
#[derive(Debug)]
pub struct EprocRoundSource {
    pub portal_id: String,
    pub options: EprocPortalDiagnosticOptions,
}

/// Configuração de coleta PJe via sidecar loopback (somente rotas confirmadas).
#[derive(Debug, Clone)]
pub struct PjeSidecarRoundSource {
    pub portal_id: String,
    pub routes: Vec<PjeSidecarFetchRequest>,
    pub check_health_first: bool,
    pub health_path: Option<String>,
}

/// Configuração de coleta Domicílio Eletrônico via sidecar de sessão efêmera.
#[derive(Debug, Clone)]
pub struct DomicilioSidecarRoundSource {
    pub session_path: Option<String>,
    pub api_base_url: String,
    pub allowed_origins: Vec<String>,
    pub allow_loopback_http_for_tests: bool,
    pub uf_oab: String,
    pub numero_oab: String,
    pub data_inicio: String,
    pub data_fim: String,
    pub max_pages: u32,
    pub max_session_ttl_secs: Option<u64>,
}

/// Entrada habilitada no plano de rodada de um workspace.
#[derive(Debug)]
pub enum CollectorSourceConfig {
    Djen(DjenRoundSource),
    Datajud(DataJudRoundSource),
    Eproc(EprocRoundSource),
    PjeSidecar(PjeSidecarRoundSource),
    DomicilioSidecar(DomicilioSidecarRoundSource),
}

impl CollectorSourceConfig {
    /// Identificador da fonte correspondente.
    pub fn kind(&self) -> CollectorSourceKind {
        match self {
            Self::Djen(_) => CollectorSourceKind::Djen,
            Self::Datajud(_) => CollectorSourceKind::Datajud,
            Self::Eproc(_) => CollectorSourceKind::Eproc,
            Self::PjeSidecar(_) => CollectorSourceKind::PjeSidecar,
            Self::DomicilioSidecar(_) => CollectorSourceKind::DomicilioSidecar,
        }
    }

    fn portal_id(&self) -> Option<String> {
        match self {
            Self::Eproc(src) => Some(src.portal_id.clone()),
            Self::PjeSidecar(src) => Some(src.portal_id.clone()),
            _ => None,
        }
    }
}

/// Plano explícito de uma rodada read-only para um único workspace (zero estado global).
///
/// Não implementa `Serialize` nem `Deserialize` para impedir serialização
/// acidental de chaves ou códigos TOTP.
#[derive(Debug)]
pub struct CollectionRoundPlan {
    pub workspace_id: String,
    pub round_id: String,
    pub collected_at: String,
    pub end_date: DateOnly,
    pub now_unix: u64,
    pub max_duration: Duration,
    pub max_total_items: usize,
    pub sources: Vec<CollectorSourceConfig>,
}

impl CollectionRoundPlan {
    /// Cria um plano vazio com orçamentos padrão para o workspace informado.
    pub fn new(
        workspace_id: impl Into<String>,
        round_id: impl Into<String>,
        collected_at: impl Into<String>,
        end_date: DateOnly,
        now_unix: u64,
    ) -> Self {
        Self {
            workspace_id: workspace_id.into(),
            round_id: round_id.into(),
            collected_at: collected_at.into(),
            end_date,
            now_unix,
            max_duration: DEFAULT_ROUND_MAX_DURATION,
            max_total_items: DEFAULT_ROUND_MAX_ITEMS,
            sources: Vec::new(),
        }
    }
}

/// Clientes de transporte explicitamente injetados na rodada (zero rede implícita).
#[derive(Default)]
pub struct CollectionRoundClients<'a> {
    pub djen: Option<&'a dyn HttpClient>,
    pub datajud: Option<&'a dyn HttpClient>,
    pub eproc: Option<(&'a dyn HttpClient, &'a mut CookieJar)>,
    pub pje_sidecar: Option<&'a LoopbackSidecarClient>,
    pub domicilio_sidecar: Option<(&'a LoopbackSidecarClient, &'a dyn HttpClient)>,
}

/// Carga sanitizada de uma rota PJe confirmada obtida via sidecar loopback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AggregatedPjeRoutePayload {
    pub portal_id: String,
    pub route_key: String,
    pub target_url: String,
    pub status_code: u16,
    pub body_len: usize,
    pub body: String,
    pub content_sha256: String,
}

/// Resumo sanitizado da execução de uma fonte na rodada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceRunSummary {
    pub source: CollectorSourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portal_id: Option<String>,
    pub status: CollectorSourceStatus,
    pub items_collected: usize,
    pub duplicates_skipped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_djen_marker: Option<DjenMarker>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eproc_outcome: Option<EprocDiagnosticOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pje_health: Option<PjeOfficeHealthStatus>,
    pub read_only: bool,
}

/// Registro sanitizado de falha por fonte, pronto para fila durável no `atrium-storage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FailedSourceEntry {
    pub source: CollectorSourceKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portal_id: Option<String>,
    pub status: CollectorSourceStatus,
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    pub retryable: bool,
}

/// Relatório consolidado, deduplicado e sanitizado de uma rodada read-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CollectionRoundReport {
    pub workspace_id: String,
    pub round_id: String,
    pub collected_at: String,
    pub read_only: bool,
    pub partial: bool,
    pub budget_exhausted: bool,
    pub truncated_by_item_limit: bool,
    pub total_items_collected: usize,
    pub total_duplicates_skipped: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    pub djen_communications: Vec<DjenCommunication>,
    pub datajud_hits: Vec<DataJudProcess>,
    pub domicilio_intimations: Vec<DomicilioIntimation>,
    pub eproc_outcomes: Vec<EprocDiagnosticOutcome>,
    pub pje_routes: Vec<AggregatedPjeRoutePayload>,
    pub source_results: Vec<SourceRunSummary>,
    pub failed_sources: Vec<FailedSourceEntry>,
}

fn collect_plan_and_client_secrets(
    plan: &CollectionRoundPlan,
    clients: &CollectionRoundClients<'_>,
) -> Vec<Zeroizing<String>> {
    let mut secrets: Vec<Zeroizing<String>> = Vec::new();
    let mut push_secret = |val: &str| {
        let trimmed = val.trim();
        if !trimmed.is_empty() && !secrets.iter().any(|existing| existing.as_str() == trimmed) {
            secrets.push(Zeroizing::new(trimmed.to_string()));
        }
    };
    for source in &plan.sources {
        match source {
            CollectorSourceConfig::Datajud(src) => push_secret(src.api_key.as_str()),
            CollectorSourceConfig::Eproc(src) => {
                if let Some(code) = src.options.totp_code.as_ref() {
                    push_secret(code.as_str());
                }
            }
            _ => {}
        }
    }
    if let Some(client) = clients.pje_sidecar {
        push_secret(client.token_str());
    }
    if let Some((client, _)) = clients.domicilio_sidecar {
        push_secret(client.token_str());
    }
    secrets
}

fn djen_dedup_key(item: &DjenCommunication) -> String {
    let id = item.id.trim();
    if !id.is_empty() {
        return format!("id:{id}");
    }
    let ext = item.external_id.trim();
    if !ext.is_empty() {
        return format!("ext:{ext}");
    }
    let payload = format!(
        "{}|{}|{}|{}",
        item.process_digits, item.available_at, item.communication_type, item.text
    );
    format!("sha256:{}", sha256_hex_texto(&payload))
}

fn datajud_dedup_key(item: &DataJudProcess) -> String {
    let digits = item.process_digits.trim();
    if !digits.is_empty() {
        return format!("cnj:{digits}");
    }
    format!("num:{}", item.number.trim())
}

fn domicilio_dedup_key(item: &DomicilioIntimation) -> String {
    let ext = item.external_id.trim();
    if !ext.is_empty() {
        return format!("ext:{ext}");
    }
    format!("id:{}", item.id.trim())
}

fn message_looks_rate_limited(msg: &str) -> bool {
    let norm = normalize_action_text(msg);
    norm.contains("429")
        || norm.contains("rate limit")
        || norm.contains("rate_limit")
        || norm.contains("too many requests")
        || norm.contains("limitou requisic")
        || norm.contains("limite de requisic")
}

fn map_sidecar_error_status(
    err_code: SidecarErrorCode,
    status_code: Option<u16>,
) -> (CollectorSourceStatus, bool) {
    match err_code {
        SidecarErrorCode::ReadOnlyViolation | SidecarErrorCode::RouteNotConfirmed => {
            (CollectorSourceStatus::ReadOnlyBlocked, false)
        }
        SidecarErrorCode::SessionExpired => (CollectorSourceStatus::AuthRequired, false),
        SidecarErrorCode::HttpError if status_code == Some(429) => {
            (CollectorSourceStatus::RateLimited, true)
        }
        SidecarErrorCode::HttpError if matches!(status_code, Some(401 | 403)) => {
            (CollectorSourceStatus::AuthRequired, false)
        }
        SidecarErrorCode::HttpError if matches!(status_code, Some(500..=599)) => {
            (CollectorSourceStatus::Unavailable, true)
        }
        SidecarErrorCode::NonLoopbackBlocked
        | SidecarErrorCode::OriginBlocked
        | SidecarErrorCode::InsecureSchemeBlocked
        | SidecarErrorCode::InvalidToken
        | SidecarErrorCode::InvalidUrl
        | SidecarErrorCode::RedirectBlocked => (CollectorSourceStatus::Unavailable, false),
        SidecarErrorCode::Timeout | SidecarErrorCode::NetworkError => {
            (CollectorSourceStatus::Unavailable, true)
        }
        _ => (CollectorSourceStatus::Unavailable, false),
    }
}

fn redact_djen_communication(item: &mut DjenCommunication, secrets: &[&str]) {
    let redact_opt = |opt: &mut Option<String>| {
        if let Some(val) = opt.as_mut() {
            *val = redact_secrets(val, secrets);
        }
    };
    item.id = redact_secrets(&item.id, secrets);
    item.external_id = redact_secrets(&item.external_id, secrets);
    item.process = redact_secrets(&item.process, secrets);
    item.process_digits = redact_secrets(&item.process_digits, secrets);
    item.court = redact_secrets(&item.court, secrets);
    item.communication_type = redact_secrets(&item.communication_type, secrets);
    item.document_type = redact_secrets(&item.document_type, secrets);
    item.class_name = redact_secrets(&item.class_name, secrets);
    item.title = redact_secrets(&item.title, secrets);
    item.text = redact_secrets(&item.text, secrets);
    redact_opt(&mut item.raw_html);
    item.description = redact_secrets(&item.description, secrets);
    item.recipient_names = redact_secrets(&item.recipient_names, secrets);
    for rec in &mut item.recipients {
        rec.name = redact_secrets(&rec.name, secrets);
        rec.pole = redact_secrets(&rec.pole, secrets);
    }
    for lawyer in &mut item.publication_lawyers {
        lawyer.name = redact_secrets(&lawyer.name, secrets);
        lawyer.oab = redact_secrets(&lawyer.oab, secrets);
        lawyer.uf = redact_secrets(&lawyer.uf, secrets);
    }
    item.lawyers = redact_secrets(&item.lawyers, secrets);
    item.canceled_reason = redact_secrets(&item.canceled_reason, secrets);
    redact_opt(&mut item.certificate_url);
    redact_opt(&mut item.official_link);
}

fn redact_datajud_process(item: &mut DataJudProcess, secrets: &[&str]) {
    let redact_opt = |opt: &mut Option<String>| {
        if let Some(val) = opt.as_mut() {
            *val = redact_secrets(val, secrets);
        }
    };
    redact_opt(&mut item.action_class);
    redact_opt(&mut item.subject);
    redact_opt(&mut item.last_movement);
    for mov in &mut item.movements {
        mov.name = redact_secrets(&mov.name, secrets);
        if let Some(organ) = mov.organ.as_mut() {
            organ.name = redact_secrets(&organ.name, secrets);
        }
        for comp in &mut mov.complements {
            comp.name = redact_secrets(&comp.name, secrets);
            comp.value = redact_secrets(&comp.value, secrets);
            redact_opt(&mut comp.description);
        }
    }
    for party in &mut item.parties {
        party.name = redact_secrets(&party.name, secrets);
        for lawyer in &mut party.lawyers {
            lawyer.name = redact_secrets(&lawyer.name, secrets);
            redact_opt(&mut lawyer.oab);
            redact_opt(&mut lawyer.uf);
        }
    }
}

fn redact_eproc_outcome(outcome: &mut EprocDiagnosticOutcome, refs: &[&str]) {
    outcome.detail = sanitize_error_message(&outcome.detail, refs);
    outcome.final_url = outcome.final_url.take().map(|u| redact_secrets(&u, refs));
    if let Some(summary) = outcome.panel_summary.as_mut() {
        summary.panel_title = summary
            .panel_title
            .take()
            .map(|t| sanitize_error_message(&t, refs));
        summary.detected_sections = summary
            .detected_sections
            .iter()
            .map(|s| sanitize_error_message(s, refs))
            .collect();
    }
}

fn sanitize_report(report: &mut CollectionRoundReport, secrets: &[Zeroizing<String>]) {
    let refs: Vec<&str> = secrets.iter().map(|s| s.as_str()).collect();
    if refs.is_empty() {
        return;
    }
    // Evita corromper dígitos de CNJ/datas com códigos TOTP puramente numéricos curtos (6..=8 dígitos).
    let long_refs: Vec<&str> = refs
        .iter()
        .copied()
        .filter(|s| s.len() >= 8 && !s.bytes().all(|b| b.is_ascii_digit()))
        .collect();
    for res in &mut report.source_results {
        res.portal_id = res
            .portal_id
            .take()
            .map(|p| sanitize_error_message(&p, &refs));
        res.detail = res.detail.take().map(|d| sanitize_error_message(&d, &refs));
        if let Some(outcome) = res.eproc_outcome.as_mut() {
            redact_eproc_outcome(outcome, &refs);
        }
        if let Some(health) = res.pje_health.as_mut() {
            health.version = health
                .version
                .take()
                .map(|v| sanitize_error_message(&v, &refs));
            health.detail = health
                .detail
                .take()
                .map(|d| sanitize_error_message(&d, &refs));
        }
    }
    for fail in &mut report.failed_sources {
        fail.portal_id = fail
            .portal_id
            .take()
            .map(|p| sanitize_error_message(&p, &refs));
        fail.message = sanitize_error_message(&fail.message, &refs);
        fail.code = sanitize_error_message(&fail.code, &refs);
    }
    for outcome in &mut report.eproc_outcomes {
        redact_eproc_outcome(outcome, &refs);
    }
    for route in &mut report.pje_routes {
        route.target_url = redact_secrets(&route.target_url, &refs);
        let redacted = redact_secrets(&route.body, &refs);
        if redacted != route.body {
            route.body_len = redacted.len();
            route.content_sha256 = sha256_hex_texto(&redacted);
            route.body = redacted;
        }
    }
    if !long_refs.is_empty() {
        for item in &mut report.djen_communications {
            redact_djen_communication(item, &long_refs);
        }
        for hit in &mut report.datajud_hits {
            redact_datajud_process(hit, &long_refs);
        }
        for intimation in &mut report.domicilio_intimations {
            redact_domicilio_intimation(intimation, &long_refs);
        }
    }
}

/// Executa sequencialmente uma rodada unificada somente leitura para um
/// workspace, com isolamento de falhas por fonte, deduplicação agregada e
/// orçamento global de tempo e itens.
pub fn run_read_only_collection_round(
    plan: &CollectionRoundPlan,
    clients: &mut CollectionRoundClients<'_>,
) -> CollectionRoundReport {
    let secrets = collect_plan_and_client_secrets(plan, clients);
    let started_at = Instant::now();
    let deadline = started_at.checked_add(plan.max_duration);
    let max_total_items = plan.max_total_items;

    let mut report = CollectionRoundReport {
        workspace_id: plan.workspace_id.clone(),
        round_id: plan.round_id.clone(),
        collected_at: plan.collected_at.clone(),
        read_only: true,
        partial: false,
        budget_exhausted: false,
        truncated_by_item_limit: false,
        total_items_collected: 0,
        total_duplicates_skipped: 0,
        retry_after_seconds: None,
        djen_communications: Vec::new(),
        datajud_hits: Vec::new(),
        domicilio_intimations: Vec::new(),
        eproc_outcomes: Vec::new(),
        pje_routes: Vec::new(),
        source_results: Vec::new(),
        failed_sources: Vec::new(),
    };

    let mut seen_djen = BTreeSet::new();
    let mut seen_datajud = BTreeSet::new();
    let mut seen_domicilio = BTreeSet::new();
    let mut seen_pje = BTreeSet::new();

    for source in &plan.sources {
        let kind = source.kind();
        let portal_id = source.portal_id();

        let remaining = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    report.budget_exhausted = true;
                    report.partial = true;
                    let msg = "Orçamento global de tempo da rodada esgotado antes da fonte.";
                    report.failed_sources.push(FailedSourceEntry {
                        source: kind,
                        portal_id: portal_id.clone(),
                        status: CollectorSourceStatus::BudgetExhausted,
                        code: "ROUND_BUDGET_EXHAUSTED".to_string(),
                        message: msg.to_string(),
                        status_code: None,
                        retry_after_seconds: None,
                        retryable: true,
                    });
                    report.source_results.push(SourceRunSummary {
                        source: kind,
                        portal_id,
                        status: CollectorSourceStatus::BudgetExhausted,
                        items_collected: 0,
                        duplicates_skipped: 0,
                        retry_after_seconds: None,
                        status_code: None,
                        detail: Some(msg.to_string()),
                        next_djen_marker: match source {
                            CollectorSourceConfig::Djen(src) => src.marker.clone(),
                            _ => None,
                        },
                        eproc_outcome: None,
                        pje_health: None,
                        read_only: true,
                    });
                    continue;
                }
                dl.saturating_duration_since(now)
            }
            None => DEFAULT_ROUND_MAX_DURATION,
        };

        let item_budget_full = report.total_items_collected >= max_total_items;
        let is_diagnostic_only = matches!(source, CollectorSourceConfig::Eproc(_));
        if item_budget_full && !is_diagnostic_only {
            report.truncated_by_item_limit = true;
            report.partial = true;
            report.source_results.push(SourceRunSummary {
                source: kind,
                portal_id,
                status: CollectorSourceStatus::Skipped,
                items_collected: 0,
                duplicates_skipped: 0,
                retry_after_seconds: None,
                status_code: None,
                detail: Some(
                    "Fonte ignorada porque o orçamento global de itens da rodada foi atingido."
                        .to_string(),
                ),
                next_djen_marker: match source {
                    CollectorSourceConfig::Djen(src) => src.marker.clone(),
                    _ => None,
                },
                eproc_outcome: None,
                pje_health: None,
                read_only: true,
            });
            continue;
        }

        match source {
            CollectorSourceConfig::Djen(src) => {
                if src.options.end_date != plan.end_date {
                    let msg = "Data final (end_date) do DJEN diverge de CollectionRoundPlan::end_date; marcador anterior preservado."
                        .to_string();
                    report.failed_sources.push(FailedSourceEntry {
                        source: kind,
                        portal_id: None,
                        status: CollectorSourceStatus::Unavailable,
                        code: "DJEN_END_DATE_MISMATCH".to_string(),
                        message: msg.clone(),
                        status_code: None,
                        retry_after_seconds: None,
                        retryable: false,
                    });
                    report.source_results.push(SourceRunSummary {
                        source: kind,
                        portal_id: None,
                        status: CollectorSourceStatus::Unavailable,
                        items_collected: 0,
                        duplicates_skipped: 0,
                        retry_after_seconds: None,
                        status_code: None,
                        detail: Some(msg),
                        next_djen_marker: src.marker.clone(),
                        eproc_outcome: None,
                        pje_health: None,
                        read_only: true,
                    });
                    continue;
                }
                let Some(client) = clients.djen else {
                    push_missing_client(&mut report, kind, None, "Cliente DJEN não fornecido.");
                    continue;
                };
                let outcome = collect_djen_workspace_terms(
                    client,
                    src.endpoint.as_deref(),
                    &src.terms,
                    src.marker.as_ref(),
                    &src.options,
                );
                let mut added = 0usize;
                let mut dups = outcome.duplicates_skipped;
                let mut truncated_this_source = false;
                for item in outcome.communications {
                    if report.total_items_collected >= max_total_items {
                        truncated_this_source = true;
                        report.truncated_by_item_limit = true;
                        report.partial = true;
                        break;
                    }
                    let key = djen_dedup_key(&item);
                    if seen_djen.insert(key) {
                        report.djen_communications.push(item);
                        report.total_items_collected += 1;
                        added += 1;
                    } else {
                        dups += 1;
                    }
                }
                report.total_duplicates_skipped += dups;

                let has_failures = !outcome.failed_terms.is_empty();
                let all_rate_limited = has_failures
                    && added == 0
                    && outcome
                        .failed_terms
                        .iter()
                        .all(|t| message_looks_rate_limited(&t.message));
                let status = if has_failures {
                    if all_rate_limited {
                        CollectorSourceStatus::RateLimited
                    } else if added > 0 || outcome.selected_term_count > outcome.failed_terms.len()
                    {
                        CollectorSourceStatus::Partial
                    } else {
                        CollectorSourceStatus::Unavailable
                    }
                } else if outcome.partial || truncated_this_source {
                    CollectorSourceStatus::Partial
                } else {
                    CollectorSourceStatus::Ok
                };
                let detail = if has_failures {
                    Some(format!(
                        "{} termo(s) DJEN falharam na rodada; {} comunicação(ões) preservada(s).",
                        outcome.failed_terms.len(),
                        added
                    ))
                } else if truncated_this_source {
                    Some(
                        "Coleta DJEN truncada pelo orçamento global de itens; marcador anterior preservado para evitar perda de publicações."
                            .to_string(),
                    )
                } else {
                    None
                };
                if has_failures {
                    let first_msg = outcome
                        .failed_terms
                        .first()
                        .map(|t| t.message.clone())
                        .unwrap_or_else(|| "Falha parcial na coleta DJEN.".to_string());
                    let code = if status == CollectorSourceStatus::RateLimited {
                        "DJEN_RATE_LIMITED"
                    } else {
                        "DJEN_PARTIAL_FAILURE"
                    };
                    report.failed_sources.push(FailedSourceEntry {
                        source: kind,
                        portal_id: None,
                        status,
                        code: code.to_string(),
                        message: first_msg,
                        status_code: (status == CollectorSourceStatus::RateLimited).then_some(429),
                        retry_after_seconds: None,
                        retryable: true,
                    });
                }
                let next_marker = if truncated_this_source {
                    src.marker.clone()
                } else {
                    Some(outcome.next_marker)
                };
                report.source_results.push(SourceRunSummary {
                    source: kind,
                    portal_id: None,
                    status,
                    items_collected: added,
                    duplicates_skipped: dups,
                    retry_after_seconds: None,
                    status_code: (status == CollectorSourceStatus::RateLimited).then_some(429),
                    detail,
                    next_djen_marker: next_marker,
                    eproc_outcome: None,
                    pje_health: None,
                    read_only: true,
                });
            }
            CollectorSourceConfig::Datajud(src) => {
                let Some(client) = clients.datajud else {
                    push_missing_client(&mut report, kind, None, "Cliente DataJud não fornecido.");
                    continue;
                };
                let mut opts = src.options.clone();
                opts.max_run_duration = opts.max_run_duration.min(remaining);
                let outcome = match src.api_base.as_deref() {
                    Some(base) => run_datajud_batch_collection_at(
                        client,
                        base,
                        src.key_page_url.as_deref(),
                        src.allow_loopback_http_for_tests,
                        &src.numbers,
                        src.api_key.as_str(),
                        &opts,
                    ),
                    None => run_datajud_batch_collection(
                        client,
                        &src.numbers,
                        src.api_key.as_str(),
                        &opts,
                    ),
                };
                if outcome.budget_exhausted {
                    report.budget_exhausted = true;
                }
                let mut added = 0usize;
                let mut dups = 0usize;
                let mut truncated_this_source = false;
                for hit in outcome.hits {
                    if report.total_items_collected >= max_total_items {
                        truncated_this_source = true;
                        report.truncated_by_item_limit = true;
                        report.partial = true;
                        break;
                    }
                    let key = datajud_dedup_key(&hit);
                    if seen_datajud.insert(key) {
                        report.datajud_hits.push(hit);
                        report.total_items_collected += 1;
                        added += 1;
                    } else {
                        dups += 1;
                    }
                }
                report.total_duplicates_skipped += dups;

                let max_retry_after = outcome
                    .failed_batches
                    .iter()
                    .filter_map(|b| b.error.retry_after_seconds)
                    .max();
                let first_error = outcome.failed_batches.first().map(|b| &b.error);
                let has_failures = !outcome.failed_batches.is_empty();
                let status = if has_failures {
                    if outcome.batches_succeeded > 0 {
                        CollectorSourceStatus::Partial
                    } else if outcome
                        .failed_batches
                        .iter()
                        .any(|b| b.error.kind == DataJudFlowErrorKind::RateLimited)
                    {
                        CollectorSourceStatus::RateLimited
                    } else if outcome.failed_batches.iter().any(|b| {
                        matches!(
                            b.error.kind,
                            DataJudFlowErrorKind::NotAuthenticated
                                | DataJudFlowErrorKind::Forbidden
                        )
                    }) {
                        CollectorSourceStatus::AuthRequired
                    } else if outcome.budget_exhausted {
                        CollectorSourceStatus::BudgetExhausted
                    } else {
                        CollectorSourceStatus::Unavailable
                    }
                } else if outcome.partial || truncated_this_source {
                    CollectorSourceStatus::Partial
                } else if outcome.budget_exhausted {
                    CollectorSourceStatus::BudgetExhausted
                } else {
                    CollectorSourceStatus::Ok
                };
                let status_code = first_error.and_then(|e| e.status_code);
                let detail = first_error.map(|e| e.message.clone()).or_else(|| {
                    truncated_this_source.then(|| {
                        "Hits DataJud truncados pelo orçamento global de itens.".to_string()
                    })
                });
                if has_failures {
                    let (code, retryable) = match status {
                        CollectorSourceStatus::RateLimited => ("DATAJUD_RATE_LIMITED", true),
                        CollectorSourceStatus::AuthRequired => ("DATAJUD_AUTH_REQUIRED", false),
                        CollectorSourceStatus::BudgetExhausted => {
                            ("DATAJUD_BUDGET_EXHAUSTED", true)
                        }
                        CollectorSourceStatus::Partial => ("DATAJUD_PARTIAL_FAILURE", true),
                        _ => ("DATAJUD_UNAVAILABLE", true),
                    };
                    report.failed_sources.push(FailedSourceEntry {
                        source: kind,
                        portal_id: None,
                        status,
                        code: code.to_string(),
                        message: detail
                            .clone()
                            .unwrap_or_else(|| "Falha ao consultar lotes DataJud.".to_string()),
                        status_code,
                        retry_after_seconds: max_retry_after,
                        retryable,
                    });
                }
                report.source_results.push(SourceRunSummary {
                    source: kind,
                    portal_id: None,
                    status,
                    items_collected: added,
                    duplicates_skipped: dups,
                    retry_after_seconds: max_retry_after,
                    status_code,
                    detail,
                    next_djen_marker: None,
                    eproc_outcome: None,
                    pje_health: None,
                    read_only: true,
                });
            }
            CollectorSourceConfig::Eproc(src) => {
                let Some((client, cookie_jar)) = clients.eproc.as_mut() else {
                    push_missing_client(
                        &mut report,
                        kind,
                        Some(src.portal_id.clone()),
                        "Cliente eproc ou CookieJar não fornecido.",
                    );
                    continue;
                };
                match diagnose_eproc_portal_read_only(
                    &src.portal_id,
                    *client,
                    cookie_jar,
                    &src.options,
                ) {
                    Ok(outcome) => {
                        let (status, failure_meta) = match outcome.status {
                            EprocDiagnosticStatus::SessionValid => {
                                (CollectorSourceStatus::Ok, None)
                            }
                            EprocDiagnosticStatus::CaptchaRequired => (
                                CollectorSourceStatus::CaptchaRequired,
                                Some(("EPROC_CAPTCHA_REQUIRED", false)),
                            ),
                            EprocDiagnosticStatus::TotpRequired => (
                                CollectorSourceStatus::TotpRequired,
                                Some(("EPROC_TOTP_REQUIRED", false)),
                            ),
                            EprocDiagnosticStatus::AuthRequired => (
                                CollectorSourceStatus::AuthRequired,
                                Some(("EPROC_AUTH_REQUIRED", false)),
                            ),
                            EprocDiagnosticStatus::RateLimited => (
                                CollectorSourceStatus::RateLimited,
                                Some(("EPROC_RATE_LIMITED", true)),
                            ),
                            EprocDiagnosticStatus::PortalUnavailable => (
                                CollectorSourceStatus::Unavailable,
                                Some(("EPROC_PORTAL_UNAVAILABLE", true)),
                            ),
                        };
                        if let Some((code, retryable)) = failure_meta {
                            report.failed_sources.push(FailedSourceEntry {
                                source: kind,
                                portal_id: Some(outcome.portal_id.clone()),
                                status,
                                code: code.to_string(),
                                message: outcome.detail.clone(),
                                status_code: outcome.status_code,
                                retry_after_seconds: outcome.retry_after_seconds,
                                retryable,
                            });
                        }
                        let retry_after = outcome.retry_after_seconds;
                        let status_code = outcome.status_code;
                        let detail = Some(outcome.detail.clone());
                        let out_portal = outcome.portal_id.clone();
                        report.eproc_outcomes.push(outcome.clone());
                        report.source_results.push(SourceRunSummary {
                            source: kind,
                            portal_id: Some(out_portal),
                            status,
                            items_collected: 0,
                            duplicates_skipped: 0,
                            retry_after_seconds: retry_after,
                            status_code,
                            detail,
                            next_djen_marker: None,
                            eproc_outcome: Some(outcome),
                            pje_health: None,
                            read_only: true,
                        });
                    }
                    Err(violation) => {
                        let msg = violation.reason;
                        report.failed_sources.push(FailedSourceEntry {
                            source: kind,
                            portal_id: Some(src.portal_id.clone()),
                            status: CollectorSourceStatus::ReadOnlyBlocked,
                            code: "EPROC_READ_ONLY_BLOCKED".to_string(),
                            message: msg.clone(),
                            status_code: None,
                            retry_after_seconds: None,
                            retryable: false,
                        });
                        report.source_results.push(SourceRunSummary {
                            source: kind,
                            portal_id: Some(src.portal_id.clone()),
                            status: CollectorSourceStatus::ReadOnlyBlocked,
                            items_collected: 0,
                            duplicates_skipped: 0,
                            retry_after_seconds: None,
                            status_code: None,
                            detail: Some(msg),
                            next_djen_marker: None,
                            eproc_outcome: None,
                            pje_health: None,
                            read_only: true,
                        });
                    }
                }
            }
            CollectorSourceConfig::PjeSidecar(src) => {
                let Some(sidecar_client) = clients.pje_sidecar else {
                    push_missing_client(
                        &mut report,
                        kind,
                        Some(src.portal_id.clone()),
                        "Cliente sidecar PJeOffice não fornecido.",
                    );
                    continue;
                };
                let mut health_opt = None;
                if src.check_health_first {
                    match check_pjeoffice_read_only_health(
                        sidecar_client,
                        src.health_path.as_deref(),
                    ) {
                        Ok(health) if health.available => {
                            health_opt = Some(health);
                        }
                        Ok(health) => {
                            let detail = health.detail.clone().unwrap_or_else(|| {
                                "Sidecar PJeOffice informou indisponibilidade.".to_string()
                            });
                            report.failed_sources.push(FailedSourceEntry {
                                source: kind,
                                portal_id: Some(src.portal_id.clone()),
                                status: CollectorSourceStatus::Unavailable,
                                code: "PJEOFFICE_UNAVAILABLE".to_string(),
                                message: detail.clone(),
                                status_code: Some(health.status_code),
                                retry_after_seconds: None,
                                retryable: true,
                            });
                            report.source_results.push(SourceRunSummary {
                                source: kind,
                                portal_id: Some(src.portal_id.clone()),
                                status: CollectorSourceStatus::Unavailable,
                                items_collected: 0,
                                duplicates_skipped: 0,
                                retry_after_seconds: None,
                                status_code: Some(health.status_code),
                                detail: Some(detail),
                                next_djen_marker: None,
                                eproc_outcome: None,
                                pje_health: Some(health),
                                read_only: true,
                            });
                            continue;
                        }
                        Err(err) => {
                            let (status, retryable) =
                                map_sidecar_error_status(err.code, err.status_code);
                            report.failed_sources.push(FailedSourceEntry {
                                source: kind,
                                portal_id: Some(src.portal_id.clone()),
                                status,
                                code: format!("PJEOFFICE_{}", err.code.as_str()),
                                message: err.message.clone(),
                                status_code: err.status_code,
                                retry_after_seconds: err.retry_after_seconds,
                                retryable,
                            });
                            report.source_results.push(SourceRunSummary {
                                source: kind,
                                portal_id: Some(src.portal_id.clone()),
                                status,
                                items_collected: 0,
                                duplicates_skipped: 0,
                                retry_after_seconds: err.retry_after_seconds,
                                status_code: err.status_code,
                                detail: Some(err.message),
                                next_djen_marker: None,
                                eproc_outcome: None,
                                pje_health: None,
                                read_only: true,
                            });
                            continue;
                        }
                    }
                }

                let mut added = 0usize;
                let mut dups = 0usize;
                let mut hit_time_budget = false;
                let mut hit_item_limit = false;
                let mut route_errors: Vec<(String, SidecarError)> = Vec::new();
                for route_req in &src.routes {
                    if let Some(dl) = deadline {
                        if Instant::now() >= dl {
                            hit_time_budget = true;
                            report.budget_exhausted = true;
                            report.partial = true;
                            break;
                        }
                    }
                    if report.total_items_collected >= max_total_items {
                        hit_item_limit = true;
                        report.truncated_by_item_limit = true;
                        report.partial = true;
                        break;
                    }
                    if !route_req
                        .portal_id
                        .trim()
                        .eq_ignore_ascii_case(src.portal_id.trim())
                    {
                        route_errors.push((
                            route_req.portal_id.clone(),
                            SidecarError {
                                code: SidecarErrorCode::ReadOnlyViolation,
                                message: "Rota PJe com portal_id divergente da fonte configurada foi bloqueada."
                                    .to_string(),
                                status_code: None,
                                retry_after_seconds: None,
                                blocked_target: Some(route_req.portal_id.clone()),
                                matched: Vec::new(),
                            },
                        ));
                        continue;
                    }
                    match fetch_pje_via_sidecar_read_only(sidecar_client, route_req) {
                        Ok(resp) => {
                            let content_sha256 = sha256_hex_texto(&resp.body);
                            let key = (
                                resp.portal_id.clone(),
                                resp.route_key.clone(),
                                content_sha256.clone(),
                            );
                            if seen_pje.insert(key) {
                                let body_len = resp.body.len();
                                report.pje_routes.push(AggregatedPjeRoutePayload {
                                    portal_id: resp.portal_id,
                                    route_key: resp.route_key,
                                    target_url: resp.target_url,
                                    status_code: resp.status_code,
                                    body_len,
                                    body: resp.body,
                                    content_sha256,
                                });
                                report.total_items_collected += 1;
                                added += 1;
                            } else {
                                dups += 1;
                            }
                        }
                        Err(err) => {
                            route_errors.push((route_req.portal_id.clone(), err));
                        }
                    }
                }
                report.total_duplicates_skipped += dups;
                let max_retry = route_errors
                    .iter()
                    .filter_map(|(_, e)| e.retry_after_seconds)
                    .max();
                if hit_time_budget {
                    report.failed_sources.push(FailedSourceEntry {
                        source: kind,
                        portal_id: Some(src.portal_id.clone()),
                        status: CollectorSourceStatus::BudgetExhausted,
                        code: "ROUND_BUDGET_EXHAUSTED".to_string(),
                        message:
                            "Orçamento global de tempo da rodada esgotado durante a coleta PJe."
                                .to_string(),
                        status_code: None,
                        retry_after_seconds: None,
                        retryable: true,
                    });
                }
                let (status, status_code, detail) = if !route_errors.is_empty() {
                    let (_, first) = &route_errors[0];
                    let (first_status, _) = map_sidecar_error_status(first.code, first.status_code);
                    for (route_portal, err) in &route_errors {
                        let (err_status, retryable) =
                            map_sidecar_error_status(err.code, err.status_code);
                        report.failed_sources.push(FailedSourceEntry {
                            source: kind,
                            portal_id: Some(route_portal.clone()),
                            status: err_status,
                            code: format!("PJE_SIDECAR_{}", err.code.as_str()),
                            message: err.message.clone(),
                            status_code: err.status_code,
                            retry_after_seconds: err.retry_after_seconds,
                            retryable,
                        });
                    }
                    let final_status = if added > 0 {
                        CollectorSourceStatus::Partial
                    } else {
                        first_status
                    };
                    (final_status, first.status_code, Some(first.message.clone()))
                } else if hit_time_budget {
                    if added > 0 {
                        (
                            CollectorSourceStatus::Partial,
                            Some(200),
                            Some(
                                "Coleta PJe interrompida pelo orçamento global de tempo."
                                    .to_string(),
                            ),
                        )
                    } else {
                        (
                            CollectorSourceStatus::BudgetExhausted,
                            None,
                            Some(
                                "Orçamento global de tempo esgotado antes de coletar rotas PJe."
                                    .to_string(),
                            ),
                        )
                    }
                } else if hit_item_limit {
                    (
                        CollectorSourceStatus::Partial,
                        Some(200),
                        Some("Rotas PJe truncadas pelo orçamento global de itens.".to_string()),
                    )
                } else {
                    (CollectorSourceStatus::Ok, Some(200), None)
                };
                report.source_results.push(SourceRunSummary {
                    source: kind,
                    portal_id: Some(src.portal_id.clone()),
                    status,
                    items_collected: added,
                    duplicates_skipped: dups,
                    retry_after_seconds: max_retry,
                    status_code,
                    detail,
                    next_djen_marker: None,
                    eproc_outcome: None,
                    pje_health: health_opt,
                    read_only: true,
                });
            }
            CollectorSourceConfig::DomicilioSidecar(src) => {
                let Some((sidecar_client, api_client)) = clients.domicilio_sidecar else {
                    push_missing_client(
                        &mut report,
                        kind,
                        None,
                        "Cliente sidecar ou transporte HTTP do Domicílio não fornecido.",
                    );
                    continue;
                };
                let opts = DomicilioSidecarCollectOptions {
                    session_path: src.session_path.as_deref(),
                    api_base_url: &src.api_base_url,
                    allowed_origins: &src.allowed_origins,
                    allow_loopback_http_for_tests: src.allow_loopback_http_for_tests,
                    uf_oab: &src.uf_oab,
                    numero_oab: &src.numero_oab,
                    data_inicio: &src.data_inicio,
                    data_fim: &src.data_fim,
                    max_pages: src.max_pages,
                    collected_at: &plan.collected_at,
                    now_unix: plan.now_unix,
                    max_session_ttl_secs: src.max_session_ttl_secs,
                };
                match collect_domicilio_via_sidecar_read_only(sidecar_client, api_client, &opts) {
                    Ok(collection) => {
                        let mut added = 0usize;
                        let mut dups = 0usize;
                        let mut truncated_this_source = false;
                        for intimation in collection.normalized.intimations {
                            if report.total_items_collected >= max_total_items {
                                truncated_this_source = true;
                                report.truncated_by_item_limit = true;
                                report.partial = true;
                                break;
                            }
                            let key = domicilio_dedup_key(&intimation);
                            if seen_domicilio.insert(key) {
                                report.domicilio_intimations.push(intimation);
                                report.total_items_collected += 1;
                                added += 1;
                            } else {
                                dups += 1;
                            }
                        }
                        report.total_duplicates_skipped += dups;
                        if let Some(pe) = collection.partial_error {
                            let status = if added > 0 {
                                CollectorSourceStatus::Partial
                            } else if pe.status_code == 429 {
                                CollectorSourceStatus::RateLimited
                            } else {
                                CollectorSourceStatus::Unavailable
                            };
                            report.failed_sources.push(FailedSourceEntry {
                                source: kind,
                                portal_id: None,
                                status,
                                code: pe.code,
                                message: pe.message.clone(),
                                status_code: Some(pe.status_code),
                                retry_after_seconds: pe.retry_after_seconds,
                                retryable: matches!(pe.status_code, 429 | 500..=599),
                            });
                            report.source_results.push(SourceRunSummary {
                                source: kind,
                                portal_id: None,
                                status,
                                items_collected: added,
                                duplicates_skipped: dups,
                                retry_after_seconds: pe.retry_after_seconds,
                                status_code: Some(pe.status_code),
                                detail: Some(pe.message),
                                next_djen_marker: None,
                                eproc_outcome: None,
                                pje_health: None,
                                read_only: true,
                            });
                        } else {
                            let status = if collection.truncated || truncated_this_source {
                                CollectorSourceStatus::Partial
                            } else {
                                CollectorSourceStatus::Ok
                            };
                            let detail = truncated_this_source.then(|| {
                                "Intimações do Domicílio truncadas pelo orçamento global de itens."
                                    .to_string()
                            });
                            report.source_results.push(SourceRunSummary {
                                source: kind,
                                portal_id: None,
                                status,
                                items_collected: added,
                                duplicates_skipped: dups,
                                retry_after_seconds: None,
                                status_code: Some(200),
                                detail,
                                next_djen_marker: None,
                                eproc_outcome: None,
                                pje_health: None,
                                read_only: true,
                            });
                        }
                    }
                    Err(err) => {
                        let (status, retryable) =
                            map_sidecar_error_status(err.code, err.status_code);
                        report.failed_sources.push(FailedSourceEntry {
                            source: kind,
                            portal_id: None,
                            status,
                            code: format!("DOMICILIO_SIDECAR_{}", err.code.as_str()),
                            message: err.message.clone(),
                            status_code: err.status_code,
                            retry_after_seconds: err.retry_after_seconds,
                            retryable,
                        });
                        report.source_results.push(SourceRunSummary {
                            source: kind,
                            portal_id: None,
                            status,
                            items_collected: 0,
                            duplicates_skipped: 0,
                            retry_after_seconds: err.retry_after_seconds,
                            status_code: err.status_code,
                            detail: Some(err.message),
                            next_djen_marker: None,
                            eproc_outcome: None,
                            pje_health: None,
                            read_only: true,
                        });
                    }
                }
            }
        }
    }

    report.retry_after_seconds = report
        .failed_sources
        .iter()
        .filter_map(|f| f.retry_after_seconds)
        .max();
    report.partial = report.partial
        || report.budget_exhausted
        || report.truncated_by_item_limit
        || !report.failed_sources.is_empty()
        || report
            .source_results
            .iter()
            .any(|s| s.status == CollectorSourceStatus::Partial);

    sanitize_report(&mut report, &secrets);
    report
}

fn push_missing_client(
    report: &mut CollectionRoundReport,
    source: CollectorSourceKind,
    portal_id: Option<String>,
    message: &str,
) {
    report.failed_sources.push(FailedSourceEntry {
        source,
        portal_id: portal_id.clone(),
        status: CollectorSourceStatus::Unavailable,
        code: "CLIENT_NOT_CONFIGURED".to_string(),
        message: message.to_string(),
        status_code: None,
        retry_after_seconds: None,
        retryable: false,
    });
    report.source_results.push(SourceRunSummary {
        source,
        portal_id,
        status: CollectorSourceStatus::Unavailable,
        items_collected: 0,
        duplicates_skipped: 0,
        retry_after_seconds: None,
        status_code: None,
        detail: Some(message.to_string()),
        next_djen_marker: None,
        eproc_outcome: None,
        pje_health: None,
        read_only: true,
    });
}
