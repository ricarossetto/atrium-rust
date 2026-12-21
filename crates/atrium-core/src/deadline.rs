//! Regras de prazo: fonte oficial ou confirmação humana — nunca inferência.
//!
//! Port de `specs/human-deadline-policy.md` e do núcleo de
//! `lib/publications/source-deadline-consolidation.mjs`:
//!
//! - o prazo vigente nasce **somente** de (a) data declarada pela fonte
//!   oficial aplicada por autoridade (eproc/PJe no modo `auto`), ou
//!   (b) confirmação humana explícita;
//! - no modo `manual`, a data da fonte é apenas referência até a pessoa
//!   confirmar;
//! - a data do Domicílio Eletrônico é referência declarada e nunca vira
//!   prazo operativo sozinha;
//! - `dataFinalCiencia`/referência de ciência **nunca** é prazo;
//! - **nenhuma** data é inferida por regex, heurística, classificação ou
//!   texto de publicação. [`infer_deadline_from_text`] existe apenas para
//!   deixar essa proibição explícita e testável: sempre devolve `None`.
//!
//! O módulo é puro: não lê relógio, disco ou rede e não cria tarefas nem
//! ciência judicial.

use crate::entities::{Publicacao, Tarefa};
use serde_json::Value;

/// Modo de prazo do escritório (`settings.deadlineMode` do Senda).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineMode {
    /// Aplica automaticamente a data declarada pela fonte oficial.
    Auto,
    /// Exige confirmação humana antes de a data da fonte valer.
    Manual,
}

impl DeadlineMode {
    /// Lê o modo das configurações do estado (padrão `auto`, como no Senda).
    pub fn from_settings(settings: &Value) -> Self {
        match settings.get("deadlineMode").and_then(Value::as_str) {
            Some("manual") => DeadlineMode::Manual,
            _ => DeadlineMode::Auto,
        }
    }

    /// Nome JSON do modo.
    pub fn as_str(&self) -> &'static str {
        match self {
            DeadlineMode::Auto => "auto",
            DeadlineMode::Manual => "manual",
        }
    }
}

impl std::fmt::Display for DeadlineMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fontes cuja data declarada é aplicada por autoridade no modo `auto`.
pub const AUTO_APPLIED_DEADLINE_SOURCES: [&str; 2] = ["eproc", "pje"];

/// Fontes que declaram data de prazo de referência (inclui Domicílio).
pub const SOURCE_DECLARED_DEADLINE_SOURCES: [&str; 3] = ["eproc", "pje", "domicilio"];

fn normalized_source_name(value: &str) -> Option<&'static str> {
    let lower = value.trim().to_ascii_lowercase();
    SOURCE_DECLARED_DEADLINE_SOURCES
        .iter()
        .copied()
        .find(|source| *source == lower)
}

/// Declaração de prazo feita pela fonte oficial
/// (`sourceReportedDeadlineAt`/`sourceReportedDeadlineSource`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDeadlineDeclaration {
    /// Data declarada pela fonte (`AAAA-MM-DD` ou ISO).
    pub date: String,
    /// Fonte que declarou (`eproc`, `pje`, `domicilio`).
    pub source: String,
}

impl SourceDeadlineDeclaration {
    /// Verdadeiro quando a fonte aplica prazo por autoridade no modo auto.
    pub fn auto_applies(&self) -> bool {
        AUTO_APPLIED_DEADLINE_SOURCES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(self.source.trim()))
    }

    /// Verdadeiro para fontes de referência declarada (nunca operativas
    /// sozinhas fora de eproc/PJe em modo auto, ex.: Domicílio).
    pub fn is_declared(&self) -> bool {
        SOURCE_DECLARED_DEADLINE_SOURCES
            .iter()
            .any(|s| s.eq_ignore_ascii_case(self.source.trim()))
    }
}

/// Confirmação humana explícita de prazo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanConfirmation {
    /// Data informada pela pessoa.
    pub date: String,
    /// Quem confirmou.
    pub by: String,
    /// Quando confirmou (ISO).
    pub at: String,
}

/// Referência de ciência declarada pela fonte (`dataFinalCiencia`).
///
/// Tipo distinto de propósito: a API de prazo operativo não aceita este
/// valor, impedindo por construção que ciência vire prazo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeDate {
    /// Data final de ciência declarada pela fonte.
    pub date: String,
}

/// Origem do prazo operativo resolvido.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadlineOrigin {
    /// Data declarada pela fonte oficial aplicada no modo `auto`.
    SourceAuto,
    /// Data confirmada por pessoa (prevalece sobre a fonte).
    Human,
}

impl DeadlineOrigin {
    /// Nome genérico persistido do campo `deadlineSource`.
    ///
    /// Para `SourceAuto`, a camada chamadora deve preferir
    /// [`ResolvedDeadline::declared_source`] (ex.: `"eproc"`/`"pje"`) quando
    /// presente; `"fonte-oficial"` é o rótulo de origem usado quando não há
    /// nome da fonte.
    pub fn as_str(&self) -> &'static str {
        match self {
            DeadlineOrigin::SourceAuto => "fonte-oficial",
            DeadlineOrigin::Human => "manual",
        }
    }
}

/// Resultado da resolução do prazo vigente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedDeadline {
    /// Data operativa.
    pub date: String,
    /// Origem da data.
    pub origin: DeadlineOrigin,
    /// Data declarada pela fonte preservada como referência, quando houver
    /// e divergir da operativa (divergência visível, nunca sobrescrita).
    pub source_reference: Option<String>,
    /// Nome da fonte oficial que aplicou a data, quando `SourceAuto`.
    pub declared_source: Option<String>,
}

fn is_valid_deadline_date(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if crate::calendar::is_valid_date_only(trimmed) {
        return true;
    }
    if trimmed.len() >= 11 && trimmed.as_bytes().get(10) == Some(&b'T') {
        if let Some(head) = trimmed.get(..10) {
            return crate::calendar::is_valid_date_only(head)
                && crate::calendar::parse_iso_timestamp_ms(trimmed).is_some();
        }
    }
    false
}

/// Resolve o prazo operativo a partir de declaração da fonte e/ou
/// confirmação humana. Sem fonte aplicável e sem confirmação, o prazo
/// permanece **ausente** — a ausência continua ausência.
pub fn resolve_effective_deadline(
    mode: DeadlineMode,
    declared: Option<&SourceDeadlineDeclaration>,
    human: Option<&HumanConfirmation>,
    declared_source_name: Option<&str>,
) -> Option<ResolvedDeadline> {
    if let Some(h) = human {
        if is_valid_deadline_date(&h.date) {
            let trimmed = h.date.trim();
            let reference = declared
                .filter(|d| is_valid_deadline_date(&d.date) && d.date.trim() != trimmed)
                .map(|d| d.date.trim().to_string());
            return Some(ResolvedDeadline {
                date: trimmed.to_string(),
                origin: DeadlineOrigin::Human,
                source_reference: reference,
                declared_source: None,
            });
        }
    }
    let declaration = declared?;
    let date = declaration.date.trim();
    if !is_valid_deadline_date(date) {
        return None;
    }
    let source = normalized_source_name(declared_source_name.unwrap_or(&declaration.source))
        .map(str::to_string)
        .or_else(|| normalized_source_name(&declaration.source).map(str::to_string))
        .unwrap_or_else(|| declaration.source.trim().to_ascii_lowercase());
    let declaration = SourceDeadlineDeclaration {
        date: date.to_string(),
        source: source.clone(),
    };
    if mode == DeadlineMode::Auto && declaration.auto_applies() {
        return Some(ResolvedDeadline {
            date: declaration.date,
            origin: DeadlineOrigin::SourceAuto,
            source_reference: None,
            declared_source: Some(source),
        });
    }
    // Modo manual, fonte de referência (Domicílio) ou fonte sem autoridade
    // de aplicação: a data não vira prazo operativo sozinha.
    None
}

/// A data declarada pela fonte deve ser exibida como referência de
/// conferência (modo manual ou fonte de referência), sem valer como prazo.
pub fn source_deadline_reference(declared: Option<&SourceDeadlineDeclaration>) -> Option<String> {
    declared
        .filter(|d| is_valid_deadline_date(&d.date) && d.is_declared())
        .map(|d| d.date.trim().to_string())
}

/// Política ativa de prazo do escritório a partir do estado/configurações
/// (padrão `auto`, como no Senda).
pub fn active_deadline_policy(settings: &Value) -> DeadlineMode {
    DeadlineMode::from_settings(settings)
}

/// Referência de ciência nunca é prazo operativo.
///
/// Esta função existe para tornar a proibição explícita e testável no
/// código: qualquer tentativa de derivar prazo da ciência devolve `None`.
pub fn deadline_from_notice_date(_notice: &NoticeDate) -> Option<String> {
    None
}

/// Inferência de prazo a partir de texto de publicação: **proibida**.
///
/// Regex/heurística/classificação sobre o texto nunca produzem prazo no
/// ATRIUM. A data só pode vir de declaração da fonte oficial ou de
/// confirmação humana (ver [`resolve_effective_deadline`]).
pub fn infer_deadline_from_text(_text: &str) -> Option<String> {
    None
}

/// O prazo vigente é o declarado pela fonte (e não edição humana)?
///
/// Só esse pode ser atualizado/absorvido pela automação; valor digitado
/// por pessoa nunca é absorvido (consolidação de prazos da fonte).
pub fn has_source_owned_deadline(
    current_deadline: Option<&str>,
    source_declared: Option<&str>,
) -> bool {
    match current_deadline.map(str::trim).filter(|s| !s.is_empty()) {
        None => true,
        Some(current) => source_declared
            .map(str::trim)
            .is_some_and(|declared| declared == current),
    }
}

/// Versão explícita da checagem acima, sem ambiguidade de comparação.
pub fn is_source_owned_deadline(current: &str, declared: &str) -> bool {
    !declared.trim().is_empty() && current.trim() == declared.trim()
}

/// Declaração de prazo preserved nos campos de uma publicação.
///
/// Lê somente `sourceReportedDeadlineAt`/`sourceReportedDeadlineSource`
/// (com a origem da publicação como metadado de apoio). **Nunca** lê texto,
/// título, descrição ou `dataFinalCiencia`.
pub fn publication_deadline_declaration(
    publication: &Publicacao,
) -> Option<SourceDeadlineDeclaration> {
    let date = publication
        .source_reported_deadline_at
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_deadline_date(s))?;
    let explicit = publication
        .source_reported_deadline_source
        .as_deref()
        .and_then(normalized_source_name);
    let source = explicit
        .or_else(|| normalized_source_name(&publication.pub_type))
        .or_else(|| normalized_source_name(&publication.source))
        .or_else(|| {
            let key = publication.external_id.trim().to_ascii_lowercase();
            let key = key.strip_prefix("intimation:").unwrap_or(key.as_str());
            if key.starts_with("eproc:") {
                Some("eproc")
            } else if key.starts_with("pje:") {
                Some("pje")
            } else if key.starts_with("domicilio:") {
                Some("domicilio")
            } else {
                None
            }
        })?;
    Some(SourceDeadlineDeclaration {
        date: date.to_string(),
        source: source.to_string(),
    })
}

/// Declaração de prazo preservada nos campos de uma tarefa.
pub fn task_deadline_declaration(task: &Tarefa) -> Option<SourceDeadlineDeclaration> {
    let date = task
        .source_reported_deadline_at
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_deadline_date(s))?;
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(v) = task
        .extra
        .get("sourceReportedDeadlineSource")
        .and_then(Value::as_str)
    {
        candidates.push(v);
    }
    if let Some(v) = task.extra.get("source").and_then(Value::as_str) {
        candidates.push(v);
    }
    if let Some(v) = task.deadline_source.as_deref() {
        candidates.push(v);
    }
    let source = candidates.into_iter().find_map(normalized_source_name)?;
    Some(SourceDeadlineDeclaration {
        date: date.to_string(),
        source: source.to_string(),
    })
}

fn existing_publication_human(
    publication: &Publicacao,
    declared: Option<&SourceDeadlineDeclaration>,
) -> Option<HumanConfirmation> {
    let current = publication.deadline.as_deref()?.trim();
    if !is_valid_deadline_date(current) {
        return None;
    }
    let source_is_auto = publication
        .deadline_source
        .as_deref()
        .and_then(normalized_source_name)
        .is_some_and(|s| AUTO_APPLIED_DEADLINE_SOURCES.contains(&s));
    let owned_by_source = declared.map(|d| d.date.trim() == current).unwrap_or(false);
    if source_is_auto && owned_by_source {
        return None;
    }
    Some(HumanConfirmation {
        date: current.to_string(),
        by: publication.treated_by.clone().unwrap_or_default(),
        at: publication.updated_at.clone().unwrap_or_default(),
    })
}

/// Resolve o prazo vigente de uma publicação: preserva prazo já existente
/// (manual humano ou aplicado pela fonte) e, na ausência de valor, decide
/// pelo modo `auto`/`manual`. `dataFinalCiencia` nunca participa.
pub fn effective_publication_deadline(
    mode: DeadlineMode,
    publication: &Publicacao,
    human: Option<&HumanConfirmation>,
) -> Option<ResolvedDeadline> {
    let declared = publication_deadline_declaration(publication);
    if let Some(h) = human {
        return resolve_effective_deadline(mode, declared.as_ref(), Some(h), None);
    }
    if let Some(existing_human) = existing_publication_human(publication, declared.as_ref()) {
        return resolve_effective_deadline(mode, declared.as_ref(), Some(&existing_human), None);
    }
    let declared_source = declared.as_ref().map(|d| d.source.clone());
    resolve_effective_deadline(mode, declared.as_ref(), None, declared_source.as_deref())
}

fn existing_task_human(
    task: &Tarefa,
    declared: Option<&SourceDeadlineDeclaration>,
) -> Option<HumanConfirmation> {
    let current = task.deadline.as_deref()?.trim();
    if current.is_empty() {
        return None;
    }
    let source_is_auto = task
        .deadline_source
        .as_deref()
        .and_then(normalized_source_name)
        .is_some_and(|s| AUTO_APPLIED_DEADLINE_SOURCES.contains(&s));
    let owned_by_source = declared.map(|d| d.date.trim() == current).unwrap_or(false);
    if source_is_auto && owned_by_source {
        return None;
    }
    Some(HumanConfirmation {
        date: current.to_string(),
        by: task.human_confirmed_by.clone().unwrap_or_default(),
        at: task.human_confirmed_at.clone().unwrap_or_default(),
    })
}

/// Resolve o prazo vigente de uma tarefa sem inferir nada do texto.
pub fn effective_task_deadline(
    mode: DeadlineMode,
    task: &Tarefa,
    human: Option<&HumanConfirmation>,
) -> Option<ResolvedDeadline> {
    let declared = task_deadline_declaration(task);
    if let Some(h) = human {
        return resolve_effective_deadline(mode, declared.as_ref(), Some(h), None);
    }
    if let Some(existing_human) = existing_task_human(task, declared.as_ref()) {
        return resolve_effective_deadline(mode, declared.as_ref(), Some(&existing_human), None);
    }
    let declared_source = declared.as_ref().map(|d| d.source.clone());
    resolve_effective_deadline(mode, declared.as_ref(), None, declared_source.as_deref())
}

fn persisted_deadline_source(resolved: &ResolvedDeadline) -> String {
    match resolved.origin {
        DeadlineOrigin::SourceAuto => resolved
            .declared_source
            .clone()
            .unwrap_or_else(|| "fonte-oficial".to_string()),
        DeadlineOrigin::Human => "manual".to_string(),
    }
}

/// Aplica um prazo resolvido à publicação, quando existir.
///
/// Nunca toca `fatalDeadline`, `dataFinalCiencia`, `noticeDeadlineAt`, tasks
/// ou ciência judicial. Devolve `true` quando gravou um prazo operativo.
pub fn apply_resolved_deadline_to_publication(
    publication: &mut Publicacao,
    resolved: Option<&ResolvedDeadline>,
) -> bool {
    let Some(resolved) = resolved else {
        return false;
    };
    if !is_valid_deadline_date(&resolved.date) {
        return false;
    }
    let trimmed = resolved.date.trim();
    if resolved.origin == DeadlineOrigin::Human
        && publication.deadline.as_deref().map(str::trim) == Some(trimmed)
        && publication.deadline_source.is_some()
    {
        return true;
    }
    publication.deadline = Some(trimmed.to_string());
    publication.deadline_source = Some(persisted_deadline_source(resolved));
    true
}

/// Aplica um prazo resolvido à tarefa, quando existir.
///
/// Nunca toca `fatalDeadline`, ciência judicial ou histórico de tratamento.
/// Devolve `true` quando gravou um prazo operativo.
pub fn apply_resolved_deadline_to_task(
    task: &mut Tarefa,
    resolved: Option<&ResolvedDeadline>,
) -> bool {
    let Some(resolved) = resolved else {
        return false;
    };
    if !is_valid_deadline_date(&resolved.date) {
        return false;
    }
    let trimmed = resolved.date.trim();
    if resolved.origin == DeadlineOrigin::Human
        && task.deadline.as_deref().map(str::trim) == Some(trimmed)
        && task.deadline_source.is_some()
    {
        return true;
    }
    task.deadline = Some(trimmed.to_string());
    task.deadline_source = Some(persisted_deadline_source(resolved));
    true
}
