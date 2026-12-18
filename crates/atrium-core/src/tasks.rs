//! Regras de tarefa e de consolidação de prazos da fonte oficial.
//!
//! Port do necessário de `js/core/publication-task-treatment.js` e de
//! `lib/publications/source-deadline-consolidation.mjs` do Senda:
//!
//! - concluir tarefa vinculada a publicação **aberta** encerra a triagem da
//!   publicação (`treated`/`treatmentSource: task-completion`), sem tocar
//!   prazo, prazo fatal, ciência judicial ou e-mail;
//! - tarefas projetadas pela fonte oficial (`eproc`/`pje`) para o mesmo
//!   processo e mesmo ato são consolidadas de forma reversível em uma única
//!   oficial; tarefa com curadoria humana, prazo humano, prazo fatal ou
//!   apontamento nunca é absorvida;
//! - prazo humano (`deadlineSource` ausente/manual) nunca é substituído nem
//!   absorvido pela automação.
//!
//! Tudo é puro/determinístico e opera sobre o [`AppState`] recebido.

use crate::calendar::parse_iso_timestamp_ms;
use crate::entities::{Publicacao, Tarefa, TreatmentStatus};
use crate::state::AppState;
use crate::text::{normalize_identity_text, strip_accents_lowercase};
use serde_json::{Map, Value};

/// Estado de conclusão reconhecido pela regra de tratamento.
pub const TASK_DONE_STATUS: &str = "concluida";
/// Origem registrada no tratamento derivado de conclusão de tarefa.
pub const TASK_COMPLETION_TREATMENT_SOURCE: &str = "task-completion";
/// Motivo da absorção de tarefa duplicada de prazo da fonte.
pub const SOURCE_DEADLINE_CONSOLIDATION_REASON: &str = "same-source-deadline";

/// Par planejado de tratamento por conclusão de tarefa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTreatment {
    /// Publicação que será tratada.
    pub publication_id: String,
    /// Tarefa concluída que originou o tratamento.
    pub task_id: String,
    /// Título resumido da tarefa (até 160 caracteres).
    pub task_title: String,
}

/// Resultado da aplicação do tratamento por conclusão de tarefa.
#[derive(Debug, Clone, PartialEq)]
pub struct TaskTreatmentOutcome {
    /// Houve alteração efetiva.
    pub changed: bool,
    /// Publicações tratadas (id ou externalId).
    pub treated: Vec<String>,
    /// Entradas de auditoria geradas (sem PII/conteúdo judicial).
    pub audit_entries: Vec<Value>,
}

fn extra_str<'a>(record: &'a Tarefa, key: &str) -> Option<&'a str> {
    record
        .extra
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn task_is_absorbed(task: &Tarefa) -> bool {
    extra_str(task, "absorbedInto").is_some()
}

/// Identificadores de publicação associados à tarefa (id interno,
/// `externalId` ou vínculos legados).
pub fn linked_publication_ids(task: &Tarefa) -> Vec<String> {
    task.linked_publication_ids()
}

fn publication_keys(intimation: &Publicacao) -> Vec<String> {
    let mut keys = Vec::new();
    for value in [&intimation.id, &intimation.external_id] {
        let trimmed = value.trim();
        if !trimmed.is_empty() && !keys.iter().any(|k| k == trimmed) {
            keys.push(trimmed.to_string());
        }
    }
    keys
}

/// Localiza a publicação ativa vinculada à tarefa (ignora aliases).
pub fn find_linked_publication<'a>(
    task: &Tarefa,
    intimations: &'a [Publicacao],
) -> Option<&'a Publicacao> {
    let ids = linked_publication_ids(task);
    if ids.is_empty() {
        return None;
    }
    intimations.iter().find(|intimation| {
        !intimation.is_alias()
            && publication_keys(intimation)
                .iter()
                .any(|key| ids.iter().any(|id| id == key))
    })
}

fn open_treatment(status: TreatmentStatus) -> bool {
    matches!(
        status,
        TreatmentStatus::Untreated | TreatmentStatus::InReview
    )
}

/// Tarefas que passaram a concluída entre o estado anterior e o novo, com a
/// publicação aberta vinculada (uma única entrada por publicação).
pub fn plan_task_completion_treatment(
    previous_tasks: &[Tarefa],
    next_tasks: &[Tarefa],
    intimations: &[Publicacao],
) -> Vec<TaskTreatment> {
    let before: std::collections::HashMap<String, &Tarefa> = previous_tasks
        .iter()
        .filter(|task| !task.id.trim().is_empty())
        .map(|task| (task.id.trim().to_string(), task))
        .collect();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for task in next_tasks {
        let id = task.id.trim();
        if id.is_empty() || !task.is_done() {
            continue;
        }
        if let Some(previous) = before.get(id) {
            if previous.is_done() {
                continue;
            }
        } else if task_is_absorbed(task) {
            continue;
        }
        let Some(publication) = find_linked_publication(task, intimations) else {
            continue;
        };
        if !open_treatment(publication.treatment_status) {
            continue;
        }
        let publication_id = if !publication.id.trim().is_empty() {
            publication.id.trim().to_string()
        } else {
            publication.external_id.trim().to_string()
        };
        if !seen.insert(publication_id.clone()) {
            continue;
        }
        out.push(TaskTreatment {
            publication_id,
            task_id: id.to_string(),
            task_title: task.title.trim().chars().take(160).collect(),
        });
    }
    out
}

/// Aplica o tratamento derivado de conclusão de tarefa no estado oficial.
///
/// Só altera campos de tratamento da publicação (e o `updatedAt`); nunca
/// cria prazo, `fatalDeadline`, ciência judicial, tarefa ou e-mail.
pub fn apply_task_completion_treatment(
    state: &mut AppState,
    plan: &[TaskTreatment],
    actor: &str,
    now_iso: &str,
) -> TaskTreatmentOutcome {
    if plan.is_empty() {
        return TaskTreatmentOutcome {
            changed: false,
            treated: Vec::new(),
            audit_entries: Vec::new(),
        };
    }
    let actor = if actor.trim().is_empty() {
        "Sistema".to_string()
    } else {
        actor.trim().chars().take(100).collect()
    };
    let mut treated: Vec<String> = Vec::new();
    let mut audit_entries: Vec<Value> = Vec::new();
    let mut indexes_by_key: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for (index, publication) in state.intimations.iter().enumerate() {
        if publication.is_alias() {
            continue;
        }
        for key in publication_keys(publication) {
            indexes_by_key.entry(key).or_insert(index);
        }
    }
    for treatment in plan {
        let Some(&index) = indexes_by_key.get(treatment.publication_id.trim()) else {
            continue;
        };
        let Some(publication) = state.intimations.get_mut(index) else {
            continue;
        };
        if !open_treatment(publication.treatment_status) {
            continue;
        }
        publication.treatment_status = TreatmentStatus::Treated;
        publication.treated_at = Some(now_iso.to_string());
        publication.treated_by = Some(actor.clone());
        publication.discarded_at = None;
        publication.discarded_by = None;
        publication.treatment_source = Some(TASK_COMPLETION_TREATMENT_SOURCE.to_string());
        publication.treatment_task_id =
            Some(treatment.task_id.chars().take(160).collect::<String>());
        publication.updated_at = Some(now_iso.to_string());
        let treated_id = if !publication.id.trim().is_empty() {
            publication.id.trim().to_string()
        } else {
            publication.external_id.trim().to_string()
        };
        let detail_source = if !publication.process.trim().is_empty() {
            publication.process.trim().to_string()
        } else {
            treated_id.clone()
        };
        let mut entry = Map::new();
        entry.insert(
            "id".into(),
            Value::String(format!("aud-tarefa-trata-{}", treated.len() + 1)),
        );
        entry.insert("at".into(), Value::String(now_iso.to_string()));
        entry.insert(
            "action".into(),
            Value::String("Publicação tratada ao concluir tarefa".into()),
        );
        entry.insert(
            "detail".into(),
            Value::String(
                format!(
                    "{} · {}",
                    if treatment.task_title.is_empty() {
                        treatment.task_id.as_str()
                    } else {
                        treatment.task_title.as_str()
                    },
                    detail_source
                )
                .chars()
                .take(500)
                .collect::<String>(),
            ),
        );
        entry.insert("actor".into(), Value::String(actor.clone()));
        audit_entries.push(Value::Object(entry));
        treated.push(treated_id);
    }
    if treated.is_empty() {
        return TaskTreatmentOutcome {
            changed: false,
            treated: Vec::new(),
            audit_entries: Vec::new(),
        };
    }
    let mut audit = audit_entries.clone();
    audit.extend(state.audit.clone());
    audit.truncate(1000);
    state.audit = audit;
    TaskTreatmentOutcome {
        changed: true,
        treated,
        audit_entries,
    }
}

/// Momento da declaração da fonte para fins de frescor: cadeia priorizada
/// do Senda (`sourceDeadlineChangedAt` → `sourceReportedAt` →
/// `sourceCollectedAt` → `lastSeenAt` → `sourceDeadlineChangedAt` da tarefa
/// → `updatedAt` → `createdAt`); o primeiro instante válido vence.
pub fn task_source_freshness_ms(task: &Tarefa, intimation: Option<&Publicacao>) -> i64 {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(item) = intimation {
        if let Some(value) = extra_str_from_publication(item, "sourceDeadlineChangedAt") {
            candidates.push(value);
        }
        if let Some(value) = item
            .source_reported_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            candidates.push(value);
        }
        if let Some(value) = item
            .source_collected_at
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            candidates.push(value);
        }
        if let Some(value) = extra_str_from_publication(item, "lastSeenAt") {
            candidates.push(value);
        }
    }
    for key in ["sourceDeadlineChangedAt", "updatedAt", "createdAt"] {
        if let Some(value) = extra_str(task, key) {
            candidates.push(value);
        }
    }
    candidates
        .into_iter()
        .find_map(parse_iso_timestamp_ms)
        .unwrap_or(0)
}

fn extra_str_from_publication<'a>(publication: &'a Publicacao, key: &str) -> Option<&'a str> {
    publication
        .extra
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn normalized_source(source: &str) -> Option<&'static str> {
    match source.trim().to_ascii_lowercase().as_str() {
        "eproc" => Some("eproc"),
        "pje" => Some("pje"),
        _ => None,
    }
}

/// Tarefa projetada pela fonte oficial (`eproc`/`pje`)?
pub fn is_source_deadline_task(task: &Tarefa, intimation: Option<&Publicacao>) -> bool {
    if task.id.trim().is_empty() || task_is_absorbed(task) {
        return false;
    }
    if !task
        .source_reported_deadline_at
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return false;
    }
    let from_intimation = intimation.map(|item| {
        let source = item.source.trim();
        if source.is_empty() {
            item.pub_type.trim()
        } else {
            source
        }
    });
    let source = from_intimation
        .filter(|s| !s.is_empty())
        .or_else(|| extra_str(task, "source"))
        .unwrap_or("");
    let declared_source = if task.deadline_source.as_deref().unwrap_or("").is_empty() {
        extra_str(task, "sourceReportedDeadlineSource").unwrap_or("")
    } else {
        task.deadline_source.as_deref().unwrap_or("")
    };
    let effective_source = if source.is_empty() {
        declared_source
    } else {
        source
    };
    normalized_source(effective_source).is_some() || normalized_source(declared_source).is_some()
}

/// Verdadeiro quando a tarefa permanece intocada desde a última projeção da
/// fonte (qualquer curadoria humana tira a tarefa da absorção).
pub fn is_untouched_source_task(task: &Tarefa) -> bool {
    let Some(snapshot) = task
        .extra
        .get("sourceManagedSnapshot")
        .and_then(Value::as_object)
    else {
        return false;
    };
    let snapshot_str = |key: &str| -> &str {
        snapshot
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("")
    };
    if task.title.trim() != snapshot_str("title") {
        return false;
    }
    if task.description.trim() != snapshot_str("description") {
        return false;
    }
    if task.deadline.as_deref().map(str::trim).unwrap_or("") != snapshot_str("deadline") {
        return false;
    }
    if task
        .fatal_deadline
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return false;
    }
    if task
        .responsible
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || task.responsibles.iter().any(|s| !s.trim().is_empty())
    {
        return false;
    }
    if !task.client.trim().is_empty() {
        return false;
    }
    if extra_str(task, "notes").is_some()
        || task
            .extra
            .get("timeLogs")
            .and_then(Value::as_array)
            .is_some_and(|logs| !logs.is_empty())
        || task
            .extra
            .get("timeSpentMinutes")
            .and_then(Value::as_f64)
            .is_some_and(|m| m > 0.0)
        || extra_str(task, "date").is_some()
        || extra_str(task, "time").is_some()
        || extra_str(task, "resolution").is_some()
    {
        return false;
    }
    let priority = task.priority.trim();
    let priority = if priority.is_empty() {
        "normal"
    } else {
        priority
    };
    if priority != "normal" {
        return false;
    }
    let status = if task.status.trim().is_empty() {
        "triagem"
    } else {
        task.status.trim()
    };
    if status != "triagem" || status != snapshot_str("status") {
        return false;
    }
    task.active
}

/// O prazo vigente é exatamente o declarado pela fonte? (valor digitado por
/// pessoa — divergente — permanece humano e intocável).
pub fn has_source_owned_deadline(task: &Tarefa) -> bool {
    let deadline = task.deadline.as_deref().map(str::trim).unwrap_or("");
    if deadline.is_empty() {
        return true;
    }
    deadline
        == task
            .source_reported_deadline_at
            .as_deref()
            .map(str::trim)
            .unwrap_or("")
}

/// Rótulo do ato da fonte, independente do modo que gerou o título.
pub fn source_act_label(intimation: Option<&Publicacao>, task: Option<&Tarefa>) -> String {
    if let Some(publication) = intimation {
        let from_source = [
            Some(publication.event.as_str()),
            extra_str_from_publication(publication, "subject"),
            Some(publication.title.as_str()),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .find(|s| !s.is_empty());
        if let Some(value) = from_source {
            return strip_accents_lowercase(value)
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
        }
    }
    let title = task.map(|t| t.title.trim()).unwrap_or("");
    if title.is_empty() {
        return String::new();
    }
    let normalized = normalize_identity_text(title);
    // Remove prefixos de modo ("conferir prazo informado pelo eproc — Ato X" /
    // "prazo eproc — Ato X") sem qualquer inferência de prazo: só o rótulo.
    let lower = strip_accents_lowercase(title);
    let is_mode_prefix = |left: &str| -> bool {
        left.starts_with("conferir prazo informado pelo ")
            || left.starts_with("conferir prazo informado pela ")
            || (left.starts_with("prazo ") && left.split_whitespace().count() == 2)
    };
    let stripped = lower
        .split_once('—')
        .or_else(|| lower.split_once('–'))
        .or_else(|| lower.split_once(" - "))
        .filter(|(left, _)| is_mode_prefix(left.trim()))
        .map(|(_, right)| right.trim().to_string());
    match stripped {
        Some(right) if !right.is_empty() => normalize_identity_text(&right),
        _ => normalized,
    }
}

fn task_reference_keys(task: &Tarefa) -> Vec<String> {
    let mut keys = Vec::new();
    for value in linked_publication_ids(task) {
        if !keys.iter().any(|k| k == &value) {
            keys.push(value);
        }
    }
    keys
}

fn intimation_reference_keys(publication: &Publicacao) -> Vec<String> {
    publication_keys(publication)
}

fn resolve_task_intimation<'a>(
    task: &Tarefa,
    intimations: &'a [Publicacao],
) -> Option<&'a Publicacao> {
    let keys = task_reference_keys(task);
    intimations.iter().find(|publication| {
        !publication.is_alias()
            && intimation_reference_keys(publication)
                .iter()
                .any(|key| keys.iter().any(|k| k == key))
    })
}

fn normalized_cnj_digits(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn process_key_of(task: &Tarefa, intimation: Option<&Publicacao>) -> String {
    let from_task = normalized_cnj_digits(&task.process);
    if from_task.len() == 20 {
        return from_task;
    }
    let from_extra = extra_str(task, "processNumber")
        .map(normalized_cnj_digits)
        .unwrap_or_default();
    if from_extra.len() == 20 {
        return from_extra;
    }
    intimation
        .map(|item| normalized_cnj_digits(&item.process))
        .filter(|key| key.len() == 20)
        .unwrap_or_default()
}

/// Grupo de tarefas duplicadas da mesma família (processo + ato da fonte).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDeadlineGroup {
    /// Chave do grupo (`processo|ato`).
    pub key: String,
    /// CNJ somente dígitos.
    pub process_key: String,
    /// Rótulo normalizado do ato.
    pub act_label: String,
    /// Valor do prazo declarado pela fonte.
    pub source_value: String,
    /// Keeper escolhido (declaração mais recente).
    pub keeper_id: String,
    /// Todos os membros.
    pub members: Vec<String>,
    /// Perdedores absorvíveis (intocados e com prazo da fonte).
    pub absorbable: Vec<String>,
    /// Perdedores preservados por curadoria humana.
    pub preserved: Vec<String>,
}

/// Absorção planejada de uma tarefa da fonte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceDeadlineAbsorption {
    /// Tarefa oficial que absorve.
    pub keeper_id: String,
    /// Tarefa absorvida.
    pub absorbed_id: String,
    /// Processo (CNJ dígitos).
    pub process_key: String,
    /// Prazo declarado pela fonte.
    pub source_value: String,
    /// Prazo vigente da absorvida.
    pub absorbed_deadline: String,
    /// Prazo declarado pela absorvida.
    pub absorbed_source_value: String,
    /// Motivo (`same-source-deadline`).
    pub reason: String,
}

/// Plano de consolidação de tarefas duplicadas de prazo da fonte.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourceDeadlinePlan {
    /// Grupos encontrados (inclusive os preservados).
    pub groups: Vec<SourceDeadlineGroup>,
    /// Absorções elegíveis.
    pub absorptions: Vec<SourceDeadlineAbsorption>,
}

/// Planeja a consolidação das tarefas duplicadas de prazo da fonte.
pub fn plan_source_deadline_task_consolidation(
    tasks: &[Tarefa],
    intimations: &[Publicacao],
) -> SourceDeadlinePlan {
    type TaskMember = (usize, Option<usize>);
    type Bucket = (String, Vec<TaskMember>);
    let mut buckets: Vec<Bucket> = Vec::new();
    let mut groups_out = Vec::new();
    let mut absorptions = Vec::new();
    if tasks.len() < 2 {
        return SourceDeadlinePlan::default();
    }
    for (task_index, task) in tasks.iter().enumerate() {
        let intimation = resolve_task_intimation(task, intimations);
        if !is_source_deadline_task(task, intimation) {
            continue;
        }
        let process_key = process_key_of(task, intimation);
        if process_key.is_empty() {
            continue;
        }
        let act_label = source_act_label(intimation, Some(task));
        if act_label.is_empty() {
            continue;
        }
        let bucket_key = format!("{process_key}|{act_label}");
        let intimation_index = intimation.and_then(|target| {
            intimations
                .iter()
                .position(|item| std::ptr::eq(item, target))
        });
        if let Some((_, members)) = buckets.iter_mut().find(|(key, _)| key == &bucket_key) {
            members.push((task_index, intimation_index));
        } else {
            buckets.push((bucket_key, vec![(task_index, intimation_index)]));
        }
    }
    for (bucket_key, members) in buckets {
        if members.len() < 2 {
            continue;
        }
        let mut ordered = members.clone();
        ordered.sort_by_key(|(task_index, intimation_index)| {
            let task = &tasks[*task_index];
            let intimation = intimation_index.and_then(|index| intimations.get(index));
            (
                std::cmp::Reverse(task_source_freshness_ms(task, intimation)),
                *task_index,
            )
        });
        let (keeper_index, keeper_intimation_index) = ordered[0];
        let keeper = &tasks[keeper_index];
        let keeper_intimation = keeper_intimation_index.and_then(|index| intimations.get(index));
        let process_key = process_key_of(keeper, keeper_intimation);
        let act_label = source_act_label(keeper_intimation, Some(keeper));
        let source_value = keeper_intimation
            .and_then(|item| item.source_reported_deadline_at.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                keeper
                    .source_reported_deadline_at
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("")
            .to_string();
        let mut group = SourceDeadlineGroup {
            key: bucket_key,
            process_key,
            act_label,
            source_value: source_value.clone(),
            keeper_id: keeper.id.trim().to_string(),
            members: members
                .iter()
                .map(|(index, _)| tasks[*index].id.trim().to_string())
                .collect(),
            absorbable: Vec::new(),
            preserved: Vec::new(),
        };
        for (member_index, _) in ordered.iter().skip(1) {
            let task = &tasks[*member_index];
            let eligible = is_untouched_source_task(task) && has_source_owned_deadline(task);
            if eligible {
                group.absorbable.push(task.id.trim().to_string());
                absorptions.push(SourceDeadlineAbsorption {
                    keeper_id: group.keeper_id.clone(),
                    absorbed_id: task.id.trim().to_string(),
                    process_key: group.process_key.clone(),
                    source_value: source_value.clone(),
                    absorbed_deadline: task
                        .deadline
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .to_string(),
                    absorbed_source_value: task
                        .source_reported_deadline_at
                        .as_deref()
                        .map(str::trim)
                        .unwrap_or("")
                        .to_string(),
                    reason: SOURCE_DEADLINE_CONSOLIDATION_REASON.to_string(),
                });
            } else {
                group.preserved.push(task.id.trim().to_string());
            }
        }
        groups_out.push(group);
    }
    SourceDeadlinePlan {
        groups: groups_out,
        absorptions,
    }
}

/// Resultado da aplicação do plano de consolidação.
#[derive(Debug, Clone, PartialEq)]
pub struct SourceDeadlineOutcome {
    /// Houve absorção efetiva.
    pub changed: bool,
    /// IDs absorvidos.
    pub absorbed: Vec<String>,
    /// Entradas de auditoria geradas (sem PII).
    pub audit_entries: Vec<Value>,
}

fn push_history(task: &mut Tarefa, at: &str, action: &str, actor: &str) {
    let mut history = task
        .extra
        .get("history")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut entry = Map::new();
    entry.insert("at".into(), Value::String(at.to_string()));
    entry.insert("action".into(), Value::String(action.to_string()));
    entry.insert("actor".into(), Value::String(actor.to_string()));
    history.push(Value::Object(entry));
    if history.len() > 200 {
        let drop_count = history.len() - 200;
        history.drain(0..drop_count);
    }
    task.extra.insert("history".into(), Value::Array(history));
}

/// Aplica o plano no estado: absorção reversível dos perdedores intocados,
/// histórico nos dois lados, reapontamento de `linkedTaskIds` das
/// publicações e auditoria sem PII. Nunca remove tarefas.
pub fn apply_source_deadline_task_consolidation(
    state: &mut AppState,
    plan: &SourceDeadlinePlan,
    actor: &str,
    now_iso: &str,
) -> SourceDeadlineOutcome {
    if plan.groups.is_empty() {
        return SourceDeadlineOutcome {
            changed: false,
            absorbed: Vec::new(),
            audit_entries: Vec::new(),
        };
    }
    let actor: String = if actor.trim().is_empty() {
        "Sincronização".to_string()
    } else {
        actor.trim().chars().take(100).collect()
    };
    let mut absorbed_ids: Vec<String> = Vec::new();
    let mut rewrites: Vec<(String, String)> = Vec::new();
    let mut ids_by_name: std::collections::HashMap<String, usize> = state
        .tasks
        .iter()
        .enumerate()
        .filter(|(_, task)| !task.id.trim().is_empty())
        .map(|(index, task)| (task.id.trim().to_string(), index))
        .collect();
    for group in &plan.groups {
        let keeper_index = match ids_by_name.get(group.keeper_id.trim()) {
            Some(index) => *index,
            None => continue,
        };
        if task_is_absorbed(&state.tasks[keeper_index]) || !state.tasks[keeper_index].active {
            continue;
        }
        for absorbed_id in &group.absorbable {
            let Some(loser_index) = ids_by_name.get(absorbed_id.trim()).copied() else {
                continue;
            };
            if task_is_absorbed(&state.tasks[loser_index]) {
                continue;
            }
            let loser_deadline = state.tasks[loser_index]
                .deadline
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let loser_source = state.tasks[loser_index]
                .source_reported_deadline_at
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            {
                let loser = &mut state.tasks[loser_index];
                loser.extra.insert(
                    "absorbedInto".into(),
                    Value::String(group.keeper_id.clone()),
                );
                loser
                    .extra
                    .insert("absorbedAt".into(), Value::String(now_iso.to_string()));
                loser.extra.insert(
                    "absorbReason".into(),
                    Value::String(SOURCE_DEADLINE_CONSOLIDATION_REASON.to_string()),
                );
                loser
                    .extra
                    .insert("absorbedBy".into(), Value::String(actor.clone()));
                loser.active = false;
                loser
                    .extra
                    .insert("updatedAt".into(), Value::String(now_iso.to_string()));
                let action = format!(
                    "Tarefa absorvida pela oficial {} (prazo da fonte {})",
                    group.keeper_id,
                    if group.source_value.is_empty() {
                        "não informado"
                    } else {
                        group.source_value.as_str()
                    }
                );
                push_history(loser, now_iso, &action, &actor);
            }
            {
                let keeper = &mut state.tasks[keeper_index];
                let detail = if !loser_source.is_empty() && loser_source != loser_deadline {
                    format!(
                        "Absorveu a tarefa {} (prazo anterior {}; fonte então {})",
                        absorbed_id,
                        if loser_deadline.is_empty() {
                            "sem prazo"
                        } else {
                            loser_deadline.as_str()
                        },
                        loser_source
                    )
                } else {
                    format!(
                        "Absorveu a tarefa {} (prazo anterior {})",
                        absorbed_id,
                        if loser_deadline.is_empty() {
                            "sem prazo"
                        } else {
                            loser_deadline.as_str()
                        }
                    )
                };
                push_history(keeper, now_iso, &detail, &actor);
                keeper
                    .extra
                    .insert("updatedAt".into(), Value::String(now_iso.to_string()));
            }
            absorbed_ids.push(absorbed_id.trim().to_string());
            rewrites.push((absorbed_id.trim().to_string(), group.keeper_id.clone()));
            // A tarefa absorvida sai do índice de keeper para futuras rodadas.
            ids_by_name.remove(absorbed_id.trim());
        }
    }
    if absorbed_ids.is_empty() {
        return SourceDeadlineOutcome {
            changed: false,
            absorbed: Vec::new(),
            audit_entries: Vec::new(),
        };
    }
    for publication in &mut state.intimations {
        let mut next: Vec<String> = Vec::new();
        let mut touched = false;
        for id in &publication.linked_task_ids {
            if let Some((_, keeper)) = rewrites.iter().find(|(absorbed, _)| absorbed == id) {
                if !next.iter().any(|item| item == keeper) {
                    next.push(keeper.clone());
                }
                touched = true;
            } else if !next.iter().any(|item| item == id) {
                next.push(id.clone());
            }
        }
        if touched {
            publication.linked_task_ids = next;
        }
        if let Some(task_id) = publication.treatment_task_id.as_mut() {
            if let Some((_, keeper)) = rewrites.iter().find(|(absorbed, _)| absorbed == task_id) {
                *task_id = keeper.clone();
            }
        }
        if let Some(task_id) = publication
            .extra
            .get("taskId")
            .and_then(Value::as_str)
            .map(str::trim)
            .map(str::to_string)
        {
            if let Some((_, keeper)) = rewrites.iter().find(|(absorbed, _)| absorbed == &task_id) {
                publication
                    .extra
                    .insert("taskId".into(), Value::String(keeper.clone()));
            }
        }
    }
    let mut audit_entries: Vec<Value> = Vec::new();
    for group in &plan.groups {
        if group.absorbable.is_empty() {
            continue;
        }
        let mut entry = Map::new();
        entry.insert(
            "id".into(),
            Value::String(format!(
                "aud-prazo-consol-{}",
                group.keeper_id.chars().rev().take(6).collect::<String>()
            )),
        );
        entry.insert("at".into(), Value::String(now_iso.to_string()));
        entry.insert(
            "action".into(),
            Value::String("Tarefas duplicadas de prazo consolidadas".into()),
        );
        entry.insert(
            "detail".into(),
            Value::String(
                format!(
                    "Oficial {} absorveu {} (processo {}; prazo da fonte {}; absorção reversível)",
                    group.keeper_id,
                    group.absorbable.join(", "),
                    group.process_key,
                    if group.source_value.is_empty() {
                        "não informado"
                    } else {
                        group.source_value.as_str()
                    }
                )
                .chars()
                .take(500)
                .collect::<String>(),
            ),
        );
        entry.insert("actor".into(), Value::String(actor.clone()));
        audit_entries.push(Value::Object(entry));
    }
    let mut audit = audit_entries.clone();
    audit.extend(state.audit.clone());
    audit.truncate(1000);
    state.audit = audit;
    SourceDeadlineOutcome {
        changed: true,
        absorbed: absorbed_ids,
        audit_entries,
    }
}
