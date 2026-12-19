//! Conferência assistida e consolidação reversível de tarefas repetidas.
//!
//! Portado de `lib/tasks/task-duplicate-review.mjs` (com o par reversível
//! `applyTaskGroupConsolidation`/`undoTaskGroupConsolidation` e
//! `completePublicationTextKey` de `lib/publications/source-deadline-consolidation.mjs`)
//! do Senda.
//!
//! Garantias:
//! - isolamento estrito de escopo privado: tarefas privadas de um dono nunca
//!   são pareadas, sugeridas ou absorvidas junto de tarefas de outro dono, de
//!   outro workspace, suprimidas ou do escritório;
//! - tarefas sem dono explícito em escopo `private` falham fechadas (nunca
//!   entram em par nem em fusão);
//! - autonomia conservadora: somente projeções intocadas da fonte oficial
//!   (`eproc`/`pje`) com prazo próprio da fonte podem ser absorvidas sem
//!   decisão humana, com limiar mínimo de [`TASK_DUPLICATE_AUTO_ABSORB_CONFIDENCE`]
//!   e teto por execução de [`TASK_DUPLICATE_AUTO_ABSORB_LIMIT`];
//! - dono determinístico pelo frescor da declaração da fonte via
//!   [`task_source_freshness_ms`], nunca pelo classificador;
//! - texto enviado para revisão mascara segredo de justiça e nunca embute o
//!   inteiro teor da publicação.

use crate::calendar::parse_iso_timestamp_ms;
use crate::entities::{Publicacao, Tarefa};
use crate::privacy::{
    extra_is_secret, is_private_scope, private_owner_of, process_for_record, publication_is_secret,
    SEGREDO_PLACEHOLDER,
};
use crate::state::AppState;
use crate::tasks::{
    find_linked_publication, has_source_owned_deadline, is_source_deadline_task,
    is_untouched_source_task, source_act_label, task_source_freshness_ms,
};
use crate::text::{digits_only, strip_accents_lowercase};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

/// Confiança mínima para absorção autônoma (decisão do operador, 2026-09-30).
pub const TASK_DUPLICATE_AUTO_ABSORB_CONFIDENCE: f64 = 0.9;
/// Teto padrão de absorções automáticas por execução.
pub const TASK_DUPLICATE_AUTO_ABSORB_LIMIT: usize = 10;
/// Limite padrão de pares candidatos por rodada.
pub const TASK_DUPLICATE_REVIEW_PAIR_LIMIT: usize = 12;
/// Teto absoluto de pares retornados em uma consulta.
pub const TASK_DUPLICATE_CANDIDATE_LIMIT: usize = 500;
/// Tarefas consideradas por processo/escopo ao montar os pares (mais recentes).
pub const TASKS_PER_PROCESS: usize = 100;
/// Teto absoluto de pares gerados antes da ordenação e corte.
pub const MAX_CANDIDATE_PAIRS: usize = 10_000;
/// Limite de caracteres da descrição por lado no texto comparado.
pub const SIDE_TEXT_LIMIT: usize = 900;
/// Motivo registrado nas absorções autônomas.
pub const ABSORB_REASON_AUTONOMOUS: &str = "same-act-autonomous";

const DEFAULT_GROUP_CONSOLIDATION_REASON: &str = "same-source-deadline";
const HISTORY_LIMIT: usize = 200;

/// Partição efetiva de escopo para isolamento entre tarefas/publicações.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum EffectiveScopeKey {
    Office(String),
    Private(String, String),
}

/// Par candidato de tarefas do mesmo processo e mesmo escopo isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDuplicateCandidatePair {
    /// Chave estável (`idMenor|idMaior`).
    pub key: String,
    /// Identificador do primeiro lado (ordem de frescor).
    pub a_id: String,
    /// Identificador do segundo lado.
    pub b_id: String,
    /// CNJ do processo (20 dígitos).
    pub process_key: String,
    /// Título resumido do lado A (até 120 caracteres; mascarado sob sigilo).
    pub a_title: String,
    /// Título resumido do lado B (até 120 caracteres; mascarado sob sigilo).
    pub b_title: String,
    /// Rótulo normalizado do ato A.
    pub a_act_label: String,
    /// Rótulo normalizado do ato B.
    pub b_act_label: String,
    /// Impressão digital combinada dos textos completos das publicações.
    pub publication_fingerprint: String,
    /// Texto compacto para comparação (sem inteiro teor e sem nome de responsável).
    pub text: String,
    /// Pontuação de prioridade (4 mesmo documento + 2 mesmo prazo + 1 mesmo título).
    pub priority: u32,
    /// Indica se o par já foi marcado como revisado pelo chamador.
    pub reviewed: bool,
}

/// Resultado de [`plan_task_duplicate_candidate_pairs`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDuplicateCandidatePlan {
    /// Pares ordenados de forma estável (não revisados primeiro, depois prioridade e chave).
    pub pairs: Vec<TaskDuplicateCandidatePair>,
    /// Verdadeiro se houve corte por limite de tarefas, pares totais ou rodada.
    pub truncated: bool,
}

/// Veredito devolvido para um par candidato.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskDuplicateVerdict {
    /// Chave do par.
    #[serde(default)]
    pub key: String,
    /// Identificador da tarefa A.
    #[serde(default)]
    pub a_id: String,
    /// Identificador da tarefa B.
    #[serde(default)]
    pub b_id: String,
    /// Veredito (`"mesma"`, `"diferente"` ou `"incerto"`).
    #[serde(default)]
    pub verdict: String,
    /// Confiança no intervalo `[0, 1]`.
    #[serde(default)]
    pub confidence: f64,
    /// Justificativa curta.
    #[serde(default)]
    pub reason: String,
}

/// Absorção autônoma aprovada pelos trilhos conservadores.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskAutoAbsorption {
    /// Chave do par.
    pub key: String,
    /// Tarefa oficial mantida (maior frescor da declaração da fonte).
    pub keeper_id: String,
    /// Tarefa absorvida (reversível).
    pub absorbed_id: String,
    /// Confiança registrada para auditoria.
    pub confidence: f64,
    /// Motivo (`same-act-autonomous`).
    pub reason: String,
    /// Justificativa resumida (até 200 caracteres).
    pub detail: String,
}

/// Par mantido para revisão humana (não absorvido automaticamente).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskAutoAbsorptionKept {
    /// Chave do par.
    pub key: String,
    /// Identificador da tarefa A, quando informado.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub a_id: Option<String>,
    /// Identificador da tarefa B, quando informado.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b_id: Option<String>,
    /// Motivo declarado da recusa ou retenção.
    pub motivo: String,
    /// Confiança recebida, quando aplicável.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
}

/// Plano de absorções autônomas produzido por [`plan_task_auto_absorptions`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskAutoAbsorptionPlan {
    /// Absorções elegíveis respeitando o teto da execução.
    pub absorptions: Vec<TaskAutoAbsorption>,
    /// Pares recusados ou excedentes do teto, sempre com motivo explícito.
    pub kept: Vec<TaskAutoAbsorptionKept>,
    /// Limiar de confiança aplicado.
    pub threshold: f64,
    /// Teto de absorções aplicado.
    pub limit: usize,
}

/// Resultado de [`apply_task_group_consolidation`].
#[derive(Debug, Clone, PartialEq)]
pub struct TaskGroupConsolidationOutcome {
    /// Verdadeiro quando ao menos uma tarefa foi absorvida.
    pub changed: bool,
    /// Identificadores das tarefas efetivamente absorvidas.
    pub absorbed: Vec<String>,
    /// Entradas de auditoria geradas (sem PII).
    pub audit_entries: Vec<Value>,
    /// Pares `(id_absorvida, keeper_id)` para reversão.
    pub undo: Vec<(String, String)>,
    /// Motivo quando `changed == false` (`"keeper-indisponivel"`, `"nada-a-absorver"`).
    pub reason: Option<String>,
}

/// Resultado de [`undo_task_group_consolidation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskGroupUndoOutcome {
    /// Verdadeiro quando a tarefa absorvida voltou ao fluxo ativo.
    pub changed: bool,
    /// Identificador restaurado.
    pub id: Option<String>,
    /// Identificador da tarefa oficial que havia absorvido o registro.
    pub keeper_id: Option<String>,
}

fn opt_trimmed(value: Option<&str>) -> &str {
    value.map(str::trim).unwrap_or("")
}

fn extra_str<'a>(extra: &'a Map<String, Value>, key: &str) -> &'a str {
    extra
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
}

fn has_malformed_scope_extra(extra: &Map<String, Value>) -> bool {
    for key in ["scope", "privateOwnerUserId", "ownerUserId", "workspaceId"] {
        if let Some(val) = extra.get(key) {
            if !val.is_null() && !val.is_string() {
                return true;
            }
        }
    }
    false
}

fn effective_scope_key(
    task: &Tarefa,
    intimation: Option<&Publicacao>,
) -> Option<EffectiveScopeKey> {
    if task.capture_suppressed || has_malformed_scope_extra(&task.extra) {
        return None;
    }
    if let Some(pub_item) = intimation {
        if pub_item.capture_suppressed || has_malformed_scope_extra(&pub_item.extra) {
            return None;
        }
    }
    let task_ws = extra_str(&task.extra, "workspaceId");
    let int_ws = intimation
        .map(|p| extra_str(&p.extra, "workspaceId"))
        .unwrap_or("");
    if !task_ws.is_empty() && !int_ws.is_empty() && task_ws != int_ws {
        return None;
    }
    let ws = if !task_ws.is_empty() { task_ws } else { int_ws }.to_string();

    let task_priv = is_private_scope(
        task.scope.as_deref(),
        task.private_owner_user_id.as_deref(),
        task.owner_user_id.as_deref(),
    );
    let task_owner = if task_priv {
        private_owner_of(
            task.private_owner_user_id.as_deref(),
            task.owner_user_id.as_deref(),
        )
        .or_else(|| {
            let creator = extra_str(&task.extra, "createdByUserId");
            (!creator.is_empty()).then(|| creator.to_string())
        })
    } else {
        None
    };

    let (int_priv, int_owner) = match intimation {
        Some(pub_item) => {
            let priv_flag = is_private_scope(
                pub_item.scope.as_deref(),
                pub_item.private_owner_user_id.as_deref(),
                pub_item.owner_user_id.as_deref(),
            );
            let owner = if priv_flag {
                private_owner_of(
                    pub_item.private_owner_user_id.as_deref(),
                    pub_item.owner_user_id.as_deref(),
                )
                .or_else(|| {
                    let creator = extra_str(&pub_item.extra, "createdByUserId");
                    (!creator.is_empty()).then(|| creator.to_string())
                })
            } else {
                None
            };
            (priv_flag, owner)
        }
        None => (false, None),
    };

    match (task_priv, int_priv) {
        (false, false) => Some(EffectiveScopeKey::Office(ws)),
        (true, false) => task_owner.map(|owner| EffectiveScopeKey::Private(ws, owner)),
        // Tarefa office vinculada a publicação privada é conflito de escopo: falha fechado.
        (false, true) => None,
        (true, true) => match (task_owner, int_owner) {
            (Some(t_owner), Some(i_owner)) if t_owner == i_owner => {
                Some(EffectiveScopeKey::Private(ws, t_owner))
            }
            _ => None,
        },
    }
}

fn js_truthy_opt(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn scope_workspace(scope: &EffectiveScopeKey) -> &str {
    match scope {
        EffectiveScopeKey::Office(ws) | EffectiveScopeKey::Private(ws, _) => ws.as_str(),
    }
}

fn with_scope_workspace(scope: EffectiveScopeKey, next_ws: String) -> EffectiveScopeKey {
    match scope {
        EffectiveScopeKey::Office(_) => EffectiveScopeKey::Office(next_ws),
        EffectiveScopeKey::Private(_, owner) => EffectiveScopeKey::Private(next_ws, owner),
    }
}

fn merge_scope_with_workspace(
    scope: EffectiveScopeKey,
    other_ws: &str,
) -> Option<EffectiveScopeKey> {
    let cur_ws = scope_workspace(&scope);
    if !cur_ws.is_empty() && !other_ws.is_empty() && cur_ws != other_ws {
        return None;
    }
    if cur_ws.is_empty() && !other_ws.is_empty() {
        Some(with_scope_workspace(scope, other_ws.to_string()))
    } else {
        Some(scope)
    }
}

fn check_monitored_terms_scope(
    extra: &Map<String, Value>,
    terms_by_id: &BTreeMap<String, &Map<String, Value>>,
    mut scope: EffectiveScopeKey,
) -> Option<EffectiveScopeKey> {
    let Some(raw_ids) = extra.get("monitoredTermIds") else {
        return Some(scope);
    };
    if raw_ids.is_null() {
        return Some(scope);
    }
    let ids = raw_ids.as_array()?;
    for raw in ids {
        let Some(id) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(term) = terms_by_id.get(&id.to_ascii_lowercase()).copied() else {
            continue;
        };
        if js_truthy_opt(term.get("captureSuppressed")) || has_malformed_scope_extra(term) {
            return None;
        }
        let term_ws = extra_str(term, "workspaceId");
        scope = merge_scope_with_workspace(scope, term_ws)?;
        let term_scope = term.get("scope").and_then(Value::as_str);
        let term_priv_owner = term.get("privateOwnerUserId").and_then(Value::as_str);
        let term_owner_field = term.get("ownerUserId").and_then(Value::as_str);
        if is_private_scope(term_scope, term_priv_owner, term_owner_field) {
            let term_owner = private_owner_of(term_priv_owner, term_owner_field).or_else(|| {
                let creator = extra_str(term, "createdByUserId");
                (!creator.is_empty()).then(|| creator.to_string())
            })?;
            match &scope {
                EffectiveScopeKey::Private(_, owner) if *owner == term_owner => {}
                _ => return None,
            }
        }
    }
    Some(scope)
}

fn effective_task_scope_in_state(
    task: &Tarefa,
    state: &AppState,
    terms_by_id: &BTreeMap<String, &Map<String, Value>>,
) -> Option<EffectiveScopeKey> {
    let intimation = find_linked_publication(task, &state.intimations);
    let mut scope = effective_scope_key(task, intimation)?;

    let process_number = if !task.process.trim().is_empty() {
        task.process.as_str()
    } else {
        extra_str(&task.extra, "processNumber")
    };
    if let Some(proc_item) =
        process_for_record(&state.processes, task.process_id.as_deref(), process_number)
    {
        if proc_item.capture_suppressed || has_malformed_scope_extra(&proc_item.extra) {
            return None;
        }
        let proc_ws = proc_item
            .workspace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| extra_str(&proc_item.extra, "workspaceId"));
        scope = merge_scope_with_workspace(scope, proc_ws)?;
        if is_private_scope(
            proc_item.scope.as_deref(),
            proc_item.private_owner_user_id.as_deref(),
            proc_item.owner_user_id.as_deref(),
        ) {
            let proc_owner = private_owner_of(
                proc_item.private_owner_user_id.as_deref(),
                proc_item.owner_user_id.as_deref(),
            )
            .or_else(|| {
                let creator = extra_str(&proc_item.extra, "createdByUserId");
                (!creator.is_empty()).then(|| creator.to_string())
            })?;
            match &scope {
                EffectiveScopeKey::Private(_, owner) if *owner == proc_owner => {}
                _ => return None,
            }
        }
    }

    scope = check_monitored_terms_scope(&task.extra, terms_by_id, scope)?;
    if let Some(pub_item) = intimation {
        scope = check_monitored_terms_scope(&pub_item.extra, terms_by_id, scope)?;
    }
    Some(scope)
}

fn publication_scope_key(publication: &Publicacao) -> Option<EffectiveScopeKey> {
    if publication.capture_suppressed || has_malformed_scope_extra(&publication.extra) {
        return None;
    }
    let ws = extra_str(&publication.extra, "workspaceId").to_string();
    let is_priv = is_private_scope(
        publication.scope.as_deref(),
        publication.private_owner_user_id.as_deref(),
        publication.owner_user_id.as_deref(),
    );
    if !is_priv {
        return Some(EffectiveScopeKey::Office(ws));
    }
    let owner = private_owner_of(
        publication.private_owner_user_id.as_deref(),
        publication.owner_user_id.as_deref(),
    )
    .or_else(|| {
        let creator = extra_str(&publication.extra, "createdByUserId");
        (!creator.is_empty()).then(|| creator.to_string())
    })?;
    Some(EffectiveScopeKey::Private(ws, owner))
}

/// Verifica se duas tarefas (e suas publicações vinculadas, quando houver)
/// pertencem exatamente ao mesmo escopo isolado (mesmo workspace, ambas
/// `office` ou ambas `private` com o mesmo dono explícito, e sem supressão).
pub fn tasks_share_isolated_scope(
    a: &Tarefa,
    intimation_a: Option<&Publicacao>,
    b: &Tarefa,
    intimation_b: Option<&Publicacao>,
) -> bool {
    match (
        effective_scope_key(a, intimation_a),
        effective_scope_key(b, intimation_b),
    ) {
        (Some(scope_a), Some(scope_b)) => scope_a == scope_b,
        _ => false,
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn task_is_absorbed(task: &Tarefa) -> bool {
    match task.extra.get("absorbedInto") {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::String(s)) => !s.trim().is_empty(),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(_) => true,
    }
}

fn is_live_task(task: &Tarefa) -> bool {
    if task.id.trim().is_empty() || !task.active || task.capture_suppressed {
        return false;
    }
    if task_is_absorbed(task) {
        return false;
    }
    task.status.trim() != "concluida"
}

fn publication_key_of(task: &Tarefa) -> &str {
    for candidate in [
        task.source_intimation_id.as_deref(),
        task.intimation_id.as_deref(),
        task.publication_id.as_deref(),
    ] {
        let value = opt_trimmed(candidate);
        if !value.is_empty() {
            return value;
        }
    }
    ""
}

fn process_digits_of(task: &Tarefa) -> String {
    let from_process = digits_only(&task.process);
    if !from_process.is_empty() {
        return from_process;
    }
    digits_only(extra_str(&task.extra, "processNumber"))
}

fn timestamp_ms_of_task(task: &Tarefa) -> i64 {
    let updated = extra_str(&task.extra, "updatedAt");
    let raw = if !updated.is_empty() {
        updated
    } else {
        extra_str(&task.extra, "createdAt")
    };
    parse_iso_timestamp_ms(raw).unwrap_or(0)
}

fn pair_key(id_a: &str, id_b: &str) -> String {
    if id_a <= id_b {
        format!("{id_a}|{id_b}")
    } else {
        format!("{id_b}|{id_a}")
    }
}

fn value_map_has_secret(extra: &Map<String, Value>) -> bool {
    extra_is_secret(extra)
        || extra
            .get("nivelSigilo")
            .and_then(Value::as_f64)
            .is_some_and(|n| n > 0.0)
}

fn side_is_secret(task: &Tarefa, intimation: Option<&Publicacao>) -> bool {
    value_map_has_secret(&task.extra)
        || intimation.is_some_and(|p| publication_is_secret(p) || value_map_has_secret(&p.extra))
}

fn safe_act_label(task: &Tarefa, secret: bool) -> String {
    if secret {
        return SEGREDO_PLACEHOLDER.to_string();
    }
    source_act_label(None, Some(task))
}

fn side_text(task: &Tarefa, secret: bool, act_label: &str) -> String {
    let titulo_raw = task.title.trim();
    let titulo = if titulo_raw.is_empty() {
        "sem título"
    } else if secret {
        SEGREDO_PLACEHOLDER
    } else {
        titulo_raw
    };
    let desc_raw = task.description.trim();
    let desc_buf;
    let descricao = if desc_raw.is_empty() {
        "sem descrição"
    } else if secret {
        SEGREDO_PLACEHOLDER
    } else {
        desc_buf = truncate_chars(desc_raw, SIDE_TEXT_LIMIT);
        desc_buf.as_str()
    };
    let ato = if act_label.is_empty() {
        "não informado"
    } else {
        act_label
    };
    let prazo = opt_trimmed(task.deadline.as_deref());
    let prazo_label = if prazo.is_empty() { "sem prazo" } else { prazo };
    let prazo_fonte = opt_trimmed(task.source_reported_deadline_at.as_deref());
    let prazo_fonte_label = if prazo_fonte.is_empty() {
        "não informado"
    } else {
        prazo_fonte
    };
    let prazo_fatal = opt_trimmed(task.fatal_deadline.as_deref());
    let prazo_fatal_label = if prazo_fatal.is_empty() {
        "não informado"
    } else {
        prazo_fatal
    };
    let fonte = extra_str(&task.extra, "source");
    let fonte_label = if fonte.is_empty() {
        "não informada"
    } else {
        fonte
    };
    let situacao = task.status.trim();
    let situacao_label = if situacao.is_empty() {
        "não informada"
    } else {
        situacao
    };
    let responsavel = if opt_trimmed(task.responsible.as_deref()).is_empty() {
        "não definido"
    } else {
        "definido"
    };
    let criada_em = extra_str(&task.extra, "createdAt");
    [
        format!("ato: {ato}"),
        format!("título: {titulo}"),
        format!("descrição: {descricao}"),
        format!("prazo: {prazo_label}"),
        format!("prazo declarado pela fonte: {prazo_fonte_label}"),
        format!("prazo fatal: {prazo_fatal_label}"),
        format!("fonte: {fonte_label}"),
        format!("situação: {situacao_label}"),
        format!("responsável: {responsavel}"),
        format!("criada em: {criada_em}"),
    ]
    .join("\n")
}

/// Chave SHA-256 do inteiro teor da publicação quando completo e não sigiloso.
///
/// Espelha `completePublicationTextKey` do Senda:
/// - exige comprimento entre 80 e 199.999 caracteres;
/// - ignora texto truncado (`...` ou `…`);
/// - ignora aviso de `"processo sigiloso"` ou `"conteúdo indisponível"`.
pub fn complete_publication_text_key(intimation: Option<&Publicacao>) -> String {
    let Some(pub_item) = intimation else {
        return String::new();
    };
    if publication_is_secret(pub_item) || value_map_has_secret(&pub_item.extra) {
        return String::new();
    }
    let value = extra_str(&pub_item.extra, "fullText");
    let char_len = value.chars().count();
    if !(80..200_000).contains(&char_len) || value.ends_with("...") || value.ends_with('…') {
        return String::new();
    }
    let normalized = strip_accents_lowercase(value);
    if normalized.contains("processo sigiloso") || normalized.contains("conteudo indisponivel") {
        return String::new();
    }
    let collapsed = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let digest = Sha256::digest(collapsed.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Motivo pelo qual uma tarefa nunca pode ser absorvida sozinha.
/// Retorna string vazia (`""`) quando elegível.
pub fn task_autonomy_blocker(task: &Tarefa, intimation: Option<&Publicacao>) -> &'static str {
    if task_is_absorbed(task) {
        return "sem-prazo-da-fonte";
    }
    if !is_source_deadline_task(task, intimation) {
        return "sem-prazo-da-fonte";
    }
    if !has_source_owned_deadline(task) {
        return "prazo-humano";
    }
    if !opt_trimmed(task.fatal_deadline.as_deref()).is_empty() {
        return "prazo-fatal-humano";
    }
    if !is_untouched_source_task(task) {
        return "curadoria-humana";
    }
    ""
}

/// Dono determinístico do par: prevalece a declaração de fonte mais recente
/// via [`task_source_freshness_ms`], nunca a preferência do classificador.
pub fn task_pair_keeper<'a>(
    a: &'a Tarefa,
    b: &'a Tarefa,
    intimation_a: Option<&Publicacao>,
    intimation_b: Option<&Publicacao>,
) -> &'a Tarefa {
    if task_source_freshness_ms(a, intimation_a) >= task_source_freshness_ms(b, intimation_b) {
        a
    } else {
        b
    }
}

/// Monta os pares candidatos de tarefas vivas do mesmo processo (20 dígitos)
/// e **mesmo escopo isolado** cujas publicações de origem diferem (ou estão
/// ausentes), em ordem determinística.
///
/// Tarefas privadas de donos distintos, privadas vs. escritório, sem dono,
/// suprimidas ou de workspaces distintos nunca são pareadas. O particionamento
/// por `(process_key, scope_key)` isola o limite [`TASKS_PER_PROCESS`] (100)
/// por balde, mas os tetos globais de pares (`MAX_CANDIDATE_PAIRS`, `limit` e
/// o indicador `truncated`) abrangem toda a lista recebida caso o chamador
/// forneça tarefas não projetadas de múltiplos escopos.
#[allow(clippy::type_complexity)]
pub fn plan_task_duplicate_candidate_pairs<'a>(
    tasks: &'a [Tarefa],
    intimation_of: Option<&dyn Fn(&Tarefa) -> Option<&'a Publicacao>>,
    is_reviewed: Option<&dyn Fn(&TaskDuplicateCandidatePair) -> bool>,
    limit: usize,
) -> TaskDuplicateCandidatePlan {
    let mut intimations_cache: Vec<Option<&'a Publicacao>> = Vec::with_capacity(tasks.len());
    let mut text_keys_cache: Vec<String> = Vec::with_capacity(tasks.len());
    let mut buckets: BTreeMap<(String, EffectiveScopeKey), Vec<usize>> = BTreeMap::new();

    for (idx, task) in tasks.iter().enumerate() {
        let intimation = intimation_of.and_then(|resolver| resolver(task));
        let key = complete_publication_text_key(intimation);
        intimations_cache.push(intimation);
        text_keys_cache.push(key);
        if !is_live_task(task) {
            continue;
        }
        let process_key = process_digits_of(task);
        if process_key.len() != 20 {
            continue;
        }
        let Some(scope_key) = effective_scope_key(task, intimation) else {
            continue;
        };
        buckets
            .entry((process_key, scope_key))
            .or_default()
            .push(idx);
    }

    let mut candidatos: Vec<TaskDuplicateCandidatePair> = Vec::new();
    let mut truncated = false;

    for ((process_key, _scope_key), mut indices) in buckets {
        // Propaga segredo de justiça para todo o balde antes do corte de TASKS_PER_PROCESS.
        let bucket_secret = indices
            .iter()
            .any(|&idx| side_is_secret(&tasks[idx], intimations_cache[idx]));
        if indices.len() > TASKS_PER_PROCESS {
            truncated = true;
        }
        indices.sort_by(|&left, &right| {
            timestamp_ms_of_task(&tasks[right])
                .cmp(&timestamp_ms_of_task(&tasks[left]))
                .then_with(|| tasks[left].id.cmp(&tasks[right].id))
        });
        indices.truncate(TASKS_PER_PROCESS);

        for i in 0..indices.len() {
            for j in (i + 1)..indices.len() {
                let idx_a = indices[i];
                let idx_b = indices[j];
                let a = &tasks[idx_a];
                let b = &tasks[idx_b];
                if a.id == b.id {
                    continue;
                }
                let pub_a = publication_key_of(a);
                let pub_b = publication_key_of(b);
                if !pub_a.is_empty() && pub_a == pub_b {
                    continue;
                }
                if candidatos.len() >= MAX_CANDIDATE_PAIRS {
                    truncated = true;
                    break;
                }
                let a_key = if bucket_secret {
                    ""
                } else {
                    text_keys_cache[idx_a].as_str()
                };
                let b_key = if bucket_secret {
                    ""
                } else {
                    text_keys_cache[idx_b].as_str()
                };
                let same_document = !a_key.is_empty() && a_key == b_key;
                let a_deadline = opt_trimmed(a.deadline.as_deref());
                let b_deadline = opt_trimmed(b.deadline.as_deref());
                let same_deadline = !a_deadline.is_empty() && a_deadline == b_deadline;
                let a_title_raw = a.title.trim();
                let b_title_raw = b.title.trim();
                let secret_a = bucket_secret;
                let secret_b = bucket_secret;
                let same_title = !bucket_secret
                    && !a_title_raw.is_empty()
                    && a_title_raw.to_lowercase() == b_title_raw.to_lowercase();
                let a_act_label = safe_act_label(a, secret_a);
                let b_act_label = safe_act_label(b, secret_b);
                let a_title = if secret_a && !a_title_raw.is_empty() {
                    SEGREDO_PLACEHOLDER.to_string()
                } else {
                    truncate_chars(a_title_raw, 120)
                };
                let b_title = if secret_b && !b_title_raw.is_empty() {
                    SEGREDO_PLACEHOLDER.to_string()
                } else {
                    truncate_chars(b_title_raw, 120)
                };
                let same_doc_note = if same_document {
                    "\n\nO texto integral da publicação é idêntico nos dois registros."
                } else {
                    ""
                };
                let text = format!(
                    "LEITURA A (tarefa {})\n{}\n\nLEITURA B (tarefa {})\n{}{}",
                    a.id.trim(),
                    side_text(a, secret_a, &a_act_label),
                    b.id.trim(),
                    side_text(b, secret_b, &b_act_label),
                    same_doc_note
                );
                let priority = (if same_document { 4 } else { 0 })
                    + (if same_deadline { 2 } else { 0 })
                    + (if same_title { 1 } else { 0 });
                let mut candidate = TaskDuplicateCandidatePair {
                    key: pair_key(&a.id, &b.id),
                    a_id: a.id.clone(),
                    b_id: b.id.clone(),
                    process_key: process_key.clone(),
                    a_title,
                    b_title,
                    a_act_label,
                    b_act_label,
                    publication_fingerprint: format!("{a_key}|{b_key}"),
                    text,
                    priority,
                    reviewed: false,
                };
                if let Some(check) = is_reviewed {
                    candidate.reviewed = check(&candidate);
                }
                candidatos.push(candidate);
            }
            if candidatos.len() >= MAX_CANDIDATE_PAIRS {
                break;
            }
        }
        if candidatos.len() >= MAX_CANDIDATE_PAIRS {
            break;
        }
    }

    candidatos.sort_by(|left, right| {
        left.reviewed
            .cmp(&right.reviewed)
            .then_with(|| Reverse(left.priority).cmp(&Reverse(right.priority)))
            .then_with(|| left.key.cmp(&right.key))
    });

    let size = if limit == 0 {
        TASK_DUPLICATE_REVIEW_PAIR_LIMIT
    } else {
        limit
    };
    let capped_size = size.min(TASK_DUPLICATE_CANDIDATE_LIMIT);
    let final_truncated =
        truncated || candidatos.len() >= MAX_CANDIDATE_PAIRS || candidatos.len() > capped_size;
    candidatos.truncate(capped_size);
    TaskDuplicateCandidatePlan {
        pairs: candidatos,
        truncated: final_truncated,
    }
}

/// Planeja absorções autônomas a partir dos vereditos sem mutar estado.
///
/// Falha fechada para `NaN`, par inválido/reflexivo, escopo privado ou
/// workspace incompatível, confiança abaixo do limiar, tarefa ausente,
/// qualquer curadoria humana (no lado absorvido ou no dono) e excedentes
/// acima de `limit`.
#[allow(clippy::type_complexity)]
pub fn plan_task_auto_absorptions<'a>(
    tasks: &'a [Tarefa],
    verdicts: &[TaskDuplicateVerdict],
    threshold: f64,
    limit: usize,
    intimation_of: Option<&dyn Fn(&Tarefa) -> Option<&'a Publicacao>>,
) -> TaskAutoAbsorptionPlan {
    let by_id: BTreeMap<&str, &Tarefa> = tasks
        .iter()
        .filter(|task| !task.id.is_empty())
        .map(|task| (task.id.as_str(), task))
        .collect();
    let mut elegiveis: Vec<TaskAutoAbsorption> = Vec::new();
    let mut kept: Vec<TaskAutoAbsorptionKept> = Vec::new();

    for verdict in verdicts {
        let key = verdict.key.trim().to_string();
        let a_id = verdict.a_id.as_str();
        let b_id = verdict.b_id.as_str();
        let confidence = if verdict.confidence.is_finite() {
            verdict.confidence
        } else {
            0.0
        };
        let veredito = verdict.verdict.trim();
        if a_id.is_empty() || b_id.is_empty() || a_id == b_id {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: None,
                b_id: None,
                motivo: "par-invalido".to_string(),
                confidence: None,
            });
            continue;
        }
        if veredito != "mesma" {
            let motivo = if veredito == "diferente" {
                "evento-distinto"
            } else {
                "incerto"
            };
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: motivo.to_string(),
                confidence: None,
            });
            continue;
        }
        if !threshold.is_finite() || confidence < threshold {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: "abaixo-do-limiar".to_string(),
                confidence: Some(confidence),
            });
            continue;
        }
        let (Some(&a), Some(&b)) = (by_id.get(a_id), by_id.get(b_id)) else {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: "tarefa-ausente".to_string(),
                confidence: None,
            });
            continue;
        };
        let int_a = intimation_of.and_then(|resolver| resolver(a));
        let int_b = intimation_of.and_then(|resolver| resolver(b));
        if !tasks_share_isolated_scope(a, int_a, b, int_b) {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: "escopo-incompativel".to_string(),
                confidence: Some(confidence),
            });
            continue;
        }
        let pa = process_digits_of(a);
        let pb = process_digits_of(b);
        if pa.len() != 20 || pa != pb {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: "processo-distinto".to_string(),
                confidence: Some(confidence),
            });
            continue;
        }
        let keeper = task_pair_keeper(a, b, int_a, int_b);
        let (absorbed, keeper_int, absorbed_int) = if std::ptr::eq(keeper, a) {
            (b, int_a, int_b)
        } else {
            (a, int_b, int_a)
        };
        let motivo = task_autonomy_blocker(absorbed, absorbed_int);
        if !motivo.is_empty() {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: motivo.to_string(),
                confidence: Some(confidence),
            });
            continue;
        }
        if !task_autonomy_blocker(keeper, keeper_int).is_empty() {
            kept.push(TaskAutoAbsorptionKept {
                key,
                a_id: Some(a_id.to_string()),
                b_id: Some(b_id.to_string()),
                motivo: "dono-com-curadoria".to_string(),
                confidence: Some(confidence),
            });
            continue;
        }
        elegiveis.push(TaskAutoAbsorption {
            key,
            keeper_id: keeper.id.clone(),
            absorbed_id: absorbed.id.clone(),
            confidence,
            reason: ABSORB_REASON_AUTONOMOUS.to_string(),
            detail: truncate_chars(verdict.reason.trim(), 200),
        });
    }

    elegiveis.sort_by(|left, right| {
        right
            .confidence
            .total_cmp(&left.confidence)
            .then_with(|| left.key.cmp(&right.key))
    });

    let capped = limit.min(elegiveis.len());
    let overflow = elegiveis.split_off(capped);
    for excedente in overflow {
        kept.push(TaskAutoAbsorptionKept {
            key: excedente.key,
            a_id: Some(excedente.keeper_id),
            b_id: Some(excedente.absorbed_id),
            motivo: "teto-da-execucao".to_string(),
            confidence: Some(excedente.confidence),
        });
    }

    TaskAutoAbsorptionPlan {
        absorptions: elegiveis,
        kept,
        threshold,
        limit,
    }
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
    if history.len() > HISTORY_LIMIT {
        let drop_count = history.len() - HISTORY_LIMIT;
        history.drain(0..drop_count);
    }
    task.extra.insert("history".into(), Value::Array(history));
}

fn audit_slug(value: &str) -> String {
    let out: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if out.is_empty() {
        "0".to_string()
    } else {
        out
    }
}

fn tail_chars(value: &str, count: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    let start = chars.len().saturating_sub(count);
    chars[start..].iter().collect()
}

/// Aplica absorção reversível de tarefas repetidas de um grupo no keeper
/// escolhido, com histórico nos dois lados, remendo de vínculos somente nas
/// publicações do **mesmo escopo isolado** e entrada de auditoria sem PII.
///
/// Tarefas com escopo privado/dono/workspace incompatível ou suprimidas são
/// recusadas silenciosamente e nunca são absorvidas.
pub fn apply_task_group_consolidation(
    state: &mut AppState,
    keeper_id: &str,
    loser_ids: &[String],
    actor: &str,
    now_iso: &str,
    reason: &str,
    decision: &str,
) -> TaskGroupConsolidationOutcome {
    let automatica = decision == "automatica";
    let rotulo_decisao = if automatica {
        "por decisão autônoma do Atrium IA"
    } else {
        "por decisão humana"
    };
    let ator = {
        let clean = actor.trim();
        if clean.is_empty() {
            "Revisão humana".to_string()
        } else {
            truncate_chars(clean, 100)
        }
    };
    let absorb_reason = {
        let clean = reason.trim();
        if clean.is_empty() {
            DEFAULT_GROUP_CONSOLIDATION_REASON.to_string()
        } else {
            clean.to_string()
        }
    };

    let Some(keeper_index) = state.tasks.iter().position(|t| t.id == keeper_id) else {
        return TaskGroupConsolidationOutcome {
            changed: false,
            absorbed: Vec::new(),
            audit_entries: Vec::new(),
            undo: Vec::new(),
            reason: Some("keeper-indisponivel".to_string()),
        };
    };
    if keeper_id.is_empty()
        || task_is_absorbed(&state.tasks[keeper_index])
        || !state.tasks[keeper_index].active
        || state.tasks[keeper_index].capture_suppressed
    {
        return TaskGroupConsolidationOutcome {
            changed: false,
            absorbed: Vec::new(),
            audit_entries: Vec::new(),
            undo: Vec::new(),
            reason: Some("keeper-indisponivel".to_string()),
        };
    }

    let terms_by_id: BTreeMap<String, &Map<String, Value>> = state
        .terms
        .iter()
        .filter_map(Value::as_object)
        .filter_map(|map| {
            let id = extra_str(map, "id");
            (!id.is_empty()).then(|| (id.to_ascii_lowercase(), map))
        })
        .collect();

    let keeper_scope =
        effective_task_scope_in_state(&state.tasks[keeper_index], state, &terms_by_id);
    let Some(keeper_scope) = keeper_scope else {
        return TaskGroupConsolidationOutcome {
            changed: false,
            absorbed: Vec::new(),
            audit_entries: Vec::new(),
            undo: Vec::new(),
            reason: Some("keeper-indisponivel".to_string()),
        };
    };

    let mut index_by_id: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, task) in state.tasks.iter().enumerate() {
        if !task.id.is_empty() {
            index_by_id.entry(task.id.clone()).or_insert(idx);
        }
    }

    let mut absorbed: Vec<String> = Vec::new();
    let mut link_rewrites: BTreeMap<String, String> = BTreeMap::new();

    for target in loser_ids {
        let alvo = target.as_str();
        if alvo.is_empty() || alvo == keeper_id {
            continue;
        }
        let Some(&loser_index) = index_by_id.get(alvo) else {
            continue;
        };
        if task_is_absorbed(&state.tasks[loser_index])
            || !state.tasks[loser_index].active
            || state.tasks[loser_index].capture_suppressed
        {
            continue;
        }
        let loser_scope =
            effective_task_scope_in_state(&state.tasks[loser_index], state, &terms_by_id);
        if loser_scope.as_ref() != Some(&keeper_scope) {
            continue;
        }

        let prazo_anterior = opt_trimmed(state.tasks[loser_index].deadline.as_deref()).to_string();
        let prazo_label = if prazo_anterior.is_empty() {
            "sem prazo"
        } else {
            prazo_anterior.as_str()
        };

        {
            let loser = &mut state.tasks[loser_index];
            loser
                .extra
                .insert("absorbedInto".into(), Value::String(keeper_id.to_string()));
            loser
                .extra
                .insert("absorbedAt".into(), Value::String(now_iso.to_string()));
            loser
                .extra
                .insert("absorbReason".into(), Value::String(absorb_reason.clone()));
            loser
                .extra
                .insert("absorbedBy".into(), Value::String(ator.clone()));
            loser.active = false;
            loser
                .extra
                .insert("updatedAt".into(), Value::String(now_iso.to_string()));
            let loser_action = format!(
                "Tarefa repetida absorvida pela oficial {keeper_id} {rotulo_decisao} (desfazer disponível)"
            );
            push_history(loser, now_iso, &loser_action, &ator);
        }

        {
            let keeper = &mut state.tasks[keeper_index];
            let keeper_action = format!(
                "Absorveu a tarefa repetida {alvo} (prazo anterior {prazo_label}) {rotulo_decisao}"
            );
            push_history(keeper, now_iso, &keeper_action, &ator);
            keeper
                .extra
                .insert("updatedAt".into(), Value::String(now_iso.to_string()));
        }

        absorbed.push(alvo.to_string());
        link_rewrites.insert(alvo.to_string(), keeper_id.to_string());
    }

    if absorbed.is_empty() {
        return TaskGroupConsolidationOutcome {
            changed: false,
            absorbed: Vec::new(),
            audit_entries: Vec::new(),
            undo: Vec::new(),
            reason: Some("nada-a-absorver".to_string()),
        };
    }

    for intimation in &mut state.intimations {
        if publication_scope_key(intimation).as_ref() != Some(&keeper_scope) {
            continue;
        }
        let mut next: Vec<String> = Vec::new();
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut touched = false;
        for id in &intimation.linked_task_ids {
            if let Some(rewrite) = link_rewrites.get(id.as_str()) {
                if seen.insert(rewrite.clone()) {
                    next.push(rewrite.clone());
                }
                touched = true;
            } else if seen.insert(id.clone()) {
                next.push(id.clone());
            }
        }
        if touched {
            intimation.linked_task_ids = next;
        }
        if let Some(task_id) = intimation
            .extra
            .get("taskId")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            if let Some(rewrite) = link_rewrites.get(task_id.as_str()) {
                intimation
                    .extra
                    .insert("taskId".into(), Value::String(rewrite.clone()));
            }
        }
    }

    let action = if automatica {
        "Tarefas repetidas consolidadas automaticamente pelo Atrium IA"
    } else {
        "Tarefas repetidas consolidadas por decisão humana"
    };
    let detail = truncate_chars(
        &format!(
            "Oficial {keeper_id} absorveu {} (absorção reversível, com histórico nos dois lados)",
            absorbed.join(", ")
        ),
        500,
    );
    let mut entry = Map::new();
    entry.insert(
        "id".into(),
        Value::String(format!(
            "aud-tarefa-repetida-{}-{}",
            audit_slug(now_iso),
            tail_chars(keeper_id, 6)
        )),
    );
    entry.insert("at".into(), Value::String(now_iso.to_string()));
    entry.insert("action".into(), Value::String(action.to_string()));
    entry.insert("detail".into(), Value::String(detail));
    entry.insert("actor".into(), Value::String(ator));
    match &keeper_scope {
        EffectiveScopeKey::Office(ws) => {
            if !ws.is_empty() {
                entry.insert("workspaceId".into(), Value::String(ws.clone()));
            }
        }
        EffectiveScopeKey::Private(ws, owner) => {
            if !ws.is_empty() {
                entry.insert("workspaceId".into(), Value::String(ws.clone()));
            }
            entry.insert("scope".into(), Value::String("private".to_string()));
            entry.insert("privateOwnerUserId".into(), Value::String(owner.clone()));
        }
    }

    let undo = absorbed
        .iter()
        .map(|id| (id.clone(), keeper_id.to_string()))
        .collect();

    TaskGroupConsolidationOutcome {
        changed: true,
        absorbed,
        audit_entries: vec![Value::Object(entry)],
        undo,
        reason: None,
    }
}

/// Desfaz uma consolidação de tarefa repetida: devolve a tarefa absorvida ao
/// fluxo ativo e registra o ato no histórico.
pub fn undo_task_group_consolidation(
    state: &mut AppState,
    absorbed_id: &str,
    actor: &str,
    now_iso: &str,
) -> TaskGroupUndoOutcome {
    if absorbed_id.trim().is_empty() {
        return TaskGroupUndoOutcome {
            changed: false,
            id: None,
            keeper_id: None,
        };
    }
    let Some(alvo) = state.tasks.iter_mut().find(|task| task.id == absorbed_id) else {
        return TaskGroupUndoOutcome {
            changed: false,
            id: None,
            keeper_id: None,
        };
    };
    let keeper_id = extra_str(&alvo.extra, "absorbedInto").to_string();
    if keeper_id.is_empty() {
        return TaskGroupUndoOutcome {
            changed: false,
            id: None,
            keeper_id: None,
        };
    }
    let ator = {
        let clean = actor.trim();
        if clean.is_empty() {
            "Revisão humana".to_string()
        } else {
            truncate_chars(clean, 100)
        }
    };
    alvo.extra.remove("absorbedInto");
    alvo.extra.remove("absorbedAt");
    alvo.extra.remove("absorbReason");
    alvo.extra.remove("absorbedBy");
    alvo.active = true;
    alvo.extra
        .insert("updatedAt".into(), Value::String(now_iso.to_string()));
    let action = format!(
        "Absorção desfeita: a tarefa voltou ao fluxo (não é mais a absorvida pela oficial {keeper_id})"
    );
    push_history(alvo, now_iso, &action, &ator);
    TaskGroupUndoOutcome {
        changed: true,
        id: Some(absorbed_id.to_string()),
        keeper_id: Some(keeper_id),
    }
}
