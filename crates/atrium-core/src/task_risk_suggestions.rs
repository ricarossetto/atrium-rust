//! Sugestão assistiva de risco de estouro por tarefa.
//!
//! Portado de `lib/tasks/task-risk-suggestions.mjs` do Senda. Arquivo
//! **derivado** por workspace (`task-risk.json`), nunca oficial e nunca fonte
//! de verdade. Puro: não lê disco, rede nem estado oficial; o chamador injeta
//! o texto já redigido e a função de hash. A sugestão nunca cria, altera ou
//! infere prazo — apenas prioriza o que já existe.
//!
//! Elegibilidade: tarefa aberta (fora de `concluida`/`cancelada`) com `id` e
//! algum texto. O cliente nunca entra no texto enviado ao classificador.

use crate::entities::Tarefa;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do arquivo derivado de risco.
pub const TASK_RISK_VERSION: u64 = 1;
/// Teto de entradas persistidas no derivado.
pub const TASK_RISK_LIMIT: usize = 500;
/// Teto de alvos por lote.
pub const TASK_RISK_BATCH_LIMIT: usize = 50;

const TERMINAL_STATUSES: [&str; 2] = ["concluida", "cancelada"];

fn js_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0),
        Some(Value::String(text)) => !text.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

fn js_string(value: &Value) -> String {
    match value {
        Value::Null => "null".into(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(|item| match item {
                Value::Null => String::new(),
                other => js_string(other),
            })
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(_) => "[object Object]".into(),
    }
}

fn js_or_string(value: Option<&Value>) -> String {
    if js_truthy(value) {
        value.map(js_string).unwrap_or_default()
    } else {
        String::new()
    }
}

fn js_number(value: Option<&Value>) -> f64 {
    let parsed = match value {
        None | Some(Value::Null) => 0.0,
        Some(Value::Bool(true)) => 1.0,
        Some(Value::Bool(false)) => 0.0,
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => text.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if parsed.is_finite() {
        parsed
    } else {
        0.0
    }
}

fn clean_entry(entry: &Value, at: Option<&str>) -> Value {
    let given_at = js_or_string(entry.get("at"));
    let resolved_at = if !given_at.is_empty() {
        given_at
    } else {
        at.unwrap_or("").to_string()
    };
    let mut map = Map::new();
    map.insert(
        "risk".into(),
        Value::String(js_or_string(entry.get("risk"))),
    );
    map.insert(
        "riskConfidence".into(),
        Value::from(js_number(entry.get("riskConfidence"))),
    );
    let action = js_or_string(entry.get("action"));
    map.insert(
        "action".into(),
        Value::String(if action.is_empty() {
            "abstain".into()
        } else {
            action
        }),
    );
    map.insert(
        "reason".into(),
        Value::String(js_or_string(entry.get("reason"))),
    );
    map.insert(
        "payloadHash".into(),
        Value::String(js_or_string(entry.get("payloadHash"))),
    );
    map.insert("at".into(), Value::String(resolved_at));
    Value::Object(map)
}

fn normalize_entries(raw: Option<&Value>) -> Map<String, Value> {
    let mut entries = Map::new();
    let Some(source) = raw
        .and_then(|value| value.get("entries"))
        .and_then(Value::as_object)
    else {
        return entries;
    };
    for (id, entry) in source {
        if entry.is_object() || entry.is_array() {
            entries.insert(id.clone(), clean_entry(entry, None));
        }
    }
    entries
}

/// Normaliza o derivado de risco (descarta entradas inválidas e completa a
/// forma de cada entrada).
pub fn normalize_task_risk_store(value: Option<&Value>) -> Value {
    let raw = value.filter(|value| value.is_object() || value.is_array());
    let generated_at = raw
        .map(|value| js_or_string(value.get("generatedAt")))
        .unwrap_or_default();
    let mut out = Map::new();
    out.insert("version".into(), Value::from(TASK_RISK_VERSION));
    out.insert("generatedAt".into(), Value::String(generated_at));
    out.insert("entries".into(), Value::Object(normalize_entries(raw)));
    Value::Object(out)
}

fn string_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Atualiza (ou cria) a entrada de risco de uma tarefa e respeita o teto de
/// [`TASK_RISK_LIMIT`], removendo primeiro as mais antigas por `at`.
pub fn upsert_task_risk_entry(store: Option<&Value>, id: &str, entry: &Value, now: &str) -> Value {
    let current = normalize_task_risk_store(store);
    let mut entries = current
        .get("entries")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    entries.insert(id.to_string(), clean_entry(entry, Some(now)));
    if entries.len() > TASK_RISK_LIMIT {
        let mut ids: Vec<String> = entries.keys().cloned().collect();
        ids.sort_by(|left, right| {
            let at_left = entries
                .get(left)
                .map(|entry| string_field(entry, "at"))
                .unwrap_or("");
            let at_right = entries
                .get(right)
                .map(|entry| string_field(entry, "at"))
                .unwrap_or("");
            at_left.cmp(at_right)
        });
        let excess = ids.len() - TASK_RISK_LIMIT;
        for stale in ids.into_iter().take(excess) {
            entries.remove(&stale);
        }
    }
    let mut out = Map::new();
    out.insert("version".into(), Value::from(TASK_RISK_VERSION));
    out.insert("generatedAt".into(), Value::String(now.into()));
    out.insert("entries".into(), Value::Object(entries));
    Value::Object(out)
}

/// Remove entradas de tarefas que não existem mais em `valid_ids`.
pub fn prune_task_risk_store(store: Option<&Value>, valid_ids: &[String]) -> Value {
    let mut next = normalize_task_risk_store(store);
    let keep: std::collections::HashSet<&str> = valid_ids.iter().map(String::as_str).collect();
    if keep.is_empty() {
        return next;
    }
    let Some(entries) = next.get_mut("entries").and_then(Value::as_object_mut) else {
        return next;
    };
    let mut removed = 0usize;
    let ids: Vec<String> = entries.keys().cloned().collect();
    for id in ids {
        if !keep.contains(id.as_str()) {
            entries.remove(&id);
            removed += 1;
        }
    }
    if let Some(map) = next.as_object_mut() {
        map.insert("removed".into(), Value::from(removed));
    }
    next
}

fn task_absorbed(task: &Tarefa) -> bool {
    js_truthy(task.extra.get("absorbedInto"))
}

fn time_logs_minutes(task: &Tarefa) -> f64 {
    let Some(logs) = task.extra.get("timeLogs").and_then(Value::as_array) else {
        return 0.0;
    };
    logs.iter().map(|log| js_number(log.get("minutes"))).sum()
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn task_title(task: &Tarefa) -> &str {
    task.title.trim()
}

/// Texto comparado: a tarefa como está (situação + prazos existentes). Datas
/// entram apenas como leitura — o modelo não cria prazo.
pub fn task_risk_text(task: &Tarefa) -> String {
    let title = task_title(task);
    let title_text = if title.is_empty() {
        "sem título"
    } else {
        title
    };
    let status = task.status.trim();
    let status_text = if status.is_empty() {
        "não informada"
    } else {
        status
    };
    let priority = task.priority.trim();
    let priority_text = if priority.is_empty() {
        "normal"
    } else {
        priority
    };
    let deadline = task.deadline.as_deref().map(str::trim).unwrap_or("");
    let deadline_text = if deadline.is_empty() {
        "sem prazo"
    } else {
        deadline
    };
    let fatal = task.fatal_deadline.as_deref().map(str::trim).unwrap_or("");
    let fatal_text = if fatal.is_empty() {
        "não informado"
    } else {
        fatal
    };
    let source_deadline = task
        .source_reported_deadline_at
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    let source_text = if source_deadline.is_empty() {
        "não informado"
    } else {
        source_deadline
    };
    let responsible = task.responsible.as_deref().map(str::trim).unwrap_or("");
    let responsible_text = if responsible.is_empty() {
        "não definido"
    } else {
        "definido"
    };
    let description = task.description.trim();
    let description_text = if description.is_empty() {
        "sem descrição".to_string()
    } else {
        truncate_chars(description, 600)
    };
    format!(
        "título: {title_text}\nsituação: {status_text}\nprioridade: {priority_text}\nprazo da tarefa: {deadline_text}\nprazo fatal: {fatal_text}\nprazo declarado pela fonte: {source_text}\nresponsável: {responsible_text}\ntempo apontado (min): {}\ndescrição: {description_text}",
        time_logs_minutes(task)
    )
}

/// Elegível: tarefa aberta com `id` e algum texto.
pub fn is_task_risk_eligible(task: &Tarefa) -> bool {
    if task.id.trim().is_empty() {
        return false;
    }
    if task_absorbed(task) || !task.active {
        return false;
    }
    if TERMINAL_STATUSES.contains(&task.status.as_str()) {
        return false;
    }
    !task_title(task).is_empty() || !task.description.trim().is_empty()
}

/// Alvo de classificação de risco pronto para o lote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskRiskTarget {
    /// Identificador da tarefa.
    pub id: String,
    /// Texto redigido comparado.
    pub text: String,
    /// Hash do texto (vazio quando o chamador não injeta hash).
    pub hash: String,
}

/// Tarefas elegíveis cujo hash atual difere do persistido.
pub fn task_risk_pending(
    tasks: &[Tarefa],
    store: Option<&Value>,
    hash_of: Option<&dyn Fn(&str) -> String>,
) -> Vec<TaskRiskTarget> {
    let entries = normalize_entries(store);
    let mut pending = Vec::new();
    for task in tasks {
        if !is_task_risk_eligible(task) {
            continue;
        }
        let text = task_risk_text(task);
        let hash = hash_of.map(|f| f(&text)).unwrap_or_default();
        let id = task.id.as_str();
        if let Some(current) = entries.get(id) {
            if !hash.is_empty() && string_field(current, "payloadHash") == hash {
                continue;
            }
        }
        pending.push(TaskRiskTarget {
            id: id.to_string(),
            text,
            hash,
        });
    }
    pending
}

/// Lote de alvos de risco, respeitando `ids` e o teto de
/// [`TASK_RISK_BATCH_LIMIT`].
pub fn task_risk_targets(
    tasks: &[Tarefa],
    store: Option<&Value>,
    limit: Option<i64>,
    ids: Option<&[String]>,
    hash_of: Option<&dyn Fn(&str) -> String>,
) -> Vec<TaskRiskTarget> {
    let wanted: Option<std::collections::HashSet<&str>> = ids
        .filter(|ids| !ids.is_empty())
        .map(|ids| ids.iter().map(String::as_str).collect());
    let size = match limit {
        None | Some(0) => TASK_RISK_BATCH_LIMIT,
        Some(value) => value.min(TASK_RISK_BATCH_LIMIT as i64).max(1) as usize,
    };
    let pending = task_risk_pending(tasks, store, hash_of);
    let filtered: Vec<TaskRiskTarget> = match wanted {
        Some(wanted) => pending
            .into_iter()
            .filter(|target| wanted.contains(target.id.as_str()))
            .collect(),
        None => pending,
    };
    filtered.into_iter().take(size).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tarefa(id: &str) -> Tarefa {
        Tarefa {
            id: id.into(),
            title: "Minutar contestação complexa com perícia".into(),
            description: "Peça longa com pedido de perícia.".into(),
            process: "0000101-11.2026.8.21.0001".into(),
            status: "andamento".into(),
            priority: "normal".into(),
            deadline: Some("2026-10-08".into()),
            fatal_deadline: None,
            source_reported_deadline_at: Some("2026-10-08".into()),
            responsible: Some("Advogada Teste".into()),
            active: true,
            ..Default::default()
        }
    }

    #[test]
    fn store_normaliza_limita_e_poda() {
        let mut store = normalize_task_risk_store(Some(&json!({
            "entries": {
                "t1": {"risk": "alto", "riskConfidence": 0.9, "action": "priorizar"},
                "t2": "invalido"
            }
        })));
        store = upsert_task_risk_entry(
            Some(&store),
            "t3",
            &json!({"risk": "baixo"}),
            "2026-09-29T10:00:00Z",
        );
        let entries = store.get("entries").and_then(Value::as_object);
        assert!(entries.is_some_and(|map| map.len() == 2 && map.contains_key("t1")));
        let pruned = prune_task_risk_store(Some(&store), &["t3".into()]);
        assert_eq!(
            pruned
                .get("entries")
                .and_then(Value::as_object)
                .map(|e| e.len()),
            Some(1)
        );
        assert_eq!(pruned.get("removed").and_then(Value::as_u64), Some(1));
    }

    #[test]
    fn texto_nao_inclui_cliente_e_elegivel_requer_aberta() {
        let task = tarefa("t1");
        let text = task_risk_text(&task);
        assert!(text.contains("título: Minutar contestação complexa com perícia"));
        assert!(text.contains("responsável: definido"));
        assert!(is_task_risk_eligible(&task));
        let mut concluded = tarefa("t2");
        concluded.status = "concluida".into();
        assert!(!is_task_risk_eligible(&concluded));
    }

    #[test]
    fn alvo_pulou_mesmo_hash_e_respeita_ids_e_limite() {
        let tasks = vec![tarefa("x1"), tarefa("x2")];
        let hash = |text: &str| format!("h-{}", text.len());
        let targets = task_risk_targets(&tasks, None, Some(1), None, Some(&hash));
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "x1");
        let store = upsert_task_risk_entry(
            None,
            "x1",
            &json!({"risk": "alto", "payloadHash": targets[0].hash}),
            "2026-09-29T10:00:00Z",
        );
        let pending = task_risk_pending(&tasks, Some(&store), Some(&hash));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "x2");
        let only = task_risk_targets(&tasks, None, None, Some(&["x2".to_string()]), Some(&hash));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].id, "x2");
    }

    #[test]
    fn bordas_de_trim_id_absorcao_limite_e_coercao() {
        let mut com_espaco_status = tarefa(" t1 ");
        com_espaco_status.status = "concluida ".into();
        assert!(is_task_risk_eligible(&com_espaco_status));
        let hash = |text: &str| format!("h-{}", text.len());
        let pending = task_risk_pending(&[com_espaco_status.clone()], None, Some(&hash));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, " t1 ", "id do alvo não é trimado");
        let store = upsert_task_risk_entry(
            None,
            " t1 ",
            &json!({"risk": "alto", "payloadHash": pending[0].hash}),
            "2026-09-29T10:00:00Z",
        );
        assert!(task_risk_pending(&[com_espaco_status], Some(&store), Some(&hash)).is_empty());

        for absorbed in [json!(" "), json!(true), json!(1)] {
            let mut task = tarefa("abs");
            task.extra.insert("absorbedInto".into(), absorbed);
            assert!(!is_task_risk_eligible(&task));
        }
        let tasks = vec![tarefa("a"), tarefa("b")];
        let hash = |_text: &str| String::new();
        assert_eq!(
            task_risk_targets(&tasks, None, Some(-5), None, Some(&hash)).len(),
            1
        );
        assert_eq!(
            task_risk_targets(&tasks, None, Some(0), None, Some(&hash)).len(),
            2
        );

        let store = normalize_task_risk_store(Some(&json!({
            "entries": {
                "k": {"risk": 5, "riskConfidence": "0.9", "action": true, "reason": false, "at": 123}
            }
        })));
        let entry = store["entries"]["k"].clone();
        assert_eq!(entry["risk"], "5");
        assert_eq!(entry["riskConfidence"], 0.9);
        assert_eq!(entry["action"], "true");
        assert_eq!(entry["reason"], "");
        assert_eq!(entry["at"], "123");
    }
}
