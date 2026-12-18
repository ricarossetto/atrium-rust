//! Sugestões de triagem assistiva por tarefa.
//!
//! Portado de `lib/tasks/task-triage-suggestions.mjs` do Senda. Arquivo
//! **derivado** por workspace (`task-triage.json`), nunca oficial e nunca fonte
//! de verdade. Puro: não lê disco, rede nem estado oficial; o chamador injeta
//! o texto redigido e a função de hash.
//!
//! Elegibilidade: tarefa aberta (fora de `concluida`/`cancelada`) com `id` e
//! algum texto (título, descrição ou processo). A sugestão nunca cria, move ou
//! conclui tarefa.

use crate::entities::Tarefa;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do arquivo derivado de triagem.
pub const TASK_TRIAGE_VERSION: u64 = 1;
/// Teto de entradas persistidas no derivado.
pub const TASK_TRIAGE_LIMIT: usize = 500;
/// Teto de alvos por lote.
pub const TASK_TRIAGE_BATCH_LIMIT: usize = 50;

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
    let action = js_or_string(entry.get("action"));
    let mut map = Map::new();
    map.insert(
        "category".into(),
        Value::String(js_or_string(entry.get("category"))),
    );
    map.insert(
        "categoryConfidence".into(),
        Value::from(js_number(entry.get("categoryConfidence"))),
    );
    map.insert(
        "urgency".into(),
        Value::String(js_or_string(entry.get("urgency"))),
    );
    map.insert(
        "urgencyConfidence".into(),
        Value::from(js_number(entry.get("urgencyConfidence"))),
    );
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

/// Normaliza o derivado de triagem (descarta entradas inválidas e completa a
/// forma de cada entrada).
pub fn normalize_task_triage_store(value: Option<&Value>) -> Value {
    let raw = value.filter(|value| value.is_object() || value.is_array());
    let generated_at = raw
        .map(|value| js_or_string(value.get("generatedAt")))
        .unwrap_or_default();
    let mut out = Map::new();
    out.insert("version".into(), Value::from(TASK_TRIAGE_VERSION));
    out.insert("generatedAt".into(), Value::String(generated_at));
    out.insert("entries".into(), Value::Object(normalize_entries(raw)));
    Value::Object(out)
}

fn string_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Atualiza (ou cria) a entrada de triagem de uma tarefa e respeita o teto de
/// [`TASK_TRIAGE_LIMIT`], removendo primeiro as mais antigas por `at`.
pub fn upsert_task_triage_entry(
    store: Option<&Value>,
    id: &str,
    entry: &Value,
    now: &str,
) -> Value {
    let current = normalize_task_triage_store(store);
    let mut entries = current
        .get("entries")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    entries.insert(id.to_string(), clean_entry(entry, Some(now)));
    if entries.len() > TASK_TRIAGE_LIMIT {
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
        let excess = ids.len() - TASK_TRIAGE_LIMIT;
        for stale in ids.into_iter().take(excess) {
            entries.remove(&stale);
        }
    }
    let mut out = Map::new();
    out.insert("version".into(), Value::from(TASK_TRIAGE_VERSION));
    out.insert("generatedAt".into(), Value::String(now.into()));
    out.insert("entries".into(), Value::Object(entries));
    Value::Object(out)
}

/// Remove entradas de tarefas que não existem mais em `valid_ids`.
pub fn prune_task_triage_store(store: Option<&Value>, valid_ids: &[String]) -> Value {
    let mut next = normalize_task_triage_store(store);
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

/// Texto redigido da triagem: título, descrição e processo (nunca o cliente).
pub fn task_triage_text(task: &Tarefa) -> String {
    [
        task_title(task),
        task.description.trim(),
        task.process.trim(),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join("\n\n")
}

fn task_title(task: &Tarefa) -> &str {
    task.title.trim()
}

/// Elegível: tarefa aberta com `id` e algum texto (título, descrição ou
/// processo).
pub fn is_task_triage_eligible(task: &Tarefa) -> bool {
    if task.id.trim().is_empty() {
        return false;
    }
    if task_absorbed(task) || !task.active {
        return false;
    }
    if TERMINAL_STATUSES.contains(&task.status.as_str()) {
        return false;
    }
    !task_triage_text(task).is_empty()
}

/// Alvo de triagem pronto para o lote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskTriageTarget {
    /// Identificador da tarefa.
    pub id: String,
    /// Texto redigido comparado.
    pub text: String,
    /// Hash do texto (vazio quando o chamador não injeta hash).
    pub hash: String,
}

/// Tarefas elegíveis cujo hash atual difere do persistido.
pub fn task_triage_pending(
    tasks: &[Tarefa],
    store: Option<&Value>,
    hash_of: Option<&dyn Fn(&str) -> String>,
) -> Vec<TaskTriageTarget> {
    let entries = normalize_entries(store);
    let mut pending = Vec::new();
    for task in tasks {
        if !is_task_triage_eligible(task) {
            continue;
        }
        let text = task_triage_text(task);
        let hash = hash_of.map(|f| f(&text)).unwrap_or_default();
        let id = task.id.as_str();
        if let Some(current) = entries.get(id) {
            if !hash.is_empty() && string_field(current, "payloadHash") == hash {
                continue;
            }
        }
        pending.push(TaskTriageTarget {
            id: id.to_string(),
            text,
            hash,
        });
    }
    pending
}

/// Lote de alvos de triagem, respeitando `ids` e o teto de
/// [`TASK_TRIAGE_BATCH_LIMIT`].
pub fn task_triage_targets(
    tasks: &[Tarefa],
    store: Option<&Value>,
    limit: Option<i64>,
    ids: Option<&[String]>,
    hash_of: Option<&dyn Fn(&str) -> String>,
) -> Vec<TaskTriageTarget> {
    let wanted: Option<std::collections::HashSet<&str>> = ids
        .filter(|ids| !ids.is_empty())
        .map(|ids| ids.iter().map(String::as_str).collect());
    let size = match limit {
        None | Some(0) => TASK_TRIAGE_BATCH_LIMIT,
        Some(value) => value.min(TASK_TRIAGE_BATCH_LIMIT as i64).max(1) as usize,
    };
    let pending = task_triage_pending(tasks, store, hash_of);
    let filtered: Vec<TaskTriageTarget> = match wanted {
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
            title: "Minutar contestação".into(),
            description: "Peça inicial".into(),
            process: "0000101-11.2026.8.21.0001".into(),
            status: "andamento".into(),
            active: true,
            ..Default::default()
        }
    }

    #[test]
    fn store_normaliza_poda_e_limita() {
        let store = normalize_task_triage_store(Some(&json!({
            "entries": {
                "t1": {"category": "prazo", "action": "suggest"},
                "t2": null
            }
        })));
        let entries = store.get("entries").and_then(Value::as_object);
        assert!(entries.is_some_and(|map| map.len() == 1 && map.contains_key("t1")));
        let updated = upsert_task_triage_entry(
            Some(&store),
            "t2",
            &json!({"category": "triagem", "payloadHash": "h"}),
            "2026-09-29T10:00:00Z",
        );
        let pruned = prune_task_triage_store(Some(&updated), &["t2".into()]);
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
    fn texto_e_elegibilidade() {
        let task = tarefa("t1");
        assert_eq!(
            task_triage_text(&task),
            "Minutar contestação\n\nPeça inicial\n\n0000101-11.2026.8.21.0001"
        );
        assert!(is_task_triage_eligible(&task));
        let mut concluida = tarefa("t2");
        concluida.status = "concluida".into();
        assert!(!is_task_triage_eligible(&concluida));
        let mut absorvida = tarefa("t3");
        absorvida
            .extra
            .insert("absorbedInto".into(), Value::String("t1".into()));
        assert!(!is_task_triage_eligible(&absorvida));
    }

    #[test]
    fn alvos_respeitam_hash_ids_e_limite() {
        let tasks = vec![tarefa("a"), tarefa("b")];
        let hash = |text: &str| format!("h-{}", text.len());
        let store = upsert_task_triage_entry(
            None,
            "a",
            &json!({"category": "prazo", "payloadHash": hash(&task_triage_text(&tasks[0]))}),
            "2026-09-29T10:00:00Z",
        );
        let pending = task_triage_pending(&tasks, Some(&store), Some(&hash));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "b");
        let only =
            task_triage_targets(&tasks, None, Some(1), Some(&["b".to_string()]), Some(&hash));
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].id, "b");
    }

    #[test]
    fn bordas_de_trim_id_absorcao_limite_e_coercao() {
        let mut com_espaco = tarefa(" t1 ");
        com_espaco.status = "cancelada ".into();
        assert!(is_task_triage_eligible(&com_espaco));
        let hash = |text: &str| format!("h-{}", text.len());
        let pending = task_triage_pending(&[com_espaco.clone()], None, Some(&hash));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, " t1 ");
        let store = upsert_task_triage_entry(
            None,
            " t1 ",
            &json!({"category": "prazo", "payloadHash": pending[0].hash}),
            "2026-09-29T10:00:00Z",
        );
        assert!(task_triage_pending(&[com_espaco], Some(&store), Some(&hash)).is_empty());

        for absorbed in [json!(" "), json!(true)] {
            let mut task = tarefa("abs");
            task.extra.insert("absorbedInto".into(), absorbed);
            assert!(!is_task_triage_eligible(&task));
        }
        let tasks = vec![tarefa("a"), tarefa("b")];
        let hash = |_text: &str| String::new();
        assert_eq!(
            task_triage_targets(&tasks, None, Some(-5), None, Some(&hash)).len(),
            1
        );
        assert_eq!(
            task_triage_targets(&tasks, None, Some(0), None, Some(&hash)).len(),
            2
        );

        let store = normalize_task_triage_store(Some(&json!({
            "entries": {
                "k": {"category": 7, "categoryConfidence": "0.8", "urgency": true, "action": false}
            }
        })));
        let entry = store["entries"]["k"].clone();
        assert_eq!(entry["category"], "7");
        assert_eq!(entry["categoryConfidence"], 0.8);
        assert_eq!(entry["urgency"], "true");
        assert_eq!(entry["action"], "abstain");
    }
}
