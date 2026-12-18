//! Sugestões de triagem assistiva por lançamento financeiro.
//!
//! Portado de `lib/financial/financial-triage-suggestions.mjs` do Senda.
//! Arquivo **derivado** por workspace (`financial-triage.json`), nunca oficial
//! e nunca fonte de verdade. Puro: não lê disco, rede nem estado oficial; o
//! chamador injeta o texto redigido e a função de hash.
//!
//! Regras do contrato financeiro:
//! - a sugestão é **selo de conferência**: nunca cria, edita, paga ou
//!   reembolsa lançamento;
//! - não introduz categoria obrigatória nem migração — a descrição continua
//!   livre;
//! - o nome do cliente nunca é enviado: o texto é descrição, tipo e número do
//!   processo vinculado (quando houver);
//! - os buckets são os do produto (honorários, custas, reembolso, RPV/alvará,
//!   despesa operacional, outros) e servem para a conferência humana.

use crate::entities::LancamentoFinanceiro;
use crate::state::AppState;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do arquivo derivado de triagem financeira.
pub const FINANCIAL_TRIAGE_VERSION: u64 = 1;
/// Teto de entradas persistidas no derivado.
pub const FINANCIAL_TRIAGE_LIMIT: usize = 500;
/// Teto de alvos por lote.
pub const FINANCIAL_TRIAGE_BATCH_LIMIT: usize = 50;

/// Buckets oficiais do produto (chave e rótulo).
pub const FINANCIAL_BUCKETS: [(&str, &str); 6] = [
    ("honorarios", "Honorários"),
    ("custas", "Custas e despesas processuais"),
    ("reembolso", "Reembolso"),
    ("rpv_alvara", "RPV / alvará"),
    ("despesa_operacional", "Despesa operacional"),
    ("outros", "Outros"),
];

/// Verdadeiro quando o valor é uma chave de bucket oficial.
pub fn is_financial_bucket(value: &str) -> bool {
    let trimmed = value.trim();
    FINANCIAL_BUCKETS.iter().any(|(key, _)| *key == trimmed)
}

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
    let bucket = js_or_string(entry.get("bucket"));
    let action = js_or_string(entry.get("action"));
    let mut map = Map::new();
    map.insert(
        "bucket".into(),
        Value::String(if is_financial_bucket(&bucket) {
            bucket
        } else {
            String::new()
        }),
    );
    map.insert(
        "bucketConfidence".into(),
        Value::from(js_number(entry.get("bucketConfidence"))),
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

/// Normaliza o derivado de triagem financeira (bucket fora da lista é
/// descartado; entrada nula não entra).
pub fn normalize_financial_triage_store(value: Option<&Value>) -> Value {
    let raw = value.filter(|value| value.is_object() || value.is_array());
    let generated_at = raw
        .map(|value| js_or_string(value.get("generatedAt")))
        .unwrap_or_default();
    let mut out = Map::new();
    out.insert("version".into(), Value::from(FINANCIAL_TRIAGE_VERSION));
    out.insert("generatedAt".into(), Value::String(generated_at));
    out.insert("entries".into(), Value::Object(normalize_entries(raw)));
    Value::Object(out)
}

fn string_field<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Atualiza (ou cria) a entrada de triagem financeira e respeita o teto de
/// [`FINANCIAL_TRIAGE_LIMIT`], removendo primeiro as mais antigas por `at`.
pub fn upsert_financial_triage_entry(
    store: Option<&Value>,
    id: &str,
    entry: &Value,
    now: &str,
) -> Value {
    let current = normalize_financial_triage_store(store);
    let mut entries = current
        .get("entries")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    entries.insert(id.to_string(), clean_entry(entry, Some(now)));
    if entries.len() > FINANCIAL_TRIAGE_LIMIT {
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
        let excess = ids.len() - FINANCIAL_TRIAGE_LIMIT;
        for stale in ids.into_iter().take(excess) {
            entries.remove(&stale);
        }
    }
    let mut out = Map::new();
    out.insert("version".into(), Value::from(FINANCIAL_TRIAGE_VERSION));
    out.insert("generatedAt".into(), Value::String(now.into()));
    out.insert("entries".into(), Value::Object(entries));
    Value::Object(out)
}

/// Remove entradas de lançamentos que saíram da carteira (`valid_ids`).
pub fn prune_financial_triage_store(store: Option<&Value>, valid_ids: &[String]) -> Value {
    let mut next = normalize_financial_triage_store(store);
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

/// Chave estável do lançamento na conferência: `id` oficial quando existe,
/// senão a chave de edição da UI (`editKey`).
pub fn financial_triage_key(record: &Value) -> String {
    let id = js_or_string(record.get("id"));
    let trimmed = id.trim();
    if !trimmed.is_empty() {
        return trimmed.to_string();
    }
    js_or_string(record.get("editKey")).trim().to_string()
}

/// Texto enviado ao classificador: descrição + tipo + processo (nunca o nome
/// do cliente).
fn first_raw_trim(record: &Value, keys: &[&str]) -> String {
    for key in keys {
        let value = record.get(*key);
        if js_truthy(value) {
            return js_string(value.unwrap_or(&Value::Null)).trim().to_string();
        }
    }
    String::new()
}

pub fn financial_triage_text(record: &Value) -> String {
    let description = js_or_string(record.get("description")).trim().to_string();
    let kind = first_raw_trim(record, &["kind", "type"]);
    let process = first_raw_trim(record, &["process", "processNumber"]);
    [description, kind, process]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Elegível: objeto com chave estável e descrição livre preenchida.
pub fn is_financial_triage_eligible(record: &Value) -> bool {
    if !record.is_object() {
        return false;
    }
    if financial_triage_key(record).is_empty() {
        return false;
    }
    !js_or_string(record.get("description")).trim().is_empty()
}

/// Alvo de triagem financeira pronto para o lote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinancialTriageTarget {
    /// Chave estável do lançamento.
    pub id: String,
    /// Texto redigido comparado.
    pub text: String,
    /// Hash do texto (vazio quando o chamador não injeta hash).
    pub hash: String,
}

/// Lançamentos elegíveis cujo hash atual difere do persistido.
pub fn financial_triage_pending(
    records: &[Value],
    store: Option<&Value>,
    hash_of: Option<&dyn Fn(&str) -> String>,
) -> Vec<FinancialTriageTarget> {
    let entries = normalize_entries(store);
    let mut pending = Vec::new();
    for record in records {
        if !is_financial_triage_eligible(record) {
            continue;
        }
        let key = financial_triage_key(record);
        let text = financial_triage_text(record);
        let hash = hash_of.map(|f| f(&text)).unwrap_or_default();
        if let Some(current) = entries.get(&key) {
            if !hash.is_empty() && string_field(current, "payloadHash") == hash {
                continue;
            }
        }
        pending.push(FinancialTriageTarget {
            id: key,
            text,
            hash,
        });
    }
    pending
}

/// Lote de alvos financeiros, respeitando `ids` e o teto de
/// [`FINANCIAL_TRIAGE_BATCH_LIMIT`].
pub fn financial_triage_targets(
    records: &[Value],
    store: Option<&Value>,
    limit: Option<i64>,
    ids: Option<&[String]>,
    hash_of: Option<&dyn Fn(&str) -> String>,
) -> Vec<FinancialTriageTarget> {
    let wanted: Option<std::collections::HashSet<&str>> = ids
        .filter(|ids| !ids.is_empty())
        .map(|ids| ids.iter().map(String::as_str).collect());
    let size = match limit {
        None | Some(0) => FINANCIAL_TRIAGE_BATCH_LIMIT,
        Some(value) => value.min(FINANCIAL_TRIAGE_BATCH_LIMIT as i64).max(1) as usize,
    };
    let pending = financial_triage_pending(records, store, hash_of);
    let filtered: Vec<FinancialTriageTarget> = match wanted {
        Some(wanted) => pending
            .into_iter()
            .filter(|target| wanted.contains(target.id.as_str()))
            .collect(),
        None => pending,
    };
    filtered.into_iter().take(size).collect()
}

fn push_records(
    records: &mut Vec<Value>,
    owner: &str,
    kind: &str,
    list: Option<&Value>,
    process_number: &str,
) {
    let Some(entries) = list.and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        if !entry.is_object() {
            continue;
        }
        let id = js_or_string(entry.get("id")).trim().to_string();
        let description = js_or_string(entry.get("description")).trim().to_string();
        if id.is_empty() || description.is_empty() {
            continue;
        }
        let chosen_process = if !process_number.is_empty() {
            process_number.to_string()
        } else {
            js_or_string(entry.get("process"))
        };
        let process = chosen_process.trim().to_string();
        let mut map = Map::new();
        map.insert("id".into(), Value::String(id));
        map.insert("description".into(), Value::String(description));
        map.insert("kind".into(), Value::String(kind.into()));
        map.insert("process".into(), Value::String(process));
        map.insert("owner".into(), Value::String(owner.trim().into()));
        records.push(Value::Object(map));
    }
}

fn collect_from_state_value(state: &Value) -> Vec<Value> {
    let mut records = Vec::new();
    if let Some(processes) = state.get("processes").and_then(Value::as_array) {
        for process in processes {
            if !process.is_object() {
                continue;
            }
            let id = js_or_string(process.get("id")).trim().to_string();
            let numero = {
                let raw = if js_truthy(process.get("number")) {
                    js_string(process.get("number").unwrap_or(&Value::Null))
                } else {
                    js_or_string(process.get("processNumber"))
                };
                raw.trim().to_string()
            };
            push_records(
                &mut records,
                &id,
                "despesa",
                process.get("expenses"),
                &numero,
            );
            push_records(
                &mut records,
                &id,
                "recebimento",
                process.get("receipts"),
                &numero,
            );
            push_records(
                &mut records,
                &id,
                "parcela",
                process.get("feeInstallments"),
                &numero,
            );
        }
    }
    if let Some(contacts) = state.get("contacts").and_then(Value::as_array) {
        for contact in contacts {
            if !contact.is_object() {
                continue;
            }
            let id = js_or_string(contact.get("id")).trim().to_string();
            let process = js_or_string(contact.get("process"));
            push_records(
                &mut records,
                &id,
                "despesa",
                contact.get("expenses"),
                &process,
            );
            push_records(
                &mut records,
                &id,
                "recebimento",
                contact.get("receipts"),
                &process,
            );
            push_records(
                &mut records,
                &id,
                "parcela",
                contact.get("feeInstallments"),
                &process,
            );
        }
    }
    push_records(
        &mut records,
        "office",
        "despesa",
        state.get("officeExpenses"),
        "Escritório",
    );
    records
}

/// Achata os lançamentos com descrição livre do estado oficial, espelhando o
/// que a carteira mostra: despesas, recebimentos e parcelas de processos e
/// contatos, mais as despesas operacionais do escritório (`officeExpenses`).
/// Requisições/RPV e honorários contratuais ficam fora do escopo.
pub fn collect_financial_records(state: &AppState) -> Vec<Value> {
    match serde_json::to_value(state) {
        Ok(value) => collect_from_state_value(&value),
        Err(_) => Vec::new(),
    }
}

/// Helper para lançamentos avulsos do escritório já tipados.
pub fn record_from_office_expense(expense: &LancamentoFinanceiro) -> Value {
    let mut map = Map::new();
    map.insert("id".into(), Value::String(expense.id.trim().into()));
    map.insert(
        "description".into(),
        Value::String(expense.description.trim().into()),
    );
    map.insert("kind".into(), Value::String("despesa".into()));
    map.insert("process".into(), Value::String("Escritório".into()));
    map.insert("owner".into(), Value::String("office".into()));
    Value::Object(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn store_normaliza_bucket_invalido_e_limita() {
        let store = normalize_financial_triage_store(Some(&json!({
            "entries": {
                "e-1": {"bucket": "custas", "bucketConfidence": 0.91, "action": "suggest", "payloadHash": "h1"},
                "e-2": {"bucket": "inventado", "bucketConfidence": 2, "action": "suggest"},
                "e-3": null
            }
        })));
        let entries = store.get("entries").and_then(Value::as_object);
        assert_eq!(
            entries
                .and_then(|map| map.get("e-1"))
                .and_then(|e| e.get("bucket")),
            Some(&json!("custas"))
        );
        assert_eq!(
            entries
                .and_then(|map| map.get("e-2"))
                .and_then(|e| e.get("bucket")),
            Some(&json!(""))
        );
        assert!(!entries.is_some_and(|map| map.contains_key("e-3")));
        let mut full = normalize_financial_triage_store(None);
        for index in 0..FINANCIAL_TRIAGE_LIMIT + 5 {
            full = upsert_financial_triage_entry(
                Some(&full),
                &format!("e-{index}"),
                &json!({"bucket": "outros", "at": format!("2026-09-29T{:02}:00:00Z", index % 24)}),
                "2026-09-29T23:00:00Z",
            );
        }
        assert_eq!(
            full.get("entries")
                .and_then(Value::as_object)
                .map(|entries| entries.len()),
            Some(FINANCIAL_TRIAGE_LIMIT)
        );
        let first_keys: Vec<String> = full
            .get("entries")
            .and_then(Value::as_object)
            .map(|entries| entries.keys().take(2).cloned().collect())
            .unwrap_or_default();
        let pruned = prune_financial_triage_store(Some(&full), &first_keys);
        assert_eq!(
            pruned
                .get("entries")
                .and_then(Value::as_object)
                .map(|entries| entries.len()),
            Some(2)
        );
        assert!(pruned.get("removed").and_then(Value::as_u64).unwrap_or(0) >= 1);
    }

    #[test]
    fn alvo_texto_sem_cliente_e_reclassificacao_por_hash() {
        let records = vec![
            json!({"id": "x1", "description": "Custas de distribuição", "kind": "despesa", "process": "5000001-11.2026.8.21.0001"}),
            json!({"id": "x2", "description": "", "kind": "despesa"}),
            json!({"description": "Honorários contratuais", "kind": "parcela", "editKey": "sem-id-3"}),
            json!({"id": "", "description": "Sem id nenhum", "kind": "despesa"}),
        ];
        let hash = |text: &str| format!("h-{}", text.len());
        let alvos = financial_triage_targets(&records, None, None, None, Some(&hash));
        let ids: Vec<&str> = alvos.iter().map(|alvo| alvo.id.as_str()).collect();
        assert_eq!(ids, vec!["x1", "sem-id-3"]);
        let texto = financial_triage_text(&records[0]);
        assert!(texto.contains("Custas de distribuição"));
        assert!(!texto.contains("Cliente"));
        let store = upsert_financial_triage_entry(
            None,
            "x1",
            &json!({"bucket": "custas", "payloadHash": alvos[0].hash, "action": "suggest"}),
            "2026-09-29T10:00:00Z",
        );
        assert!(
            !financial_triage_pending(&records, Some(&store), Some(&hash))
                .iter()
                .any(|item| item.id == "x1")
        );
        assert_eq!(
            financial_triage_targets(&records, Some(&store), Some(1), None, Some(&hash)).len(),
            1
        );
    }

    #[test]
    fn coleta_do_estado_espelha_carteira_sem_nome_de_cliente() {
        let state = AppState {
            processes: vec![serde_json::from_value(json!({
                "id": "p1",
                "number": "5000001-11.2026.8.21.0001",
                "expenses": [{"id": "d1", "description": "Custas de distribuição", "amount": 120}],
                "receipts": [{"id": "r1", "description": "Honorários recebidos", "amount": 900}],
                "feeInstallments": [{"id": "f1", "description": "Parcela 2/6", "amount": 500}]
            }))
            .unwrap_or_default()],
            contacts: vec![serde_json::from_value(json!({
                "id": "c1",
                "name": "Cliente Teste",
                "expenses": [{"id": "d2", "description": "Diligência de oficial", "amount": 80}]
            }))
            .unwrap_or_default()],
            office_expenses: vec![LancamentoFinanceiro {
                id: "o1".into(),
                description: "Assinatura de software".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let registros = collect_financial_records(&state);
        let mut ids: Vec<String> = registros
            .iter()
            .filter_map(|item| item.get("id").and_then(Value::as_str))
            .map(str::to_string)
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["d1", "d2", "f1", "o1", "r1"]);
        let d1 = registros
            .iter()
            .find(|item| item.get("id").and_then(Value::as_str) == Some("d1"));
        assert_eq!(
            d1.and_then(|item| item.get("kind")).and_then(Value::as_str),
            Some("despesa")
        );
        assert_eq!(
            d1.and_then(|item| item.get("process"))
                .and_then(Value::as_str),
            Some("5000001-11.2026.8.21.0001")
        );
        let o1 = registros
            .iter()
            .find(|item| item.get("id").and_then(Value::as_str) == Some("o1"));
        assert_eq!(
            o1.and_then(|item| item.get("process"))
                .and_then(Value::as_str),
            Some("Escritório")
        );
        assert!(!serde_json::to_string(&registros)
            .unwrap_or_default()
            .contains("Cliente Teste"));
    }

    #[test]
    fn bordas_de_coercao_bucket_raw_truthiness_e_limite() {
        let store = normalize_financial_triage_store(Some(&json!({
            "entries": {
                "k": {
                    "bucket": " custas ",
                    "bucketConfidence": "0.8",
                    "action": false,
                    "reason": 123,
                    "at": 456
                }
            }
        })));
        let entry = store["entries"]["k"].clone();
        assert_eq!(entry["bucket"], " custas ", "bucket valida é gravado raw");
        assert_eq!(entry["bucketConfidence"], 0.8);
        assert_eq!(entry["action"], "abstain");
        assert_eq!(entry["reason"], "123");
        assert_eq!(entry["at"], "456");

        let record = json!({
            "id": "x", "description": "Descrição",
            "kind": " ", "type": "despesa",
            "process": " ", "processNumber": "5000001-11.2026.8.21.0001"
        });
        assert_eq!(
            financial_triage_text(&record),
            "Descrição",
            "kind/process só com espaço são truthy e não caem para type/processNumber"
        );

        let state = json!({
            "processes": [{
                "id": "p", "number": " ", "processNumber": "5000",
                "expenses": [{"id": "d", "description": "Desc", "process": "entrada"}]
            }],
            "contacts": [{
                "id": "c", "process": " ",
                "expenses": [{"id": "d2", "description": "Desc2", "process": "entrada2"}]
            }]
        });
        let registros = collect_from_state_value(&state);
        let d = registros
            .iter()
            .find(|item| item["id"] == "d")
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(d["process"], "entrada");
        let d2 = registros
            .iter()
            .find(|item| item["id"] == "d2")
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(d2["process"], "");

        let records = vec![
            json!({"id": "a", "description": "A"}),
            json!({"id": "b", "description": "B"}),
        ];
        let hash = |_text: &str| String::new();
        assert_eq!(
            financial_triage_targets(&records, None, Some(-5), None, Some(&hash)).len(),
            1
        );
        assert_eq!(
            financial_triage_targets(&records, None, Some(0), None, Some(&hash)).len(),
            2
        );
    }
}
