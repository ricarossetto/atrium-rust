//! Deduplicação de linhas de processo do acervo.
//!
//! Portado de `lib/office/process-rows.mjs` do Senda. O acervo não pode ter
//! duas linhas para o mesmo `id`: a segunda fica invisível para quase todo o
//! sistema. A fusão é conservadora e sem perda:
//! - o valor mais recente vence (por `updatedAt`/`createdAt`);
//! - campo vazio não apaga campo preenchido;
//! - escritório vence privado, mantendo o dono antigo entre os responsáveis;
//! - chaves perigosas de poluição de protótipo são ignoradas.

use serde_json::{Map, Value};

const UNSAFE_KEYS: [&str; 3] = ["__proto__", "constructor", "prototype"];

fn meaningful(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        _ => true,
    }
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

fn row_id(row: &Value) -> String {
    js_or_string(row.get("id"))
}

fn row_owner(row: &Value) -> String {
    let private = row.get("privateOwnerUserId");
    if js_truthy(private) {
        return private
            .map(js_string)
            .unwrap_or_default()
            .trim()
            .to_string();
    }
    let owner = row.get("ownerUserId");
    if js_truthy(owner) {
        return owner.map(js_string).unwrap_or_default().trim().to_string();
    }
    String::new()
}

fn updated_at_ms(row: &Value) -> i64 {
    let updated = row.get("updatedAt");
    let raw = if js_truthy(updated) {
        updated.map(js_string).unwrap_or_default()
    } else {
        let created = row.get("createdAt");
        if js_truthy(created) {
            created.map(js_string).unwrap_or_default()
        } else {
            String::new()
        }
    };
    crate::calendar::parse_iso_timestamp_ms(&raw).unwrap_or(0)
}

fn js_len(value: &str) -> usize {
    value.encode_utf16().count()
}

fn merge_rows(rows: &[Value]) -> Value {
    let mut ordered: Vec<&Value> = rows.iter().collect();
    ordered.sort_by_key(|row| updated_at_ms(row));
    let mut merged = Map::new();
    for row in &ordered {
        let Some(fields) = row.as_object() else {
            continue;
        };
        for (field, value) in fields {
            if UNSAFE_KEYS.contains(&field.as_str()) {
                continue;
            }
            if meaningful(value) || !merged.contains_key(field) {
                merged.insert(field.clone(), value.clone());
            }
        }
    }

    let sources: Vec<String> = rows
        .iter()
        .map(|row| js_or_string(row.get("source")))
        .filter(|source| !source.is_empty())
        .collect();
    if !sources.is_empty() {
        let longest = sources.into_iter().fold(String::new(), |longest, source| {
            if js_len(&source) > js_len(&longest) {
                source
            } else {
                longest
            }
        });
        if !longest.is_empty() {
            merged.insert("source".into(), Value::String(longest));
        }
    }

    let has_office_row = rows
        .iter()
        .any(|row| row.get("scope").and_then(Value::as_str) != Some("private"));
    if has_office_row {
        let mut responsible: Vec<String> = merged
            .get("responsibleUserIds")
            .and_then(Value::as_array)
            .map(|items| items.iter().map(js_string).collect())
            .unwrap_or_default();
        let mut seen: std::collections::HashSet<String> = responsible.iter().cloned().collect();
        for row in rows {
            let owner = row_owner(row);
            if !owner.is_empty() && seen.insert(owner.clone()) {
                responsible.push(owner);
            }
        }
        merged.insert("scope".into(), Value::String("office".into()));
        merged.remove("privateOwnerUserId");
        merged.remove("ownerUserId");
        if !responsible.is_empty() {
            merged.insert(
                "responsibleUserIds".into(),
                Value::Array(responsible.into_iter().map(Value::String).collect()),
            );
        }
    }
    Value::Object(merged)
}

/// Funde linhas repetidas de processo pelo mesmo `id`, preservando dados.
///
/// Linhas sem `id` permanecem intactas e na ordem original; a primeira
/// ocorrência de cada `id` recebe a linha fundida.
pub fn collapse_duplicate_process_rows(processes: &[Value]) -> Vec<Value> {
    let mut groups: std::collections::HashMap<String, Vec<usize>> =
        std::collections::HashMap::new();
    for (index, row) in processes.iter().enumerate() {
        let id = row_id(row);
        if !id.is_empty() {
            groups.entry(id).or_default().push(index);
        }
    }
    let has_duplicates = groups.values().any(|indices| indices.len() > 1);
    if !has_duplicates {
        return processes.to_vec();
    }

    let mut emitted: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut result = Vec::new();
    for row in processes {
        let id = row_id(row);
        if id.is_empty() {
            result.push(row.clone());
            continue;
        }
        if !emitted.insert(id.clone()) {
            continue;
        }
        let indices = &groups[&id];
        if indices.len() == 1 {
            result.push(row.clone());
        } else {
            let rows: Vec<Value> = indices.iter().map(|&i| processes[i].clone()).collect();
            result.push(merge_rows(&rows));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sem_duplicatas_retorna_original() {
        let rows = vec![json!({"id": "p1"}), json!({"id": "p2"})];
        assert_eq!(collapse_duplicate_process_rows(&rows), rows);
    }

    #[test]
    fn funde_mesmo_id_mais_recente_vence_e_vazio_nao_apaga() {
        let rows = vec![
            json!({"id": "p1", "number": "1", "client": "Antigo", "updatedAt": "2026-01-01T00:00:00Z"}),
            json!({"id": "p1", "number": "", "client": "Novo", "updatedAt": "2026-02-01T00:00:00Z"}),
        ];
        let out = collapse_duplicate_process_rows(&rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["number"], "1");
        assert_eq!(out[0]["client"], "Novo");
    }

    #[test]
    fn id_nao_e_trimado_para_agrupar_nem_emitir() {
        let rows = vec![
            json!({"id": "p1", "client": "A"}),
            json!({"id": " p1", "client": "B"}),
        ];
        let out = collapse_duplicate_process_rows(&rows);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["id"], "p1");
        assert_eq!(out[1]["id"], " p1");

        let espacos = vec![
            json!({"id": "   ", "client": "Primeiro"}),
            json!({"id": "   ", "client": "Segundo"}),
        ];
        let merged = collapse_duplicate_process_rows(&espacos);
        assert_eq!(merged.len(), 1, "id só com espaços é truthy e agrupa");
        assert_eq!(merged[0]["client"], "Segundo");
    }

    #[test]
    fn coerce_numeros_em_source_e_dono_como_string() {
        let rows = vec![
            json!({"id": "p2", "source": 123, "privateOwnerUserId": 456, "updatedAt": "2026-02-01T00:00:00Z"}),
            json!({"id": "p2", "scope": "office", "updatedAt": "2026-01-01T00:00:00Z"}),
        ];
        let out = collapse_duplicate_process_rows(&rows);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["source"], "123");
        assert_eq!(out[0]["responsibleUserIds"], json!(["456"]));
    }

    #[test]
    fn escritorio_vence_privado_e_preserva_dono_responsavel() {
        let rows = vec![
            json!({"id": "p1", "scope": "private", "privateOwnerUserId": "u1", "updatedAt": "2026-02-01T00:00:00Z"}),
            json!({"id": "p1", "scope": "office", "updatedAt": "2025-01-01T00:00:00Z"}),
        ];
        let out = collapse_duplicate_process_rows(&rows);
        assert_eq!(out[0]["scope"], "office");
        assert!(out[0].get("privateOwnerUserId").is_none());
        assert_eq!(out[0]["responsibleUserIds"], json!(["u1"]));
    }
}
