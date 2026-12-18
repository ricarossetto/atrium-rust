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

fn updated_at_ms(row: &Value) -> i64 {
    let raw = row
        .get("updatedAt")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| row.get("createdAt").and_then(Value::as_str))
        .unwrap_or("");
    crate::calendar::parse_iso_timestamp_ms(raw).unwrap_or(0)
}

fn clean_str(value: Option<&Value>) -> String {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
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
        .filter_map(|row| row.get("source").and_then(Value::as_str))
        .filter(|source| !source.is_empty())
        .map(str::to_string)
        .collect();
    if !sources.is_empty() {
        let longest = sources.into_iter().fold(String::new(), |longest, source| {
            if source.chars().count() > longest.chars().count() {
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
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        for row in rows {
            let owner = row
                .get("privateOwnerUserId")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    row.get("ownerUserId")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or("");
            if !owner.is_empty() && !responsible.iter().any(|item| item == owner) {
                responsible.push(owner.to_string());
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
        let id = clean_str(row.get("id"));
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
        let id = clean_str(row.get("id"));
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
