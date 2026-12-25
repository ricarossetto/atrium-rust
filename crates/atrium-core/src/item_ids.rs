//! Todo item de lista tem um id só dele: é por esse id que a gravação reconhece
//! o que já existia.

use crate::links::HISTORY_COLLECTIONS;
use crate::projection::{NESTED_FINANCE_COLLECTIONS, NESTED_PROCESS_COLLECTIONS};
use crate::record_rules::form_note_id;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Campos que apontam para outro registro pelo id.
const LINK_FIELDS: [&str; 21] = [
    "processId",
    "contactId",
    "clientContactId",
    "clientId",
    "ownerId",
    "linkId",
    "relatedProcessNumbers",
    "linkedProcessIds",
    "publicationId",
    "intimationId",
    "sourceIntimationId",
    "linkedIntimationId",
    "taskId",
    "linkedTaskId",
    "linkedTaskIds",
    "treatmentTaskId",
    "agendaId",
    "eventId",
    "calculationId",
    "monitoredTermIds",
    "mergedInto",
];

/// Forma em que dois ids são comparados, em todo o sistema.
pub fn id_key(id: &str) -> String {
    id.trim().to_ascii_lowercase()
}

pub fn same_id(left: &str, right: &str) -> bool {
    left.trim().eq_ignore_ascii_case(right.trim())
}

/// Id do item, já na forma de comparação. Número vale como texto.
pub fn item_key(item: &Value) -> Option<String> {
    let id = match item.get("id")? {
        Value::String(id) => id_key(id),
        Value::Number(id) => id.to_string(),
        _ => return None,
    };
    (!id.is_empty()).then_some(id)
}

/// Id numérico vira texto, e ids e vínculos perdem os espaços das pontas.
pub fn clean_ids(state: &mut Value) {
    for (name, value) in state.as_object_mut().into_iter().flatten() {
        if HISTORY_COLLECTIONS.contains(&name.as_str()) {
            continue;
        }
        for record in value.as_array_mut().into_iter().flatten() {
            clean_record(record);
        }
    }
}

fn nested_lists() -> impl Iterator<Item = &'static str> {
    let lists = NESTED_PROCESS_COLLECTIONS.iter();
    lists.chain(&NESTED_FINANCE_COLLECTIONS).copied()
}

fn clean_record(record: &mut Value) {
    let Some(map) = record.as_object_mut() else {
        return;
    };
    for (field, value) in map.iter_mut() {
        if field == "id" {
            if let Value::Number(number) = value {
                *value = Value::String(number.to_string());
            }
            trim_text(value);
        } else if LINK_FIELDS.contains(&field.as_str()) {
            trim_text(value);
            value
                .as_array_mut()
                .into_iter()
                .flatten()
                .for_each(trim_text);
        } else if nested_lists().any(|list| list == field) {
            value
                .as_array_mut()
                .into_iter()
                .flatten()
                .for_each(clean_record);
        } else if field == "entrada" {
            clean_record(value);
        }
    }
}

fn trim_text(value: &mut Value) {
    if let Value::String(text) = value {
        if text.trim().len() != text.len() {
            *text = text.trim().to_string();
        }
    }
}

/// Dá id ao item que não tem e id novo à repetição na mesma lista; a primeira
/// ocorrência mantém o id, porque os vínculos apontam para ele. A anotação do
/// formulário acompanha o id do processo. Antes, aplica [`clean_ids`].
///
/// O id depende só de `seed`, da lista e do conteúdo do item: a mesma entrada dá
/// sempre o mesmo id. `seed` precisa ser secreta, para o id não confirmar o
/// conteúdo a quem não o vê por inteiro.
pub fn ensure_item_ids(state: &mut Value, seed: &[u8; 32]) {
    clean_ids(state);
    let Some(state) = state.as_object_mut() else {
        return;
    };
    for (name, value) in state.iter_mut() {
        if HISTORY_COLLECTIONS.contains(&name.as_str()) {
            continue;
        }
        let Some(items) = value.as_array_mut() else {
            continue;
        };
        fill_list(items, &[name], seed);
        if !matches!(name.as_str(), "processes" | "contacts" | "leads") {
            continue;
        }
        for record in items {
            let parent = item_key(record).unwrap_or_default();
            for list in nested_lists() {
                if let Some(items) = record.get_mut(list).and_then(Value::as_array_mut) {
                    fill_list(items, &[name, &parent, list], seed);
                }
            }
        }
    }
}

fn fill_list(items: &mut [Value], path: &[&str], seed: &[u8; 32]) {
    let ids = items.iter().filter(|item| item.is_object()).map(item_key);
    let mut used: HashSet<String> = HashSet::with_capacity(items.len());
    let mut complete = true;
    for id in ids {
        complete &= id.is_some_and(|id| used.insert(id));
    }
    if complete {
        return;
    }

    let mut first: HashSet<String> = HashSet::with_capacity(items.len());
    // Itens iguais: quantos já receberam id, para o seguinte receber outro.
    let mut equal: HashMap<[u8; 32], u64> = HashMap::new();
    for item in items.iter_mut() {
        if !item.is_object() || item_key(item).is_some_and(|id| first.insert(id)) {
            continue;
        }
        let mut hash = Sha256::new();
        hash.update(seed);
        for part in path {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part.as_bytes());
        }
        hash.update(item.to_string().as_bytes());
        let content: [u8; 32] = hash.finalize().into();
        let turn = equal.entry(content).or_default();
        let id = loop {
            let mut hash = Sha256::new();
            hash.update(seed);
            hash.update(content);
            hash.update(turn.to_be_bytes());
            *turn += 1;
            let digest = hash.finalize();
            let hex: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
            let id = format!("item-{hex}");
            if used.insert(id.clone()) {
                break id;
            }
        };
        if path == ["processes"] {
            move_form_note(item, &id);
        }
        item["id"] = Value::String(id);
    }
}

/// A anotação do formulário é achada pelo id do processo: muda junto com ele.
fn move_form_note(process: &mut Value, new_id: &str) {
    let old = process
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let old = form_note_id(old);
    let notes = process.get_mut("notes").and_then(Value::as_array_mut);
    let mut notes = notes.into_iter().flatten();
    if let Some(note) = notes.find(|note| note["id"].as_str().is_some_and(|id| same_id(id, &old))) {
        note["id"] = Value::String(form_note_id(new_id));
    }
}
