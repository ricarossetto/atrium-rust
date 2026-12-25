//! Todo item de lista tem um id só dele: é por esse id que a gravação reconhece
//! o que já existia.

use crate::links::HISTORY_COLLECTIONS;
use crate::projection::{NESTED_FINANCE_COLLECTIONS, NESTED_PROCESS_COLLECTIONS};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// Dá id ao item que não tem e id novo à repetição na mesma lista; a primeira
/// ocorrência mantém o id, porque os vínculos apontam para ele. Nada mais muda.
///
/// O id depende só de `seed`, da lista e do conteúdo do item: a mesma entrada dá
/// sempre o mesmo id. `seed` precisa ser secreta, para o id não confirmar o
/// conteúdo a quem não o vê por inteiro.
pub fn ensure_item_ids(state: &mut Value, seed: &[u8; 32]) {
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
        for record in items.iter_mut().filter_map(Value::as_object_mut) {
            let parent = list_id(record).unwrap_or_default();
            for list in NESTED_PROCESS_COLLECTIONS
                .iter()
                .chain(&NESTED_FINANCE_COLLECTIONS)
            {
                if let Some(items) = record.get_mut(*list).and_then(Value::as_array_mut) {
                    fill_list(items, &[name, &parent, list], seed);
                }
            }
        }
    }
}

/// Id comparável dentro da lista, na mesma forma usada pelos vínculos.
fn list_id(item: &Map<String, Value>) -> Option<String> {
    let id = item.get("id")?.as_str()?.trim();
    (!id.is_empty()).then(|| id.to_ascii_lowercase())
}

fn fill_list(items: &mut [Value], path: &[&str], seed: &[u8; 32]) {
    for item in items.iter_mut().filter_map(Value::as_object_mut) {
        if let Some(Value::Number(number)) = item.get("id") {
            let text = number.to_string();
            item.insert("id".into(), Value::String(text));
        }
    }
    let ids = items.iter().filter_map(Value::as_object).map(list_id);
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
        let Some(map) = item.as_object() else {
            continue;
        };
        if list_id(map).is_some_and(|id| first.insert(id)) {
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
        if let Some(map) = item.as_object_mut() {
            map.insert("id".into(), Value::String(id));
        }
    }
}
