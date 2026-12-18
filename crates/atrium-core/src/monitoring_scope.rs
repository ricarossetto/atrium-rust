//! Escopo de monitoramento de publicações, processos e registros vinculados.
//!
//! Portado de `lib/office/monitoring-scope.mjs` do Senda. Aplica o escopo
//! (`office`/`private`) a registros legados e aos capturados por termos com
//! `scope`:
//! - escritório vence quando o mesmo registro contém termo office e private;
//! - termo office explícito promove processo privado e preserva o dono antigo
//!   entre os responsáveis;
//! - registro privado sem dono nunca é rebaixado para escritório (falha
//!   fechado);
//! - também repara a migração antiga em que `term-principal` virou office mas
//!   publicações privadas mantiveram o texto OAB privado.
//!
//! As funções operam sobre o JSON do estado (campo `extra` preservado) para
//! espelhar a dinâmica de registros do Senda sem perder campos desconhecidos.

use crate::text::digits_only;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};

const PRIVATE: &str = "private";
const OFFICE: &str = "office";

fn clean(value: &str) -> String {
    value.trim().to_string()
}

fn js_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Bool(true)) => "true".into(),
        Some(Value::Bool(false)) => "false".into(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| js_string(Some(item)))
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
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

fn field_string(value: &Value, key: &str) -> String {
    js_string(value.get(key))
}

fn field_trim(value: &Value, key: &str) -> String {
    clean(&field_string(value, key))
}

fn first_truthy_trim(value: &Value, keys: &[&str]) -> String {
    for key in keys {
        if js_truthy(value.get(*key)) {
            return field_trim(value, key);
        }
    }
    String::new()
}

fn insert_string(map: &mut Map<String, Value>, key: &str, value: &str) {
    map.insert(key.to_string(), Value::String(value.to_string()));
}

fn with_scope_office(record: &Value, remove_private_owner: bool) -> Value {
    let mut next = record.as_object().cloned().unwrap_or_default();
    insert_string(&mut next, "scope", OFFICE);
    if remove_private_owner {
        next.remove("privateOwnerUserId");
    }
    Value::Object(next)
}

fn with_scope_private_owner(record: &Value, owner: &str) -> Value {
    let mut next = record.as_object().cloned().unwrap_or_default();
    insert_string(&mut next, "scope", PRIVATE);
    insert_string(&mut next, "privateOwnerUserId", owner);
    Value::Object(next)
}

fn with_scope_private_no_owner(record: &Value) -> Value {
    let mut next = record.as_object().cloned().unwrap_or_default();
    insert_string(&mut next, "scope", PRIVATE);
    next.remove("privateOwnerUserId");
    Value::Object(next)
}

fn owner_raw(record: &Value) -> String {
    for key in ["privateOwnerUserId", "ownerUserId"] {
        if js_truthy(record.get(key)) {
            return field_string(record, key);
        }
    }
    String::new()
}

fn owner_of(record: &Value) -> String {
    owner_raw(record).trim().to_string()
}

fn owner_of_with_fallback(record: &Value, fallback: Option<&String>) -> String {
    for key in ["privateOwnerUserId", "ownerUserId"] {
        if js_truthy(record.get(key)) {
            return field_trim(record, key);
        }
    }
    fallback
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

fn owner_id_lookup(record: &Value) -> Option<String> {
    if js_truthy(record.get("ownerId")) {
        Some(field_string(record, "ownerId"))
    } else {
        None
    }
}

fn term_owner_of(term: &Value) -> String {
    field_string(term, "privateOwnerUserId")
}

/// Escopo resolvido (`scope` + dono do particular).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TermScope {
    /// `office` ou `private`.
    pub scope: String,
    /// Dono quando particular.
    pub private_owner_user_id: String,
}

/// Normaliza um termo de monitoramento (`scope` no máximo `private`/`office`
/// e dono apenas no escopo particular).
pub fn normalize_term_scope(term: &Value) -> Value {
    let raw_scope = field_string(term, "scope").to_lowercase();
    let scope = if raw_scope == PRIVATE {
        PRIVATE
    } else {
        OFFICE
    };
    let owner = if scope == PRIVATE {
        first_truthy_trim(term, &["privateOwnerUserId", "ownerUserId"])
    } else {
        String::new()
    };
    let mut next = term.as_object().cloned().unwrap_or_default();
    insert_string(&mut next, "scope", scope);
    if owner.is_empty() {
        next.remove("privateOwnerUserId");
        next.remove("ownerUserId");
    } else {
        insert_string(&mut next, "privateOwnerUserId", &owner);
        insert_string(&mut next, "ownerUserId", &owner);
    }
    Value::Object(next)
}

/// Normaliza a lista de termos ativos de monitoramento.
pub fn normalize_monitoring_terms(terms: &[Value]) -> Vec<Value> {
    terms
        .iter()
        .filter(|term| {
            js_truthy(Some(term)) && !matches!(term.get("active"), Some(Value::Bool(false)))
        })
        .map(normalize_term_scope)
        .collect()
}

/// Termo que acompanha um processo pelo número CNJ, sem OAB.
pub fn is_process_monitoring_term(term: &Value) -> bool {
    field_string(term, "type").to_lowercase() == "process"
}

/// Apenas os dígitos do número do processo do termo.
pub fn monitoring_term_process_digits(term: &Value) -> String {
    digits_only(&field_string(term, "processNumber"))
}

/// Formata um número CNJ de 20 dígitos monitorado; qualquer outro tamanho
/// permanece apenas com dígitos.
pub fn format_monitored_process_number(value: &str) -> String {
    let digits = digits_only(value);
    if digits.len() != 20 {
        return digits;
    }
    format!(
        "{}-{}.{}.{}.{}.{}",
        &digits[0..7],
        &digits[7..9],
        &digits[9..13],
        &digits[13..14],
        &digits[14..16],
        &digits[16..20]
    )
}

/// Índice de termos normalizados por `id`.
pub fn monitoring_terms_by_id(terms: &[Value]) -> HashMap<String, Value> {
    let mut index = HashMap::new();
    for term in normalize_monitoring_terms(terms) {
        let id = field_string(&term, "id");
        if !id.is_empty() {
            index.insert(id, term);
        }
    }
    index
}

/// Escopo derivado dos termos monitorados de um registro.
pub fn scope_from_term_ids(
    term_ids: Option<&Value>,
    terms_by_id: &HashMap<String, Value>,
) -> Option<TermScope> {
    let ids: Vec<String> = term_ids
        .and_then(Value::as_array)
        .map(|items| items.iter().map(|item| js_string(Some(item))).collect())
        .unwrap_or_default();
    if let Some(office) = ids
        .iter()
        .filter_map(|id| terms_by_id.get(id))
        .find(|term| field_string(term, "scope") != PRIVATE)
    {
        let _ = office;
        return Some(TermScope {
            scope: OFFICE.into(),
            private_owner_user_id: String::new(),
        });
    }
    if let Some(private_term) = ids
        .iter()
        .filter_map(|id| terms_by_id.get(id))
        .find(|term| field_string(term, "scope") == PRIVATE)
    {
        return Some(TermScope {
            scope: PRIVATE.into(),
            private_owner_user_id: term_owner_of(private_term),
        });
    }
    None
}

/// O dono informado corresponde ao usuário (por id, userId ou username)?
pub fn owner_matches_user(owner: &str, user: &Value) -> bool {
    let value = owner.trim();
    if value.is_empty() {
        return false;
    }
    ["id", "userId", "username"].iter().any(|key| {
        let candidate = if js_truthy(user.get(*key)) {
            field_string(user, key).trim().to_string()
        } else {
            String::new()
        };
        !candidate.is_empty() && candidate == value
    })
}

/// Apenas os dígitos de um número de processo.
pub fn process_digits(value: &str) -> String {
    digits_only(value)
}

/// Índice de processos por id, número formatado e dígitos do CNJ. Processo do
/// escritório vence registro privado com a mesma chave.
pub fn process_index_for_state(processes: &[Value]) -> HashMap<String, Value> {
    let mut index: HashMap<String, Value> = HashMap::new();
    for process in processes {
        if !process.is_object() {
            continue;
        }
        let id = field_trim(process, "id");
        if !id.is_empty() && !index.contains_key(&id) {
            index.insert(id, process.clone());
        }
        if js_truthy(process.get("captureSuppressed")) {
            continue;
        }
        for key in ["number", "processNumber"] {
            let value = field_trim(process, key);
            if !value.is_empty() {
                let replace = match index.get(&value) {
                    None => true,
                    Some(existing) => {
                        field_string(existing, "scope") == PRIVATE
                            && field_string(process, "scope") != PRIVATE
                    }
                };
                if replace {
                    index.insert(value.clone(), process.clone());
                }
            }
            let digits = process_digits(&value);
            if !digits.is_empty() {
                let replace = match index.get(&digits) {
                    None => true,
                    Some(existing) => {
                        field_string(existing, "scope") == PRIVATE
                            && field_string(process, "scope") != PRIVATE
                    }
                };
                if replace {
                    index.insert(digits, process.clone());
                }
            }
        }
    }
    index
}

/// Localiza o processo de um registro de monitoramento por `processId`,
/// `process` ou `processNumber` (formatado ou apenas dígitos).
pub fn process_for_monitoring_record(
    record: &Value,
    index: &HashMap<String, Value>,
) -> Option<Value> {
    if !record.is_object() && !matches!(record, Value::Array(_)) {
        return None;
    }
    for key in ["processId", "process", "processNumber"] {
        let value = field_trim(record, key);
        if value.is_empty() {
            continue;
        }
        if let Some(found) = index.get(&value) {
            return Some(found.clone());
        }
        let digits = process_digits(&value);
        if !digits.is_empty() {
            if let Some(found) = index.get(&digits) {
                return Some(found.clone());
            }
        }
    }
    None
}

/// Dono efetivo de um registro privado, pela precedência de vínculos do Senda.
pub fn private_owner_for_record(
    record: &Value,
    terms_by_id: &HashMap<String, Value>,
    process_index: &HashMap<String, Value>,
    contact_index: &HashMap<String, Value>,
) -> String {
    if !record.is_object() {
        return String::new();
    }
    let private_record = field_string(record, "scope") == PRIVATE;
    if private_record {
        let explicit_owner = first_truthy_trim(record, &["privateOwnerUserId", "ownerUserId"]);
        if !explicit_owner.is_empty() {
            return explicit_owner;
        }
    }
    let owner_type = field_string(record, "ownerType");
    let owner_id = owner_id_lookup(record);
    let mut linked_process = if owner_type == "process" {
        owner_id
            .as_ref()
            .and_then(|id| process_index.get(id))
            .cloned()
    } else {
        None
    };
    if linked_process.is_none() {
        linked_process = process_for_monitoring_record(record, process_index);
    }
    if linked_process.is_none() {
        if let Some(entry) = record.get("entrada") {
            linked_process = process_for_monitoring_record(entry, process_index);
        }
    }
    if let Some(process) = &linked_process {
        if field_string(process, "scope") == PRIVATE {
            return owner_of(process);
        }
    }
    if owner_type == "contact" {
        if let Some(contact) = owner_id.as_ref().and_then(|id| contact_index.get(id)) {
            if field_string(contact, "scope") == PRIVATE {
                return owner_of(contact);
            }
        }
    }
    if let Some(numbers) = record
        .get("relatedProcessNumbers")
        .and_then(Value::as_array)
    {
        for number in numbers {
            let probe = serde_json::json!({ "process": js_string(Some(number)) });
            if let Some(process) = process_for_monitoring_record(&probe, process_index) {
                if field_string(&process, "scope") == PRIVATE {
                    return owner_of(&process);
                }
            }
        }
    }
    if let Some(from_terms) = scope_from_term_ids(record.get("monitoredTermIds"), terms_by_id) {
        if from_terms.scope == PRIVATE {
            return from_terms.private_owner_user_id;
        }
    }
    if private_record {
        return field_trim(record, "createdByUserId");
    }
    String::new()
}

fn term_numbers(term: &Value) -> Vec<String> {
    let mut primary: Vec<String> = Vec::new();
    for key in ["oabNumber", "oab"] {
        let digits = digits_only(&field_string(term, key));
        if digits.len() >= 3 && !primary.contains(&digits) {
            primary.push(digits);
        }
    }
    if !primary.is_empty() {
        return primary;
    }
    let mut fallback: Vec<String> = Vec::new();
    let digits = digits_only(&field_string(term, "registration"));
    if digits.len() >= 3 {
        fallback.push(digits);
    }
    fallback
}

fn contains_bounded_number(text: &str, number: &str) -> bool {
    if number.is_empty() {
        return false;
    }
    let bytes = text.as_bytes();
    for (position, _) in text.match_indices(number) {
        let before_ok = position == 0 || !bytes[position - 1].is_ascii_digit();
        let end = position + number.len();
        let after_ok = end >= bytes.len() || !bytes[end].is_ascii_digit();
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

/// Evidência de termo de monitoramento em um registro: OAB por advogado,
/// número da OAB no texto ou nome (apenas para termos sem OAB).
pub fn matches_term_evidence(record: &Value, term: &Value) -> bool {
    if !term.is_object() && !record.is_object() {
        return false;
    }
    let numbers = term_numbers(term);
    let mut lawyers: Vec<&Value> = Vec::new();
    for key in ["publicationLawyers", "lawyers"] {
        if let Some(items) = record.get(key).and_then(Value::as_array) {
            lawyers.extend(items.iter());
        }
    }
    let term_uf = field_string(term, "oabUf");
    if lawyers.iter().any(|lawyer| {
        let oab = digits_only(&field_string(lawyer, "oab"));
        let uf = field_string(lawyer, "uf").to_uppercase();
        !oab.is_empty()
            && numbers.contains(&oab)
            && (term_uf.is_empty() || uf.is_empty() || term_uf.to_uppercase() == uf)
    }) {
        return true;
    }
    let text = format!(
        "{} {}",
        field_string(record, "term"),
        field_string(record, "lawyers")
    )
    .to_lowercase();
    if numbers
        .iter()
        .any(|number| contains_bounded_number(&text, number))
    {
        return true;
    }
    if !numbers.is_empty() {
        return false;
    }
    let name = field_trim(term, "name").to_lowercase();
    !name.is_empty() && text.contains(&name)
}

/// Evidência de termo com precedência de escritório sobre privado.
pub fn term_evidence(record: &Value, terms: &[Value]) -> Option<TermScope> {
    if let Some(_office) = terms
        .iter()
        .find(|term| field_string(term, "scope") != PRIVATE && matches_term_evidence(record, term))
    {
        return Some(TermScope {
            scope: OFFICE.into(),
            private_owner_user_id: String::new(),
        });
    }
    if let Some(private_term) = terms
        .iter()
        .find(|term| field_string(term, "scope") == PRIVATE && matches_term_evidence(record, term))
    {
        return Some(TermScope {
            scope: PRIVATE.into(),
            private_owner_user_id: term_owner_of(private_term),
        });
    }
    None
}

fn apply_suppressed_scope(record: &Value) -> Value {
    let owner = owner_of(record);
    if !owner.is_empty() {
        with_scope_private_owner(record, &owner)
    } else {
        with_scope_office(record, true)
    }
}

fn apply_publication_scope(
    record: &Value,
    terms: &[Value],
    terms_by_id: &HashMap<String, Value>,
) -> Value {
    if !record.is_object() {
        return record.clone();
    }
    if js_truthy(record.get("captureSuppressed")) {
        return apply_suppressed_scope(record);
    }
    if let Some(evidence) = term_evidence(record, terms) {
        if evidence.scope == OFFICE {
            return with_scope_office(record, true);
        }
        if !evidence.private_owner_user_id.is_empty() {
            return with_scope_private_owner(record, &evidence.private_owner_user_id);
        }
    }
    if field_string(record, "scope") == PRIVATE {
        let owner = owner_of(record);
        if !owner.is_empty() {
            return with_scope_private_owner(record, &owner);
        }
        if let Some(from_private_terms) =
            scope_from_term_ids(record.get("monitoredTermIds"), terms_by_id)
        {
            if from_private_terms.scope == PRIVATE
                && !from_private_terms.private_owner_user_id.is_empty()
            {
                return with_scope_private_owner(record, &from_private_terms.private_owner_user_id);
            }
        }
        return with_scope_private_no_owner(record);
    }
    if let Some(from_terms) = scope_from_term_ids(record.get("monitoredTermIds"), terms_by_id) {
        if from_terms.scope == OFFICE {
            return with_scope_office(record, true);
        }
        if from_terms.scope == PRIVATE {
            return with_scope_private_owner(record, &from_terms.private_owner_user_id);
        }
    }
    with_scope_office(record, false)
}

/// Verdadeiro quando o registro tem evidência de termo de escritório.
pub fn has_office_term_evidence(
    record: &Value,
    terms: &[Value],
    terms_by_id: &HashMap<String, Value>,
) -> bool {
    if !record.is_object() || js_truthy(record.get("captureSuppressed")) {
        return false;
    }
    if let Some(evidence) = term_evidence(record, terms) {
        return evidence.scope == OFFICE;
    }
    scope_from_term_ids(record.get("monitoredTermIds"), terms_by_id)
        .is_some_and(|scope| scope.scope == OFFICE)
}

fn is_djen_process(record: &Value) -> bool {
    let source = field_string(record, "source").to_lowercase();
    if source.contains("djen") || source.contains("cnj") {
        return true;
    }
    field_string(record, "id")
        .to_lowercase()
        .starts_with("djen:process")
}

fn apply_process_scope(
    record: &Value,
    terms: &[Value],
    terms_by_id: &HashMap<String, Value>,
    publication_scope_by_process: &HashMap<String, String>,
    publication_owner_by_process: &HashMap<String, String>,
    publication_office_by_process: &HashSet<String>,
) -> Value {
    if !record.is_object() {
        return record.clone();
    }
    if js_truthy(record.get("captureSuppressed")) {
        return apply_suppressed_scope(record);
    }
    let process_key_source = {
        let number = field_string(record, "number");
        if js_truthy(record.get("number")) {
            number
        } else {
            field_string(record, "externalId")
        }
    };
    let key = process_digits(&process_key_source);
    let publication_scope = publication_scope_by_process.get(&key).map(String::as_str);
    let _ = terms;
    if publication_office_by_process.contains(&key) {
        let owner = owner_of(record);
        let mut responsible: Vec<Value> = record
            .get("responsibleUserIds")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let already = responsible
            .iter()
            .any(|item| js_string(Some(item)) == owner);
        if !owner.is_empty() && !already {
            responsible.push(Value::String(owner));
        }
        let mut next = record.as_object().cloned().unwrap_or_default();
        insert_string(&mut next, "scope", OFFICE);
        next.remove("privateOwnerUserId");
        next.insert("responsibleUserIds".into(), Value::Array(responsible));
        return Value::Object(next);
    }
    if field_string(record, "scope") == PRIVATE {
        let fallback = if is_djen_process(record) && publication_scope == Some(PRIVATE) {
            publication_owner_by_process.get(&key)
        } else {
            None
        };
        let owner = owner_of_with_fallback(record, fallback);
        if !owner.is_empty() {
            return with_scope_private_owner(record, &owner);
        }
        return with_scope_private_no_owner(record);
    }
    if publication_scope == Some(OFFICE) {
        return with_scope_office(record, true);
    }
    if field_string(record, "scope") == OFFICE && js_truthy(record.get("promotedFromPrivateAt")) {
        return with_scope_office(record, true);
    }
    if publication_scope == Some(PRIVATE) && is_djen_process(record) {
        let owner = owner_of_with_fallback(
            record,
            publication_owner_by_process.get(&process_digits(&process_key_source)),
        );
        if !owner.is_empty() {
            return with_scope_private_owner(record, &owner);
        }
        return with_scope_private_no_owner(record);
    }
    if let Some(from_terms) = scope_from_term_ids(record.get("monitoredTermIds"), terms_by_id) {
        if from_terms.scope == PRIVATE {
            return with_scope_private_owner(record, &from_terms.private_owner_user_id);
        }
    }
    with_scope_office(record, true)
}

/// Aplica o escopo de monitoramento a registros legados e aos capturados por
/// termos com `scope`. Escritório vence quando o mesmo registro contém termo
/// office e private. Também repara a migração antiga em que
/// `term-principal` virou office mas publicações privadas mantiveram o texto
/// OAB privado.
pub fn apply_monitoring_scopes(state: &Value) -> Value {
    if !state.is_object() {
        return state.clone();
    }
    let terms = normalize_monitoring_terms(
        state
            .get("terms")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    );
    let terms_by_id = monitoring_terms_by_id(&terms);
    let mut next = state.as_object().cloned().unwrap_or_default();

    if let Some(intimations) = state.get("intimations").and_then(Value::as_array) {
        let mapped: Vec<Value> = intimations
            .iter()
            .map(|record| apply_publication_scope(record, &terms, &terms_by_id))
            .collect();
        next.insert("intimations".into(), Value::Array(mapped));
    }
    if let Some(communications) = state.get("communications").and_then(Value::as_array) {
        let mapped: Vec<Value> = communications
            .iter()
            .map(|record| apply_publication_scope(record, &terms, &terms_by_id))
            .collect();
        next.insert("communications".into(), Value::Array(mapped));
    }

    let mut publication_scope_by_process: HashMap<String, String> = HashMap::new();
    let mut publication_owner_by_process: HashMap<String, String> = HashMap::new();
    let mut publication_office_by_process: HashSet<String> = HashSet::new();
    let publications: Vec<&Value> = next
        .get("intimations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .chain(
            next.get("communications")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        )
        .collect();
    for publication in publications {
        if js_truthy(publication.get("captureSuppressed")) {
            continue;
        }
        let process_raw = if js_truthy(publication.get("process")) {
            field_string(publication, "process")
        } else {
            field_string(publication, "processNumber")
        };
        let digits = process_digits(&process_raw);
        if digits.is_empty() {
            continue;
        }
        if has_office_term_evidence(publication, &terms, &terms_by_id) {
            publication_office_by_process.insert(digits.clone());
        }
        let current = publication_scope_by_process.get(&digits).cloned();
        if field_string(publication, "scope") == OFFICE || current.as_deref() == Some(OFFICE) {
            publication_scope_by_process.insert(digits, OFFICE.into());
        } else if field_string(publication, "scope") == PRIVATE && current.is_none() {
            publication_scope_by_process.insert(digits.clone(), PRIVATE.into());
            publication_owner_by_process.insert(digits, owner_raw(publication));
        }
    }

    if let Some(processes) = state.get("processes").and_then(Value::as_array) {
        let mapped: Vec<Value> = processes
            .iter()
            .map(|process| {
                apply_process_scope(
                    process,
                    &terms,
                    &terms_by_id,
                    &publication_scope_by_process,
                    &publication_owner_by_process,
                    &publication_office_by_process,
                )
            })
            .collect();
        next.insert("processes".into(), Value::Array(mapped));
    }
    let process_index = process_index_for_state(
        next.get("processes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    );

    let apply_linked = |record: &Value, contact_index: Option<&HashMap<String, Value>>| -> Value {
        if !record.is_object() {
            return record.clone();
        }
        if js_truthy(record.get("captureSuppressed")) {
            return apply_suppressed_scope(record);
        }
        let owner_type = field_string(record, "ownerType");
        let owner_id = owner_id_lookup(record);
        let mut linked = if owner_type == "process" {
            owner_id
                .as_ref()
                .and_then(|id| process_index.get(id))
                .cloned()
        } else {
            None
        };
        if linked.is_none() {
            linked = process_for_monitoring_record(record, &process_index);
        }
        if linked.is_none() {
            if let Some(numbers) = record
                .get("relatedProcessNumbers")
                .and_then(Value::as_array)
            {
                for number in numbers {
                    let probe = serde_json::json!({ "process": js_string(Some(number)) });
                    if let Some(found) = process_for_monitoring_record(&probe, &process_index) {
                        linked = Some(found);
                        break;
                    }
                }
            }
        }
        if let Some(process) = &linked {
            if field_string(process, "scope") == PRIVATE {
                let owner = owner_of(process);
                if !owner.is_empty() {
                    return with_scope_private_owner(record, &owner);
                }
                return record.clone();
            }
        }
        if owner_type == "contact" {
            if let Some(index) = contact_index {
                if let Some(contact) = owner_id.as_ref().and_then(|id| index.get(id)) {
                    if field_string(contact, "scope") == PRIVATE {
                        let owner = owner_of(contact);
                        if !owner.is_empty() {
                            return with_scope_private_owner(record, &owner);
                        }
                        return record.clone();
                    }
                }
            }
        }
        if field_string(record, "scope") == PRIVATE {
            let owner = owner_of(record);
            if !owner.is_empty() {
                return with_scope_private_owner(record, &owner);
            }
            return with_scope_private_no_owner(record);
        }
        if let Some(from_terms) = scope_from_term_ids(record.get("monitoredTermIds"), &terms_by_id)
        {
            if from_terms.scope == PRIVATE {
                return with_scope_private_owner(record, &from_terms.private_owner_user_id);
            }
        }
        with_scope_office(record, true)
    };

    if let Some(contacts) = state.get("contacts").and_then(Value::as_array) {
        let mapped: Vec<Value> = contacts
            .iter()
            .map(|record| apply_linked(record, None))
            .collect();
        next.insert("contacts".into(), Value::Array(mapped));
    }
    let mut contact_index: HashMap<String, Value> = HashMap::new();
    if let Some(contacts) = next.get("contacts").and_then(Value::as_array) {
        for contact in contacts {
            let id = field_string(contact, "id");
            if !id.is_empty() {
                contact_index.insert(id, contact.clone());
            }
        }
    }
    for name in ["tasks", "agenda", "documents", "leads"] {
        if let Some(items) = state.get(name).and_then(Value::as_array) {
            let mapped: Vec<Value> = items
                .iter()
                .map(|record| apply_linked(record, Some(&contact_index)))
                .collect();
            next.insert(name.into(), Value::Array(mapped));
        }
    }

    let mut intimations_by_id: HashMap<String, Value> = HashMap::new();
    if let Some(intimations) = next.get("intimations").and_then(Value::as_array) {
        for item in intimations {
            let id = {
                let id = field_string(item, "id");
                if !id.is_empty() {
                    id
                } else {
                    field_string(item, "externalId")
                }
            };
            intimations_by_id.insert(id, item.clone());
        }
    }
    for name in ["tasks", "agenda", "documents"] {
        let Some(items) = next.get(name).and_then(Value::as_array).cloned() else {
            continue;
        };
        let mapped: Vec<Value> = items
            .into_iter()
            .map(|record| {
                if field_string(&record, "scope") == PRIVATE
                    || !js_truthy(record.get("intimationId"))
                {
                    return record;
                }
                let source_id = field_string(&record, "intimationId");
                let Some(source) = intimations_by_id.get(&source_id) else {
                    return record;
                };
                if field_string(source, "scope") != PRIVATE {
                    return record;
                }
                let owner = owner_of(source);
                if !owner.is_empty() {
                    with_scope_private_owner(&record, &owner)
                } else {
                    record
                }
            })
            .collect();
        next.insert(name.into(), Value::Array(mapped));
    }
    Value::Object(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn terms() -> Vec<Value> {
        vec![
            json!({"id": "office", "name": "Escritório Teste", "registration": "OAB/RS 000001", "scope": "office", "primary": true}),
            json!({"id": "private", "name": "Advogada Teste", "registration": "OAB/RS 000002", "scope": "private", "privateOwnerUserId": "u-owner"}),
        ]
    }

    #[test]
    fn escopo_aplica_privado_por_termo_e_escritorio_vence() {
        let state = json!({
            "terms": terms(),
            "processes": [
                {"id": "p-private", "number": "5000000-00.2026.8.21.0001", "monitoredTermIds": ["private"]},
                {"id": "p-office", "number": "5000001-00.2026.8.21.0001", "monitoredTermIds": ["office"]},
                {"id": "p-both", "number": "5000002-00.2026.8.21.0001", "monitoredTermIds": ["private", "office"]}
            ],
            "intimations": [
                {"id": "pub-private", "process": "5000000-00.2026.8.21.0001", "monitoredTermIds": ["private"]},
                {"id": "pub-both", "process": "5000002-00.2026.8.21.0001", "monitoredTermIds": ["private", "office"]}
            ],
            "tasks": [
                {"id": "task-private", "process": "5000000-00.2026.8.21.0001"},
                {"id": "task-office", "process": "5000001-00.2026.8.21.0001"}
            ],
            "contacts": [
                {"id": "c-private", "relatedProcessNumbers": ["5000000-00.2026.8.21.0001"]}
            ],
            "agenda": [],
            "documents": []
        });
        let scoped = apply_monitoring_scopes(&state);
        let find = |collection: &str, id: &str| -> Value {
            scoped
                .get(collection)
                .and_then(Value::as_array)
                .and_then(|items| items.iter().find(|item| item["id"] == id))
                .cloned()
                .unwrap_or(Value::Null)
        };
        assert_eq!(find("processes", "p-private")["scope"], "private");
        assert_eq!(
            find("processes", "p-private")["privateOwnerUserId"],
            "u-owner"
        );
        assert_eq!(find("processes", "p-office")["scope"], "office");
        assert_eq!(find("processes", "p-both")["scope"], "office");
        assert_eq!(find("intimations", "pub-private")["scope"], "private");
        assert_eq!(find("intimations", "pub-both")["scope"], "office");
        assert_eq!(find("tasks", "task-private")["scope"], "private");
        assert_eq!(
            find("tasks", "task-private")["privateOwnerUserId"],
            "u-owner"
        );
        assert_eq!(find("tasks", "task-office")["scope"], "office");
        assert_eq!(
            scoped["contacts"]
                .as_array()
                .and_then(|items| items.first())
                .map(|item| item["scope"].clone()),
            Some(json!("private"))
        );
    }

    #[test]
    fn migracao_antiga_reclassifica_publicacao_e_processo_djen() {
        let scoped = apply_monitoring_scopes(&json!({
            "terms": terms(),
            "processes": [{
                "id": "djen:process:50000030020268210001",
                "number": "5000003-00.2026.8.21.0001",
                "source": "DJEN / CNJ Oficial",
                "monitoredTermIds": ["office"],
                "scope": "office"
            }],
            "intimations": [{
                "id": "pub-legacy-private",
                "process": "5000003-00.2026.8.21.0001",
                "term": "Advogada Teste · OAB/RS 000002",
                "monitoredTermIds": ["office"],
                "scope": "office"
            }],
            "tasks": [],
            "contacts": [],
            "agenda": [],
            "documents": []
        }));
        assert_eq!(scoped["intimations"][0]["scope"], "private");
        assert_eq!(scoped["intimations"][0]["privateOwnerUserId"], "u-owner");
        assert_eq!(scoped["processes"][0]["scope"], "private");
        assert_eq!(scoped["processes"][0]["privateOwnerUserId"], "u-owner");
    }

    #[test]
    fn processo_privado_sem_dono_nao_e_rebaixado() {
        let scoped = apply_monitoring_scopes(&json!({
            "processes": [{"id": "p-private-sem-dono", "number": "5000000-00.2026.8.21.9999", "scope": "private"}],
            "intimations": [{"id": "pub-sem-dono", "process": "5000000-00.2026.8.21.9999"}],
            "tasks": [{"id": "task-private-sem-dono", "scope": "private"}],
            "contacts": [],
            "agenda": [],
            "documents": []
        }));
        assert_eq!(scoped["processes"][0]["scope"], "private");
        assert_eq!(scoped["tasks"][0]["scope"], "private");
    }

    #[test]
    fn termo_office_promove_processo_privado_preservando_dono() {
        let scoped = apply_monitoring_scopes(&json!({
            "terms": terms(),
            "processes": [{
                "id": "p-private-office",
                "number": "5000004-00.2026.8.21.0001",
                "scope": "private",
                "privateOwnerUserId": "u-owner"
            }],
            "intimations": [{
                "id": "pub-office-term",
                "process": "5000004-00.2026.8.21.0001",
                "monitoredTermIds": ["office"]
            }],
            "tasks": [],
            "contacts": [],
            "agenda": [],
            "documents": []
        }));
        assert_eq!(scoped["processes"][0]["scope"], "office");
        let responsible = scoped["processes"][0]["responsibleUserIds"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(responsible.iter().any(|item| item == "u-owner"));
        assert_eq!(scoped["intimations"][0]["scope"], "office");
    }

    #[test]
    fn djen_privado_sem_dono_recupera_dono_da_publicacao() {
        let scoped = apply_monitoring_scopes(&json!({
            "terms": terms(),
            "processes": [{
                "id": "djen:process:50000050020268210001",
                "number": "5000005-00.2026.8.21.0001",
                "source": "DJEN / CNJ Oficial",
                "scope": "private"
            }],
            "intimations": [{
                "id": "pub-djen-private-owner",
                "process": "5000005-00.2026.8.21.0001",
                "scope": "private",
                "privateOwnerUserId": "u-owner"
            }],
            "tasks": [],
            "contacts": [],
            "agenda": [],
            "documents": []
        }));
        assert_eq!(scoped["processes"][0]["scope"], "private");
        assert_eq!(scoped["processes"][0]["privateOwnerUserId"], "u-owner");
    }

    #[test]
    fn formatacao_e_dono_por_usuario() {
        assert_eq!(
            format_monitored_process_number("50000000020268210001"),
            "5000000-00.2026.8.21.0001"
        );
        assert_eq!(format_monitored_process_number("123"), "123");
        let user = json!({"id": "u1", "username": "ana@example.test"});
        assert!(owner_matches_user("u1", &user));
        assert!(owner_matches_user("ana@example.test", &user));
        assert!(!owner_matches_user("", &user));
    }

    #[test]
    fn capture_suppressed_truthy_e_owner_id_sem_trim() {
        let scoped = apply_monitoring_scopes(&json!({
            "processes": [{
                "id": "p-sup", "number": "5000006-00.2026.8.21.0001",
                "scope": "office", "privateOwnerUserId": "u1", "captureSuppressed": "true"
            }],
            "intimations": [], "tasks": [], "contacts": [], "agenda": [], "documents": []
        }));
        assert_eq!(scoped["processes"][0]["scope"], "private");
        assert_eq!(scoped["processes"][0]["privateOwnerUserId"], "u1");

        let index = process_index_for_state(&[json!({
            "id": "p-index", "number": "5000006-00.2026.8.21.0001",
            "captureSuppressed": 1
        })]);
        assert!(index.contains_key("p-index"));
        assert!(!index.contains_key("5000006-00.2026.8.21.0001"));

        let process_index = HashMap::from([(
            "p1".to_string(),
            json!({"id": "p1", "scope": "private", "privateOwnerUserId": "u1"}),
        )]);
        let contact_index: HashMap<String, Value> = HashMap::new();
        let terms_by_id: HashMap<String, Value> = HashMap::new();
        assert_eq!(
            private_owner_for_record(
                &json!({"ownerType": "process", "ownerId": " p1 "}),
                &terms_by_id,
                &process_index,
                &contact_index
            ),
            "",
            "ownerId não é trimado no lookup direto"
        );
        assert_eq!(
            private_owner_for_record(
                &json!({"ownerType": "process", "ownerId": "p1"}),
                &terms_by_id,
                &process_index,
                &contact_index
            ),
            "u1"
        );
    }

    #[test]
    fn dono_so_espaco_nao_cai_para_publicacao_e_formas_de_retorno() {
        let scoped = apply_monitoring_scopes(&json!({
            "processes": [{
                "id": "djen:process:50000070020268210001",
                "number": "5000007-00.2026.8.21.0001",
                "source": "DJEN / CNJ Oficial",
                "scope": "private",
                "privateOwnerUserId": "   "
            }],
            "intimations": [{
                "id": "pub7", "process": "5000007-00.2026.8.21.0001",
                "scope": "private", "privateOwnerUserId": "u-pub"
            }],
            "tasks": [], "contacts": [], "agenda": [], "documents": []
        }));
        assert_eq!(scoped["processes"][0]["scope"], "private");
        assert!(
            scoped["processes"][0].get("privateOwnerUserId").is_none(),
            "dono só com espaço encerra a cadeia || e não usa o dono da publicação"
        );

        let terms = vec![json!({"id": "office", "scope": "office"})];
        let promoted = apply_monitoring_scopes(&json!({
            "terms": terms,
            "processes": [{
                "id": "p-prom", "number": "5000008-00.2026.8.21.0001"
            }],
            "intimations": [{
                "id": "pub8", "process": "5000008-00.2026.8.21.0001",
                "monitoredTermIds": ["office"]
            }],
            "tasks": [], "contacts": [], "agenda": [], "documents": []
        }));
        assert_eq!(promoted["processes"][0]["scope"], "office");
        assert_eq!(promoted["processes"][0]["responsibleUserIds"], json!([]));

        let terms_priv = vec![json!({"id": "priv", "scope": "private"})];
        let empty_owner = apply_monitoring_scopes(&json!({
            "terms": terms_priv,
            "processes": [{
                "id": "p-empty", "number": "5000009-00.2026.8.21.0001"
            }],
            "intimations": [{
                "id": "pub9", "process": "5000009-00.2026.8.21.0001",
                "monitoredTermIds": ["priv"]
            }],
            "tasks": [], "contacts": [], "agenda": [], "documents": []
        }));
        let pub_empty = &empty_owner["intimations"][0];
        assert_eq!(pub_empty["scope"], "private");
        assert_eq!(
            pub_empty.get("privateOwnerUserId"),
            Some(&json!("")),
            "fromTerms privado grava privateOwnerUserId string vazia"
        );
    }

    #[test]
    fn termos_ativos_usam_truthiness_js() {
        let terms = normalize_monitoring_terms(&[
            Value::Null,
            json!(0),
            json!(""),
            json!(false),
            json!({"id": "a", "active": false}),
            json!({"id": "b", "active": "false"}),
            json!({"id": "c"}),
        ]);
        let ids: Vec<String> = terms
            .iter()
            .filter_map(|term| term.get("id").and_then(Value::as_str))
            .map(str::to_string)
            .collect();
        assert_eq!(ids, vec!["b", "c"]);
    }
}
