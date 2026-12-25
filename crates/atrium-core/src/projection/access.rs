//! Fonte única de verdade para privacidade, supressão, índices persistidos,
//! avaliação de vínculos multi-referência e detecção/redação de segredos.

use super::principal::{AccessMode, PrincipalContext, VisibilityScope};
use super::{
    ProjectionError, ProjectionStats, CONTACT_FINANCIAL_KEYS, CREDENTIAL_SECRET_KEYS,
    EXTRA_LINKED_COLLECTIONS, EXTRA_PROCESS_FINANCIAL_KEYS, FINANCE_COLLECTIONS,
    INSIGHT_FINANCIAL_KEYS, MAX_ALIAS_HOPS, OPTIONAL_FINANCE_COLLECTIONS,
    SECRETARY_REDACTED_PROCESS_FIELDS, SECRETARY_RESTRICTED_COLLECTIONS,
};
use crate::calendar::{date_only_end_of_day_brt_ms, is_valid_date_only, parse_iso_timestamp_ms};
use crate::cnj::clean_cnj;
use crate::item_ids::same_id;
use crate::links::{object_links, LinkKind, RELATED_PROCESS_FIELDS};
use crate::office_insights::PROCESS_FINANCE_FIELDS;
use crate::privacy::{is_private_scope, private_owner_of};
use crate::roles::{
    PERM_AGENDA_READ_ALL, PERM_CLIENTS_READ_ALL, PERM_CRM_READ_ALL, PERM_DOCUMENTS_READ_ALL,
    PERM_FINANCE_READ, PERM_OFFICE_MANAGE, PERM_PROCESSES_READ_ALL, PERM_PUBLICATIONS_READ_ALL,
    PERM_TASKS_READ_ALL,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HideReason {
    Visible,
    Private,
    Suppressed,
    Alias,
    Cascade,
    Unauthorized,
}

impl HideReason {
    pub(crate) fn record_in(self, stats: &mut ProjectionStats, is_process: bool) {
        if self == HideReason::Visible {
            return;
        }
        if is_process {
            stats.hidden_processes += 1;
        }
        match self {
            HideReason::Visible => {}
            HideReason::Private => stats.hidden_private += 1,
            HideReason::Suppressed => stats.hidden_suppressed += 1,
            HideReason::Alias => stats.hidden_aliases += 1,
            HideReason::Cascade => stats.hidden_cascade += 1,
            HideReason::Unauthorized => stats.hidden_unauthorized += 1,
        }
    }
}

pub(crate) fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

pub(crate) fn trimmed_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    str_field(value, key)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Truthiness compatível com `Boolean(record?.captureSuppressed)` do Senda e
/// `monitoring_scope::js_truthy`.
pub(crate) fn js_truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

pub(crate) fn is_suppressed(record: &Value) -> bool {
    js_truthy(record.get("captureSuppressed"))
}

pub(crate) fn is_alias(record: &Value) -> bool {
    trimmed_field(record, "mergedInto").is_some()
}

/// Verifica se o registro é particular e qual o dono efetivo.
///
/// Fonte única para leitura, `classify_visibility` e guarda de escrita:
/// qualquer `scope == "private"` ou `privateOwnerUserId`/`ownerUserId` não vazio
/// torna o registro particular.
pub(crate) fn record_private_info(record: &Value) -> (bool, Option<String>) {
    let scope = str_field(record, "scope");
    let private_owner = str_field(record, "privateOwnerUserId");
    let owner = str_field(record, "ownerUserId");
    let is_private = is_private_scope(scope, private_owner, owner);
    let effective_owner = private_owner_of(private_owner, owner).or_else(|| {
        if is_private {
            trimmed_field(record, "createdByUserId").map(str::to_string)
        } else {
            None
        }
    });
    (is_private, effective_owner)
}

/// Indica se `scope`, `privateOwnerUserId` ou `ownerUserId` possuem tipo não
/// string/nulo (falha fechada contra coerção indevida).
pub(crate) fn has_malformed_scope_fields(record: &Value) -> bool {
    for key in ["scope", "privateOwnerUserId", "ownerUserId"] {
        if let Some(v) = record.get(key) {
            if !v.is_null() && !v.is_string() {
                return true;
            }
        }
    }
    false
}

/// Classifica o escopo de visibilidade de um registro individual.
pub fn classify_visibility(record: &Value) -> VisibilityScope {
    if is_suppressed(record) || is_alias(record) {
        return VisibilityScope::Suppressed;
    }
    let (is_private, _) = record_private_info(record);
    if is_private || has_malformed_scope_fields(record) {
        VisibilityScope::Private
    } else {
        VisibilityScope::Office
    }
}

pub(crate) fn check_private_access(
    record: &Value,
    principal: &PrincipalContext,
) -> Option<HideReason> {
    if has_malformed_scope_fields(record) {
        return Some(HideReason::Private);
    }
    let (is_private, owner) = record_private_info(record);
    if !is_private {
        return None;
    }
    if principal.is_unknown() || principal.is_secretary_restricted() {
        return Some(HideReason::Private);
    }
    match owner.as_deref() {
        Some(owner_id) if principal.matches_identity(owner_id) => None,
        _ => Some(HideReason::Private),
    }
}

pub(crate) fn is_credential_secret_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    CREDENTIAL_SECRET_KEYS.contains(&normalized.as_str())
}

pub(crate) fn is_process_financial_key(key: &str) -> bool {
    PROCESS_FINANCE_FIELDS.contains(&key)
        || SECRETARY_REDACTED_PROCESS_FIELDS.contains(&key)
        || EXTRA_PROCESS_FINANCIAL_KEYS.contains(&key)
}

pub(crate) fn is_contact_financial_key(key: &str) -> bool {
    CONTACT_FINANCIAL_KEYS.contains(&key) || is_process_financial_key(key)
}

pub(crate) fn is_insight_financial_key(key: &str) -> bool {
    INSIGHT_FINANCIAL_KEYS.contains(&key)
}

pub(crate) fn is_finance_collection(name: &str) -> bool {
    FINANCE_COLLECTIONS.contains(&name) || OPTIONAL_FINANCE_COLLECTIONS.contains(&name)
}

fn is_header_secret_key(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "x-api-key" | "cookie" | "set-cookie"
    )
}

pub(crate) fn strip_credential_secrets(value: &Value, in_headers: bool) -> (Value, usize) {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            let mut stripped = 0usize;
            for (key, item) in map {
                if is_credential_secret_key(key) || (in_headers && is_header_secret_key(key)) {
                    stripped += 1;
                    continue;
                }
                let child_headers = key.eq_ignore_ascii_case("headers");
                let (clean, count) = strip_credential_secrets(item, child_headers);
                stripped += count;
                out.insert(key.clone(), clean);
            }
            (Value::Object(out), stripped)
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            let mut stripped = 0usize;
            for item in items {
                let (clean, count) = strip_credential_secrets(item, in_headers);
                stripped += count;
                out.push(clean);
            }
            (Value::Array(out), stripped)
        }
        other => (other.clone(), 0),
    }
}

pub(crate) fn find_credential_secret_key(
    value: &Value,
    path: &str,
    in_headers: bool,
) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let child_path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if is_credential_secret_key(key) || (in_headers && is_header_secret_key(key)) {
                    return Some(child_path);
                }
                let child_headers = key.eq_ignore_ascii_case("headers");
                if let Some(found) = find_credential_secret_key(item, &child_path, child_headers) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                if let Some(found) = find_credential_secret_key(item, &child_path, in_headers) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn stable_json_string(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

pub(crate) use crate::item_ids::id_key as normalize_collision_key;

pub(crate) fn record_lookup_keys(record: &Value, include_process_id: bool) -> Vec<String> {
    let fields: &[&str] = if include_process_id {
        &["id", "externalId", "processId"]
    } else {
        &["id", "externalId"]
    };
    let mut keys = Vec::new();
    for field in fields {
        if let Some(k) = trimmed_field(record, field) {
            if !keys.iter().any(|existing| existing == k) {
                keys.push(k.to_string());
            }
        }
    }
    keys
}

pub(crate) fn record_primary_id(record: &Value) -> Option<String> {
    trimmed_field(record, "id")
        .or_else(|| trimmed_field(record, "externalId"))
        .map(normalize_collision_key)
}

pub(crate) fn managed_collections_for_map(map: &Map<String, Value>) -> Vec<String> {
    let mut names = BTreeSet::new();
    for name in [
        "processes",
        "tasks",
        "intimations",
        "communications",
        "publications",
        "contacts",
        "leads",
        "agenda",
        "events",
        "documents",
        "calculations",
        "terms",
        "customPrompts",
        "customLinks",
    ] {
        if map.contains_key(name) {
            names.insert(name.to_string());
        }
    }
    for name in EXTRA_LINKED_COLLECTIONS {
        if map.contains_key(name) {
            names.insert(name.to_string());
        }
    }
    names.into_iter().collect()
}

pub(crate) fn finance_collections_for_map(map: &Map<String, Value>) -> Vec<String> {
    let mut names = BTreeSet::new();
    for name in FINANCE_COLLECTIONS
        .iter()
        .chain(OPTIONAL_FINANCE_COLLECTIONS.iter())
    {
        if map.contains_key(*name) {
            names.insert((*name).to_string());
        }
    }
    names.into_iter().collect()
}

// ---------------------------------------------------------------------------
// Expiração estritamente fail-closed de AccessGrant (B-5)
// ---------------------------------------------------------------------------

enum GrantExpiry {
    Absent,
    Valid(i64),
    Invalid,
}

fn parse_expiry_value(value: &Value) -> GrantExpiry {
    match value {
        Value::Null => GrantExpiry::Absent,
        Value::Number(n) => match n.as_f64() {
            Some(v) if v.is_finite() && v > 0.0 && v.fract() == 0.0 && v <= i64::MAX as f64 => {
                GrantExpiry::Valid(v as i64)
            }
            _ => GrantExpiry::Invalid,
        },
        Value::String(s) => {
            let raw = s.trim();
            if raw.is_empty() {
                return GrantExpiry::Absent;
            }
            if let Ok(num) = raw.parse::<i64>() {
                return if num > 0 {
                    GrantExpiry::Valid(num)
                } else {
                    GrantExpiry::Invalid
                };
            }
            if raw.len() == 10 && is_valid_date_only(raw) {
                return match date_only_end_of_day_brt_ms(raw) {
                    Some(ms) => GrantExpiry::Valid(ms),
                    None => GrantExpiry::Invalid,
                };
            }
            match parse_iso_timestamp_ms(raw) {
                Some(ms) => GrantExpiry::Valid(ms),
                None => GrantExpiry::Invalid,
            }
        }
        _ => GrantExpiry::Invalid,
    }
}

fn grant_valid(grant: &Value, principal: &PrincipalContext) -> bool {
    let Some(uid) = trimmed_field(grant, "userId") else {
        return false;
    };
    if !principal.matches_identity(uid) {
        return false;
    }
    let ms_expiry = grant
        .get("expiresAtMs")
        .map(parse_expiry_value)
        .unwrap_or(GrantExpiry::Absent);
    let str_expiry = grant
        .get("expiresAt")
        .map(parse_expiry_value)
        .unwrap_or(GrantExpiry::Absent);
    match (ms_expiry, str_expiry) {
        (GrantExpiry::Invalid, _) | (_, GrantExpiry::Invalid) => false,
        (GrantExpiry::Valid(a), GrantExpiry::Valid(b)) => a.min(b) > principal.now_ms,
        (GrantExpiry::Valid(ms), GrantExpiry::Absent)
        | (GrantExpiry::Absent, GrantExpiry::Valid(ms)) => ms > principal.now_ms,
        (GrantExpiry::Absent, GrantExpiry::Absent) => true,
    }
}

// ---------------------------------------------------------------------------
// Índices persistidos (incluindo fallback suppressed_by_number para B-6a)
// ---------------------------------------------------------------------------

pub(crate) struct ProcessIndex<'a> {
    by_id: BTreeMap<String, &'a Value>,
    by_number: BTreeMap<String, &'a Value>,
    suppressed_by_number: BTreeMap<String, &'a Value>,
}

impl<'a> ProcessIndex<'a> {
    fn build(processes: &'a [Value]) -> Self {
        let mut by_id: BTreeMap<String, &'a Value> = BTreeMap::new();
        let mut by_number: BTreeMap<String, &'a Value> = BTreeMap::new();
        let mut suppressed_by_number: BTreeMap<String, &'a Value> = BTreeMap::new();

        for process in processes {
            if !process.is_object() {
                continue;
            }
            for field in ["id", "processId"] {
                if let Some(id) = trimmed_field(process, field) {
                    by_id.entry(normalize_collision_key(id)).or_insert(process);
                }
            }
            let suppressed = is_suppressed(process);
            let (curr_private, _) = record_private_info(process);
            for field in ["number", "processNumber"] {
                let Some(raw) = trimmed_field(process, field) else {
                    continue;
                };
                let digits = clean_cnj(raw);
                for key in [normalize_collision_key(raw), digits] {
                    if key.is_empty() {
                        continue;
                    }
                    if suppressed {
                        suppressed_by_number.entry(key).or_insert(process);
                        continue;
                    }
                    let replace = match by_number.get(&key) {
                        None => true,
                        Some(existing) => {
                            let (existing_private, _) = record_private_info(existing);
                            existing_private && !curr_private
                        }
                    };
                    if replace {
                        by_number.insert(key, process);
                    }
                }
            }
        }
        Self {
            by_id,
            by_number,
            suppressed_by_number,
        }
    }

    pub(crate) fn by_explicit_id(&self, id: &str) -> Option<&'a Value> {
        let key = normalize_collision_key(id);
        if key.is_empty() {
            None
        } else {
            self.by_id.get(&key).copied()
        }
    }

    pub(crate) fn by_number_or_digits(&self, raw: &str) -> Option<&'a Value> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let norm = normalize_collision_key(trimmed);
        if let Some(found) = self.by_number.get(&norm) {
            return Some(*found);
        }
        let digits = clean_cnj(trimmed);
        if !digits.is_empty() {
            if let Some(found) = self.by_number.get(&digits) {
                return Some(*found);
            }
        }
        // Fallback para processo suprimido quando não existe processo ativo no mesmo CNJ (B-6a).
        if let Some(found) = self.suppressed_by_number.get(&norm) {
            return Some(*found);
        }
        if !digits.is_empty() {
            return self.suppressed_by_number.get(&digits).copied();
        }
        None
    }
}

pub(crate) struct ContactIndex<'a> {
    by_id: BTreeMap<String, &'a Value>,
}

impl<'a> ContactIndex<'a> {
    fn build(contacts: &'a [Value]) -> Self {
        let mut by_id = BTreeMap::new();
        for contact in contacts {
            if !contact.is_object() {
                continue;
            }
            if let Some(id) = trimmed_field(contact, "id") {
                by_id.entry(normalize_collision_key(id)).or_insert(contact);
            }
        }
        Self { by_id }
    }

    pub(crate) fn get(&self, id: &str) -> Option<&'a Value> {
        let key = normalize_collision_key(id);
        if key.is_empty() {
            None
        } else {
            self.by_id.get(&key).copied()
        }
    }
}

const PUBLICATION_LINK_FIELDS: [&str; 5] = [
    "publicationId",
    "intimationId",
    "sourceIntimationId",
    "linkedIntimationId",
    "intimationKey",
];

pub(crate) enum EntityLink<'a> {
    MissingExplicit,
    Found(&'a Value),
}

pub(crate) struct AccessContext<'a> {
    pub(crate) principal: &'a PrincipalContext,
    pub(crate) process_index: ProcessIndex<'a>,
    pub(crate) contact_index: ContactIndex<'a>,
    terms_by_id: BTreeMap<String, &'a Value>,
    alias_targets: BTreeMap<String, String>,
    hidden_process_ids: BTreeSet<String>,
    strict_hidden_process_ids: BTreeSet<String>,
    hidden_process_numbers: BTreeSet<String>,
    /// CNJs de processos ocultos por privado alheio, suprimido ou cross-workspace.
    /// Nunca subtrai CNJs visíveis (protege contra hijacking de CNJ em B-4).
    pub(crate) protected_process_numbers: BTreeSet<String>,
    hidden_publication_ids: BTreeSet<String>,
    suppressed_publication_ids: BTreeSet<String>,
    strict_hidden_contact_ids: BTreeSet<String>,
    hidden_task_ids: BTreeSet<String>,
    hidden_agenda_ids: BTreeSet<String>,
    hidden_calculation_ids: BTreeSet<String>,
}

impl<'a> AccessContext<'a> {
    pub(crate) fn build(
        persisted: &'a Map<String, Value>,
        principal: &'a PrincipalContext,
    ) -> Self {
        let processes = persisted
            .get("processes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let contacts = persisted
            .get("contacts")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let intimations = persisted
            .get("intimations")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        // Proteção defensiva para chave raiz legada "publications" (quando presente).
        let legacy_publications = persisted
            .get("publications")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let terms = persisted
            .get("terms")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);

        let process_index = ProcessIndex::build(processes);
        let contact_index = ContactIndex::build(contacts);
        let mut terms_by_id = BTreeMap::new();
        for term in terms {
            if !term.is_object() {
                continue;
            }
            if let Some(id) = trimmed_field(term, "id") {
                terms_by_id
                    .entry(normalize_collision_key(id))
                    .or_insert(term);
            }
        }
        let mut alias_targets = BTreeMap::new();
        for pub_item in intimations.iter().chain(legacy_publications.iter()) {
            if let Some(target) = trimmed_field(pub_item, "mergedInto") {
                let norm_target = normalize_collision_key(target);
                for key in record_lookup_keys(pub_item, false) {
                    alias_targets.insert(normalize_collision_key(&key), norm_target.clone());
                }
            }
        }

        let mut hidden_process_ids = BTreeSet::new();
        let mut strict_hidden_process_ids = BTreeSet::new();
        let mut hidden_process_numbers = BTreeSet::new();
        let mut visible_process_numbers = BTreeSet::new();
        let mut protected_process_numbers = BTreeSet::new();

        for process in processes {
            if !process.is_object() {
                continue;
            }
            let reason = eval_process_access_with_terms(process, principal, &terms_by_id);
            let strict_hidden = is_suppressed(process)
                || !principal.workspace_allows(process)
                || check_private_access(process, principal).is_some()
                || eval_monitored_terms_map(process, principal, &terms_by_id).is_some();

            if strict_hidden {
                for key in record_lookup_keys(process, true) {
                    strict_hidden_process_ids.insert(normalize_collision_key(&key));
                }
            }
            if reason == HideReason::Visible {
                for field in ["number", "processNumber"] {
                    if let Some(raw) = trimmed_field(process, field) {
                        visible_process_numbers.insert(normalize_collision_key(raw));
                        let digits = clean_cnj(raw);
                        if !digits.is_empty() {
                            visible_process_numbers.insert(digits);
                        }
                    }
                }
            } else {
                for key in record_lookup_keys(process, true) {
                    hidden_process_ids.insert(normalize_collision_key(&key));
                }
                for field in ["number", "processNumber"] {
                    if let Some(raw) = trimmed_field(process, field) {
                        let norm = normalize_collision_key(raw);
                        let digits = clean_cnj(raw);
                        hidden_process_numbers.insert(norm.clone());
                        // B-R2-1 + S-R2-1: protege CNJs/números legados de TODO processo oculto
                        // (privado, suprimido, cross-workspace e de outra equipe em RBAC).
                        protected_process_numbers.insert(norm);
                        if !digits.is_empty() {
                            hidden_process_numbers.insert(digits.clone());
                            protected_process_numbers.insert(digits);
                        }
                    }
                }
            }
        }
        // Em leituras de contato misto, CNJ de processo ativo visível não vira oculto.
        hidden_process_numbers.retain(|n| !visible_process_numbers.contains(n));

        let mut ctx = Self {
            principal,
            process_index,
            contact_index,
            terms_by_id,
            alias_targets,
            hidden_process_ids,
            strict_hidden_process_ids,
            hidden_process_numbers,
            protected_process_numbers,
            hidden_publication_ids: BTreeSet::new(),
            suppressed_publication_ids: BTreeSet::new(),
            strict_hidden_contact_ids: BTreeSet::new(),
            hidden_task_ids: BTreeSet::new(),
            hidden_agenda_ids: BTreeSet::new(),
            hidden_calculation_ids: BTreeSet::new(),
        };

        // Passo 1: identifica contatos estritamente ocultos (sem depender de hidden_publication_ids).
        for contact in contacts {
            if !contact.is_object() {
                continue;
            }
            if ctx.is_contact_strictly_hidden_base(contact) {
                for key in record_lookup_keys(contact, false) {
                    ctx.strict_hidden_contact_ids
                        .insert(normalize_collision_key(&key));
                }
            }
        }

        // Passo 2: identifica publicações ocultas (incluindo chave legada "publications"
        // e aliases privados/suprimidos/cross-ws).
        for pub_item in intimations.iter().chain(legacy_publications.iter()) {
            if !pub_item.is_object() {
                continue;
            }
            let reason = ctx.eval_publication_access(pub_item);
            if reason != HideReason::Visible && reason != HideReason::Alias {
                for key in record_lookup_keys(pub_item, false) {
                    let key = normalize_collision_key(&key);
                    if reason == HideReason::Suppressed {
                        ctx.suppressed_publication_ids.insert(key.clone());
                    }
                    ctx.hidden_publication_ids.insert(key);
                }
            }
        }

        // Passo 3 (I-R2-2): contatos referenciando publicação oculta também são estritamente ocultos.
        for contact in contacts {
            if !contact.is_object() {
                continue;
            }
            if ctx.references_hidden_publication(contact) {
                for key in record_lookup_keys(contact, false) {
                    ctx.strict_hidden_contact_ids
                        .insert(normalize_collision_key(&key));
                }
            }
        }

        // Passo 4: identifica tasks, agenda e calculations ocultos para cascata em `audit`.
        let tasks = persisted
            .get("tasks")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for task in tasks {
            if task.is_object() && ctx.eval_task_access(task) != HideReason::Visible {
                for key in record_lookup_keys(task, false) {
                    ctx.hidden_task_ids.insert(normalize_collision_key(&key));
                }
            }
        }
        let agenda = persisted
            .get("agenda")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let events = persisted
            .get("events")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for item in agenda.iter().chain(events.iter()) {
            if item.is_object() && ctx.eval_agenda_access(item) != HideReason::Visible {
                for key in record_lookup_keys(item, false) {
                    ctx.hidden_agenda_ids.insert(normalize_collision_key(&key));
                }
            }
        }
        let calculations = persisted
            .get("calculations")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for calc in calculations {
            if calc.is_object() && ctx.eval_calculation_access(calc) != HideReason::Visible {
                for key in record_lookup_keys(calc, false) {
                    ctx.hidden_calculation_ids
                        .insert(normalize_collision_key(&key));
                }
            }
        }

        ctx
    }

    pub(crate) fn eval_process(&self, process: &Value) -> HideReason {
        eval_process_access_with_terms(process, self.principal, &self.terms_by_id)
    }

    pub(crate) fn eval_monitored_terms(&self, record: &Value) -> Option<HideReason> {
        eval_monitored_terms_map(record, self.principal, &self.terms_by_id)
    }

    fn is_process_strictly_hidden(&self, process: &Value) -> bool {
        is_suppressed(process)
            || !self.principal.workspace_allows(process)
            || check_private_access(process, self.principal).is_some()
            || self.eval_monitored_terms(process).is_some()
    }

    fn is_contact_strictly_hidden_base(&self, contact: &Value) -> bool {
        if is_suppressed(contact)
            || !self.principal.workspace_allows(contact)
            || check_private_access(contact, self.principal).is_some()
            || self.eval_monitored_terms(contact).is_some()
        {
            return true;
        }
        for link in self.collect_process_links(contact, false) {
            match link {
                EntityLink::MissingExplicit => return true,
                EntityLink::Found(p) => {
                    if self.is_process_strictly_hidden(p) {
                        return true;
                    }
                }
            }
        }
        let (visible_refs, _hidden_refs, strict_hidden_refs) = self.contact_ref_counts(contact);
        strict_hidden_refs > 0 && visible_refs == 0
    }

    fn resolve_alias_target(&self, id: &str) -> String {
        let mut current = normalize_collision_key(id);
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_ALIAS_HOPS {
            if !seen.insert(current.clone()) {
                break;
            }
            match self.alias_targets.get(&current) {
                Some(next) => current = next.clone(),
                None => break,
            }
        }
        current
    }

    fn obj_references_hidden_publication(&self, obj: &Value) -> bool {
        if !obj.is_object() {
            return false;
        }
        for field in PUBLICATION_LINK_FIELDS {
            let Some(raw) = trimmed_field(obj, field) else {
                continue;
            };
            let norm = normalize_collision_key(raw);
            let resolved = self.resolve_alias_target(raw);
            if self.hidden_publication_ids.contains(&norm)
                || self.hidden_publication_ids.contains(&resolved)
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn references_hidden_publication(&self, record: &Value) -> bool {
        self.obj_references_hidden_publication(record)
            || record
                .get("entrada")
                .is_some_and(|e| self.obj_references_hidden_publication(e))
    }

    /// Apagar o pai apagaria um item que outra pessoa vê e esta não?
    /// Item suprimido ou unificado, ou oculto só por publicação suprimida, não conta.
    pub(crate) fn hides_nested_item_of_others(&self, field_name: &str, item: &Value) -> bool {
        if !item.is_object() || is_suppressed(item) || is_alias(item) {
            return false;
        }
        if check_private_access(item, self.principal).is_some() {
            return true;
        }
        if record_private_info(item).0 {
            return false;
        }
        let mut item = item.clone();
        self.drop_suppressed_publication_links(&mut item);
        if let Some(entrada) = item.get_mut("entrada") {
            self.drop_suppressed_publication_links(entrada);
        }
        match self.eval_nested_subitem(field_name, &item) {
            HideReason::Private | HideReason::Cascade => true,
            // Lista vedada ao papel não é item de outra pessoa.
            HideReason::Unauthorized => !self.principal.workspace_allows(&item),
            HideReason::Visible | HideReason::Suppressed | HideReason::Alias => false,
        }
    }

    fn drop_suppressed_publication_links(&self, obj: &mut Value) {
        let Some(map) = obj.as_object_mut() else {
            return;
        };
        for field in PUBLICATION_LINK_FIELDS {
            let suppressed = map.get(field).and_then(Value::as_str).is_some_and(|raw| {
                [normalize_collision_key(raw), self.resolve_alias_target(raw)]
                    .iter()
                    .any(|id| self.suppressed_publication_ids.contains(id))
            });
            if suppressed {
                map.remove(field);
            }
        }
    }

    pub(crate) fn is_hidden_process_ref(&self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(process) = self.process_index.by_explicit_id(trimmed) {
            return self.eval_process(process) != HideReason::Visible;
        }
        if let Some(process) = self.process_index.by_number_or_digits(trimmed) {
            return self.eval_process(process) != HideReason::Visible;
        }
        let norm = normalize_collision_key(trimmed);
        if self.hidden_process_ids.contains(&norm) {
            return true;
        }
        let digits = clean_cnj(trimmed);
        self.hidden_process_numbers.contains(&norm)
            || (!digits.is_empty() && self.hidden_process_numbers.contains(&digits))
    }

    pub(crate) fn is_strict_hidden_process_ref(&self, raw: &str) -> bool {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return false;
        }
        if let Some(process) = self.process_index.by_explicit_id(trimmed) {
            return self.is_process_strictly_hidden(process);
        }
        if let Some(process) = self.process_index.by_number_or_digits(trimmed) {
            return self.is_process_strictly_hidden(process);
        }
        let norm = normalize_collision_key(trimmed);
        self.strict_hidden_process_ids.contains(&norm)
    }

    fn push_process_links_from_obj(
        &self,
        obj: &Value,
        include_number: bool,
        out: &mut Vec<EntityLink<'a>>,
    ) {
        for link in object_links(obj, LinkKind::Process) {
            if !include_number && !link.required {
                continue;
            }
            let found = self.process_index.by_explicit_id(link.value).or_else(|| {
                link.accepts_number
                    .then(|| self.process_index.by_number_or_digits(link.value))
                    .flatten()
            });
            match found {
                Some(process) => out.push(EntityLink::Found(process)),
                None if link.required => out.push(EntityLink::MissingExplicit),
                None => {}
            }
        }
    }

    /// Coleta TODOS os vínculos de processo do registro (inclui `entrada` e `linkId`).
    pub(crate) fn collect_process_links(
        &self,
        record: &Value,
        skip_own_number: bool,
    ) -> Vec<EntityLink<'a>> {
        let mut out = Vec::new();
        self.push_process_links_from_obj(record, !skip_own_number, &mut out);
        if let Some(entrada) = record.get("entrada") {
            self.push_process_links_from_obj(entrada, true, &mut out);
        }
        out
    }

    fn push_contact_links_from_obj(&self, obj: &Value, out: &mut Vec<EntityLink<'a>>) {
        for link in object_links(obj, LinkKind::Contact) {
            out.push(match self.contact_index.get(link.value) {
                Some(contact) => EntityLink::Found(contact),
                None => EntityLink::MissingExplicit,
            });
        }
    }

    /// Coleta TODOS os vínculos de contato do registro (inclui `entrada` e `linkId`).
    pub(crate) fn collect_contact_links(&self, record: &Value) -> Vec<EntityLink<'a>> {
        let mut out = Vec::new();
        self.push_contact_links_from_obj(record, &mut out);
        if let Some(entrada) = record.get("entrada") {
            self.push_contact_links_from_obj(entrada, &mut out);
        }
        out
    }

    fn check_all_entity_links(
        &self,
        record: &Value,
        strict_only_for_process: bool,
        allow_missing_contact: bool,
    ) -> (Option<HideReason>, bool) {
        let proc_links = self.collect_process_links(record, false);
        let has_proc_link = !proc_links.is_empty();
        for link in proc_links {
            match link {
                EntityLink::MissingExplicit => return (Some(HideReason::Cascade), has_proc_link),
                EntityLink::Found(p) => {
                    if is_suppressed(p) {
                        return (Some(HideReason::Suppressed), has_proc_link);
                    }
                    if !self.principal.workspace_allows(p)
                        || check_private_access(p, self.principal).is_some()
                        || self.eval_monitored_terms(p).is_some()
                    {
                        return (Some(HideReason::Cascade), has_proc_link);
                    }
                    if !strict_only_for_process && self.eval_process(p) != HideReason::Visible {
                        return (Some(HideReason::Cascade), has_proc_link);
                    }
                }
            }
        }
        for link in self.collect_contact_links(record) {
            match link {
                EntityLink::MissingExplicit => {
                    if !allow_missing_contact {
                        return (Some(HideReason::Cascade), has_proc_link);
                    }
                }
                EntityLink::Found(c) => {
                    if is_suppressed(c) {
                        return (Some(HideReason::Suppressed), has_proc_link);
                    }
                    let cid_strict = record_lookup_keys(c, false).iter().any(|k| {
                        self.strict_hidden_contact_ids
                            .contains(&normalize_collision_key(k))
                    });
                    if cid_strict
                        || !self.principal.workspace_allows(c)
                        || check_private_access(c, self.principal).is_some()
                        || self.eval_monitored_terms(c).is_some()
                    {
                        return (Some(HideReason::Cascade), has_proc_link);
                    }
                }
            }
        }
        (None, has_proc_link)
    }

    pub(crate) fn has_broad_client_read(&self) -> bool {
        self.principal.has_permission(PERM_CLIENTS_READ_ALL)
            || self.principal.has_permission(PERM_CRM_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
    }

    pub(crate) fn contact_ref_counts(&self, contact: &Value) -> (usize, usize, usize) {
        let mut visible = 0usize;
        let mut hidden = 0usize;
        let mut strict_hidden = 0usize;
        for field in RELATED_PROCESS_FIELDS {
            let Some(arr) = contact.get(field).and_then(Value::as_array) else {
                continue;
            };
            for item in arr {
                let Some(raw) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                if self.is_strict_hidden_process_ref(raw) {
                    hidden += 1;
                    strict_hidden += 1;
                } else if self.is_hidden_process_ref(raw) {
                    hidden += 1;
                } else if self.process_index.by_explicit_id(raw).is_some()
                    || self.process_index.by_number_or_digits(raw).is_some()
                {
                    visible += 1;
                }
            }
        }
        (visible, hidden, strict_hidden)
    }

    fn eval_task_access(&self, task: &Value) -> HideReason {
        if !task.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(task) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || !self.principal.workspace_allows(task) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(task, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(task) {
            return reason;
        }
        if self.references_hidden_publication(task) {
            return HideReason::Cascade;
        }
        let (link_block, has_proc_link) = self.check_all_entity_links(task, false, false);
        if let Some(reason) = link_block {
            return reason;
        }
        let (is_private, _) = record_private_info(task);
        if is_private || has_proc_link || self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_TASKS_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
        {
            return HideReason::Visible;
        }
        if let Some(assignee) = trimmed_field(task, "assigneeUserId") {
            if self.principal.matches_identity(assignee) {
                return HideReason::Visible;
            }
        }
        if task
            .get("followerUserIds")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|id| self.principal.matches_identity(id))
            })
        {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_publication_access(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || self.principal.is_secretary_restricted() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        // Privacidade e termos são avaliados ANTES de HideReason::Alias (I-3).
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(item) {
            return reason;
        }
        let (link_block, has_proc_link) = self.check_all_entity_links(item, false, false);
        if let Some(reason) = link_block {
            return reason;
        }
        if is_alias(item) {
            return HideReason::Alias;
        }
        let (is_private, _) = record_private_info(item);
        if is_private || has_proc_link || self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_PUBLICATIONS_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
        {
            HideReason::Visible
        } else {
            HideReason::Unauthorized
        }
    }

    fn eval_contact_access(&self, contact: &Value) -> HideReason {
        if !contact.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(contact) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || !self.principal.workspace_allows(contact) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(contact, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(contact) {
            return reason;
        }
        if self.references_hidden_publication(contact) {
            return HideReason::Cascade;
        }
        let broad = self.has_broad_client_read();
        let (link_block, has_proc_link) = self.check_all_entity_links(contact, broad, false);
        if let Some(reason) = link_block {
            return reason;
        }
        let (visible_refs, hidden_refs, strict_hidden_refs) = self.contact_ref_counts(contact);
        if strict_hidden_refs > 0 && visible_refs == 0 {
            return HideReason::Cascade;
        }
        if hidden_refs > 0 && visible_refs == 0 && !broad {
            return HideReason::Cascade;
        }
        let (is_private, _) = record_private_info(contact);
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow || broad || visible_refs > 0 {
            return HideReason::Visible;
        }
        if has_proc_link && !broad {
            return HideReason::Visible;
        }
        if self.principal.is_secretary_restricted() {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_agenda_access(&self, event: &Value) -> HideReason {
        if !event.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(event) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || !self.principal.workspace_allows(event) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(event, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(event) {
            return reason;
        }
        if self.references_hidden_publication(event) {
            return HideReason::Cascade;
        }
        let (link_block, has_proc_link) = self.check_all_entity_links(event, false, false);
        if let Some(reason) = link_block {
            return reason;
        }
        let (is_private, _) = record_private_info(event);
        if is_private || has_proc_link || self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_AGENDA_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE)
        {
            return HideReason::Visible;
        }
        if let Some(assignee) = trimmed_field(event, "assigneeUserId") {
            if self.principal.matches_identity(assignee) {
                return HideReason::Visible;
            }
        }
        if event
            .get("followerUserIds")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|id| self.principal.matches_identity(id))
            })
        {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_document_access(&self, doc: &Value) -> HideReason {
        if !doc.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(doc) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || !self.principal.workspace_allows(doc) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(doc, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(doc) {
            return reason;
        }
        if self.references_hidden_publication(doc) {
            return HideReason::Cascade;
        }
        let broad_read = self.principal.has_permission(PERM_DOCUMENTS_READ_ALL)
            || self.principal.has_permission(PERM_OFFICE_MANAGE);
        // Contatos estritamente ocultos e vínculos privados/suprimidos/cross-ws falham antes de broad_read (B-6d/e).
        let (link_block, has_proc_link) = self.check_all_entity_links(doc, broad_read, false);
        if let Some(reason) = link_block {
            return reason;
        }
        let (is_private, _) = record_private_info(doc);
        if is_private || self.principal.access_mode == AccessMode::Shadow || broad_read {
            return HideReason::Visible;
        }
        for link in self.collect_contact_links(doc) {
            if let EntityLink::Found(c) = link {
                if self.eval_contact_access(c) == HideReason::Visible {
                    return HideReason::Visible;
                }
            }
        }
        if has_proc_link {
            return HideReason::Visible;
        }
        if self.principal.is_secretary_restricted() && self.collect_contact_links(doc).is_empty() {
            return HideReason::Visible;
        }
        HideReason::Unauthorized
    }

    fn eval_calculation_access(&self, calc: &Value) -> HideReason {
        if !calc.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(calc) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || self.principal.is_secretary_restricted() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(calc) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(calc, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(calc) {
            return reason;
        }
        if self.references_hidden_publication(calc) {
            return HideReason::Cascade;
        }
        let (link_block, has_proc_link) = self.check_all_entity_links(calc, false, false);
        if let Some(reason) = link_block {
            return reason;
        }
        let (is_private, _) = record_private_info(calc);
        if is_private || has_proc_link || self.principal.access_mode == AccessMode::Shadow {
            return HideReason::Visible;
        }
        if self.principal.has_permission(PERM_OFFICE_MANAGE)
            || self.principal.has_permission(PERM_PROCESSES_READ_ALL)
            || self.principal.has_permission(PERM_FINANCE_READ)
        {
            return HideReason::Visible;
        }
        if let Some(creator_id) = trimmed_field(calc, "createdByUserId") {
            return if self.principal.matches_identity(creator_id) {
                HideReason::Visible
            } else {
                HideReason::Unauthorized
            };
        }
        if let Some(creator) = trimmed_field(calc, "createdBy") {
            let matches_display = self
                .principal
                .display_name
                .as_deref()
                .map(str::trim)
                .is_some_and(|d| !d.is_empty() && d == creator);
            if matches_display || self.principal.matches_identity(creator) {
                return HideReason::Visible;
            }
        }
        HideReason::Unauthorized
    }

    fn eval_term_access(&self, term: &Value) -> HideReason {
        if !term.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(term) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || self.principal.is_secretary_restricted() {
            return HideReason::Unauthorized;
        }
        if !self.principal.workspace_allows(term) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(term, self.principal) {
            return reason;
        }
        let (is_private, _) = record_private_info(term);
        if is_private {
            return HideReason::Visible;
        }
        if self.principal.access_mode == AccessMode::Shadow || self.principal.is_manager() {
            HideReason::Visible
        } else {
            HideReason::Unauthorized
        }
    }

    fn eval_linked_generic_access(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(item) {
            return reason;
        }
        if self.references_hidden_publication(item) {
            return HideReason::Cascade;
        }
        let (link_block, has_proc_link) = self.check_all_entity_links(item, false, false);
        if let Some(reason) = link_block {
            return reason;
        }
        if is_alias(item) {
            return HideReason::Alias;
        }
        let (is_private, _) = record_private_info(item);
        if is_private
            || has_proc_link
            || self.principal.access_mode == AccessMode::Shadow
            || self.principal.is_manager()
        {
            HideReason::Visible
        } else {
            HideReason::Unauthorized
        }
    }

    pub(crate) fn eval_financial_entry_access(&self, entry: &Value) -> HideReason {
        if !entry.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(entry) {
            return HideReason::Suppressed;
        }
        if !self.principal.can_read_finance() || !self.principal.workspace_allows(entry) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(entry, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(entry) {
            return reason;
        }
        if self.references_hidden_publication(entry) {
            return HideReason::Cascade;
        }
        let (link_block, _) = self.check_all_entity_links(entry, true, false);
        if let Some(reason) = link_block {
            return reason;
        }
        HideReason::Visible
    }

    fn references_hidden_secondary_entity(&self, entry: &Value) -> bool {
        for field in ["taskId", "task_id"] {
            if let Some(raw) = trimmed_field(entry, field) {
                if self.hidden_task_ids.contains(&normalize_collision_key(raw)) {
                    return true;
                }
            }
        }
        for field in ["agendaId", "agenda_id", "eventId", "event_id"] {
            if let Some(raw) = trimmed_field(entry, field) {
                if self
                    .hidden_agenda_ids
                    .contains(&normalize_collision_key(raw))
                {
                    return true;
                }
            }
        }
        for field in ["calculationId", "calculation_id"] {
            if let Some(raw) = trimmed_field(entry, field) {
                if self
                    .hidden_calculation_ids
                    .contains(&normalize_collision_key(raw))
                {
                    return true;
                }
            }
        }
        let entity_type = trimmed_field(entry, "entityType")
            .or_else(|| trimmed_field(entry, "entity_type"))
            .or_else(|| trimmed_field(entry, "targetType"))
            .map(|s| s.to_ascii_lowercase());
        for field in ["entityId", "entity_id", "targetId", "target_id"] {
            if let Some(raw) = trimmed_field(entry, field) {
                let norm = normalize_collision_key(raw);
                let blocked = match entity_type.as_deref() {
                    Some("task" | "tasks") => self.hidden_task_ids.contains(&norm),
                    Some("agenda" | "event" | "events") => self.hidden_agenda_ids.contains(&norm),
                    Some("calculation" | "calculations") => {
                        self.hidden_calculation_ids.contains(&norm)
                    }
                    None => {
                        self.hidden_task_ids.contains(&norm)
                            || self.hidden_agenda_ids.contains(&norm)
                            || self.hidden_calculation_ids.contains(&norm)
                    }
                    _ => false,
                };
                if blocked {
                    return true;
                }
            }
        }
        false
    }

    pub(crate) fn eval_audit_entry_access(&self, entry: &Value) -> HideReason {
        if !entry.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(entry) {
            return HideReason::Suppressed;
        }
        if !self.principal.can_read_audit() || !self.principal.workspace_allows(entry) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(entry, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(entry) {
            return reason;
        }
        if self.references_hidden_publication(entry)
            || self.references_hidden_secondary_entity(entry)
        {
            return HideReason::Cascade;
        }
        let (link_block, _) = self.check_all_entity_links(entry, true, false);
        if let Some(reason) = link_block {
            return reason;
        }
        HideReason::Visible
    }

    fn eval_custom_item_access(&self, item: &Value) -> HideReason {
        if !item.is_object() {
            return HideReason::Unauthorized;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if self.principal.is_unknown() || !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(item) {
            return reason;
        }
        HideReason::Visible
    }

    pub(crate) fn eval_collection_item(&self, collection: &str, item: &Value) -> HideReason {
        match collection {
            "processes" => self.eval_process(item),
            "tasks" => self.eval_task_access(item),
            "intimations" | "communications" | "publications" => self.eval_publication_access(item),
            "contacts" | "leads" => self.eval_contact_access(item),
            "agenda" | "events" => self.eval_agenda_access(item),
            "documents" => self.eval_document_access(item),
            "calculations" => self.eval_calculation_access(item),
            "terms" => self.eval_term_access(item),
            "audit" => self.eval_audit_entry_access(item),
            "customPrompts" | "customLinks" => self.eval_custom_item_access(item),
            c if is_finance_collection(c) => self.eval_financial_entry_access(item),
            _ => self.eval_linked_generic_access(item),
        }
    }

    pub(crate) fn eval_nested_subitem(&self, field_name: &str, item: &Value) -> HideReason {
        if self.principal.is_secretary_restricted()
            && (SECRETARY_RESTRICTED_COLLECTIONS.contains(&field_name)
                || field_name == "publications")
        {
            return HideReason::Unauthorized;
        }
        if !item.is_object() {
            return HideReason::Visible;
        }
        if is_suppressed(item) {
            return HideReason::Suppressed;
        }
        if !self.principal.workspace_allows(item) {
            return HideReason::Unauthorized;
        }
        if let Some(reason) = check_private_access(item, self.principal) {
            return reason;
        }
        if let Some(reason) = self.eval_monitored_terms(item) {
            return reason;
        }
        if self.references_hidden_publication(item) {
            return HideReason::Cascade;
        }
        let (link_block, _) = self.check_all_entity_links(item, false, false);
        if let Some(reason) = link_block {
            return reason;
        }
        if is_alias(item) {
            return HideReason::Alias;
        }
        HideReason::Visible
    }

    /// Validação unificada de TODOS os vínculos em escrita (criação, atualização,
    /// sub-itens aninhados, financeiro e auditoria).
    pub(crate) fn validate_record_links(
        &self,
        collection: &str,
        record: &Value,
        is_finance: bool,
        skip_own_number: bool,
    ) -> Result<(), ProjectionError> {
        if self.references_hidden_publication(record) {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido vincular registro a publicação oculta.",
            ));
        }
        if self.eval_monitored_terms(record).is_some() {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido vincular registro a termo de monitoramento oculto.",
            ));
        }
        for link in self.collect_process_links(record, skip_own_number) {
            match link {
                EntityLink::MissingExplicit => {
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "não é permitido vincular registro a processo inexistente ou oculto.",
                    ));
                }
                EntityLink::Found(p) => {
                    if self.is_process_strictly_hidden(p) {
                        return Err(ProjectionError::unauthorized(
                            collection,
                            "não é permitido vincular registro a processo privado alheio, suprimido ou de outro workspace.",
                        ));
                    }
                    if !is_finance && self.eval_process(p) != HideReason::Visible {
                        return Err(ProjectionError::unauthorized(
                            collection,
                            "não é permitido vincular registro a processo oculto.",
                        ));
                    }
                }
            }
        }
        for link in self.collect_contact_links(record) {
            match link {
                EntityLink::MissingExplicit => {
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "não é permitido vincular registro a contato inexistente ou oculto.",
                    ));
                }
                EntityLink::Found(c) => {
                    let cid_strict = record_lookup_keys(c, false).iter().any(|k| {
                        self.strict_hidden_contact_ids
                            .contains(&normalize_collision_key(k))
                    });
                    if cid_strict
                        || is_suppressed(c)
                        || !self.principal.workspace_allows(c)
                        || check_private_access(c, self.principal).is_some()
                    {
                        return Err(ProjectionError::unauthorized(
                            collection,
                            "não é permitido vincular registro a contato privado alheio, suprimido ou de outro workspace.",
                        ));
                    }
                    // I-R2-1: paridade com processos — impede plantio/oráculo em contato oculto de outra equipe.
                    if !is_finance && self.eval_contact_access(c) != HideReason::Visible {
                        return Err(ProjectionError::unauthorized(
                            collection,
                            "não é permitido vincular registro a contato inexistente ou oculto.",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

fn eval_monitored_terms_map(
    record: &Value,
    principal: &PrincipalContext,
    terms_by_id: &BTreeMap<String, &Value>,
) -> Option<HideReason> {
    let ids = record.get("monitoredTermIds")?.as_array()?;
    let mut saw_office = false;
    let mut saw_suppressed = false;
    let mut saw_cross_ws = false;
    let mut saw_private_other = false;
    let mut saw_private_self = false;

    for raw in ids {
        let Some(id) = raw.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let Some(term) = terms_by_id.get(&normalize_collision_key(id)).copied() else {
            continue;
        };
        if is_suppressed(term) {
            saw_suppressed = true;
            continue;
        }
        if !principal.workspace_allows(term) {
            saw_cross_ws = true;
            continue;
        }
        let (is_private, _) = record_private_info(term);
        if is_private {
            if check_private_access(term, principal).is_some() {
                saw_private_other = true;
            } else {
                saw_private_self = true;
            }
        } else {
            saw_office = true;
        }
    }
    if saw_office {
        return None;
    }
    if saw_suppressed {
        return Some(HideReason::Suppressed);
    }
    if saw_cross_ws {
        return Some(HideReason::Cascade);
    }
    if saw_private_other && !saw_private_self {
        return Some(HideReason::Private);
    }
    None
}

fn eval_process_access_with_terms(
    process: &Value,
    principal: &PrincipalContext,
    terms_by_id: &BTreeMap<String, &Value>,
) -> HideReason {
    if !process.is_object() {
        return HideReason::Unauthorized;
    }
    if is_suppressed(process) {
        return HideReason::Suppressed;
    }
    if principal.is_unknown() || !principal.workspace_allows(process) {
        return HideReason::Unauthorized;
    }
    if let Some(reason) = check_private_access(process, principal) {
        return reason;
    }
    if let Some(reason) = eval_monitored_terms_map(process, principal, terms_by_id) {
        return reason;
    }
    let (is_private, _) = record_private_info(process);
    if is_private {
        return HideReason::Visible;
    }
    if principal.is_secretary_restricted() || principal.access_mode == AccessMode::Shadow {
        return HideReason::Visible;
    }
    if principal.has_permission(PERM_OFFICE_MANAGE)
        || principal.has_permission(PERM_PROCESSES_READ_ALL)
    {
        return HideReason::Visible;
    }
    if let Some(pid) = trimmed_field(process, "id") {
        let mut allowed = principal.allowed_process_ids.iter();
        if allowed.any(|id| same_id(id, pid)) {
            return HideReason::Visible;
        }
    }
    if process
        .get("responsibleUserIds")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .any(|id| principal.matches_identity(id))
        })
    {
        return HideReason::Visible;
    }
    if !principal.team_ids.is_empty()
        && process
            .get("assignedTeamIds")
            .and_then(Value::as_array)
            .is_some_and(|list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .any(|tid| principal.team_ids.contains(tid.trim()))
            })
    {
        return HideReason::Visible;
    }
    if process
        .get("accessGrants")
        .and_then(Value::as_array)
        .is_some_and(|grants| grants.iter().any(|g| grant_valid(g, principal)))
    {
        return HideReason::Visible;
    }
    HideReason::Unauthorized
}
