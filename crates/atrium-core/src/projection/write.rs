//! Guarda de escrita e mesclagem segura (`merge_projected_write`).

use super::access::{
    finance_collections_for_map, find_credential_secret_key, has_malformed_scope_fields, is_alias,
    is_contact_financial_key, is_credential_secret_key, is_insight_financial_key,
    is_process_financial_key, is_suppressed, managed_collections_for_map, normalize_collision_key,
    record_lookup_keys, record_primary_id, record_private_info, stable_json_string, str_field,
    strip_credential_secrets, trimmed_field, AccessContext, HideReason,
};
use super::principal::{PrincipalContext, PrincipalRole};
use super::{
    ProjectionError, ProjectionStats, WriteMergePolicy, WriteMergeResult, INSIGHT_BLOCK_KEYS,
    NESTED_FINANCE_COLLECTIONS, NESTED_PROCESS_COLLECTIONS, NON_ADMIN_READABLE_SETTINGS_KEYS,
    NON_ADMIN_WRITABLE_SETTINGS_KEYS, PUBLIC_SOURCE_KEYS, SECRETARY_RESTRICTED_COLLECTIONS,
    TOP_LEVEL_FINANCIAL_BLOCKS, VERSION_METADATA_KEYS,
};
use crate::calculations::MAX_CALCULATIONS;
use crate::cnj::clean_cnj;
use crate::links::{LinkTarget, HISTORY_COLLECTIONS, RELATED_PROCESS_FIELDS};
use crate::state::{
    find_dangerous_key, sanitize_state, validate_state, CURRENT_SCHEMA_VERSION,
    MAX_SANITIZE_ARRAY_ITEMS,
};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

fn reject_if_secret(value: &Value, path: &str, in_headers: bool) -> Result<(), ProjectionError> {
    if let Some(secret_path) = find_credential_secret_key(value, path, in_headers) {
        return Err(ProjectionError::unauthorized(
            secret_path,
            "não é permitido gravar credenciais ou segredos residuais no estado.",
        ));
    }
    Ok(())
}

fn reject_suppressed_or_alias(collection: &str, record: &Value) -> Result<(), ProjectionError> {
    if let Some(val) = record.get("captureSuppressed") {
        if js_is_non_false_flag(val) {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido criar ou ativar registro com captureSuppressed.",
            ));
        }
    }
    if is_alias(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido criar alias de fusão (mergedInto) diretamente.",
        ));
    }
    Ok(())
}

fn js_is_non_false_flag(value: &Value) -> bool {
    !matches!(value, Value::Null | Value::Bool(false))
}

fn check_process_number_collision(
    record: &Value,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
) -> Result<(), ProjectionError> {
    let mut prev_numbers = BTreeSet::new();
    if let Some(prev) = previous {
        for field in ["number", "processNumber"] {
            if let Some(raw) = prev.get(field).and_then(Value::as_str).map(str::trim) {
                if !raw.is_empty() {
                    prev_numbers.insert(normalize_collision_key(raw));
                    let digits = clean_cnj(raw);
                    if !digits.is_empty() {
                        prev_numbers.insert(digits);
                    }
                }
            }
        }
    }
    for field in ["number", "processNumber"] {
        let Some(raw) = trimmed_field(record, field) else {
            continue;
        };
        let norm = normalize_collision_key(raw);
        let digits = clean_cnj(raw);
        let unchanged =
            prev_numbers.contains(&norm) || (!digits.is_empty() && prev_numbers.contains(&digits));
        if unchanged {
            continue;
        }
        let collides = ctx.protected_process_numbers.contains(&norm)
            || (!digits.is_empty() && ctx.protected_process_numbers.contains(&digits));
        if collides {
            return Err(ProjectionError::HiddenRecordCollision {
                collection: "processes".to_string(),
                record_id: raw.to_string(),
            });
        }
    }
    Ok(())
}

/// Validação única de escopo privado e vínculos para novos registros (B-2, B-3, B-4, B-6).
fn validate_new_record_scope_and_links(
    collection: &str,
    record: &Value,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    is_finance: bool,
) -> Result<Value, ProjectionError> {
    reject_suppressed_or_alias(collection, record)?;
    reject_if_secret(record, collection, false)?;
    if !ctx.principal.workspace_allows(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "não é permitido criar registro em outro workspace.",
        ));
    }
    if has_malformed_scope_fields(record) {
        return Err(ProjectionError::unauthorized(
            collection,
            "campos de escopo ou dono possuem tipo inválido.",
        ));
    }

    let mut copy = record.as_object().cloned().unwrap_or_default();
    let explicit_scope = str_field(record, "scope").map(|s| s.trim().to_ascii_lowercase());
    let (is_private, declared_owner) = record_private_info(record);

    if is_private {
        // Impede conflito scope: "office" com ownerUserId/privateOwnerUserId (B-2).
        if explicit_scope.as_deref() == Some("office") {
            return Err(ProjectionError::unauthorized(
                collection,
                "conflito de escopo: registro 'office' não pode declarar dono privado.",
            ));
        }
        if let Some(owner) = declared_owner.as_deref() {
            if !ctx.principal.matches_identity(owner) {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido criar registro privado em nome de outro usuário.",
                ));
            }
        }
        let can_create_private = if is_finance {
            // Mesmo critério no topo e no aninhado: quem grava o financeiro
            // pode marcar o próprio lançamento como privado.
            policy.allow_private_creation
                && ctx.principal.can_write_finance()
                && !ctx.principal.identity().is_empty()
        } else if collection == "terms" {
            policy.allow_private_term_creation && ctx.principal.can_create_private_terms()
        } else {
            policy.allow_private_creation
                && ctx.principal.can_create_private()
                && policy.allowed_private_collections.contains(collection)
        };
        if !can_create_private {
            return Err(ProjectionError::unauthorized(
                collection,
                "criação de registro privado não permitida para este principal ou coleção.",
            ));
        }
        let actor_id = ctx.principal.identity().to_string();
        copy.insert("scope".into(), Value::String("private".into()));
        copy.insert("privateOwnerUserId".into(), Value::String(actor_id.clone()));
        if collection == "terms" {
            copy.insert("ownerUserId".into(), Value::String(actor_id));
        } else {
            copy.remove("ownerUserId");
        }
        copy.remove("promotedFromPrivateAt");
    } else {
        copy.insert("scope".into(), Value::String("office".into()));
        copy.remove("privateOwnerUserId");
        copy.remove("ownerUserId");
        copy.remove("promotedFromPrivateAt");
    }

    ctx.validate_record_links(collection, record, is_finance, collection == "processes")?;
    Ok(Value::Object(copy))
}

fn optional_trimmed_eq(a: Option<&Value>, b: Option<&Value>) -> bool {
    match (a, b) {
        (None, None) | (None, Some(Value::Null)) | (Some(Value::Null), None) => true,
        (Some(Value::Null), Some(Value::Null)) => true,
        (Some(Value::String(x)), Some(Value::String(y))) => x.trim() == y.trim(),
        (None | Some(Value::Null), Some(Value::String(y))) => y.trim().is_empty(),
        (Some(Value::String(x)), None | Some(Value::Null)) => x.trim().is_empty(),
        (Some(x), Some(y)) => stable_json_string(x) == stable_json_string(y),
        _ => false,
    }
}

fn check_immutable_access_fields(
    collection: &str,
    incoming: &mut Map<String, Value>,
    previous: &Map<String, Value>,
    principal: &PrincipalContext,
) -> Result<(), ProjectionError> {
    let inc_val = Value::Object(incoming.clone());
    if has_malformed_scope_fields(&inc_val) {
        return Err(ProjectionError::unauthorized(
            collection,
            "campos de escopo ou dono possuem tipo inválido.",
        ));
    }
    let prev_scope = previous
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("office");
    if let Some(inc_scope) = incoming
        .get("scope")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !inc_scope.eq_ignore_ascii_case(prev_scope) {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido alterar o escopo (office/private) de um registro existente.",
            ));
        }
    }
    for key in [
        "privateOwnerUserId",
        "ownerUserId",
        "promotedFromPrivateAt",
        "mergedInto",
    ] {
        if let Some(v) = incoming.get(key) {
            if !optional_trimmed_eq(previous.get(key), Some(v)) {
                return Err(ProjectionError::unauthorized(
                    collection,
                    format!("não é permitido alterar o campo protegido '{key}'."),
                ));
            }
        }
    }
    // workspaceId é imutável em TODAS as coleções e para TODOS os papéis (B-3).
    if let Some(inc_ws) = incoming.get("workspaceId") {
        if !optional_trimmed_eq(previous.get("workspaceId"), Some(inc_ws)) {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido alterar o workspaceId de um registro existente.",
            ));
        }
    }
    if let Some(inc_sup) = incoming.get("captureSuppressed") {
        let prev_sup = is_suppressed(&Value::Object(previous.clone()));
        let inc_sup_truthy = is_suppressed(&inc_val);
        if inc_sup_truthy != prev_sup || (!prev_sup && js_is_non_false_flag(inc_sup)) {
            return Err(ProjectionError::unauthorized(
                collection,
                "não é permitido alterar 'captureSuppressed'.",
            ));
        }
    }

    // Restaura valores oficiais de escopo/dono/workspace/supressão caso omitidos no envio.
    if let Some(v) = previous.get("scope") {
        incoming.insert("scope".into(), v.clone());
    }
    for key in [
        "privateOwnerUserId",
        "ownerUserId",
        "promotedFromPrivateAt",
        "workspaceId",
        "captureSuppressed",
        "mergedInto",
    ] {
        match previous.get(key) {
            Some(v) => {
                incoming.insert(key.into(), v.clone());
            }
            None => {
                incoming.remove(key);
            }
        }
    }

    // Em processos, só quem tem processes.assign / office.manage altera atribuições.
    if collection == "processes" && !principal.can_assign_processes() {
        for key in [
            "responsibleUserIds",
            "assignedTeamIds",
            "accessGrants",
            "assignmentStatus",
            "assignedBy",
            "assignedAt",
        ] {
            if let Some(inc_field) = incoming.get(key) {
                let prev_field = previous.get(key);
                let unchanged = match prev_field {
                    Some(p) => stable_json_string(p) == stable_json_string(inc_field),
                    None => inc_field.is_null() || inc_field.as_array().is_some_and(Vec::is_empty),
                };
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        "processes",
                        format!(
                            "não é permitido alterar o campo de atribuição '{key}' sem permissão."
                        ),
                    ));
                }
            }
            match previous.get(key) {
                Some(v) => {
                    incoming.insert(key.into(), v.clone());
                }
                None => {
                    incoming.remove(key);
                }
            }
        }
    }

    Ok(())
}

fn comparable_finance_value(
    key: &str,
    previous: Option<&Value>,
    ctx: &AccessContext<'_>,
) -> Option<Value> {
    let previous = previous?;
    if !NESTED_FINANCE_COLLECTIONS.contains(&key) {
        return Some(previous.clone());
    }
    let Some(items) = previous.as_array() else {
        return Some(previous.clone());
    };
    Some(Value::Array(
        items
            .iter()
            .filter(|item| ctx.eval_financial_entry_access(item) == HideReason::Visible)
            .cloned()
            .collect(),
    ))
}

/// Para cada item enviado, qual registro visível já gravado ele é.
///
/// O id decide; com id repetido, cada registro responde por um só item. Sem id
/// decide o conteúdo e, para o item editado, o escopo: um particular que não
/// reapareceu continua particular, e não sobram particulares além dos que
/// existiam. `None` é item novo.
fn recognize_items(
    visible: &[&Value],
    sent: &[Value],
    include_process_id: bool,
) -> Vec<Option<usize>> {
    let keys = |item: &Value| -> Vec<String> {
        let keys = record_lookup_keys(item, include_process_id);
        keys.iter().map(|k| normalize_collision_key(k)).collect()
    };
    let private = |item: &Value| record_private_info(item).0;
    let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut by_content: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut free: BTreeSet<usize> = BTreeSet::new();
    for (index, item) in visible.iter().enumerate().filter(|(_, v)| v.is_object()) {
        for key in keys(item) {
            by_key.entry(key).or_default().push(index);
        }
        by_content.entry(content_key(item)).or_default().push(index);
        free.insert(index);
    }

    // Intacto.
    let mut out = vec![None; sent.len()];
    let mut pending = Vec::new();
    for (index, item) in sent.iter().enumerate().filter(|(_, v)| v.is_object()) {
        out[index] = by_content.get_mut(&content_key(item)).and_then(Vec::pop);
        match out[index] {
            Some(origin) => {
                free.remove(&origin);
            }
            None => pending.push(index),
        }
    }
    // Mesmo id.
    pending.retain(|index| {
        let same: Vec<usize> = keys(&sent[*index])
            .iter()
            .filter_map(|key| by_key.get(key))
            .flatten()
            .copied()
            .collect();
        let left = same.iter().filter(|origin| free.contains(origin));
        out[*index] = closest(visible, left, &sent[*index]).or_else(|| {
            // Cópia a mais do mesmo id: não cria outro particular.
            let last = same.last().copied();
            last.filter(|origin| !(private(visible[*origin]) && private(&sent[*index])))
        });
        if let Some(origin) = out[*index] {
            free.remove(&origin);
        }
        same.is_empty()
    });
    // Particular sem id, editado.
    let mut gone: BTreeSet<usize> = free
        .iter()
        .copied()
        .filter(|origin| private(visible[*origin]) && keys(visible[*origin]).is_empty())
        .collect();
    if gone.is_empty() {
        return out;
    }
    pending.retain(|index| {
        if private(&sent[*index]) {
            out[*index] = closest(visible, gone.iter(), &sent[*index]);
            if let Some(origin) = out[*index] {
                gone.remove(&origin);
            }
            return false;
        }
        true
    });
    // Enviado sem a marca de particular: se não pode ser um comum editado, é o
    // particular que sumiu, e o escopo dele não muda.
    pending.retain(|index| {
        let text = without_scope(&sent[*index]);
        let same = gone.iter().find(|o| without_scope(visible[**o]) == text);
        out[*index] = same.copied();
        if let Some(origin) = out[*index] {
            gone.remove(&origin);
        }
        out[*index].is_none()
    });
    let mut commons = free.iter().filter(|o| !private(visible[**o])).count();
    let declared = |index: &usize| trimmed_field(&sent[*index], "scope").is_some();
    let (declared, silent): (Vec<usize>, Vec<usize>) = pending.into_iter().partition(declared);
    for group in [declared, silent] {
        if group.len() <= commons {
            commons -= group.len();
            continue;
        }
        for index in group {
            out[index] = closest(visible, gone.iter(), &sent[index]);
        }
    }
    out
}

/// O registro com os mesmos campos de acesso e mais campos iguais aos de `item`.
fn closest<'a>(
    visible: &[&Value],
    options: impl Iterator<Item = &'a usize>,
    item: &Value,
) -> Option<usize> {
    let likeness = |origin: &usize| {
        let old = visible[*origin];
        let access = ["scope", "privateOwnerUserId", "ownerUserId", "workspaceId"]
            .iter()
            .all(|key| optional_trimmed_eq(old.get(*key), item.get(*key)));
        let fields = old.as_object().into_iter().flatten();
        let equal = fields.filter(|(key, value)| item.get(*key) == Some(*value));
        (access, equal.count(), std::cmp::Reverse(*origin))
    };
    options.copied().max_by_key(likeness)
}

fn without_scope(item: &Value) -> String {
    let mut item = item.clone();
    if let Some(map) = item.as_object_mut() {
        for key in ["scope", "privateOwnerUserId", "ownerUserId"] {
            map.remove(key);
        }
    }
    content_key(&item)
}

/// Id do item que pertence a um registro oculto, e não ao que ele já era.
fn hidden_key(item: &Value, origin: Option<&Value>, hidden: &BTreeSet<String>) -> Option<String> {
    let own = origin.map(|origin| record_lookup_keys(origin, false));
    let own: Vec<String> = own
        .iter()
        .flatten()
        .map(|k| normalize_collision_key(k))
        .collect();
    record_lookup_keys(item, false).into_iter().find(|key| {
        let key = normalize_collision_key(key);
        hidden.contains(&key) && !own.contains(&key)
    })
}

fn preserve_and_guard_nested_finance(
    incoming: &mut Map<String, Value>,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    owner: &str,
) -> Result<(), ProjectionError> {
    if !ctx.principal.can_write_finance() {
        return Ok(());
    }
    for sub_name in NESTED_FINANCE_COLLECTIONS {
        let prev_items = previous
            .and_then(|p| p.get(sub_name))
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut hidden = Vec::new();
        let mut hidden_ids = BTreeSet::new();
        let mut visible: Vec<&Value> = Vec::new();
        for item in prev_items {
            if ctx.eval_financial_entry_access(item) == HideReason::Visible {
                visible.push(item);
            } else {
                for key in record_lookup_keys(item, false) {
                    hidden_ids.insert(normalize_collision_key(&key));
                }
                hidden.push(item.clone());
            }
        }
        let Some(inc_val) = incoming.get(sub_name) else {
            if !hidden.is_empty() {
                restored.hidden_financial_records += hidden.len();
                incoming.insert(sub_name.into(), Value::Array(prev_items.to_vec()));
            }
            continue;
        };
        let Some(inc_items) = inc_val.as_array() else {
            return Err(ProjectionError::InvalidState(format!(
                "Sub-coleção '{owner}.{sub_name}' deve ser um array JSON."
            )));
        };
        let mut merged = hidden.clone();
        let origins = recognize_items(&visible, inc_items, false);
        for (item, origin) in inc_items.iter().zip(origins) {
            let prev_item = origin.map(|index| visible[index]);
            if let Some(record_id) = hidden_key(item, prev_item, &hidden_ids) {
                return Err(ProjectionError::HiddenRecordCollision {
                    collection: format!("{owner}.{sub_name}"),
                    record_id,
                });
            }
            if !item.is_object() {
                return Err(ProjectionError::InvalidState(format!(
                    "Lançamento inválido em '{owner}.{sub_name}'."
                )));
            }
            reject_if_secret(item, &format!("{owner}.{sub_name}"), false)?;
            let target = format!("{owner}.{sub_name}");
            match prev_item {
                None => {
                    let created =
                        validate_new_record_scope_and_links(&target, item, ctx, policy, true)?;
                    merged.push(created);
                }
                Some(prev) => {
                    let mut updated = item.as_object().cloned().unwrap_or_default();
                    if let Some(prev_map) = prev.as_object() {
                        check_immutable_access_fields(
                            &target,
                            &mut updated,
                            prev_map,
                            ctx.principal,
                        )?;
                    }
                    merged.push(Value::Object(updated));
                }
            }
        }
        if !hidden.is_empty() {
            restored.hidden_financial_records += hidden.len();
        }
        incoming.insert(sub_name.into(), Value::Array(merged));
    }
    Ok(())
}

fn preserve_and_guard_nested_subitems(
    incoming: &mut Map<String, Value>,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    collection: &str,
) -> Result<(), ProjectionError> {
    // Sempre valida TODAS as sub-coleções aninhadas, mesmo em processo novo ou
    // quando não havia sub-itens ocultos prévios (B-3).
    for sub_name in NESTED_PROCESS_COLLECTIONS {
        let prev_list = previous
            .and_then(|p| p.get(sub_name))
            .and_then(Value::as_array);
        // Em contato e lead, o campo que não é lista (anotação em texto) fica como está.
        if collection != "processes"
            && prev_list.is_none()
            && !incoming.get(sub_name).is_some_and(Value::is_array)
        {
            continue;
        }
        let prev_items = prev_list.map(Vec::as_slice).unwrap_or(&[]);

        let mut hidden_sub: Vec<Value> = Vec::new();
        let mut hidden_ids: BTreeSet<String> = BTreeSet::new();
        let mut visible: Vec<&Value> = Vec::new();
        for item in prev_items {
            if ctx.eval_nested_subitem(sub_name, item) == HideReason::Visible {
                visible.push(item);
            } else {
                for key in record_lookup_keys(item, false) {
                    hidden_ids.insert(normalize_collision_key(&key));
                }
                hidden_sub.push(item.clone());
            }
        }

        let Some(inc_val) = incoming.get(sub_name) else {
            if !hidden_sub.is_empty() {
                restored.hidden_nested_items += hidden_sub.len();
                incoming.insert(sub_name.into(), Value::Array(prev_items.to_vec()));
            }
            continue;
        };
        let Some(inc_items) = inc_val.as_array() else {
            return Err(ProjectionError::InvalidState(format!(
                "Sub-coleção '{collection}.{sub_name}' deve ser um array JSON."
            )));
        };

        let restricted_sub = ctx.principal.is_secretary_restricted()
            && (SECRETARY_RESTRICTED_COLLECTIONS.contains(&sub_name) || sub_name == "publications");
        if restricted_sub {
            for item in inc_items {
                for key in record_lookup_keys(item, false) {
                    if hidden_ids.contains(&normalize_collision_key(&key)) {
                        return Err(ProjectionError::HiddenRecordCollision {
                            collection: format!("{collection}.{sub_name}"),
                            record_id: key,
                        });
                    }
                }
            }
            if !inc_items.is_empty() {
                return Err(ProjectionError::unauthorized(
                    format!("{collection}.{sub_name}"),
                    "este papel não pode gravar sub-itens nesta sub-coleção.",
                ));
            }
            if !hidden_sub.is_empty() {
                restored.hidden_nested_items += hidden_sub.len();
                incoming.insert(sub_name.into(), Value::Array(prev_items.to_vec()));
            }
            continue;
        }

        let mut merged_sub = hidden_sub.clone();
        let origins = recognize_items(&visible, inc_items, false);
        for (item, origin) in inc_items.iter().zip(origins) {
            let prev_item = origin.map(|index| visible[index]);
            if let Some(record_id) = hidden_key(item, prev_item, &hidden_ids) {
                return Err(ProjectionError::HiddenRecordCollision {
                    collection: format!("{collection}.{sub_name}"),
                    record_id,
                });
            }
            if !item.is_object() {
                merged_sub.push(item.clone());
                continue;
            }
            let sub_col = format!("{collection}.{sub_name}");
            match prev_item {
                None => {
                    let clean =
                        validate_new_record_scope_and_links(&sub_col, item, ctx, policy, false)?;
                    if matches!(sub_name, "intimations" | "publications") {
                        if let Some(map) = clean.as_object() {
                            guard_publication_treatment_fields(&sub_col, map, None, ctx.principal)?;
                        }
                    }
                    merged_sub.push(clean);
                }
                Some(p) => {
                    let mut updated = item.as_object().cloned().unwrap_or_default();
                    reject_if_secret(item, &sub_col, false)?;
                    if let Some(pm) = p.as_object() {
                        check_immutable_access_fields(&sub_col, &mut updated, pm, ctx.principal)?;
                    }
                    if matches!(sub_name, "intimations" | "publications") {
                        guard_publication_treatment_fields(
                            &sub_col,
                            &updated,
                            p.as_object(),
                            ctx.principal,
                        )?;
                    }
                    ctx.validate_record_links(
                        &sub_col,
                        &Value::Object(updated.clone()),
                        false,
                        false,
                    )?;
                    merged_sub.push(Value::Object(updated));
                }
            }
        }
        if merged_sub.len() > MAX_SANITIZE_ARRAY_ITEMS {
            return Err(ProjectionError::InvalidState(format!(
                "Sub-coleção '{collection}.{sub_name}' excede o limite de {MAX_SANITIZE_ARRAY_ITEMS} itens."
            )));
        }
        if !hidden_sub.is_empty() {
            restored.hidden_nested_items += hidden_sub.len();
        }
        incoming.insert(sub_name.into(), Value::Array(merged_sub));
    }
    Ok(())
}

fn preserve_and_guard_process_fields(
    incoming: &mut Map<String, Value>,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
) -> Result<(), ProjectionError> {
    let can_read_finance = ctx.principal.can_read_finance();
    let can_write_finance = ctx.principal.can_write_finance();
    if !can_write_finance {
        let mut keys_to_check = BTreeSet::new();
        for key in incoming.keys() {
            if is_process_financial_key(key) {
                keys_to_check.insert(key.clone());
            }
        }
        if let Some(prev) = previous {
            for key in prev.keys() {
                if is_process_financial_key(key) {
                    keys_to_check.insert(key.clone());
                }
            }
        }
        for key in keys_to_check {
            if let Some(inc_val) = incoming.get(&key) {
                // Fecha oráculo (I-1): sem can_read_finance, nunca compara com o valor oculto.
                if !can_read_finance {
                    return Err(ProjectionError::unauthorized(
                        format!("processes.{key}"),
                        "escrita financeira no processo exige a permissão finance.write.",
                    ));
                }
                let prev_val = previous.and_then(|p| p.get(&key));
                let comparable = comparable_finance_value(&key, prev_val, ctx);
                let unchanged = comparable
                    .as_ref()
                    .is_some_and(|p| stable_json_string(p) == stable_json_string(inc_val));
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        format!("processes.{key}"),
                        "escrita financeira no processo exige a permissão finance.write.",
                    ));
                }
                if let Some(prev_val) = prev_val {
                    incoming.insert(key.clone(), prev_val.clone());
                }
            } else if let Some(prev_val) = previous.and_then(|p| p.get(&key)) {
                incoming.insert(key, prev_val.clone());
                restored.redacted_financial_fields += 1;
            }
        }
    }

    preserve_and_guard_nested_finance(incoming, previous, ctx, policy, restored, "processes")?;
    preserve_and_guard_nested_subitems(incoming, previous, ctx, policy, restored, "processes")?;
    Ok(())
}

fn preserve_and_guard_contact_fields(
    collection: &str,
    incoming: &mut Map<String, Value>,
    previous: Option<&Map<String, Value>>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
) -> Result<(), ProjectionError> {
    let can_read_finance = ctx.principal.can_read_finance();
    if !ctx.principal.can_write_finance() {
        let mut keys_to_check = BTreeSet::new();
        for key in incoming.keys() {
            if is_contact_financial_key(key) {
                keys_to_check.insert(key.clone());
            }
        }
        if let Some(prev) = previous {
            for key in prev.keys() {
                if is_contact_financial_key(key) {
                    keys_to_check.insert(key.clone());
                }
            }
        }
        for key in keys_to_check {
            if let Some(inc_val) = incoming.get(&key) {
                // Fecha oráculo (I-1): sem can_read_finance, nunca compara com o valor oculto.
                if !can_read_finance {
                    return Err(ProjectionError::unauthorized(
                        format!("{collection}.{key}"),
                        "escrita financeira no contato exige a permissão finance.write.",
                    ));
                }
                let prev_val = previous.and_then(|p| p.get(&key));
                let comparable = comparable_finance_value(&key, prev_val, ctx);
                let unchanged = comparable
                    .as_ref()
                    .is_some_and(|p| stable_json_string(p) == stable_json_string(inc_val));
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        format!("{collection}.{key}"),
                        "escrita financeira no contato exige a permissão finance.write.",
                    ));
                }
                if let Some(prev_val) = prev_val {
                    incoming.insert(key.clone(), prev_val.clone());
                }
            } else if let Some(prev_val) = previous.and_then(|p| p.get(&key)) {
                incoming.insert(key, prev_val.clone());
                restored.redacted_financial_fields += 1;
            }
        }
    }

    if ctx.principal.can_write_finance() {
        preserve_and_guard_nested_finance(incoming, previous, ctx, policy, restored, collection)?;
    }

    preserve_and_guard_nested_subitems(incoming, previous, ctx, policy, restored, collection)?;

    // Restaura campos diretos de processo omitidos na projeção (ex.: finance, I-3).
    if let Some(prev) = previous {
        for field in ["processId", "process", "processNumber"] {
            let prev_hidden = prev
                .get(field)
                .and_then(Value::as_str)
                .is_some_and(|raw| ctx.is_hidden_process_ref(raw));
            if prev_hidden {
                match incoming.get(field) {
                    None => {
                        if let Some(v) = prev.get(field) {
                            incoming.insert(field.into(), v.clone());
                            restored.redacted_references += 1;
                        }
                    }
                    Some(_) => {
                        return Err(ProjectionError::unauthorized(
                            format!("{collection}.{field}"),
                            "não é permitido alterar vínculo com processo oculto.",
                        ));
                    }
                }
            }
        }
        let owner_hidden = prev
            .get("ownerType")
            .and_then(Value::as_str)
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("process"))
            && prev
                .get("ownerId")
                .and_then(Value::as_str)
                .is_some_and(|id| ctx.is_hidden_process_ref(id));
        if owner_hidden {
            if incoming.contains_key("ownerId") || incoming.contains_key("ownerType") {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido alterar vínculo ownerType/ownerId oculto.",
                ));
            }
            if let Some(v) = prev.get("ownerType") {
                incoming.insert("ownerType".into(), v.clone());
            }
            if let Some(v) = prev.get("ownerId") {
                incoming.insert("ownerId".into(), v.clone());
                restored.redacted_references += 1;
            }
        }
    }

    // Fecha oráculo e impede adicionar referência a processo oculto em listas; restaura ocultas.
    for field in RELATED_PROCESS_FIELDS {
        let prev_hidden: Vec<Value> = previous
            .and_then(|p| p.get(field))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|item| {
                        item.as_str()
                            .is_some_and(|raw| ctx.is_hidden_process_ref(raw))
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        if let Some(inc_arr) = incoming.get(field).and_then(Value::as_array) {
            for item in inc_arr {
                if let Some(raw) = item.as_str().map(str::trim) {
                    if ctx.is_hidden_process_ref(raw) {
                        return Err(ProjectionError::unauthorized(
                            format!("{collection}.{field}"),
                            "não é permitido vincular referência a processo oculto.",
                        ));
                    }
                }
            }
            if !prev_hidden.is_empty() {
                let mut merged = inc_arr.clone();
                for hidden_val in &prev_hidden {
                    if !merged.iter().any(|existing| existing == hidden_val) {
                        merged.push(hidden_val.clone());
                        restored.redacted_references += 1;
                    }
                }
                incoming.insert(field.into(), Value::Array(merged));
            }
        } else if !prev_hidden.is_empty() {
            if let Some(prev_arr) = previous
                .and_then(|p| p.get(field))
                .and_then(Value::as_array)
            {
                incoming.insert(field.into(), Value::Array(prev_arr.clone()));
                restored.redacted_references += prev_hidden.len();
            }
        }
    }

    Ok(())
}

fn stable_item_map(items: &[Value]) -> (BTreeMap<String, String>, BTreeMap<String, usize>) {
    let mut by_id = BTreeMap::new();
    let mut unkeyed = BTreeMap::new();
    for item in items {
        let encoded = stable_json_string(item);
        match record_primary_id(item) {
            Some(id) => {
                by_id.insert(id, encoded);
            }
            None => {
                *unkeyed.entry(encoded).or_insert(0) += 1;
            }
        }
    }
    (by_id, unkeyed)
}

fn check_collection_collision(
    collection: &str,
    item: &Value,
    hidden_ids: &BTreeSet<String>,
    include_process_id: bool,
) -> Result<(), ProjectionError> {
    for key in record_lookup_keys(item, include_process_id) {
        if hidden_ids.contains(&normalize_collision_key(&key)) {
            return Err(ProjectionError::HiddenRecordCollision {
                collection: collection.to_string(),
                record_id: key,
            });
        }
    }
    Ok(())
}

fn strip_items_secrets(items: &[Value], stripped: &mut usize) -> Vec<Value> {
    items
        .iter()
        .map(|item| {
            let (clean, count) = strip_credential_secrets(item, false);
            *stripped += count;
            clean
        })
        .collect()
}

fn is_office_term(record: &Value) -> bool {
    let (is_private, _) = record_private_info(record);
    !is_private && !is_suppressed(record)
}

/// Valor presente de fato: `null`, texto em branco e listas/objetos sem conteúdo
/// não contam. Número (inclusive zero) e booleano contam.
fn has_content(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(items) => items.iter().any(has_content),
        Value::Object(map) => map.values().any(has_content),
        Value::Bool(_) | Value::Number(_) => true,
    }
}

/// O registro de `processes`, `contacts` ou `leads` carrega dado financeiro?
fn has_financial_content(collection: &str, record: &Value) -> bool {
    let is_financial: fn(&str) -> bool = match collection {
        "processes" => is_process_financial_key,
        "contacts" | "leads" => is_contact_financial_key,
        _ => return false,
    };
    record.as_object().is_some_and(|map| {
        map.iter()
            .any(|(key, value)| is_financial(key) && has_content(value))
    })
}

/// Sem `finance.write`, recusa a omissão (exclusão) de registro visível com dado
/// financeiro. `kept` traz os índices de `visible_persisted` que seguem no
/// resultado. A mensagem é genérica: não diz qual registro nem qual campo pesou.
fn guard_financial_record_removal(
    collection: &str,
    visible_persisted: &[Value],
    kept: &BTreeSet<usize>,
    principal: &PrincipalContext,
) -> Result<(), ProjectionError> {
    if principal.can_write_finance() {
        return Ok(());
    }
    let blocked = visible_persisted
        .iter()
        .enumerate()
        .any(|(index, record)| !kept.contains(&index) && has_financial_content(collection, record));
    if blocked {
        return Err(ProjectionError::unauthorized(
            collection,
            "Operação não permitida para o seu perfil.",
        ));
    }
    Ok(())
}

fn record_has_hidden_nested_finance(record: &Value, ctx: &AccessContext<'_>) -> bool {
    // Sem finance.read o guarda antigo já recusa exclusão com conteúdo financeiro.
    // Placeholder vazio (`[{}]`) continua sem conteúdo e pode ser omitido.
    if !ctx.principal.can_read_finance() {
        return false;
    }
    NESTED_FINANCE_COLLECTIONS.iter().any(|sub_name| {
        record
            .get(*sub_name)
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items
                    .iter()
                    .any(|item| ctx.eval_financial_entry_access(item) != HideReason::Visible)
            })
    })
}

fn record_has_hidden_nested_item(record: &Value, ctx: &AccessContext<'_>) -> bool {
    NESTED_PROCESS_COLLECTIONS.iter().any(|sub_name| {
        record
            .get(*sub_name)
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items
                    .iter()
                    .any(|item| ctx.hides_nested_item_of_others(sub_name, item))
            })
    })
}

fn guard_hidden_nested_removal(
    collection: &str,
    visible_persisted: &[Value],
    kept: &BTreeSet<usize>,
    ctx: &AccessContext<'_>,
) -> Result<(), ProjectionError> {
    if !matches!(collection, "processes" | "contacts" | "leads") {
        return Ok(());
    }
    let blocked = visible_persisted.iter().enumerate().any(|(index, record)| {
        !kept.contains(&index)
            && (record_has_hidden_nested_finance(record, ctx)
                || record_has_hidden_nested_item(record, ctx))
    });
    if blocked {
        return Err(ProjectionError::unauthorized(
            collection,
            "Operação não permitida para o seu perfil.",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn merge_domain_collection(
    collection: &str,
    persisted_items: &[Value],
    incoming_val: Option<&Value>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
    protected_calc_ids: &mut BTreeSet<String>,
) -> Result<Value, ProjectionError> {
    let is_process_col = collection == "processes";
    let mut hidden: Vec<Value> = Vec::new();
    let mut hidden_ids: BTreeSet<String> = BTreeSet::new();
    let mut visible_persisted: Vec<Value> = Vec::new();
    let mut visible_persisted_clean: Vec<Value> = Vec::new();

    for item in persisted_items {
        let reason = ctx.eval_collection_item(collection, item);
        if reason == HideReason::Visible {
            let (clean, count) = strip_credential_secrets(item, false);
            *stripped_secrets += count;
            visible_persisted.push(item.clone());
            visible_persisted_clean.push(clean);
        } else {
            for key in record_lookup_keys(item, is_process_col) {
                let norm = normalize_collision_key(&key);
                if collection == "calculations" {
                    protected_calc_ids.insert(norm.clone());
                }
                hidden_ids.insert(norm);
            }
            reason.record_in(restored, is_process_col);
            hidden.push(item.clone());
        }
    }

    let Some(inc_val) = incoming_val else {
        let mut out = hidden;
        out.extend(visible_persisted_clean);
        return Ok(Value::Array(out));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::InvalidState(format!(
            "Coleção '{collection}' deve ser um array JSON."
        )));
    };

    for item in inc_items {
        check_collection_collision(collection, item, &hidden_ids, is_process_col)?;
    }

    // Política de servidor autoritativo para documents/communications (inclui chave legada "publications").
    let server_authoritative = (collection == "documents" && policy.server_authoritative_documents)
        || ((collection == "communications" || collection == "publications")
            && policy.server_authoritative_communications);
    if server_authoritative {
        if stable_item_map(inc_items) != stable_item_map(&visible_persisted_clean) {
            return Err(ProjectionError::unauthorized(
                collection,
                "esta coleção é gerenciada exclusivamente pelas rotas do servidor.",
            ));
        }
        let mut out = hidden;
        out.extend(visible_persisted_clean);
        return Ok(Value::Array(out));
    }

    // Coleções restritas para secretaria (inclui chave legada "publications") e papel desconhecido.
    let restricted_for_role = ctx.principal.is_unknown()
        || (ctx.principal.is_secretary_restricted()
            && (SECRETARY_RESTRICTED_COLLECTIONS.contains(&collection)
                || collection == "publications"));
    if restricted_for_role {
        if !inc_items.is_empty() {
            return Err(ProjectionError::unauthorized(
                collection,
                "este papel não pode gravar registros nesta coleção.",
            ));
        }
        let mut out = hidden;
        out.extend(visible_persisted_clean);
        return Ok(Value::Array(out));
    }

    // Protege termos oficiais contra exclusão sem office.manage (B-3).
    if collection == "terms" && !ctx.principal.can_manage_office_terms() {
        let inc_keys: BTreeSet<String> = inc_items.iter().filter_map(record_primary_id).collect();
        for prev_term in &visible_persisted {
            if is_office_term(prev_term) {
                if let Some(pid) = record_primary_id(prev_term) {
                    if !inc_keys.contains(&pid) {
                        return Err(ProjectionError::unauthorized(
                            "terms",
                            "remover termo de monitoramento do escritório exige office.manage.",
                        ));
                    }
                }
            }
        }
    }

    let mut incoming_visible: Vec<Value> = Vec::with_capacity(inc_items.len());
    // Origem persistida de cada item de `incoming_visible` (mesma posição).
    let mut incoming_sources: Vec<Option<usize>> = Vec::with_capacity(inc_items.len());
    let mut seen_incoming_ids: BTreeMap<String, usize> = BTreeMap::new();

    let known: Vec<&Value> = visible_persisted.iter().collect();
    let origins = recognize_items(&known, inc_items, is_process_col);
    for (raw_item, source) in inc_items.iter().zip(origins) {
        if !raw_item.is_object() {
            return Err(ProjectionError::InvalidState(format!(
                "Registro inválido na coleção '{collection}': esperado objeto JSON."
            )));
        }
        reject_if_secret(raw_item, collection, false)?;
        let final_item = match source.and_then(|index| visible_persisted.get(index)) {
            None => {
                // B-4: criar novo processo exige processes.create ou office.manage.
                if is_process_col && !ctx.principal.can_create_processes() {
                    return Err(ProjectionError::unauthorized(
                        "processes",
                        "criar novos processos exige processes.create ou office.manage.",
                    ));
                }
                if is_process_col {
                    check_process_number_collision(raw_item, None, ctx)?;
                }
                if collection == "terms"
                    && !record_private_info(raw_item).0
                    && !ctx.principal.can_manage_office_terms()
                {
                    return Err(ProjectionError::unauthorized(
                        "terms",
                        "criar termo de monitoramento do escritório exige office.manage.",
                    ));
                }
                let mut created =
                    validate_new_record_scope_and_links(collection, raw_item, ctx, policy, false)?;
                if let Some(map) = created.as_object_mut() {
                    if is_process_col {
                        preserve_and_guard_process_fields(map, None, ctx, policy, restored)?;
                        if !ctx.principal.can_assign_processes() {
                            let actor = ctx.principal.identity();
                            map.insert(
                                "responsibleUserIds".into(),
                                if actor.is_empty() {
                                    Value::Array(Vec::new())
                                } else {
                                    Value::Array(vec![Value::String(actor.to_string())])
                                },
                            );
                            map.insert("assignedTeamIds".into(), Value::Array(Vec::new()));
                            map.insert("accessGrants".into(), Value::Array(Vec::new()));
                        }
                    } else if matches!(collection, "contacts" | "leads") {
                        preserve_and_guard_contact_fields(
                            collection, map, None, ctx, policy, restored,
                        )?;
                    } else if matches!(collection, "intimations" | "publications") {
                        guard_publication_treatment_fields(collection, map, None, ctx.principal)?;
                    }
                }
                created
            }
            Some(prev_val) => {
                let prev_map = prev_val.as_object();
                let (clean_prev, _) = strip_credential_secrets(prev_val, false);
                let mut updated = raw_item.as_object().cloned().unwrap_or_default();

                if collection == "terms"
                    && is_office_term(prev_val)
                    && !ctx.principal.can_manage_office_terms()
                    && stable_json_string(raw_item) != stable_json_string(&clean_prev)
                {
                    return Err(ProjectionError::unauthorized(
                        "terms",
                        "alterar termo de monitoramento do escritório exige office.manage.",
                    ));
                }
                if let Some(pm) = prev_map {
                    check_immutable_access_fields(collection, &mut updated, pm, ctx.principal)?;
                }
                if is_process_col {
                    check_process_number_collision(&Value::Object(updated.clone()), prev_map, ctx)?;
                    preserve_and_guard_process_fields(
                        &mut updated,
                        prev_map,
                        ctx,
                        policy,
                        restored,
                    )?;
                } else if matches!(collection, "contacts" | "leads") {
                    preserve_and_guard_contact_fields(
                        collection,
                        &mut updated,
                        prev_map,
                        ctx,
                        policy,
                        restored,
                    )?;
                } else if matches!(collection, "intimations" | "publications") {
                    guard_publication_treatment_fields(
                        collection,
                        &updated,
                        prev_map,
                        ctx.principal,
                    )?;
                }
                // Valida vínculos em updates (B-3). Em contatos amplos, preserva links de
                // processo de escritório já existentes que não mudaram.
                let updated_val = Value::Object(updated.clone());
                if matches!(collection, "contacts" | "leads") && ctx.has_broad_client_read() {
                    let prev_links_unchanged = [
                        "processId",
                        "process",
                        "processNumber",
                        "ownerType",
                        "ownerId",
                        "contactId",
                        "clientContactId",
                        "linkId",
                        "entrada",
                        "monitoredTermIds",
                        "publicationId",
                        "intimationId",
                        "sourceIntimationId",
                        "linkedIntimationId",
                        "intimationKey",
                    ]
                    .iter()
                    .all(|f| {
                        optional_trimmed_eq(prev_map.and_then(|p| p.get(*f)), updated.get(*f))
                    });
                    if !prev_links_unchanged {
                        ctx.validate_record_links(collection, &updated_val, false, false)?;
                    }
                } else {
                    ctx.validate_record_links(collection, &updated_val, false, is_process_col)?;
                }
                updated_val
            }
        };

        if let Some(id) = record_primary_id(&final_item) {
            if let Some(&pos) = seen_incoming_ids.get(&id) {
                incoming_visible[pos] = final_item;
                incoming_sources[pos] = source;
            } else {
                seen_incoming_ids.insert(id, incoming_visible.len());
                incoming_visible.push(final_item);
                incoming_sources.push(source);
            }
        } else {
            incoming_visible.push(final_item);
            incoming_sources.push(source);
        }
    }

    // A3: a exclusão não pode contornar `finance.write`.
    let kept: BTreeSet<usize> = incoming_sources.into_iter().flatten().collect();
    guard_financial_record_removal(collection, &visible_persisted, &kept, ctx.principal)?;
    guard_hidden_nested_removal(collection, &visible_persisted, &kept, ctx)?;

    // B-1: impede truncamento silencioso de registros ocultos em calculations ou arrays grandes.
    let total = hidden.len() + incoming_visible.len();
    if collection == "calculations" && total > MAX_CALCULATIONS {
        return Err(ProjectionError::InvalidState(format!(
            "Limite de {MAX_CALCULATIONS} cálculos salvos excedido ({total}): registros ocultos não podem ser descartados."
        )));
    }
    if total > MAX_SANITIZE_ARRAY_ITEMS {
        return Err(ProjectionError::InvalidState(format!(
            "Coleção '{collection}' excede o limite de sanitização ({MAX_SANITIZE_ARRAY_ITEMS}): nenhum registro pode ser descartado silenciosamente."
        )));
    }

    if stable_item_map(&incoming_visible) != stable_item_map(&visible_persisted_clean) {
        modified.push(collection.to_string());
    }

    let mut merged = hidden;
    merged.extend(incoming_visible);
    Ok(Value::Array(merged))
}

const PUBLICATION_TREATMENT_FIELDS: [&str; 12] = [
    "treatmentStatus",
    "treatmentStartedAt",
    "treatmentStartedBy",
    "treatedAt",
    "treatedBy",
    "discardedAt",
    "discardedBy",
    "treatmentNote",
    "treatmentSource",
    "treatmentTaskId",
    "treated",
    "discarded",
];

fn normalized_treatment_field<'a>(field: &str, value: Option<&'a Value>) -> Option<&'a Value> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => None,
        Some(Value::Bool(false)) if matches!(field, "treated" | "discarded") => None,
        Some(Value::String(s))
            if field == "treatmentStatus"
                && (s.trim().eq_ignore_ascii_case("untreated")
                    || s.trim().eq_ignore_ascii_case("pending")) =>
        {
            None
        }
        other => other,
    }
}

fn guard_publication_treatment_fields(
    collection: &str,
    incoming: &Map<String, Value>,
    prev: Option<&Map<String, Value>>,
    principal: &PrincipalContext,
) -> Result<(), ProjectionError> {
    if principal.can_treat_publications() {
        return Ok(());
    }
    for field in PUBLICATION_TREATMENT_FIELDS {
        let prev_norm = prev.and_then(|pm| normalized_treatment_field(field, pm.get(field)));
        let next_norm = normalized_treatment_field(field, incoming.get(field));
        if prev_norm != next_norm {
            return Err(ProjectionError::unauthorized(
                collection,
                "tratar ou descartar publicações exige publications.treat ou office.manage.",
            ));
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn merge_finance_collection(
    collection: &str,
    persisted_items: &[Value],
    incoming_val: Option<&Value>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let mut hidden: Vec<Value> = Vec::new();
    let mut visible_persisted_clean: Vec<Value> = Vec::new();
    let mut hidden_ids: BTreeSet<String> = BTreeSet::new();
    let mut visible_by_id: BTreeMap<String, Value> = BTreeMap::new();

    for item in persisted_items {
        let reason = ctx.eval_financial_entry_access(item);
        if reason == HideReason::Visible {
            let (clean, count) = strip_credential_secrets(item, false);
            *stripped_secrets += count;
            visible_persisted_clean.push(clean);
            for key in record_lookup_keys(item, false) {
                visible_by_id.insert(normalize_collision_key(&key), item.clone());
            }
        } else {
            for key in record_lookup_keys(item, false) {
                hidden_ids.insert(normalize_collision_key(&key));
            }
            restored.hidden_financial_records += 1;
            reason.record_in(restored, false);
            hidden.push(item.clone());
        }
    }

    let Some(inc_val) = incoming_val else {
        let mut out = hidden;
        out.extend(visible_persisted_clean);
        return Ok(Value::Array(out));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::unauthorized(
            collection,
            "coleção financeira inválida enviada pelo cliente.",
        ));
    };

    for item in inc_items {
        check_collection_collision(collection, item, &hidden_ids, false)?;
    }

    if !ctx.principal.can_write_finance() {
        if !ctx.principal.can_read_finance() {
            if !inc_items.is_empty() {
                return Err(ProjectionError::unauthorized(
                    collection,
                    "não é permitido gravar ou fabricar registros financeiros sem finance.write.",
                ));
            }
            let mut out = hidden;
            out.extend(visible_persisted_clean);
            return Ok(Value::Array(out));
        }
        if stable_item_map(inc_items) != stable_item_map(&visible_persisted_clean) {
            return Err(ProjectionError::unauthorized(
                collection,
                "alteração financeira exige a permissão finance.write.",
            ));
        }
        let mut out = hidden;
        out.extend(visible_persisted_clean);
        return Ok(Value::Array(out));
    }

    let mut incoming_visible = Vec::with_capacity(inc_items.len());
    let mut seen_ids: BTreeMap<String, usize> = BTreeMap::new();
    for raw_item in inc_items {
        if !raw_item.is_object() {
            return Err(ProjectionError::InvalidState(format!(
                "Lançamento inválido em '{collection}': esperado objeto JSON."
            )));
        }
        reject_if_secret(raw_item, collection, false)?;
        let keys = record_lookup_keys(raw_item, false);
        let previous = keys
            .iter()
            .find_map(|k| visible_by_id.get(&normalize_collision_key(k)));

        let entry = match previous {
            None => {
                let mut created =
                    validate_new_record_scope_and_links(collection, raw_item, ctx, policy, true)?;
                if let Some(map) = created.as_object_mut() {
                    let actor = ctx.principal.identity();
                    if !actor.is_empty() {
                        map.insert("createdByUserId".into(), Value::String(actor.to_string()));
                    }
                }
                created
            }
            Some(prev_val) => {
                let mut map = raw_item.as_object().cloned().unwrap_or_default();
                if let Some(pm) = prev_val.as_object() {
                    check_immutable_access_fields(collection, &mut map, pm, ctx.principal)?;
                    match pm.get("createdByUserId") {
                        Some(author) => {
                            map.insert("createdByUserId".into(), author.clone());
                        }
                        None => {
                            map.remove("createdByUserId");
                        }
                    }
                }
                let updated_val = Value::Object(map);
                if !ctx.principal.workspace_allows(&updated_val) {
                    return Err(ProjectionError::unauthorized(
                        collection,
                        "não é permitido mover lançamento financeiro para outro workspace.",
                    ));
                }
                ctx.validate_record_links(collection, &updated_val, true, false)?;
                updated_val
            }
        };

        if let Some(id) = record_primary_id(&entry) {
            if let Some(&pos) = seen_ids.get(&id) {
                incoming_visible[pos] = entry;
            } else {
                seen_ids.insert(id, incoming_visible.len());
                incoming_visible.push(entry);
            }
        } else {
            incoming_visible.push(entry);
        }
    }

    let total = hidden.len() + incoming_visible.len();
    if total > MAX_SANITIZE_ARRAY_ITEMS {
        return Err(ProjectionError::InvalidState(format!(
            "Coleção '{collection}' excede o limite de sanitização ({MAX_SANITIZE_ARRAY_ITEMS})."
        )));
    }
    if stable_item_map(&incoming_visible) != stable_item_map(&visible_persisted_clean) {
        modified.push(collection.to_string());
    }

    let mut merged = hidden;
    merged.extend(incoming_visible);
    Ok(Value::Array(merged))
}

#[allow(clippy::too_many_arguments)]
fn merge_audit(
    persisted_items: &[Value],
    incoming_val: Option<&Value>,
    ctx: &AccessContext<'_>,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
    protected_audit_ids: &mut BTreeSet<String>,
) -> Result<Value, ProjectionError> {
    let mut hidden: Vec<Value> = Vec::new();
    let mut visible_clean: Vec<Value> = Vec::new();
    let mut hidden_ids: BTreeSet<String> = BTreeSet::new();

    for item in persisted_items {
        let reason = ctx.eval_audit_entry_access(item);
        if reason == HideReason::Visible {
            let (clean, count) = strip_credential_secrets(item, false);
            *stripped_secrets += count;
            visible_clean.push(clean);
        } else {
            for key in record_lookup_keys(item, false) {
                let norm = normalize_collision_key(&key);
                protected_audit_ids.insert(norm.clone());
                hidden_ids.insert(norm);
            }
            restored.hidden_audit_entries += 1;
            reason.record_in(restored, false);
            hidden.push(item.clone());
        }
    }

    let Some(inc_val) = incoming_val else {
        let mut out = hidden;
        out.extend(visible_clean);
        return Ok(Value::Array(out));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::unauthorized(
            "audit",
            "trilha de auditoria deve ser um array JSON.",
        ));
    };

    for item in inc_items {
        check_collection_collision("audit", item, &hidden_ids, false)?;
    }

    let (visible_by_id, visible_unkeyed) = stable_item_map(&visible_clean);
    let (inc_by_id, inc_unkeyed) = stable_item_map(inc_items);

    // Trilha de auditoria é append-only: nenhuma entrada visível pode sumir ou mudar.
    for (id, expected_encoded) in &visible_by_id {
        match inc_by_id.get(id) {
            None => {
                return Err(ProjectionError::unauthorized(
                    "audit",
                    format!("não é permitido remover a entrada de auditoria '{id}'."),
                ));
            }
            Some(actual_encoded) if actual_encoded != expected_encoded => {
                return Err(ProjectionError::unauthorized(
                    "audit",
                    format!("não é permitido alterar a entrada de auditoria '{id}'."),
                ));
            }
            Some(_) => {}
        }
    }
    for (encoded, count) in &visible_unkeyed {
        if inc_unkeyed.get(encoded).copied().unwrap_or(0) < *count {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido remover ou alterar entradas da trilha de auditoria.",
            ));
        }
    }

    let mut remaining_unkeyed = visible_unkeyed;
    let mut new_entries: Vec<Value> = Vec::new();
    for item in inc_items {
        if !item.is_object() {
            return Err(ProjectionError::unauthorized(
                "audit",
                "entrada de auditoria inválida.",
            ));
        }
        if let Some(id) = record_primary_id(item) {
            if visible_by_id.contains_key(&id) {
                continue;
            }
        } else {
            let encoded = stable_json_string(item);
            if let Some(left) = remaining_unkeyed.get_mut(&encoded) {
                if *left > 0 {
                    *left -= 1;
                    continue;
                }
            }
        }
        // B-7: secretaria e papel desconhecido nunca anexam entradas em audit.
        if ctx.principal.is_unknown()
            || ctx.principal.is_secretary_restricted()
            || !policy.allow_client_audit_append
        {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido anexar entradas de auditoria para este principal.",
            ));
        }
        reject_if_secret(item, "audit", false)?;
        reject_suppressed_or_alias("audit", item)?;
        if !ctx.principal.workspace_allows(item) {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido anexar entrada de auditoria em outro workspace.",
            ));
        }
        if has_malformed_scope_fields(item) || record_private_info(item).0 {
            return Err(ProjectionError::unauthorized(
                "audit",
                "não é permitido anexar entrada de auditoria privada.",
            ));
        }
        ctx.validate_record_links("audit", item, false, false)?;

        let mut entry = item.as_object().cloned().unwrap_or_default();
        entry.insert("actor".into(), Value::String(ctx.principal.actor_label()));
        new_entries.push(Value::Object(entry));
    }

    let total = hidden.len() + visible_clean.len() + new_entries.len();
    if total > MAX_SANITIZE_ARRAY_ITEMS {
        return Err(ProjectionError::InvalidState(format!(
            "Trilha 'audit' excede o limite de sanitização ({MAX_SANITIZE_ARRAY_ITEMS}): nenhuma entrada pode ser descartada."
        )));
    }
    if !new_entries.is_empty() {
        modified.push("audit".to_string());
    }

    let mut merged = hidden;
    merged.extend(visible_clean);
    merged.extend(new_entries);
    Ok(Value::Array(merged))
}

fn merge_settings(
    persisted_val: Option<&Value>,
    incoming_val: Option<&Value>,
    principal: &PrincipalContext,
    policy: &WriteMergePolicy,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let persisted_map = persisted_val
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut base = Map::new();
    for (k, v) in &persisted_map {
        if is_credential_secret_key(k) {
            *stripped_secrets += 1;
            continue;
        }
        let (clean, count) = strip_credential_secrets(v, false);
        *stripped_secrets += count;
        base.insert(k.clone(), clean);
    }

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Object(base));
    };
    let Some(inc_map) = inc_val.as_object() else {
        return Err(ProjectionError::InvalidState(
            "Configuração 'settings' deve ser um objeto JSON.".into(),
        ));
    };
    reject_if_secret(inc_val, "settings", false)?;

    let can_manage = principal.can_manage_settings();
    if can_manage && policy.allow_admin_settings_write {
        let mut next = Map::new();
        let mut changed = false;
        for (k, v) in inc_map {
            if base
                .get(k)
                .is_none_or(|p| stable_json_string(p) != stable_json_string(v))
            {
                changed = true;
            }
            next.insert(k.clone(), v.clone());
        }
        if base.keys().any(|k| !next.contains_key(k)) {
            changed = true;
        }
        if changed {
            modified.push("settings".to_string());
        }
        return Ok(Value::Object(next));
    }

    // I-2: admin com allow_admin_settings_write: false pode reenviar o estado idêntico sem erro.
    if can_manage && !policy.allow_admin_settings_write {
        let mut changed = false;
        for (k, inc_item) in inc_map {
            if NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&k.as_str()) {
                if base
                    .get(k)
                    .is_none_or(|p| stable_json_string(p) != stable_json_string(inc_item))
                {
                    changed = true;
                }
                base.insert(k.clone(), inc_item.clone());
            } else {
                let unchanged = base
                    .get(k)
                    .is_some_and(|p| stable_json_string(p) == stable_json_string(inc_item));
                if !unchanged {
                    return Err(ProjectionError::unauthorized(
                        format!("settings.{k}"),
                        "alteração de configurações administrativas está bloqueada pela política.",
                    ));
                }
            }
        }
        if changed {
            modified.push("settings".to_string());
        }
        return Ok(Value::Object(base));
    }

    if principal.is_unknown() {
        if !inc_map.is_empty() {
            return Err(ProjectionError::unauthorized(
                "settings",
                "papel desconhecido não pode alterar configurações.",
            ));
        }
        restored.redacted_settings_keys += base.len();
        return Ok(Value::Object(base));
    }

    let mut changed = false;
    for (k, inc_item) in inc_map {
        if NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&k.as_str()) {
            if base
                .get(k)
                .is_none_or(|p| stable_json_string(p) != stable_json_string(inc_item))
            {
                changed = true;
            }
            base.insert(k.clone(), inc_item.clone());
        } else if NON_ADMIN_READABLE_SETTINGS_KEYS.contains(&k.as_str()) {
            let unchanged = base
                .get(k)
                .is_some_and(|p| stable_json_string(p) == stable_json_string(inc_item));
            if !unchanged {
                return Err(ProjectionError::unauthorized(
                    format!("settings.{k}"),
                    "esta configuração exige permissão administrativa.",
                ));
            }
        } else {
            return Err(ProjectionError::unauthorized(
                format!("settings.{k}"),
                "configurações administrativas não podem ser alteradas por este principal.",
            ));
        }
    }

    for k in persisted_map.keys() {
        if !is_credential_secret_key(k)
            && !NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&k.as_str())
            && !NON_ADMIN_READABLE_SETTINGS_KEYS.contains(&k.as_str())
        {
            restored.redacted_settings_keys += 1;
        }
    }

    if changed {
        modified.push("settings".to_string());
    }
    Ok(Value::Object(base))
}

fn merge_sources(
    persisted_val: Option<&Value>,
    incoming_val: Option<&Value>,
    principal: &PrincipalContext,
    restored: &mut ProjectionStats,
    stripped_secrets: &mut usize,
    modified: &mut Vec<String>,
) -> Result<Value, ProjectionError> {
    let persisted_items = persisted_val
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let clean_persisted = strip_items_secrets(persisted_items, stripped_secrets);

    let Some(inc_val) = incoming_val else {
        return Ok(Value::Array(clean_persisted));
    };
    let Some(inc_items) = inc_val.as_array() else {
        return Err(ProjectionError::InvalidState(
            "Coleção 'sources' deve ser um array JSON.".into(),
        ));
    };
    reject_if_secret(inc_val, "sources", false)?;

    if principal.can_manage_integrations() {
        if stable_json_string(&Value::Array(inc_items.clone()))
            != stable_json_string(&Value::Array(clean_persisted))
        {
            modified.push("sources".to_string());
        }
        return Ok(Value::Array(inc_items.clone()));
    }
    if principal.is_unknown() {
        if !inc_items.is_empty() {
            return Err(ProjectionError::unauthorized(
                "sources",
                "papel desconhecido não pode alterar fontes.",
            ));
        }
        return Ok(Value::Array(clean_persisted));
    }

    let expected_public: Vec<Value> = clean_persisted
        .iter()
        .filter_map(Value::as_object)
        .map(|map| {
            let mut pub_map = Map::new();
            for key in PUBLIC_SOURCE_KEYS {
                if let Some(v) = map.get(key) {
                    pub_map.insert(key.to_string(), v.clone());
                }
            }
            Value::Object(pub_map)
        })
        .collect();
    if stable_item_map(inc_items) != stable_item_map(&expected_public) {
        return Err(ProjectionError::unauthorized(
            "sources",
            "alterar fontes ou integrações exige integrations.manage ou settings.manage.",
        ));
    }
    restored.redacted_source_fields += clean_persisted.len();
    Ok(Value::Array(clean_persisted))
}

fn check_version_metadata(
    persisted_obj: &Map<String, Value>,
    incoming_obj: &Map<String, Value>,
    principal: &PrincipalContext,
    expected_schema: u32,
    out: &mut Map<String, Value>,
) -> Result<(), ProjectionError> {
    if let Some(inc_schema) = incoming_obj.get("schemaVersion").and_then(Value::as_u64) {
        if (inc_schema as u32) < expected_schema {
            return Err(ProjectionError::unauthorized(
                "schemaVersion",
                "não é permitido rebaixar a versão do schema do estado.",
            ));
        }
        if principal.is_unknown() && (inc_schema as u32) != expected_schema {
            return Err(ProjectionError::unauthorized(
                "schemaVersion",
                "papel desconhecido não pode alterar metadados de versão.",
            ));
        }
        out.insert("schemaVersion".into(), Value::from(inc_schema));
    } else if let Some(v) = persisted_obj.get("schemaVersion") {
        out.insert("schemaVersion".into(), v.clone());
    }

    for meta_key in ["dataVersion", "appVersion", "migratedAt"] {
        match (persisted_obj.get(meta_key), incoming_obj.get(meta_key)) {
            (p, Some(iv)) => {
                let unchanged =
                    p.is_some_and(|pv| stable_json_string(pv) == stable_json_string(iv));
                // B-6f: papel desconhecido (e não-admin) nunca muta metadados de versão.
                if !unchanged && (principal.is_unknown() || !principal.can_manage_settings()) {
                    return Err(ProjectionError::unauthorized(
                        meta_key,
                        "alterar metadados de versão exige permissão administrativa.",
                    ));
                }
                out.insert(meta_key.into(), iv.clone());
            }
            (Some(pv), None) => {
                out.insert(meta_key.into(), pv.clone());
            }
            (None, None) => {}
        }
    }
    Ok(())
}

/// Registros persistidos que não estão mais no estado mesclado.
fn removed_records<'a>(
    persisted: &'a Map<String, Value>,
    merged: &Map<String, Value>,
    collection: &str,
) -> Vec<&'a Value> {
    let keys = |item: &Value| -> Vec<String> {
        record_lookup_keys(item, collection == "processes")
            .iter()
            .map(|key| normalize_collision_key(key))
            .collect()
    };
    let kept: BTreeSet<String> = merged
        .get(collection)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .flat_map(&keys)
        .collect();
    persisted
        .get(collection)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| {
            let own = keys(item);
            !own.is_empty() && !own.iter().any(|key| kept.contains(key))
        })
        .collect()
}

/// Itens da coleção e, em processo e contato, os guardados dentro deles.
/// O segundo valor é o nome da lista interna, vazio no próprio registro.
fn each_linkable(state: &mut Map<String, Value>, visit: &mut dyn FnMut(&str, &str, &mut Value)) {
    for (name, value) in state.iter_mut() {
        if HISTORY_COLLECTIONS.contains(&name.as_str()) {
            continue;
        }
        for item in value.as_array_mut().into_iter().flatten() {
            visit(name, "", item);
            if !matches!(name.as_str(), "processes" | "contacts" | "leads") {
                continue;
            }
            for nested in NESTED_PROCESS_COLLECTIONS
                .iter()
                .chain(&NESTED_FINANCE_COLLECTIONS)
            {
                let items = item.get_mut(*nested).and_then(Value::as_array_mut);
                for child in items.into_iter().flatten() {
                    visit(name, nested, child);
                }
            }
        }
    }
}

/// Mesmos registros e mesma ordem de [`each_linkable`], com o id do pai.
fn linkables(state: &Map<String, Value>) -> Vec<Linkable<'_>> {
    let mut out = Vec::new();
    for (name, value) in state {
        if HISTORY_COLLECTIONS.contains(&name.as_str()) {
            continue;
        }
        for item in value.as_array().into_iter().flatten() {
            out.push(Linkable {
                place: (name, None, "", record_primary_id(item)),
                item,
            });
            if !matches!(name.as_str(), "processes" | "contacts" | "leads") {
                continue;
            }
            for nested in NESTED_PROCESS_COLLECTIONS
                .iter()
                .chain(&NESTED_FINANCE_COLLECTIONS)
            {
                let items = item.get(*nested).and_then(Value::as_array);
                for child in items.into_iter().flatten() {
                    out.push(Linkable {
                        place: (
                            name,
                            record_primary_id(item),
                            nested,
                            record_primary_id(child),
                        ),
                        item: child,
                    });
                }
            }
        }
    }
    out
}

/// Conteúdo comparável. Item sem id volta da gravação como novo: sem segredo e
/// com `scope: office` escrito no lugar dos campos de escopo vazios.
fn content_key(item: &Value) -> String {
    let (mut item, _) = strip_credential_secrets(item, false);
    if let Some(map) = item.as_object_mut() {
        for key in ["scope", "privateOwnerUserId", "ownerUserId"] {
            let common = map.get(key).is_some_and(|value| {
                value.is_null() || value == "" || (key == "scope" && value == "office")
            });
            if common {
                map.remove(key);
            }
        }
    }
    stable_json_string(&item)
}

/// Para cada registro de `sent`, se ele vem de um que dependia do pai excluído.
///
/// O id único na lista decide. Com id repetido ou ausente decide o conteúdo, e
/// cada registro antigo responde por um só. Se um afetado não reaparece, o item
/// sem correspondência pode ser ele: conta como afetado, para nada aparecer.
fn came_from_affected(
    old: &[Linkable<'_>],
    old_settled: &[Linkable<'_>],
    depended: &[bool],
    sent: &[Linkable<'_>],
    now: &[Linkable<'_>],
) -> Vec<bool> {
    type List<'a> = (&'a str, &'a Option<String>, &'a str);
    fn by_list<'a>(items: &'a [Linkable<'_>]) -> BTreeMap<List<'a>, Vec<usize>> {
        let mut out: BTreeMap<List<'a>, Vec<usize>> = BTreeMap::new();
        for (index, entry) in items.iter().enumerate() {
            let (name, parent, nested, _) = &entry.place;
            out.entry((*name, parent, *nested)).or_default().push(index);
        }
        out
    }

    let mut out = vec![false; sent.len()];
    let sent_lists = by_list(sent);
    for (list, olds) in by_list(old) {
        if !olds.iter().any(|index| depended[*index]) {
            continue;
        }
        let mut by_id: BTreeMap<&String, Vec<usize>> = BTreeMap::new();
        for index in &olds {
            if let Some(id) = &old[*index].place.3 {
                by_id.entry(id).or_default().push(*index);
            }
        }
        let mut free: BTreeSet<usize> = olds.iter().copied().collect();
        let mut pending = Vec::new();
        for index in sent_lists.get(&list).into_iter().flatten() {
            let same = sent[*index].place.3.as_ref().and_then(|id| by_id.get(id));
            if let Some([origin]) = same.map(Vec::as_slice) {
                out[*index] = depended[*origin];
                free.remove(origin);
            } else {
                pending.push(*index);
            }
        }
        for (before, after) in [(old, sent), (old_settled, now)] {
            let mut by_content: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for index in &free {
                let key = content_key(before[*index].item);
                by_content.entry(key).or_default().push(*index);
            }
            pending.retain(|index| {
                let same = by_content.get_mut(&content_key(after[*index].item));
                let Some(origin) = same.and_then(Vec::pop) else {
                    return true;
                };
                out[*index] = depended[origin];
                free.remove(&origin);
                false
            });
        }
        // Afetado que sumiu: com id próprio, só pode ser um item que perdeu o id.
        let own_id = |index: &usize| {
            let id = old[*index].place.3.as_ref();
            id.is_some_and(|id| by_id[id].len() == 1)
        };
        let gone = free.iter().filter(|index| depended[**index]);
        let (gone_with_id, gone_unsure): (Vec<&usize>, Vec<&usize>) =
            gone.partition(|index| own_id(index));
        for index in pending {
            let no_id = sent[index].place.3.is_none();
            out[index] = !gone_unsure.is_empty() || (no_id && !gone_with_id.is_empty());
        }
    }
    out
}

struct Linkable<'a> {
    /// Coleção, id do pai, lista interna e id do próprio registro.
    place: (&'a str, Option<String>, &'a str, Option<String>),
    item: &'a Value,
}

/// Desfaz os vínculos com os alvos. Devolve, na ordem de [`linkables`], quem tinha algum.
fn unlink_targets(state: &mut Map<String, Value>, targets: &[LinkTarget]) -> Vec<bool> {
    let mut linked = Vec::new();
    each_linkable(state, &mut |name, nested, item| {
        let collection = if nested.is_empty() { name } else { "" };
        let mut any = false;
        for target in targets {
            any |= target.unlink(collection, item);
        }
        linked.push(any);
    });
    linked
}

fn eval_linkable(
    ctx: &AccessContext<'_>,
    collection: &str,
    nested: &str,
    item: &Value,
) -> HideReason {
    if nested.is_empty() {
        ctx.eval_collection_item(collection, item)
    } else if NESTED_FINANCE_COLLECTIONS.contains(&nested) {
        ctx.eval_financial_entry_access(item)
    } else {
        ctx.eval_nested_subitem(nested, item)
    }
}

/// Exclusão autorizada de processo ou contato: desfaz os vínculos em todos os
/// registros, inclusive nos que quem exclui não vê, para que o dono continue
/// vendo e editando o que é dele.
///
/// O registro comum que só estava oculto por causa do pai passa a ser
/// particular de quem excluiu; registro já particular não troca de dono.
/// Nada disto entra em contagem, aviso ou resposta. Devolve os processos
/// excluídos que o escritório não via.
fn settle_removed_parents(
    persisted: &Map<String, Value>,
    merged: &mut Map<String, Value>,
    principal: &PrincipalContext,
) -> BTreeSet<String> {
    let processes = removed_records(persisted, merged, "processes");
    let contacts = removed_records(persisted, merged, "contacts");
    if processes.is_empty() && contacts.is_empty() {
        return BTreeSet::new();
    }

    // Colega com leitura ampla: mede o que o escritório via antes e veria depois.
    let mut colleague = PrincipalContext::from_role("\u{0}", "", PrincipalRole::OfficeManager);
    colleague.workspace_id = principal.workspace_id.clone();
    colleague.now_ms = principal.now_ms;
    let before = AccessContext::build(persisted, &colleague);

    let state = Value::Object(std::mem::take(merged));
    let targets: Vec<LinkTarget> = processes
        .iter()
        .map(|process| LinkTarget::process(&state, process))
        .chain(
            contacts
                .iter()
                .map(|contact| LinkTarget::contact(&state, contact).without_name()),
        )
        .collect();
    if let Value::Object(map) = state {
        *merged = map;
    }

    // Só a exclusão, sem as outras mudanças da gravação: diz quais registros
    // estavam ocultos por causa do pai, diretamente ou em cadeia.
    let mut settled = persisted.clone();
    let linked = unlink_targets(&mut settled, &targets);
    let mut without_parents = settled.clone();
    for (name, removed) in [("processes", &processes), ("contacts", &contacts)] {
        let kept = persisted.get(name).and_then(Value::as_array);
        let mut kept = kept
            .into_iter()
            .flatten()
            .map(|item| !removed.iter().any(|gone| std::ptr::eq(*gone, item)));
        if let Some(items) = without_parents.get_mut(name).and_then(Value::as_array_mut) {
            items.retain(|_| kept.next().unwrap_or(true));
        }
    }
    let alone = AccessContext::build(&without_parents, &colleague);
    let old = linkables(persisted);
    let old_settled = linkables(&settled);
    let mut depended = Vec::with_capacity(old.len());
    for (index, entry) in old.iter().enumerate() {
        let (name, _, nested, _) = &entry.place;
        depended.push(
            eval_linkable(&before, name, nested, entry.item) != HideReason::Visible
                && (linked[index]
                    || eval_linkable(&alone, name, nested, old_settled[index].item)
                        == HideReason::Visible),
        );
    }

    let raw = merged.clone();
    let still_linked = unlink_targets(merged, &targets);
    let snapshot = merged.clone();
    let after = AccessContext::build(&snapshot, &colleague);
    let sent = linkables(&raw);
    let now = linkables(&snapshot);
    let affected = came_from_affected(&old, &old_settled, &depended, &sent, &now);
    let restrict: Vec<bool> = (0..sent.len())
        .map(|index| {
            let (name, _, nested, _) = &sent[index].place;
            let hidden = |ctx: &AccessContext<'_>, item: &Value| {
                eval_linkable(ctx, name, nested, item) != HideReason::Visible
            };
            !hidden(&after, now[index].item)
                && (affected[index] || (still_linked[index] && hidden(&before, sent[index].item)))
        })
        .collect();
    let mut restrict = restrict.into_iter();
    each_linkable(merged, &mut |_, _, item| {
        if !restrict.next().unwrap_or(false) {
            return;
        }
        if let Some(map) = item.as_object_mut() {
            map.insert("scope".into(), Value::String("private".into()));
            map.insert(
                "privateOwnerUserId".into(),
                Value::String(principal.identity().to_string()),
            );
            map.remove("ownerUserId");
        }
    });

    processes
        .into_iter()
        .filter(|process| before.eval_process(process) != HideReason::Visible)
        .flat_map(|process| record_lookup_keys(process, true))
        .collect()
}

/// Mescla de forma segura um estado enviado por um principal com visão projetada
/// sobre o estado persistido no servidor (simulando `POST /api/state`).
pub fn merge_projected_write(
    persisted: &Value,
    incoming: &Value,
    principal: &PrincipalContext,
    policy: &WriteMergePolicy,
) -> Result<WriteMergeResult, ProjectionError> {
    if let Some(path) = find_dangerous_key(incoming, "") {
        return Err(ProjectionError::InvalidState(format!(
            "Chave perigosa rejeitada no estado enviado: \"{path}\"."
        )));
    }
    validate_state(persisted, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado persistido inválido: {e}")))?;
    let incoming_info = validate_state(incoming, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado enviado inválido: {e}")))?;
    if incoming_info.schema_version > CURRENT_SCHEMA_VERSION {
        return Err(ProjectionError::InvalidState(
            "Schema futuro não é aceito.".into(),
        ));
    }
    let expected_schema = persisted
        .get("schemaVersion")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or(1);

    let Some(persisted_obj) = persisted.as_object() else {
        return Err(ProjectionError::InvalidState(
            "O estado persistido deve ser um objeto JSON.".into(),
        ));
    };
    let Some(incoming_obj) = incoming.as_object() else {
        return Err(ProjectionError::InvalidState(
            "O estado enviado deve ser um objeto JSON.".into(),
        ));
    };

    let ctx = AccessContext::build(persisted_obj, principal);
    let mut restored = ProjectionStats::default();
    let mut modified = Vec::new();
    let mut stripped_secrets = 0usize;
    let mut protected_calc_ids = BTreeSet::new();
    let mut protected_audit_ids = BTreeSet::new();
    let mut out = Map::new();

    check_version_metadata(
        persisted_obj,
        incoming_obj,
        principal,
        expected_schema,
        &mut out,
    )?;

    let mut domain_names: BTreeSet<String> = managed_collections_for_map(persisted_obj)
        .into_iter()
        .collect();
    for name in managed_collections_for_map(incoming_obj) {
        domain_names.insert(name);
    }
    for name in &domain_names {
        // Papel desconhecido não pode criar nem materializar coleção ausente em persisted (S-2).
        if !persisted_obj.contains_key(name) && principal.is_unknown() {
            return Err(ProjectionError::unauthorized(
                name,
                "papel desconhecido não pode criar coleções no estado.",
            ));
        }
        let p_items = persisted_obj
            .get(name)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let merged = merge_domain_collection(
            name,
            p_items,
            incoming_obj.get(name),
            &ctx,
            policy,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
            &mut protected_calc_ids,
        )?;
        out.insert(name.clone(), merged);
    }

    let mut finance_names: BTreeSet<String> = finance_collections_for_map(persisted_obj)
        .into_iter()
        .collect();
    for name in finance_collections_for_map(incoming_obj) {
        finance_names.insert(name);
    }
    for name in &finance_names {
        let p_items = persisted_obj
            .get(name)
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let merged = merge_finance_collection(
            name,
            p_items,
            incoming_obj.get(name),
            &ctx,
            policy,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
        )?;
        out.insert(name.clone(), merged);
    }

    if persisted_obj.contains_key("audit") || incoming_obj.contains_key("audit") {
        let p_audit = persisted_obj
            .get("audit")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let merged_audit = merge_audit(
            p_audit,
            incoming_obj.get("audit"),
            &ctx,
            policy,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
            &mut protected_audit_ids,
        )?;
        out.insert("audit".into(), merged_audit);
    }

    if persisted_obj.contains_key("settings") || incoming_obj.contains_key("settings") {
        let merged_settings = merge_settings(
            persisted_obj.get("settings"),
            incoming_obj.get("settings"),
            principal,
            policy,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
        )?;
        out.insert("settings".into(), merged_settings);
    }

    if persisted_obj.contains_key("configuration") || incoming_obj.contains_key("configuration") {
        let clean_p_cfg = persisted_obj
            .get("configuration")
            .map(|v| {
                let (c, count) = strip_credential_secrets(v, false);
                stripped_secrets += count;
                c
            })
            .unwrap_or_else(|| Value::Object(Map::new()));
        if let Some(inc_cfg) = incoming_obj.get("configuration") {
            reject_if_secret(inc_cfg, "configuration", false)?;
            if principal.can_manage_settings() && policy.allow_admin_settings_write {
                if stable_json_string(inc_cfg) != stable_json_string(&clean_p_cfg) {
                    modified.push("configuration".to_string());
                }
                out.insert("configuration".into(), inc_cfg.clone());
            } else if principal.can_manage_settings() {
                // I-2: aceita reenvio inalterado sob allow_admin_settings_write: false.
                if stable_json_string(inc_cfg) != stable_json_string(&clean_p_cfg) {
                    return Err(ProjectionError::unauthorized(
                        "configuration",
                        "alteração de 'configuration' está bloqueada pela política.",
                    ));
                }
                out.insert("configuration".into(), clean_p_cfg);
            } else {
                if !inc_cfg.as_object().is_some_and(Map::is_empty) {
                    return Err(ProjectionError::unauthorized(
                        "configuration",
                        "alterar 'configuration' exige office.manage ou settings.manage.",
                    ));
                }
                if let Some(pm) = clean_p_cfg.as_object() {
                    restored.hidden_configuration_keys += pm.len();
                }
                out.insert("configuration".into(), clean_p_cfg);
            }
        } else {
            if let Some(pm) = clean_p_cfg.as_object() {
                restored.hidden_configuration_keys += pm.len();
            }
            out.insert("configuration".into(), clean_p_cfg);
        }
    }

    if persisted_obj.contains_key("sources") || incoming_obj.contains_key("sources") {
        let merged_sources = merge_sources(
            persisted_obj.get("sources"),
            incoming_obj.get("sources"),
            principal,
            &mut restored,
            &mut stripped_secrets,
            &mut modified,
        )?;
        out.insert("sources".into(), merged_sources);
    }

    if persisted_obj.contains_key("migrationHistory")
        || incoming_obj.contains_key("migrationHistory")
    {
        let (clean_p_hist, count) = persisted_obj
            .get("migrationHistory")
            .map(|v| strip_credential_secrets(v, false))
            .unwrap_or_else(|| (Value::Array(Vec::new()), 0));
        stripped_secrets += count;
        if let Some(inc_hist) = incoming_obj.get("migrationHistory") {
            reject_if_secret(inc_hist, "migrationHistory", false)?;
            if principal.can_manage_settings() && policy.allow_admin_settings_write {
                if stable_json_string(inc_hist) != stable_json_string(&clean_p_hist) {
                    modified.push("migrationHistory".to_string());
                }
                out.insert("migrationHistory".into(), inc_hist.clone());
            } else if principal.can_manage_settings() {
                if stable_json_string(inc_hist) != stable_json_string(&clean_p_hist) {
                    return Err(ProjectionError::unauthorized(
                        "migrationHistory",
                        "alteração de 'migrationHistory' está bloqueada pela política.",
                    ));
                }
                out.insert("migrationHistory".into(), clean_p_hist);
            } else {
                // Fecha oráculo (I-1): não-admin só pode omitir ou enviar [].
                if !inc_hist.as_array().is_some_and(Vec::is_empty) {
                    return Err(ProjectionError::unauthorized(
                        "migrationHistory",
                        "alterar 'migrationHistory' exige permissão administrativa.",
                    ));
                }
                out.insert("migrationHistory".into(), clean_p_hist);
            }
        } else {
            out.insert("migrationHistory".into(), clean_p_hist);
        }
    }

    // Fecha oráculo (I-1): contactMergeHistory nunca sai na leitura; qualquer envio é recusado.
    if incoming_obj.contains_key("contactMergeHistory") {
        return Err(ProjectionError::unauthorized(
            "contactMergeHistory",
            "histórico interno de fusão de contatos é exclusivo do servidor.",
        ));
    }
    if let Some(cmh) = persisted_obj.get("contactMergeHistory") {
        out.insert("contactMergeHistory".into(), cmh.clone());
    }

    for key in TOP_LEVEL_FINANCIAL_BLOCKS {
        let p_clean = persisted_obj.get(key).map(|v| {
            let (c, count) = strip_credential_secrets(v, false);
            stripped_secrets += count;
            c
        });
        let inc_val = incoming_obj.get(key);
        if p_clean.is_none() && inc_val.is_none() {
            continue;
        }
        match inc_val {
            None => {
                if let Some(v) = p_clean {
                    out.insert(key.into(), v);
                    restored.redacted_financial_fields += 1;
                }
            }
            Some(iv) => {
                reject_if_secret(iv, key, false)?;
                if principal.can_write_finance() {
                    if p_clean
                        .as_ref()
                        .is_none_or(|p| stable_json_string(p) != stable_json_string(iv))
                    {
                        modified.push(key.to_string());
                    }
                    out.insert(key.into(), iv.clone());
                } else if !principal.can_read_finance() {
                    if !iv.is_null() {
                        return Err(ProjectionError::unauthorized(
                            key,
                            "alteração de bloco financeiro exige a permissão finance.write.",
                        ));
                    }
                    if let Some(v) = p_clean {
                        out.insert(key.into(), v);
                        restored.redacted_financial_fields += 1;
                    }
                } else {
                    let unchanged = p_clean
                        .as_ref()
                        .is_some_and(|p| stable_json_string(p) == stable_json_string(iv));
                    if !unchanged {
                        return Err(ProjectionError::unauthorized(
                            key,
                            "alteração de bloco financeiro exige a permissão finance.write.",
                        ));
                    }
                    if let Some(v) = p_clean {
                        out.insert(key.into(), v);
                    }
                }
            }
        }
    }

    for key in INSIGHT_BLOCK_KEYS {
        let p_clean = persisted_obj.get(key).map(|v| {
            let (c, count) = strip_credential_secrets(v, false);
            stripped_secrets += count;
            c
        });
        let inc_val = incoming_obj.get(key);
        if p_clean.is_none() && inc_val.is_none() {
            continue;
        }
        match (p_clean, inc_val) {
            (Some(pv), None) => {
                if !principal.can_read_finance() {
                    if let Some(pm) = pv.as_object() {
                        for pk in pm.keys() {
                            if is_insight_financial_key(pk) {
                                restored.redacted_financial_fields += 1;
                            }
                        }
                    }
                }
                out.insert(key.into(), pv);
            }
            (pv, Some(iv)) => {
                reject_if_secret(iv, key, false)?;
                let Some(inc_map) = iv.as_object() else {
                    return Err(ProjectionError::unauthorized(
                        key,
                        "formato inválido para bloco de resumo/insights.",
                    ));
                };
                if principal.is_unknown() {
                    if !inc_map.is_empty() {
                        return Err(ProjectionError::unauthorized(
                            key,
                            "papel desconhecido não pode alterar resumos.",
                        ));
                    }
                    if let Some(v) = pv {
                        out.insert(key.into(), v);
                    }
                    continue;
                }
                if principal.can_write_finance() {
                    if pv
                        .as_ref()
                        .is_none_or(|p| stable_json_string(p) != stable_json_string(iv))
                    {
                        modified.push(key.to_string());
                    }
                    out.insert(key.into(), iv.clone());
                } else {
                    let mut merged_obj = pv
                        .as_ref()
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    for (ik, iv_child) in inc_map {
                        if is_insight_financial_key(ik) {
                            // Fecha oráculo (I-1): sem can_read_finance, nunca compara com o valor oculto.
                            if !principal.can_read_finance() {
                                return Err(ProjectionError::unauthorized(
                                    format!("{key}.{ik}"),
                                    "alteração de métrica financeira exige finance.write.",
                                ));
                            }
                            let unchanged = merged_obj.get(ik).is_some_and(|p| {
                                stable_json_string(p) == stable_json_string(iv_child)
                            });
                            if !unchanged {
                                return Err(ProjectionError::unauthorized(
                                    format!("{key}.{ik}"),
                                    "alteração de métrica financeira exige finance.write.",
                                ));
                            }
                        } else {
                            merged_obj.insert(ik.clone(), iv_child.clone());
                        }
                    }
                    if !principal.can_read_finance() {
                        for pk in merged_obj.keys() {
                            if is_insight_financial_key(pk) {
                                restored.redacted_financial_fields += 1;
                            }
                        }
                    }
                    out.insert(key.into(), Value::Object(merged_obj));
                }
            }
            (None, None) => {}
        }
    }

    // Demais campos de topo (extensões compatíveis com o Senda).
    let handled_keys: BTreeSet<String> = out.keys().cloned().collect();
    for (k, v) in persisted_obj {
        if handled_keys.contains(k)
            || domain_names.contains(k)
            || finance_names.contains(k)
            || TOP_LEVEL_FINANCIAL_BLOCKS.contains(&k.as_str())
            || INSIGHT_BLOCK_KEYS.contains(&k.as_str())
            || VERSION_METADATA_KEYS.contains(&k.as_str())
            || matches!(
                k.as_str(),
                "audit"
                    | "settings"
                    | "configuration"
                    | "sources"
                    | "migrationHistory"
                    | "contactMergeHistory"
                    | "version"
            )
        {
            continue;
        }
        if let Some(iv) = incoming_obj.get(k) {
            if is_credential_secret_key(k) {
                return Err(ProjectionError::unauthorized(
                    k,
                    "não é permitido gravar segredo residual no estado.",
                ));
            }
            reject_if_secret(iv, k, false)?;
            if principal.is_unknown() {
                return Err(ProjectionError::unauthorized(
                    k,
                    "papel desconhecido não pode alterar o estado.",
                ));
            }
            if stable_json_string(iv) != stable_json_string(v) {
                modified.push(k.clone());
            }
            out.insert(k.clone(), iv.clone());
        } else if is_credential_secret_key(k) {
            stripped_secrets += 1;
        } else {
            let (clean, count) = strip_credential_secrets(v, false);
            stripped_secrets += count;
            out.insert(k.clone(), clean);
        }
    }
    for (k, iv) in incoming_obj {
        if out.contains_key(k) || k == "version" || k == "contactMergeHistory" {
            continue;
        }
        if is_credential_secret_key(k) {
            return Err(ProjectionError::unauthorized(
                k,
                "não é permitido gravar segredo residual no estado.",
            ));
        }
        reject_if_secret(iv, k, false)?;
        if principal.is_unknown() {
            return Err(ProjectionError::unauthorized(
                k,
                "papel desconhecido não pode criar campos no estado.",
            ));
        }
        modified.push(k.clone());
        out.insert(k.clone(), iv.clone());
    }

    let removed_private_process_ids = settle_removed_parents(persisted_obj, &mut out, principal);
    let calculations_before = out.get("calculations").cloned();
    let merged = sanitize_state(&Value::Object(out));

    // Invariante pós-sanitização (B-1 e B-R2-2): nenhum cálculo oculto pode ser
    // descartado nem perder metadados de privacidade/vínculo em sanitize_state.
    if !protected_calc_ids.is_empty() {
        const CALC_GUARD_KEYS: [&str; 23] = [
            "externalId",
            "scope",
            "privateOwnerUserId",
            "ownerUserId",
            "createdByUserId",
            "promotedFromPrivateAt",
            "workspaceId",
            "captureSuppressed",
            "mergedInto",
            "processId",
            "process",
            "processNumber",
            "ownerType",
            "ownerId",
            "monitoredTermIds",
            "contactId",
            "clientContactId",
            "linkId",
            "publicationId",
            "intimationId",
            "sourceIntimationId",
            "linkedIntimationId",
            "intimationKey",
        ];
        let before_by_key: BTreeMap<String, &Value> = calculations_before
            .as_ref()
            .and_then(Value::as_array)
            .map(|arr| {
                let mut map = BTreeMap::new();
                for item in arr {
                    for key in record_lookup_keys(item, false) {
                        let norm = normalize_collision_key(&key);
                        if protected_calc_ids.contains(&norm) {
                            map.insert(norm, item);
                        }
                    }
                }
                map
            })
            .unwrap_or_default();
        let after_by_key: BTreeMap<String, &Value> = merged
            .get("calculations")
            .and_then(Value::as_array)
            .map(|arr| {
                let mut map = BTreeMap::new();
                for item in arr {
                    for key in record_lookup_keys(item, false) {
                        map.insert(normalize_collision_key(&key), item);
                    }
                }
                map
            })
            .unwrap_or_default();
        for id in &protected_calc_ids {
            let Some(after_item) = after_by_key.get(id).copied() else {
                return Err(ProjectionError::InvalidState(format!(
                    "Falha de integridade: cálculo oculto '{id}' seria descartado na sanitização."
                )));
            };
            if let Some(before_item) = before_by_key.get(id).copied() {
                for guard_key in CALC_GUARD_KEYS {
                    if before_item.get(guard_key) != after_item.get(guard_key) {
                        return Err(ProjectionError::InvalidState(format!(
                            "Falha de integridade: metadado '{guard_key}' do cálculo oculto '{id}' seria alterado na sanitização."
                        )));
                    }
                }
            }
        }
        if let Some(merged_obj) = merged.as_object() {
            let post_ctx = AccessContext::build(merged_obj, principal);
            for id in &protected_calc_ids {
                if let Some(after_item) = after_by_key.get(id).copied() {
                    if post_ctx.eval_collection_item("calculations", after_item)
                        == HideReason::Visible
                    {
                        return Err(ProjectionError::InvalidState(format!(
                            "Falha de integridade: cálculo oculto '{id}' ficaria visível após a sanitização."
                        )));
                    }
                }
            }
        }
    }
    if !protected_audit_ids.is_empty() {
        let surviving: BTreeSet<String> = merged
            .get("audit")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .flat_map(|item| record_lookup_keys(item, false))
                    .map(|k| normalize_collision_key(&k))
                    .collect()
            })
            .unwrap_or_default();
        if let Some(lost) = protected_audit_ids
            .iter()
            .find(|id| !surviving.contains(*id))
        {
            return Err(ProjectionError::InvalidState(format!(
                "Falha de integridade: entrada oculta de auditoria '{lost}' seria descartada na sanitização."
            )));
        }
    }

    validate_state(&merged, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado mesclado inválido: {e}")))?;
    modified.sort();
    modified.dedup();

    Ok(WriteMergeResult {
        state: merged,
        restored,
        modified_collections: modified,
        stripped_secret_keys: stripped_secrets,
        removed_private_process_ids,
    })
}
