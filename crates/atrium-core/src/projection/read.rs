//! Projeção determinística de leitura (`project_state_for_principal`).

use super::access::{
    finance_collections_for_map, is_contact_financial_key, is_credential_secret_key,
    is_insight_financial_key, is_process_financial_key, managed_collections_for_map,
    strip_credential_secrets, AccessContext, HideReason,
};
use super::principal::PrincipalContext;
use super::{
    ProjectionError, ProjectionResult, ProjectionStats, INSIGHT_BLOCK_KEYS,
    NESTED_FINANCE_COLLECTIONS, NESTED_PROCESS_COLLECTIONS, NON_ADMIN_READABLE_SETTINGS_KEYS,
    NON_ADMIN_WRITABLE_SETTINGS_KEYS, PUBLIC_SOURCE_KEYS, TOP_LEVEL_FINANCIAL_BLOCKS,
    VERSION_METADATA_KEYS,
};
use crate::state::{sanitize_state, validate_state};
use serde_json::{Map, Value};

fn redact_process_for_read(
    process: &Value,
    ctx: &AccessContext<'_>,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = process.as_object() else {
        return process.clone();
    };
    let strip_finance = !ctx.principal.can_read_finance();
    let mut out = Map::with_capacity(map.len());
    for (key, value) in map {
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        if strip_finance && is_process_financial_key(key) {
            stats.redacted_financial_fields += 1;
            continue;
        }
        if NESTED_FINANCE_COLLECTIONS.contains(&key.as_str()) {
            if let Some(items) = value.as_array() {
                out.insert(
                    key.clone(),
                    Value::Array(filter_nested_finance(items, ctx, stats)),
                );
                continue;
            }
        }
        if NESTED_PROCESS_COLLECTIONS.contains(&key.as_str()) {
            if let Some(items) = value.as_array() {
                out.insert(
                    key.clone(),
                    Value::Array(filter_nested_subitems(key, items, ctx, stats)),
                );
                continue;
            }
        }
        let (clean, stripped) = strip_credential_secrets(value, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }
    Value::Object(out)
}

fn redact_contact_for_read(
    contact: &Value,
    ctx: &AccessContext<'_>,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = contact.as_object() else {
        return contact.clone();
    };
    let strip_finance = !ctx.principal.can_read_finance();
    let owner_is_hidden_process = map
        .get("ownerType")
        .and_then(Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("process"))
        && map
            .get("ownerId")
            .and_then(Value::as_str)
            .is_some_and(|id| ctx.is_hidden_process_ref(id));

    let mut out = Map::with_capacity(map.len());
    for (key, value) in map {
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        if strip_finance && is_contact_financial_key(key) {
            stats.redacted_financial_fields += 1;
            continue;
        }
        if NESTED_FINANCE_COLLECTIONS.contains(&key.as_str()) {
            if let Some(items) = value.as_array() {
                out.insert(
                    key.clone(),
                    Value::Array(filter_nested_finance(items, ctx, stats)),
                );
                continue;
            }
        }
        if NESTED_PROCESS_COLLECTIONS.contains(&key.as_str()) {
            if let Some(items) = value.as_array() {
                out.insert(
                    key.clone(),
                    Value::Array(filter_nested_subitems(key, items, ctx, stats)),
                );
                continue;
            }
        }
        // Remove referências diretas a processos inacessíveis (ex.: finance vendo cliente de outra equipe, I-3).
        if matches!(key.as_str(), "processId" | "process" | "processNumber")
            && value
                .as_str()
                .is_some_and(|raw| ctx.is_hidden_process_ref(raw))
        {
            stats.redacted_references += 1;
            continue;
        }
        if owner_is_hidden_process && matches!(key.as_str(), "ownerType" | "ownerId") {
            if key == "ownerId" {
                stats.redacted_references += 1;
            }
            continue;
        }
        if matches!(key.as_str(), "relatedProcessNumbers" | "linkedProcessIds") {
            if let Some(items) = value.as_array() {
                let mut kept = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(raw) = item.as_str() {
                        if ctx.is_hidden_process_ref(raw) {
                            stats.redacted_references += 1;
                            continue;
                        }
                    }
                    kept.push(item.clone());
                }
                out.insert(key.clone(), Value::Array(kept));
                continue;
            }
        }
        let (clean, stripped) = strip_credential_secrets(value, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }
    Value::Object(out)
}

fn filter_nested_subitems(
    field_name: &str,
    items: &[Value],
    ctx: &AccessContext<'_>,
    stats: &mut ProjectionStats,
) -> Vec<Value> {
    let mut kept = Vec::with_capacity(items.len());
    for item in items {
        let reason = ctx.eval_nested_subitem(field_name, item);
        if reason == HideReason::Visible {
            let (clean, stripped) = strip_credential_secrets(item, false);
            stats.redacted_secret_keys += stripped;
            kept.push(clean);
        } else {
            stats.hidden_nested_items += 1;
            reason.record_in(stats, false);
        }
    }
    kept
}

fn filter_nested_finance(
    items: &[Value],
    ctx: &AccessContext<'_>,
    stats: &mut ProjectionStats,
) -> Vec<Value> {
    let mut kept = Vec::with_capacity(items.len());
    for item in items {
        let reason = ctx.eval_financial_entry_access(item);
        if reason == HideReason::Visible {
            let (clean, stripped) = strip_credential_secrets(item, false);
            stats.redacted_secret_keys += stripped;
            kept.push(clean);
        } else {
            stats.hidden_financial_records += 1;
            reason.record_in(stats, false);
        }
    }
    kept
}

fn redact_settings_for_read(
    settings: &Value,
    principal: &PrincipalContext,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = settings.as_object() else {
        return Value::Object(Map::new());
    };
    if principal.is_unknown() {
        stats.redacted_settings_keys += map.len();
        return Value::Object(Map::new());
    }
    let can_manage = principal.can_manage_settings();
    let mut out = Map::new();
    for (key, value) in map {
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        if !can_manage
            && !NON_ADMIN_WRITABLE_SETTINGS_KEYS.contains(&key.as_str())
            && !NON_ADMIN_READABLE_SETTINGS_KEYS.contains(&key.as_str())
        {
            stats.redacted_settings_keys += 1;
            continue;
        }
        let (clean, stripped) = strip_credential_secrets(value, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }
    Value::Object(out)
}

fn redact_sources_for_read(
    sources: &Value,
    principal: &PrincipalContext,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(items) = sources.as_array() else {
        return Value::Array(Vec::new());
    };
    if principal.is_unknown() {
        stats.hidden_unauthorized += items.len();
        return Value::Array(Vec::new());
    }
    let full = principal.can_manage_integrations();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(map) = item.as_object() else {
            continue;
        };
        let mut clean_map = Map::new();
        for (key, value) in map {
            if is_credential_secret_key(key) {
                stats.redacted_secret_keys += 1;
                continue;
            }
            if !full && !PUBLIC_SOURCE_KEYS.contains(&key.as_str()) {
                stats.redacted_source_fields += 1;
                continue;
            }
            let child_headers = key.eq_ignore_ascii_case("headers");
            let (clean, stripped) = strip_credential_secrets(value, child_headers);
            stats.redacted_secret_keys += stripped;
            clean_map.insert(key.clone(), clean);
        }
        out.push(Value::Object(clean_map));
    }
    Value::Array(out)
}

fn redact_insights_object(
    value: &Value,
    strip_finance: bool,
    stats: &mut ProjectionStats,
) -> Value {
    let Some(map) = value.as_object() else {
        return Value::Object(Map::new());
    };
    let mut out = Map::new();
    for (key, item) in map {
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        if strip_finance && is_insight_financial_key(key) {
            stats.redacted_financial_fields += 1;
            continue;
        }
        let (clean, stripped) = strip_credential_secrets(item, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }
    Value::Object(out)
}

/// Projeta um estado JSON (schema 12) para o principal informado sem mutar o
/// valor de entrada.
///
/// Garante determinismo, remoção de segredos residuais (inclusive em `insights`,
/// `audit`, `migrationHistory` e coleções), cascata consistente para registros
/// ligados a processos/contatos/publicações ocultos, `captureSuppressed` truthy,
/// aliases (`mergedInto`), segregação financeira e conformidade com
/// [`validate_state`].
pub fn project_state_for_principal(
    state: &Value,
    principal: &PrincipalContext,
) -> Result<ProjectionResult, ProjectionError> {
    validate_state(state, None).map_err(|e| ProjectionError::InvalidState(e.to_string()))?;
    let Some(obj) = state.as_object() else {
        return Err(ProjectionError::InvalidState(
            "O estado da aplicação deve ser um objeto JSON.".into(),
        ));
    };

    let ctx = AccessContext::build(obj, principal);
    let mut stats = ProjectionStats::default();
    let mut out = Map::with_capacity(obj.len());

    let domain_collections = managed_collections_for_map(obj);
    let finance_collections = finance_collections_for_map(obj);
    let can_read_finance = principal.can_read_finance();

    for (key, value) in obj {
        // Histórico interno de fusão de contatos nunca sai na leitura (contrato Senda).
        if key == "contactMergeHistory" {
            stats.hidden_unauthorized += 1;
            continue;
        }
        if VERSION_METADATA_KEYS.contains(&key.as_str()) {
            out.insert(key.clone(), value.clone());
            continue;
        }
        if key == "settings" {
            out.insert(
                key.clone(),
                redact_settings_for_read(value, principal, &mut stats),
            );
            continue;
        }
        if key == "configuration" {
            if principal.can_manage_settings() {
                let (clean, stripped) = strip_credential_secrets(value, false);
                stats.redacted_secret_keys += stripped;
                out.insert(key.clone(), clean);
            } else {
                if let Some(cfg) = value.as_object() {
                    stats.hidden_configuration_keys += cfg.len();
                }
                out.insert(key.clone(), Value::Object(Map::new()));
            }
            continue;
        }
        if key == "sources" {
            out.insert(
                key.clone(),
                redact_sources_for_read(value, principal, &mut stats),
            );
            continue;
        }
        if key == "migrationHistory" {
            if principal.can_manage_settings() {
                let (clean, stripped) = strip_credential_secrets(value, false);
                stats.redacted_secret_keys += stripped;
                out.insert(key.clone(), clean);
            } else {
                if let Some(arr) = value.as_array() {
                    stats.hidden_unauthorized += arr.len();
                }
                out.insert(key.clone(), Value::Array(Vec::new()));
            }
            continue;
        }
        if key == "audit" {
            let mut kept = Vec::new();
            if let Some(items) = value.as_array() {
                for item in items {
                    let reason = ctx.eval_audit_entry_access(item);
                    if reason == HideReason::Visible {
                        let (clean, stripped) = strip_credential_secrets(item, false);
                        stats.redacted_secret_keys += stripped;
                        kept.push(clean);
                    } else {
                        stats.hidden_audit_entries += 1;
                        reason.record_in(&mut stats, false);
                    }
                }
            }
            out.insert(key.clone(), Value::Array(kept));
            continue;
        }
        if finance_collections.iter().any(|c| c == key) {
            if let Some(items) = value.as_array() {
                if !can_read_finance {
                    stats.hidden_financial_records += items.len();
                    out.insert(key.clone(), Value::Array(Vec::new()));
                } else {
                    let mut kept = Vec::new();
                    for item in items {
                        let reason = ctx.eval_financial_entry_access(item);
                        if reason == HideReason::Visible {
                            let (clean, stripped) = strip_credential_secrets(item, false);
                            stats.redacted_secret_keys += stripped;
                            kept.push(clean);
                        } else {
                            stats.hidden_financial_records += 1;
                            reason.record_in(&mut stats, false);
                        }
                    }
                    out.insert(key.clone(), Value::Array(kept));
                }
            } else {
                out.insert(key.clone(), Value::Array(Vec::new()));
            }
            continue;
        }
        if TOP_LEVEL_FINANCIAL_BLOCKS.contains(&key.as_str()) {
            if !can_read_finance {
                stats.redacted_financial_fields += 1;
                continue;
            }
            let (clean, stripped) = strip_credential_secrets(value, false);
            stats.redacted_secret_keys += stripped;
            out.insert(key.clone(), clean);
            continue;
        }
        if INSIGHT_BLOCK_KEYS.contains(&key.as_str()) {
            if principal.is_unknown() {
                if let Some(map) = value.as_object() {
                    stats.hidden_unauthorized += map.len();
                }
                out.insert(key.clone(), Value::Object(Map::new()));
            } else {
                out.insert(
                    key.clone(),
                    redact_insights_object(value, !can_read_finance, &mut stats),
                );
            }
            continue;
        }
        if domain_collections.iter().any(|c| c == key) {
            let mut kept = Vec::new();
            if let Some(items) = value.as_array() {
                for item in items {
                    let reason = ctx.eval_collection_item(key, item);
                    if reason == HideReason::Visible {
                        let projected_item = match key.as_str() {
                            "processes" => redact_process_for_read(item, &ctx, &mut stats),
                            "contacts" | "leads" => redact_contact_for_read(item, &ctx, &mut stats),
                            _ => {
                                let (clean, stripped) = strip_credential_secrets(item, false);
                                stats.redacted_secret_keys += stripped;
                                clean
                            }
                        };
                        kept.push(projected_item);
                    } else {
                        reason.record_in(&mut stats, key == "processes");
                    }
                }
            } else if key == "publications" {
                // Defesa em profundidade: formato inválido na chave legada falha fechado.
                stats.hidden_unauthorized += 1;
            }
            out.insert(key.clone(), Value::Array(kept));
            continue;
        }
        // Papel desconhecido não recebe extensões extras de topo (B-6f).
        if principal.is_unknown() {
            stats.hidden_unauthorized += 1;
            continue;
        }
        if is_credential_secret_key(key) {
            stats.redacted_secret_keys += 1;
            continue;
        }
        let (clean, stripped) = strip_credential_secrets(value, false);
        stats.redacted_secret_keys += stripped;
        out.insert(key.clone(), clean);
    }

    let projected = sanitize_state(&Value::Object(out));
    validate_state(&projected, None)
        .map_err(|e| ProjectionError::InvalidState(format!("Estado projetado inválido: {e}")))?;

    Ok(ProjectionResult {
        state: projected,
        stats,
        principal_tag: principal.principal_tag(),
    })
}
