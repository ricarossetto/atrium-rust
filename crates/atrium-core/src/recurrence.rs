//! Recorrência de compromissos da Agenda (port de `js/core/recurrence.js`).
//!
//! - O registro mestre guarda `recurrence: { rule, seriesId, startDate }`;
//!   ocorrências são **virtuais** (`id = seriesId::AAAA-MM-DD`) materializadas
//!   na leitura, nunca persistidas em massa.
//! - Exceções são itens próprios com `recurrence.exceptionOf` +
//!   `occurrenceDate`; cancelamento é tombstone `skipped: true`.
//! - Edição por escopo explícito: `single`, `following`, `series`.
//! - Teto de [`RECURRENCE_MAX_OCCURRENCES`] ocorrências por série.
//! - Recorrência **nunca** cria prazo, `fatalDeadline`, tarefa ou intimação.
//!
//! O módulo opera sobre `serde_json::Value` para preservar todos os campos
//! extras do compromisso (escopo, dono, auditoria etc.) durante a
//! materialização e a edição.

use crate::calendar::{add_days, is_valid_date_only};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Frequências aceitas.
pub const RECURRENCE_FREQUENCIES: [&str; 4] = ["daily", "weekly", "monthly", "yearly"];
/// Teto de ocorrências por série.
pub const RECURRENCE_MAX_OCCURRENCES: usize = 60;
/// Escopos de edição de série.
pub const RECURRENCE_EDIT_SCOPES: [&str; 3] = ["single", "following", "series"];

/// Regra normalizada de recorrência.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecurrenceRule {
    /// `daily`, `weekly`, `monthly` ou `yearly`.
    pub frequency: String,
    /// Intervalo (1 a 12).
    pub interval: u32,
    /// Limite inclusivo (data `AAAA-MM-DD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// Limite de ocorrências (1 a 60).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u32>,
}

/// Dados de uma edição de série (escopo explícito).
#[derive(Debug, Clone)]
pub struct RecurrenceEditRequest<'a> {
    /// Identificador do mestre.
    pub master_id: &'a str,
    /// Data da ocorrência (`AAAA-MM-DD`).
    pub occurrence_date: &'a str,
    /// Escopo (`single`, `following` ou `series`).
    pub scope: &'a str,
    /// Campos alterados no item (objeto JSON; `Null` equivale a vazio).
    pub patch: &'a Value,
    /// Remove a ocorrência (tombstone `skipped`) no escopo `single`.
    pub remove: bool,
    /// Nova regra de recorrência, quando informada.
    pub new_rule: Option<&'a Value>,
    /// Identificador determinístico do novo mestre em `following`.
    pub new_series_id: Option<&'a str>,
}

/// Resultado de aplicar uma edição de série.
#[derive(Debug, Clone, PartialEq)]
pub struct RecurrenceEditResult {
    /// Operação aplicada.
    pub ok: bool,
    /// Motivo quando `ok = false`.
    pub reason: &'static str,
    /// Coleção atualizada.
    pub items: Vec<Value>,
    /// Escopo aplicado.
    pub scope: String,
    /// IDs alterados.
    pub changed_ids: Vec<String>,
    /// Nova série criada em `following`.
    pub new_series_id: Option<String>,
}

fn value_f64(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|n| n.is_finite()),
        _ => None,
    }
}

/// Normaliza uma data `AAAA-MM-DD` válida.
pub fn normalize_date_only(value: &str) -> Option<String> {
    let raw = value.trim();
    if raw.len() == 10 && is_valid_date_only(raw) {
        Some(raw.to_string())
    } else {
        None
    }
}

/// Normaliza a regra de recorrência; `None` para frequência inválida.
pub fn normalize_recurrence(raw: &Value) -> Option<RecurrenceRule> {
    let obj = raw.as_object()?;
    let frequency = obj.get("frequency").and_then(Value::as_str)?;
    if !RECURRENCE_FREQUENCIES.contains(&frequency) {
        return None;
    }
    let interval_raw = obj.get("interval").and_then(value_f64).unwrap_or(1.0);
    let interval = interval_raw.floor().clamp(1.0, 12.0) as u32;
    let until = obj
        .get("until")
        .and_then(Value::as_str)
        .and_then(normalize_date_only);
    let count = match obj.get("count") {
        None | Some(Value::Null) => None,
        Some(value) => {
            let n = value_f64(value).unwrap_or(1.0);
            let normalized = if n <= 0.0 { 1.0 } else { n };
            Some(
                normalized
                    .floor()
                    .clamp(1.0, RECURRENCE_MAX_OCCURRENCES as f64) as u32,
            )
        }
    };
    Some(RecurrenceRule {
        frequency: frequency.to_string(),
        interval,
        until,
        count,
    })
}

/// Descrição em português da regra de recorrência.
pub fn describe_recurrence(rule: &RecurrenceRule) -> String {
    let interval = rule.interval.clamp(1, 12);
    let plural = match rule.frequency.as_str() {
        "daily" => "dias",
        "weekly" => "semanas",
        "monthly" => "meses",
        "yearly" => "anos",
        _ => "dias",
    };
    let singular = match rule.frequency.as_str() {
        "daily" => "dia",
        "weekly" => "semana",
        "monthly" => "mês",
        "yearly" => "ano",
        _ => "dia",
    };
    let base = if interval > 1 {
        format!("Repete a cada {interval} {plural}")
    } else {
        format!("Repete a cada {singular}")
    };
    if let Some(until) = &rule.until {
        format!("{base} até {until}")
    } else if let Some(count) = rule.count {
        format!(
            "{base} por {count} {}",
            if count == 1 {
                "ocorrência"
            } else {
                "ocorrências"
            }
        )
    } else {
        base
    }
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Soma meses a uma data, ancorando no dia original e usando o último dia
/// disponível quando o mês de destino é mais curto.
pub fn add_months(date: &str, months: i64) -> Option<String> {
    let normalized = normalize_date_only(date)?;
    let year: i64 = normalized.get(0..4)?.parse().ok()?;
    let month: i64 = normalized.get(5..7)?.parse().ok()?;
    let day: i64 = normalized.get(8..10)?.parse().ok()?;
    let total_months = year * 12 + (month - 1) + months;
    let target_year = total_months.div_euclid(12);
    let target_month = total_months.rem_euclid(12) + 1;
    if !(1..=9999).contains(&target_year) {
        return None;
    }
    let target_day = day.min(days_in_month(target_year, target_month));
    Some(format!(
        "{target_year:04}-{target_month:02}-{target_day:02}"
    ))
}

fn occurrence_at(start: &str, rule: &RecurrenceRule, index: i64) -> Option<String> {
    let interval = i64::from(rule.interval.max(1));
    match rule.frequency.as_str() {
        "daily" => add_days(start, index * interval),
        "weekly" => add_days(start, index * 7 * interval),
        "monthly" => add_months(start, index * interval),
        "yearly" => add_months(start, index * 12 * interval),
        _ => None,
    }
}

/// Expande as datas da série dentro da janela `[from, to]`, respeitando
/// `until`, `count` e o teto de [`RECURRENCE_MAX_OCCURRENCES`].
pub fn expand_occurrences(
    rule: &RecurrenceRule,
    start_date: &str,
    from: Option<&str>,
    to: Option<&str>,
    limit: usize,
) -> Vec<String> {
    let Some(start) = normalize_date_only(start_date) else {
        return Vec::new();
    };
    let max = if limit == 0 {
        RECURRENCE_MAX_OCCURRENCES
    } else {
        limit.min(RECURRENCE_MAX_OCCURRENCES)
    };
    let normalized_from = from.and_then(normalize_date_only);
    let normalized_to = to.and_then(normalize_date_only);
    let window_end = normalized_to.or_else(|| rule.until.clone());
    let mut dates = Vec::new();
    for index in 0..5000i64 {
        if dates.len() >= max {
            break;
        }
        let Some(cursor) = occurrence_at(&start, rule, index) else {
            break;
        };
        if let Some(until) = &rule.until {
            if &cursor > until {
                break;
            }
        }
        if let Some(count) = rule.count {
            if index >= i64::from(count) {
                break;
            }
        }
        if let Some(end) = &window_end {
            if &cursor > end {
                break;
            }
        }
        if normalized_from
            .as_deref()
            .is_none_or(|from_date| cursor.as_str() >= from_date)
        {
            dates.push(cursor);
        }
    }
    dates
}

/// Identificador virtual de ocorrência (`seriesId::AAAA-MM-DD`).
pub fn occurrence_id(series_id: &str, date: &str) -> String {
    let series = series_id.split_whitespace().collect::<Vec<_>>().join(" ");
    let series: String = series.chars().take(80).collect();
    format!("{series}::{date}")
}

/// Decompõe um identificador virtual; `None` para formato inválido.
pub fn parse_occurrence_id(value: &str) -> Option<(String, String)> {
    let raw: String = value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(120)
        .collect();
    let separator = raw.rfind("::")?;
    if separator == 0 {
        return None;
    }
    let series = raw.get(0..separator)?.to_string();
    let date = normalize_date_only(raw.get(separator + 2..)?)?;
    (!series.is_empty()).then_some((series, date))
}

fn recurrence_obj(item: &Value) -> Option<&Map<String, Value>> {
    item.get("recurrence").and_then(Value::as_object)
}

fn item_id(item: &Value) -> String {
    item.get("id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

/// Verdadeiro quando o item é mestre de uma série válida.
pub fn is_series_master(item: &Value) -> bool {
    let Some(recurrence) = recurrence_obj(item) else {
        return false;
    };
    if recurrence
        .get("exceptionOf")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty())
    {
        return false;
    }
    recurrence
        .get("rule")
        .and_then(normalize_recurrence)
        .is_some()
}

/// Verdadeiro quando o item é exceção de série com data de ocorrência válida.
pub fn is_series_exception(item: &Value) -> bool {
    let Some(recurrence) = recurrence_obj(item) else {
        return false;
    };
    let exception_of = recurrence
        .get("exceptionOf")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let occurrence_date = recurrence
        .get("occurrenceDate")
        .and_then(Value::as_str)
        .and_then(normalize_date_only)
        .is_some();
    exception_of && occurrence_date
}

fn shallow_merge(base: &Value, patch: &Value) -> Value {
    let mut out = base.as_object().cloned().unwrap_or_default();
    if let Some(patch_obj) = patch.as_object() {
        for (key, value) in patch_obj {
            out.insert(key.clone(), value.clone());
        }
    }
    Value::Object(out)
}

/// Materializa as ocorrências virtuais de um mestre na janela solicitada,
/// aplicando exceções (inclusive tombstone `skipped`) sem alterar o mestre.
pub fn materialize_series(
    master: &Value,
    exceptions: &[Value],
    from: Option<&str>,
    to: Option<&str>,
    limit: usize,
) -> Vec<Value> {
    if !is_series_master(master) {
        return Vec::new();
    }
    let Some(recurrence) = recurrence_obj(master) else {
        return Vec::new();
    };
    let Some(rule) = recurrence.get("rule").and_then(normalize_recurrence) else {
        return Vec::new();
    };
    let start_date = recurrence
        .get("startDate")
        .and_then(Value::as_str)
        .and_then(normalize_date_only)
        .or_else(|| {
            master
                .get("date")
                .and_then(Value::as_str)
                .and_then(normalize_date_only)
        })
        .or_else(|| {
            master
                .get("deadline")
                .and_then(Value::as_str)
                .and_then(normalize_date_only)
        });
    let Some(start_date) = start_date else {
        return Vec::new();
    };
    let master_id = item_id(master);
    let dates = expand_occurrences(&rule, &start_date, from, to, limit);
    let mut by_date: std::collections::HashMap<String, &Value> = std::collections::HashMap::new();
    for exception in exceptions {
        let Some(exc_recurrence) = recurrence_obj(exception) else {
            continue;
        };
        if exc_recurrence.get("exceptionOf").and_then(Value::as_str) != Some(master_id.as_str()) {
            continue;
        }
        let Some(occurrence_date) = exc_recurrence
            .get("occurrenceDate")
            .and_then(Value::as_str)
            .and_then(normalize_date_only)
        else {
            continue;
        };
        by_date.entry(occurrence_date).or_insert(exception);
    }
    let mut out = Vec::new();
    for date in dates {
        let exception = by_date.get(&date).copied();
        if exception
            .and_then(recurrence_obj)
            .and_then(|r| r.get("skipped"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            continue;
        }
        let base = match exception {
            Some(value) => shallow_merge(master, value),
            None => master.clone(),
        };
        let effective_date = exception
            .and_then(|value| value.get("date"))
            .and_then(Value::as_str)
            .and_then(normalize_date_only)
            .unwrap_or_else(|| date.clone());
        let effective_deadline = exception
            .and_then(|value| value.get("deadline"))
            .and_then(Value::as_str)
            .and_then(normalize_date_only)
            .unwrap_or_else(|| effective_date.clone());
        let mut occurrence = base.as_object().cloned().unwrap_or_default();
        occurrence.insert("id".into(), Value::String(occurrence_id(&master_id, &date)));
        occurrence.insert("date".into(), Value::String(effective_date));
        if occurrence.contains_key("deadline") {
            occurrence.insert("deadline".into(), Value::String(effective_deadline));
        }
        let mut rec = recurrence.clone();
        rec.insert("occurrenceDate".into(), Value::String(date.clone()));
        rec.insert(
            "exceptionId".into(),
            exception
                .map(|value| value.get("id").cloned().unwrap_or(Value::Null))
                .unwrap_or(Value::Null),
        );
        // Preserva a regra original do mestre na ocorrência materializada.
        if let Some(rule_value) = recurrence.get("rule") {
            rec.insert("rule".into(), rule_value.clone());
        }
        occurrence.insert("recurrence".into(), Value::Object(rec));
        occurrence.insert("seriesId".into(), Value::String(master_id.clone()));
        occurrence.insert("virtual".into(), Value::Bool(exception.is_none()));
        out.push(Value::Object(occurrence));
    }
    out
}

/// Materializa todas as séries de uma coleção na janela, substituindo os
/// mestres pelas ocorrências virtuais + exceções. Itens sem recorrência
/// permanecem exatamente como estão.
pub fn materialize_collection(
    items: &[Value],
    from: Option<&str>,
    to: Option<&str>,
    limit: usize,
) -> Vec<Value> {
    let masters: Vec<&Value> = items.iter().filter(|item| is_series_master(item)).collect();
    let exceptions: Vec<Value> = items
        .iter()
        .filter(|item| is_series_exception(item))
        .cloned()
        .collect();
    if masters.is_empty() {
        return items.to_vec();
    }
    let master_ids: std::collections::HashSet<String> =
        masters.iter().map(|master| item_id(master)).collect();
    let mut output: Vec<Value> = items
        .iter()
        .filter(|item| {
            if is_series_master(item) {
                return false;
            }
            if is_series_exception(item) {
                let exception_of = recurrence_obj(item)
                    .and_then(|r| r.get("exceptionOf"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if master_ids.contains(exception_of) {
                    return false;
                }
            }
            true
        })
        .cloned()
        .collect();
    for master in masters {
        output.extend(materialize_series(master, &exceptions, from, to, limit));
    }
    output
}

fn rule_to_value(rule: &RecurrenceRule) -> Value {
    serde_json::to_value(rule).unwrap_or(Value::Null)
}

/// Aplica uma edição de série com escopo explícito:
/// - `single`: grava exceção para a data (patch) ou tombstone quando `remove`;
/// - `following`: encerra o mestre um dia antes e cria novo mestre a partir
///   da data (usa `new_series_id` ou um identificador determinístico);
/// - `series`: altera o mestre (campos e/ou regra).
///
/// Nunca cria prazo, tarefa ou ciência judicial. Devolve `ok: false` sem
/// alterações para escopo inválido, mestre inexistente ou data inválida.
pub fn apply_recurrence_edit(
    items: &[Value],
    request: RecurrenceEditRequest<'_>,
) -> RecurrenceEditResult {
    let RecurrenceEditRequest {
        master_id,
        occurrence_date,
        scope,
        patch,
        remove,
        new_rule,
        new_series_id,
    } = request;
    let invalid = |reason: &'static str| RecurrenceEditResult {
        ok: false,
        reason,
        items: items.to_vec(),
        scope: scope.to_string(),
        changed_ids: Vec::new(),
        new_series_id: None,
    };
    let mut list: Vec<Value> = items.to_vec();
    let master_index = list.iter().position(|item| item_id(item) == master_id);
    let Some(master_index) = master_index else {
        return invalid("invalid-edit");
    };
    if !is_series_master(&list[master_index]) {
        return invalid("invalid-edit");
    }
    let Some(date) = normalize_date_only(occurrence_date) else {
        return invalid("invalid-edit");
    };
    if !RECURRENCE_EDIT_SCOPES.contains(&scope) {
        return invalid("invalid-edit");
    }
    let master = list[master_index].clone();
    if scope == "single" {
        let exception_id = occurrence_id(master_id, &date);
        let existing_index = list.iter().position(|item| item_id(item) == exception_id);
        let base = existing_index
            .map(|index| list[index].clone())
            .unwrap_or_else(|| Value::Object(Map::new()));
        let mut exception = shallow_merge(&base, patch);
        let mut exception_map = exception.as_object().cloned().unwrap_or_default();
        exception_map.insert("id".into(), Value::String(exception_id.clone()));
        let mut recurrence = Map::new();
        recurrence.insert("exceptionOf".into(), Value::String(master_id.to_string()));
        recurrence.insert("occurrenceDate".into(), Value::String(date.clone()));
        if remove {
            recurrence.insert("skipped".into(), Value::Bool(true));
        }
        exception_map.insert("recurrence".into(), Value::Object(recurrence));
        exception = Value::Object(exception_map);
        if let Some(index) = existing_index {
            list[index] = exception;
        } else {
            list.push(exception);
        }
        return RecurrenceEditResult {
            ok: true,
            reason: "",
            items: list,
            scope: scope.to_string(),
            changed_ids: vec![exception_id],
            new_series_id: None,
        };
    }
    if scope == "following" {
        let Some(previous_until) = add_days(&date, -1) else {
            return invalid("invalid-edit");
        };
        let Some(master_recurrence) = recurrence_obj(&master).cloned() else {
            return invalid("invalid-edit");
        };
        let start_date = master_recurrence
            .get("startDate")
            .and_then(Value::as_str)
            .and_then(normalize_date_only)
            .unwrap_or_else(|| date.clone());
        if previous_until < start_date {
            return invalid("following-before-start");
        }
        let old_rule = master_recurrence
            .get("rule")
            .cloned()
            .unwrap_or(Value::Null);
        let mut truncated_master = master.clone();
        {
            let Some(map) = truncated_master.as_object_mut() else {
                return invalid("invalid-edit");
            };
            let mut recurrence = master_recurrence.clone();
            let mut rule_obj = old_rule.as_object().cloned().unwrap_or_default();
            rule_obj.insert("until".into(), Value::String(previous_until));
            rule_obj.remove("count");
            recurrence.insert("rule".into(), Value::Object(rule_obj));
            map.insert("recurrence".into(), Value::Object(recurrence));
        }
        list[master_index] = truncated_master;
        let series_id = new_series_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("series-{date}"));
        let new_rule_value = if let Some(raw_rule) = new_rule {
            match normalize_recurrence(raw_rule) {
                Some(rule) => rule_to_value(&rule),
                None => {
                    let mut obj = old_rule.as_object().cloned().unwrap_or_default();
                    obj.remove("until");
                    Value::Object(obj)
                }
            }
        } else {
            let mut obj = old_rule.as_object().cloned().unwrap_or_default();
            obj.remove("until");
            Value::Object(obj)
        };
        let mut split_master = shallow_merge(&master, patch);
        let mut split_map = split_master.as_object().cloned().unwrap_or_default();
        split_map.insert("id".into(), Value::String(series_id.clone()));
        let mut split_recurrence = Map::new();
        split_recurrence.insert("rule".into(), new_rule_value);
        split_recurrence.insert("seriesId".into(), Value::String(series_id.clone()));
        split_recurrence.insert("startDate".into(), Value::String(date.clone()));
        split_map.insert("recurrence".into(), Value::Object(split_recurrence));
        // Só sobrescreve `date`/`deadline` vindos do patch quando o mestre
        // original possui esses campos (comportamento do Senda). Um mestre
        // sem `deadline` nunca ganha prazo pela recorrência.
        if master.get("date").is_some() {
            split_map.insert("date".into(), Value::String(date.clone()));
        }
        if master.get("deadline").is_some() {
            split_map.insert("deadline".into(), Value::String(date.clone()));
        }
        split_master = Value::Object(split_map);
        for item in &mut list {
            let is_future_exception = item
                .get("recurrence")
                .and_then(Value::as_object)
                .is_some_and(|recurrence| {
                    recurrence.get("exceptionOf").and_then(Value::as_str) == Some(master_id)
                        && recurrence
                            .get("occurrenceDate")
                            .and_then(Value::as_str)
                            .and_then(normalize_date_only)
                            .is_some_and(|occurrence| occurrence >= date)
                });
            if is_future_exception {
                if let Some(recurrence) = item.get_mut("recurrence").and_then(Value::as_object_mut)
                {
                    recurrence.insert("exceptionOf".into(), Value::String(series_id.clone()));
                }
            }
        }
        list.push(split_master);
        return RecurrenceEditResult {
            ok: true,
            reason: "",
            items: list,
            scope: scope.to_string(),
            changed_ids: vec![master_id.to_string(), series_id.clone()],
            new_series_id: Some(series_id),
        };
    }
    // scope == "series"
    let rule_value = if let Some(raw_rule) = new_rule {
        match normalize_recurrence(raw_rule) {
            Some(rule) => rule_to_value(&rule),
            None => master
                .get("recurrence")
                .and_then(Value::as_object)
                .and_then(|r| r.get("rule"))
                .cloned()
                .unwrap_or(Value::Null),
        }
    } else {
        master
            .get("recurrence")
            .and_then(Value::as_object)
            .and_then(|r| r.get("rule"))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let mut updated = shallow_merge(&master, patch);
    if let Some(map) = updated.as_object_mut() {
        let mut recurrence = master
            .get("recurrence")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        recurrence.insert("rule".into(), rule_value);
        map.insert("recurrence".into(), Value::Object(recurrence));
    }
    list[master_index] = updated;
    RecurrenceEditResult {
        ok: true,
        reason: "",
        items: list,
        scope: scope.to_string(),
        changed_ids: vec![master_id.to_string()],
        new_series_id: None,
    }
}
