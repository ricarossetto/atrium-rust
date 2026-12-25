//! Regras de forma dos registros financeiros e de atendimento (`leads`).
//!
//! A validação é usada por [`crate::state::validate_state`] e vale para toda
//! gravação. Como ela roda sobre o estado inteiro, bases gravadas antes destas
//! regras passam por [`normalize_legacy_records`] ao serem abertas: um registro
//! antigo fora do padrão não pode mandar o cofre para quarentena nem travar as
//! gravações seguintes. O valor original nunca é descartado em silêncio.

use crate::calendar::{is_valid_date_only, parse_iso_timestamp_ms};
use crate::item_ids::clean_ids;
use serde_json::{json, Map, Value};

/// Máximo de subitens em `expenses`, `feeInstallments` e `receipts`.
pub const MAX_FINANCE_SUBITEMS: usize = 500;
/// Máximo de caracteres em textos descritivos de finanças e atendimentos.
pub const MAX_RECORD_TEXT_CHARS: usize = 500;
/// Máximo de caracteres nas observações de um lançamento financeiro.
pub const MAX_FINANCE_NOTES_CHARS: usize = 2_000;
/// Máximo de caracteres nas anotações de um atendimento.
pub const MAX_LEAD_NOTES_CHARS: usize = 5_000;
/// Máximo de caracteres em `settings.documentNamingTemplate`.
pub const MAX_NAMING_TEMPLATE_CHARS: usize = 240;
/// Máximo de marcadores em `settings.documentNamingTemplate`.
pub const MAX_NAMING_TEMPLATE_MARKERS: usize = 10;
/// Teto de valor financeiro em centavos: R$ 999.999.999,99.
pub const MAX_FINANCE_AMOUNT_CENTS: i64 = 99_999_999_999;

/// Situações aceitas em atendimentos.
pub const LEAD_STATUSES: [&str; 5] = ["novo", "em_analise", "proposta", "fechado", "declinado"];

/// Situações aceitas em lançamentos, parcelas, despesas e recebimentos.
pub const FINANCE_STATUSES: [&str; 32] = [
    "pendente",
    "pago",
    "paga",
    "parcial",
    "previsto",
    "prevista",
    "em_aberto",
    "aberto",
    "aberta",
    "atrasado",
    "atrasada",
    "vencido",
    "vencida",
    "cancelado",
    "cancelada",
    "quitado",
    "quitada",
    "recebido",
    "recebida",
    "reembolsado",
    "reembolsada",
    "repassado",
    "repassada",
    "estornado",
    "estornada",
    "em_dia",
    "aguardando_exito",
    "requisitado",
    "aguardando_deposito",
    "disponivel_saque",
    "agendado",
    "agendada",
];

const MONEY_FIELDS: [&str; 4] = ["feeAmount", "feeMonthly", "requisitionAmount", "rpvAmount"];
const NESTED_LISTS: [&str; 3] = ["expenses", "feeInstallments", "receipts"];
const DATE_FIELDS: [&str; 3] = ["date", "dueDate", "paidAt"];
const FINANCE_TEXT_FIELDS: [&str; 3] = ["description", "title", "category"];
const LEAD_TEXT_FIELDS: [&str; 10] = [
    "client",
    "name",
    "serviceType",
    "origin",
    "responsible",
    "phone",
    "email",
    "document",
    "process",
    "processNumber",
];

type Check = std::result::Result<(), String>;

// ---------------------------------------------------------------------------
// Predicados (ausente, `null` e texto vazio são aceitos em campo opcional)
// ---------------------------------------------------------------------------

/// Converte reais gravados (número antigo ou texto novo) em centavos, sem conta em ponto flutuante.
pub fn finance_amount_cents(value: &Value) -> Option<i64> {
    let text = match value {
        Value::Number(number) => number.to_string(),
        Value::String(text) => text.trim().to_string(),
        _ => return None,
    };
    parse_reais_text_to_cents(&text)
}

fn parse_reais_text_to_cents(raw: &str) -> Option<i64> {
    let text = raw.trim();
    if text.is_empty() || text.contains(['e', 'E', '-']) {
        return None;
    }
    let (reais_text, frac_text) = match text.split_once('.') {
        Some((reais, frac))
            if (1..=2).contains(&frac.len()) && frac.chars().all(|ch| ch.is_ascii_digit()) =>
        {
            (reais, frac)
        }
        None if text.chars().all(|ch| ch.is_ascii_digit()) => (text, ""),
        _ => return None,
    };
    if reais_text.is_empty() || !reais_text.chars().all(|ch| ch.is_ascii_digit()) {
        return None;
    }
    let reais: i64 = reais_text.parse().ok()?;
    let mut frac = frac_text.to_string();
    while frac.len() < 2 {
        frac.push('0');
    }
    let centavos: i64 = if frac.is_empty() {
        0
    } else {
        frac.parse().ok()?
    };
    reais.checked_mul(100)?.checked_add(centavos)
}

/// Valor financeiro ausente, ou reais dentro do teto, em número antigo ou texto.
pub fn valid_finance_amount(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) if text.trim().is_empty() => true,
        Some(value) => finance_amount_cents(value)
            .is_some_and(|cents| (0..=MAX_FINANCE_AMOUNT_CENTS).contains(&cents)),
    }
}

/// Número finito em `0..=max`. Texto numérico (`"2500"`) é aceito porque o
/// Senda grava assim em registros antigos; qualquer outro texto é recusado.
fn valid_number(value: Option<&Value>, max: f64) -> bool {
    let number = match value {
        None | Some(Value::Null) => return true,
        Some(Value::Number(number)) => number.as_f64(),
        Some(Value::String(text)) if text.trim().is_empty() => return true,
        Some(Value::String(text)) => text.trim().parse::<f64>().ok(),
        Some(_) => None,
    };
    number.is_some_and(|n| n.is_finite() && (0.0..=max).contains(&n))
}

fn valid_date(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => {
            let text = text.trim();
            text.is_empty() || is_valid_date_only(text) || parse_iso_timestamp_ms(text).is_some()
        }
        Some(_) => false,
    }
}

fn valid_text(value: Option<&Value>, max: usize) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.chars().count() <= max,
        Some(_) => false,
    }
}

fn valid_status(value: Option<&Value>, catalog: &[&str]) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(text)) => text.trim().is_empty() || catalog.contains(&text.as_str()),
        Some(_) => false,
    }
}

fn valid_naming_template(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => {
            text.chars().count() <= MAX_NAMING_TEMPLATE_CHARS
                && count_markers(text) <= MAX_NAMING_TEMPLATE_MARKERS
        }
        _ => false,
    }
}

/// Conta marcadores `{...}` e `{{...}}` (chave dupla conta como um só).
fn count_markers(text: &str) -> usize {
    let mut count = 0;
    let mut rest = text;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        let after = after.strip_prefix('{').unwrap_or(after);
        if !after.contains('}') {
            break;
        }
        count += 1;
        rest = after;
    }
    count
}

// ---------------------------------------------------------------------------
// Validação
// ---------------------------------------------------------------------------

fn require(ok: bool, place: &str, field: &str) -> Check {
    if ok {
        Ok(())
    } else {
        Err(format!("Campo \"{field}\" inválido em {place}."))
    }
}

fn check_finance_item(item: &Value, place: &str) -> Check {
    let Some(map) = item.as_object() else {
        return Err(format!("Item inválido em {place} (esperado objeto JSON)."));
    };
    require(valid_finance_amount(map.get("amount")), place, "amount")?;
    require(
        valid_status(map.get("status"), &FINANCE_STATUSES),
        place,
        "status",
    )?;
    for field in DATE_FIELDS {
        require(valid_date(map.get(field)), place, field)?;
    }
    for field in FINANCE_TEXT_FIELDS {
        require(
            valid_text(map.get(field), MAX_RECORD_TEXT_CHARS),
            place,
            field,
        )?;
    }
    require(
        valid_text(map.get("notes"), MAX_FINANCE_NOTES_CHARS),
        place,
        "notes",
    )
}

fn check_finance_owner(record: &Value, place: &str) -> Check {
    for field in MONEY_FIELDS {
        require(valid_number(record.get(field), f64::MAX), place, field)?;
    }
    require(
        valid_number(record.get("feePercentage"), 100.0),
        place,
        "feePercentage",
    )?;
    for list in NESTED_LISTS {
        let items = match record.get(list) {
            None | Some(Value::Null) => continue,
            Some(Value::String(text)) if text.trim().is_empty() => continue,
            Some(Value::Array(items)) => items,
            Some(_) => return Err(format!("\"{list}\" deve ser um Array em {place}.")),
        };
        if items.len() > MAX_FINANCE_SUBITEMS {
            return Err(format!(
                "\"{list}\" excede o limite de {MAX_FINANCE_SUBITEMS} itens em {place}."
            ));
        }
        for (index, item) in items.iter().enumerate() {
            check_finance_item(item, &format!("{place}.{list}[{index}]"))?;
        }
    }
    Ok(())
}

fn check_lead(lead: &Value, place: &str) -> Check {
    if !lead.is_object() {
        return Err(format!("Item inválido em {place} (esperado objeto JSON)."));
    }
    require(
        valid_status(lead.get("status"), &LEAD_STATUSES),
        place,
        "status",
    )?;
    require(
        valid_number(lead.get("estimatedFee"), f64::MAX),
        place,
        "estimatedFee",
    )?;
    require(valid_date(lead.get("registeredAt")), place, "registeredAt")?;
    for field in LEAD_TEXT_FIELDS {
        require(
            valid_text(lead.get(field), MAX_RECORD_TEXT_CHARS),
            place,
            field,
        )?;
    }
    require(
        valid_text(lead.get("notes"), MAX_LEAD_NOTES_CHARS),
        place,
        "notes",
    )
}

fn records<'a>(state: &'a Map<String, Value>, name: &str) -> &'a [Value] {
    state
        .get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Valida finanças, atendimentos e modelo de nomes do estado. A mensagem cita
/// coleção, posição e campo, nunca o valor.
pub(crate) fn check_records(state: &Map<String, Value>) -> Check {
    for (index, entry) in records(state, "financialEntries").iter().enumerate() {
        check_finance_item(entry, &format!("financialEntries[{index}]"))?;
    }
    for (index, expense) in records(state, "officeExpenses").iter().enumerate() {
        for field in DATE_FIELDS {
            require(
                valid_date(expense.get(field)),
                &format!("officeExpenses[{index}]"),
                field,
            )?;
        }
    }
    for name in ["processes", "contacts"] {
        for (index, record) in records(state, name).iter().enumerate() {
            check_finance_owner(record, &format!("{name}[{index}]"))?;
        }
    }
    for (index, lead) in records(state, "leads").iter().enumerate() {
        check_lead(lead, &format!("leads[{index}]"))?;
    }
    if let Some(template) = state
        .get("settings")
        .and_then(|settings| settings.get("documentNamingTemplate"))
    {
        require(
            valid_naming_template(template),
            "settings",
            "documentNamingTemplate",
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Compatibilidade com bases gravadas antes destas regras
// ---------------------------------------------------------------------------

/// Adequa registros antigos às regras atuais, ao abrir o cofre ou restaurar um
/// backup. Nunca usar sobre dados recebidos de clientes: ali vale a recusa.
///
/// - valor em formato brasileiro (`"R$ 1.500,00"`) e data `DD/MM/AAAA` são
///   convertidos sem perda;
/// - o que não tem conversão segura sai do campo e o original é preservado: em
///   `legacy<Campo>` no próprio item, ou em `feeNotes` quando o campo é do
///   processo/contato, pois `feeNotes` já é restrito a quem vê o financeiro;
/// - id numérico vira texto, e ids e vínculos perdem os espaços das pontas;
/// - anotação de processo em texto corrido vira o item da lista que o
///   formulário edita.
///
/// Lista aninhada acima de [`MAX_FINANCE_SUBITEMS`] não é alterada, porque
/// cortá-la mudaria totais; ela continua sendo recusada pela validação.
pub fn normalize_legacy_records(state: &mut Value) {
    clean_ids(state);
    let Some(state) = state.as_object_mut() else {
        return;
    };
    for name in ["financialEntries", "leads"] {
        if state.get(name).is_some_and(Value::is_null) {
            state.insert(name.to_string(), Value::Array(Vec::new()));
        }
    }
    for entry in list_mut(state, "financialEntries") {
        fix_finance_item(entry);
    }
    for expense in list_mut(state, "officeExpenses") {
        if let Some(map) = expense.as_object_mut() {
            // Aqui o campo é obrigatório: sem conversão segura, fica `null`.
            if map.contains_key("amount") && !fix_amount(map) {
                map.insert("amount".to_string(), Value::Null);
            }
            fix_dates(map, &DATE_FIELDS);
        }
    }
    for name in ["processes", "contacts"] {
        for record in list_mut(state, name) {
            if let Some(map) = record.as_object_mut() {
                fix_finance_owner(map);
            }
        }
    }
    for process in list_mut(state, "processes") {
        if let Some(map) = process.as_object_mut() {
            fix_process_notes(map);
        }
    }
    for lead in list_mut(state, "leads") {
        fix_lead(lead);
    }
    if let Some(settings) = state.get_mut("settings").and_then(Value::as_object_mut) {
        let invalid = settings
            .get("documentNamingTemplate")
            .is_some_and(|template| !valid_naming_template(template));
        if invalid {
            stash(settings, "documentNamingTemplate");
        }
    }
}

/// Identificador, na lista `notes` do processo, da anotação que o formulário
/// de cadastro edita. As outras anotações da lista não são tocadas por ele.
pub fn form_note_id(process_id: &str) -> String {
    format!("anotacoes-{}", process_id.trim())
}

fn fix_process_notes(map: &mut Map<String, Value>) {
    let text = match map.get("notes") {
        None | Some(Value::Array(_)) => return,
        Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.trim().to_string(),
        Some(_) => return stash(map, "notes"),
    };
    if text.is_empty() {
        map.remove("notes");
        return;
    }
    let id = form_note_id(map.get("id").and_then(Value::as_str).unwrap_or_default());
    map.insert("notes".into(), json!([{ "id": id, "text": text }]));
}

fn list_mut<'a>(map: &'a mut Map<String, Value>, name: &str) -> &'a mut [Value] {
    match map.get_mut(name) {
        Some(Value::Array(items)) => items.as_mut_slice(),
        _ => &mut [],
    }
}

/// Move o valor de `field` para `legacy<Field>`.
fn stash(map: &mut Map<String, Value>, field: &str) {
    if let Some(value) = map.remove(field) {
        let mut chars = field.chars();
        let first = chars.next().map(|c| c.to_ascii_uppercase());
        let mut key: String = "legacy".chars().chain(first).chain(chars).collect();
        while map.contains_key(&key) {
            key.push('_');
        }
        map.insert(key, value);
    }
}

fn parse_brazilian_money(value: Option<&Value>) -> Option<f64> {
    let text: String = value?
        .as_str()?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let text = text.strip_prefix("R$").unwrap_or(&text);
    let (whole, cents) = text.split_once(',').unwrap_or((text, ""));
    let mut groups = whole.split('.');
    let head = groups.next()?;
    let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    let mut plain = head.to_string();
    let mut grouped = false;
    for group in groups {
        if group.len() != 3 || !digits(group) {
            return None;
        }
        grouped = true;
        plain.push_str(group);
    }
    if head.is_empty() || !digits(head) || (grouped && head.len() > 3) || !digits(cents) {
        return None;
    }
    format!("{plain}.{cents}0").parse().ok()
}

fn parse_brazilian_date(value: Option<&Value>) -> Option<String> {
    let mut parts = value?.as_str()?.trim().split('/');
    let (day, month, year) = (parts.next()?, parts.next()?, parts.next()?);
    let iso = format!("{year}-{month:0>2}-{day:0>2}");
    (parts.next().is_none() && is_valid_date_only(&iso)).then_some(iso)
}

/// Corrige o número no lugar; devolve `false` se não houver conversão segura.
fn fix_number(map: &mut Map<String, Value>, field: &str, max: f64) -> bool {
    if valid_number(map.get(field), max) {
        return true;
    }
    match parse_brazilian_money(map.get(field)).filter(|n| (0.0..=max).contains(n)) {
        Some(number) => {
            map.insert(field.to_string(), Value::from(number));
            true
        }
        None => false,
    }
}

/// Valor de lançamento. Só converte texto brasileiro com até dois decimais; o
/// resto vai inteiro para `legacyAmount`, sem arredondar, para a pessoa corrigir.
/// Devolve `false` quando o valor saiu do campo.
fn fix_amount(map: &mut Map<String, Value>) -> bool {
    let amount = map.get("amount");
    if valid_finance_amount(amount) {
        return true;
    }
    // "1.500" tanto pode ser mil e quinhentos quanto um e meio: não adivinha.
    let ambiguous = amount
        .and_then(Value::as_str)
        .is_some_and(|text| text.trim().parse::<f64>().is_ok());
    let converted = parse_brazilian_money(amount)
        .map(Value::from)
        .filter(|value| !ambiguous && valid_finance_amount(Some(value)));
    match converted {
        Some(value) => {
            map.insert("amount".to_string(), value);
            true
        }
        None => {
            stash(map, "amount");
            false
        }
    }
}

fn fix_dates(map: &mut Map<String, Value>, fields: &[&str]) {
    for field in fields {
        if valid_date(map.get(*field)) {
            continue;
        }
        match parse_brazilian_date(map.get(*field)) {
            Some(iso) => {
                map.insert((*field).to_string(), Value::String(iso));
            }
            None => stash(map, field),
        }
    }
}

/// Texto longo é preservado inteiro em `legacy<Campo>` e abreviado no campo.
fn fix_text(map: &mut Map<String, Value>, field: &str, max: usize) {
    if valid_text(map.get(field), max) {
        return;
    }
    let short = match map.get(field) {
        Some(Value::String(text)) => Some(text.chars().take(max).collect::<String>()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    };
    stash(map, field);
    if let Some(short) = short {
        map.insert(field.to_string(), Value::String(short));
    }
}

fn fix_status(map: &mut Map<String, Value>, catalog: &[&str], fallback: Option<&str>) {
    if valid_status(map.get("status"), catalog) {
        return;
    }
    let known = map
        .get("status")
        .and_then(Value::as_str)
        .map(|status| status.trim().to_lowercase().replace(' ', "_"))
        .filter(|status| catalog.contains(&status.as_str()));
    if known.is_none() {
        stash(map, "status");
    }
    if let Some(status) = known.or_else(|| fallback.map(str::to_string)) {
        map.insert("status".to_string(), Value::String(status));
    }
}

fn wrap_non_object(value: &mut Value) {
    if !value.is_object() {
        let mut map = Map::new();
        map.insert("legacyValue".to_string(), value.take());
        *value = Value::Object(map);
    }
}

fn fix_finance_item(item: &mut Value) {
    wrap_non_object(item);
    let Some(map) = item.as_object_mut() else {
        return;
    };
    fix_amount(map);
    fix_status(map, &FINANCE_STATUSES, None);
    fix_dates(map, &DATE_FIELDS);
    for field in FINANCE_TEXT_FIELDS {
        fix_text(map, field, MAX_RECORD_TEXT_CHARS);
    }
    fix_text(map, "notes", MAX_FINANCE_NOTES_CHARS);
}

fn fix_finance_owner(map: &mut Map<String, Value>) {
    let limits = MONEY_FIELDS
        .iter()
        .map(|field| (*field, f64::MAX))
        .chain([("feePercentage", 100.0)]);
    for (field, max) in limits {
        if fix_number(map, field, max) {
            continue;
        }
        let Some(original) = map.remove(field) else {
            continue;
        };
        let note = format!("[Valor antigo inválido em {field}: {original}]");
        let notes = match map.get("feeNotes") {
            None | Some(Value::Null) => note,
            Some(Value::String(text)) if text.is_empty() => note,
            Some(Value::String(text)) => format!("{text}\n{note}"),
            Some(other) => format!("{other}\n{note}"),
        };
        map.insert("feeNotes".to_string(), Value::String(notes));
    }
    for list in NESTED_LISTS {
        match map.get_mut(list) {
            None | Some(Value::Null) => {}
            Some(Value::String(text)) if text.trim().is_empty() => {}
            Some(Value::Array(items)) => items.iter_mut().for_each(fix_finance_item),
            Some(other) => {
                wrap_non_object(other);
                fix_finance_item(other);
                *other = Value::Array(vec![other.take()]);
            }
        }
    }
}

fn fix_lead(lead: &mut Value) {
    wrap_non_object(lead);
    let Some(map) = lead.as_object_mut() else {
        return;
    };
    fix_status(map, &LEAD_STATUSES, Some("novo"));
    if !fix_number(map, "estimatedFee", f64::MAX) {
        stash(map, "estimatedFee");
    }
    fix_dates(map, &["registeredAt"]);
    for field in LEAD_TEXT_FIELDS {
        fix_text(map, field, MAX_RECORD_TEXT_CHARS);
    }
    fix_text(map, "notes", MAX_LEAD_NOTES_CHARS);
}
