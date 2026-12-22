//! Consultas do escritório sobre o estado oficial.
//!
//! Portado de `lib/office/office-insights.mjs` do Senda. Puro: sem disco,
//! rede nem relógio implícito. Nada aqui grava ou decide acesso; quem chama já
//! filtrou o estado pela sessão.
//!
//! Inclui auditoria de acesso paginada, equipes órfãs, carteira financeira por
//! responsável, contadores do painel, restauração dos campos financeiros sem
//! `finance.write` e atualização de termos de monitoramento por escopo.

use crate::entities::Processo;
use crate::state::AppState;
use regex::Regex;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::sync::LazyLock;

/// Campos financeiros do processo protegidos por `finance.write`.
pub const PROCESS_FINANCE_FIELDS: [&str; 11] = [
    "feeType",
    "feePercentage",
    "feeAmount",
    "feeMonthly",
    "feeStatus",
    "feeNotes",
    "requisitionType",
    "requisitionAmount",
    "requisitionBank",
    "requisitionStatus",
    "rpvAmount",
];

static ACCESS_ACTIONS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^(?:Membro|Equipe|Papel|Convite|Acesso|Permiss|Processo atribu|Atribui|Responsável|Desligamento|Titularidade)",
    )
    .ok()
});

static REGISTRATION_OAB: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)OAB\s*\/?\s*([A-Z]{2})\s*[-:]?\s*([\d.]+)").ok());

fn value_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn clean(value: &str) -> String {
    value.trim().to_string()
}

fn clean_value(value: &Value, key: &str) -> String {
    clean(value_str(value, key))
}

fn js_number(value: Option<&Value>) -> f64 {
    let parsed = match value {
        None | Some(Value::Null) => 0.0,
        Some(Value::Bool(true)) => 1.0,
        Some(Value::Bool(false)) => 0.0,
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => text.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if parsed.is_finite() {
        parsed
    } else {
        0.0
    }
}

fn serialize_money<S>(value: &f64, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: Serializer,
{
    if value.is_finite()
        && value.fract() == 0.0
        && *value >= i64::MIN as f64
        && *value <= i64::MAX as f64
    {
        serializer.serialize_i64(*value as i64)
    } else {
        serializer.serialize_f64(*value)
    }
}

/// Página de eventos de auditoria de acesso.
pub fn access_audit_page(state: &AppState, page: usize, page_size: usize) -> Value {
    let size = if page_size == 0 { 50 } else { page_size }.clamp(1, 200);
    let events: Vec<Value> = state
        .audit
        .iter()
        .filter(|entry| {
            let action = entry.get("action").and_then(Value::as_str).unwrap_or("");
            ACCESS_ACTIONS
                .as_ref()
                .as_ref()
                .is_some_and(|re| re.is_match(action))
        })
        .cloned()
        .collect();
    let total = events.len();
    let total_pages = total.div_ceil(size).max(1);
    let current = if page == 0 { 1 } else { page }.clamp(1, total_pages);
    let start = (current - 1) * size;
    let end = (start + size).min(total);
    let slice = if start < total {
        events[start..end].to_vec()
    } else {
        Vec::new()
    };
    serde_json::json!({
        "page": current,
        "pageSize": size,
        "total": total,
        "totalPages": total_pages,
        "events": slice
    })
}

/// Processos que ainda apontam para equipe apagada.
pub fn orphan_team_assignments(state: &AppState, teams: &[Value]) -> Vec<Value> {
    let known: std::collections::HashSet<String> = teams
        .iter()
        .map(|team| value_str(team, "id").to_string())
        .collect();
    let mut orphans = Vec::new();
    for process in &state.processes {
        let missing: Vec<String> = process
            .assigned_team_ids
            .iter()
            .filter(|id| !known.contains(id.as_str()))
            .cloned()
            .collect();
        if !missing.is_empty() {
            orphans.push(serde_json::json!({
                "processId": process.id,
                "teamIds": missing
            }));
        }
    }
    orphans
}

/// Linha da carteira financeira por responsável.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinancePortfolioRow {
    /// Responsável (primeiro nome da lista textual, ou "Sem responsável").
    pub responsible: String,
    /// Quantidade de processos com valor.
    pub processes: u64,
    /// Total de honorários.
    #[serde(serialize_with = "serialize_money")]
    pub fees: f64,
    /// Total de requisições.
    #[serde(serialize_with = "serialize_money")]
    pub requisitions: f64,
}

/// Totais da carteira financeira.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FinancePortfolioTotals {
    /// Quantidade de processos com valor.
    pub processes: u64,
    /// Total de honorários.
    #[serde(serialize_with = "serialize_money")]
    pub fees: f64,
    /// Total de requisições.
    #[serde(serialize_with = "serialize_money")]
    pub requisitions: f64,
}

/// Carteira consolidada por responsável.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FinancePortfolio {
    /// Linhas ordenadas por honorários (decrescente).
    pub rows: Vec<FinancePortfolioRow>,
    /// Totais consolidados.
    pub totals: FinancePortfolioTotals,
}

/// Valor monetário em centavos inteiros; negativo ou inválido conta como zero.
fn money_cents(value: Option<&Value>) -> i64 {
    let amount = js_number(value);
    if amount > 0.0 {
        (amount * 100.0).round() as i64
    } else {
        0
    }
}

fn cents_to_amount(cents: i64) -> f64 {
    cents as f64 / 100.0
}

fn process_fee_cents(process: &Processo) -> i64 {
    let fee_type = process
        .extra
        .get("feeType")
        .and_then(Value::as_str)
        .unwrap_or("");
    if fee_type == "mensal" {
        money_cents(process.extra.get("feeMonthly"))
    } else {
        money_cents(process.extra.get("feeAmount"))
    }
}

/// Carteira consolidada por responsável, para o sócio. Só soma o que está
/// cadastrado, em centavos inteiros para não acumular erro de ponto flutuante.
pub fn finance_portfolio(state: &AppState) -> FinancePortfolio {
    struct Group {
        responsible: String,
        processes: u64,
        fees: i64,
        requisitions: i64,
    }
    let mut groups: Vec<Group> = Vec::new();
    for process in &state.processes {
        let fees = process_fee_cents(process);
        let requisitions = money_cents(process.extra.get("requisitionAmount"));
        if fees == 0 && requisitions == 0 {
            continue;
        }
        let responsible = process
            .responsible
            .split(',')
            .next()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or("Sem responsável");
        match groups.iter_mut().find(|row| row.responsible == responsible) {
            Some(row) => {
                row.processes += 1;
                row.fees = row.fees.saturating_add(fees);
                row.requisitions = row.requisitions.saturating_add(requisitions);
            }
            None => groups.push(Group {
                responsible: responsible.to_string(),
                processes: 1,
                fees,
                requisitions,
            }),
        }
    }
    groups.sort_by_key(|row| std::cmp::Reverse(row.fees));
    let (mut processes, mut fees, mut requisitions) = (0u64, 0i64, 0i64);
    for row in &groups {
        processes += row.processes;
        fees = fees.saturating_add(row.fees);
        requisitions = requisitions.saturating_add(row.requisitions);
    }
    FinancePortfolio {
        rows: groups
            .into_iter()
            .map(|row| FinancePortfolioRow {
                responsible: row.responsible,
                processes: row.processes,
                fees: cents_to_amount(row.fees),
                requisitions: cents_to_amount(row.requisitions),
            })
            .collect(),
        totals: FinancePortfolioTotals {
            processes,
            fees: cents_to_amount(fees),
            requisitions: cents_to_amount(requisitions),
        },
    }
}

/// Contadores do painel calculados sobre o estado já projetado para a sessão.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OfficeStats {
    /// Quantidade de processos.
    pub processes: usize,
    /// Tarefas abertas.
    pub open_tasks: usize,
    /// Tarefas abertas atrasadas.
    pub overdue_tasks: usize,
    /// Publicações pendentes (`untreated`).
    pub untreated_publications: usize,
}

fn utc_date_of(now: &str) -> String {
    match crate::calendar::parse_iso_timestamp_ms(now) {
        Some(ms) => crate::calendar::serial_to_date(ms.div_euclid(86_400_000)),
        None => now.chars().take(10).collect(),
    }
}

fn task_absorbed(task: &crate::entities::Tarefa) -> bool {
    task.extra
        .get("absorbedInto")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.is_empty())
}

fn task_due_date(task: &crate::entities::Tarefa) -> String {
    let value = task
        .fatal_deadline
        .as_deref()
        .filter(|value| !value.is_empty())
        .or_else(|| task.deadline.as_deref().filter(|value| !value.is_empty()))
        .unwrap_or("");
    value.chars().take(10).collect()
}

/// Contadores do painel: processos, tarefas abertas/atrasadas e publicações
/// sem tratamento.
pub fn office_stats(state: &AppState, now: &str) -> OfficeStats {
    let today = utc_date_of(now);
    let open: Vec<&crate::entities::Tarefa> = state
        .tasks
        .iter()
        .filter(|task| task.active && !task_absorbed(task) && task.status != "concluida")
        .collect();
    let overdue = open
        .iter()
        .filter(|task| {
            let due = task_due_date(task);
            !due.is_empty() && due.as_str() < today.as_str()
        })
        .count();
    let untreated = state
        .intimations
        .iter()
        .filter(|item| {
            !item.is_alias() && item.treatment_status == crate::entities::TreatmentStatus::Untreated
        })
        .count();
    OfficeStats {
        processes: state.processes.len(),
        open_tasks: open.len(),
        overdue_tasks: overdue,
        untreated_publications: untreated,
    }
}

fn restore_extra_field(
    process: &mut Processo,
    previous: Option<&Processo>,
    field: &str,
    changed: &mut bool,
) {
    let before = previous.and_then(|prev| prev.extra.get(field).cloned());
    let current = process.extra.get(field).cloned();
    if before == current {
        return;
    }
    *changed = true;
    match before {
        None => {
            process.extra.remove(field);
        }
        Some(value) => {
            process.extra.insert(field.to_string(), value);
        }
    }
}

/// Resultado da restauração dos campos financeiros (espelho de
/// `{ processes, changed }` do Senda).
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessFinanceRestore {
    /// Lista restaurada, na mesma ordem de entrada.
    pub processes: Vec<Processo>,
    /// Verdadeiro quando algum campo foi alterado.
    pub changed: bool,
}

/// Sem `finance.write`, os campos financeiros do processo voltam à versão
/// oficial (`current_processes`). O restante do processo continua editável.
///
/// Quando `current_processes` tem ids repetidos, a **última** linha vence,
/// como no `new Map` do Senda.
pub fn restore_process_finance_fields(
    processes: &mut [Processo],
    current_processes: &[Processo],
) -> bool {
    let current_by_id: std::collections::HashMap<&str, &Processo> = current_processes
        .iter()
        .map(|process| (process.id.as_str(), process))
        .collect();
    let mut changed = false;
    for process in processes {
        let previous = current_by_id.get(process.id.as_str()).copied();
        for field in PROCESS_FINANCE_FIELDS {
            restore_extra_field(process, previous, field, &mut changed);
        }
    }
    changed
}

/// Variante que devolve o objeto `{ processes, changed }` do Senda sem perder
/// a lista original (clona a entrada).
pub fn restore_process_finance_fields_outcome(
    processes: &[Processo],
    current_processes: &[Processo],
) -> ProcessFinanceRestore {
    let mut restored = processes.to_vec();
    let changed = restore_process_finance_fields(&mut restored, current_processes);
    ProcessFinanceRestore {
        processes: restored,
        changed,
    }
}

fn private_owner_segment(owner_id: &str) -> String {
    let raw = clean(owner_id);
    if raw.is_empty() {
        return String::new();
    }
    let safe: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || *ch == '_' || *ch == '-')
        .take(24)
        .collect();
    let digest = Sha256::digest(raw.as_bytes());
    let mut hash = String::new();
    for byte in digest.iter().take(4) {
        hash.push_str(&format!("{byte:02x}"));
    }
    if !safe.is_empty() && safe == raw {
        safe
    } else {
        format!("{}-{hash}", if safe.is_empty() { "u" } else { &safe })
    }
}

fn is_uf(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 2 && bytes.iter().all(u8::is_ascii_uppercase)
}

fn term_owner(term: &Value) -> String {
    let private = term
        .get("privateOwnerUserId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let owner = term
        .get("ownerUserId")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !private.is_empty() {
        clean(private)
    } else {
        clean(owner)
    }
}

fn term_oab_key(term: &Value) -> String {
    if term
        .get("active")
        .and_then(Value::as_bool)
        .is_some_and(|active| !active)
    {
        return String::new();
    }
    if value_str(term, "type").to_lowercase() == "process" {
        return String::new();
    }
    let mut number: String = {
        let raw = {
            let oab = value_str(term, "oabNumber");
            if !oab.is_empty() {
                oab
            } else {
                value_str(term, "oab")
            }
        };
        raw.chars().filter(char::is_ascii_digit).collect()
    };
    let mut uf = clean(value_str(term, "oabUf")).to_uppercase();
    if number.is_empty() || !is_uf(&uf) {
        let registration = clean_value(term, "registration");
        if let Some(captures) = REGISTRATION_OAB
            .as_ref()
            .as_ref()
            .and_then(|re| re.captures(&registration))
        {
            if !is_uf(&uf) {
                uf = captures
                    .get(1)
                    .map(|m| m.as_str().to_uppercase())
                    .unwrap_or_default();
            }
            if number.is_empty() {
                number = captures
                    .get(2)
                    .map(|m| m.as_str().chars().filter(char::is_ascii_digit).collect())
                    .unwrap_or_default();
            }
        }
    }
    if number.len() < 3 || !is_uf(&uf) {
        return String::new();
    }
    format!("{uf}:{number}")
}

/// Erro tipado da atualização de termos de monitoramento por escopo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedTermsError {
    /// Código HTTP sugerido (400, 403 ou 409).
    pub status_code: u16,
    /// Código estável adicional (`OFFICE_OAB_CONFLICT` etc.).
    pub code: Option<&'static str>,
    /// Mensagem em português do Brasil.
    pub message: String,
}

impl ScopedTermsError {
    fn bad_request(message: &str) -> Self {
        ScopedTermsError {
            status_code: 400,
            code: None,
            message: message.to_string(),
        }
    }

    fn forbidden(message: &str) -> Self {
        ScopedTermsError {
            status_code: 403,
            code: None,
            message: message.to_string(),
        }
    }

    fn conflict(code: &'static str, message: &str) -> Self {
        ScopedTermsError {
            status_code: 409,
            code: Some(code),
            message: message.to_string(),
        }
    }
}

impl fmt::Display for ScopedTermsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ScopedTermsError {}

fn is_process_term(term: &Value) -> bool {
    value_str(term, "type").to_lowercase() == "process"
        || (clean_value(term, "oabNumber").is_empty()
            && !clean_value(term, "processNumber").is_empty())
}

fn is_legacy_non_oab_term(term: &Value) -> bool {
    !is_process_term(term) && clean_value(term, "oabNumber").is_empty()
}

/// Atualiza os termos de um escopo sem tocar nos demais. O dono do termo
/// privado vem da sessão (`owner_id`), nunca do corpo: ninguém cria
/// monitoramento em nome de outra pessoa.
pub fn merge_scoped_terms(
    current_terms: &[Value],
    incoming: &[Value],
    scope: &str,
    owner_id: &str,
    remove_term_ids: &[String],
) -> Result<Vec<Value>, ScopedTermsError> {
    let resolved_scope = if scope == "private" {
        "private"
    } else {
        "office"
    };
    let resolved_owner = if resolved_scope == "private" {
        clean(owner_id)
    } else {
        String::new()
    };
    if resolved_scope == "private" && resolved_owner.is_empty() {
        return Err(ScopedTermsError::forbidden(
            "Não foi possível identificar o titular do monitoramento privado.",
        ));
    }
    let in_scope = |term: &Value| -> bool {
        if resolved_scope == "private" {
            value_str(term, "scope") == "private" && term_owner(term) == resolved_owner
        } else {
            value_str(term, "scope") != "private"
        }
    };
    let mut existing_by_id: std::collections::HashMap<String, &Value> =
        std::collections::HashMap::new();
    for term in current_terms.iter().filter(|term| in_scope(term)) {
        let id = value_str(term, "id");
        if !id.is_empty() {
            existing_by_id.insert(id.to_string(), term);
        }
    }
    let other_scope_ids: std::collections::HashSet<String> = current_terms
        .iter()
        .filter(|term| !in_scope(term))
        .map(|term| value_str(term, "id").to_string())
        .filter(|id| !id.is_empty())
        .collect();

    let mut office_oab_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut other_private_oab_keys: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    if resolved_scope == "private" {
        for term in current_terms {
            let pair_key = term_oab_key(term);
            if pair_key.is_empty() {
                continue;
            }
            if value_str(term, "scope") != "private" {
                office_oab_keys.insert(pair_key);
            } else {
                let owner = term_owner(term);
                if !owner.is_empty() && owner != resolved_owner {
                    other_private_oab_keys.insert(pair_key);
                }
            }
        }
    }
    let owner_segment = if resolved_scope == "private" {
        private_owner_segment(&resolved_owner)
    } else {
        String::new()
    };
    let resolve_incoming_id = |raw_id: &str, default_id: String| -> String {
        if raw_id.is_empty() {
            return default_id;
        }
        if other_scope_ids.contains(raw_id) {
            return default_id;
        }
        if resolved_scope == "private" && !existing_by_id.contains_key(raw_id) {
            return default_id;
        }
        raw_id.to_string()
    };

    let mut next: Vec<Value> = Vec::new();
    let mut seen_next_ids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut included_process_terms = false;
    for raw in incoming {
        if is_process_term(raw) {
            let digits: String = clean_value(raw, "processNumber")
                .chars()
                .filter(char::is_ascii_digit)
                .collect();
            if digits.len() != 20 {
                return Err(ScopedTermsError::bad_request(
                    "Informe um número CNJ válido com 20 dígitos para o monitoramento.",
                ));
            }
            included_process_terms = true;
            let default_id = if resolved_scope == "private" {
                format!("term-process-private-{owner_segment}-{digits}")
            } else {
                format!("term-process-{resolved_scope}-{digits}")
            };
            let id = resolve_incoming_id(&clean_value(raw, "id"), default_id);
            if !seen_next_ids.insert(id.clone()) {
                continue;
            }
            let existing = existing_by_id
                .get(&id)
                .and_then(|term| term.as_object())
                .cloned()
                .unwrap_or_default();
            let mut map: Map<String, Value> = existing;
            if let Some(fields) = raw.as_object() {
                for (key, value) in fields {
                    map.insert(key.clone(), value.clone());
                }
            }
            let raw_process = clean_value(raw, "processNumber");
            let existing_process = map
                .get("processNumber")
                .and_then(Value::as_str)
                .map(clean)
                .unwrap_or_default();
            let process_number = if !raw_process.is_empty() {
                raw_process
            } else if !existing_process.is_empty() {
                existing_process
            } else {
                digits
            };
            map.insert("id".into(), Value::String(id));
            map.insert("type".into(), Value::String("process".into()));
            map.insert("processNumber".into(), Value::String(process_number));
            let active = raw.get("active").and_then(Value::as_bool).unwrap_or(true);
            map.insert("active".into(), Value::Bool(active));
            map.insert("scope".into(), Value::String(resolved_scope.to_string()));
            if resolved_scope == "private" {
                map.insert(
                    "privateOwnerUserId".into(),
                    Value::String(resolved_owner.clone()),
                );
                map.insert("ownerUserId".into(), Value::String(resolved_owner.clone()));
            } else {
                map.remove("privateOwnerUserId");
                map.remove("ownerUserId");
            }
            next.push(Value::Object(map));
            continue;
        }
        let number: String = clean_value(raw, "oabNumber")
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        let uf = clean_value(raw, "oabUf").to_uppercase();
        if number.len() < 3 || !is_uf(&uf) {
            return Err(ScopedTermsError::bad_request(
                "Informe o número e a seccional de cada OAB.",
            ));
        }
        let active = raw.get("active").and_then(Value::as_bool).unwrap_or(true);
        if resolved_scope == "private" && active {
            let pair_key = format!("{uf}:{number}");
            if office_oab_keys.contains(&pair_key) {
                return Err(ScopedTermsError::conflict(
                    "OFFICE_OAB_CONFLICT",
                    "Esta OAB já está monitorada pelo escritório e não pode ser cadastrada como privada.",
                ));
            }
            if other_private_oab_keys.contains(&pair_key) {
                return Err(ScopedTermsError::conflict(
                    "PRIVATE_OAB_CONFLICT",
                    "Esta OAB não está disponível para cadastro no monitoramento privado neste escritório.",
                ));
            }
        }
        let default_id = if resolved_scope == "private" {
            format!("term-private-{owner_segment}-{uf}-{number}")
        } else {
            format!("term-{resolved_scope}-{uf}-{number}")
        };
        let id = resolve_incoming_id(&clean_value(raw, "id"), default_id);
        if !seen_next_ids.insert(id.clone()) {
            continue;
        }
        let existing = existing_by_id
            .get(&id)
            .and_then(|term| term.as_object())
            .cloned()
            .unwrap_or_default();
        let mut map = existing;
        let raw_name = clean_value(raw, "name");
        let existing_name = map
            .get("name")
            .and_then(Value::as_str)
            .map(clean)
            .unwrap_or_default();
        let name = if !raw_name.is_empty() {
            raw_name
        } else if !existing_name.is_empty() {
            existing_name
        } else {
            format!("OAB/{uf} {number}")
        };
        map.insert("id".into(), Value::String(id));
        map.insert("name".into(), Value::String(name));
        map.insert("oabNumber".into(), Value::String(number.clone()));
        map.insert("oabUf".into(), Value::String(uf.clone()));
        map.insert(
            "registration".into(),
            Value::String(format!("OAB/{uf} {number}")),
        );
        map.insert("active".into(), Value::Bool(active));
        map.insert("scope".into(), Value::String(resolved_scope.to_string()));
        if resolved_scope == "private" {
            map.insert(
                "privateOwnerUserId".into(),
                Value::String(resolved_owner.clone()),
            );
            map.insert("ownerUserId".into(), Value::String(resolved_owner.clone()));
        } else {
            map.remove("privateOwnerUserId");
            map.remove("ownerUserId");
        }
        next.push(Value::Object(map));
    }

    let explicit_remove: std::collections::HashSet<String> = remove_term_ids
        .iter()
        .map(|id| clean(id))
        .filter(|id| !id.is_empty())
        .collect();
    let preserved: Vec<Value> = current_terms
        .iter()
        .filter(|term| {
            if !in_scope(term) {
                return true;
            }
            let term_id = value_str(term, "id");
            if seen_next_ids.contains(term_id) {
                return false;
            }
            if explicit_remove.contains(term_id) {
                return false;
            }
            if !included_process_terms && is_process_term(term) {
                return true;
            }
            if is_legacy_non_oab_term(term) {
                return true;
            }
            false
        })
        .cloned()
        .collect();
    let mut out = preserved;
    out.extend(next);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::{Processo, Publicacao, Tarefa, TreatmentStatus};
    use serde_json::json;

    #[test]
    fn auditoria_de_acesso_pagina_so_eventos_de_acesso() {
        let state = AppState {
            audit: vec![
                json!({"action": "Membro do escritório atualizado", "at": "1"}),
                json!({"action": "Tarefa concluída", "at": "2"}),
                json!({"action": "Equipe excluída", "at": "3"}),
                json!({"action": "Titularidade transferida", "at": "4"}),
            ],
            ..Default::default()
        };
        let first = access_audit_page(&state, 1, 2);
        assert_eq!(first["total"], 3);
        assert_eq!(first["totalPages"], 2);
        assert_eq!(
            first["events"].as_array().map(|events| events.len()),
            Some(2)
        );
        assert_eq!(access_audit_page(&state, 99, 2)["page"], 2);
        assert_eq!(access_audit_page(&AppState::default(), 1, 50)["total"], 0);
    }

    #[test]
    fn equipes_orfas_e_carteira_financeira() {
        let state = AppState {
            processes: vec![
                Processo {
                    id: "p1".into(),
                    assigned_team_ids: vec!["t1".into(), "t-apagada".into()],
                    ..Default::default()
                },
                Processo {
                    id: "p2".into(),
                    assigned_team_ids: vec!["t1".into()],
                    ..Default::default()
                },
                Processo {
                    id: "p3".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let orphans = orphan_team_assignments(&state, &[json!({"id": "t1"})]);
        assert_eq!(
            orphans,
            vec![json!({"processId": "p1", "teamIds": ["t-apagada"]})]
        );

        let mut p1 = Processo {
            responsible: "Advogada Teste, Outra Teste".into(),
            ..Default::default()
        };
        p1.extra.insert("feeType".into(), json!("fixo"));
        p1.extra.insert("feeAmount".into(), json!(1000));
        let mut p2 = Processo {
            responsible: "Advogada Teste".into(),
            ..Default::default()
        };
        p2.extra.insert("feeType".into(), json!("mensal"));
        p2.extra.insert("feeMonthly".into(), json!(200));
        p2.extra.insert("requisitionAmount".into(), json!(500));
        let mut p3 = Processo::default();
        p3.extra.insert("feeAmount".into(), json!("50"));
        let p4 = Processo {
            responsible: "Sem Valor Teste".into(),
            ..Default::default()
        };
        let portfolio = finance_portfolio(&AppState {
            processes: vec![p1, p2, p3, p4],
            ..Default::default()
        });
        assert_eq!(portfolio.rows[0].responsible, "Advogada Teste");
        assert_eq!(portfolio.rows[0].fees, 1200.0);
        assert_eq!(portfolio.rows[0].requisitions, 500.0);
        assert_eq!(portfolio.rows[1].responsible, "Sem responsável");
        assert_eq!(portfolio.totals.processes, 3);
        assert_eq!(portfolio.totals.fees, 1250.0);
        assert_eq!(portfolio.totals.requisitions, 500.0);
    }

    #[test]
    fn contadores_do_painel() {
        let state = AppState {
            processes: vec![Processo::default()],
            tasks: vec![
                Tarefa {
                    status: "triagem".into(),
                    deadline: Some("2026-01-01".into()),
                    active: true,
                    ..Default::default()
                },
                Tarefa {
                    status: "triagem".into(),
                    deadline: Some("2099-01-01".into()),
                    active: true,
                    ..Default::default()
                },
                Tarefa {
                    status: "concluida".into(),
                    deadline: Some("2026-01-01".into()),
                    active: true,
                    ..Default::default()
                },
                Tarefa {
                    status: "triagem".into(),
                    active: false,
                    ..Default::default()
                },
                {
                    let mut task = Tarefa {
                        status: "triagem".into(),
                        active: true,
                        ..Default::default()
                    };
                    task.extra.insert("absorbedInto".into(), json!("x"));
                    task
                },
            ],
            intimations: vec![
                Publicacao {
                    treatment_status: TreatmentStatus::Untreated,
                    ..Default::default()
                },
                Publicacao {
                    treatment_status: TreatmentStatus::Treated,
                    ..Default::default()
                },
                Publicacao {
                    merged_into: Some("a".into()),
                    ..Default::default()
                },
                Publicacao::default(),
            ],
            ..Default::default()
        };
        let stats = office_stats(&state, "2026-06-01T12:00:00Z");
        assert_eq!(stats.processes, 1);
        assert_eq!(stats.open_tasks, 2);
        assert_eq!(stats.overdue_tasks, 1);
        assert_eq!(stats.untreated_publications, 2);
    }

    #[test]
    fn restaura_campos_financeiros_sem_tocar_no_resto() {
        let mut processes = vec![
            {
                let mut p = Processo {
                    id: "p1".into(),
                    ..Default::default()
                };
                p.extra.insert("feeAmount".into(), json!(999));
                p.extra.insert("client".into(), json!("Mudou Teste"));
                p
            },
            {
                let mut p = Processo {
                    id: "p2".into(),
                    ..Default::default()
                };
                p.extra.insert("feeStatus".into(), json!("pago"));
                p
            },
        ];
        let current = vec![
            {
                let mut p = Processo {
                    id: "p1".into(),
                    ..Default::default()
                };
                p.extra.insert("feeAmount".into(), json!(100));
                p.extra.insert("client".into(), json!("Cliente Teste"));
                p
            },
            Processo {
                id: "p2".into(),
                ..Default::default()
            },
        ];
        assert!(restore_process_finance_fields(&mut processes, &current));
        assert_eq!(processes[0].extra.get("feeAmount"), Some(&json!(100)));
        assert_eq!(
            processes[0].extra.get("client"),
            Some(&json!("Mudou Teste"))
        );
        assert!(!processes[1].extra.contains_key("feeStatus"));
    }

    #[test]
    fn termos_por_escopo_respeitam_dono_e_conflitos() {
        let current = vec![
            json!({"id": "office-1", "scope": "office", "oabNumber": "111", "oabUf": "RS"}),
            json!({"id": "meu", "scope": "private", "privateOwnerUserId": "u1", "oabNumber": "222", "oabUf": "RS"}),
            json!({"id": "dele", "scope": "private", "privateOwnerUserId": "u2", "oabNumber": "333", "oabUf": "RS"}),
        ];
        let mine = merge_scoped_terms(
            &current,
            &[json!({"oabNumber": "444", "oabUf": "rs", "privateOwnerUserId": "u2"})],
            "private",
            "u1",
            &[],
        )
        .unwrap_or_default();
        assert!(mine.iter().any(|term| term["id"] == "dele"));
        assert!(mine.iter().any(|term| term["id"] == "office-1"));
        assert!(!mine.iter().any(|term| term["id"] == "meu"));
        let created = mine
            .iter()
            .find(|term| term["oabNumber"] == "444")
            .cloned()
            .unwrap_or(Value::Null);
        assert_eq!(created["privateOwnerUserId"], "u1");
        assert_eq!(created["registration"], "OAB/RS 444");
        let office = merge_scoped_terms(
            &current,
            &[json!({"id": "office-1", "oabNumber": "111", "oabUf": "RS", "active": false})],
            "office",
            "",
            &[],
        )
        .unwrap_or_default();
        assert_eq!(
            office
                .iter()
                .find(|term| term["id"] == "office-1")
                .map(|term| term["active"].clone()),
            Some(json!(false))
        );
        assert_eq!(
            office
                .iter()
                .filter(|term| term["scope"] == "private")
                .count(),
            2
        );
        let invalid = merge_scoped_terms(
            &current,
            &[json!({"oabNumber": "1", "oabUf": "RS"})],
            "office",
            "",
            &[],
        );
        assert!(invalid.is_err());
        let forbidden = merge_scoped_terms(&current, &[], "private", "", &[]);
        assert_eq!(
            forbidden.as_ref().err().map(|err| err.status_code),
            Some(403)
        );
    }

    #[test]
    fn conflito_de_oab_considera_oabuf_com_espacos_e_codigos() {
        let current = vec![json!({
            "id": "office-1", "scope": "office", "oabNumber": "111", "oabUf": " RS "
        })];
        let result = merge_scoped_terms(
            &current,
            &[json!({"oabNumber": "111", "oabUf": "RS"})],
            "private",
            "u1",
            &[],
        );
        let error = result.err();
        assert_eq!(error.as_ref().map(|err| err.status_code), Some(409));
        assert_eq!(
            error.as_ref().and_then(|err| err.code),
            Some("OFFICE_OAB_CONFLICT")
        );
        assert!(error
            .as_ref()
            .is_some_and(|err| err.message.contains("já está monitorada pelo escritório")));

        let other_private = vec![
            json!({"id": "outro", "scope": "private", "privateOwnerUserId": "u2", "oabNumber": "222", "oabUf": " RS "}),
        ];
        let result = merge_scoped_terms(
            &other_private,
            &[json!({"oabNumber": "222", "oabUf": "RS"})],
            "private",
            "u1",
            &[],
        );
        let error = result.err();
        assert_eq!(
            error.as_ref().and_then(|err| err.code),
            Some("PRIVATE_OAB_CONFLICT")
        );
    }

    #[test]
    fn restauracao_usa_ultimo_id_duplicado_e_expoe_resultado() {
        let mut processes = vec![{
            let mut p = Processo {
                id: "p1".into(),
                ..Default::default()
            };
            p.extra.insert("feeAmount".into(), json!(999));
            p
        }];
        let current = vec![
            {
                let mut p = Processo {
                    id: "p1".into(),
                    ..Default::default()
                };
                p.extra.insert("feeAmount".into(), json!(100));
                p
            },
            {
                let mut p = Processo {
                    id: "p1".into(),
                    ..Default::default()
                };
                p.extra.insert("feeAmount".into(), json!(200));
                p
            },
        ];
        assert!(restore_process_finance_fields(&mut processes, &current));
        assert_eq!(processes[0].extra.get("feeAmount"), Some(&json!(200)));

        let outcome = restore_process_finance_fields_outcome(
            &processes,
            &[{
                let mut p = Processo {
                    id: "p1".into(),
                    ..Default::default()
                };
                p.extra.insert("feeAmount".into(), json!(300));
                p
            }],
        );
        assert!(outcome.changed);
        assert_eq!(
            outcome.processes[0].extra.get("feeAmount"),
            Some(&json!(300))
        );
        let serialized = serde_json::to_value(FinancePortfolio {
            rows: vec![FinancePortfolioRow {
                responsible: "Advogada Teste".into(),
                processes: 1,
                fees: 1200.0,
                requisitions: 500.0,
            }],
            totals: FinancePortfolioTotals {
                processes: 1,
                fees: 1200.0,
                requisitions: 500.0,
            },
        })
        .unwrap_or(Value::Null);
        assert_eq!(serialized["rows"][0]["fees"], json!(1200));
        assert_eq!(serialized["totals"]["fees"], json!(1200));
    }
}
