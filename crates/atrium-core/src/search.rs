//! Busca full-text determinística sobre o estado oficial (derivada e
//! reconstruível), inspirada em `lib/search-index.mjs` do Senda.
//!
//! Características:
//! - normaliza caixa e acentos via [`crate::text::normalize_search_text`];
//! - quebra a consulta em tokens (mínimo de 2 caracteres) e exige que todos
//!   apareçam em algum campo indexado;
//! - ranking simples e determinístico: pesos por campo, bônus de título,
//!   desempate por tipo de entidade e título;
//! - aplica permissão/escopo do usuário nas mesmas funções de
//!   [`crate::privacy`], excluindo aliases de fusão, registros suprimidos,
//!   tarefas absorvidas e escopo privado alheio;
//! - descarta valores com aparência de credencial/segredo (`token=...`,
//!   `senha:...`, chaves privadas etc.) e mascara registros em segredo de
//!   justiça antes de indexar;
//! - nunca persiste nada nem altera o estado.

use crate::cnj::clean_cnj;
use crate::privacy::{
    blocked_by_hidden_process, can_access_agenda, can_access_calculation, can_access_contact,
    can_access_financial_entry, can_access_process, can_access_publication, can_access_task,
    can_manage_finance, extra_is_secret, is_private_scope, mask_process_secret, mask_secret_value,
    owner_matches, private_owner_matches, process_for_record, process_is_secret,
    publication_is_secret, SEGREDO_PLACEHOLDER,
};
use crate::roles::{
    TeamRef, UserAccess, PERM_AUDIT_READ, PERM_CLIENTS_READ_ALL, PERM_CRM_READ_ALL,
    PERM_DOCUMENTS_READ_ALL, PERM_OFFICE_MANAGE,
};
use crate::state::AppState;
use crate::text::{normalize_search_text, strip_accents_lowercase};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão do formato lógico do índice derivado (espelha o Senda).
pub const SEARCH_INDEX_VERSION: u32 = 6;
/// Limite padrão de resultados.
pub const SEARCH_RESULT_LIMIT: usize = 24;
/// Teto máximo de resultados de uma consulta.
pub const SEARCH_MAX_LIMIT: usize = 30;

/// Tipos de entidade indexados pela busca global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchEntityType {
    /// Processo judicial.
    Process,
    /// Contato/CRM.
    Contact,
    /// Atendimento/oportunidade (lead).
    Lead,
    /// Publicação/intimação.
    Publication,
    /// Tarefa.
    Task,
    /// Documento.
    Document,
    /// Compromisso de agenda.
    Appointment,
    /// Nota interna de publicação.
    Note,
    /// Andamento processual.
    Movement,
    /// Lançamento financeiro.
    Financial,
    /// Prompt personalizado.
    Prompt,
    /// Registro de auditoria.
    Audit,
}

impl SearchEntityType {
    /// Nome JSON do tipo.
    pub fn as_str(&self) -> &'static str {
        match self {
            SearchEntityType::Process => "process",
            SearchEntityType::Contact => "contact",
            SearchEntityType::Lead => "lead",
            SearchEntityType::Publication => "publication",
            SearchEntityType::Task => "task",
            SearchEntityType::Document => "document",
            SearchEntityType::Appointment => "appointment",
            SearchEntityType::Note => "note",
            SearchEntityType::Movement => "movement",
            SearchEntityType::Financial => "financial",
            SearchEntityType::Prompt => "prompt",
            SearchEntityType::Audit => "audit",
        }
    }

    /// Converte o nome JSON; `None` para tipo desconhecido.
    pub fn from_senda_str(value: &str) -> Option<Self> {
        match value {
            "process" => Some(SearchEntityType::Process),
            "contact" => Some(SearchEntityType::Contact),
            "lead" => Some(SearchEntityType::Lead),
            "publication" => Some(SearchEntityType::Publication),
            "task" => Some(SearchEntityType::Task),
            "document" => Some(SearchEntityType::Document),
            "appointment" => Some(SearchEntityType::Appointment),
            "note" => Some(SearchEntityType::Note),
            "movement" => Some(SearchEntityType::Movement),
            "financial" => Some(SearchEntityType::Financial),
            "prompt" => Some(SearchEntityType::Prompt),
            "audit" => Some(SearchEntityType::Audit),
            _ => None,
        }
    }

    /// Ordem de desempate (espelha `ENTITY_ORDER` do Senda).
    pub fn order(&self) -> usize {
        match self {
            SearchEntityType::Process => 0,
            SearchEntityType::Contact => 1,
            SearchEntityType::Lead => 2,
            SearchEntityType::Publication => 3,
            SearchEntityType::Task => 4,
            SearchEntityType::Document => 5,
            SearchEntityType::Appointment => 6,
            SearchEntityType::Note => 7,
            SearchEntityType::Movement => 8,
            SearchEntityType::Financial => 9,
            SearchEntityType::Prompt => 10,
            SearchEntityType::Audit => 11,
        }
    }
}

impl std::fmt::Display for SearchEntityType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for SearchEntityType {
    type Err = ();

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        Self::from_senda_str(value).ok_or(())
    }
}

/// Campo indexado de uma entrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchField {
    /// Nome técnico do campo.
    pub name: String,
    /// Rótulo em português exibido no resultado.
    pub label: String,
    /// Texto original (já filtrado de segredos).
    pub value: String,
    /// Texto normalizado (sem acento/caixa).
    pub normalized: String,
    /// Peso no ranking.
    pub weight: i64,
}

/// Entrada derivada do índice em memória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchEntry {
    /// Chave única (`tipo:chave`).
    pub key: String,
    /// Tipo da entidade.
    pub entity_type: SearchEntityType,
    /// Alvo de navegação.
    pub target: String,
    /// Identificador do registro.
    pub id: String,
    /// Título exibido.
    pub title: String,
    /// Contexto resumido.
    pub context: String,
    /// Campos indexados.
    pub fields: Vec<SearchField>,
    /// Todos os campos normalizados concatenados.
    pub searchable: String,
}

/// Resultado de busca pronto para exibição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SearchResult {
    /// Tipo da entidade.
    pub entity_type: SearchEntityType,
    /// Alvo de navegação.
    pub target: String,
    /// Identificador do registro.
    pub id: String,
    /// Título exibido.
    pub title: String,
    /// Contexto resumido.
    pub context: String,
    /// Trecho com a ocorrência.
    pub snippet: String,
    /// Rótulo do campo encontrado.
    pub matched_field: String,
    /// Relevância determinística.
    pub relevance: i64,
}

/// Filtro de escopo da busca.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchScopeFilter {
    /// Todos os escopos visíveis ao usuário (padrão).
    #[default]
    All,
    /// Somente acervo do escritório.
    Office,
    /// Somente escopo privado (do próprio usuário, quando autenticado).
    Private,
}

/// Opções da busca (filtros de tipo, escopo, permissão e limite).
#[derive(Debug, Clone)]
pub struct SearchOptions<'a> {
    /// Restringe a tipos específicos; `None` busca todos.
    pub entity_types: Option<&'a [SearchEntityType]>,
    /// Usuário já autenticado/autorizado pela camada de segurança.
    /// `None` significa uso administrativo/fixture: ignora ACL do escritório,
    /// mas continua excluindo escopo privado, suprimidos, aliases e
    /// credenciais.
    pub user: Option<&'a UserAccess>,
    /// Equipes do escritório.
    pub teams: &'a [TeamRef],
    /// Instante atual em milissegundos (para concessões de acesso).
    pub now_ms: i64,
    /// Limite de resultados; `None`/`0` usa [`SEARCH_RESULT_LIMIT`], teto
    /// [`SEARCH_MAX_LIMIT`].
    pub limit: Option<usize>,
    /// Escopo permitido.
    pub scope: SearchScopeFilter,
}

impl<'a> Default for SearchOptions<'a> {
    fn default() -> Self {
        SearchOptions {
            entity_types: None,
            user: None,
            teams: &[],
            now_ms: 0,
            limit: None,
            scope: SearchScopeFilter::All,
        }
    }
}

fn visible_text(value: &str, max_len: usize) -> String {
    let cleaned: String = value.chars().filter(|c| *c != '\0').collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || contains_secret_material(trimmed) {
        return String::new();
    }
    trimmed.chars().take(max_len).collect()
}

fn contains_secret_assignment(lower: &str) -> bool {
    const KEYWORDS: [&str; 11] = [
        "api_key",
        "api-key",
        "apikey",
        "api key",
        "password",
        "senha",
        "secret",
        "token",
        "passphrase",
        "csrf",
        "totp",
    ];
    if !KEYWORDS.iter().any(|keyword| lower.contains(keyword)) && !lower.contains("credential") {
        return false;
    }
    for keyword in KEYWORDS.iter().chain(["credential"].iter()) {
        let mut offset = 0usize;
        while let Some(relative) = lower[offset..].find(keyword) {
            let pos = offset + relative + keyword.len();
            if lower[pos..].trim_start().starts_with(':')
                || lower[pos..].trim_start().starts_with('=')
            {
                let after = lower[pos..]
                    .trim_start()
                    .trim_start_matches([':', '='])
                    .trim_start();
                if !after.is_empty() && !after.starts_with(char::is_whitespace) {
                    return true;
                }
            }
            offset = offset + relative + keyword.len();
            if offset >= lower.len() {
                break;
            }
        }
    }
    false
}

fn contains_secret_value(text: &str, lower: &str) -> bool {
    if lower.contains("otpauth://") {
        return true;
    }
    if text.contains("-----BEGIN ") && text.contains("PRIVATE KEY-----") {
        return true;
    }
    let is_token_char = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    for (marker, min_len) in [("aiza", 20usize), ("sk-", 20usize)] {
        let mut offset = 0usize;
        while let Some(relative) = lower[offset..].find(marker) {
            let start = offset + relative + marker.len();
            let count = lower[start..]
                .chars()
                .take_while(|c| is_token_char(*c))
                .count();
            if count >= min_len {
                return true;
            }
            offset = start;
            if offset >= lower.len() {
                break;
            }
        }
    }
    false
}

/// Descarta texto que contenha atribuição/valor de credencial.
pub fn contains_secret_material(value: &str) -> bool {
    let lower = strip_accents_lowercase(value);
    contains_secret_assignment(&lower) || contains_secret_value(value, &lower)
}

fn make_field(name: &str, label: &str, value: &str, weight: i64) -> Option<SearchField> {
    let text = visible_text(value, 1_000_000);
    if text.is_empty() {
        return None;
    }
    let normalized = normalize_search_text(&text);
    if normalized.is_empty() {
        return None;
    }
    Some(SearchField {
        name: name.to_string(),
        label: label.to_string(),
        value: text,
        normalized,
        weight,
    })
}

fn join_nonempty(parts: &[String], separator: &str) -> String {
    parts
        .iter()
        .map(|part| part.trim())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(separator)
}

struct RawField {
    name: &'static str,
    label: &'static str,
    value: String,
    weight: i64,
}

impl RawField {
    fn new(name: &'static str, label: &'static str, value: String, weight: i64) -> Self {
        RawField {
            name,
            label,
            value,
            weight,
        }
    }
}

fn make_entry(
    entity_type: SearchEntityType,
    target: &str,
    id: &str,
    key_id: &str,
    title: &str,
    context: &str,
    raw_fields: Vec<RawField>,
) -> Option<SearchEntry> {
    let safe_id = visible_text(id, 300);
    let safe_key_id = visible_text(key_id, 500);
    let safe_title = visible_text(title, 500);
    if safe_id.is_empty() || safe_key_id.is_empty() || safe_title.is_empty() {
        return None;
    }
    let safe_context = visible_text(context, 800);
    let mut fields: Vec<SearchField> = Vec::new();
    if let Some(field) = make_field("title", "Título", &safe_title, 10) {
        fields.push(field);
    }
    if let Some(field) = make_field("context", "Contexto", &safe_context, 4) {
        fields.push(field);
    }
    for raw in raw_fields {
        if let Some(field) = make_field(raw.name, raw.label, &raw.value, raw.weight) {
            fields.push(field);
        }
    }
    if fields.is_empty() {
        return None;
    }
    let searchable = fields
        .iter()
        .map(|field| field.normalized.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Some(SearchEntry {
        key: format!("{}:{}", entity_type.as_str(), safe_key_id),
        entity_type,
        target: target.to_string(),
        id: safe_id,
        title: safe_title,
        context: safe_context,
        fields,
        searchable,
    })
}

fn value_scalar_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => {
            let trimmed = s.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn obj_str<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn obj_text(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(value_scalar_text)
        .unwrap_or_default()
}

fn obj_text_any(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| {
            value
                .get(*key)
                .and_then(value_scalar_text)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default()
}

fn extra_text(extra: &Map<String, Value>, key: &str) -> String {
    extra
        .get(key)
        .and_then(value_scalar_text)
        .unwrap_or_default()
}

fn extra_join(extra: &Map<String, Value>, keys: &[&str]) -> String {
    let parts: Vec<String> = keys
        .iter()
        .map(|key| extra_text(extra, key))
        .filter(|s| !s.is_empty())
        .collect();
    join_nonempty(&parts, " · ")
}

fn value_join(value: &Value, keys: &[&str]) -> String {
    let parts: Vec<String> = keys
        .iter()
        .map(|key| obj_text(value, key))
        .filter(|s| !s.is_empty())
        .collect();
    join_nonempty(&parts, " · ")
}

fn array_strings(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items
            .iter()
            .filter_map(value_scalar_text)
            .collect::<Vec<_>>(),
        _ => Vec::new(),
    }
}

fn nivel_sigilo_is_positive(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Number(n)) => n.as_f64().is_some_and(|v| v > 0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().is_ok_and(|v| v > 0.0),
        _ => false,
    }
}

fn value_is_secret(value: &Value) -> bool {
    for key in [
        "restricted",
        "secrecy",
        "segredoJustica",
        "secretJustice",
        "secret",
        "segredo",
        "isSecret",
    ] {
        if value.get(key).and_then(Value::as_bool) == Some(true) {
            return true;
        }
    }
    if nivel_sigilo_is_positive(value.get("nivelSigilo")) {
        return true;
    }
    if let Some(meta) = value.get("domicilioMeta") {
        if meta.get("segredoJustica").and_then(Value::as_bool) == Some(true) {
            return true;
        }
        if nivel_sigilo_is_positive(meta.get("nivelSigilo")) {
            return true;
        }
    }
    false
}

fn date_part(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 10 {
        let head = trimmed.get(0..10).unwrap_or("");
        if crate::calendar::is_valid_date_only(head) {
            return head.to_string();
        }
    }
    String::new()
}

fn value_is_suppressed(item: &Value) -> bool {
    item.get("captureSuppressed")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || item
            .get("suppressed")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || item
            .get("deletedAt")
            .is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| !s.trim().is_empty()))
}

fn workspace_allows_value(options: &SearchOptions<'_>, item: &Value) -> bool {
    let Some(user) = options.user else {
        return true;
    };
    let Some(user_ws) = user
        .workspace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return true;
    };
    match obj_str(item, "workspaceId")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(item_ws) => item_ws.eq_ignore_ascii_case(user_ws),
        None => true,
    }
}

fn private_value_allows_user(options: &SearchOptions<'_>, item: &Value) -> bool {
    let scope = obj_str(item, "scope");
    let private_owner = obj_str(item, "privateOwnerUserId");
    let owner = obj_str(item, "ownerUserId");
    let created_by = obj_str(item, "createdByUserId");
    if !scope_allows(options, scope, private_owner, owner) {
        return false;
    }
    if is_private_scope(scope, private_owner, owner) {
        match options.user {
            Some(user) => private_owner_matches(scope, private_owner, owner, created_by, user),
            None => false,
        }
    } else {
        true
    }
}

/// Contatos vinculados por `contactId` e por `clientContactId`. Os dois são
/// conferidos: um vínculo visível não libera o outro.
fn linked_contacts<'a>(
    item: &'a Value,
    state: &'a AppState,
) -> impl Iterator<Item = &'a crate::entities::Contato> {
    ["contactId", "clientContactId"]
        .into_iter()
        .filter_map(move |key| obj_str(item, key))
        .flat_map(move |id| state.contacts.iter().filter(move |c| c.id.trim() == id))
}

fn audit_links_allowed(
    options: &SearchOptions<'_>,
    item: &Value,
    state: &AppState,
    teams: &[TeamRef],
    now_ms: i64,
) -> bool {
    let Some(user) = options.user else {
        return true;
    };
    let proc_id = obj_str(item, "processId");
    let proc_num = obj_str(item, "processNumber")
        .or_else(|| obj_str(item, "process"))
        .unwrap_or("");
    if proc_id.is_some() || !proc_num.trim().is_empty() {
        if let Some(process) = process_for_record(&state.processes, proc_id, proc_num) {
            if !can_access_process(user, process, teams, now_ms) {
                return false;
            }
        }
    }
    for contact in linked_contacts(item, state) {
        if !can_access_contact(user, contact, &state.processes, teams, now_ms) {
            return false;
        }
    }
    if let Some(pub_id) = obj_str(item, "publicationId")
        .or_else(|| obj_str(item, "intimationId"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(pub_item) = state.intimations.iter().find(|p| p.id == pub_id) {
            if !can_access_publication(user, pub_item, &state.processes, teams, now_ms) {
                return false;
            }
        }
    }
    if let Some(task_id) = obj_str(item, "taskId")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(task) = state.tasks.iter().find(|t| t.id == task_id) {
            if !can_access_task(user, task, &state.processes, teams, now_ms) {
                return false;
            }
        }
    }
    if let Some(agenda_id) = obj_str(item, "agendaId")
        .or_else(|| obj_str(item, "eventId"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(ev) = state.agenda.iter().find(|a| a.id == agenda_id) {
            if !can_access_agenda(user, ev, &state.processes, teams, now_ms) {
                return false;
            }
        }
    }
    if let Some(calc_id) = obj_str(item, "calculationId")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(calc) = state.calculations.iter().find(|c| c.id == calc_id) {
            if !can_access_calculation(user, calc, &state.processes, teams, now_ms) {
                return false;
            }
        }
    }
    if let Some(entity_id) = obj_str(item, "entityId")
        .or_else(|| obj_str(item, "targetId"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let entity_type = obj_str(item, "entityType")
            .or_else(|| obj_str(item, "targetType"))
            .map(|s| s.trim().to_ascii_lowercase());
        if matches!(entity_type.as_deref(), None | Some("process" | "processes")) {
            if let Some(p) = state.processes.iter().find(|p| p.id == entity_id) {
                if !can_access_process(user, p, teams, now_ms) {
                    return false;
                }
            }
        }
        if matches!(entity_type.as_deref(), None | Some("contact" | "contacts")) {
            if let Some(c) = state.contacts.iter().find(|c| c.id == entity_id) {
                if !can_access_contact(user, c, &state.processes, teams, now_ms) {
                    return false;
                }
            }
        }
        if matches!(
            entity_type.as_deref(),
            None | Some("publication" | "publications" | "intimation" | "intimations")
        ) {
            if let Some(p) = state.intimations.iter().find(|p| p.id == entity_id) {
                if !can_access_publication(user, p, &state.processes, teams, now_ms) {
                    return false;
                }
            }
        }
        if matches!(entity_type.as_deref(), None | Some("task" | "tasks")) {
            if let Some(t) = state.tasks.iter().find(|t| t.id == entity_id) {
                if !can_access_task(user, t, &state.processes, teams, now_ms) {
                    return false;
                }
            }
        }
        if matches!(
            entity_type.as_deref(),
            None | Some("agenda" | "event" | "events")
        ) {
            if let Some(a) = state.agenda.iter().find(|a| a.id == entity_id) {
                if !can_access_agenda(user, a, &state.processes, teams, now_ms) {
                    return false;
                }
            }
        }
        if matches!(
            entity_type.as_deref(),
            None | Some("calculation" | "calculations")
        ) {
            if let Some(c) = state.calculations.iter().find(|c| c.id == entity_id) {
                if !can_access_calculation(user, c, &state.processes, teams, now_ms) {
                    return false;
                }
            }
        }
    }
    true
}

fn scope_allows(
    options: &SearchOptions<'_>,
    scope: Option<&str>,
    private_owner: Option<&str>,
    owner: Option<&str>,
) -> bool {
    let private = is_private_scope(scope, private_owner, owner);
    if private && options.user.is_none() {
        return false;
    }
    match options.scope {
        SearchScopeFilter::All => true,
        SearchScopeFilter::Office => !private,
        SearchScopeFilter::Private => private,
    }
}

fn process_context(process: Option<&crate::entities::Processo>) -> String {
    let Some(process) = process else {
        return String::new();
    };
    let masked;
    let effective = if process_is_secret(process) {
        match mask_process_secret(process) {
            Ok(value) => {
                masked = value;
                &masked
            }
            Err(_) => process,
        }
    } else {
        process
    };
    let parts: Vec<String> = [
        effective.number.clone(),
        effective.client.clone(),
        effective.court.clone(),
    ]
    .into_iter()
    .filter(|s| !s.trim().is_empty())
    .collect();
    join_nonempty(&parts, " · ")
}

fn parties_context(extra: &Map<String, Value>) -> String {
    let Some(parties) = extra.get("judicialParties").and_then(Value::as_array) else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    for party in parties {
        let mut bits: Vec<String> = vec![obj_text(party, "name"), obj_text(party, "role")];
        if let Some(lawyers) = party.get("lawyers").and_then(Value::as_array) {
            for lawyer in lawyers {
                bits.push(
                    [
                        obj_text(lawyer, "name"),
                        obj_text(lawyer, "oabUf"),
                        obj_text(lawyer, "oabNumber"),
                    ]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
                );
            }
        }
        let joined = join_nonempty(&bits, " · ");
        if !joined.is_empty() {
            parts.push(joined);
        }
    }
    join_nonempty(&parts, " · ")
}

fn movements_context(extra: &Map<String, Value>) -> String {
    let Some(movements) = extra.get("movements").and_then(Value::as_array) else {
        return String::new();
    };
    let mut parts: Vec<String> = Vec::new();
    for movement in movements {
        let description = obj_text_any(movement, &["description", "text", "name"]);
        let date = obj_text_any(movement, &["date", "occurredAt", "at"]);
        let joined = join_nonempty(&[description, date], " · ");
        if !joined.is_empty() {
            parts.push(joined);
        }
    }
    join_nonempty(&parts, " · ")
}

fn allow_type(options: &SearchOptions<'_>, entity_type: SearchEntityType) -> bool {
    options
        .entity_types
        .map(|types| types.contains(&entity_type))
        .unwrap_or(true)
}

fn can_access_document_value(
    options: &SearchOptions<'_>,
    document: &Value,
    state: &AppState,
) -> bool {
    if document.get("captureSuppressed").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let private = is_private_scope(
        obj_str(document, "scope"),
        obj_str(document, "privateOwnerUserId"),
        obj_str(document, "ownerUserId"),
    );
    let Some(user) = options.user else {
        if private {
            return false;
        }
        // Sem usuário, ainda bloqueia vínculo explícito com processo/contato
        // privado ou suprimido.
        let owner_type = obj_str(document, "ownerType");
        let owner_id = obj_str(document, "ownerId");
        if owner_type == Some("process") {
            if let Some(id) = owner_id {
                let Some(process) = process_for_record(&state.processes, Some(id), "") else {
                    return false;
                };
                if process.capture_suppressed
                    || is_private_scope(
                        process.scope.as_deref(),
                        process.private_owner_user_id.as_deref(),
                        process.owner_user_id.as_deref(),
                    )
                {
                    return false;
                }
            }
        }
        if owner_type == Some("contact") {
            if let Some(id) = owner_id {
                let Some(contact) = state.contacts.iter().find(|c| c.id.trim() == id) else {
                    return false;
                };
                if contact.capture_suppressed
                    || is_private_scope(
                        contact.scope.as_deref(),
                        contact.private_owner_user_id.as_deref(),
                        contact.owner_user_id.as_deref(),
                    )
                {
                    return false;
                }
            }
        }
        return true;
    };
    let owned_private = is_private_scope(
        obj_str(document, "scope"),
        obj_str(document, "privateOwnerUserId"),
        obj_str(document, "ownerUserId"),
    ) && (owner_matches(obj_str(document, "privateOwnerUserId"), user)
        || owner_matches(obj_str(document, "ownerUserId"), user));
    if private && !owned_private {
        return false;
    }
    let owner_type = obj_str(document, "ownerType");
    let owner_id = obj_str(document, "ownerId");
    let explicit_process = if owner_type == Some("process") && owner_id.is_some() {
        let id = owner_id.unwrap_or("");
        let found = process_for_record(&state.processes, Some(id), "");
        if found.is_none() {
            return false;
        }
        found
    } else {
        None
    };
    let explicit_contact = if owner_type == Some("contact") && owner_id.is_some() {
        let id = owner_id.unwrap_or("");
        let found = state.contacts.iter().find(|c| c.id.trim() == id);
        if found.is_none() {
            return false;
        }
        found
    } else {
        None
    };
    let process_number = obj_str(document, "process")
        .or_else(|| obj_str(document, "processNumber"))
        .unwrap_or("");
    let linked_process = process_for_record(
        &state.processes,
        obj_str(document, "processId"),
        process_number,
    );
    for process in [explicit_process, linked_process].into_iter().flatten() {
        if blocked_by_hidden_process(user, Some(process)) {
            return false;
        }
    }
    if let Some(contact) = explicit_contact {
        if contact.capture_suppressed {
            return false;
        }
        if is_private_scope(
            contact.scope.as_deref(),
            contact.private_owner_user_id.as_deref(),
            contact.owner_user_id.as_deref(),
        ) && !(owner_matches(contact.private_owner_user_id.as_deref(), user)
            || owner_matches(contact.owner_user_id.as_deref(), user))
        {
            return false;
        }
    }
    if owned_private {
        return true;
    }
    if user.has_permission(PERM_DOCUMENTS_READ_ALL) || user.has_permission(PERM_OFFICE_MANAGE) {
        return true;
    }
    if let Some(contact) = explicit_contact {
        if can_access_contact(
            user,
            contact,
            &state.processes,
            options.teams,
            options.now_ms,
        ) {
            return true;
        }
    }
    if let Some(process) = explicit_process {
        if can_access_process(user, process, options.teams, options.now_ms) {
            return true;
        }
    }
    linked_process
        .map(|process| can_access_process(user, process, options.teams, options.now_ms))
        .unwrap_or(false)
}

fn can_access_lead_value(options: &SearchOptions<'_>, lead: &Value, state: &AppState) -> bool {
    if lead.get("captureSuppressed").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let private = is_private_scope(
        obj_str(lead, "scope"),
        obj_str(lead, "privateOwnerUserId"),
        obj_str(lead, "ownerUserId"),
    );
    let Some(user) = options.user else {
        if private {
            return false;
        }
        let process_number = obj_str(lead, "process")
            .or_else(|| obj_str(lead, "processNumber"))
            .unwrap_or("");
        let process =
            process_for_record(&state.processes, obj_str(lead, "processId"), process_number);
        for contact in linked_contacts(lead, state) {
            if contact.capture_suppressed
                || is_private_scope(
                    contact.scope.as_deref(),
                    contact.private_owner_user_id.as_deref(),
                    contact.owner_user_id.as_deref(),
                )
            {
                return false;
            }
        }
        return process
            .map(|p| {
                !p.capture_suppressed
                    && !is_private_scope(
                        p.scope.as_deref(),
                        p.private_owner_user_id.as_deref(),
                        p.owner_user_id.as_deref(),
                    )
            })
            .unwrap_or(true);
    };
    let owned_private = private
        && (owner_matches(obj_str(lead, "privateOwnerUserId"), user)
            || owner_matches(obj_str(lead, "ownerUserId"), user));
    if private && !owned_private {
        return false;
    }
    let process_number = obj_str(lead, "process")
        .or_else(|| obj_str(lead, "processNumber"))
        .unwrap_or("");
    let process = process_for_record(&state.processes, obj_str(lead, "processId"), process_number);
    if blocked_by_hidden_process(user, process) {
        return false;
    }
    for contact in linked_contacts(lead, state) {
        if contact.capture_suppressed {
            return false;
        }
        if is_private_scope(
            contact.scope.as_deref(),
            contact.private_owner_user_id.as_deref(),
            contact.owner_user_id.as_deref(),
        ) && !(owner_matches(contact.private_owner_user_id.as_deref(), user)
            || owner_matches(contact.owner_user_id.as_deref(), user))
        {
            return false;
        }
    }
    if owned_private {
        return true;
    }
    if user.has_permission(PERM_CLIENTS_READ_ALL)
        || user.has_permission(PERM_CRM_READ_ALL)
        || user.has_permission(PERM_OFFICE_MANAGE)
    {
        return true;
    }
    if owner_matches(obj_str(lead, "ownerUserId"), user) {
        return true;
    }
    process
        .map(|p| can_access_process(user, p, options.teams, options.now_ms))
        .unwrap_or(false)
}

fn contact_index<'a>(state: &'a AppState, id: &str) -> Option<&'a crate::entities::Contato> {
    let id = id.trim();
    if id.is_empty() {
        return None;
    }
    state
        .contacts
        .iter()
        .find(|contact| !contact.capture_suppressed && contact.id.trim() == id)
}

/// Constrói as entradas derivadas do índice a partir do estado oficial,
/// respeitando permissão, escopo privado, supressão, aliases e segredo de
/// justiça.
pub fn build_search_entries(state: &AppState, options: &SearchOptions<'_>) -> Vec<SearchEntry> {
    let mut entries: Vec<SearchEntry> = Vec::new();
    let teams = options.teams;
    let now_ms = options.now_ms;

    // Processos.
    if allow_type(options, SearchEntityType::Process) {
        for process in &state.processes {
            if let Some(user) = options.user {
                if !can_access_process(user, process, teams, now_ms) {
                    continue;
                }
            } else if process.capture_suppressed {
                continue;
            }
            if !scope_allows(
                options,
                process.scope.as_deref(),
                process.private_owner_user_id.as_deref(),
                process.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let masked = if process_is_secret(process) {
                match mask_process_secret(process) {
                    Ok(value) => value,
                    Err(_) => continue,
                }
            } else {
                process.clone()
            };
            let extra = &masked.extra;
            let title = if !masked.number.trim().is_empty() {
                masked.number.as_str()
            } else if !masked.client.trim().is_empty() {
                masked.client.as_str()
            } else {
                "Processo sem número"
            };
            let context = join_nonempty(
                &[
                    masked.client.clone(),
                    masked.court.clone(),
                    extra_text(extra, "phase"),
                    extra_text(extra, "stage"),
                ],
                " · ",
            );
            let origin_numbers = joined_with_digits(&masked.origin_numbers);
            let raw_fields = vec![
                RawField::new("number", "Número CNJ", masked.number.clone(), 10),
                RawField::new(
                    "numberDigits",
                    "Número CNJ sem pontuação",
                    clean_cnj(&masked.number),
                    10,
                ),
                RawField::new("originNumbers", "Números anteriores", origin_numbers, 8),
                RawField::new("client", "Cliente", masked.client.clone(), 8),
                RawField::new(
                    "opponent",
                    "Parte contrária",
                    join_nonempty(
                        &[
                            extra_text(extra, "opponent"),
                            extra_text(extra, "opposingParty"),
                        ],
                        " · ",
                    ),
                    6,
                ),
                RawField::new(
                    "court",
                    "Tribunal ou unidade",
                    join_nonempty(
                        &[
                            masked.court.clone(),
                            extra_text(extra, "district"),
                            extra_text(extra, "unit"),
                        ],
                        " · ",
                    ),
                    6,
                ),
                RawField::new(
                    "classification",
                    "Classe ou fase",
                    extra_join(extra, &["actionType", "group", "phase", "stage"]),
                    5,
                ),
                RawField::new(
                    "lastMovement",
                    "Último andamento",
                    extra_text(extra, "lastMovement"),
                    4,
                ),
                RawField::new(
                    "judicialParties",
                    "Partes e representantes",
                    parties_context(extra),
                    4,
                ),
                RawField::new(
                    "movements",
                    "Histórico de andamentos",
                    movements_context(extra),
                    3,
                ),
                RawField::new(
                    "subject",
                    "Assunto processual",
                    extra_text(extra, "subject"),
                    4,
                ),
                RawField::new(
                    "metadata",
                    "Metadados processuais",
                    extra_join(extra, &["oldNumber", "folder", "nb", "protocol"]),
                    3,
                ),
                RawField::new(
                    "status",
                    "Monitoramento",
                    join_nonempty(
                        &[masked.status.clone(), extra_text(extra, "monitoring")],
                        " · ",
                    ),
                    2,
                ),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Process,
                "process",
                &masked.id,
                &masked.id,
                title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Contatos.
    if allow_type(options, SearchEntityType::Contact) {
        for contact in &state.contacts {
            if let Some(user) = options.user {
                if !can_access_contact(user, contact, &state.processes, teams, now_ms) {
                    continue;
                }
            } else if contact.capture_suppressed {
                continue;
            }
            if !scope_allows(
                options,
                contact.scope.as_deref(),
                contact.private_owner_user_id.as_deref(),
                contact.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let secret = extra_is_secret(&contact.extra)
                || value_is_secret(&Value::Object(contact.extra.clone()));
            let redact = |value: &str| -> String {
                if secret && !value.trim().is_empty() {
                    SEGREDO_PLACEHOLDER.to_string()
                } else {
                    value.to_string()
                }
            };
            let extra = &contact.extra;
            let title = if contact.name.trim().is_empty() {
                "Contato".to_string()
            } else {
                redact(&contact.name)
            };
            let context = join_nonempty(
                &[
                    redact(&contact.contact_type),
                    extra_text(extra, "city"),
                    extra_text(extra, "state"),
                ],
                " · ",
            );
            let contacts = join_nonempty(
                &[
                    redact(&contact.phone),
                    redact(&contact.email),
                    redact(&extra_text(extra, "mobile")),
                ],
                " · ",
            );
            let document = join_nonempty(
                &[
                    redact(&extra_text(extra, "document")),
                    redact(&extra_text(extra, "cpf")),
                    redact(&extra_text(extra, "cnpj")),
                ],
                " · ",
            );
            let raw_document = ["document", "cpf", "cnpj", "cpfCnpj"]
                .iter()
                .find_map(|key| {
                    let value = extra_text(extra, key);
                    (!value.trim().is_empty()).then_some(value)
                })
                .unwrap_or_default();
            let document_key: String = if secret {
                String::new()
            } else {
                raw_document
                    .chars()
                    .filter(|c| c.is_ascii_alphanumeric())
                    .map(|c| c.to_ascii_lowercase())
                    .collect()
            };
            let raw_fields = vec![
                RawField::new("name", "Nome", redact(&contact.name), 10),
                RawField::new(
                    "role",
                    "Papel",
                    join_nonempty(
                        &[
                            extra_text(extra, "contactRole"),
                            contact.contact_type.clone(),
                        ],
                        " · ",
                    ),
                    6,
                ),
                RawField::new("document", "Documento cadastral", document, 6),
                RawField::new(
                    "cpfCnpjDigits",
                    "CPF ou CNPJ sem pontuação",
                    document_key,
                    7,
                ),
                RawField::new("contact", "Contato", contacts, 5),
                RawField::new(
                    "location",
                    "Localidade",
                    join_nonempty(
                        &[extra_text(extra, "city"), extra_text(extra, "state")],
                        " · ",
                    ),
                    4,
                ),
                RawField::new("origin", "Origem", extra_text(extra, "leadOrigin"), 3),
                RawField::new(
                    "profession",
                    "Profissão",
                    extra_text(extra, "profession"),
                    2,
                ),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Contact,
                "contact",
                &contact.id,
                &contact.id,
                &title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Leads genéricos preservados nas extensões do estado.
    if allow_type(options, SearchEntityType::Lead) {
        if let Some(leads) = state.extra.get("leads").and_then(Value::as_array) {
            for (index, lead) in leads.iter().enumerate() {
                if !can_access_lead_value(options, lead, state) {
                    continue;
                }
                let id = obj_text(lead, "id");
                let key_id = if id.is_empty() {
                    format!("lead-{index}")
                } else {
                    id.clone()
                };
                let process_number = obj_str(lead, "process")
                    .or_else(|| obj_str(lead, "processNumber"))
                    .unwrap_or("");
                let process = process_for_record(
                    &state.processes,
                    obj_str(lead, "processId"),
                    process_number,
                );
                let secret = value_is_secret(lead) || process.is_some_and(process_is_secret);
                let redact = |value: String| -> String {
                    if secret && !value.trim().is_empty() {
                        SEGREDO_PLACEHOLDER.to_string()
                    } else {
                        value
                    }
                };
                let title = {
                    let client = obj_text(lead, "client");
                    if client.is_empty() {
                        "Atendimento sem interessado".to_string()
                    } else {
                        redact(client)
                    }
                };
                let context = join_nonempty(
                    &[
                        obj_text(lead, "serviceType"),
                        obj_text(lead, "status"),
                        redact(obj_text(lead, "responsible")),
                    ],
                    " · ",
                );
                let raw_fields = vec![
                    RawField::new(
                        "client",
                        "Cliente ou interessado",
                        redact(obj_text(lead, "client")),
                        10,
                    ),
                    RawField::new(
                        "serviceType",
                        "Serviço jurídico",
                        obj_text(lead, "serviceType"),
                        7,
                    ),
                    RawField::new("status", "Status", obj_text(lead, "status"), 5),
                    RawField::new("origin", "Origem", obj_text(lead, "origin"), 4),
                    RawField::new(
                        "responsible",
                        "Responsável",
                        redact(obj_text(lead, "responsible")),
                        4,
                    ),
                    RawField::new(
                        "notes",
                        "Relato do atendimento",
                        redact(obj_text(lead, "notes")),
                        2,
                    ),
                ];
                if let Some(entry) = make_entry(
                    SearchEntityType::Lead,
                    "lead",
                    &id,
                    &key_id,
                    &title,
                    &context,
                    raw_fields,
                ) {
                    entries.push(entry);
                }
            }
        }
    }

    // Publicações e notas internas.
    if allow_type(options, SearchEntityType::Publication)
        || allow_type(options, SearchEntityType::Note)
    {
        for publication in &state.intimations {
            if publication.is_alias() || publication.capture_suppressed {
                continue;
            }
            if let Some(user) = options.user {
                if !can_access_publication(user, publication, &state.processes, teams, now_ms) {
                    continue;
                }
            }
            if !scope_allows(
                options,
                publication.scope.as_deref(),
                publication.private_owner_user_id.as_deref(),
                publication.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let process = process_for_record(
                &state.processes,
                publication.process_id.as_deref(),
                &publication.process,
            );
            let secret =
                publication_is_secret(publication) || process.is_some_and(process_is_secret);
            let masked = if secret {
                match serde_json::to_value(publication)
                    .ok()
                    .map(|value| mask_secret_value(&value))
                    .and_then(|value| {
                        serde_json::from_value::<crate::entities::Publicacao>(value).ok()
                    }) {
                    Some(value) => value,
                    None => continue,
                }
            } else {
                publication.clone()
            };
            let process_ctx = process_context(process);
            if allow_type(options, SearchEntityType::Publication) {
                let context = join_nonempty(
                    &[
                        process_ctx.clone(),
                        masked.process.clone(),
                        masked.client.clone(),
                        extra_text(&masked.extra, "court"),
                    ],
                    " · ",
                );
                let title = if masked.title.trim().is_empty() {
                    "Publicação".to_string()
                } else {
                    masked.title.clone()
                };
                let raw_fields = vec![
                    RawField::new("title", "Título", masked.title.clone(), 10),
                    RawField::new("process", "Processo", masked.process.clone(), 8),
                    RawField::new("client", "Cliente", masked.client.clone(), 6),
                    RawField::new("court", "Tribunal", extra_text(&masked.extra, "court"), 5),
                    RawField::new("text", "Conteúdo da publicação", masked.text.clone(), 3),
                    RawField::new(
                        "source",
                        "Fonte ou categoria",
                        join_nonempty(
                            &[
                                masked.source.clone(),
                                extra_text(&masked.extra, "category"),
                                extra_text(&masked.extra, "term"),
                            ],
                            " · ",
                        ),
                        2,
                    ),
                ];
                if let Some(entry) = make_entry(
                    SearchEntityType::Publication,
                    "intimation",
                    &masked.id,
                    &masked.id,
                    &title,
                    &context,
                    raw_fields,
                ) {
                    entries.push(entry);
                }
            }
            if allow_type(options, SearchEntityType::Note) && !secret {
                for (index, note) in publication.work_notes.iter().enumerate() {
                    let note_id = obj_text(note, "id");
                    let created_at = obj_text(note, "createdAt");
                    let fallback_key = if created_at.is_empty() {
                        format!("{index}")
                    } else {
                        created_at.clone()
                    };
                    let note_key = if note_id.is_empty() {
                        fallback_key
                    } else {
                        note_id.clone()
                    };
                    let key_id = format!("{}:{}", publication.id, note_key);
                    let title = "Nota interna da publicação".to_string();
                    let context = join_nonempty(
                        &[
                            process_ctx.clone(),
                            publication.title.clone(),
                            obj_text(note, "createdBy"),
                        ],
                        " · ",
                    );
                    let raw_fields = vec![
                        RawField::new("note", "Nota interna", obj_text(note, "text"), 8),
                        RawField::new(
                            "publication",
                            "Publicação relacionada",
                            publication.title.clone(),
                            5,
                        ),
                    ];
                    if let Some(entry) = make_entry(
                        SearchEntityType::Note,
                        "intimation",
                        &publication.id,
                        &key_id,
                        &title,
                        &context,
                        raw_fields,
                    ) {
                        entries.push(entry);
                    }
                }
            }
        }
    }

    // Tarefas.
    if allow_type(options, SearchEntityType::Task) {
        for task in &state.tasks {
            if !task.is_active_flow() {
                continue;
            }
            let extra = &task.extra;
            if task
                .extra
                .get("absorbedInto")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
            {
                continue;
            }
            if let Some(user) = options.user {
                if !can_access_task(user, task, &state.processes, teams, now_ms) {
                    continue;
                }
            } else if task.capture_suppressed {
                continue;
            }
            if !scope_allows(
                options,
                task.scope.as_deref(),
                task.private_owner_user_id.as_deref(),
                task.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let process =
                process_for_record(&state.processes, task.process_id.as_deref(), &task.process);
            let secret = extra_is_secret(extra)
                || value_is_secret(&Value::Object(extra.clone()))
                || process.is_some_and(process_is_secret);
            let redact = |value: &str| -> String {
                if secret && !value.trim().is_empty() {
                    SEGREDO_PLACEHOLDER.to_string()
                } else {
                    value.to_string()
                }
            };
            let process_ctx = process_context(process);
            let context = join_nonempty(
                &[
                    process_ctx.clone(),
                    redact(&task.client),
                    task.process.clone(),
                    redact(task.responsible.as_deref().unwrap_or("")),
                ],
                " · ",
            );
            let title = if task.title.trim().is_empty() {
                "Tarefa".to_string()
            } else {
                redact(&task.title)
            };
            let raw_fields = vec![
                RawField::new("title", "Título", redact(&task.title), 10),
                RawField::new("description", "Descrição", redact(&task.description), 5),
                RawField::new("client", "Cliente", redact(&task.client), 6),
                RawField::new("process", "Processo", task.process.clone(), 7),
                RawField::new(
                    "responsible",
                    "Responsável",
                    redact(task.responsible.as_deref().unwrap_or("")),
                    4,
                ),
                RawField::new(
                    "status",
                    "Estado da tarefa",
                    join_nonempty(
                        &[
                            task.status.clone(),
                            task.priority.clone(),
                            task.deadline.clone().unwrap_or_default(),
                        ],
                        " · ",
                    ),
                    3,
                ),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Task,
                "task",
                &task.id,
                &task.id,
                &title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Agenda.
    if allow_type(options, SearchEntityType::Appointment) {
        for event in &state.agenda {
            if let Some(user) = options.user {
                if !can_access_agenda(user, event, &state.processes, teams, now_ms) {
                    continue;
                }
            } else if event.capture_suppressed {
                continue;
            }
            if !scope_allows(
                options,
                event.scope.as_deref(),
                event.private_owner_user_id.as_deref(),
                event.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let process = process_for_record(
                &state.processes,
                event.process_id.as_deref(),
                &event.process,
            );
            let secret = extra_is_secret(&event.extra)
                || value_is_secret(&Value::Object(event.extra.clone()))
                || process.is_some_and(process_is_secret);
            let redact = |value: &str| -> String {
                if secret && !value.trim().is_empty() {
                    SEGREDO_PLACEHOLDER.to_string()
                } else {
                    value.to_string()
                }
            };
            let process_ctx = process_context(process);
            let title = if event.title.trim().is_empty() {
                "Compromisso".to_string()
            } else {
                redact(&event.title)
            };
            let context = join_nonempty(
                &[
                    process_ctx.clone(),
                    redact(&event.client),
                    event.date.clone(),
                    event.time.clone().unwrap_or_default(),
                ],
                " · ",
            );
            let raw_fields = vec![
                RawField::new("title", "Compromisso", redact(&event.title), 10),
                RawField::new("process", "Processo e cliente", process_ctx, 7),
                RawField::new("notes", "Observações", redact(&event.notes), 4),
                RawField::new(
                    "date",
                    "Data e horário",
                    join_nonempty(
                        &[event.date.clone(), event.time.clone().unwrap_or_default()],
                        " · ",
                    ),
                    3,
                ),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Appointment,
                "agenda",
                &event.id,
                &event.id,
                &title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Andamentos e financeiro dos processos.
    if allow_type(options, SearchEntityType::Movement)
        || allow_type(options, SearchEntityType::Financial)
    {
        for process in &state.processes {
            if let Some(user) = options.user {
                if !can_access_process(user, process, teams, now_ms) {
                    continue;
                }
            } else if process.capture_suppressed {
                continue;
            }
            if !scope_allows(
                options,
                process.scope.as_deref(),
                process.private_owner_user_id.as_deref(),
                process.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let secret = process_is_secret(process);
            let process_ctx = process_context(Some(process));
            if allow_type(options, SearchEntityType::Movement) && !secret {
                if let Some(movements) = process.extra.get("movements").and_then(Value::as_array) {
                    for (index, movement) in movements.iter().take(80).enumerate() {
                        let description = obj_text_any(movement, &["description", "text", "name"]);
                        let title = if description.is_empty() {
                            "Movimentação processual".to_string()
                        } else {
                            description.clone()
                        };
                        let key_part = obj_text_any(movement, &["id", "eventNumber", "code"]);
                        let key_id = if key_part.is_empty() {
                            format!("{}:{}", process.id, index)
                        } else {
                            format!("{}:{}", process.id, key_part)
                        };
                        let raw_fields = vec![
                            RawField::new(
                                "movement",
                                "Movimentação judicial",
                                join_nonempty(
                                    &[
                                        description,
                                        obj_text(movement, "detail"),
                                        obj_text(movement, "complement"),
                                    ],
                                    " · ",
                                ),
                                8,
                            ),
                            RawField::new("process", "Processo e cliente", process_ctx.clone(), 7),
                        ];
                        if let Some(entry) = make_entry(
                            SearchEntityType::Movement,
                            "process",
                            &process.id,
                            &key_id,
                            &title,
                            &process_ctx,
                            raw_fields,
                        ) {
                            entries.push(entry);
                        }
                    }
                }
            }
            if allow_type(options, SearchEntityType::Financial)
                && options.user.is_none_or(can_manage_finance)
            {
                if secret {
                    continue;
                }
                for key in ["expenses", "feeInstallments", "receipts"] {
                    let Some(items) = process.extra.get(key).and_then(Value::as_array) else {
                        continue;
                    };
                    let limit = if key == "expenses" { 80 } else { 120 };
                    let nouns = [
                        (
                            "expenses",
                            "Despesa processual",
                            "description",
                            "Lançamento financeiro",
                        ),
                        (
                            "feeInstallments",
                            "Parcela de honorários",
                            "installment",
                            "Parcela de honorários",
                        ),
                        (
                            "receipts",
                            "Recebimento de honorários",
                            "receipt",
                            "Recebimento de honorários",
                        ),
                    ];
                    let (_, default_title, field_name, field_label) = nouns
                        .iter()
                        .find(|(name, _, _, _)| *name == key)
                        .copied()
                        .unwrap_or((
                            "expenses",
                            "Lançamento financeiro",
                            "description",
                            "Lançamento financeiro",
                        ));
                    let _ = default_title;
                    for (index, item) in items.iter().take(limit).enumerate() {
                        let description = obj_text_any(item, &["description", "title"]);
                        let title = if description.is_empty() {
                            default_title.to_string()
                        } else {
                            description.clone()
                        };
                        let item_id = obj_text(item, "id");
                        let key_id = if item_id.is_empty() {
                            format!("{}:{}:{}", process.id, key, index)
                        } else {
                            format!("{}:{}:{}", process.id, key, item_id)
                        };
                        let join_keys: &[&str] = match key {
                            "expenses" => &["description", "status", "amount", "date"],
                            "feeInstallments" => &["description", "status", "amount", "dueDate"],
                            _ => &["description", "status", "amount", "date"],
                        };
                        let raw_fields = vec![
                            RawField::new(field_name, field_label, value_join(item, join_keys), 8),
                            RawField::new("process", "Processo e cliente", process_ctx.clone(), 7),
                        ];
                        if let Some(entry) = make_entry(
                            SearchEntityType::Financial,
                            "financial",
                            &process.id,
                            &key_id,
                            &title,
                            &process_ctx,
                            raw_fields,
                        ) {
                            entries.push(entry);
                        }
                    }
                }
                let has_terms = [
                    "feeType",
                    "feePercentage",
                    "feeAmount",
                    "feeMonthly",
                    "feeStatus",
                    "requisitionType",
                    "requisitionAmount",
                    "requisitionStatus",
                ]
                .iter()
                .any(|key| {
                    let value = extra_text(&process.extra, key);
                    let lower = value.to_lowercase();
                    !value.is_empty() && lower != "none"
                });
                if has_terms {
                    let key_id = format!("{}:terms", process.id);
                    let raw_fields = vec![
                        RawField::new(
                            "terms",
                            "Honorários e financeiro",
                            extra_join(
                                &process.extra,
                                &[
                                    "feeType",
                                    "feePercentage",
                                    "feeAmount",
                                    "feeMonthly",
                                    "feeStatus",
                                    "requisitionType",
                                    "requisitionAmount",
                                    "requisitionStatus",
                                ],
                            ),
                            6,
                        ),
                        RawField::new("process", "Processo e cliente", process_ctx.clone(), 7),
                    ];
                    if let Some(entry) = make_entry(
                        SearchEntityType::Financial,
                        "financial",
                        &process.id,
                        &key_id,
                        "Honorários e requisições do processo",
                        &process_ctx,
                        raw_fields,
                    ) {
                        entries.push(entry);
                    }
                }
            }
        }
    }

    // Lançamentos financeiros do escritório.
    if allow_type(options, SearchEntityType::Financial)
        && options.user.is_none_or(can_manage_finance)
    {
        for entry in &state.office_expenses {
            if let Some(user) = options.user {
                if !can_access_financial_entry(user, entry, &state.processes, teams, now_ms) {
                    continue;
                }
            } else if entry.capture_suppressed {
                continue;
            }
            if !scope_allows(
                options,
                entry.scope.as_deref(),
                entry.private_owner_user_id.as_deref(),
                entry.owner_user_id.as_deref(),
            ) {
                continue;
            }
            let process_number = entry
                .extra
                .get("process")
                .and_then(Value::as_str)
                .or_else(|| entry.extra.get("processNumber").and_then(Value::as_str))
                .unwrap_or("");
            let process = process_for_record(
                &state.processes,
                entry
                    .process_id
                    .as_deref()
                    .or_else(|| entry.extra.get("processId").and_then(Value::as_str)),
                process_number,
            );
            let secret = extra_is_secret(&entry.extra)
                || value_is_secret(&Value::Object(entry.extra.clone()))
                || process.is_some_and(process_is_secret);
            let redact = |value: &str| -> String {
                if secret && !value.trim().is_empty() {
                    SEGREDO_PLACEHOLDER.to_string()
                } else {
                    value.to_string()
                }
            };
            let process_ctx = process_context(process);
            let title = if entry.description.trim().is_empty() {
                "Lançamento financeiro".to_string()
            } else {
                redact(&entry.description)
            };
            let context = join_nonempty(
                &[
                    process_ctx.clone(),
                    redact(&entry.description),
                    entry.status.clone(),
                ],
                " · ",
            );
            let amount = if entry.amount == 0.0 && entry.extra.contains_key("legacyAmount") {
                "Valor ilegível".to_string()
            } else {
                format!("{:.2}", entry.amount)
            };
            let raw_fields = vec![
                RawField::new("description", "Descrição", redact(&entry.description), 8),
                RawField::new("amount", "Valor", amount, 3),
                RawField::new("status", "Status", entry.status.clone(), 5),
                RawField::new("tags", "Etiquetas", entry.tags.join(", "), 4),
                RawField::new("notes", "Observações", redact(&entry.notes), 2),
                RawField::new("process", "Processo e cliente", process_ctx, 7),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Financial,
                "financial",
                &entry.id,
                &entry.id,
                &title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Documentos (metadados; OCR cifrado vive fora do núcleo).
    if allow_type(options, SearchEntityType::Document) {
        for document in &state.documents {
            if document.get("deletedAt").is_some_and(|v| !v.is_null()) {
                continue;
            }
            if !can_access_document_value(options, document, state) {
                continue;
            }
            if !scope_allows(
                options,
                obj_str(document, "scope"),
                obj_str(document, "privateOwnerUserId"),
                obj_str(document, "ownerUserId"),
            ) {
                continue;
            }
            let owner_type = obj_text(document, "ownerType");
            let owner_id = obj_text(document, "ownerId");
            let owner_process = if owner_type == "process" {
                process_for_record(&state.processes, Some(&owner_id), "")
            } else {
                None
            };
            let process = process_for_record(
                &state.processes,
                obj_str(document, "processId"),
                obj_str(document, "process")
                    .or_else(|| obj_str(document, "processNumber"))
                    .unwrap_or(""),
            );
            let secret = value_is_secret(document)
                || process.is_some_and(process_is_secret)
                || owner_process.is_some_and(process_is_secret);
            let effective = if secret {
                mask_secret_value(document)
            } else {
                document.clone()
            };
            let id = obj_text(document, "id");
            if id.is_empty() {
                continue;
            }
            let name = obj_text_any(&effective, &["name", "originalName"]);
            let title = if name.is_empty() {
                "Documento".to_string()
            } else {
                name.clone()
            };
            let owner = if secret {
                SEGREDO_PLACEHOLDER.to_string()
            } else if owner_type == "process" {
                owner_process
                    .map(|process| {
                        let rendered = match mask_process_secret(process) {
                            Ok(value) => value,
                            Err(_) => process.clone(),
                        };
                        if process_is_secret(process) {
                            SEGREDO_PLACEHOLDER.to_string()
                        } else if !rendered.number.trim().is_empty() {
                            rendered.number.clone()
                        } else {
                            rendered.client.clone()
                        }
                    })
                    .unwrap_or_default()
            } else if owner_type == "contact" {
                contact_index(state, &owner_id)
                    .map(|contact| {
                        if extra_is_secret(&contact.extra) {
                            SEGREDO_PLACEHOLDER.to_string()
                        } else {
                            contact.name.clone()
                        }
                    })
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let process_ctx = if secret {
                process
                    .map(|process| {
                        let rendered = match mask_process_secret(process) {
                            Ok(value) => value,
                            Err(_) => process.clone(),
                        };
                        if process_is_secret(process) {
                            join_nonempty(&[rendered.number, rendered.court], " · ")
                        } else if !rendered.number.trim().is_empty() {
                            rendered.number
                        } else {
                            SEGREDO_PLACEHOLDER.to_string()
                        }
                    })
                    .unwrap_or_default()
            } else {
                process_context(process)
            };
            let metadata = effective.get("metadata").cloned().unwrap_or(Value::Null);
            let metadata_tags = metadata
                .get("tags")
                .map(array_strings)
                .unwrap_or_default()
                .join(", ");
            let metadata_origin = obj_text(&metadata, "origin");
            let context = join_nonempty(
                &[
                    process_ctx.clone(),
                    owner.clone(),
                    obj_text(&effective, "documentType"),
                    date_part(&obj_text(&effective, "documentDate")),
                    metadata_origin.clone(),
                    metadata_tags.clone(),
                ],
                " · ",
            );
            let raw_fields = vec![
                RawField::new(
                    "originalName",
                    "Nome original",
                    obj_text(&effective, "originalName"),
                    7,
                ),
                RawField::new("owner", "Proprietário", owner, 7),
                RawField::new(
                    "processContext",
                    "Processo e cliente",
                    process_ctx.clone(),
                    7,
                ),
                RawField::new(
                    "documentType",
                    "Tipo documental",
                    obj_text(&effective, "documentType"),
                    5,
                ),
                RawField::new(
                    "documentDate",
                    "Data documental",
                    obj_text(&effective, "documentDate"),
                    3,
                ),
                RawField::new(
                    "metadata",
                    "Tags e origem",
                    join_nonempty(&[metadata_origin, metadata_tags], " · "),
                    5,
                ),
                RawField::new(
                    "summary",
                    "Resumo documental revisado",
                    obj_text(
                        &effective.get("metadata").cloned().unwrap_or(Value::Null),
                        "summary",
                    ),
                    4,
                ),
                RawField::new(
                    "context",
                    "Contexto jurídico documental",
                    obj_text(
                        &effective.get("metadata").cloned().unwrap_or(Value::Null),
                        "context",
                    ),
                    4,
                ),
                RawField::new(
                    "entities",
                    "Entidades documentais",
                    document_entities_context(&effective),
                    5,
                ),
                RawField::new(
                    "sourceDocumentId",
                    "Documento de origem",
                    obj_text(&effective, "sourceDocumentId"),
                    2,
                ),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Document,
                "document",
                &id,
                &id,
                &title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Prompts personalizados.
    if allow_type(options, SearchEntityType::Prompt) {
        for prompt in &state.custom_prompts {
            if value_is_secret(prompt)
                || value_is_suppressed(prompt)
                || !workspace_allows_value(options, prompt)
                || !private_value_allows_user(options, prompt)
            {
                continue;
            }
            let id = obj_text(prompt, "id");
            if id.is_empty() {
                continue;
            }
            let title = {
                let value = obj_text(prompt, "title");
                if value.is_empty() {
                    "Prompt jurídico".to_string()
                } else {
                    value
                }
            };
            let tags = prompt
                .get("tags")
                .map(array_strings)
                .unwrap_or_default()
                .join(", ");
            let context = join_nonempty(
                &[
                    obj_text(prompt, "category"),
                    obj_type_of(prompt),
                    tags.clone(),
                ],
                " · ",
            );
            let raw_fields = vec![
                RawField::new("title", "Título", obj_text(prompt, "title"), 10),
                RawField::new(
                    "description",
                    "Descrição",
                    obj_text(prompt, "description"),
                    6,
                ),
                RawField::new(
                    "category",
                    "Categoria",
                    join_nonempty(
                        &[
                            obj_text(prompt, "category"),
                            obj_type_of(prompt),
                            tags.replace(", ", " "),
                        ],
                        " · ",
                    ),
                    4,
                ),
                RawField::new(
                    "prompt",
                    "Conteúdo do prompt",
                    obj_text(prompt, "prompt"),
                    2,
                ),
            ];
            if let Some(entry) = make_entry(
                SearchEntityType::Prompt,
                "prompt",
                &id,
                &id,
                &title,
                &context,
                raw_fields,
            ) {
                entries.push(entry);
            }
        }
    }

    // Auditoria (restrita por permissão quando há usuário).
    if allow_type(options, SearchEntityType::Audit) {
        let allowed = match options.user {
            Some(user) => {
                user.has_permission(PERM_AUDIT_READ) || user.has_permission(PERM_OFFICE_MANAGE)
            }
            None => true,
        };
        if allowed {
            for (index, item) in state.audit.iter().enumerate() {
                if value_is_secret(item)
                    || value_is_suppressed(item)
                    || !workspace_allows_value(options, item)
                    || !private_value_allows_user(options, item)
                    || !audit_links_allowed(options, item, state, teams, now_ms)
                {
                    continue;
                }
                let id = obj_text(item, "id");
                let fallback_id = format!("{}-{}", obj_text(item, "at"), obj_text(item, "action"));
                let id = if id.is_empty() { fallback_id } else { id };
                if id.is_empty() {
                    continue;
                }
                let key_id = if id.is_empty() {
                    format!("audit-{index}")
                } else {
                    id.clone()
                };
                let title = {
                    let action = obj_text(item, "action");
                    if action.is_empty() {
                        "Registro de auditoria".to_string()
                    } else {
                        action
                    }
                };
                let at = obj_text(item, "at");
                let context = join_nonempty(&[obj_text(item, "actor"), date_part(&at)], " · ");
                let raw_fields = vec![
                    RawField::new("action", "Ação auditada", obj_text(item, "action"), 10),
                    RawField::new("actor", "Responsável", obj_text(item, "actor"), 5),
                    RawField::new("detail", "Detalhe minimizado", obj_text(item, "detail"), 3),
                    RawField::new("date", "Data", date_part(&at), 2),
                ];
                if let Some(entry) = make_entry(
                    SearchEntityType::Audit,
                    "audit",
                    &id,
                    &key_id,
                    &title,
                    &context,
                    raw_fields,
                ) {
                    entries.push(entry);
                }
            }
        }
    }

    entries
}

fn obj_type_of(value: &Value) -> String {
    obj_text(value, "type")
}

fn document_entities_context(document: &Value) -> String {
    let Some(metadata) = document.get("metadata") else {
        return String::new();
    };
    let Some(entities) = metadata.get("entities").and_then(Value::as_array) else {
        return String::new();
    };
    let parts: Vec<String> = entities
        .iter()
        .map(|entity| {
            join_nonempty(
                &[
                    obj_text(entity, "type"),
                    obj_text(entity, "label"),
                    obj_text(entity, "identifier"),
                ],
                " · ",
            )
        })
        .filter(|s| !s.is_empty())
        .collect();
    join_nonempty(&parts, " · ")
}

fn joined_with_digits(values: &[String]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for value in values {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            continue;
        }
        parts.push(trimmed.to_string());
        let digits = clean_cnj(trimmed);
        if !digits.is_empty() && !parts.iter().any(|item| item == &digits) {
            parts.push(digits);
        }
    }
    join_nonempty(&parts, " · ")
}

fn rank_entry(
    entry: &SearchEntry,
    tokens: &[String],
    normalized_query: &str,
) -> Option<(i64, usize)> {
    if !tokens
        .iter()
        .all(|token| entry.searchable.contains(token.as_str()))
    {
        return None;
    }
    let mut score: i64 = 0;
    let mut best_field = 0usize;
    let mut best_field_score: i64 = -1;
    for (index, field) in entry.fields.iter().enumerate() {
        let mut field_score: i64 = 0;
        for token in tokens {
            if !field.normalized.contains(token.as_str()) {
                continue;
            }
            field_score += field.weight;
            if field.normalized == *token {
                field_score += field.weight * 2;
            } else if field.normalized.starts_with(token.as_str()) {
                field_score += field.weight;
            }
        }
        score += field_score;
        if field_score > best_field_score {
            best_field = index;
            best_field_score = field_score;
        }
    }
    let normalized_title = normalize_search_text(&entry.title);
    if normalized_title == normalized_query {
        score += 120;
    } else if normalized_title.starts_with(normalized_query) {
        score += 50;
    } else if normalized_title.contains(normalized_query) {
        score += 25;
    }
    Some((score, best_field))
}

fn normalized_char_map(text: &str) -> (String, Vec<usize>) {
    let mut normalized = String::new();
    let mut map: Vec<usize> = Vec::new();
    let mut last_space = true;
    for (index, ch) in text.chars().enumerate() {
        let lower = strip_accents_lowercase(&ch.to_string());
        for mapped in lower.chars() {
            if mapped.is_whitespace() {
                if !last_space {
                    normalized.push(' ');
                    map.push(index);
                    last_space = true;
                }
            } else {
                normalized.push(mapped);
                map.push(index);
                last_space = false;
            }
        }
    }
    (normalized, map)
}

fn snippet(value: &str, tokens: &[String], max_len: usize) -> String {
    let text = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let chars: Vec<char> = text.chars().collect();
    if chars.len() <= max_len {
        return text;
    }
    let (normalized, map) = normalized_char_map(&text);
    let mut match_original = 0usize;
    for token in tokens {
        if let Some(byte_pos) = normalized.find(token.as_str()) {
            let char_pos = normalized[..byte_pos].chars().count();
            if let Some(&original_index) = map.get(char_pos) {
                match_original = original_index;
                break;
            }
        }
    }
    let start = match_original.saturating_sub(55).min(chars.len());
    let end = (start + max_len).min(chars.len());
    let slice: String = chars[start..end].iter().collect();
    let trimmed = slice.trim();
    let prefix = if start > 0 { "…" } else { "" };
    let suffix = if end < chars.len() { "…" } else { "" };
    format!("{prefix}{trimmed}{suffix}")
}

/// Busca em entradas já construídas (aplica filtro de tipo e limite).
pub fn search_entries(
    entries: &[SearchEntry],
    query: &str,
    entity_types: Option<&[SearchEntityType]>,
    limit: Option<usize>,
) -> Vec<SearchResult> {
    let normalized_query: String = normalize_search_text(query).chars().take(160).collect();
    let mut tokens: Vec<String> = Vec::new();
    for token in normalized_query
        .split(' ')
        .filter(|t| t.chars().count() >= 2)
    {
        if !tokens.iter().any(|item| item == token) {
            tokens.push(token.to_string());
        }
    }
    if tokens.is_empty() {
        return Vec::new();
    }
    let safe_limit = match limit {
        Some(0) | None => SEARCH_RESULT_LIMIT,
        Some(value) => value.clamp(1, SEARCH_MAX_LIMIT),
    };
    let mut matches: Vec<(i64, usize, SearchEntityType, String, String, &SearchEntry)> = Vec::new();
    for entry in entries {
        if let Some(types) = entity_types {
            if !types.contains(&entry.entity_type) {
                continue;
            }
        }
        if let Some((score, best_field)) = rank_entry(entry, &tokens, &normalized_query) {
            matches.push((
                score,
                best_field,
                entry.entity_type,
                normalize_search_text(&entry.title),
                entry.title.clone(),
                entry,
            ));
        }
    }
    matches.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| left.2.order().cmp(&right.2.order()))
            .then_with(|| left.3.cmp(&right.3))
            .then_with(|| left.4.cmp(&right.4))
            .then_with(|| left.5.id.cmp(&right.5.id))
    });
    let mut results: Vec<SearchResult> = Vec::new();
    for (score, best_field, entity_type, _norm_title, _title, entry) in matches {
        let field = entry
            .fields
            .get(best_field)
            .or_else(|| entry.fields.first());
        let matched_field = field
            .map(|f| f.label.clone())
            .unwrap_or_else(|| "Conteúdo".to_string());
        let source_value = field
            .map(|f| f.value.as_str())
            .unwrap_or(entry.context.as_str());
        results.push(SearchResult {
            entity_type,
            target: entry.target.clone(),
            id: entry.id.clone(),
            title: entry.title.clone(),
            context: entry.context.clone(),
            snippet: snippet(source_value, &tokens, 190),
            matched_field,
            relevance: score,
        });
        if results.len() >= safe_limit {
            break;
        }
    }
    results
}

/// Busca full-text determinística sobre o estado, respeitando filtros de
/// tipo, escopo e permissão do usuário.
pub fn search_state(
    state: &AppState,
    query: &str,
    options: &SearchOptions<'_>,
) -> Vec<SearchResult> {
    let entries = build_search_entries(state, options);
    search_entries(&entries, query, options.entity_types, options.limit)
}
