//! Contrato de estado do ATRIUM — schema 12.
//!
//! # Formato JSON esperado (schema 12)
//!
//! O estado persistido pelo Senda é um objeto JSON com estes campos
//! principais (nomes em `camelCase`, como no Senda):
//!
//! | Campo | Tipo | Observação |
//! |---|---|---|
//! | `schemaVersion` | inteiro (12) | versão do esquema; `version` é aceito como legado |
//! | `dataVersion` | inteiro (12) | versão dos dados |
//! | `appVersion` | string | versão do aplicativo que gravou |
//! | `terms` | array | advogados monitorados (`id`, `name`, `registration`, `oabUf`, `oabNumber`, `active`, `primary`) |
//! | `sources` | array | fontes/integrações ([`Fonte`](crate::entities::Fonte)) |
//! | `intimations` | array | publicações ([`Publicacao`](crate::entities::Publicacao)) |
//! | `tasks` | array | tarefas ([`Tarefa`](crate::entities::Tarefa)) |
//! | `processes` | array | processos ([`Processo`](crate::entities::Processo)) |
//! | `agenda` | array | compromissos ([`Compromisso`](crate::entities::Compromisso)) |
//! | `contacts` | array | contatos ([`Contato`](crate::entities::Contato)) |
//! | `documents` | array | documentos (genérico neste crate) |
//! | `calculations` | array | cálculos salvos ([`CalculoSalvo`](crate::entities::CalculoSalvo); máx. 200 registros de 150.000 caracteres) |
//! | `officeExpenses` | array | lançamentos financeiros ([`LancamentoFinanceiro`](crate::entities::LancamentoFinanceiro)) |
//! | `officeRecurringExpenses` | array | despesas recorrentes (máx. 200) |
//! | `officeImportRules` | array | regras de importação (máx. 150) |
//! | `financialEntries` | array | lançamentos com valor, situação e datas validados |
//! | `leads` | array | atendimentos (`status`, `estimatedFee`, `registeredAt`, textos limitados) |
//! | `audit` | array | trilha de auditoria |
//! | `customPrompts`/`customLinks` | array | personalizações |
//! | `communications` | array | comunicações registradas |
//! | `settings` | objeto | configurações do escritório (`deadlineMode`, `suspensions`, `dashboardWidgets`…) |
//! | `configuration` | objeto | catálogos e equipes do escritório |
//! | `migrationHistory` | array | histórico de migrações aplicadas |
//!
//! Campos desconhecidos em qualquer nível são preservados nas extensões
//! (`extra`) das entidades e no mapa [`AppState::extra`], para round-trip
//! sem perda com o Senda.
//!
//! [`validate_state`] espelha `validateAppState` de
//! `lib/state-migrations.mjs`: schema futuro é recusado com erro tipado de
//! status 422, coleções devem ser arrays de até 100.000 itens, cálculos têm
//! teto próprio e chaves perigosas de poluição de protótipo
//! (`__proto__`, `constructor`, `prototype`) são rejeitadas em qualquer
//! profundidade. [`sanitize_value`] espelha `lib/state-sanitize.mjs`:
//! remove essas chaves, limita arrays a 10.000 itens e corta profundidade
//! acima de 12 devolvendo `null`. [`sanitize_state`] aplica a sanitização ao
//! estado completo e compacta a memória mensal de cálculos extensos,
//! sinalizando `memoriaCompactada` sem alterar os totais.

use crate::calculations::{sanitize_calculations, validate_calculation_record, MAX_CALCULATIONS};
pub use crate::calendar::MAX_SUSPENSIONS;
use crate::calendar::{is_valid_date_only, normalize_suspension};
use crate::entities::{
    CalculoSalvo, Compromisso, Contato, Fonte, LancamentoFinanceiro, Processo, Publicacao, Tarefa,
    TreatmentStatus,
};
use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Versão atual do esquema de estado persistido.
pub const CURRENT_SCHEMA_VERSION: u32 = 12;
/// Versão atual dos dados (acompanha o esquema no Senda).
pub const CURRENT_DATA_VERSION: u32 = 12;
/// Versão atual do esquema de runtime.
pub const CURRENT_RUNTIME_SCHEMA_VERSION: u32 = 2;
/// Versão atual do esquema de interface.
pub const CURRENT_UI_SCHEMA_VERSION: u32 = 2;

/// Teto de itens por coleção do estado.
pub const MAX_COLLECTION_ITEMS: usize = 100_000;
/// Teto de itens em arrays durante a sanitização.
pub const MAX_SANITIZE_ARRAY_ITEMS: usize = 10_000;
/// Profundidade máxima aceita na sanitização recursiva.
pub const MAX_SANITIZE_DEPTH: usize = 12;
/// Máximo de despesas recorrentes.
pub const MAX_RECURRING_EXPENSES: usize = 200;
/// Máximo de regras de importação financeira.
pub const MAX_IMPORT_RULES: usize = 150;

/// Chaves rejeitadas/removidas por risco de poluição de protótipo.
pub const DANGEROUS_KEYS: [&str; 3] = ["__proto__", "constructor", "prototype"];

/// Coleções do topo do estado que devem ser arrays.
pub const ARRAY_COLLECTIONS: [&str; 18] = [
    "terms",
    "sources",
    "intimations",
    "tasks",
    "processes",
    "agenda",
    "audit",
    "contacts",
    "documents",
    "customPrompts",
    "customLinks",
    "officeExpenses",
    "officeRecurringExpenses",
    "officeImportRules",
    "calculations",
    "communications",
    "financialEntries",
    "leads",
];

/// Resumo devolvido pela validação bem-sucedida.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedState {
    /// Versão de esquema encontrada (já normalizada: 0 vira 1).
    pub schema_version: u32,
    /// Versão de dados encontrada (ou a de esquema, quando ausente).
    pub data_version: u32,
}

/// Estado da aplicação tipado (schema 12), com extensões preservadas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppState {
    /// Versão do esquema (`schemaVersion`); `version` é aceito como legado.
    /// Ausente no JSON significa schema 1 (compatibilidade com o Senda).
    #[serde(default = "legacy_schema_version", alias = "version")]
    pub schema_version: u32,
    /// Versão dos dados (`dataVersion`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_version: Option<u32>,
    /// Versão do aplicativo que gravou o estado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    /// Instante da última migração aplicada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migrated_at: Option<String>,
    /// Advogados monitorados (registros genéricos preservados).
    #[serde(default)]
    pub terms: Vec<Value>,
    /// Fontes/integrações.
    #[serde(default)]
    pub sources: Vec<Fonte>,
    /// Publicações/intimações.
    #[serde(default)]
    pub intimations: Vec<Publicacao>,
    /// Tarefas.
    #[serde(default)]
    pub tasks: Vec<Tarefa>,
    /// Processos.
    #[serde(default)]
    pub processes: Vec<Processo>,
    /// Agenda/compromissos.
    #[serde(default)]
    pub agenda: Vec<Compromisso>,
    /// Contatos.
    #[serde(default)]
    pub contacts: Vec<Contato>,
    /// Documentos (genéricos neste crate).
    #[serde(default)]
    pub documents: Vec<Value>,
    /// Cálculos salvos.
    #[serde(default)]
    pub calculations: Vec<CalculoSalvo>,
    /// Lançamentos financeiros do escritório.
    #[serde(default)]
    pub office_expenses: Vec<LancamentoFinanceiro>,
    /// Despesas recorrentes (registros genéricos validados na forma JSON).
    #[serde(default)]
    pub office_recurring_expenses: Vec<Value>,
    /// Regras de importação financeira (registros genéricos validados).
    #[serde(default)]
    pub office_import_rules: Vec<Value>,
    /// Trilha de auditoria.
    #[serde(default)]
    pub audit: Vec<Value>,
    /// Prompts personalizados.
    #[serde(default)]
    pub custom_prompts: Vec<Value>,
    /// Atalhos personalizados.
    #[serde(default)]
    pub custom_links: Vec<Value>,
    /// Comunicações registradas.
    #[serde(default)]
    pub communications: Vec<Value>,
    /// Configurações do escritório (objeto, conteúdo livre tipado por uso).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub settings: Value,
    /// Configuração/catálogos do escritório (objeto).
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub configuration: Value,
    /// Histórico de migrações.
    #[serde(default)]
    pub migration_history: Vec<Value>,
    /// Campos adicionais de topo preservados para compatibilidade.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

fn legacy_schema_version() -> u32 {
    1
}

impl Default for AppState {
    fn default() -> Self {
        AppState {
            schema_version: CURRENT_SCHEMA_VERSION,
            data_version: Some(CURRENT_DATA_VERSION),
            app_version: None,
            migrated_at: None,
            terms: Vec::new(),
            sources: Vec::new(),
            intimations: Vec::new(),
            tasks: Vec::new(),
            processes: Vec::new(),
            agenda: Vec::new(),
            contacts: Vec::new(),
            documents: Vec::new(),
            calculations: Vec::new(),
            office_expenses: Vec::new(),
            office_recurring_expenses: Vec::new(),
            office_import_rules: Vec::new(),
            audit: Vec::new(),
            custom_prompts: Vec::new(),
            custom_links: Vec::new(),
            communications: Vec::new(),
            settings: Value::Object(Map::new()),
            configuration: Value::Object(Map::new()),
            migration_history: Vec::new(),
            extra: Map::new(),
        }
    }
}

impl AppState {
    /// Estado vazio já no schema atual.
    pub fn new() -> Self {
        Self::default()
    }

    /// Serializa para JSON genérico (para validação/sanitização completas).
    pub fn to_value(&self) -> Result<Value> {
        Ok(serde_json::to_value(self)?)
    }

    /// Desserializa de JSON genérico preservando extensões, após validar as
    /// regras estruturais de [`validate_state`] para qualquer schema até o atual.
    pub fn from_value(value: &Value) -> Result<Self> {
        validate_state(value, None)?;
        Ok(serde_json::from_value(value.clone())?)
    }

    /// Desserializa exigindo o schema atual (12).
    pub fn from_current_value(value: &Value) -> Result<Self> {
        validate_state(value, Some(CURRENT_SCHEMA_VERSION))?;
        Ok(serde_json::from_value(value.clone())?)
    }

    /// Valida o estado tipado com as mesmas regras de [`validate_state`].
    pub fn validate(&self) -> Result<ValidatedState> {
        validate_state(&self.to_value()?, Some(CURRENT_SCHEMA_VERSION))
    }

    /// Aplica padrões seguros mínimos (sem perda nem duplicação), espelho
    /// reduzido de `applySafeDefaults` do Senda: garante `settings` objeto,
    /// o modelo de nomeação de documentos, os padrões de identidade e as
    /// fontes padrão quando a lista está vazia.
    pub fn apply_safe_defaults(&mut self) {
        if !self.settings.is_object() {
            self.settings = Value::Object(Map::new());
        }
        if let Some(obj) = self.settings.as_object_mut() {
            if !obj
                .get("documentNamingTemplate")
                .is_some_and(Value::is_string)
            {
                obj.insert(
                    "documentNamingTemplate".into(),
                    Value::String(String::new()),
                );
            }
            let defaults: [(&str, Value); 9] = [
                ("officeName", Value::String("Meu Escritório".into())),
                (
                    "officeSlogan",
                    Value::String("Sociedade de Advogados".into()),
                ),
                ("lawyerName", Value::String("Advogado(a) Titular".into())),
                ("lawyerOab", Value::String("OAB/UF 000000".into())),
                ("lawyerCpfCnpj", Value::String(String::new())),
                ("lawyerEmail", Value::String(String::new())),
                ("lawyerPhone", Value::String(String::new())),
                ("lawyerAddress", Value::String(String::new())),
                ("externalCalendarUrl", Value::String(String::new())),
            ];
            for (key, value) in defaults {
                obj.entry(key.to_string()).or_insert(value);
            }
            for (key, value) in [
                ("demoMode", false),
                ("calendarConfigured", false),
                ("collectorConfigured", false),
                ("dismissedBanner", false),
            ] {
                obj.entry(key.to_string()).or_insert(Value::Bool(value));
            }
            obj.entry("documentLetterhead".to_string())
                .or_insert(Value::Null);
            obj.entry("suspensions".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
        }
        self.extra
            .entry("documentTemplates".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(configuration) = self.configuration.as_object_mut() {
            if let Some(Value::Array(assignments)) =
                configuration.get_mut("notificationAssignments")
            {
                for assignment in assignments {
                    let Some(map) = assignment.as_object_mut() else {
                        continue;
                    };
                    let responsibles: Vec<Value> = match map.get("responsibles") {
                        Some(Value::Array(items)) => items
                            .iter()
                            .map(|item| item.as_str().unwrap_or("").trim())
                            .filter(|item| !item.is_empty())
                            .map(|item| Value::String(item.to_string()))
                            .collect(),
                        Some(Value::String(text)) => text
                            .split([',', ';'])
                            .map(str::trim)
                            .filter(|item| !item.is_empty())
                            .map(|item| Value::String(item.to_string()))
                            .collect(),
                        _ => Vec::new(),
                    };
                    map.insert("responsibles".into(), Value::Array(responsibles));
                }
            }
            if let Some(Value::Array(integrations)) = configuration.get_mut("integrations") {
                if !integrations.is_empty() {
                    let has_inpi = integrations.iter().any(|item| {
                        item.get("name")
                            .and_then(Value::as_str)
                            .map(|name| {
                                let lower = name.to_lowercase();
                                lower.contains("inpi")
                                    || lower.contains("rpi")
                                    || lower.contains("marcas")
                            })
                            .unwrap_or(false)
                    });
                    if !has_inpi {
                        let mut inpi = Map::new();
                        inpi.insert("name".into(), Value::String("INPI / RPI Marcas".into()));
                        inpi.insert("status".into(), Value::String("Ativo".into()));
                        inpi.insert(
                            "method".into(),
                            Value::String("Varredura Semanal RPI (Terças)".into()),
                        );
                        inpi.insert("syncFrequency".into(), Value::String("weekly".into()));
                        inpi.insert(
                            "notes".into(),
                            Value::String(
                                "Monitoramento semanal de marcas na Revista da Propriedade Industrial"
                                    .into(),
                            ),
                        );
                        integrations.push(Value::Object(inpi));
                    }
                }
            }
        }
        if self.sources.is_empty() {
            self.sources = standard_sources();
        }
        if self.terms.is_empty() {
            let mut term = Map::new();
            term.insert("id".into(), Value::String("term-principal".into()));
            term.insert(
                "name".into(),
                Value::String("Advogado(a) Monitorado(a)".into()),
            );
            term.insert("registration".into(), Value::String("OAB/UF 000000".into()));
            term.insert("oabNumber".into(), Value::String(String::new()));
            term.insert("oabUf".into(), Value::String(String::new()));
            term.insert("active".into(), Value::Bool(true));
            term.insert("primary".into(), Value::Bool(true));
            self.terms.push(Value::Object(term));
        }
    }
}

/// Fontes padrão do Senda (`applySafeDefaults`/`migrate2To3`).
pub fn standard_sources() -> Vec<Fonte> {
    [
        (
            "external-calendar",
            "Agenda Externa (Webcal)",
            "CAL",
            "Webcal/iCal",
            "planned",
            "Sincronize com Google Agenda, Outlook ou Apple",
        ),
        (
            "djen-cnj",
            "DJEN / CNJ Oficial",
            "CNJ",
            "API pública oficial",
            "planned",
            "Conector de diários e publicações",
        ),
        (
            "datajud-cnj",
            "DataJud / CNJ",
            "DJD",
            "API pública oficial",
            "planned",
            "Enriquecimento de andamentos processuais",
        ),
        (
            "a1",
            "Portais com certificado A1 / PJe",
            "A1",
            "Agente local seguro",
            "off",
            "Integração direta com tribunais",
        ),
        (
            "inpi-rpi",
            "INPI / RPI Marcas",
            "INPI",
            "RPI Semanal (Terças)",
            "ok",
            "Monitoramento semanal de marcas, despachos e termos",
        ),
    ]
    .iter()
    .map(|(id, name, short, method, status, detail)| Fonte {
        id: (*id).to_string(),
        name: (*name).to_string(),
        short: (*short).to_string(),
        method: (*method).to_string(),
        status: (*status).to_string(),
        last_check: None,
        detail: (*detail).to_string(),
        extra: Map::new(),
    })
    .collect()
}

/// Remove chaves perigosas recursivamente (espelho de `sanitizeRecord`):
/// arrays são cortados em 10.000 itens; profundidade acima de 12 vira `null`.
pub fn sanitize_value(value: &Value) -> Value {
    sanitize_inner(value, 0)
}

fn sanitize_inner(value: &Value, depth: usize) -> Value {
    if depth > MAX_SANITIZE_DEPTH {
        return Value::Null;
    }
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(MAX_SANITIZE_ARRAY_ITEMS)
                .map(|item| sanitize_inner(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut clean = Map::with_capacity(map.len());
            for (key, item) in map {
                if DANGEROUS_KEYS.contains(&key.as_str()) {
                    continue;
                }
                clean.insert(key.clone(), sanitize_inner(item, depth + 1));
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

/// Sanitiza um array de registros (espelho de `sanitizeArray`): mantém
/// apenas objetos, até `max` itens, já sanitizados.
pub fn sanitize_array(value: &Value, max: usize) -> Vec<Value> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter(|item| item.is_object())
        .take(max)
        .map(sanitize_value)
        .collect()
}

/// Sanitiza o estado completo: remove chaves perigosas em qualquer
/// profundidade, limita arrays a 10.000 itens, corta profundidade acima de
/// 12 e reaplica a sanitização da coleção `calculations` (limite de
/// [`MAX_CALCULATIONS`] registros e compactação da memória mensal extensa,
/// sinalizando `memoriaCompactada` sem alterar os totais em `resumo`).
pub fn sanitize_state(state: &Value) -> Value {
    let mut clean = sanitize_value(state);
    if let Some(obj) = clean.as_object_mut() {
        if let Some(calcs) = obj.get("calculations").cloned() {
            let sanitized = sanitize_calculations(&calcs, MAX_CALCULATIONS);
            obj.insert("calculations".into(), Value::Array(sanitized));
        }
    }
    clean
}

/// Localiza a primeira chave perigosa em qualquer profundidade.
/// Devolve o caminho (ex.: `intimations[0].__proto__`) para o diagnóstico.
pub fn find_dangerous_key(value: &Value, path: &str) -> Option<String> {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                if DANGEROUS_KEYS.contains(&key.as_str()) {
                    return Some(child);
                }
                if let Some(found) = find_dangerous_key(item, &child) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                let child = if path.is_empty() {
                    format!("[{i}]")
                } else {
                    format!("{path}[{i}]")
                };
                if let Some(found) = find_dangerous_key(item, &child) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

fn version_of(state: &Map<String, Value>) -> Result<u32> {
    // Equivalente a `state.schemaVersion ?? state.version ?? 1`: valor nulo
    // (JSON null) cai para a próxima alternativa.
    let raw = state
        .get("schemaVersion")
        .filter(|value| !value.is_null())
        .or_else(|| state.get("version").filter(|value| !value.is_null()));
    let Some(raw) = raw else {
        return Ok(1);
    };
    let parsed = match raw {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => {
            if s.trim().is_empty() {
                Some(0.0)
            } else {
                s.trim().parse::<f64>().ok()
            }
        }
        _ => None,
    };
    let Some(parsed) = parsed else {
        return Err(CoreError::corrupted(format!(
            "Versão de schema inválida: \"{raw}\"."
        )));
    };
    if !parsed.is_finite() || parsed < 0.0 || parsed.fract() != 0.0 || parsed > f64::from(u32::MAX)
    {
        return Err(CoreError::corrupted(format!(
            "Versão de schema inválida: \"{raw}\"."
        )));
    }
    let found = parsed as u32;
    Ok(if found == 0 { 1 } else { found })
}

fn valid_finance_organization(tags: Option<&Value>, notes: Option<&Value>) -> bool {
    if let Some(tags) = tags {
        let Some(arr) = tags.as_array() else {
            return false;
        };
        if arr.len() > 8 {
            return false;
        }
        if arr.iter().any(|t| match t.as_str() {
            Some(s) => s.trim().is_empty() || s.encode_utf16().count() > 32,
            None => true,
        }) {
            return false;
        }
    }
    if let Some(notes) = notes {
        match notes.as_str() {
            Some(s) if s.encode_utf16().count() <= 2000 => {}
            _ => return false,
        }
    }
    true
}

fn valid_recurring_expense(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    let id_ok = obj
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let desc_ok = obj
        .get("description")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 160);
    // Média de contas variáveis pode ter mais de dois decimais; a regra não tem
    // tela de correção, então o número antigo continua aceito como estava.
    let amount_ok = match obj.get("amount") {
        None => false,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n.is_finite() && n >= 0.0),
        amount => crate::record_rules::valid_finance_amount(amount),
    };
    let day_ok = obj
        .get("dayOfMonth")
        .and_then(Value::as_u64)
        .is_some_and(|d| (1..=31).contains(&d));
    let month_ok = |key: &str| -> bool {
        obj.get(key)
            .and_then(Value::as_str)
            .is_some_and(is_recurrence_month)
    };
    let start_ok = month_ok("startMonth");
    let end_ok = match obj.get("endMonth") {
        None => true,
        Some(Value::String(s)) if s.is_empty() => true,
        Some(_) => {
            month_ok("endMonth")
                && obj
                    .get("endMonth")
                    .and_then(Value::as_str)
                    .zip(obj.get("startMonth").and_then(Value::as_str))
                    .is_some_and(|(e, s)| e >= s)
        }
    };
    let active_ok = obj.get("active").is_some_and(Value::is_boolean);
    id_ok
        && desc_ok
        && amount_ok
        && day_ok
        && start_ok
        && end_ok
        && active_ok
        && valid_finance_organization(obj.get("tags"), None)
}

fn is_recurrence_month(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 7
        || bytes[4] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let month: u32 = match s.get(5..7).and_then(|m| m.parse().ok()) {
        Some(m) => m,
        None => return false,
    };
    (1..=12).contains(&month)
}

fn valid_import_rule(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    let id_ok = obj
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    let pattern_ok = obj
        .get("pattern")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty() && s.chars().count() <= 120);
    let direction = obj.get("direction").and_then(Value::as_str).unwrap_or("");
    let direction_ok = ["out", "in", "any"].contains(&direction);
    let link_id = obj.get("linkId").and_then(Value::as_str).unwrap_or("");
    let link_ok = link_id.chars().count() <= 160
        && (link_id.is_empty()
            || link_id == "office"
            || link_id
                .strip_prefix("process:")
                .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_whitespace))
            || link_id
                .strip_prefix("contact:")
                .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_whitespace)));
    let in_office_bad = direction == "in" && link_id == "office";
    if !(id_ok && pattern_ok && direction_ok && link_ok && !in_office_bad) {
        return false;
    }
    if !valid_finance_organization(obj.get("tags"), None) {
        return false;
    }
    let has_tags = obj
        .get("tags")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());
    !link_id.is_empty() || has_tags
}

fn valid_suspension(entry: &Value, index: usize) -> bool {
    // Forma do Senda (`normalizeSuspension`): datas válidas no calendário e
    // início não posterior ao fim; escopo/URL são normalizados na leitura.
    normalize_suspension(entry, index).is_some()
}

/// Verdadeiro para `AAAA-MM-DD` válida no calendário gregoriano.
pub fn is_date_only(s: &str) -> bool {
    is_valid_date_only(s)
}

/// Valida o estado completo.
pub fn validate_state_current(state: &Value) -> Result<ValidatedState> {
    validate_state(state, Some(CURRENT_SCHEMA_VERSION))
}

/// Valida o estado completo (espelho de `validateAppState` do Senda,
/// acrescido da rejeição de chaves perigosas em qualquer profundidade).
///
/// - schema futuro (`> 12`) ⇒ [`CoreError::FutureSchema`] (HTTP 422);
/// - com `expected` informado, schema abaixo do esperado é erro de migração
///   pendente; passe `None` para aceitar qualquer schema até o atual;
/// - coleções conhecidas devem ser arrays de até 100.000 itens;
/// - `calculations`: máx. 200 registros, cada um com até 150.000 caracteres;
/// - despesas operacionais, recorrentes e regras de importação seguem os
///   limites do formulário do Senda;
/// - lançamentos, financeiro aninhado, `leads` e o modelo de nomes seguem
///   [`crate::record_rules`].
pub fn validate_state(state: &Value, expected: Option<u32>) -> Result<ValidatedState> {
    let Some(obj) = state.as_object() else {
        return Err(CoreError::corrupted(
            "O estado da aplicação não é um objeto JSON válido.",
        ));
    };
    if let Some(path) = find_dangerous_key(state, "") {
        return Err(CoreError::corrupted(format!(
            "Chave perigosa rejeitada no estado: \"{path}\"."
        )));
    }
    let found = version_of(obj)?;
    if found > CURRENT_SCHEMA_VERSION {
        return Err(CoreError::FutureSchema {
            found,
            current: CURRENT_SCHEMA_VERSION,
        });
    }
    if let Some(exp) = expected {
        if found < exp {
            return Err(CoreError::corrupted(format!(
                "Schema desatualizado: encontrado {found}, esperado {exp}. Migração pendente."
            )));
        }
    }
    const OBJECT_RECORD_COLLECTIONS: [&str; 8] = [
        "processes",
        "tasks",
        "contacts",
        "intimations",
        "documents",
        "agenda",
        "audit",
        "sources",
    ];
    for col in ARRAY_COLLECTIONS {
        if let Some(v) = obj.get(col) {
            let Some(arr) = v.as_array() else {
                return Err(CoreError::corrupted(format!(
                    "Coleção corrompida: '{col}' deve ser um Array."
                )));
            };
            if arr.len() > MAX_COLLECTION_ITEMS {
                return Err(CoreError::corrupted(format!(
                    "Coleção '{col}' excede limite de segurança."
                )));
            }
            if OBJECT_RECORD_COLLECTIONS.contains(&col) && arr.iter().any(|item| !item.is_object())
            {
                return Err(CoreError::corrupted(format!(
                    "Coleção '{col}' contém item inválido (esperado objeto JSON)."
                )));
            }
        }
    }
    if let Some(expenses) = obj.get("officeExpenses").and_then(Value::as_array) {
        for expense in expenses {
            let valid_shape = expense.is_object()
                && expense
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
                && expense
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty())
                && crate::record_rules::valid_finance_amount(expense.get("amount"))
                && expense.get("amount").is_some()
                && expense
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|s| ["pendente", "pago", "reembolsado"].contains(&s));
            if !valid_shape {
                return Err(CoreError::corrupted("Despesa operacional inválida."));
            }
            if !valid_finance_organization(expense.get("tags"), expense.get("notes")) {
                return Err(CoreError::corrupted(
                    "Despesa operacional com etiquetas ou observações inválidas.",
                ));
            }
        }
    }
    crate::record_rules::check_records(obj).map_err(CoreError::corrupted)?;
    if let Some(rules) = obj.get("officeRecurringExpenses").and_then(Value::as_array) {
        if rules.len() > MAX_RECURRING_EXPENSES {
            return Err(CoreError::corrupted(format!(
                "Coleção 'officeRecurringExpenses' excede o limite de {MAX_RECURRING_EXPENSES} despesas recorrentes."
            )));
        }
        if rules.iter().any(|r| !valid_recurring_expense(r)) {
            return Err(CoreError::corrupted("Despesa recorrente inválida."));
        }
    }
    if let Some(rules) = obj.get("officeImportRules").and_then(Value::as_array) {
        if rules.len() > MAX_IMPORT_RULES {
            return Err(CoreError::corrupted(format!(
                "Coleção 'officeImportRules' excede o limite de {MAX_IMPORT_RULES} regras de importação."
            )));
        }
        if rules.iter().any(|r| !valid_import_rule(r)) {
            return Err(CoreError::corrupted(
                "Regra de importação financeira inválida.",
            ));
        }
    }
    if let Some(calcs) = obj.get("calculations").and_then(Value::as_array) {
        if calcs.len() > MAX_CALCULATIONS {
            return Err(CoreError::corrupted(format!(
                "Coleção 'calculations' excede o limite de {MAX_CALCULATIONS} cálculos salvos."
            )));
        }
        for record in calcs {
            validate_calculation_record(record).map_err(|e| match e {
                CoreError::Calculation(m) => CoreError::corrupted(m),
                other => other,
            })?;
        }
    }
    if let Some(intimations) = obj.get("intimations").and_then(Value::as_array) {
        for item in intimations {
            if let Some(status) = item.get("treatmentStatus").and_then(Value::as_str) {
                if TreatmentStatus::from_senda_str(status).is_none() {
                    return Err(CoreError::corrupted(format!(
                        "Estado de tratamento de publicação inválido: \"{status}\"."
                    )));
                }
            }
        }
    }
    if let Some(settings) = obj.get("settings") {
        if !settings.is_object() {
            return Err(CoreError::corrupted(
                "Configuração \"settings\" deve ser um objeto.",
            ));
        }
        if let Some(prefs) = settings.get("dashboardWidgets") {
            let known = [
                "attention",
                "metrics",
                "tasks",
                "widgets",
                "inbox",
                "insights",
            ];
            let valid = prefs.is_object()
                && prefs.get("enabled").is_some_and(Value::is_boolean)
                && prefs
                    .get("hidden")
                    .and_then(Value::as_array)
                    .is_some_and(|hidden| {
                        hidden.len() <= known.len()
                            && hidden
                                .iter()
                                .all(|id| id.as_str().is_some_and(|s| known.contains(&s)))
                    });
            if !valid {
                return Err(CoreError::corrupted(
                    "Configuração \"settings.dashboardWidgets\" inválida (preferência do painel).",
                ));
            }
        }
        if let Some(suspensions) = settings.get("suspensions") {
            let Some(arr) = suspensions.as_array() else {
                return Err(CoreError::corrupted(
                    "Configuração \"settings.suspensions\" deve ser um Array.",
                ));
            };
            if arr.len() > MAX_SUSPENSIONS {
                return Err(CoreError::corrupted(format!(
                    "Configuração \"settings.suspensions\" excede o limite de {MAX_SUSPENSIONS} registros."
                )));
            }
            if arr
                .iter()
                .enumerate()
                .any(|(index, e)| !valid_suspension(e, index))
            {
                return Err(CoreError::corrupted(
                    "Configuração \"settings.suspensions\" contém registro inválido (início/fim).",
                ));
            }
        }
    }
    if let Some(configuration) = obj.get("configuration") {
        if !configuration.is_object() {
            return Err(CoreError::corrupted(
                "Configuração \"configuration\" deve ser um objeto.",
            ));
        }
    }
    let data_version = obj
        .get("dataVersion")
        .and_then(Value::as_u64)
        .map(|v| v as u32)
        .unwrap_or(found);
    Ok(ValidatedState {
        schema_version: found,
        data_version,
    })
}
