//! Migrações determinísticas 1→12 do estado do ATRIUM.
//!
//! Espelho de `lib/state-migrations.mjs` do Senda (main `d1b2aa7`, v3.5.1),
//! com os passos `migrate1To2`…`migrate11To12`, validação final por
//! [`atrium_core::validate_state`] e aplicação de defaults seguros sem perda
//! nem duplicação.
//!
//! # Determinismo
//!
//! Os passos que no JS usam `Date.now()`/`new Date()`/`randomBytes(3)` para
//! preencher campos ausentes (`term-*`, `task-*`, `agenda-*`, `createdAt`,
//! `migratedAt` e auditoria de fusão do passo 10→11) recebem o instante pelo
//! [`MigrationContext`] (ISO 8601 UTC) e derivam sufixos de identificadores de
//! forma determinística a partir do contexto/índice. A mesma entrada com o
//! mesmo contexto produz sempre a mesma saída.
//!
//! # Limitações documentadas
//!
//! - A extração da chave legada de IA (`settings.geminiApiKey`) para o arquivo
//!   cifrado `ai-secrets.json` pertence ao servidor/segurança; o passo 5→6
//!   remove a chave do estado exatamente como o Senda (`migrate5To6`).
//! - O passo 10→11 reutiliza o motor de identidade/fusão de
//!   [`atrium_core::merge`], com wrapper local para a regra de conflito de
//!   tratamento do Senda (apenas timestamps cruzados preenchidos). Registros
//!   de publicação efetivamente fundidos são convertidos pelo tipo
//!   [`atrium_core::entities::Publicacao`] (campos desconhecidos preservados em
//!   `extra`, omissões de campos vazios/false normalizadas) e registros com
//!   tipos divergentes são normalizados antes do parse; registros não afetados
//!   permanecem byte a byte como no JSON de entrada. Registros que continuam
//!   não deserializáveis após a normalização ficam fora do backfill.
//! - O passo 10→11 gera IDs determinísticos de auditoria (em vez de
//!   `Date.now()`/`randomBytes` do JS); conflitos usam o mesmo hash
//!   determinístico do Senda.

use crate::error::{Result, StorageError};
use crate::time::parse_iso8601_ms;
use atrium_core::calendar::derive_publication_date;
use atrium_core::entities::{Publicacao, TreatmentStatus};
use atrium_core::merge::{choose_keeper, group_auto_merge, merge_pair, MergePlan};
use atrium_core::record_rules::normalize_legacy_records;
use atrium_core::state::validate_state;
use atrium_core::CoreError;
use atrium_security::sha256_hex;
use serde_json::{Map, Value};

pub use atrium_core::state::{CURRENT_DATA_VERSION, CURRENT_SCHEMA_VERSION};

/// Contexto determinístico para as migrações.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationContext {
    /// Versão do aplicativo gravada em `appVersion`.
    pub app_version: String,
    /// Instante fixo em ISO 8601 UTC (ex.: `2026-01-01T00:00:00.000Z`).
    pub now_iso: String,
    /// Instante fixo em milissegundos Unix (derivado de `now_iso`).
    pub now_ms: i64,
}

impl MigrationContext {
    /// Monta o contexto a partir da versão do app e do instante ISO.
    pub fn new(app_version: impl Into<String>, now_iso: impl Into<String>) -> Self {
        let now_iso = now_iso.into();
        let now_ms = parse_iso8601_ms(&now_iso).unwrap_or(0);
        Self {
            app_version: app_version.into(),
            now_iso,
            now_ms,
        }
    }

    fn now_date(&self) -> String {
        // Extração segura: `get(..10)` devolve `None` quando o índice 10 cai no
        // meio de um caractere multibyte, e o filtro ASCII garante que os
        // cortes internos de `is_valid_date_only` (`0..4`, `5..7`, `8..10`)
        // também estejam sempre em fronteiras válidas.
        let candidate = self
            .now_iso
            .get(..10)
            .filter(|slice| slice.bytes().all(|byte| byte.is_ascii()));
        match candidate {
            Some(date) if atrium_core::calendar::is_valid_date_only(date) => date.to_string(),
            _ => "1970-01-01".to_string(),
        }
    }
}

/// Resultado de [`run_state_migrations`].
#[derive(Debug, Clone, PartialEq)]
pub struct MigrationOutcome {
    /// Estado migrado (schema 12, defaults seguros aplicados).
    pub state: Value,
    /// `true` se ao menos uma transição foi aplicada.
    pub migrated: bool,
    /// Versão inicial detectada.
    pub from_version: u32,
    /// Versão final (12).
    pub to_version: u32,
    /// Passos aplicados no formato `1->2`, `2->3`, ...
    pub migrations_applied: Vec<String>,
}

// ---------------------------------------------------------------------------
// Helpers JSON com semântica JS mínima
// ---------------------------------------------------------------------------

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|v| v != 0.0),
        Value::String(text) => !text.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// `String(value ?? '')` aproximado para os tipos JSON usados nas migrações.
fn js_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| js_string(Some(item)))
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".to_string(),
    }
}

fn js_or_default_string(map: &mut Map<String, Value>, key: &str, default: &str) {
    let needs_default = !map.get(key).map(truthy).unwrap_or(false);
    if needs_default {
        map.insert(key.to_string(), Value::String(default.to_string()));
    }
}

fn js_or_null(map: &mut Map<String, Value>, key: &str) {
    let needs_null = !map.get(key).map(truthy).unwrap_or(false);
    if needs_null {
        map.insert(key.to_string(), Value::Null);
    }
}

fn ensure_array_field(map: &mut Map<String, Value>, key: &str) {
    if !map.get(key).is_some_and(Value::is_array) {
        map.insert(key.to_string(), Value::Array(Vec::new()));
    }
}

fn ensure_object_field(map: &mut Map<String, Value>, key: &str) {
    if !map.get(key).is_some_and(Value::is_object) {
        map.insert(key.to_string(), Value::Object(Map::new()));
    }
}

fn deterministic_hex(seed: &str, length: usize) -> String {
    let digest = sha256_hex(seed.as_bytes());
    digest.chars().take(length).collect()
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// Extrai a UF da OAB de um registro textual (primeiro token de UF válido,
/// delimitado por não-alfanuméricos, como `\b(AC|...|TO)\b` case-insensitive).
fn extract_oab_uf(registration: &str) -> String {
    const UF_LIST: [&str; 27] = [
        "AC", "AL", "AP", "AM", "BA", "CE", "DF", "ES", "GO", "MA", "MT", "MS", "MG", "PA", "PB",
        "PR", "PE", "PI", "RJ", "RN", "RS", "RO", "RR", "SC", "SP", "SE", "TO",
    ];
    let bytes = registration.as_bytes();
    let is_word = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    for index in 0..bytes.len() {
        if index + 2 > bytes.len() {
            break;
        }
        let left_ok = index == 0 || !is_word(bytes[index - 1]);
        let right_ok = index + 2 == bytes.len() || !is_word(bytes[index + 2]);
        if !left_ok || !right_ok {
            continue;
        }
        let candidate = [bytes[index], bytes[index + 1]];
        if !candidate.iter().all(u8::is_ascii_alphabetic) {
            continue;
        }
        let upper = format!(
            "{}{}",
            (candidate[0] as char).to_ascii_uppercase(),
            (candidate[1] as char).to_ascii_uppercase()
        );
        if UF_LIST.contains(&upper.as_str()) {
            return upper;
        }
    }
    String::new()
}

/// `true` quando `value` é o texto exato `expected` (comparação estrita JS).
fn is_exact_string(value: Option<&Value>, expected: &str) -> bool {
    matches!(value, Some(Value::String(text)) if text == expected)
}

// ---------------------------------------------------------------------------
// Migrações individuais
// ---------------------------------------------------------------------------

/// v1 → v2: normaliza termos monitorados (id, nome, registro, UF/número OAB,
/// ativo e principal).
pub fn migrate_1_to_2(old_state: &Value, context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_array_field(obj, "terms");
    if let Some(Value::Array(items)) = obj.get_mut("terms") {
        for (index, item) in items.iter_mut().enumerate() {
            if !item.is_object() {
                *item = Value::Object(Map::new());
            }
            let Some(term) = item.as_object_mut() else {
                continue;
            };
            if !term.get("id").map(truthy).unwrap_or(false) {
                term.insert(
                    "id".to_string(),
                    Value::String(format!("term-{}-{index}", context.now_ms)),
                );
            }
            js_or_default_string(term, "name", "Advogado(a) Titular");
            let registration = if term.get("registration").map(truthy).unwrap_or(false) {
                js_string(term.get("registration"))
            } else {
                "OAB/UF 000000".to_string()
            };
            term.insert(
                "registration".to_string(),
                Value::String(registration.clone()),
            );
            let needs_uf = !term.get("oabUf").map(truthy).unwrap_or(false)
                || is_exact_string(term.get("oabUf"), "UF");
            if needs_uf {
                let uf = extract_oab_uf(&registration);
                term.insert("oabUf".to_string(), Value::String(uf));
            }
            if !term.get("oabNumber").map(truthy).unwrap_or(false) {
                let digits: String = registration
                    .chars()
                    .filter(|character| character.is_ascii_digit())
                    .collect();
                let number = if !digits.is_empty() && digits != "000000" {
                    digits
                } else {
                    String::new()
                };
                term.insert("oabNumber".to_string(), Value::String(number));
            }
            let active = !matches!(term.get("active"), Some(Value::Bool(false)));
            term.insert("active".to_string(), Value::Bool(active));
            let primary = term.get("primary").map(truthy).unwrap_or(false);
            term.insert("primary".to_string(), Value::Bool(primary));
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(2));
    Ok(next)
}

fn official_sources() -> Vec<Value> {
    let sources = [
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
    ];
    sources
        .into_iter()
        .map(|(id, name, short, method, status, detail)| {
            let mut map = Map::new();
            map.insert("id".to_string(), Value::String(id.to_string()));
            map.insert("name".to_string(), Value::String(name.to_string()));
            map.insert("short".to_string(), Value::String(short.to_string()));
            map.insert("method".to_string(), Value::String(method.to_string()));
            map.insert("status".to_string(), Value::String(status.to_string()));
            map.insert("lastCheck".to_string(), Value::Null);
            map.insert("detail".to_string(), Value::String(detail.to_string()));
            Value::Object(map)
        })
        .collect()
}

/// v2 → v3: normaliza IDs de fontes (`djen`→`djen-cnj`,
/// `datajud`→`datajud-cnj`), garante as fontes oficiais e remove duplicatas.
pub fn migrate_2_to_3(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_array_field(obj, "sources");
    if let Some(Value::Array(sources)) = obj.get_mut("sources") {
        for source in sources.iter_mut() {
            let Some(map) = source.as_object_mut() else {
                continue;
            };
            if is_exact_string(map.get("id"), "djen") {
                map.insert("id".to_string(), Value::String("djen-cnj".to_string()));
            }
            if is_exact_string(map.get("id"), "datajud") {
                map.insert("id".to_string(), Value::String("datajud-cnj".to_string()));
            }
        }
        for official in official_sources() {
            let official_id = official.get("id").cloned().unwrap_or(Value::Null);
            let exists = sources.iter().any(|source| {
                source
                    .as_object()
                    .and_then(|map| map.get("id"))
                    .is_some_and(|id| id == &official_id)
            });
            if !exists {
                sources.push(official);
            }
        }
        let mut seen: Vec<String> = Vec::new();
        sources.retain(|source| {
            let Some(map) = source.as_object() else {
                return false;
            };
            let Some(id) = map.get("id") else {
                return false;
            };
            if !truthy(id) {
                return false;
            }
            let key = serde_json::to_string(id).unwrap_or_default();
            if seen.contains(&key) {
                return false;
            }
            seen.push(key);
            true
        });
    }
    obj.insert("schemaVersion".to_string(), Value::from(3));
    Ok(next)
}

/// v3 → v4: normaliza campos financeiros de processos
/// (`requisitionAmount`, `feeStatus`, `requisitionStatus`).
pub fn migrate_3_to_4(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_array_field(obj, "processes");
    if let Some(Value::Array(processes)) = obj.get_mut("processes") {
        for process in processes.iter_mut() {
            let Some(map) = process.as_object_mut() else {
                continue;
            };
            if !map.contains_key("requisitionAmount") {
                let value = match map.get("rpvAmount") {
                    Some(value) if !value.is_null() => value.clone(),
                    _ => match map.get("economicValue") {
                        Some(value) if !value.is_null() => value.clone(),
                        _ => Value::Null,
                    },
                };
                map.insert("requisitionAmount".to_string(), value);
            }
            for field in ["feeStatus", "requisitionStatus"] {
                if is_exact_string(map.get(field), "pago")
                    || is_exact_string(map.get(field), "quitado")
                {
                    map.insert(field.to_string(), Value::String("repassado".to_string()));
                }
            }
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(4));
    Ok(next)
}

/// v4 → v5: completa tarefas e agenda com defaults seguros e IDs estáveis.
pub fn migrate_4_to_5(old_state: &Value, context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_array_field(obj, "tasks");
    if let Some(Value::Array(tasks)) = obj.get_mut("tasks") {
        for (index, item) in tasks.iter_mut().enumerate() {
            if !item.is_object() {
                *item = Value::Object(Map::new());
            }
            let Some(task) = item.as_object_mut() else {
                continue;
            };
            if !task.get("id").map(truthy).unwrap_or(false) {
                let suffix = deterministic_hex(&format!("task:{}:{index}", context.now_ms), 6);
                task.insert(
                    "id".to_string(),
                    Value::String(format!("task-{}-{suffix}", context.now_ms)),
                );
            }
            js_or_default_string(task, "title", "Tarefa sem título");
            js_or_default_string(task, "status", "triagem");
            js_or_default_string(task, "priority", "normal");
            js_or_default_string(task, "responsible", "Advogado");
            js_or_default_string(task, "createdAt", &context.now_iso);
        }
    }
    ensure_array_field(obj, "agenda");
    let today = context.now_date();
    if let Some(Value::Array(agenda)) = obj.get_mut("agenda") {
        for (index, item) in agenda.iter_mut().enumerate() {
            if !item.is_object() {
                *item = Value::Object(Map::new());
            }
            let Some(appointment) = item.as_object_mut() else {
                continue;
            };
            if !appointment.get("id").map(truthy).unwrap_or(false) {
                let suffix = deterministic_hex(&format!("agenda:{}:{index}", context.now_ms), 6);
                appointment.insert(
                    "id".to_string(),
                    Value::String(format!("agenda-{}-{suffix}", context.now_ms)),
                );
            }
            js_or_default_string(appointment, "title", "Compromisso");
            js_or_default_string(appointment, "date", &today);
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(5));
    Ok(next)
}

/// v5 → v6: remove `settings.geminiApiKey` do estado durável e garante
/// coleções básicas.
pub fn migrate_5_to_6(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_object_field(obj, "settings");
    if let Some(Value::Object(settings)) = obj.get_mut("settings") {
        settings.remove("geminiApiKey");
    }
    for collection in ["contacts", "customPrompts", "customLinks", "intimations"] {
        ensure_array_field(obj, collection);
    }
    obj.insert("schemaVersion".to_string(), Value::from(6));
    Ok(next)
}

/// v6 → v7: inicializa catálogos de `configuration`, `audit` e
/// `migrationHistory`, além de `dataVersion`.
pub fn migrate_6_to_7(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_object_field(obj, "configuration");
    if let Some(Value::Object(configuration)) = obj.get_mut("configuration") {
        for key in [
            "taskDefinitions",
            "actionGroups",
            "actionTypes",
            "stages",
            "goals",
            "origins",
            "partners",
            "inboxSections",
            "notificationAssignments",
            "integrations",
            "sourceProducts",
            "users",
            "monitoredTerms",
        ] {
            if !configuration.get(key).is_some_and(Value::is_array) {
                configuration.insert(key.to_string(), Value::Array(Vec::new()));
            }
        }
    }
    ensure_array_field(obj, "audit");
    ensure_array_field(obj, "migrationHistory");
    obj.insert("schemaVersion".to_string(), Value::from(7));
    obj.insert("dataVersion".to_string(), Value::from(7));
    Ok(next)
}

/// v7 → v8: normaliza triagem de publicações
/// (`treatmentStatus` e metadados) preservando o texto original.
pub fn migrate_7_to_8(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração",
        ));
    };
    ensure_array_field(obj, "intimations");
    if let Some(Value::Array(items)) = obj.get_mut("intimations") {
        for item in items.iter_mut() {
            let Some(intimation) = item.as_object_mut() else {
                continue;
            };
            if !intimation
                .get("treatmentStatus")
                .map(truthy)
                .unwrap_or(false)
            {
                let status = intimation.get("status").and_then(Value::as_str);
                match status {
                    Some("arquivada") => {
                        intimation.insert(
                            "treatmentStatus".to_string(),
                            Value::String("discarded".to_string()),
                        );
                        js_or_null(intimation, "discardedAt");
                        if !intimation.get("discardedBy").map(truthy).unwrap_or(false) {
                            intimation.insert(
                                "discardedBy".to_string(),
                                Value::String("Sistema (Migração)".to_string()),
                            );
                        }
                    }
                    Some("prazo") | Some("tarefa") => {
                        intimation.insert(
                            "treatmentStatus".to_string(),
                            Value::String("treated".to_string()),
                        );
                        js_or_null(intimation, "treatedAt");
                        if !intimation.get("treatedBy").map(truthy).unwrap_or(false) {
                            intimation.insert(
                                "treatedBy".to_string(),
                                Value::String("Sistema (Migração)".to_string()),
                            );
                        }
                    }
                    _ => {
                        intimation.insert(
                            "treatmentStatus".to_string(),
                            Value::String("untreated".to_string()),
                        );
                    }
                }
            }
            for field in [
                "treatmentStartedAt",
                "treatmentStartedBy",
                "treatedAt",
                "treatedBy",
                "discardedAt",
                "discardedBy",
                "treatmentNote",
            ] {
                js_or_null(intimation, field);
            }
            if !intimation.get("linkedTaskIds").is_some_and(Value::is_array) {
                let linked = if intimation.get("linkedTaskId").map(truthy).unwrap_or(false) {
                    vec![intimation
                        .get("linkedTaskId")
                        .cloned()
                        .unwrap_or(Value::Null)]
                } else if intimation.get("taskId").map(truthy).unwrap_or(false) {
                    vec![intimation.get("taskId").cloned().unwrap_or(Value::Null)]
                } else {
                    Vec::new()
                };
                intimation.insert("linkedTaskIds".to_string(), Value::Array(linked));
            }
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(8));
    obj.insert("dataVersion".to_string(), Value::from(8));
    Ok(next)
}

/// v8 → v9: limpa timestamps fabricados pela migração legada (quando
/// autor é `Sistema (Migração)` e o instante é igual ao `publishedAt`).
pub fn migrate_8_to_9(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_array_field(obj, "intimations");
    if let Some(Value::Array(items)) = obj.get_mut("intimations") {
        for item in items.iter_mut() {
            let Some(intimation) = item.as_object_mut() else {
                continue;
            };
            let published = intimation.get("publishedAt").cloned();
            let treated_matches =
                is_exact_string(intimation.get("treatedBy"), "Sistema (Migração)")
                    && intimation.get("treatedAt").map(truthy).unwrap_or(false)
                    && intimation.get("treatedAt") == published.as_ref();
            if treated_matches {
                intimation.insert("treatedAt".to_string(), Value::Null);
            }
            let discarded_matches =
                is_exact_string(intimation.get("discardedBy"), "Sistema (Migração)")
                    && intimation.get("discardedAt").map(truthy).unwrap_or(false)
                    && intimation.get("discardedAt") == published.as_ref();
            if discarded_matches {
                intimation.insert("discardedAt".to_string(), Value::Null);
            }
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(9));
    obj.insert("dataVersion".to_string(), Value::from(9));
    Ok(next)
}

/// v9 → v10: inicializa metadados documentais oficiais sem inventar arquivos.
pub fn migrate_9_to_10(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    ensure_array_field(obj, "documents");
    let settings_invalid = !matches!(obj.get("settings"), Some(Value::Object(_)));
    if settings_invalid {
        obj.insert("settings".to_string(), Value::Object(Map::new()));
    }
    if let Some(Value::Object(settings)) = obj.get_mut("settings") {
        if !settings
            .get("documentNamingTemplate")
            .is_some_and(Value::is_string)
        {
            settings.insert(
                "documentNamingTemplate".to_string(),
                Value::String(String::new()),
            );
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(10));
    obj.insert("dataVersion".to_string(), Value::from(10));
    Ok(next)
}

// ---------------------------------------------------------------------------
// Backfill 10 → 11 (fusão de publicações duplicadas)
// ---------------------------------------------------------------------------

/// Ação de auditoria registrada por fusão de duplicatas.
pub const MERGE_ACTION: &str = "Publicações duplicadas fundidas";
/// Ação de auditoria registrada por conflito de tratamento/escopo.
pub const CONFLICT_ACTION: &str = "Publicações duplicadas com conflito de tratamento";

/// Resumo de uma fusão efetuada no backfill 10→11.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackfillMerge {
    /// Chave do registro mantido.
    pub keeper_id: String,
    /// Chave do registro absorvido como alias.
    pub loser_id: String,
    /// Motivo (`duplicate-identity`).
    pub reason: String,
    /// Fontes dos registros originais.
    pub sources: Vec<String>,
    /// Tarefas reapontadas para o keeper.
    pub rewritten_task_ids: Vec<String>,
}

/// Conflito que impediu a fusão automática.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackfillConflict {
    /// Chave do keeper candidato.
    pub keeper_id: String,
    /// Chave do perdedor candidato.
    pub loser_id: String,
    /// `scope-conflict` ou `treatment-conflict`.
    pub reason: String,
    /// Fontes dos registros.
    pub sources: Vec<String>,
}

/// Resultado do backfill de duplicatas.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackfillOutcome {
    /// `true` quando o estado foi alterado ou recebeu auditoria nova.
    pub changed: bool,
    /// Fusões efetuadas.
    pub merges: Vec<BackfillMerge>,
    /// Conflitos mantidos sem fusão.
    pub conflicts: Vec<BackfillConflict>,
    /// IDs de tarefas reapontadas (deduplicados).
    pub rewritten_task_ids: Vec<String>,
}

fn publicacao_source_label(record: &Publicacao) -> String {
    let external = if !record.external_id.is_empty() {
        record.external_id.as_str()
    } else {
        record.id.as_str()
    };
    if external.starts_with("djen:") || external.starts_with("intimation:djen:") {
        "djen".to_string()
    } else if external.starts_with("eproc:") || external.starts_with("intimation:eproc:") {
        "eproc".to_string()
    } else if external.starts_with("domicilio:") || external.starts_with("intimation:domicilio:") {
        "domicilio".to_string()
    } else if external.starts_with("pje:") || external.starts_with("intimation:pje:") {
        "pje".to_string()
    } else {
        let source = record.source.trim();
        if source.is_empty() {
            "desconhecida".to_string()
        } else {
            source.chars().take(40).collect()
        }
    }
}

fn publicacao_is_alias(record: &Publicacao) -> bool {
    record
        .merged_into
        .as_deref()
        .is_some_and(|value| !value.is_empty())
}

fn reference_keys(record: &Publicacao) -> Vec<String> {
    let mut keys = Vec::new();
    for value in [&record.id, &record.external_id] {
        let trimmed = value.trim();
        if !trimmed.is_empty() && !keys.iter().any(|key| key == trimmed) {
            keys.push(trimmed.to_string());
        }
    }
    keys
}

fn js_string_or_empty(value: &Value) -> String {
    if truthy(value) {
        js_string(Some(value))
    } else {
        String::new()
    }
}

/// Converte campos com tipos divergentes para o shape aceito por
/// [`Publicacao`] (semântica `String(...)`/`Boolean(...)` do backfill do
/// Senda), preservando campos desconhecidos em `extra`.
fn normalize_publicacao_input(raw: &Value) -> Value {
    let Some(map) = raw.as_object() else {
        return raw.clone();
    };
    let mut normalized = map.clone();
    const REQUIRED_STRINGS: [&str; 11] = [
        "id",
        "externalId",
        "type",
        "source",
        "title",
        "event",
        "text",
        "description",
        "process",
        "client",
        "publishedAt",
    ];
    for key in REQUIRED_STRINGS {
        if let Some(value) = normalized.get(key) {
            if !value.is_string() {
                let text = js_string_or_empty(value);
                normalized.insert(key.to_string(), Value::String(text));
            }
        }
    }
    const OPTIONAL_STRINGS: [&str; 29] = [
        "processId",
        "contactId",
        "disponibilizadoEm",
        "sourceReportedAt",
        "sourceCollectedAt",
        "createdAt",
        "updatedAt",
        "treatmentStartedAt",
        "treatmentStartedBy",
        "treatedAt",
        "treatedBy",
        "discardedAt",
        "discardedBy",
        "treatmentNote",
        "treatmentSource",
        "treatmentTaskId",
        "scope",
        "privateOwnerUserId",
        "ownerUserId",
        "mergedInto",
        "mergedAt",
        "mergeReason",
        "deadline",
        "fatalDeadline",
        "deadlineSource",
        "sourceReportedDeadlineAt",
        "sourceReportedDeadlineSource",
        "dataFinalCiencia",
        "noticeDeadlineAt",
    ];
    for key in OPTIONAL_STRINGS {
        if let Some(value) = normalized.get(key) {
            if !value.is_string() && !value.is_null() {
                let text = js_string(Some(value));
                normalized.insert(key.to_string(), Value::String(text));
            }
        }
    }
    if let Some(value) = normalized.get("treatmentStatus").cloned() {
        let text = if truthy(&value) {
            js_string(Some(&value))
        } else {
            "untreated".to_string()
        };
        let mapped = if TreatmentStatus::from_senda_str(&text).is_some() {
            text
        } else {
            // Status desconhecido no Senda é tratado como não pendente; aqui
            // vira `in_review` (não `untreated`) para preservar esse predicado
            // no motor de fusão tipado.
            "in_review".to_string()
        };
        normalized.insert("treatmentStatus".to_string(), Value::String(mapped));
    }
    for key in ["unread", "captureSuppressed", "restricted", "secrecy"] {
        if let Some(value) = normalized.get(key) {
            if !value.is_boolean() {
                let flag = truthy(value);
                normalized.insert(key.to_string(), Value::Bool(flag));
            }
        }
    }
    for key in ["linkedTaskIds", "sourceAliases"] {
        if let Some(value) = normalized.get(key).cloned() {
            let mapped = match value {
                Value::Array(items) => items
                    .iter()
                    .filter(|item| truthy(item))
                    .map(|item| Value::String(js_string(Some(item))))
                    .collect(),
                _ => Vec::new(),
            };
            normalized.insert(key.to_string(), Value::Array(mapped));
        }
    }
    for key in ["linkedWorkActions", "workNotes"] {
        if let Some(value) = normalized.get(key) {
            if !value.is_array() {
                normalized.insert(key.to_string(), Value::Array(Vec::new()));
            }
        }
    }
    Value::Object(normalized)
}

/// `hasValue` do motor do Senda para campos de tratamento (não vazio).
fn has_treatment_value(value: Option<&str>) -> bool {
    matches!(value, Some(text) if !text.is_empty())
}

/// Conflito de tratamento do Senda: apenas timestamps cruzados preenchidos
/// (`treatedAt` do keeper × `discardedAt` do perdedor, ou vice-versa).
fn senda_treatment_conflict(keeper: &Publicacao, loser: &Publicacao) -> bool {
    (has_treatment_value(keeper.treated_at.as_deref())
        && has_treatment_value(loser.discarded_at.as_deref()))
        || (has_treatment_value(keeper.discarded_at.as_deref())
            && has_treatment_value(loser.treated_at.as_deref()))
}

fn latest_treatment_timestamp_ms(record: &Publicacao) -> i64 {
    [
        record.treated_at.as_deref(),
        record.discarded_at.as_deref(),
        record.treatment_started_at.as_deref(),
    ]
    .into_iter()
    .flatten()
    .filter_map(parse_iso8601_ms)
    .max()
    .unwrap_or(0)
}

/// Reaplica a escolha de tratamento do Senda (`applyTreatment`) quando o core
/// recusa `treated` × `discarded` apenas por status, sem timestamps cruzados.
fn apply_senda_treatment_override(
    merged: &mut Publicacao,
    keeper: &Publicacao,
    loser: &Publicacao,
) {
    let keeper_event = latest_treatment_timestamp_ms(keeper);
    let loser_event = latest_treatment_timestamp_ms(loser);
    let loser_wins = if loser_event > 0 && (keeper_event == 0 || loser_event > keeper_event) {
        true
    } else if keeper_event == 0 && loser_event == 0 {
        keeper.treatment_status == TreatmentStatus::Untreated
            && loser.treatment_status != TreatmentStatus::Untreated
    } else {
        false
    };
    let winner = if loser_wins { loser } else { keeper };
    merged.treatment_status = winner.treatment_status;
    merged.treated_at = winner.treated_at.clone();
    merged.treated_by = winner.treated_by.clone();
    merged.discarded_at = winner.discarded_at.clone();
    merged.discarded_by = winner.discarded_by.clone();
    merged.treatment_started_at = winner.treatment_started_at.clone();
    merged.treatment_started_by = winner.treatment_started_by.clone();
    merged.treatment_source = winner.treatment_source.clone();
    merged.treatment_task_id = winner.treatment_task_id.clone();
}

/// Fusão alinhada ao Senda: conflito só com timestamps cruzados; o core
/// (`atrium-core`) ainda considera `treated` × `discarded` por status, então
/// nesse caso retentamos com status neutralizados e restauramos o tratamento
/// conforme `applyTreatment` do Senda. Nenhum outro crate é alterado.
fn merge_pair_senda_compat(
    keeper: &Publicacao,
    loser: &Publicacao,
    now_iso: &str,
) -> std::result::Result<MergePlan, CoreError> {
    if senda_treatment_conflict(keeper, loser) {
        return Err(CoreError::MergeConflict(
            "Tratamento divergente (tratada × descartada) impede a fusão automática.".to_string(),
        ));
    }
    match merge_pair(keeper, loser, now_iso) {
        Ok(plan) => Ok(plan),
        Err(CoreError::MergeConflict(message)) if message.contains("Tratamento divergente") => {
            let mut keeper_core = keeper.clone();
            keeper_core.treatment_status = TreatmentStatus::Untreated;
            let mut loser_core = loser.clone();
            loser_core.treatment_status = TreatmentStatus::Untreated;
            match merge_pair(&keeper_core, &loser_core, now_iso) {
                Ok(mut plan) => {
                    apply_senda_treatment_override(&mut plan.merged, keeper, loser);
                    Ok(plan)
                }
                Err(other) => Err(other),
            }
        }
        Err(other) => Err(other),
    }
}

fn audit_known_ids(audit: &[Value]) -> Vec<String> {
    audit
        .iter()
        .filter_map(|entry| entry.as_object().and_then(|map| map.get("id")))
        .filter(|id| truthy(id))
        .map(|id| serde_json::to_string(id).unwrap_or_default())
        .collect()
}

fn make_audit_entry(id: String, at: &str, action: &str, detail: String, actor: &str) -> Value {
    let mut map = Map::new();
    map.insert("id".to_string(), Value::String(id));
    map.insert("at".to_string(), Value::String(at.to_string()));
    map.insert("action".to_string(), Value::String(action.to_string()));
    map.insert(
        "detail".to_string(),
        Value::String(truncate_chars(&detail, 500)),
    );
    map.insert(
        "actor".to_string(),
        Value::String(truncate_chars(actor, 100)),
    );
    Value::Object(map)
}

/// Backfill idempotente de publicações duplicadas pré-existentes (passo
/// v10→v11), reutilizando identidade/fusão de [`atrium_core::merge`].
///
/// Nada é removido fisicamente: o perdedor vira alias reversível
/// (`mergedInto`). Tarefas (`intimationId`, `sourceIntimationId`,
/// `publicationId`) são reapontadas para o keeper; conflitos de tratamento
/// viram pendência de auditoria determinística.
pub fn backfill_duplicate_intimations(
    state: &mut Value,
    now_iso: &str,
    actor: &str,
) -> Result<BackfillOutcome> {
    let Some(obj) = state.as_object_mut() else {
        return Ok(BackfillOutcome::default());
    };
    let raw_intimations = match obj.get("intimations") {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    if raw_intimations.len() < 2 {
        return Ok(BackfillOutcome::default());
    }

    let mut records: Vec<Publicacao> = Vec::with_capacity(raw_intimations.len());
    let mut parseable: Vec<bool> = Vec::with_capacity(raw_intimations.len());
    for raw in &raw_intimations {
        let normalized = normalize_publicacao_input(raw);
        match serde_json::from_value::<Publicacao>(normalized) {
            Ok(record) => {
                records.push(record);
                parseable.push(true);
            }
            Err(_) => {
                records.push(Publicacao::default());
                parseable.push(false);
            }
        }
    }
    let groups = group_auto_merge(&records);
    if groups.is_empty() {
        return Ok(BackfillOutcome::default());
    }

    let mut tasks: Vec<Value> = match obj.get("tasks") {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut replacements: Vec<Option<Value>> = vec![None; raw_intimations.len()];
    let mut merges: Vec<BackfillMerge> = Vec::new();
    let mut conflicts: Vec<BackfillConflict> = Vec::new();
    let mut rewritten_task_ids: Vec<String> = Vec::new();

    for group in groups {
        let mut keeper_index: Option<usize> = None;
        for &index in &group.member_indices {
            if !parseable.get(index).copied().unwrap_or(false) {
                continue;
            }
            let Some(record) = records.get(index) else {
                continue;
            };
            if publicacao_is_alias(record) || record.capture_suppressed {
                continue;
            }
            match keeper_index {
                None => keeper_index = Some(index),
                Some(current) => {
                    let Some(current_record) = records.get(current) else {
                        continue;
                    };
                    if let Some(chosen) = choose_keeper(current_record, record) {
                        if std::ptr::eq(chosen, record) {
                            keeper_index = Some(index);
                        }
                    }
                }
            }
        }
        let Some(keeper_origin_index) = keeper_index else {
            continue;
        };
        let Some(keeper_origin) = records.get(keeper_origin_index) else {
            continue;
        };
        let keeper_origin_label = publicacao_source_label(keeper_origin);
        let mut keeper = keeper_origin.clone();
        let mut merged_in_group = false;

        for &index in &group.member_indices {
            if index == keeper_origin_index {
                continue;
            }
            if !parseable.get(index).copied().unwrap_or(false) {
                continue;
            }
            let Some(loser) = records.get(index) else {
                continue;
            };
            if publicacao_is_alias(loser) {
                continue;
            }
            match merge_pair_senda_compat(&keeper, loser, now_iso) {
                Ok(plan) => {
                    merged_in_group = true;
                    let Some(raw_loser) = raw_intimations.get(index) else {
                        continue;
                    };
                    let mut alias_map = match raw_loser.as_object() {
                        Some(map) => map.clone(),
                        None => Map::new(),
                    };
                    alias_map.insert(
                        "mergedInto".to_string(),
                        Value::String(plan.alias.merged_into.clone()),
                    );
                    alias_map.insert(
                        "mergedAt".to_string(),
                        Value::String(plan.alias.merged_at.clone()),
                    );
                    alias_map.insert(
                        "mergeReason".to_string(),
                        Value::String(plan.alias.reason.clone()),
                    );
                    alias_map.insert(
                        "sourceAliases".to_string(),
                        serde_json::to_value(&plan.alias.source_aliases).map_err(|error| {
                            StorageError::corrupted(format!(
                                "Falha ao serializar aliases de publicação: {error}"
                            ))
                        })?,
                    );
                    replacements[index] = Some(Value::Object(alias_map));

                    let loser_keys = reference_keys(loser);
                    let keeper_key = {
                        let key = plan.merged.record_key();
                        if key.trim().is_empty() {
                            plan.alias.merged_into.clone()
                        } else {
                            key
                        }
                    };
                    let mut rewritten_here: Vec<String> = Vec::new();
                    for task in tasks.iter_mut() {
                        let Some(task_map) = task.as_object_mut() else {
                            continue;
                        };
                        let mut matched = false;
                        for field in ["intimationId", "sourceIntimationId", "publicationId"] {
                            let reference = task_map
                                .get(field)
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .unwrap_or("");
                            if !reference.is_empty()
                                && loser_keys.iter().any(|key| key == reference)
                            {
                                task_map
                                    .insert(field.to_string(), Value::String(keeper_key.clone()));
                                matched = true;
                            }
                        }
                        if !matched {
                            continue;
                        }
                        let task_id_value = task_map.get("id");
                        if task_id_value.map(truthy).unwrap_or(false) {
                            let task_id = js_string(task_id_value);
                            if !task_id.is_empty()
                                && !rewritten_here.iter().any(|id| id == &task_id)
                            {
                                rewritten_here.push(task_id.clone());
                            }
                            if !task_id.is_empty()
                                && !rewritten_task_ids.iter().any(|id| id == &task_id)
                            {
                                rewritten_task_ids.push(task_id);
                            }
                        }
                    }
                    let mut merged_keeper = plan.merged;
                    if !rewritten_here.is_empty() {
                        let mut linked = merged_keeper.linked_task_ids.clone();
                        for task_id in &rewritten_here {
                            if !linked.iter().any(|id| id == task_id) {
                                linked.push(task_id.clone());
                            }
                        }
                        merged_keeper.linked_task_ids = linked;
                        let has_task_id = merged_keeper
                            .extra
                            .get("taskId")
                            .map(truthy)
                            .unwrap_or(false);
                        if !has_task_id {
                            if let Some(first) = rewritten_here.first() {
                                merged_keeper
                                    .extra
                                    .insert("taskId".to_string(), Value::String(first.clone()));
                            }
                        }
                    }
                    merges.push(BackfillMerge {
                        keeper_id: keeper_key,
                        loser_id: plan.alias.loser_key.clone(),
                        reason: plan.alias.reason.clone(),
                        sources: vec![keeper_origin_label.clone(), publicacao_source_label(loser)],
                        rewritten_task_ids: rewritten_here,
                    });
                    keeper = merged_keeper;
                }
                Err(CoreError::MergeConflict(message)) => {
                    let reason = if message.contains("Escopo") {
                        "scope-conflict"
                    } else {
                        "treatment-conflict"
                    };
                    conflicts.push(BackfillConflict {
                        keeper_id: keeper.record_key(),
                        loser_id: loser.record_key(),
                        reason: reason.to_string(),
                        sources: vec![
                            publicacao_source_label(&keeper),
                            publicacao_source_label(loser),
                        ],
                    });
                }
                Err(_) => {}
            }
        }
        if merged_in_group && keeper != *keeper_origin {
            let value = serde_json::to_value(&keeper).map_err(|error| {
                StorageError::corrupted(format!("Falha ao serializar publicação fundida: {error}"))
            })?;
            replacements[keeper_origin_index] = Some(value);
        }
    }

    let mut audit: Vec<Value> = match obj.get("audit") {
        Some(Value::Array(items)) => items.clone(),
        _ => Vec::new(),
    };
    let mut known_ids = audit_known_ids(&audit);
    let mut pending_audit: Vec<Value> = Vec::new();
    let now_ms = parse_iso8601_ms(now_iso).unwrap_or(0);
    let actor_name = if actor.is_empty() { "Sistema" } else { actor };
    for (index, merge) in merges.iter().enumerate() {
        let suffix = deterministic_hex(
            &format!(
                "merge:{now_iso}:{index}:{}:{}",
                merge.keeper_id, merge.loser_id
            ),
            8,
        );
        let detail = format!(
            "Oficial {} absorveu {} (fontes {}; motivo {})",
            merge.keeper_id,
            merge.loser_id,
            merge.sources.join("+"),
            merge.reason
        );
        pending_audit.push(make_audit_entry(
            format!("aud-merge-{now_ms}-{index}-{suffix}"),
            now_iso,
            MERGE_ACTION,
            detail,
            actor_name,
        ));
    }
    for conflict in &conflicts {
        let hash = sha256_hex(format!("{}|{}", conflict.keeper_id, conflict.loser_id).as_bytes());
        let id = format!("aud-merge-conflict-{}", &hash[..24.min(hash.len())]);
        let key = serde_json::to_string(&Value::String(id.clone())).unwrap_or_default();
        if known_ids.iter().any(|known| known == &key) {
            continue;
        }
        known_ids.push(key);
        let detail = format!(
            "Revisão manual necessária: {} × {} (fontes {}; motivo {})",
            conflict.keeper_id,
            conflict.loser_id,
            conflict.sources.join("+"),
            conflict.reason
        );
        pending_audit.push(make_audit_entry(
            id,
            now_iso,
            CONFLICT_ACTION,
            detail,
            actor_name,
        ));
    }

    let changed = !merges.is_empty();
    if !changed && pending_audit.is_empty() {
        return Ok(BackfillOutcome {
            changed: false,
            merges,
            conflicts,
            rewritten_task_ids,
        });
    }
    if changed {
        let next_intimations: Vec<Value> = raw_intimations
            .iter()
            .enumerate()
            .map(|(index, raw)| {
                replacements
                    .get(index)
                    .cloned()
                    .flatten()
                    .unwrap_or_else(|| raw.clone())
            })
            .collect();
        obj.insert("intimations".to_string(), Value::Array(next_intimations));
        obj.insert("tasks".to_string(), Value::Array(tasks));
    }
    let had_pending_audit = !pending_audit.is_empty();
    if had_pending_audit {
        pending_audit.append(&mut audit);
        pending_audit.truncate(1000);
        obj.insert("audit".to_string(), Value::Array(pending_audit));
    }
    Ok(BackfillOutcome {
        changed: changed || had_pending_audit,
        merges,
        conflicts,
        rewritten_task_ids,
    })
}

/// v10 → v11: backfill de publicações duplicadas (aliases reversíveis,
/// reapontamento de tarefas e auditoria determinística).
pub fn migrate_10_to_11(old_state: &Value, context: &MigrationContext) -> Result<Value> {
    if !old_state.is_object() {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    }
    let mut next = old_state.clone();
    backfill_duplicate_intimations(&mut next, &context.now_iso, "Sistema (Migração)")?;
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    obj.insert("schemaVersion".to_string(), Value::from(11));
    obj.insert("dataVersion".to_string(), Value::from(11));
    Ok(next)
}

/// v11 → v12: separa disponibilização de publicação nas intimações DJEN.
///
/// `disponibilizadoEm` preserva a data da fonte e `publishedAt` passa a ser o
/// primeiro dia útil seguinte (Lei 11.419/2006, art. 4º, §3º; CPC, art. 224,
/// §2º; Res. CNJ 455/2022, art. 11, §3º), usando
/// [`atrium_core::calendar::derive_publication_date`]. Registros de outras
/// fontes não são tocados.
pub fn migrate_11_to_12(old_state: &Value, _context: &MigrationContext) -> Result<Value> {
    let mut next = old_state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    if let Some(Value::Array(items)) = obj.get_mut("intimations") {
        for item in items.iter_mut() {
            let Some(intimation) = item.as_object_mut() else {
                continue;
            };
            let external_id = {
                let raw = intimation
                    .get("externalId")
                    .filter(|value| truthy(value))
                    .or_else(|| intimation.get("id").filter(|value| truthy(value)));
                js_string(raw)
            };
            let is_djen = is_exact_string(intimation.get("type"), "djen")
                || external_id.starts_with("djen:")
                || external_id.starts_with("intimation:djen:");
            if !is_djen {
                continue;
            }
            let available_raw = {
                let raw = intimation
                    .get("disponibilizadoEm")
                    .filter(|value| truthy(value))
                    .or_else(|| intimation.get("publishedAt").filter(|value| truthy(value)));
                js_string(raw)
            };
            let available_at: String = available_raw.chars().take(10).collect();
            if let Some(derived) = derive_publication_date(&available_at) {
                if !derived.available_at.is_empty() {
                    intimation.insert(
                        "disponibilizadoEm".to_string(),
                        Value::String(derived.available_at),
                    );
                }
                if !derived.published_at.is_empty() {
                    intimation.insert(
                        "publishedAt".to_string(),
                        Value::String(derived.published_at),
                    );
                }
            }
        }
    }
    obj.insert("schemaVersion".to_string(), Value::from(12));
    obj.insert("dataVersion".to_string(), Value::from(12));
    Ok(next)
}

// ---------------------------------------------------------------------------
// Executor e defaults seguros
// ---------------------------------------------------------------------------

fn parse_state_version_for_migration(value: &Value) -> Result<u32> {
    let Some(obj) = value.as_object() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    let raw = obj
        .get("schemaVersion")
        .filter(|value| !value.is_null())
        .or_else(|| obj.get("version").filter(|value| !value.is_null()));
    let Some(raw) = raw else {
        return Ok(1);
    };
    let parsed = match raw {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => {
            if text.trim().is_empty() {
                Some(0.0)
            } else {
                text.trim().parse::<f64>().ok()
            }
        }
        _ => None,
    };
    let Some(parsed) = parsed else {
        return Err(StorageError::corrupted(format!(
            "Versão de schema inválida para migração: \"{}\".",
            js_string(Some(raw))
        )));
    };
    if !parsed.is_finite() || parsed < 0.0 || parsed.fract() != 0.0 || parsed > f64::from(u32::MAX)
    {
        return Err(StorageError::corrupted(format!(
            "Versão de schema inválida para migração: \"{}\".",
            js_string(Some(raw))
        )));
    }
    let found = parsed as u32;
    Ok(if found == 0 { 1 } else { found })
}

fn migration_step(version: u32) -> Option<fn(&Value, &MigrationContext) -> Result<Value>> {
    match version {
        1 => Some(migrate_1_to_2),
        2 => Some(migrate_2_to_3),
        3 => Some(migrate_3_to_4),
        4 => Some(migrate_4_to_5),
        5 => Some(migrate_5_to_6),
        6 => Some(migrate_6_to_7),
        7 => Some(migrate_7_to_8),
        8 => Some(migrate_8_to_9),
        9 => Some(migrate_9_to_10),
        10 => Some(migrate_10_to_11),
        11 => Some(migrate_11_to_12),
        _ => None,
    }
}

/// Aplica defaults seguros sem perda nem duplicação (espelho de
/// `applySafeDefaults` do Senda).
///
/// Garante `settings` com defaults de identidade/escritório, normaliza
/// `configuration.notificationAssignments.responsibles`, injeta a integração
/// INPI/RPI quando há integrações sem ela, garante termo monitorado e fontes
/// padrão quando vazios e inicializa arrays documentais/calculos.
pub fn apply_safe_defaults(state: &Value) -> Result<Value> {
    let mut next = state.clone();
    let Some(obj) = next.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado da aplicação inválido para defaults seguros.",
        ));
    };

    if let Some(configuration) = obj.get_mut("configuration").and_then(Value::as_object_mut) {
        if let Some(Value::Array(assignments)) = configuration.get_mut("notificationAssignments") {
            for assignment in assignments.iter_mut() {
                let Some(map) = assignment.as_object_mut() else {
                    continue;
                };
                let responsibles: Vec<Value> = match map.get("responsibles") {
                    Some(Value::Array(items)) => items
                        .iter()
                        .map(|item| match item {
                            Value::Null => String::new(),
                            other => js_string(Some(other)).trim().to_string(),
                        })
                        .filter(|item| !item.is_empty())
                        .map(Value::String)
                        .collect(),
                    Some(Value::String(text)) => text
                        .split([',', ';'])
                        .map(str::trim)
                        .filter(|item| !item.is_empty())
                        .map(|item| Value::String(item.to_string()))
                        .collect(),
                    _ => Vec::new(),
                };
                map.insert("responsibles".to_string(), Value::Array(responsibles));
            }
        }
        if let Some(Value::Array(integrations)) = configuration.get_mut("integrations") {
            if !integrations.is_empty() {
                let has_inpi = integrations.iter().any(|item| {
                    let name = item
                        .as_object()
                        .and_then(|map| map.get("name"))
                        .map(|value| js_string(Some(value)))
                        .unwrap_or_default()
                        .to_lowercase();
                    name.contains("inpi") || name.contains("rpi") || name.contains("marcas")
                });
                if !has_inpi {
                    let mut inpi = Map::new();
                    inpi.insert(
                        "name".to_string(),
                        Value::String("INPI / RPI Marcas".to_string()),
                    );
                    inpi.insert("status".to_string(), Value::String("Ativo".to_string()));
                    inpi.insert(
                        "method".to_string(),
                        Value::String("Varredura Semanal RPI (Terças)".to_string()),
                    );
                    inpi.insert(
                        "syncFrequency".to_string(),
                        Value::String("weekly".to_string()),
                    );
                    inpi.insert(
                        "notes".to_string(),
                        Value::String(
                            "Monitoramento semanal de marcas na Revista da Propriedade Industrial"
                                .to_string(),
                        ),
                    );
                    integrations.push(Value::Object(inpi));
                }
            }
        }
    }

    let terms_empty = match obj.get("terms") {
        Some(Value::Array(items)) => items.is_empty(),
        _ => true,
    };
    if terms_empty {
        let mut term = Map::new();
        term.insert(
            "id".to_string(),
            Value::String("term-principal".to_string()),
        );
        term.insert(
            "name".to_string(),
            Value::String("Advogado(a) Monitorado(a)".to_string()),
        );
        term.insert(
            "registration".to_string(),
            Value::String("OAB/UF 000000".to_string()),
        );
        term.insert("oabNumber".to_string(), Value::String(String::new()));
        term.insert("oabUf".to_string(), Value::String(String::new()));
        term.insert("active".to_string(), Value::Bool(true));
        term.insert("primary".to_string(), Value::Bool(true));
        obj.insert("terms".to_string(), Value::Array(vec![Value::Object(term)]));
    }

    if let Some(Value::Array(items)) = obj.get_mut("sources") {
        items.retain(Value::is_object);
    }
    let sources_empty = match obj.get("sources") {
        Some(Value::Array(items)) => items.is_empty(),
        _ => true,
    };
    if sources_empty {
        obj.insert("sources".to_string(), Value::Array(official_sources()));
    }

    if !obj.get("settings").is_some_and(Value::is_object) {
        obj.insert("settings".to_string(), Value::Object(Map::new()));
    }
    if let Some(settings) = obj.get_mut("settings").and_then(Value::as_object_mut) {
        if !settings
            .get("documentNamingTemplate")
            .is_some_and(Value::is_string)
        {
            settings.insert(
                "documentNamingTemplate".to_string(),
                Value::String(String::new()),
            );
        }
        if !settings.contains_key("documentLetterhead") {
            settings.insert("documentLetterhead".to_string(), Value::Null);
        }
        let defaults: [(&str, Value); 14] = [
            ("officeName", Value::String("Meu Escritório".to_string())),
            (
                "officeSlogan",
                Value::String("Sociedade de Advogados".to_string()),
            ),
            (
                "lawyerName",
                Value::String("Advogado(a) Titular".to_string()),
            ),
            ("lawyerOab", Value::String("OAB/UF 000000".to_string())),
            ("lawyerCpfCnpj", Value::String(String::new())),
            ("lawyerEmail", Value::String(String::new())),
            ("lawyerPhone", Value::String(String::new())),
            ("lawyerAddress", Value::String(String::new())),
            ("externalCalendarUrl", Value::String(String::new())),
            ("demoMode", Value::Bool(false)),
            ("calendarConfigured", Value::Bool(false)),
            ("collectorConfigured", Value::Bool(false)),
            ("dismissedBanner", Value::Bool(false)),
            ("suspensions", Value::Array(Vec::new())),
        ];
        for (key, value) in defaults {
            if !settings.contains_key(key) {
                settings.insert(key.to_string(), value);
            }
        }
    }
    if !obj.get("configuration").is_some_and(Value::is_object) {
        obj.insert("configuration".to_string(), Value::Object(Map::new()));
    }
    if let Some(configuration) = obj.get_mut("configuration").and_then(Value::as_object_mut) {
        for key in [
            "taskDefinitions",
            "actionGroups",
            "actionTypes",
            "stages",
            "goals",
            "origins",
            "partners",
            "inboxSections",
            "notificationAssignments",
            "integrations",
            "sourceProducts",
            "users",
            "monitoredTerms",
        ] {
            if !configuration.get(key).is_some_and(Value::is_array) {
                configuration.insert(key.to_string(), Value::Array(Vec::new()));
            }
        }
    }
    for collection in ["documents", "documentTemplates", "calculations"] {
        if !obj.get(collection).is_some_and(Value::is_array) {
            obj.insert(collection.to_string(), Value::Array(Vec::new()));
        }
    }
    for collection in [
        "processes",
        "tasks",
        "contacts",
        "intimations",
        "documents",
        "agenda",
        "audit",
        "sources",
    ] {
        if let Some(Value::Array(items)) = obj.get_mut(collection) {
            items.retain(Value::is_object);
        }
    }
    Ok(next)
}

/// Executa as migrações determinísticas até o schema 12 e valida o resultado.
///
/// - Schema futuro (`> 12`) ⇒ [`StorageError::FutureSchema`] (HTTP 422).
/// - Aplica `migrationHistory` com `{ from, to, at, applied }` e `migratedAt`.
/// - Valida com [`atrium_core::validate_state`] exigindo schema 12.
/// - Aplica [`apply_safe_defaults`] imediatamente antes de devolver.
pub fn run_state_migrations(
    initial_state: &Value,
    app_version: &str,
    now_iso: &str,
) -> Result<MigrationOutcome> {
    if !initial_state.is_object() {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    }
    let context = MigrationContext::new(app_version, now_iso.to_string());
    let mut state = initial_state.clone();
    let start_version = parse_state_version_for_migration(&state)?;
    let mut current_version = start_version;
    if current_version > CURRENT_SCHEMA_VERSION {
        return Err(StorageError::FutureSchema {
            found: current_version,
            current: CURRENT_SCHEMA_VERSION,
        });
    }
    let mut applied: Vec<String> = Vec::new();
    while current_version < CURRENT_SCHEMA_VERSION {
        let Some(step) = migration_step(current_version) else {
            return Err(StorageError::corrupted(format!(
                "Migration não registrada para transição do schema {current_version}."
            )));
        };
        let next_version = current_version + 1;
        state = step(&state, &context)?;
        applied.push(format!("{current_version}->{next_version}"));
        let found = state
            .get("schemaVersion")
            .and_then(Value::as_f64)
            .map(|value| value as i64);
        if found != Some(i64::from(next_version)) {
            let found_label = found
                .map(|value| value.to_string())
                .unwrap_or_else(|| js_string(state.get("schemaVersion")));
            return Err(StorageError::corrupted(format!(
                "Migration {found_label}->{next_version} falhou ao atualizar schemaVersion."
            )));
        }
        current_version = next_version;
    }

    let Some(obj) = state.as_object_mut() else {
        return Err(StorageError::corrupted(
            "Estado inicial inválido para migração.",
        ));
    };
    obj.insert(
        "appVersion".to_string(),
        Value::String(app_version.to_string()),
    );
    obj.insert(
        "schemaVersion".to_string(),
        Value::from(CURRENT_SCHEMA_VERSION),
    );
    obj.insert("dataVersion".to_string(), Value::from(CURRENT_DATA_VERSION));
    obj.insert("migratedAt".to_string(), Value::String(now_iso.to_string()));
    ensure_array_field(obj, "migrationHistory");
    if !applied.is_empty() {
        if let Some(Value::Array(history)) = obj.get_mut("migrationHistory") {
            let mut entry = Map::new();
            entry.insert("from".to_string(), Value::from(start_version));
            entry.insert("to".to_string(), Value::from(CURRENT_SCHEMA_VERSION));
            entry.insert("at".to_string(), Value::String(now_iso.to_string()));
            entry.insert(
                "applied".to_string(),
                Value::Array(applied.iter().cloned().map(Value::String).collect()),
            );
            history.push(Value::Object(entry));
        }
    }
    normalize_legacy_records(&mut state);
    state = apply_safe_defaults(&state)?;
    validate_state(&state, Some(CURRENT_SCHEMA_VERSION)).map_err(StorageError::from_core)?;
    Ok(MigrationOutcome {
        state,
        migrated: !applied.is_empty(),
        from_version: start_version,
        to_version: CURRENT_SCHEMA_VERSION,
        migrations_applied: applied,
    })
}
