//! Registros de cálculo salvo: validação, sanitização e compactação.
//!
//! Espelha `lib/calc/persistence.mjs` e o contrato de estado schema 12:
//! - no máximo [`MAX_CALCULATIONS`] registros;
//! - cada registro serializado tem no máximo [`MAX_RECORD_CHARS`] caracteres;
//! - resultado acima de [`MAX_RESULT_CHARS`] é compactado removendo a memória
//!   mensal detalhada **sem alterar os totais** (`resumo`) e sinalizando
//!   `memoriaCompactada: true` no resultado.
//!
//! As mensagens de erro são em português do Brasil e os erros são tipados por
//! [`CoreError::Calculation`].

use crate::error::{CoreError, Result};
use crate::state::sanitize_value;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Tipos de cálculo aceitos.
pub const CALCULATION_TYPES: [&str; 3] = ["civel", "trabalhista", "previdenciario"];
/// Máximo de cálculos salvos por estado.
pub const MAX_CALCULATIONS: usize = 200;
/// Máximo de caracteres por registro serializado.
pub const MAX_RECORD_CHARS: usize = 150_000;
/// Máximo de caracteres do resultado antes da compactação.
pub const MAX_RESULT_CHARS: usize = 120_000;

const MAX_ID_CHARS: usize = 80;
const MAX_TITULO_CHARS: usize = 160;
const MAX_ACTOR_CHARS: usize = 120;

fn is_plain_object(v: &Value) -> bool {
    v.is_object()
}

fn char_len(v: &Value) -> usize {
    serde_json::to_string(v)
        .map(|s| s.chars().count())
        .unwrap_or(usize::MAX)
}

fn str_field<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(Value::as_str)
}

/// Validação estrutural sem o teto de tamanho (usada também na sanitização
/// antes da compactação do resultado).
fn validate_structure(record: &Value) -> Result<()> {
    let err = |m: &str| CoreError::Calculation(m.to_string());
    if !is_plain_object(record) {
        return Err(err("Cálculo salvo deve ser um objeto."));
    }
    match str_field(record, "id") {
        Some(id) if !id.trim().is_empty() && id.chars().count() <= MAX_ID_CHARS => {}
        _ => return Err(err("Cálculo salvo exige id válido.")),
    }
    let tipo = str_field(record, "tipo").unwrap_or("");
    if !CALCULATION_TYPES.contains(&tipo) {
        return Err(CoreError::Calculation(format!(
            "Tipo de cálculo inválido: {tipo}."
        )));
    }
    if let Some(t) = record.get("titulo") {
        match t.as_str() {
            Some(s) if s.chars().count() <= MAX_TITULO_CHARS => {}
            _ => return Err(err("Título do cálculo salvo é inválido.")),
        }
    }
    if let Some(s) = record.get("status") {
        match s.as_str() {
            Some(v) if !v.trim().is_empty() && v.chars().count() <= 32 => {}
            _ => return Err(err("Status do cálculo salvo é inválido.")),
        }
    }
    let is_rascunho = str_field(record, "status") == Some("rascunho");
    if !matches!(record.get("entrada"), Some(v) if is_plain_object(v)) {
        return Err(err("Cálculo salvo exige entrada."));
    }
    if is_rascunho {
        match record.get("resultado") {
            None | Some(Value::Null) => {}
            Some(v) if is_plain_object(v) => {}
            _ => return Err(err("Resultado do cálculo salvo é inválido.")),
        }
    } else if !matches!(record.get("resultado"), Some(v) if is_plain_object(v)) {
        return Err(err("Cálculo salvo exige resultado."));
    }
    if let Some(c) = record.get("createdAt") {
        if !c.is_string() {
            return Err(err("Data de criação do cálculo salvo é inválida."));
        }
    }
    if let Some(a) = record.get("createdBy") {
        match a.as_str() {
            Some(s) if s.chars().count() <= MAX_ACTOR_CHARS => {}
            _ => return Err(err("Autor do cálculo salvo é inválido.")),
        }
    }
    Ok(())
}

/// Valida um registro de cálculo salvo (equivalente a
/// `validateCalculationRecord` do Senda), inclusive o teto de 150.000
/// caracteres.
pub fn validate_calculation_record(record: &Value) -> Result<()> {
    validate_structure(record)?;
    if char_len(record) > MAX_RECORD_CHARS {
        return Err(CoreError::Calculation(
            "Cálculo salvo excede o limite de armazenamento.".into(),
        ));
    }
    Ok(())
}

fn as_object_mut(v: &mut Value) -> Option<&mut Map<String, Value>> {
    v.as_object_mut()
}

fn trim_array(v: &mut Value, key: &str, head: usize, tail: usize) -> bool {
    let Some(arr) = v.get_mut(key).and_then(Value::as_array_mut) else {
        return false;
    };
    if arr.len() <= head + tail {
        return false;
    }
    let tail_items: Vec<Value> = arr.split_off(arr.len() - tail);
    arr.truncate(head);
    arr.extend(tail_items);
    true
}

/// Compacta um resultado extenso (port de `compactResultado` do Senda).
///
/// Remove `memoria[].meses` (mantendo o restante da entrada e marcando
/// `memoriaMensalRemovida`), reduz cronogramas/parcelas extensos e, se
/// alguma redução ocorreu, marca `memoriaCompactada: true`. Os totais em
/// `resumo` nunca são alterados. Erro se ainda exceder o teto ao final.
pub fn compact_resultado(resultado: &Value, cap: usize) -> Result<Value> {
    if !is_plain_object(resultado) {
        return Err(CoreError::Calculation(
            "Resultado do cálculo deve ser um objeto.".into(),
        ));
    }
    let mut clean = sanitize_value(resultado);
    if char_len(&clean) <= cap {
        return Ok(clean);
    }
    let mut compactado = false;
    if let Some(memoria) = clean.get_mut("memoria").and_then(Value::as_array_mut) {
        for entry in memoria.iter_mut() {
            let Some(obj) = entry.as_object_mut() else {
                continue;
            };
            let has_monthly = obj.get("meses").is_some_and(Value::is_array);
            if has_monthly {
                obj.remove("meses");
                obj.insert("memoriaMensalRemovida".to_string(), Value::Bool(true));
                compactado = true;
            }
        }
    }
    if char_len(&clean) > cap {
        let long_enough = clean
            .get("cronograma")
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() > 36);
        if long_enough {
            trim_array(&mut clean, "cronograma", 24, 12);
            if let Some(obj) = as_object_mut(&mut clean) {
                obj.insert("cronogramaCompactado".into(), Value::Bool(true));
            }
            compactado = true;
        }
    }
    if char_len(&clean) > cap {
        if let Some(comparativo) = clean.get_mut("comparativo").and_then(Value::as_object_mut) {
            for sys in ["price", "sac", "sacre"] {
                let removed = comparativo
                    .get_mut(sys)
                    .and_then(Value::as_object_mut)
                    .is_some_and(|inner| {
                        inner.get("cronograma").is_some_and(Value::is_array)
                            && inner.remove("cronograma").is_some()
                    });
                if removed {
                    compactado = true;
                }
            }
        }
    }
    if char_len(&clean) > cap {
        let long_enough = clean
            .get("correcao")
            .and_then(|c| c.get("parcelas"))
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() > 36);
        if long_enough {
            if let Some(correcao) = clean.get_mut("correcao") {
                trim_array(correcao, "parcelas", 18, 18);
                if let Some(obj) = as_object_mut(correcao) {
                    obj.insert("parcelasCompactadas".into(), Value::Bool(true));
                }
            }
            compactado = true;
        }
    }
    if char_len(&clean) > cap {
        let long_enough = clean
            .get("simulacaoDescartes")
            .and_then(Value::as_array)
            .is_some_and(|a| a.len() > 24);
        if long_enough {
            trim_array(&mut clean, "simulacaoDescartes", 12, 12);
            if let Some(obj) = as_object_mut(&mut clean) {
                obj.insert("simulacaoDescartesCompactada".into(), Value::Bool(true));
            }
            compactado = true;
        }
    }
    if char_len(&clean) > cap {
        return Err(CoreError::Calculation(
            "Resultado do cálculo excede o limite mesmo com a memória mensal resumida.".into(),
        ));
    }
    if compactado {
        if let Some(obj) = as_object_mut(&mut clean) {
            obj.insert("memoriaCompactada".into(), Value::Bool(true));
        }
    }
    Ok(clean)
}

/// Sanitiza um registro de cálculo; `None` quando inválido.
///
/// Além de remover chaves perigosas, compacta resultado extenso via
/// [`compact_resultado`] (sinalizando `memoriaCompactada` sem alterar
/// totais) e respeita o teto de [`MAX_RECORD_CHARS`]. Preserva os campos de
/// escopo/autoria quando presentes para a visibilidade particular.
pub fn sanitize_calculation_record(record: &Value) -> Option<Value> {
    if !is_plain_object(record) {
        return None;
    }
    let clean = sanitize_value(record);
    validate_structure(&clean).ok()?;
    let obj = clean.as_object()?;
    let id = obj.get("id")?.as_str()?.trim();
    let id: String = id.chars().take(MAX_ID_CHARS).collect();
    let tipo = obj.get("tipo")?.as_str()?;
    if !CALCULATION_TYPES.contains(&tipo) {
        return None;
    }
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(32).collect::<String>());
    let titulo = obj
        .get("titulo")
        .and_then(Value::as_str)
        .map(|s| s.chars().take(MAX_TITULO_CHARS).collect::<String>())
        .unwrap_or_else(|| "Cálculo".to_string());
    let rascunho = status.as_deref() == Some("rascunho");
    let resultado = match obj.get("resultado") {
        Some(v) if is_plain_object(v) => Some(compact_resultado(v, MAX_RESULT_CHARS).ok()?),
        _ if rascunho => Some(Value::Null),
        _ => return None,
    };
    let entrada = obj.get("entrada")?.clone();
    let mut out = Map::new();
    out.insert("id".into(), Value::String(id));
    out.insert("tipo".into(), Value::String(tipo.to_string()));
    if let Some(s) = status {
        out.insert("status".into(), Value::String(s));
    }
    out.insert("titulo".into(), Value::String(titulo));
    out.insert("entrada".into(), entrada);
    out.insert("resultado".into(), resultado.unwrap_or(Value::Null));
    if let Some(created_at) = obj.get("createdAt").filter(|v| v.is_string()) {
        out.insert("createdAt".into(), created_at.clone());
    }
    if let Some(created_by) = obj.get("createdBy").and_then(Value::as_str) {
        out.insert(
            "createdBy".into(),
            Value::String(created_by.chars().take(MAX_ACTOR_CHARS).collect()),
        );
    }
    out.insert("schemaVersion".into(), Value::Number(1.into()));
    for key in [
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
    ] {
        if let Some(v) = obj.get(key) {
            out.insert(key.into(), v.clone());
        }
    }
    let result = Value::Object(out);
    if char_len(&result) > MAX_RECORD_CHARS {
        return None;
    }
    Some(result)
}

/// Sanitiza a coleção de cálculos: deduplica por `id` mantendo o mais
/// recente, descarta inválidos e aplica o teto de `max` registros (os mais
/// recentes da lista).
pub fn sanitize_calculations(list: &Value, max: usize) -> Vec<Value> {
    let Some(arr) = list.as_array() else {
        return Vec::new();
    };
    let mut order: Vec<String> = Vec::new();
    let mut by_id: Map<String, Value> = Map::new();
    for raw in arr {
        let Some(clean) = sanitize_calculation_record(raw) else {
            continue;
        };
        let id = clean
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if by_id.remove(&id).is_some() {
            order.retain(|k| *k != id);
        }
        order.push(id.clone());
        by_id.insert(id, clean);
        if by_id.len() > max {
            let oldest = order.remove(0);
            by_id.remove(&oldest);
        }
    }
    order.iter().filter_map(|k| by_id.remove(k)).collect()
}

/// Resumo de apresentação de um cálculo salvo (leitura derivada).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CalculationSummary {
    /// Identificador.
    pub id: String,
    /// Tipo do cálculo.
    pub tipo: String,
    /// Título exibido.
    pub titulo: String,
    /// Data de criação.
    pub created_at: Option<String>,
    /// Autor.
    pub created_by: Option<String>,
    /// Valor principal (`total`, `liquido` ou `rmi`), quando presente.
    pub valor: Value,
    /// Referência temporal do resultado, quando presente.
    pub referencia: Value,
    /// Verdadeiro quando a memória mensal foi compactada.
    pub memoria_compactada: bool,
}

/// Extrai o resumo de um registro de cálculo salvo (equivalente a
/// `summarizeCalculation` do Senda).
pub fn summarize_calculation(record: &Value) -> Result<CalculationSummary> {
    if !is_plain_object(record) {
        return Err(CoreError::Calculation("Cálculo salvo inválido.".into()));
    }
    let resultado = record.get("resultado");
    let resumo = resultado
        .and_then(|r| r.get("resumo"))
        .and_then(Value::as_object);
    let meaningful = |value: &Value| -> bool {
        match value {
            Value::Null => false,
            Value::String(text) => !text.trim().is_empty(),
            _ => true,
        }
    };
    let valor = ["total", "liquido", "rmi"]
        .iter()
        .find_map(|key| {
            resumo
                .and_then(|map| map.get(*key))
                .filter(|value| meaningful(value))
                .cloned()
        })
        .unwrap_or(Value::Null);
    let referencia = ["atualizacaoAte", "ultimaCompetencia", "desligamento"]
        .iter()
        .find_map(|key| {
            resultado
                .and_then(|record| record.get(*key))
                .filter(|value| meaningful(value))
                .cloned()
        })
        .unwrap_or(Value::Null);
    let id = str_field(record, "id").unwrap_or_default().to_string();
    let tipo = str_field(record, "tipo").unwrap_or_default().to_string();
    let titulo = str_field(record, "titulo")
        .filter(|s| !s.is_empty())
        .unwrap_or("Cálculo")
        .to_string();
    Ok(CalculationSummary {
        id,
        tipo,
        titulo,
        created_at: str_field(record, "createdAt").map(str::to_string),
        created_by: str_field(record, "createdBy").map(str::to_string),
        valor,
        referencia,
        memoria_compactada: resultado
            .and_then(|r| r.get("memoriaCompactada"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}
