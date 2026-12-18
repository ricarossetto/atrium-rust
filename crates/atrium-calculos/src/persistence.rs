//! Validação, compactação e resumo de cálculos salvos. Espelha
//! `lib/calc/persistence.mjs` (sem Store/migrações, que pertencem a outros crates).

use serde_json::{json, Map, Value};

/// Erro determinístico de registro de cálculo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CalculationRecordError(pub String);

impl CalculationRecordError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Tipos aceitos.
pub const CALCULATION_TYPES: [&str; 3] = ["civel", "trabalhista", "previdenciario"];
/// Máximo de cálculos salvos.
pub const MAX_CALCULATIONS: usize = 200;
/// Máximo de caracteres por registro.
pub const MAX_RECORD_CHARACTERS: usize = 150_000;
/// Máximo de caracteres do resultado.
pub const MAX_RESULT_CHARACTERS: usize = 120_000;
const MAX_ID_CHARACTERS: usize = 80;
const MAX_TITULO_CHARACTERS: usize = 160;
const MAX_ACTOR_CHARACTERS: usize = 120;

fn is_plain_object(value: &Value) -> bool {
    value.is_object()
}

fn char_len(value: &Value) -> usize {
    match value {
        Value::String(s) => s.chars().count(),
        _ => 0,
    }
}

fn json_len(value: &Value) -> usize {
    serde_json::to_string(value)
        .map(|s| s.chars().count())
        .unwrap_or(0)
}

/// Valida um registro de cálculo salvo.
pub fn validate_calculation_record(record: &Value) -> Result<bool, CalculationRecordError> {
    if !is_plain_object(record) {
        return Err(CalculationRecordError::new(
            "Cálculo salvo deve ser um objeto.",
        ));
    }
    let id_value = record.get("id");
    let id_ok = match id_value {
        Some(Value::String(id)) => !id.trim().is_empty() && id.chars().count() <= MAX_ID_CHARACTERS,
        _ => false,
    };
    if !id_ok {
        return Err(CalculationRecordError::new(
            "Cálculo salvo exige id válido.",
        ));
    }
    let tipo = record.get("tipo").and_then(Value::as_str).unwrap_or("");
    if !CALCULATION_TYPES.contains(&tipo) {
        return Err(CalculationRecordError::new(format!(
            "Tipo de cálculo inválido: {tipo}."
        )));
    }
    if let Some(titulo) = record.get("titulo") {
        if !matches!(titulo, Value::String(s) if s.chars().count() <= MAX_TITULO_CHARACTERS) {
            return Err(CalculationRecordError::new(
                "Título do cálculo salvo é inválido.",
            ));
        }
    }
    if let Some(status) = record.get("status") {
        let ok = matches!(
            status,
            Value::String(s)
                if !s.trim().is_empty() && s.chars().count() <= 32
        );
        if !ok {
            return Err(CalculationRecordError::new(
                "Status do cálculo salvo é inválido.",
            ));
        }
    }
    let is_rascunho = record.get("status").and_then(Value::as_str) == Some("rascunho");
    if !record.get("entrada").map(is_plain_object).unwrap_or(false) {
        return Err(CalculationRecordError::new("Cálculo salvo exige entrada."));
    }
    if is_rascunho {
        if let Some(resultado) = record.get("resultado") {
            if !resultado.is_null() && !is_plain_object(resultado) {
                return Err(CalculationRecordError::new(
                    "Resultado do cálculo salvo é inválido.",
                ));
            }
        }
    } else if !record
        .get("resultado")
        .map(is_plain_object)
        .unwrap_or(false)
    {
        return Err(CalculationRecordError::new(
            "Cálculo salvo exige resultado.",
        ));
    }
    if let Some(created_at) = record.get("createdAt") {
        if !matches!(created_at, Value::String(_)) {
            return Err(CalculationRecordError::new(
                "Data de criação do cálculo salvo é inválida.",
            ));
        }
    }
    if let Some(created_by) = record.get("createdBy") {
        let ok = matches!(
            created_by,
            Value::String(s) if s.chars().count() <= MAX_ACTOR_CHARACTERS
        );
        if !ok {
            return Err(CalculationRecordError::new(
                "Autor do cálculo salvo é inválido.",
            ));
        }
    }
    if json_len(record) > MAX_RECORD_CHARACTERS {
        return Err(CalculationRecordError::new(
            "Cálculo salvo excede o limite de armazenamento.",
        ));
    }
    Ok(true)
}

/// Remove chaves perigosas e limita profundidade e arrays.
pub fn sanitize_record(value: &Value, depth: usize) -> Value {
    if depth > 12 {
        return Value::Null;
    }
    match value {
        Value::Array(items) => Value::Array(
            items
                .iter()
                .take(10_000)
                .map(|item| sanitize_record(item, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let mut clean = Map::new();
            for (key, item) in map {
                if ["__proto__", "prototype", "constructor"].contains(&key.as_str()) {
                    continue;
                }
                clean.insert(key.clone(), sanitize_record(item, depth + 1));
            }
            Value::Object(clean)
        }
        other => other.clone(),
    }
}

/// Compacta memória mensal/cronogramas quando o resultado excede o teto.
pub fn compact_resultado(resultado: &Value, cap: usize) -> Result<Value, CalculationRecordError> {
    if !is_plain_object(resultado) {
        return Err(CalculationRecordError::new(
            "Resultado do cálculo deve ser um objeto.",
        ));
    }
    let mut clean = sanitize_record(resultado, 0);
    if json_len(&clean) <= cap {
        return Ok(clean);
    }
    let mut compactado = false;
    if let Some(memoria) = clean.get("memoria").and_then(Value::as_array).cloned() {
        let mut new_memoria = Vec::new();
        for entry in memoria {
            if !entry.is_object() || !entry.get("meses").map(Value::is_array).unwrap_or(false) {
                new_memoria.push(entry);
                continue;
            }
            compactado = true;
            let mut map = entry.as_object().cloned().unwrap_or_default();
            map.remove("meses");
            map.insert("memoriaMensalRemovida".to_string(), json!(true));
            new_memoria.push(Value::Object(map));
        }
        if let Some(obj) = clean.as_object_mut() {
            obj.insert("memoria".to_string(), Value::Array(new_memoria));
        }
    }
    if json_len(&clean) > cap {
        if let Some(cronograma) = clean.get("cronograma").and_then(Value::as_array).cloned() {
            if cronograma.len() > 36 {
                compactado = true;
                let mut novo = Vec::new();
                novo.extend_from_slice(&cronograma[..24]);
                novo.extend_from_slice(&cronograma[cronograma.len() - 12..]);
                if let Some(obj) = clean.as_object_mut() {
                    obj.insert("cronograma".to_string(), Value::Array(novo));
                    obj.insert("cronogramaCompactado".to_string(), json!(true));
                }
            }
        }
    }
    if json_len(&clean) > cap {
        if let Some(comparativo) = clean.get("comparativo").and_then(Value::as_object).cloned() {
            let mut mudou = false;
            let mut novo = comparativo;
            for sys in ["price", "sac", "sacre"] {
                if let Some(sys_obj) = novo.get(sys).and_then(Value::as_object).cloned() {
                    if sys_obj
                        .get("cronograma")
                        .map(Value::is_array)
                        .unwrap_or(false)
                    {
                        mudou = true;
                        let mut sem_crono = sys_obj;
                        sem_crono.remove("cronograma");
                        novo.insert(sys.to_string(), Value::Object(sem_crono));
                    }
                }
            }
            if mudou {
                compactado = true;
                if let Some(obj) = clean.as_object_mut() {
                    obj.insert("comparativo".to_string(), Value::Object(novo));
                }
            }
        }
    }
    if json_len(&clean) > cap {
        if let Some(correcao) = clean.get("correcao").and_then(Value::as_object).cloned() {
            if let Some(parcelas) = correcao.get("parcelas").and_then(Value::as_array).cloned() {
                if parcelas.len() > 36 {
                    compactado = true;
                    let mut novo = Vec::new();
                    novo.extend_from_slice(&parcelas[..18]);
                    novo.extend_from_slice(&parcelas[parcelas.len() - 18..]);
                    let mut corr = correcao;
                    corr.insert("parcelas".to_string(), Value::Array(novo));
                    corr.insert("parcelasCompactadas".to_string(), json!(true));
                    if let Some(obj) = clean.as_object_mut() {
                        obj.insert("correcao".to_string(), Value::Object(corr));
                    }
                }
            }
        }
    }
    if json_len(&clean) > cap {
        if let Some(descartes) = clean
            .get("simulacaoDescartes")
            .and_then(Value::as_array)
            .cloned()
        {
            if descartes.len() > 24 {
                compactado = true;
                let mut novo = Vec::new();
                novo.extend_from_slice(&descartes[..12]);
                novo.extend_from_slice(&descartes[descartes.len() - 12..]);
                if let Some(obj) = clean.as_object_mut() {
                    obj.insert("simulacaoDescartes".to_string(), Value::Array(novo));
                    obj.insert("simulacaoDescartesCompactada".to_string(), json!(true));
                }
            }
        }
    }
    if json_len(&clean) > cap {
        return Err(CalculationRecordError::new(
            "Resultado do cálculo excede o limite mesmo com a memória mensal resumida.",
        ));
    }
    if compactado {
        if let Some(obj) = clean.as_object_mut() {
            obj.insert("memoriaCompactada".to_string(), json!(true));
        }
    }
    Ok(clean)
}

fn slice_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

/// Sanitiza um registro salvo, devolvendo `None` quando inválido.
pub fn sanitize_calculation_record(record: &Value) -> Option<Value> {
    if !is_plain_object(record) {
        return None;
    }
    let sanitized = sanitize_record(record, 0);
    if validate_calculation_record(&sanitized).is_err() {
        return None;
    }
    let clean = sanitized.as_object()?;
    let status = clean
        .get("status")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| slice_chars(s, 32));
    let id = clean.get("id").and_then(Value::as_str).unwrap_or("").trim();
    let titulo = match clean.get("titulo") {
        Some(Value::String(s)) => slice_chars(s, MAX_TITULO_CHARACTERS),
        _ => "Cálculo".to_string(),
    };
    let entrada = clean.get("entrada").cloned().unwrap_or(Value::Null);
    let resultado = match clean.get("resultado") {
        Some(v) if status.as_deref() == Some("rascunho") && !is_plain_object(v) => Value::Null,
        Some(v) => v.clone(),
        None if status.as_deref() == Some("rascunho") => Value::Null,
        None => Value::Null,
    };
    let created_at = match clean.get("createdAt") {
        Some(Value::String(s)) => Value::String(s.clone()),
        _ => Value::Null,
    };
    let created_by = match clean.get("createdBy") {
        Some(Value::String(s)) => Value::String(slice_chars(s, MAX_ACTOR_CHARACTERS)),
        _ => Value::Null,
    };
    let mut out = Map::new();
    out.insert("id".to_string(), json!(slice_chars(id, MAX_ID_CHARACTERS)));
    out.insert(
        "tipo".to_string(),
        clean.get("tipo").cloned().unwrap_or(Value::Null),
    );
    if let Some(status) = status {
        out.insert("status".to_string(), json!(status));
    }
    out.insert("titulo".to_string(), json!(titulo));
    out.insert("entrada".to_string(), entrada);
    out.insert("resultado".to_string(), resultado);
    out.insert("createdAt".to_string(), created_at);
    out.insert("createdBy".to_string(), created_by);
    out.insert("schemaVersion".to_string(), json!(1));
    Some(Value::Object(out))
}

/// Sanitiza uma lista de cálculos salvos, mantendo até `max` mais recentes.
pub fn sanitize_calculations(list: &Value, max: usize) -> Vec<Value> {
    let Some(items) = list.as_array() else {
        return Vec::new();
    };
    let mut by_id: Vec<(String, Value)> = Vec::new();
    for raw in items {
        let Some(clean) = sanitize_calculation_record(raw) else {
            continue;
        };
        let id = clean
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        by_id.retain(|(key, _)| key != &id);
        by_id.push((id, clean));
        while by_id.len() > max {
            by_id.remove(0);
        }
    }
    by_id.into_iter().map(|(_, value)| value).collect()
}

/// Resume um registro salvo para a lista da UI.
pub fn summarize_calculation(record: &Value) -> Result<Value, CalculationRecordError> {
    if !is_plain_object(record) {
        return Err(CalculationRecordError::new("Cálculo salvo inválido."));
    }
    let resultado = record.get("resultado").and_then(Value::as_object);
    let resumo = resultado
        .and_then(|r| r.get("resumo"))
        .and_then(Value::as_object);
    let pick_non_null = |keys: &[&str]| -> Value {
        let Some(resumo) = resumo else {
            return Value::Null;
        };
        for key in keys {
            if let Some(value) = resumo.get(*key) {
                if !value.is_null() {
                    return value.clone();
                }
            }
        }
        Value::Null
    };
    let valor = pick_non_null(&["total", "liquido", "rmi"]);
    let referencia = {
        let mut found = Value::Null;
        if let Some(resultado) = resultado {
            for key in ["atualizacaoAte", "ultimaCompetencia", "desligamento"] {
                if let Some(value) = resultado.get(key) {
                    if !value.is_null() {
                        found = value.clone();
                        break;
                    }
                }
            }
        }
        found
    };
    let titulo = match record.get("titulo").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => "Cálculo".to_string(),
    };
    let created_at = match record.get("createdAt").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Value::String(s.to_string()),
        _ => Value::Null,
    };
    let created_by = match record.get("createdBy").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => Value::String(s.to_string()),
        _ => Value::Null,
    };
    let memoria_compactada = resultado
        .and_then(|r| r.get("memoriaCompactada"))
        .and_then(Value::as_bool)
        == Some(true);
    Ok(json!({
        "id": record.get("id").cloned().unwrap_or(Value::Null),
        "tipo": record.get("tipo").cloned().unwrap_or(Value::Null),
        "titulo": titulo,
        "createdAt": created_at,
        "createdBy": created_by,
        "valor": valor,
        "referencia": referencia,
        "memoriaCompactada": memoria_compactada
    }))
}

#[allow(dead_code)]
fn _char_len(value: &Value) -> usize {
    char_len(value)
}
