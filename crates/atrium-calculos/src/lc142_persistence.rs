//! Preparação, resumo, deduplicação e conferência de recálculo de registros
//! LC 142 para persistência no Store oficial (sem I/O nem Store paralelo).
//!
//! Espelha `lib/calc/lc142-persistence.mjs` do ATRIUM Senda, usando JSON de
//! chaves ordenadas e SHA-256 pure-Rust para proveniência determinística.

use crate::persistence::{sanitize_record, MAX_RECORD_CHARACTERS, MAX_RESULT_CHARACTERS};
use crate::sha256::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Versão do formato de proveniência do registro LC 142.
pub const LC142_RECORD_VERSION: i64 = 1;
/// Versão do esquema do registro LC 142.
pub const LC142_SCHEMA_VERSION: i64 = 1;
const MAX_ID: usize = 80;
const MAX_TITULO: usize = 160;
const MAX_ATOR: usize = 120;

/// Erro determinístico de persistência LC 142.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Lc142PersistenceError {
    /// Mensagem em pt-BR.
    pub message: String,
    /// Código HTTP sugerido quando aplicável (ex.: 409 em conflito de revisão).
    pub status_code: Option<u16>,
    /// Código lógico de erro (ex.: `REVISION_CONFLICT`).
    pub code: Option<String>,
}

impl Lc142PersistenceError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status_code: None,
            code: None,
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            status_code: Some(409),
            code: Some("REVISION_CONFLICT".to_string()),
        }
    }
}

/// Serializa um valor JSON com chaves de objeto ordenadas de forma determinística.
pub fn json_ordenado(value: &Value) -> String {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
        }
        Value::Array(items) => {
            let parts: Vec<String> = items.iter().map(json_ordenado).collect();
            format!("[{}]", parts.join(","))
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .into_iter()
                .map(|key| {
                    let encoded_key =
                        serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string());
                    let val = map
                        .get(key)
                        .map(json_ordenado)
                        .unwrap_or_else(|| "null".to_string());
                    format!("{encoded_key}:{val}")
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Calcula o hash SHA-256 hexadecimal do JSON com chaves ordenadas.
pub fn hash_ordenado(value: &Value) -> String {
    sha256_hex(json_ordenado(value).as_bytes())
}

fn cenario_sem_snapshot_duplicado(calculation: &Value) -> Value {
    let mut clean = sanitize_record(calculation, 0);
    let raw_opt = clean
        .get("options")
        .and_then(|o| o.get("rule_policy"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let Some(raw) = raw_opt else {
        return clean;
    };
    if !raw.trim_start().starts_with('{') {
        return clean;
    }
    let Ok(mut parsed) = serde_json::from_str::<Value>(&raw) else {
        return clean;
    };
    if let Some(lc142) = parsed.get_mut("lc142").and_then(Value::as_object_mut) {
        if lc142.remove("snapshot").is_some() {
            if let Ok(serialized) = serde_json::to_string(&parsed) {
                if let Some(options) = clean.get_mut("options").and_then(Value::as_object_mut) {
                    options.insert("rule_policy".to_string(), Value::String(serialized));
                }
            }
        }
    }
    clean
}

/// Extrai a política `lc142` de `options.rule_policy`, sem inventar quando ausente.
pub fn politica_do_cenario(calculation: &Value) -> Option<Value> {
    let raw = calculation
        .get("options")
        .and_then(|o| o.get("rule_policy"))
        .and_then(Value::as_str)?;
    if !raw.trim_start().starts_with('{') {
        return None;
    }
    let parsed: Value = serde_json::from_str(raw).ok()?;
    parsed.get("lc142").filter(|v| !v.is_null()).cloned()
}

fn hash_cenario_deterministico(calculation: &Value, politica: &Value) -> String {
    let vinculos = calculation
        .get("cnis")
        .and_then(|c| c.get("links"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let payload = json!({
        "sexo": calculation.get("sex").cloned().unwrap_or(Value::Null),
        "grau": calculation.get("disability").cloned().unwrap_or(Value::Null),
        "dib": calculation.get("dib").cloned().unwrap_or(Value::Null),
        "identificacao": calculation.get("identity").cloned().unwrap_or(Value::Null),
        "vinculos": vinculos,
        "salarios": calculation
            .get("cnis")
            .and_then(|c| c.get("salary_months"))
            .cloned()
            .unwrap_or(Value::Null),
        "manual_links": calculation.get("manual_links").cloned().unwrap_or(Value::Null),
        "manual_salaries": calculation.get("manual_salaries").cloned().unwrap_or(Value::Null),
        "contribution_review": calculation.get("contribution_review").cloned().unwrap_or(Value::Null),
        "politica": politica
    });
    hash_ordenado(&payload)
}

fn normalizar_id(id: Option<&str>, cenario_hash: &str) -> String {
    if let Some(raw) = id {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(MAX_ID).collect();
        }
    }
    let prefix: String = cenario_hash.chars().take(16).collect();
    format!("lc142-{prefix}")
}

fn normalizar_titulo(titulo: Option<&str>, native: &Value) -> String {
    if let Some(raw) = titulo {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed.chars().take(MAX_TITULO).collect();
        }
    }
    let grau = native
        .get("pcd")
        .and_then(|p| p.get("grau"))
        .and_then(Value::as_str)
        .unwrap_or("grau declarado");
    let exigido = match native.get("pcd").and_then(|p| p.get("anos_exigidos")) {
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        _ => "?".to_string(),
    };
    format!("LC 142 {grau} · {exigido} anos exigidos")
        .chars()
        .take(MAX_TITULO)
        .collect()
}

/// Parâmetros para preparação do registro LC 142.
pub struct PrepararRegistroLc142Input<'a> {
    pub id: Option<&'a str>,
    pub titulo: Option<&'a str>,
    pub calculation: &'a Value,
    pub resultado: &'a Value,
    pub ator: Option<&'a str>,
    pub criado_em: Option<&'a str>,
    pub snapshot_referencia: Option<&'a Value>,
}

/// Prepara o registro LC 142 para o Store oficial, validando limites sem truncar parcelas.
pub fn preparar_registro_lc142(
    input: &PrepararRegistroLc142Input<'_>,
) -> Result<Value, Lc142PersistenceError> {
    if input.resultado.get("status").and_then(Value::as_str) != Some("experimental") {
        return Err(Lc142PersistenceError::new(
            "Apenas cenário experimental concluído pode ser salvo; bloqueio não é resultado.",
        ));
    }
    let Some(native) = input
        .resultado
        .get("data")
        .and_then(|d| d.get("native_result"))
        .filter(|v| !v.is_null())
    else {
        return Err(Lc142PersistenceError::new(
            "Resultado sem native_result; recálculo é obrigatório.",
        ));
    };
    let Some(politica) = politica_do_cenario(input.calculation) else {
        return Err(Lc142PersistenceError::new(
            "Cenário sem política LC 142 versionada; não pode ser salvo.",
        ));
    };

    let snapshot_para_hash = input
        .snapshot_referencia
        .or_else(|| politica.get("snapshot"))
        .cloned()
        .unwrap_or(Value::Null);
    let snapshot_hash = hash_ordenado(&snapshot_para_hash);
    let cenario_hash = hash_cenario_deterministico(input.calculation, &politica);

    let registro_id = normalizar_id(input.id, &cenario_hash);
    let registro_titulo = normalizar_titulo(input.titulo, native);

    let entrada = sanitize_record(
        &json!({
            "engine_id": native.get("engine_id").cloned().unwrap_or(Value::Null),
            "schema_version": LC142_SCHEMA_VERSION,
            "cenario": cenario_sem_snapshot_duplicado(input.calculation),
            "politica": sanitize_record(&politica, 0),
            "proveniencia": {
                "snapshot_sha256": politica.get("snapshot").and_then(|s| s.get("response_sha256")).cloned().unwrap_or(Value::Null),
                "snapshot_through": politica.get("snapshot").and_then(|s| s.get("through")).cloned().unwrap_or(Value::Null),
                "snapshot_url": politica.get("snapshot").and_then(|s| s.get("source_url")).cloned().unwrap_or(Value::Null),
                "snapshot_hash_ordenado": snapshot_hash,
                "cenario_hash": cenario_hash,
                "source_sha256": native.get("pcd").and_then(|p| p.get("source_sha256")).cloned().unwrap_or(Value::Null),
                "versao_registro": LC142_RECORD_VERSION
            }
        }),
        0,
    );

    let criado_em = match input.criado_em {
        Some(ts) if !ts.trim().is_empty() => ts.trim().to_string(),
        _ => {
            let now = time::OffsetDateTime::now_utc();
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                now.year(),
                u8::from(now.month()),
                now.day(),
                now.hour(),
                now.minute(),
                now.second(),
                now.millisecond()
            )
        }
    };

    let resultado_limpo = sanitize_record(input.resultado, 0);
    let mut corpo = json!({
        "id": registro_id,
        "tipo": "previdenciario",
        "titulo": registro_titulo,
        "entrada": entrada,
        "resultado": resultado_limpo,
        "createdAt": criado_em,
        "schemaVersion": LC142_SCHEMA_VERSION
    });
    if let Some(ator) = input.ator.map(str::trim).filter(|s| !s.is_empty()) {
        let ator_truncado: String = ator.chars().take(MAX_ATOR).collect();
        if let Some(obj) = corpo.as_object_mut() {
            obj.insert("createdBy".to_string(), Value::String(ator_truncado));
        }
    }

    let tamanho = serde_json::to_string(&sanitize_record(&corpo, 0))
        .map(|s| s.chars().count())
        .unwrap_or(MAX_RECORD_CHARACTERS + 1);
    if tamanho > MAX_RECORD_CHARACTERS {
        return Err(Lc142PersistenceError::new(format!(
            "Cenário excede o limite de {MAX_RECORD_CHARACTERS} caracteres do registro; reduza competências ou salve o relatório como documento."
        )));
    }
    let tamanho_resultado = corpo
        .get("resultado")
        .map(|r| {
            serde_json::to_string(&sanitize_record(r, 0))
                .map(|s| s.chars().count())
                .unwrap_or(MAX_RESULT_CHARACTERS + 1)
        })
        .unwrap_or(0);
    if tamanho_resultado > MAX_RESULT_CHARACTERS {
        return Err(Lc142PersistenceError::new(format!(
            "Resultado excede o limite de {MAX_RESULT_CHARACTERS} caracteres; a memória não pode ser truncada em silêncio."
        )));
    }
    Ok(corpo)
}

/// Resumo seguro de registro LC 142 para listagem (preserva `rmi: null` como ausência).
pub fn resumir_registro_lc142(registro: &Value) -> Value {
    let resultado = registro.get("resultado").unwrap_or(&Value::Null);
    let native = resultado
        .get("data")
        .and_then(|d| d.get("native_result"))
        .unwrap_or(&Value::Null);
    let resumo = native.get("resumo").unwrap_or(&Value::Null);
    let pcd = native.get("pcd").unwrap_or(&Value::Null);

    json!({
        "id": registro.get("id").cloned().unwrap_or(Value::Null),
        "tipo": "previdenciario",
        "titulo": registro.get("titulo").cloned().unwrap_or_else(|| json!("Cenário LC 142")),
        "status": resultado.get("status").cloned().unwrap_or_else(|| json!("desconhecido")),
        "createdAt": registro.get("createdAt").cloned().unwrap_or(Value::Null),
        "createdBy": registro.get("createdBy").cloned().unwrap_or(Value::Null),
        "grau": pcd.get("grau").cloned().unwrap_or(Value::Null),
        "anosExigidos": pcd.get("anos_exigidos").cloned().unwrap_or(Value::Null),
        "rmi": resumo.get("rmi").cloned().unwrap_or(Value::Null),
        "salarioBeneficio": resumo.get("salario_beneficio").cloned().unwrap_or(Value::Null),
        "competencias": resumo.get("competencias").cloned().unwrap_or(Value::Null),
        "carenciaMeses": resumo.get("carencia_meses").cloned().unwrap_or(Value::Null),
        "tempoAtingido": pcd.get("tempo_atingido_no_cenario").cloned().unwrap_or(Value::Null),
        "preenchidosPorHipotese": pcd.get("filled_minimum_count").cloned().unwrap_or_else(|| json!(0)),
        "projecoes": pcd.get("projection_count").cloned().unwrap_or_else(|| json!(0)),
        "actualEntitlementVerified": pcd.get("actual_entitlement_verified").cloned().unwrap_or(Value::Bool(false)),
        "snapshotSha256": pcd.get("snapshot_sha256").cloned().unwrap_or(Value::Null),
        "cenarioHash": registro
            .get("entrada")
            .and_then(|e| e.get("proveniencia"))
            .and_then(|p| p.get("cenario_hash"))
            .cloned()
            .unwrap_or(Value::Null),
        "memoriaCompactada": false
    })
}

/// Verifica conflito explícito de revisão antes de salvar.
pub fn verificar_revisao(
    expected_revision: Option<i64>,
    current_revision: Option<i64>,
) -> Result<bool, Lc142PersistenceError> {
    let Some(expected) = expected_revision else {
        return Err(Lc142PersistenceError::new(
            "Salvar exige a revisão esperada do estado; não salve às cegas.",
        ));
    };
    if current_revision != Some(expected) {
        return Err(Lc142PersistenceError::conflict(
            "O estado do escritório mudou desde que este cenário foi aberto. Recarregue antes de salvar para não sobrescrever trabalho de outra pessoa.",
        ));
    }
    Ok(true)
}

/// Resultado da decisão de deduplicação de snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeduplicacaoSnapshot {
    /// `"criar"` ou `"reutilizar"`.
    pub acao: String,
    /// Hash SHA-256 do snapshot novo.
    pub hash: String,
}

/// Decide se um snapshot deve ser criado ou reutilizado comparando hashes ordenados.
pub fn deduplicar_snapshot(
    snapshot_existente: Option<&Value>,
    snapshot_novo: Option<&Value>,
) -> DeduplicacaoSnapshot {
    let novo = snapshot_novo.unwrap_or(&Value::Null);
    let hash_novo = hash_ordenado(novo);
    let Some(existente) = snapshot_existente.filter(|v| !v.is_null()) else {
        return DeduplicacaoSnapshot {
            acao: "criar".to_string(),
            hash: hash_novo,
        };
    };
    let hash_existente = hash_ordenado(existente);
    let acao = if hash_existente == hash_novo {
        "reutilizar"
    } else {
        "criar"
    };
    DeduplicacaoSnapshot {
        acao: acao.to_string(),
        hash: hash_novo,
    }
}

/// Cenário reconstruído pronto para recálculo e validação de hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CenarioReconstruido {
    pub calculation: Value,
    pub politica: Value,
    pub cenario_hash_esperado: Option<String>,
}

/// Reconstrói cenário e política a partir de um registro salvo, restaurando o
/// snapshot em `options.rule_policy.lc142` quando necessário.
pub fn reconstruir_cenario(registro: &Value) -> Result<CenarioReconstruido, Lc142PersistenceError> {
    let Some(cenario) = registro
        .get("entrada")
        .and_then(|e| e.get("cenario"))
        .filter(|v| v.is_object())
    else {
        return Err(Lc142PersistenceError::new(
            "Registro sem cenário/política reconstruível.",
        ));
    };
    let Some(politica) = registro
        .get("entrada")
        .and_then(|e| e.get("politica"))
        .filter(|v| v.is_object())
    else {
        return Err(Lc142PersistenceError::new(
            "Registro sem cenário/política reconstruível.",
        ));
    };
    let mut calculation = cenario.clone();
    let politica_clonada = politica.clone();
    if let Some(snapshot) = politica_clonada
        .get("snapshot")
        .filter(|v| !v.is_null())
        .cloned()
    {
        let raw_opt = calculation
            .get("options")
            .and_then(|o| o.get("rule_policy"))
            .and_then(Value::as_str)
            .map(str::to_string);
        if let Some(raw) = raw_opt {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(&raw) {
                if let Some(lc142) = parsed.get_mut("lc142").and_then(Value::as_object_mut) {
                    if lc142.get("snapshot").is_none_or(Value::is_null) {
                        lc142.insert("snapshot".to_string(), snapshot);
                        if let Ok(serialized) = serde_json::to_string(&parsed) {
                            if let Some(options) = calculation
                                .get_mut("options")
                                .and_then(Value::as_object_mut)
                            {
                                options
                                    .insert("rule_policy".to_string(), Value::String(serialized));
                            }
                        }
                    }
                }
            }
        }
    }
    let cenario_hash_esperado = registro
        .get("entrada")
        .and_then(|e| e.get("proveniencia"))
        .and_then(|p| p.get("cenario_hash"))
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(CenarioReconstruido {
        calculation,
        politica: politica_clonada,
        cenario_hash_esperado,
    })
}

/// Compara hash do cenário e RMI recalculada contra os valores gravados.
pub fn conferir_recalculo(
    registro: &Value,
    cenario: &Value,
    politica: &Value,
    resultado: &Value,
) -> Result<bool, Lc142PersistenceError> {
    let hash_gravado = registro
        .get("entrada")
        .and_then(|e| e.get("proveniencia"))
        .and_then(|p| p.get("cenario_hash"))
        .and_then(Value::as_str);
    let hash_atual = hash_cenario_deterministico(cenario, politica);
    if hash_gravado != Some(hash_atual.as_str()) {
        return Err(Lc142PersistenceError::new(
            "O cenário recalculado diverge do registro salvo. Não regenere o relatório como se fosse o mesmo cálculo.",
        ));
    }
    let rmi_gravada = registro
        .get("resultado")
        .and_then(|r| r.get("data"))
        .and_then(|d| d.get("native_result"))
        .and_then(|n| n.get("resumo"))
        .and_then(|r| r.get("rmi"))
        .cloned()
        .unwrap_or(Value::Null);
    let rmi_atual = resultado
        .get("data")
        .and_then(|d| d.get("native_result"))
        .and_then(|n| n.get("resumo"))
        .and_then(|r| r.get("rmi"))
        .cloned()
        .unwrap_or(Value::Null);
    if rmi_gravada != rmi_atual {
        return Err(Lc142PersistenceError::new(
            "A RMI recalculada diverge da salva; trate como incidente de contrato e não sobrescreva em silêncio.",
        ));
    }
    Ok(true)
}
