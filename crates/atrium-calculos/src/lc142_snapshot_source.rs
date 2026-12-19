//! Montagem e normalização do snapshot público LC 142 a partir do corpo
//! bruto recebido da Fábrica de Cálculos (TRF3), sem chamadas de rede.
//!
//! Espelha `lib/calc/lc142-snapshot-source.mjs` do ATRIUM Senda. O SHA-256 é
//! calculado sobre os bytes exatos de `corpo_bruto`, não sobre reserialização.

use crate::calendar::is_valid_competence_lc142;
use crate::lc142::Lc142Error;
use crate::lc142_profile::LC142_SNAPSHOT_URL_PREFIX;
use crate::lc142_snapshot::normalizar_decimal_snapshot;
use crate::sha256::sha256_hex;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

const CAMPOS_TAXA: [&str; 4] = ["inpc", "igpdi", "ipcr", "inpc_inss"];

fn aliases_for(campo: &str) -> &'static [&'static str] {
    match campo {
        "inpc" => &["inpc", "INPC", "inpc_geral"],
        "igpdi" => &["igpdi", "IGP-DI", "igp_di", "IGPDI"],
        "ipcr" => &["ipcr", "IPC-R", "ipc_r", "IPCR"],
        "inpc_inss" => &["inpc_inss", "INPC-INSS", "inpc_inss_serie", "INPC_INSS"],
        _ => &[],
    }
}

fn primeira_chave<'a>(obj: &'a Map<String, Value>, candidatos: &[&str]) -> Option<&'a Value> {
    for chave in candidatos {
        if let Some(val) = obj.get(*chave) {
            if !val.is_null() {
                return Some(val);
            }
        }
    }
    None
}

fn raw_to_clean_text(raw: &Value) -> Result<Option<String>, Lc142Error> {
    match raw {
        Value::Null => Ok(None),
        Value::String(s) => {
            let clean: String = s
                .chars()
                .filter(|c| !c.is_whitespace())
                .map(|c| if c == ',' { '.' } else { c })
                .collect();
            if clean.is_empty() {
                Ok(None)
            } else {
                Ok(Some(clean))
            }
        }
        Value::Number(n) => Ok(Some(n.to_string())),
        _ => Err(Lc142Error::new("Taxa de índice inválida.")),
    }
}

fn is_plain_signed_decimal(texto: &str) -> bool {
    let unsigned = texto
        .strip_prefix('+')
        .or_else(|| texto.strip_prefix('-'))
        .unwrap_or(texto);
    if unsigned.is_empty() {
        return false;
    }
    let (inteira, fracao) = match unsigned.split_once('.') {
        Some((i, f)) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            (i, f)
        }
        None => (unsigned, ""),
    };
    !inteira.is_empty()
        && inteira.bytes().all(|b| b.is_ascii_digit())
        && (fracao.is_empty() || fracao.bytes().all(|b| b.is_ascii_digit()))
}

/// Converte variação percentual publicada em taxa decimal textual (`"1"` -> `"0.01"`),
/// operando exclusivamente sobre dígitos (zero ponto flutuante).
pub fn percentual_para_taxa(raw: Option<&Value>) -> Result<Option<String>, Lc142Error> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let Some(texto) = raw_to_clean_text(raw)? else {
        return Ok(None);
    };
    if !is_plain_signed_decimal(&texto) {
        let preview: String = texto.chars().take(24).collect();
        return Err(Lc142Error::new(format!(
            "Percentual de índice inválido: {preview}."
        )));
    }
    let negativo = texto.starts_with('-');
    let sem_sinal = texto
        .strip_prefix('+')
        .or_else(|| texto.strip_prefix('-'))
        .unwrap_or(&texto);
    let (inteira, fracao) = sem_sinal.split_once('.').unwrap_or((sem_sinal, ""));
    let digitos = format!("{inteira}{fracao}");
    let deslocamento = fracao.len() + 2;
    let preenchido = if digitos.len() < deslocamento + 1 {
        format!(
            "{}{}",
            "0".repeat(deslocamento + 1 - digitos.len()),
            digitos
        )
    } else {
        digitos
    };
    let corte = preenchido.len() - deslocamento;
    let parte_inteira = if corte == 0 {
        "0"
    } else {
        let raw_int = &preenchido[..corte];
        let trimmed = raw_int.trim_start_matches('0');
        if trimmed.is_empty() {
            "0"
        } else {
            trimmed
        }
    };
    let parte_frac = preenchido[corte..].trim_end_matches('0');
    let montado = if parte_frac.is_empty() {
        parte_inteira.to_string()
    } else {
        format!("{parte_inteira}.{parte_frac}")
    };
    let eh_zero = montado == "0";
    Ok(Some(if negativo && !eh_zero {
        format!("-{montado}")
    } else {
        montado
    }))
}

/// Normaliza uma fração decimal já publicada (ex.: `0.005` ou `"1.5e-3"`) sem dividir por 100.
pub fn fracao_para_taxa(raw: Option<&Value>) -> Result<Option<String>, Lc142Error> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let Some(texto) = raw_to_clean_text(raw)? else {
        return Ok(None);
    };
    match normalizar_decimal_snapshot(&Value::String(texto.clone())) {
        Ok(normalizado) => Ok(Some(normalizado)),
        Err(_) => {
            let preview: String = texto.chars().take(24).collect();
            Err(Lc142Error::new(format!(
                "Taxa de índice inválida: {preview}."
            )))
        }
    }
}

fn is_competence_key(key: &str) -> bool {
    key.len() == 7
        && key.as_bytes()[4] == b'-'
        && key[0..4].bytes().all(|b| b.is_ascii_digit())
        && key[5..7].bytes().all(|b| b.is_ascii_digit())
}

fn extrair_objeto_competencias(value: &Value) -> Option<Vec<(Value, bool)>> {
    let obj = value.as_object()?;
    let mut out = Vec::new();
    for (chave, val) in obj {
        if is_competence_key(chave) {
            if let Some(taxas) = val.as_object() {
                let mut linha = taxas.clone();
                linha.insert("competencia".to_string(), Value::String(chave.clone()));
                out.push((Value::Object(linha), true));
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn extrair_linhas(payload: &Value) -> Vec<(Value, bool)> {
    if let Some(arr) = payload.as_array() {
        return arr.iter().map(|v| (v.clone(), false)).collect();
    }
    if let Some(direto) = extrair_objeto_competencias(payload) {
        return direto;
    }
    if let Some(obj) = payload.as_object() {
        for chave in ["dados", "tabela", "rows", "itens", "data"] {
            let Some(val) = obj.get(chave) else {
                continue;
            };
            if let Some(arr) = val.as_array() {
                return arr.iter().map(|v| (v.clone(), false)).collect();
            }
            if let Some(mapa) = extrair_objeto_competencias(val) {
                return mapa;
            }
        }
    }
    Vec::new()
}

fn extrair_mes(texto: &str) -> Option<String> {
    let trimmed = texto.trim();
    if is_competence_key(trimmed) {
        return if is_valid_competence_lc142(trimmed) {
            Some(trimmed.to_string())
        } else {
            None
        };
    }
    if trimmed.len() == 10
        && trimmed.as_bytes()[4] == b'-'
        && trimmed.as_bytes()[7] == b'-'
        && trimmed[0..4].bytes().all(|b| b.is_ascii_digit())
        && trimmed[5..7].bytes().all(|b| b.is_ascii_digit())
        && trimmed[8..10].bytes().all(|b| b.is_ascii_digit())
    {
        let mes = &trimmed[0..7];
        return if is_valid_competence_lc142(mes) {
            Some(mes.to_string())
        } else {
            None
        };
    }
    if let Some((m, y)) = trimmed.split_once('/') {
        if (m.len() == 1 || m.len() == 2)
            && m.bytes().all(|b| b.is_ascii_digit())
            && y.len() == 4
            && y.bytes().all(|b| b.is_ascii_digit())
        {
            if let Ok(month_num) = m.parse::<u32>() {
                let candidate = format!("{y}-{month_num:02}");
                if is_valid_competence_lc142(&candidate) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn normalizar_linha(
    linha: &Value,
    fracionaria: bool,
) -> Result<Option<(String, Value)>, Lc142Error> {
    let Some(obj) = linha.as_object() else {
        return Ok(None);
    };
    let Some(comp_val) = primeira_chave(obj, &["competencia", "month", "mes", "periodo", "data"])
    else {
        return Ok(None);
    };
    let comp_text = match comp_val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => return Ok(None),
    };
    let Some(mes) = extrair_mes(&comp_text) else {
        return Ok(None);
    };
    let mut out = Map::new();
    out.insert("month".to_string(), Value::String(mes.clone()));
    let mut tem_algum = false;
    for campo in CAMPOS_TAXA {
        let bruto = primeira_chave(obj, aliases_for(campo));
        let convertido = if fracionaria {
            fracao_para_taxa(bruto)?
        } else {
            percentual_para_taxa(bruto)?
        };
        if let Some(val) = convertido {
            tem_algum = true;
            out.insert(campo.to_string(), Value::String(val));
        } else {
            out.insert(campo.to_string(), Value::Null);
        }
    }
    if !tem_algum {
        return Ok(None);
    }
    Ok(Some((mes, Value::Object(out))))
}

fn normalizar_limites(limites: &[Value]) -> Result<Vec<Value>, Lc142Error> {
    if limites.is_empty() {
        return Err(Lc142Error::new(
            "Limites de piso e teto não informados. O snapshot exige valor e fundamento por competência.",
        ));
    }
    let mut out = Vec::with_capacity(limites.len());
    for item in limites {
        let mes = item
            .get("month")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or("");
        if !is_valid_competence_lc142(mes) {
            return Err(Lc142Error::new("Competência de limite inválida."));
        }
        let field_str = |k: &str| -> String {
            match item.get(k) {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Number(n)) => n.to_string(),
                _ => String::new(),
            }
        };
        let min_source: String = field_str("minimum_source").chars().take(2000).collect();
        let ceil_source: String = field_str("ceiling_source").chars().take(2000).collect();
        out.push(json!({
            "month": mes,
            "minimum": field_str("minimum").trim(),
            "ceiling": field_str("ceiling").trim(),
            "minimum_source": min_source,
            "ceiling_source": ceil_source
        }));
    }
    Ok(out)
}

fn is_utc_iso_timestamp(value: &str) -> bool {
    let Some(without_z) = value.strip_suffix('Z') else {
        return false;
    };
    let Some((date, time_part)) = without_z.split_once('T') else {
        return false;
    };
    if date.len() != 10
        || date.as_bytes()[4] != b'-'
        || date.as_bytes()[7] != b'-'
        || !date[0..4].bytes().all(|b| b.is_ascii_digit())
        || !date[5..7].bytes().all(|b| b.is_ascii_digit())
        || !date[8..10].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let (hms, frac_opt) = match time_part.split_once('.') {
        Some((h, f)) => (h, Some(f)),
        None => (time_part, None),
    };
    if hms.len() != 8
        || hms.as_bytes()[2] != b':'
        || hms.as_bytes()[5] != b':'
        || !hms[0..2].bytes().all(|b| b.is_ascii_digit())
        || !hms[3..5].bytes().all(|b| b.is_ascii_digit())
        || !hms[6..8].bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    if let Some(frac) = frac_opt {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    true
}

/// Parâmetros para montagem determinística do snapshot LC 142.
pub struct MontarSnapshotInput<'a> {
    pub corpo_bruto: &'a str,
    pub payload: &'a Value,
    pub through: &'a str,
    pub limites: &'a [Value],
    pub source_url: &'a str,
    pub retrieved_at: &'a str,
}

/// Monta o snapshot LC 142 calculando `response_sha256` sobre os bytes exatos de `corpo_bruto`.
pub fn montar_snapshot_lc142(input: &MontarSnapshotInput<'_>) -> Result<Value, Lc142Error> {
    if input.corpo_bruto.is_empty() {
        return Err(Lc142Error::new(
            "Corpo do índice ausente; não é possível atestar proveniência.",
        ));
    }
    if !is_valid_competence_lc142(input.through) {
        return Err(Lc142Error::new(
            "Competência de corte do snapshot inválida.",
        ));
    }
    if !input.source_url.starts_with(LC142_SNAPSHOT_URL_PREFIX) {
        return Err(Lc142Error::new(
            "URL de origem do snapshot fora do domínio oficial.",
        ));
    }
    if !is_utc_iso_timestamp(input.retrieved_at) {
        return Err(Lc142Error::new("Instante de coleta do snapshot inválido."));
    }
    let linhas = extrair_linhas(input.payload);
    let mut rates: Vec<(String, Value)> = Vec::new();
    let mut vistos = BTreeSet::new();
    for (linha, fracionaria) in &linhas {
        let Some((mes, normalizada)) = normalizar_linha(linha, *fracionaria)? else {
            continue;
        };
        if mes.as_str() > input.through {
            continue;
        }
        if !vistos.insert(mes.clone()) {
            continue;
        }
        rates.push((mes, normalizada));
    }
    if rates.is_empty() {
        return Err(Lc142Error::new(
            "A Fábrica não devolveu índices utilizáveis para este intervalo; cálculo não pode prosseguir.",
        ));
    }
    rates.sort_by(|a, b| a.0.cmp(&b.0));
    let rates_json: Vec<Value> = rates.into_iter().map(|(_, v)| v).collect();
    let limits_json = normalizar_limites(input.limites)?;
    let response_sha256 = sha256_hex(input.corpo_bruto.as_bytes());
    Ok(json!({
        "through": input.through,
        "source_url": input.source_url,
        "response_sha256": response_sha256,
        "retrieved_at": input.retrieved_at,
        "rates": rates_json,
        "limits": limits_json
    }))
}
