//! Parser de texto colado do CNIS. Espelha `lib/calc/cnis.mjs`.

use crate::decimal::{parse_dec, Decimal};
use crate::plural::plural;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Erro determinístico de CNIS.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CnisError(pub String);

impl CnisError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

const MAX_CARACTERES: usize = 400_000;
const MAX_COMPETENCIAS: usize = 600;

fn periodo_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(0[1-9]|1[0-2])[\/-](\d{4})\b").expect("regex de período"))
}

fn valor_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:R\$\s*)?(\d{1,3}(?:\.\d{3})*,\d{2}|\d+,\d{2}|\d+\.\d{2})")
            .expect("regex de valor")
    })
}

fn prefixo_total_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)^(total|soma|base|subtotal)").expect("regex de total"))
}

/// Remove a primeira marca `R$` (ASCII, sem diferenciar caixa) e os espaços
/// seguintes, sem fatiar a string original por índices calculados em outra
/// representação Unicode. A varredura é feita nos bytes UTF-8 da própria
/// string: os bytes de `R`/`$` são ASCII e, portanto, fronteiras seguras de
/// caractere; bytes multibyte (>= 0x80) nunca coincidem com eles.
pub(crate) fn remover_marcador_r(valor: &str) -> String {
    let bytes = valor.as_bytes();
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        let byte = bytes[index];
        if (byte == b'r' || byte == b'R') && bytes[index + 1] == b'$' {
            let after_prefix = index + 2;
            let rest = &valor[after_prefix..];
            let trimmed_rest = rest.trim_start();
            let rest_start = after_prefix + (rest.len() - trimmed_rest.len());
            return format!("{}{}", &valor[..index], &valor[rest_start..]);
        }
        index += 1;
    }
    valor.to_string()
}

/// Normaliza valores monetários brasileiros ou com ponto decimal.
pub fn normalizar_valor_monetario(valor: &str) -> Result<String, CnisError> {
    let raw = remover_marcador_r(valor).trim().to_string();
    if is_br_money(&raw) {
        return Ok(raw.replace('.', "").replace(',', "."));
    }
    if is_plain_comma(&raw) {
        return Ok(raw.replace(',', "."));
    }
    if is_plain_dot(&raw) {
        return Ok(raw);
    }
    Err(CnisError::new(format!(
        "Valor monetário não reconhecido: {valor}."
    )))
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn is_br_money(text: &str) -> bool {
    let Some((integer_part, fraction)) = text.split_once(',') else {
        return false;
    };
    if fraction.len() != 2 || !digits(fraction) {
        return false;
    }
    let groups: Vec<&str> = integer_part.split('.').collect();
    if groups.is_empty() || groups[0].is_empty() || groups[0].len() > 3 || !digits(groups[0]) {
        return false;
    }
    groups[1..]
        .iter()
        .all(|group| group.len() == 3 && digits(group))
}

fn is_plain_comma(text: &str) -> bool {
    let Some((integer_part, fraction)) = text.split_once(',') else {
        return false;
    };
    digits(integer_part) && fraction.len() == 2 && digits(fraction)
}

fn is_plain_dot(text: &str) -> bool {
    let Some((integer_part, fraction)) = text.split_once('.') else {
        return false;
    };
    digits(integer_part) && fraction.len() == 2 && digits(fraction)
}

/// Competência reconhecida no texto colado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompetenciaCnis {
    /// Competência AAAA-MM.
    pub competencia: String,
    /// Salário normalizado em formato decimal.
    pub salario: String,
}

/// Resumo da extração de texto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoCnisTexto {
    /// Competências reconhecidas.
    pub reconhecidas: usize,
    /// Linhas ignoradas.
    pub ignoradas: usize,
    /// Competências duplicadas.
    pub duplicadas: usize,
}

/// Resultado do parser de texto colado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParseCnisResult {
    /// Competências ordenadas.
    pub competencias: Vec<CompetenciaCnis>,
    /// Resumo.
    pub resumo: ResumoCnisTexto,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Extrai competências e remunerações de texto colado do CNIS.
pub fn parse_cnis_text(text: &str) -> Result<ParseCnisResult, CnisError> {
    if text.trim().is_empty() {
        return Err(CnisError::new("Cole o texto do CNIS para importar."));
    }
    if text.chars().count() > MAX_CARACTERES {
        return Err(CnisError::new(
            "Texto do CNIS excede o limite de 400 mil caracteres.",
        ));
    }
    let mut competencias: Vec<CompetenciaCnis> = Vec::new();
    let mut vistas = std::collections::BTreeSet::new();
    let mut ignoradas = 0usize;
    let mut duplicadas = 0usize;
    for raw_line in text.split('\n') {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() {
            continue;
        }
        if prefixo_total_re().is_match(line) {
            ignoradas += 1;
            continue;
        }
        let period_cap = periodo_re().captures(line);
        let valor_cap = valor_re().captures(line);
        let (Some(period_cap), Some(valor_cap)) = (period_cap, valor_cap) else {
            ignoradas += 1;
            continue;
        };
        let mes = period_cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let ano = period_cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let competencia = format!("{ano}-{mes}");
        let raw_valor = valor_cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let salario = match normalizar_valor_monetario(raw_valor) {
            Ok(value) => value,
            Err(_) => {
                ignoradas += 1;
                continue;
            }
        };
        let parsed: Decimal = match parse_dec(&salario) {
            Ok(value) if value.is_positive() => value,
            _ => {
                ignoradas += 1;
                continue;
            }
        };
        let _ = parsed;
        if competencias.len() >= MAX_COMPETENCIAS {
            return Err(CnisError::new(format!(
                "O CNIS excede {MAX_COMPETENCIAS} competências; divida a importação por período."
            )));
        }
        if !vistas.insert(competencia.clone()) {
            duplicadas += 1;
            continue;
        }
        competencias.push(CompetenciaCnis {
            competencia,
            salario,
        });
    }
    if competencias.is_empty() {
        return Err(CnisError::new(
            "Nenhuma competência com remuneração foi reconhecida; cole as linhas do extrato com mês/ano e valor.",
        ));
    }
    competencias.sort_by(|a, b| a.competencia.cmp(&b.competencia));
    let mut avisos = vec![
        "Extração assistida: confira cada competência e remuneração no extrato original antes de calcular."
            .to_string(),
        "Os valores do CNIS são nominais; corrija os salários para a data de referência antes do cálculo."
            .to_string(),
        "Indicadores de pendência não alteram a competência importada e continuam exigindo conferência manual."
            .to_string(),
    ];
    if ignoradas > 0 {
        let ignoradas_i64 = ignoradas as i64;
        avisos.push(format!(
            "{ignoradas} {} sem competência ou remuneração {}.",
            plural(ignoradas_i64, "linha", "linhas"),
            plural(ignoradas_i64, "foi ignorada", "foram ignoradas")
        ));
    }
    if duplicadas > 0 {
        let dup_i64 = duplicadas as i64;
        avisos.push(format!(
            "{duplicadas} {} {} {} apenas uma vez.",
            plural(dup_i64, "competência", "competências"),
            plural(dup_i64, "duplicada", "duplicadas"),
            plural(dup_i64, "foi mantida", "foram mantidas")
        ));
    }
    Ok(ParseCnisResult {
        resumo: ResumoCnisTexto {
            reconhecidas: competencias.len(),
            ignoradas,
            duplicadas,
        },
        competencias,
        avisos,
    })
}
