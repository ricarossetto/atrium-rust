//! Tempo de contribuição por vínculos, concomitância, fatores, marcos
//! EC 20/1998 e EC 103/2019, carência e período de graça.
//! Espelha `lib/calc/tempo-contribuicao.mjs`.

use crate::calendar::{
    add_days, days_between, days_in_month, month_after, month_of, parts_from_iso,
};
use crate::plural::plural;
use serde::{Deserialize, Serialize};

/// Erro determinístico de tempo de contribuição.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct TempoContribuicaoError(pub String);

impl TempoContribuicaoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Tipos de vínculo aceitos.
pub const TIPOS_VINCULO: [&str; 8] = [
    "empregado",
    "empregado_domestico",
    "contribuinte_individual",
    "avulso",
    "facultativo",
    "rural",
    "especial",
    "servidor",
];

const MARCO_EC20: &str = "1998-12-16";
const MARCO_EC103: &str = "2019-11-13";

fn assert_iso(value: &str, label: &str) -> Result<(), TempoContribuicaoError> {
    let bytes = value.as_bytes();
    if value.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
        || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return Err(TempoContribuicaoError::new(format!(
            "{label} inválida: use AAAA-MM-DD."
        )));
    }
    let parts = parts_from_iso(value, label)
        .map_err(|_| TempoContribuicaoError::new(format!("{label} inválida: {value}.")))?;
    if parts.year < crate::limits::MIN_OPERATIONAL_YEAR
        || parts.year > crate::limits::MAX_OPERATIONAL_YEAR
    {
        return Err(TempoContribuicaoError::new(format!(
            "{label} fora da faixa operacional ({} a {}): {value}.",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    Ok(())
}

fn dias_inclusivos(inicio: &str, fim: &str) -> Result<i64, TempoContribuicaoError> {
    Ok(days_between(inicio, fim).map_err(|e| TempoContribuicaoError::new(e.to_string()))? + 1)
}

fn parse_json_f64(value: &serde_json::Value) -> Option<f64> {
    match value {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().replace(',', ".").parse::<f64>().ok(),
        _ => None,
    }
}

fn fator_valido(fator: Option<&serde_json::Value>) -> Result<f64, TempoContribuicaoError> {
    let Some(value) = fator else {
        return Ok(1.0);
    };
    if value.is_null() {
        return Ok(1.0);
    }
    let Some(numero) = parse_json_f64(value) else {
        return Err(TempoContribuicaoError::new(format!(
            "Fator inválido: {value}. Informe um número entre 0 e 3."
        )));
    };
    if !numero.is_finite() || numero <= 0.0 || numero > 3.0 {
        return Err(TempoContribuicaoError::new(format!(
            "Fator inválido: {value}. Informe um número entre 0 e 3."
        )));
    }
    Ok(numero)
}

/// Vínculo declarado na entrada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VinculoInput {
    /// Início do vínculo.
    pub inicio: String,
    /// Fim do vínculo (aberto exige data de referência).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fim: Option<String>,
    /// Empresa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empresa: Option<String>,
    /// Tipo de vínculo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tipo: Option<String>,
    /// Fator de conversão (0..3].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator: Option<serde_json::Value>,
}

/// Entrada do cálculo de tempo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct TempoInput {
    /// Vínculos.
    #[serde(default)]
    pub vinculos: Vec<VinculoInput>,
    /// Data de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_referencia: Option<String>,
}

/// Vínculo processado.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VinculoProcessado {
    /// Índice original (1-based).
    pub indice: usize,
    /// Tipo.
    pub tipo: String,
    /// Empresa.
    pub empresa: Option<String>,
    /// Início.
    pub inicio: String,
    /// Fim.
    pub fim: String,
    /// Fator.
    pub fator: f64,
    /// Dias declarados.
    pub dias: i64,
    /// Dias efetivos (fator aplicado).
    pub dias_efetivos: i64,
    /// Concomitante?
    pub concomitante: bool,
    /// Sobreposto?
    pub sobreposto: bool,
}

/// Total em anos/meses/dias.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotalTempo {
    /// Anos.
    pub anos: i64,
    /// Meses.
    pub meses: i64,
    /// Dias.
    pub dias: i64,
}

/// Marcos temporais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MarcosTempo {
    /// Até a EC 20/1998.
    pub ate_ec20: i64,
    /// Até a EC 103/2019.
    pub ate_ec103: i64,
    /// Após a EC 103/2019.
    pub apos_ec103: i64,
}

/// Resultado do tempo de contribuição.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TempoResult {
    /// Vínculos processados.
    pub vinculos: Vec<VinculoProcessado>,
    /// Total de dias declarados.
    pub total_dias: i64,
    /// Total de dias efetivos.
    pub total_dias_efetivos: i64,
    /// Total decomposto.
    pub total: TotalTempo,
    /// Carência em meses distintos.
    pub carencia_meses: usize,
    /// Marcos.
    pub marcos: MarcosTempo,
    /// Avisos.
    pub avisos: Vec<String>,
}

fn arredondar_positivo(valor: f64) -> i64 {
    (valor + 0.5).floor() as i64
}

/// Calcula tempo de contribuição.
pub fn calcular_tempo_contribuicao(
    input: &TempoInput,
) -> Result<TempoResult, TempoContribuicaoError> {
    if input.vinculos.is_empty() {
        return Err(TempoContribuicaoError::new(
            "Informe ao menos um vínculo para calcular o tempo.",
        ));
    }
    if input.vinculos.len() > crate::limits::MAX_CALC_ITEMS {
        return Err(TempoContribuicaoError::new(format!(
            "Quantidade de vínculos excede o limite de {}.",
            crate::limits::MAX_CALC_ITEMS
        )));
    }
    if let Some(data_ref) = &input.data_referencia {
        if !data_ref.is_empty() {
            assert_iso(data_ref, "Data de referência")?;
        }
    }
    struct Normalizado {
        indice: usize,
        tipo: String,
        empresa: Option<String>,
        inicio: String,
        fim: String,
        fator: f64,
    }
    let mut normalizados = Vec::new();
    for (index, vinculo) in input.vinculos.iter().enumerate() {
        let indice = index + 1;
        assert_iso(&vinculo.inicio, &format!("Início do vínculo {indice}"))?;
        let fim = match vinculo.fim.as_deref() {
            Some(value) if !value.is_empty() => {
                assert_iso(value, &format!("Fim do vínculo {indice}"))?;
                value.to_string()
            }
            _ => match input.data_referencia.as_deref() {
                Some(value) if !value.is_empty() => value.to_string(),
                _ => {
                    return Err(TempoContribuicaoError::new(format!(
                        "Vínculo {indice} sem fim exige uma data de referência."
                    )));
                }
            },
        };
        if fim.as_str() < vinculo.inicio.as_str() {
            return Err(TempoContribuicaoError::new(format!(
                "Vínculo {indice} termina antes de começar."
            )));
        }
        let tipo = vinculo
            .tipo
            .clone()
            .unwrap_or_else(|| "empregado".to_string());
        if !TIPOS_VINCULO.contains(&tipo.as_str()) {
            return Err(TempoContribuicaoError::new(format!(
                "Tipo de vínculo desconhecido: {tipo}."
            )));
        }
        let empresa = vinculo.empresa.as_deref().and_then(|value| {
            if value.is_empty() {
                None
            } else {
                Some(value.chars().take(120).collect::<String>())
            }
        });
        let fator = fator_valido(vinculo.fator.as_ref())?;
        normalizados.push(Normalizado {
            indice,
            tipo,
            empresa,
            inicio: vinculo.inicio.clone(),
            fim,
            fator,
        });
    }
    normalizados.sort_by(|a, b| a.inicio.cmp(&b.inicio).then_with(|| a.fim.cmp(&b.fim)));

    let mut processados: Vec<VinculoProcessado> = Vec::new();
    struct Efativo {
        inicio: String,
        fim: String,
        fator: f64,
    }
    let mut efetivos: Vec<Efativo> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut total_dias = 0i64;
    let mut total_dias_efetivos = 0i64;
    let mut competencias = std::collections::BTreeSet::new();
    for vinculo in normalizados {
        let inicio_efetivo = match cursor.as_deref() {
            Some(cursor_value) if vinculo.inicio.as_str() <= cursor_value => {
                add_days(cursor_value, 1).map_err(|e| TempoContribuicaoError::new(e.to_string()))?
            }
            _ => vinculo.inicio.clone(),
        };
        let concomitante = inicio_efetivo.as_str() > vinculo.inicio.as_str();
        let sobreposto = inicio_efetivo.as_str() > vinculo.fim.as_str();
        let dias = if sobreposto {
            0
        } else {
            dias_inclusivos(&inicio_efetivo, &vinculo.fim)?
        };
        let dias_efetivos = arredondar_positivo(dias as f64 * vinculo.fator);
        total_dias += dias;
        total_dias_efetivos += dias_efetivos;
        if dias > 0 {
            efetivos.push(Efativo {
                inicio: inicio_efetivo.clone(),
                fim: vinculo.fim.clone(),
                fator: vinculo.fator,
            });
            let inicio_parts = parts_from_iso(&inicio_efetivo, "início do vínculo")
                .map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
            let fim_parts = parts_from_iso(&vinculo.fim, "fim do vínculo")
                .map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
            let span_months = (fim_parts.year - inicio_parts.year) * 12
                + (fim_parts.month as i32 - inicio_parts.month as i32)
                + 1;
            if span_months < 0 || span_months as usize > crate::limits::MAX_MONTH_SPAN {
                return Err(TempoContribuicaoError::new(format!(
                    "Vínculo {} excede a janela máxima de {} meses.",
                    vinculo.indice,
                    crate::limits::MAX_MONTH_SPAN
                )));
            }
            let mut periodo = month_of(&inicio_efetivo)
                .map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
            let ultimo_periodo =
                month_of(&vinculo.fim).map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
            while periodo.as_str() <= ultimo_periodo.as_str() {
                competencias.insert(periodo.clone());
                if competencias.len() > crate::limits::MAX_MONTH_SPAN {
                    return Err(TempoContribuicaoError::new(format!(
                        "Período total excede o limite de {} competências.",
                        crate::limits::MAX_MONTH_SPAN
                    )));
                }
                periodo = month_after(&periodo)
                    .map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
            }
            if cursor
                .as_deref()
                .is_none_or(|current| vinculo.fim.as_str() > current)
            {
                cursor = Some(vinculo.fim.clone());
            }
        }
        processados.push(VinculoProcessado {
            indice: vinculo.indice,
            tipo: vinculo.tipo,
            empresa: vinculo.empresa,
            inicio: vinculo.inicio,
            fim: vinculo.fim,
            fator: vinculo.fator,
            dias,
            dias_efetivos,
            concomitante,
            sobreposto,
        });
    }

    let anos = total_dias_efetivos / 365;
    let meses = (total_dias_efetivos % 365) / 30;
    let dias = total_dias_efetivos - anos * 365 - meses * 30;
    let mut ate_ec20 = 0i64;
    let mut ate_ec103 = 0i64;
    let mut apos_ec103 = 0i64;
    for fatia in &efetivos {
        let fim20 = if fatia.fim.as_str() < MARCO_EC20 {
            fatia.fim.as_str()
        } else {
            MARCO_EC20
        };
        if fatia.inicio.as_str() <= fim20 {
            ate_ec20 +=
                arredondar_positivo(dias_inclusivos(&fatia.inicio, fim20)? as f64 * fatia.fator);
        }
        let fim103 = if fatia.fim.as_str() < MARCO_EC103 {
            fatia.fim.as_str()
        } else {
            MARCO_EC103
        };
        if fatia.inicio.as_str() <= fim103 {
            ate_ec103 +=
                arredondar_positivo(dias_inclusivos(&fatia.inicio, fim103)? as f64 * fatia.fator);
        }
        let inicio103 = if fatia.inicio.as_str() > MARCO_EC103 {
            fatia.inicio.clone()
        } else {
            add_days(MARCO_EC103, 1).map_err(|e| TempoContribuicaoError::new(e.to_string()))?
        };
        if inicio103.as_str() <= fatia.fim.as_str() {
            apos_ec103 +=
                arredondar_positivo(dias_inclusivos(&inicio103, &fatia.fim)? as f64 * fatia.fator);
        }
    }
    let mut avisos = vec![
        "Tempo informado é declaratório: confira cada vínculo no CNIS e nos documentos antes de usar o resultado.".to_string(),
        "Tempo especial, rural e PcD exigem análise própria de enquadramento e não são convertidos automaticamente.".to_string(),
    ];
    let com_concomitancia = processados.iter().filter(|v| v.concomitante).count() as i64;
    if com_concomitancia > 0 {
        avisos.push(format!(
            "{com_concomitancia} {} com período concomitante: apenas a parcela não sobreposta foi somada.",
            plural(com_concomitancia, "vínculo", "vínculos")
        ));
    }
    Ok(TempoResult {
        vinculos: processados,
        total_dias,
        total_dias_efetivos,
        total: TotalTempo { anos, meses, dias },
        carencia_meses: competencias.len(),
        marcos: MarcosTempo {
            ate_ec20,
            ate_ec103,
            apos_ec103,
        },
        avisos,
    })
}

fn parse_json_integer(value: Option<&serde_json::Value>) -> Option<i64> {
    match value? {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i)
            } else {
                let f = n.as_f64()?;
                if f.fract() == 0.0 && f.is_finite() {
                    Some(f as i64)
                } else {
                    None
                }
            }
        }
        serde_json::Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Entrada do período de graça.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PeriodoGracaInput {
    /// Última contribuição.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ultima_contribuicao: Option<String>,
    /// Contribuições mensais.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contribuicoes_meses: Option<serde_json::Value>,
    /// Data de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_referencia: Option<String>,
    /// Desemprego comprovado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desemprego_comprovado: Option<bool>,
}

/// Resultado do período de graça.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeriodoGracaResult {
    /// Última contribuição.
    pub ultima_contribuicao: String,
    /// Contribuições mensais.
    pub contribuicoes_meses: i64,
    /// Meses do período.
    pub meses_periodo: i64,
    /// Prorrogação para 24 meses.
    pub prorrogacao: bool,
    /// Acréscimo por desemprego.
    pub acrescimo_desemprego: i64,
    /// Fim do período.
    pub fim_periodo: String,
    /// Mantém qualidade (null sem data de referência).
    pub mantem_qualidade: Option<bool>,
    /// Data de referência.
    pub data_referencia: Option<String>,
    /// Avisos.
    pub avisos: Vec<String>,
}

fn add_months_iso(iso: &str, months: i64) -> Result<String, TempoContribuicaoError> {
    let parts =
        parts_from_iso(iso, "data").map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
    let total = i64::from(parts.year) * 12 + i64::from(parts.month - 1) + months;
    let novo_ano = total.div_euclid(12);
    let novo_mes = (total.rem_euclid(12) + 1) as u32;
    let period = format!("{novo_ano:04}-{novo_mes:02}");
    let ultimo_dia =
        days_in_month(&period).map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
    let novo_dia = parts.day.min(ultimo_dia);
    Ok(format!("{:04}-{:02}-{:02}", novo_ano, novo_mes, novo_dia))
}

/// Calcula o período de graça (art. 15 da Lei 8.213/1991).
pub fn calcular_periodo_graca(
    input: &PeriodoGracaInput,
) -> Result<PeriodoGracaResult, TempoContribuicaoError> {
    let ultima_raw = input.ultima_contribuicao.clone().unwrap_or_default();
    assert_iso(&ultima_raw, "Última contribuição")?;
    let referencia = match input.data_referencia.as_deref() {
        Some(value) if !value.is_empty() => {
            assert_iso(value, "Data de referência")?;
            Some(value.to_string())
        }
        _ => None,
    };
    let Some(meses) = parse_json_integer(input.contribuicoes_meses.as_ref()) else {
        return Err(TempoContribuicaoError::new(
            "Contribuições mensais devem ser um número inteiro não negativo.",
        ));
    };
    if meses < 0 {
        return Err(TempoContribuicaoError::new(
            "Contribuições mensais devem ser um número inteiro não negativo.",
        ));
    }
    let prorrogacao = meses >= 120;
    let base = if prorrogacao { 24 } else { 12 };
    let acrescimo = if input.desemprego_comprovado.unwrap_or(false) {
        12
    } else {
        0
    };
    let meses_totais = base + acrescimo;
    let inicio_mes = format!("{}-01", &ultima_raw[0..7]);
    let fim = add_days(
        &add_months_iso(&add_months_iso(&inicio_mes, meses_totais)?, 1)?,
        -1,
    )
    .map_err(|e| TempoContribuicaoError::new(e.to_string()))?;
    let mut avisos = Vec::new();
    if prorrogacao {
        avisos.push(
            "Prorrogação para 24 meses aplicada por 120 ou mais contribuições mensais (art. 15, § 1º, Lei 8.213/1991)."
                .to_string(),
        );
    }
    if acrescimo > 0 {
        avisos.push(
            "Acréscimo de 12 meses por desemprego comprovado; exige registro no sistema e prova documental."
                .to_string(),
        );
    }
    let mantem = referencia
        .as_deref()
        .map(|data_ref| data_ref <= fim.as_str());
    Ok(PeriodoGracaResult {
        ultima_contribuicao: ultima_raw,
        contribuicoes_meses: meses,
        meses_periodo: meses_totais,
        prorrogacao,
        acrescimo_desemprego: acrescimo,
        fim_periodo: fim,
        mantem_qualidade: mantem,
        data_referencia: referencia,
        avisos,
    })
}
