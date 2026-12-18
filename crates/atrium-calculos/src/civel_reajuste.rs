//! Reajuste periódico de aluguéis e contratos, com piso anti-deflação e
//! minuta de notificação. Espelha `lib/calc/civel-reajuste.mjs`.

use crate::calendar::{assert_period_value, month_after};
use crate::civel::CivelDeps;
use crate::decimal::{
    add, div, format_br, mul, parse_dec, round_to, sub, to_fixed_string, Decimal, RoundingMode,
};
use serde::{Deserialize, Serialize};

/// Erro determinístico de reajuste.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ReajusteCivelError(pub String);

impl ReajusteCivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for ReajusteCivelError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<String> for ReajusteCivelError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, ReajusteCivelError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| ReajusteCivelError::new(e.to_string()))
}

fn round_to_dec(
    value: &Decimal,
    decimals: u32,
    mode: RoundingMode,
) -> Result<Decimal, ReajusteCivelError> {
    round_to(value, decimals, mode).map_err(|e| ReajusteCivelError::new(e.to_string()))
}

fn br(value: &Decimal, decimals: u32) -> Result<String, ReajusteCivelError> {
    format_br(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| ReajusteCivelError::new(e.to_string()))
}

/// Entrada do reajuste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReajusteInput {
    /// Valor inicial.
    pub valor_inicial: String,
    /// Competência inicial.
    pub competencia_inicio: String,
    /// Competência final opcional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub competencia_fim: Option<String>,
    /// Periodicidade em meses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub periodicidade_meses: Option<i64>,
    /// Série.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serie: Option<String>,
    /// Alias de série.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indice: Option<String>,
    /// Congelar deflação (padrão true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub congelar_deflacao: Option<bool>,
}

/// Mês de um ciclo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MesReajuste {
    /// Competência.
    pub periodo: String,
    /// Variação mensal (4 casas).
    pub variacao_pct: String,
    /// Fator acumulado (8 casas).
    pub fator_acumulado: String,
}

/// Ciclo de reajuste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CicloReajuste {
    /// Número do ciclo.
    pub ciclo: i64,
    /// Competência inicial do ciclo.
    pub de_competencia: String,
    /// Competência final do ciclo.
    pub ate_competencia: String,
    /// Valor anterior.
    pub valor_anterior: String,
    /// Fator do ciclo (8 casas).
    pub fator_ciclo: String,
    /// Percentual do ciclo (4 casas).
    pub percentual_ciclo: String,
    /// Deflação congelada?
    pub deflacao_congelada: bool,
    /// Valor reajustado.
    pub valor_reajustado: String,
    /// Meses do ciclo.
    pub meses: Vec<MesReajuste>,
}

/// Resumo do reajuste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoReajuste {
    /// Valor inicial.
    pub valor_inicial: String,
    /// Valor atual.
    pub valor_atual: String,
    /// Percentual acumulado total.
    pub percentual_acumulado_total: String,
    /// Fator acumulado total.
    pub fator_acumulado_total: String,
    /// Total de ciclos.
    pub total_ciclos: usize,
    /// Total.
    pub total: String,
}

/// Resultado do reajuste.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReajusteResult {
    /// Modalidade.
    pub modalidade: String,
    /// Série.
    pub serie: String,
    /// Competência inicial.
    pub competencia_inicio: String,
    /// Competência final efetiva.
    pub competencia_fim: String,
    /// Periodicidade.
    pub periodicidade_meses: i64,
    /// Congelar deflação.
    pub congelar_deflacao: bool,
    /// Resumo.
    pub resumo: ResumoReajuste,
    /// Ciclos.
    pub ciclos: Vec<CicloReajuste>,
    /// Minuta de notificação.
    pub notificacao_texto: String,
}

/// Calcula o reajuste locatício.
pub fn build_reajuste_calculation(
    input: &ReajusteInput,
    deps: &dyn CivelDeps,
) -> Result<ReajusteResult, ReajusteCivelError> {
    let valor_inicial_raw = parse_dec(&input.valor_inicial).map_err(|_| {
        ReajusteCivelError::new(format!("Valor inicial inválido: {}.", input.valor_inicial))
    })?;
    let valor_inicial = round_to_dec(&valor_inicial_raw, 2, RoundingMode::HalfUp)?;
    if !valor_inicial.is_positive() {
        return Err(ReajusteCivelError::new(
            "O valor inicial do contrato/aluguel deve ser maior que zero.",
        ));
    }
    let periodo = input.periodicidade_meses.unwrap_or(12);
    if !(1..=36).contains(&periodo) {
        return Err(ReajusteCivelError::new(
            "A periodicidade do reajuste deve estar entre 1 e 36 meses.",
        ));
    }
    assert_period_value(&input.competencia_inicio, "competência inicial").map_err(|_| {
        ReajusteCivelError::new(format!(
            "competência inicial inválido: {}. Use AAAA-MM.",
            input.competencia_inicio
        ))
    })?;
    let competencia_fim = match &input.competencia_fim {
        Some(value) if !value.is_empty() => {
            assert_period_value(value, "competência final").map_err(|_| {
                ReajusteCivelError::new(format!(
                    "competência final inválido: {value}. Use AAAA-MM."
                ))
            })?;
            Some(value.clone())
        }
        _ => None,
    };
    if let Some(fim) = &competencia_fim {
        if fim < &input.competencia_inicio {
            return Err(ReajusteCivelError::new(
                "A competência final não pode ser anterior à inicial.",
            ));
        }
    }
    let serie = input
        .serie
        .as_deref()
        .or(input.indice.as_deref())
        .unwrap_or("IGP-M")
        .trim()
        .to_string();
    let congelar_deflacao = input.congelar_deflacao.unwrap_or(true);
    let rows = deps.series_rows(&serie).map_err(ReajusteCivelError::new)?;
    let mut rate_map = std::collections::BTreeMap::new();
    for row in rows {
        rate_map.insert(row.period, row.value);
    }
    let available_last = rate_map.keys().last().cloned();
    let limit_period = match &competencia_fim {
        Some(fim) => Some(fim.clone()),
        None => available_last,
    };
    let Some(limit_period) = limit_period else {
        return Err(ReajusteCivelError::new(format!(
            "Sem dados disponíveis para {serie} a partir de {}.",
            input.competencia_inicio
        )));
    };
    if limit_period < input.competencia_inicio {
        return Err(ReajusteCivelError::new(format!(
            "Sem dados disponíveis para {serie} a partir de {}.",
            input.competencia_inicio
        )));
    }
    let mut ciclos = Vec::new();
    let mut current_period = input.competencia_inicio.clone();
    let mut valor_corrente = valor_inicial.clone();
    let mut ciclo_num = 1i64;
    let one = Decimal::one();
    let hundred = Decimal::from_i64(100);
    while current_period <= limit_period {
        let mut meses = Vec::new();
        let mut factor = one.clone();
        let mut cursor = current_period.clone();
        let mut complete = true;
        for _ in 0..periodo {
            if cursor > limit_period {
                complete = false;
                break;
            }
            let Some(pct) = rate_map.get(&cursor) else {
                complete = false;
                break;
            };
            let step_factor = add(&one, &div(pct, &hundred)?);
            factor = mul(&factor, &step_factor);
            meses.push(MesReajuste {
                periodo: cursor.clone(),
                variacao_pct: fixed(pct, 4)?,
                fator_acumulado: fixed(&factor, 8)?,
            });
            cursor = month_after(&cursor).map_err(|e| ReajusteCivelError::new(e.to_string()))?;
        }
        if !complete || meses.len() < periodo as usize {
            break;
        }
        let raw_factor = round_to_dec(&factor, 8, RoundingMode::HalfUp)?;
        let is_negative_cycle = raw_factor.lt(&one);
        let deflacao_congelada = congelar_deflacao && is_negative_cycle;
        let applied_factor = if deflacao_congelada {
            one.clone()
        } else {
            raw_factor
        };
        let percentual_ciclo = mul(&sub(&applied_factor, &one), &hundred);
        let valor_reajustado = round_to_dec(
            &mul(&valor_corrente, &applied_factor),
            2,
            RoundingMode::HalfUp,
        )?;
        let de_competencia = meses
            .first()
            .map(|mes| mes.periodo.clone())
            .unwrap_or_default();
        let ate_competencia = meses
            .last()
            .map(|mes| mes.periodo.clone())
            .unwrap_or_default();
        ciclos.push(CicloReajuste {
            ciclo: ciclo_num,
            de_competencia,
            ate_competencia,
            valor_anterior: fixed(&valor_corrente, 2)?,
            fator_ciclo: fixed(&applied_factor, 8)?,
            percentual_ciclo: fixed(&percentual_ciclo, 4)?,
            deflacao_congelada,
            valor_reajustado: fixed(&valor_reajustado, 2)?,
            meses,
        });
        valor_corrente = valor_reajustado;
        current_period = cursor;
        ciclo_num += 1;
    }
    if ciclos.is_empty() {
        return Err(ReajusteCivelError::new(format!(
            "Não há {periodo} competências fechadas de {serie} a partir de {} para formar 1 ciclo completo.",
            input.competencia_inicio
        )));
    }
    let fator_total = round_to_dec(
        &div(&valor_corrente, &valor_inicial)?,
        8,
        RoundingMode::HalfUp,
    )?;
    let pct_total = mul(&sub(&fator_total, &one), &hundred);
    let ultimo = ciclos
        .last()
        .cloned()
        .ok_or_else(|| ReajusteCivelError::new("Ciclo ausente."))?;
    let valor_anterior_dec =
        parse_dec(&ultimo.valor_anterior).map_err(|e| ReajusteCivelError::new(e.to_string()))?;
    let percentual_ciclo_dec =
        parse_dec(&ultimo.percentual_ciclo).map_err(|e| ReajusteCivelError::new(e.to_string()))?;
    let pct_total_dec = pct_total.clone();
    let fator_total_dec = fator_total.clone();
    let congelada_texto = if ultimo.deflacao_congelada {
        " (aplicada cláusula de piso zero em deflação)"
    } else {
        ""
    };
    let notificacao_texto = [
        "NOTIFICAÇÃO DE REAJUSTE CONTRATUAL DE LOCAÇÃO".to_string(),
        String::new(),
        format!(
            "Nos termos do contrato de locação vigente e conforme o índice pactuado ({serie}), comunicamos a atualização do valor locatício para o novo ciclo contratual:"
        ),
        format!(
            "• Ciclo apurado: {} a {}",
            ultimo.de_competencia, ultimo.ate_competencia
        ),
        format!(
            "• Valor anterior: R$ {}",
            br(&valor_anterior_dec, 2)?
        ),
        format!(
            "• Variação aplicada no ciclo: {}%{}",
            br(&percentual_ciclo_dec, 4)?,
            congelada_texto
        ),
        format!(
            "• Novo aluguel mensal vigente: R$ {}",
            br(&valor_corrente, 2)?
        ),
        String::new(),
        format!(
            "Variação acumulada desde {}: {}% (fator {}).",
            input.competencia_inicio,
            br(&pct_total_dec, 4)?,
            br(&fator_total_dec, 6)?
        ),
    ]
    .join("\n");
    Ok(ReajusteResult {
        modalidade: "reajuste_aluguel".to_string(),
        serie,
        competencia_inicio: input.competencia_inicio.clone(),
        competencia_fim: ultimo.ate_competencia.clone(),
        periodicidade_meses: periodo,
        congelar_deflacao,
        resumo: ResumoReajuste {
            valor_inicial: fixed(&valor_inicial, 2)?,
            valor_atual: fixed(&valor_corrente, 2)?,
            percentual_acumulado_total: fixed(&pct_total, 4)?,
            fator_acumulado_total: fixed(&fator_total, 6)?,
            total_ciclos: ciclos.len(),
            total: fixed(&valor_corrente, 2)?,
        },
        ciclos,
        notificacao_texto,
    })
}
