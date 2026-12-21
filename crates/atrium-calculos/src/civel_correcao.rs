//! Correção monetária direta, reversa e pró-rata exponencial, com comparativo
//! de índices. Espelha `lib/calc/civel-correcao.mjs`.

use crate::calendar::{days_between, days_in_month, parts_from_iso, periods_in_range};
use crate::civel::CivelDeps;
use crate::decimal::{
    add, div, mul, nth_root, parse_dec, percent_of, pow_int, round_to, sub, to_fixed_string,
    Decimal, RoundingMode,
};
use serde::{Deserialize, Serialize};

/// Erro determinístico da correção monetária.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CorrecaoCivelError(pub String);

impl CorrecaoCivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for CorrecaoCivelError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<String> for CorrecaoCivelError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, CorrecaoCivelError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))
}

fn one() -> Decimal {
    Decimal::one()
}

fn hundred() -> Decimal {
    Decimal::from_i64(100)
}

#[derive(Debug, Clone)]
struct Slice {
    period: String,
    days_covered: u32,
    days_in_month: u32,
}

fn build_half_open_month_slices(
    start_iso: &str,
    end_iso: &str,
) -> Result<Vec<Slice>, CorrecaoCivelError> {
    let start = parts_from_iso(start_iso, "data inicial")
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let end = parts_from_iso(end_iso, "data final")
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    if start_iso >= end_iso {
        return Ok(Vec::new());
    }
    let start_period = start_iso[0..7].to_string();
    let end_period = end_iso[0..7].to_string();
    if start_period == end_period {
        let dim =
            days_in_month(&start_period).map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        let covered = end.day as i64 - start.day as i64;
        return Ok(if covered > 0 {
            vec![Slice {
                period: start_period,
                days_covered: covered as u32,
                days_in_month: dim,
            }]
        } else {
            Vec::new()
        });
    }
    let periods = periods_in_range(&start_period, &end_period)
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let mut slices = Vec::new();
    for (i, p) in periods.iter().enumerate() {
        let dim = days_in_month(p).map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        let mut covered = dim;
        if i == 0 {
            covered = dim - start.day + 1;
        } else if i == periods.len() - 1 {
            covered = end.day - 1;
        }
        if covered > 0 {
            slices.push(Slice {
                period: p.clone(),
                days_covered: covered,
                days_in_month: dim,
            });
        }
    }
    Ok(slices)
}

fn build_full_month_slices(
    start_iso: &str,
    end_iso: &str,
) -> Result<Vec<Slice>, CorrecaoCivelError> {
    if start_iso >= end_iso {
        return Ok(Vec::new());
    }
    let _start = parts_from_iso(start_iso, "data inicial")
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let end = parts_from_iso(end_iso, "data final")
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let start_period = start_iso[0..7].to_string();
    let mut last_period = end_iso[0..7].to_string();
    if end.day == 1 && last_period > start_period {
        let ey = end.year;
        let em = end.month;
        last_period = if em == 1 {
            format!("{:04}-12", ey - 1)
        } else {
            format!("{ey:04}-{:02}", em - 1)
        };
    }
    if last_period < start_period {
        let dim =
            days_in_month(&start_period).map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        return Ok(vec![Slice {
            period: start_period,
            days_covered: dim,
            days_in_month: dim,
        }]);
    }
    let periods = periods_in_range(&start_period, &last_period)
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let mut slices = Vec::new();
    for period in periods {
        let dim = days_in_month(&period).map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        slices.push(Slice {
            period,
            days_covered: dim,
            days_in_month: dim,
        });
    }
    Ok(slices)
}

/// Passo de correção na memória.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PassoCorrecao {
    /// Competência.
    pub periodo: String,
    /// Dias cobertos.
    pub dias_cobertos: u32,
    /// Dias do mês.
    pub dias_no_mes: u32,
    /// Variação mensal original (4 casas).
    pub variacao_mensal_pct: String,
    /// Variação aplicada (6 casas).
    pub variacao_aplicada_pct: String,
    /// Fator do mês (8 casas).
    pub fator_mes: String,
    /// Fator acumulado (8 casas).
    pub fator_acumulado: String,
}

/// Cadeia de correção calculada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrecaoChainResult {
    /// Direção (`direta` ou `reversa`).
    pub direcao: String,
    /// Fator final (12 casas arredondado).
    pub fator: Decimal,
    /// Percentual final.
    pub percentual: Decimal,
    /// Dias corridos.
    pub dias_corridos: i64,
    /// Passos.
    pub passos: Vec<PassoCorrecao>,
}

/// Entrada da cadeia de correção.
#[derive(Debug, Clone)]
pub struct CorrecaoChainInput<'a> {
    /// Série.
    pub serie: &'a str,
    /// Data inicial.
    pub data_inicial: &'a str,
    /// Data final.
    pub data_final: &'a str,
    /// Pró-rata exponencial.
    pub pro_rata: bool,
    /// Expurgar deflação (taxa negativa vira zero).
    pub expurgar_deflacao: bool,
}

/// Calcula a cadeia de correção (direta ou reversa).
pub fn compute_correcao_chain(
    input: &CorrecaoChainInput<'_>,
    deps: &dyn CivelDeps,
) -> Result<CorrecaoChainResult, CorrecaoCivelError> {
    if input.serie.is_empty() {
        return Err(CorrecaoCivelError::new(
            "Informe o índice de correção monetária.",
        ));
    }
    let start_parts = parts_from_iso(input.data_inicial, "data inicial")
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let end_parts = parts_from_iso(input.data_final, "data final")
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let operational_years =
        crate::limits::MIN_OPERATIONAL_YEAR..=crate::limits::MAX_OPERATIONAL_YEAR;
    if !operational_years.contains(&start_parts.year)
        || !operational_years.contains(&end_parts.year)
    {
        return Err(CorrecaoCivelError::new(format!(
            "Datas fora da faixa operacional ({}-{}).",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    let is_reverse = input.data_final < input.data_inicial;
    let (low_parts, high_parts) = if is_reverse {
        (end_parts, start_parts)
    } else {
        (start_parts, end_parts)
    };
    let span_months = i64::from(high_parts.year - low_parts.year) * 12
        + (i64::from(high_parts.month) - i64::from(low_parts.month));
    if span_months < 0 || span_months as usize > crate::limits::MAX_MONTH_SPAN {
        return Err(CorrecaoCivelError::new(format!(
            "Intervalo entre {} e {} excede o limite de {} meses.",
            input.data_inicial,
            input.data_final,
            crate::limits::MAX_MONTH_SPAN
        )));
    }
    let low_date = if is_reverse {
        input.data_final
    } else {
        input.data_inicial
    };
    let high_date = if is_reverse {
        input.data_inicial
    } else {
        input.data_final
    };
    let slices = if input.pro_rata {
        build_half_open_month_slices(low_date, high_date)?
    } else {
        build_full_month_slices(low_date, high_date)?
    };
    let rows = deps
        .series_rows(input.serie)
        .map_err(CorrecaoCivelError::new)?;
    let mut rate_map = std::collections::BTreeMap::new();
    for row in rows {
        rate_map.insert(row.period, row.value);
    }
    let mut factor = one();
    let mut passos = Vec::new();
    for slice in slices {
        let raw_pct = rate_map.get(&slice.period).cloned().ok_or_else(|| {
            CorrecaoCivelError::new(format!(
                "Competência {} indisponível para a série {}.",
                slice.period, input.serie
            ))
        })?;
        let effective_pct = if input.expurgar_deflacao && raw_pct.is_negative() {
            Decimal::zero()
        } else {
            raw_pct.clone()
        };
        let (step_factor, applied_pct) = if slice.days_covered == slice.days_in_month {
            let step = add(&one(), &div(&effective_pct, &hundred())?);
            (step, effective_pct)
        } else {
            let base_factor = add(&one(), &div(&effective_pct, &hundred())?);
            let powered = pow_int(&base_factor, i64::from(slice.days_covered))
                .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
            let step = nth_root(&powered, i64::from(slice.days_in_month))
                .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
            let applied = mul(&sub(&step, &one()), &hundred());
            (step, applied)
        };
        factor = mul(&factor, &step_factor);
        passos.push(PassoCorrecao {
            periodo: slice.period,
            dias_cobertos: slice.days_covered,
            dias_no_mes: slice.days_in_month,
            variacao_mensal_pct: fixed(&raw_pct, 4)?,
            variacao_aplicada_pct: fixed(&applied_pct, 6)?,
            fator_mes: fixed(&step_factor, 8)?,
            fator_acumulado: fixed(&factor, 8)?,
        });
    }
    let final_factor = if is_reverse {
        round_to(&div(&one(), &factor)?, 12, RoundingMode::HalfUp)
            .map_err(|e| CorrecaoCivelError::new(e.to_string()))?
    } else {
        round_to(&factor, 12, RoundingMode::HalfUp)
            .map_err(|e| CorrecaoCivelError::new(e.to_string()))?
    };
    let percentual = mul(&sub(&final_factor, &one()), &hundred());
    let dias_corridos = days_between(input.data_inicial, input.data_final)
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    Ok(CorrecaoChainResult {
        direcao: if is_reverse { "reversa" } else { "direta" }.to_string(),
        fator: final_factor,
        percentual,
        dias_corridos,
        passos,
    })
}

/// Entrada pública da correção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrecaoInput {
    /// Valor base.
    pub valor: String,
    /// Data inicial.
    pub data_inicial: String,
    /// Data final.
    pub data_final: String,
    /// Série.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serie: Option<String>,
    /// Alias de série.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub indice: Option<String>,
    /// Pró-rata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pro_rata: Option<bool>,
    /// Expurgar deflação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expurgar_deflacao: Option<bool>,
    /// Juros mensal percentual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub juros_mensal_pct: Option<String>,
    /// Capitalização dos juros (`simples` ou `composto`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capitalizacao_juros: Option<String>,
    /// Multa percentual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multa_pct: Option<String>,
    /// Honorários percentuais.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub honorarios_pct: Option<String>,
    /// Séries comparadas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub series_comparadas: Option<Vec<String>>,
}

/// Resumo da correção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrecaoResumo {
    /// Valor original.
    pub valor_original: String,
    /// Fator de correção.
    pub fator_correcao: String,
    /// Percentual de correção.
    pub percentual_correcao: String,
    /// Valor corrigido.
    pub valor_corrigido: String,
    /// Diferença de correção.
    pub diferenca_correcao: String,
    /// Taxa total de juros (%).
    pub juros_taxa_total_pct: String,
    /// Valor dos juros.
    pub juros: String,
    /// Multa.
    pub multa: String,
    /// Honorários.
    pub honorarios: String,
    /// Total.
    pub total: String,
}

/// Item do comparativo entre índices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparativoItem {
    /// Série.
    pub serie: String,
    /// Sucesso?
    pub ok: bool,
    /// Fator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator: Option<String>,
    /// Percentual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub percentual: Option<String>,
    /// Valor corrigido.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_corrigido: Option<String>,
    /// Erro.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erro: Option<String>,
}

/// Resultado da correção monetária.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrecaoResult {
    /// Modalidade.
    pub modalidade: String,
    /// Direção.
    pub direcao: String,
    /// Série.
    pub serie: String,
    /// Data inicial.
    pub data_inicial: String,
    /// Data final.
    pub data_final: String,
    /// Dias corridos.
    pub dias_corridos: i64,
    /// Pró-rata.
    pub pro_rata: bool,
    /// Expurgar deflação.
    pub expurgar_deflacao: bool,
    /// Resumo.
    pub resumo: CorrecaoResumo,
    /// Passos.
    pub passos: Vec<PassoCorrecao>,
    /// Comparativo entre séries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparativo: Option<Vec<ComparativoItem>>,
}

/// Calcula a atualização monetária completa.
pub fn build_correcao_calculation(
    input: &CorrecaoInput,
    deps: &dyn CivelDeps,
) -> Result<CorrecaoResult, CorrecaoCivelError> {
    let valor_original = parse_dec(&input.valor)
        .map_err(|_| CorrecaoCivelError::new(format!("Valor inválido: {}.", input.valor)))?;
    if valor_original.is_negative() {
        return Err(CorrecaoCivelError::new(
            "O valor base não pode ser negativo.",
        ));
    }
    let serie = input
        .serie
        .as_deref()
        .or(input.indice.as_deref())
        .unwrap_or("IPCA")
        .trim()
        .to_string();
    let pro_rata = input.pro_rata.unwrap_or(true);
    let expurgar_deflacao = input.expurgar_deflacao.unwrap_or(false);
    let chain = compute_correcao_chain(
        &CorrecaoChainInput {
            serie: &serie,
            data_inicial: &input.data_inicial,
            data_final: &input.data_final,
            pro_rata,
            expurgar_deflacao,
        },
        deps,
    )?;
    let valor_corrigido = round_to(&mul(&valor_original, &chain.fator), 2, RoundingMode::HalfUp)
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let original_round = round_to(&valor_original, 2, RoundingMode::HalfUp)
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
    let diferenca_correcao = sub(&valor_corrigido, &original_round);
    let juros_mensal_pct = match &input.juros_mensal_pct {
        Some(raw) => parse_dec(raw).map_err(|_| {
            CorrecaoCivelError::new(format!("Percentual de juros inválido: {raw}."))
        })?,
        None => Decimal::zero(),
    };
    let capitalizacao_juros = if input.capitalizacao_juros.as_deref() == Some("composto") {
        "composto"
    } else {
        "simples"
    };
    let multa_pct = match &input.multa_pct {
        Some(raw) => parse_dec(raw).map_err(|_| {
            CorrecaoCivelError::new(format!("Percentual de multa inválido: {raw}."))
        })?,
        None => Decimal::zero(),
    };
    let honorarios_pct = match &input.honorarios_pct {
        Some(raw) => parse_dec(raw).map_err(|_| {
            CorrecaoCivelError::new(format!("Percentual de honorários inválido: {raw}."))
        })?,
        None => Decimal::zero(),
    };
    if juros_mensal_pct.is_negative() || multa_pct.is_negative() || honorarios_pct.is_negative() {
        return Err(CorrecaoCivelError::new(
            "Percentuais de juros, multa e honorários não podem ser negativos.",
        ));
    }
    let max_rate = Decimal::from_i64(crate::limits::MAX_RATE_PCT);
    if juros_mensal_pct.gt(&max_rate) || multa_pct.gt(&max_rate) || honorarios_pct.gt(&max_rate) {
        return Err(CorrecaoCivelError::new(format!(
            "Percentuais de juros, multa e honorários excedem o limite máximo permitido ({}%).",
            crate::limits::MAX_RATE_PCT
        )));
    }
    let mut juros_taxa_total_pct = Decimal::zero();
    let mut juros_valor = Decimal::zero();
    if juros_mensal_pct.is_positive() && chain.direcao == "direta" && chain.dias_corridos > 0 {
        let meses_equiv = div(
            &Decimal::from_i64(chain.dias_corridos),
            &Decimal::from_i64(30),
        )
        .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        if capitalizacao_juros == "simples" {
            juros_taxa_total_pct = mul(&juros_mensal_pct, &meses_equiv);
            let juros_bruto = percent_of(&valor_corrigido, &juros_taxa_total_pct);
            juros_valor = round_to(&juros_bruto, 2, RoundingMode::HalfUp)
                .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        } else {
            let whole_months = chain.dias_corridos / 30;
            let rem_days = chain.dias_corridos - whole_months * 30;
            let base_factor = add(&one(), &div(&juros_mensal_pct, &hundred())?);
            let whole_factor = pow_int(&base_factor, whole_months)
                .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
            let rem_factor = if rem_days > 0 {
                add(
                    &one(),
                    &div(
                        &mul(&juros_mensal_pct, &Decimal::from_i64(rem_days)),
                        &Decimal::from_i64(3000),
                    )?,
                )
            } else {
                one()
            };
            let total_factor = mul(&whole_factor, &rem_factor);
            let net = sub(&total_factor, &one());
            juros_taxa_total_pct = mul(&net, &hundred());
            let raw = mul(&valor_corrigido, &net);
            juros_valor = round_to(&raw, 2, RoundingMode::HalfUp)
                .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
        }
    }
    let subtotal_com_juros = add(&valor_corrigido, &juros_valor);
    let multa_valor = if multa_pct.is_positive() {
        let raw = percent_of(&subtotal_com_juros, &multa_pct);
        round_to(&raw, 2, RoundingMode::HalfUp)
            .map_err(|e| CorrecaoCivelError::new(e.to_string()))?
    } else {
        Decimal::zero()
    };
    let base_honorarios = add(&subtotal_com_juros, &multa_valor);
    let honorarios_valor = if honorarios_pct.is_positive() {
        let raw = percent_of(&base_honorarios, &honorarios_pct);
        round_to(&raw, 2, RoundingMode::HalfUp)
            .map_err(|e| CorrecaoCivelError::new(e.to_string()))?
    } else {
        Decimal::zero()
    };
    let total = add(&base_honorarios, &honorarios_valor);
    let mut comparativo = None;
    if let Some(series) = &input.series_comparadas {
        if !series.is_empty() {
            let mut items = Vec::new();
            for serie_key in series {
                match compute_correcao_chain(
                    &CorrecaoChainInput {
                        serie: serie_key,
                        data_inicial: &input.data_inicial,
                        data_final: &input.data_final,
                        pro_rata,
                        expurgar_deflacao,
                    },
                    deps,
                ) {
                    Ok(c) => {
                        let corr =
                            round_to(&mul(&valor_original, &c.fator), 2, RoundingMode::HalfUp)
                                .map_err(|e| CorrecaoCivelError::new(e.to_string()))?;
                        items.push(ComparativoItem {
                            serie: serie_key.clone(),
                            ok: true,
                            fator: Some(fixed(&c.fator, 6)?),
                            percentual: Some(fixed(&c.percentual, 4)?),
                            valor_corrigido: Some(fixed(&corr, 2)?),
                            erro: None,
                        });
                    }
                    Err(err) => {
                        let message = if err.0.is_empty() {
                            "Indisponível para o período".to_string()
                        } else {
                            err.0
                        };
                        items.push(ComparativoItem {
                            serie: serie_key.clone(),
                            ok: false,
                            fator: None,
                            percentual: None,
                            valor_corrigido: None,
                            erro: Some(message),
                        });
                    }
                }
            }
            comparativo = Some(items);
        }
    }
    Ok(CorrecaoResult {
        modalidade: "correcao_monetaria".to_string(),
        direcao: chain.direcao.clone(),
        serie,
        data_inicial: input.data_inicial.clone(),
        data_final: input.data_final.clone(),
        dias_corridos: chain.dias_corridos,
        pro_rata,
        expurgar_deflacao,
        resumo: CorrecaoResumo {
            valor_original: fixed(&valor_original, 2)?,
            fator_correcao: fixed(&chain.fator, 6)?,
            percentual_correcao: fixed(&chain.percentual, 4)?,
            valor_corrigido: fixed(&valor_corrigido, 2)?,
            diferenca_correcao: fixed(&diferenca_correcao, 2)?,
            juros_taxa_total_pct: fixed(&juros_taxa_total_pct, 4)?,
            juros: fixed(&juros_valor, 2)?,
            multa: fixed(&multa_valor, 2)?,
            honorarios: fixed(&honorarios_valor, 2)?,
            total: fixed(&total, 2)?,
        },
        passos: chain.passos,
        comparativo,
    })
}
