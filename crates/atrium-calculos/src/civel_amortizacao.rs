//! Tabelas PRICE e SAC analíticas com carência, tarifas/CET e absorção de
//! centavos na última parcela. Espelha `lib/calc/civel-amortizacao.mjs`.

use crate::decimal::{
    add, div, mul, nth_root, parse_dec, pow_int, round_to, sub, to_fixed_string, Decimal,
    RoundingMode,
};
use serde::{Deserialize, Serialize};

/// Erro determinístico de amortização.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct AmortizacaoCivelError(pub String);

impl AmortizacaoCivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for AmortizacaoCivelError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<String> for AmortizacaoCivelError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, AmortizacaoCivelError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| AmortizacaoCivelError::new(e.to_string()))
}

fn round2(value: &Decimal) -> Result<Decimal, AmortizacaoCivelError> {
    round_to(value, 2, RoundingMode::HalfUp).map_err(|e| AmortizacaoCivelError::new(e.to_string()))
}

fn parse_opt(value: &Option<String>, label: &str) -> Result<Decimal, AmortizacaoCivelError> {
    match value {
        Some(raw) => parse_dec(raw)
            .map_err(|_| AmortizacaoCivelError::new(format!("{label} inválido: {raw}."))),
        None => Ok(Decimal::zero()),
    }
}

/// Taxa mensal efetiva a partir de taxa mensal, semestral ou anual.
pub fn resolve_monthly_effective_rate(
    rate_pct: &str,
    periodicidade: &str,
    tipo_taxa_anual: &str,
) -> Result<Decimal, AmortizacaoCivelError> {
    let parsed = parse_dec(rate_pct)
        .map_err(|_| AmortizacaoCivelError::new(format!("Taxa inválida: {rate_pct}.")))?;
    let r = div(&parsed, &Decimal::from_i64(100))?;
    let one = Decimal::one();
    match periodicidade {
        "mensal" => Ok(r),
        "semestral" => {
            if tipo_taxa_anual == "nominal" {
                Ok(div(&r, &Decimal::from_i64(6))?)
            } else {
                let base = add(&one, &r);
                Ok(sub(&nth_root(&base, 6)?, &one))
            }
        }
        "anual" => {
            if tipo_taxa_anual == "nominal" {
                Ok(div(&r, &Decimal::from_i64(12))?)
            } else {
                let base = add(&one, &r);
                Ok(sub(&nth_root(&base, 12)?, &one))
            }
        }
        other => Err(AmortizacaoCivelError::new(format!(
            "Periodicidade da taxa inválida: {other}."
        ))),
    }
}

fn solve_irr_monthly_pct(
    net_loan_received: &Decimal,
    cashflows: &[Decimal],
) -> Result<Decimal, AmortizacaoCivelError> {
    let mut low = Decimal::zero();
    let mut high = parse_dec("0.50").map_err(|e| AmortizacaoCivelError::new(e.to_string()))?;
    let two = Decimal::from_i64(2);
    let one = Decimal::one();
    for _ in 0..55 {
        let mid = div(&add(&low, &high), &two)?;
        let mut npv = net_loan_received.neg();
        let one_plus = add(&one, &mid);
        let mut discount = one.clone();
        for cashflow in cashflows {
            discount = mul(&discount, &one_plus);
            npv = add(&npv, &div(cashflow, &discount)?);
        }
        if npv.is_positive() {
            low = mid;
        } else {
            high = mid;
        }
    }
    Ok(mul(&div(&add(&low, &high), &two)?, &Decimal::from_i64(100)))
}

/// Entrada de amortização.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AmortizacaoInput {
    /// Sistema (`PRICE`, `SAC` ou `COMPARATIVO`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sistema: Option<String>,
    /// Valor do bem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_bem: Option<String>,
    /// Alias para valor financiado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_financiado: Option<String>,
    /// Entrada.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrada: Option<String>,
    /// Tarifas financiadas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tarifas_financiadas: Option<String>,
    /// Prazo em meses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prazo_meses: Option<i64>,
    /// Carência em meses (0 a 600; valores maiores são rejeitados).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carencia_meses: Option<i64>,
    /// Modo de carência (`juros_pagos` ou `juros_capitalizados`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modo_carencia: Option<String>,
    /// Entrada no ato (antecipação).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entrada_no_ato: Option<bool>,
    /// Taxa de juros.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taxa_juros: Option<String>,
    /// Periodicidade da taxa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub periodicidade_taxa: Option<String>,
    /// Tipo da taxa anual (`efetiva` ou `nominal`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tipo_taxa_anual: Option<String>,
}

/// Linha do cronograma.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CronogramaAmortizacao {
    /// Número da parcela.
    pub parcela: i64,
    /// Fase (`carencia` ou `amortizacao`).
    pub fase: String,
    /// Saldo inicial.
    pub saldo_inicial: String,
    /// Juros.
    pub juros: String,
    /// Amortização.
    pub amortizacao: String,
    /// Prestação/encargo.
    pub prestacao: String,
    /// Saldo final.
    pub saldo_final: String,
    /// Prestação decimal (interno, não serializado).
    #[serde(skip)]
    pub prestacao_dec: Decimal,
}

/// Resumo da amortização.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoAmortizacao {
    /// Valor financiado base.
    pub valor_financiado_base: String,
    /// Saldo após a carência.
    pub saldo_apos_carencia: String,
    /// Taxa mensal efetiva (%).
    pub taxa_mensal_efetiva_pct: String,
    /// Taxa anual equivalente (%).
    pub taxa_anual_equivalente_pct: String,
    /// CET simplificado mensal (%).
    pub cet_simplificado_mensal_pct: String,
    /// Primeira prestação.
    pub primeira_prestacao: String,
    /// Última prestação.
    pub ultima_prestacao: String,
    /// Total de juros.
    pub total_juros: String,
    /// Total amortizado.
    pub total_amortizado: String,
    /// Total pago.
    pub total: String,
    /// Economia de juros do SAC (preenchida no comparativo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economia_juros_sac: Option<String>,
}

/// Detalhe de um sistema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SistemaAmortizacao {
    /// Resumo.
    pub resumo: ResumoAmortizacao,
    /// Cronograma.
    pub cronograma: Vec<CronogramaAmortizacao>,
}

/// Comparativo PRICE x SAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComparativoAmortizacao {
    /// PRICE.
    pub price: SistemaAmortizacao,
    /// SAC.
    pub sac: SistemaAmortizacao,
    /// Economia de juros do SAC.
    pub economia_juros_sac: String,
}

/// Resultado da amortização.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmortizacaoResult {
    /// Modalidade.
    pub modalidade: String,
    /// Sistema ativo.
    pub sistema_ativo: String,
    /// Modo de visão.
    pub modo_visao: String,
    /// Resumo do sistema ativo.
    pub resumo: ResumoAmortizacao,
    /// Comparativo.
    pub comparativo: ComparativoAmortizacao,
    /// Cronograma do sistema ativo.
    pub cronograma: Vec<CronogramaAmortizacao>,
}

struct SingleAmortizacao {
    sistema: String,
    resumo: ResumoAmortizacao,
    total_juros_dec: Decimal,
    cronograma: Vec<CronogramaAmortizacao>,
}

fn build_single_amortization(
    input: &AmortizacaoInput,
    sistema_override: &str,
) -> Result<SingleAmortizacao, AmortizacaoCivelError> {
    let sistema = if sistema_override.eq_ignore_ascii_case("SAC") {
        "SAC"
    } else {
        "PRICE"
    };
    let valor_bem = parse_opt(
        &input
            .valor_bem
            .clone()
            .or_else(|| input.valor_financiado.clone()),
        "Valor do bem",
    )?;
    let entrada = parse_opt(&input.entrada, "Entrada")?;
    let tarifas = parse_opt(&input.tarifas_financiadas, "Tarifas financiadas")?;
    let prazo = input.prazo_meses.unwrap_or(0);
    let carencia_i64 = input.carencia_meses.unwrap_or(0);
    let modo_carencia = if carencia_i64 > 0 {
        input
            .modo_carencia
            .as_deref()
            .unwrap_or("juros_pagos")
            .to_string()
    } else {
        "sem".to_string()
    };
    let entrada_no_ato = input.entrada_no_ato.unwrap_or(false);
    if !(1..=600).contains(&prazo) {
        return Err(AmortizacaoCivelError::new(
            "O prazo deve estar entre 1 e 600 meses.",
        ));
    }
    if !(0..=600).contains(&carencia_i64) {
        return Err(AmortizacaoCivelError::new(
            "A carência deve estar entre 0 e 600 meses.",
        ));
    }
    if !valor_bem.is_positive() {
        return Err(AmortizacaoCivelError::new(
            "O valor do bem deve ser maior que zero.",
        ));
    }
    if entrada.is_negative() || entrada.gte(&valor_bem) {
        return Err(AmortizacaoCivelError::new(
            "A entrada deve ser menor que o valor do bem e não negativa.",
        ));
    }
    if tarifas.is_negative() {
        return Err(AmortizacaoCivelError::new(
            "As tarifas financiadas não podem ser negativas.",
        ));
    }
    let taxa_juros_pct = parse_opt(&input.taxa_juros, "Taxa de juros")?;
    if taxa_juros_pct.is_negative() {
        return Err(AmortizacaoCivelError::new(
            "A taxa de juros não pode ser negativa.",
        ));
    }
    if taxa_juros_pct.gt(&Decimal::from_i64(crate::limits::MAX_RATE_PCT)) {
        return Err(AmortizacaoCivelError::new(format!(
            "A taxa de juros excede o limite máximo permitido ({}%).",
            crate::limits::MAX_RATE_PCT
        )));
    }
    let periodicidade = input.periodicidade_taxa.as_deref().unwrap_or("mensal");
    let tipo_taxa = input.tipo_taxa_anual.as_deref().unwrap_or("efetiva");
    let taxa_str = fixed(&taxa_juros_pct, 18)?;
    let taxa_str = taxa_str
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_string();
    let r = resolve_monthly_effective_rate(&taxa_str, periodicidade, tipo_taxa)?;
    let taxa_mensal_efetiva_pct = mul(&r, &Decimal::from_i64(100));
    let one = Decimal::one();
    let taxa_anual_equivalente_pct = mul(
        &sub(&pow_int(&add(&one, &r), 12)?, &one),
        &Decimal::from_i64(100),
    );
    let valor_financiado_base = round2(&add(&sub(&valor_bem, &entrada), &tarifas))?;
    let mut saldo = valor_financiado_base.clone();
    let mut cronograma: Vec<CronogramaAmortizacao> = Vec::new();
    let mut total_juros = Decimal::zero();
    let mut total_amortizado = Decimal::zero();
    let mut total_pago = Decimal::zero();

    for c in 1..=carencia_i64 {
        let saldo_ini = saldo.clone();
        let juros_mes = round2(&mul(&saldo_ini, &r))?;
        if modo_carencia == "juros_capitalizados" {
            saldo = round2(&add(&saldo_ini, &juros_mes))?;
            cronograma.push(CronogramaAmortizacao {
                parcela: c,
                fase: "carencia".to_string(),
                saldo_inicial: fixed(&saldo_ini, 2)?,
                juros: fixed(&juros_mes, 2)?,
                amortizacao: "0.00".to_string(),
                prestacao: "0.00".to_string(),
                saldo_final: fixed(&saldo, 2)?,
                prestacao_dec: Decimal::zero(),
            });
        } else {
            total_juros = add(&total_juros, &juros_mes);
            total_pago = add(&total_pago, &juros_mes);
            cronograma.push(CronogramaAmortizacao {
                parcela: c,
                fase: "carencia".to_string(),
                saldo_inicial: fixed(&saldo_ini, 2)?,
                juros: fixed(&juros_mes, 2)?,
                amortizacao: "0.00".to_string(),
                prestacao: fixed(&juros_mes, 2)?,
                saldo_final: fixed(&saldo_ini, 2)?,
                prestacao_dec: juros_mes,
            });
        }
    }
    let saldo_apos_carencia = saldo.clone();

    if sistema == "PRICE" {
        let pmt_fixa = if r.is_zero() {
            round2(&div(&saldo_apos_carencia, &Decimal::from_i64(prazo))?)?
        } else {
            let factor_pow = pow_int(&add(&one, &r), prazo)?;
            let num = mul(&r, &factor_pow);
            let den = sub(&factor_pow, &one);
            let raw_pmt = mul(&saldo_apos_carencia, &div(&num, &den)?);
            let raw_pmt = if entrada_no_ato && entrada.is_zero() {
                div(&raw_pmt, &add(&one, &r))?
            } else {
                raw_pmt
            };
            round2(&raw_pmt)?
        };
        for k in 1..=prazo {
            let saldo_ini = saldo.clone();
            let is_first_anticipated = k == 1 && entrada_no_ato && entrada.is_zero();
            let juros = if is_first_anticipated {
                Decimal::zero()
            } else {
                round2(&mul(&saldo_ini, &r))?
            };
            let (amortizacao, prestacao, saldo_final) = if k == prazo {
                let amort = saldo_ini.clone();
                let prest = round2(&add(&amort, &juros))?;
                (amort, prest, Decimal::zero())
            } else {
                let prest = pmt_fixa.clone();
                let amort = round2(&sub(&prest, &juros))?;
                let saldo_f = round2(&sub(&saldo_ini, &amort))?;
                (amort, prest, saldo_f)
            };
            saldo = saldo_final.clone();
            total_juros = add(&total_juros, &juros);
            total_amortizado = add(&total_amortizado, &amortizacao);
            total_pago = add(&total_pago, &prestacao);
            cronograma.push(CronogramaAmortizacao {
                parcela: carencia_i64 + k,
                fase: "amortizacao".to_string(),
                saldo_inicial: fixed(&saldo_ini, 2)?,
                juros: fixed(&juros, 2)?,
                amortizacao: fixed(&amortizacao, 2)?,
                prestacao: fixed(&prestacao, 2)?,
                saldo_final: fixed(&saldo_final, 2)?,
                prestacao_dec: prestacao,
            });
        }
    } else {
        let amort_const = round2(&div(&saldo_apos_carencia, &Decimal::from_i64(prazo))?)?;
        for k in 1..=prazo {
            let saldo_ini = saldo.clone();
            let juros = round2(&mul(&saldo_ini, &r))?;
            let amortizacao = if k == prazo {
                saldo_ini.clone()
            } else {
                amort_const.clone()
            };
            let prestacao = round2(&add(&amortizacao, &juros))?;
            let saldo_final = if k == prazo {
                Decimal::zero()
            } else {
                round2(&sub(&saldo_ini, &amortizacao))?
            };
            saldo = saldo_final.clone();
            total_juros = add(&total_juros, &juros);
            total_amortizado = add(&total_amortizado, &amortizacao);
            total_pago = add(&total_pago, &prestacao);
            cronograma.push(CronogramaAmortizacao {
                parcela: carencia_i64 + k,
                fase: "amortizacao".to_string(),
                saldo_inicial: fixed(&saldo_ini, 2)?,
                juros: fixed(&juros, 2)?,
                amortizacao: fixed(&amortizacao, 2)?,
                prestacao: fixed(&prestacao, 2)?,
                saldo_final: fixed(&saldo_final, 2)?,
                prestacao_dec: prestacao,
            });
        }
    }

    let amort_rows: Vec<&CronogramaAmortizacao> = cronograma
        .iter()
        .filter(|row| row.fase == "amortizacao")
        .collect();
    let primeira_prestacao = amort_rows
        .first()
        .map(|row| row.prestacao_dec.clone())
        .unwrap_or_else(Decimal::zero);
    let ultima_prestacao = amort_rows
        .last()
        .map(|row| row.prestacao_dec.clone())
        .unwrap_or_else(Decimal::zero);
    let net_received = sub(&valor_bem, &entrada);
    let cet_pct = if tarifas.is_positive() || carencia_i64 > 0 {
        let cashflows: Vec<Decimal> = cronograma
            .iter()
            .map(|row| row.prestacao_dec.clone())
            .collect();
        solve_irr_monthly_pct(&net_received, &cashflows)?
    } else {
        taxa_mensal_efetiva_pct.clone()
    };
    let resumo = ResumoAmortizacao {
        valor_financiado_base: fixed(&valor_financiado_base, 2)?,
        saldo_apos_carencia: fixed(&saldo_apos_carencia, 2)?,
        taxa_mensal_efetiva_pct: fixed(&taxa_mensal_efetiva_pct, 4)?,
        taxa_anual_equivalente_pct: fixed(&taxa_anual_equivalente_pct, 4)?,
        cet_simplificado_mensal_pct: fixed(&cet_pct, 4)?,
        primeira_prestacao: fixed(&primeira_prestacao, 2)?,
        ultima_prestacao: fixed(&ultima_prestacao, 2)?,
        total_juros: fixed(&total_juros, 2)?,
        total_amortizado: fixed(&total_amortizado, 2)?,
        total: fixed(&total_pago, 2)?,
        economia_juros_sac: None,
    };
    Ok(SingleAmortizacao {
        sistema: sistema.to_string(),
        resumo,
        total_juros_dec: total_juros,
        cronograma,
    })
}

/// Calcula PRICE e SAC e o comparativo.
pub fn build_amortizacao_calculation(
    input: &AmortizacaoInput,
) -> Result<AmortizacaoResult, AmortizacaoCivelError> {
    let price = build_single_amortization(input, "PRICE")?;
    let sac = build_single_amortization(input, "SAC")?;
    let sistema = input
        .sistema
        .as_deref()
        .unwrap_or("COMPARATIVO")
        .to_uppercase();
    let principal = if sistema == "SAC" { &sac } else { &price };
    let economia = sub(&price.total_juros_dec, &sac.total_juros_dec);
    let economia_str = fixed(&economia, 2)?;
    let mut resumo = principal.resumo.clone();
    resumo.economia_juros_sac = Some(economia_str.clone());
    let modo_visao = if sistema == "PRICE" || sistema == "SAC" {
        sistema
    } else {
        "COMPARATIVO".to_string()
    };
    let comparativo = ComparativoAmortizacao {
        price: SistemaAmortizacao {
            resumo: price.resumo.clone(),
            cronograma: price.cronograma.clone(),
        },
        sac: SistemaAmortizacao {
            resumo: sac.resumo.clone(),
            cronograma: sac.cronograma.clone(),
        },
        economia_juros_sac: economia_str,
    };
    Ok(AmortizacaoResult {
        modalidade: "amortizacao_price_sac".to_string(),
        sistema_ativo: principal.sistema.clone(),
        modo_visao,
        resumo,
        comparativo,
        cronograma: principal.cronograma.clone(),
    })
}
