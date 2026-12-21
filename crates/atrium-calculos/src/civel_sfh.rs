//! Financiamento imobiliário SFH (SACRE, SAC e PRICE) com TR, recálculo
//! cíclico anual, MIP, DFI, TCA e arredondamento bancário `half-down`.
//! Espelha `lib/calc/civel-sfh.mjs`.

use crate::decimal::{
    add, div, mul, parse_dec, pow_int, round_to, sub, to_fixed_string, Decimal, RoundingMode,
};
use serde::{Deserialize, Serialize};

/// Erro determinístico do SFH.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SfhCivelError(pub String);

impl SfhCivelError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for SfhCivelError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<String> for SfhCivelError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, SfhCivelError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| SfhCivelError::new(e.to_string()))
}

fn round_money(value: &Decimal) -> Result<Decimal, SfhCivelError> {
    round_to(value, 2, RoundingMode::HalfUp).map_err(|e| SfhCivelError::new(e.to_string()))
}

fn round_or_half_down(value: &Decimal, use_half_down: bool) -> Result<Decimal, SfhCivelError> {
    let mode = if use_half_down {
        RoundingMode::HalfDown
    } else {
        RoundingMode::HalfUp
    };
    round_to(value, 2, mode).map_err(|e| SfhCivelError::new(e.to_string()))
}

fn parse_opt(value: &Option<String>, label: &str) -> Result<Decimal, SfhCivelError> {
    match value {
        Some(raw) => {
            parse_dec(raw).map_err(|_| SfhCivelError::new(format!("{label} inválido: {raw}.")))
        }
        None => Ok(Decimal::zero()),
    }
}

/// Entrada de financiamento SFH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SfhInput {
    /// Sistema (`SACRE`, `SAC` ou `PRICE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sistema: Option<String>,
    /// Valor do imóvel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_imovel: Option<String>,
    /// Valor financiado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valor_financiado: Option<String>,
    /// Taxa anual nominal (%).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taxa_juros_anual_nominal_pct: Option<String>,
    /// TR mensal (%).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tr_mensal_pct: Option<String>,
    /// Prazo em anos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prazo_anos: Option<i64>,
    /// Ciclo de recálculo em meses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ciclo_recalculo_meses: Option<i64>,
    /// MIP mensal (%).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mip_pct_mensal: Option<String>,
    /// DFI mensal (%).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dfi_pct_mensal: Option<String>,
    /// Taxa administrativa mensal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taxa_administracao_mensal: Option<String>,
    /// Usar arredondamento bancário.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usar_arredondamento_bancario: Option<bool>,
    /// Usar truncamento Dr. Calc.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usar_truncamento_dr_calc: Option<bool>,
}

/// Linha do cronograma SFH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SfhCronogramaRow {
    /// Mês.
    pub mes: i64,
    /// Ano do contrato.
    pub ano_contrato: i64,
    /// Saldo atualizado pela TR.
    pub saldo_atualizado_tr: String,
    /// Correção TR.
    pub correcao_tr: String,
    /// Amortização.
    pub amortizacao: String,
    /// Juros.
    pub juros: String,
    /// Prestação base.
    pub prestacao_base: String,
    /// Seguro MIP.
    pub seguro_mip: String,
    /// Seguro DFI.
    pub seguro_dfi: String,
    /// Taxa administrativa.
    pub taxa_adm: String,
    /// Prestação total.
    pub prestacao_total: String,
    /// Saldo devedor final.
    pub saldo_devedor_final: String,
}

/// Resumo SFH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SfhResumo {
    /// Valor do imóvel.
    pub valor_imovel: String,
    /// Valor financiado.
    pub valor_financiado: String,
    /// LTV (%).
    pub ltv_pct: String,
    /// Taxa anual nominal (%).
    pub taxa_juros_anual_nominal_pct: String,
    /// TR mensal (%).
    pub tr_mensal_pct: String,
    /// Taxa mensal efetiva com TR (%).
    pub taxa_mensal_efetiva_com_tr_pct: String,
    /// Primeira prestação total.
    pub primeira_prestacao_total: String,
    /// Maior prestação total.
    pub maior_prestacao_total: String,
    /// Última prestação total.
    pub ultima_prestacao_total: String,
    /// Total de correção TR.
    pub total_correcao_tr: String,
    /// Total amortizado.
    pub total_amortizado: String,
    /// Total de juros.
    pub total_juros: String,
    /// Total de seguros e taxas.
    pub total_seguros_e_taxas: String,
    /// Total pago.
    pub total: String,
}

/// Resultado de um sistema SFH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SfhSistema {
    /// Resumo.
    pub resumo: SfhResumo,
    /// Cronograma.
    pub cronograma: Vec<SfhCronogramaRow>,
}

/// Comparativo dos sistemas SFH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SfhComparativo {
    /// SACRE.
    pub sacre: ResumoWrapper,
    /// SAC.
    pub sac: ResumoWrapper,
    /// PRICE.
    pub price: ResumoWrapper,
}

/// Envelope de resumo usado no comparativo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumoWrapper {
    /// Resumo.
    pub resumo: SfhResumo,
}

/// Resultado completo SFH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SfhResult {
    /// Modalidade.
    pub modalidade: String,
    /// Sistema ativo.
    pub sistema_ativo: String,
    /// Prazo em meses.
    pub prazo_meses: i64,
    /// Resumo ativo.
    pub resumo: SfhResumo,
    /// Comparativo.
    pub comparativo: SfhComparativo,
    /// Cronograma ativo.
    pub cronograma: Vec<SfhCronogramaRow>,
}

/// Resultado de um sistema SFH isolado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SfhSingleResult {
    /// Sistema.
    pub sistema: String,
    /// Prazo em meses.
    pub prazo_meses: i64,
    /// Resumo.
    pub resumo: SfhResumo,
    /// Cronograma.
    pub cronograma: Vec<SfhCronogramaRow>,
}

/// Calcula um sistema SFH isolado.
pub fn build_single_sfh(
    input: &SfhInput,
    sistema_override: &str,
) -> Result<SfhSingleResult, SfhCivelError> {
    build_single_sfh_internal(input, sistema_override)
}

fn build_single_sfh_internal(
    input: &SfhInput,
    sistema_override: &str,
) -> Result<SfhSingleResult, SfhCivelError> {
    let raw_sys = if sistema_override.is_empty() {
        input.sistema.as_deref().unwrap_or("SACRE").to_uppercase()
    } else {
        sistema_override.to_uppercase()
    };
    let sistema = match raw_sys.as_str() {
        "SAC" => "SAC",
        "PRICE" => "PRICE",
        _ => "SACRE",
    };
    let valor_imovel = parse_opt(&input.valor_imovel, "Valor do imóvel")?;
    let valor_financiado = parse_opt(&input.valor_financiado, "Valor financiado")?;
    let ju_anual_pct = parse_opt(&input.taxa_juros_anual_nominal_pct, "Taxa de juros anual")?;
    let tr_mensal_pct = parse_opt(&input.tr_mensal_pct, "TR mensal")?;
    let prazo_anos = input.prazo_anos.unwrap_or(0);
    let ciclo_recalc_i64 = input.ciclo_recalculo_meses.unwrap_or(12).max(1);
    let mip_pct_raw = parse_opt(&input.mip_pct_mensal, "MIP")?;
    let dfi_pct_raw = parse_opt(&input.dfi_pct_mensal, "DFI")?;
    let mip_pct = div(&mip_pct_raw, &Decimal::from_i64(100))?;
    let dfi_pct = div(&dfi_pct_raw, &Decimal::from_i64(100))?;
    let tca_raw = parse_opt(&input.taxa_administracao_mensal, "Taxa administrativa")?;
    let use_half_down = input.usar_arredondamento_bancario.unwrap_or(true)
        && input.usar_truncamento_dr_calc.unwrap_or(true);
    if !valor_financiado.is_positive() || !valor_imovel.is_positive() {
        return Err(SfhCivelError::new(
            "Os valores do imóvel e do financiamento devem ser positivos.",
        ));
    }
    if !(1..=40).contains(&prazo_anos) {
        return Err(SfhCivelError::new(
            "O prazo do financiamento habitacional deve estar entre 1 e 40 anos.",
        ));
    }
    let total_meses = prazo_anos * 12;
    if ju_anual_pct.is_negative() || tr_mensal_pct.is_negative() {
        return Err(SfhCivelError::new(
            "As taxas de juros e TR não podem ser negativas.",
        ));
    }
    if mip_pct_raw.is_negative() || dfi_pct_raw.is_negative() || tca_raw.is_negative() {
        return Err(SfhCivelError::new(
            "MIP, DFI e taxa de administração não podem ser negativos.",
        ));
    }
    let tca = round_money(&tca_raw)?;
    let max_rate = Decimal::from_i64(crate::limits::MAX_RATE_PCT);
    if ju_anual_pct.gt(&max_rate)
        || tr_mensal_pct.gt(&max_rate)
        || mip_pct_raw.gt(&max_rate)
        || dfi_pct_raw.gt(&max_rate)
    {
        return Err(SfhCivelError::new(format!(
            "As taxas informadas excedem o limite máximo permitido ({}%).",
            crate::limits::MAX_RATE_PCT
        )));
    }
    let ju_anual = div(&ju_anual_pct, &Decimal::from_i64(100))?;
    let ju_mensal = div(&ju_anual, &Decimal::from_i64(12))?;
    let tr = div(&tr_mensal_pct, &Decimal::from_i64(100))?;
    let taxa_verdadeira_mensal_pct = mul(
        &add(&add(&tr, &ju_mensal), &mul(&tr, &ju_mensal)),
        &Decimal::from_i64(100),
    );
    let ltv_pct = mul(
        &div(&valor_financiado, &valor_imovel)?,
        &Decimal::from_i64(100),
    );
    let mut saldo = round_money(&valor_financiado)?;
    let mut cronograma = Vec::new();
    let mut total_tr = Decimal::zero();
    let mut total_amort = Decimal::zero();
    let mut total_juros = Decimal::zero();
    let mut total_encargos = Decimal::zero();
    let mut total_pago = Decimal::zero();
    let mut maior_prestacao = Decimal::zero();
    let mut prestacao_ciclo = Decimal::zero();
    let one = Decimal::one();

    for m in 1..=total_meses {
        let ano_contrato = (m + 11) / 12;
        let meses_restantes = total_meses - m + 1;
        if (m - 1) % ciclo_recalc_i64 == 0 {
            if sistema == "PRICE" {
                if ju_mensal.is_zero() {
                    let raw = div(&saldo, &Decimal::from_i64(meses_restantes))?;
                    prestacao_ciclo = round_or_half_down(&raw, use_half_down)?;
                } else {
                    let factor = pow_int(&add(&one, &ju_mensal), meses_restantes)?;
                    let num = mul(&saldo, &mul(&ju_mensal, &factor));
                    let den = sub(&factor, &one);
                    let raw = div(&num, &den)?;
                    prestacao_ciclo = round_or_half_down(&raw, use_half_down)?;
                }
            } else if sistema == "SACRE" {
                let ciclos_restantes = if ciclo_recalc_i64 >= meses_restantes {
                    1
                } else {
                    (meses_restantes + ciclo_recalc_i64 - 1) / ciclo_recalc_i64
                };
                let ciclos_restantes = Decimal::from_i64(ciclos_restantes.max(1));
                let amort_ciclo = div(&saldo, &ciclos_restantes)?;
                let juros_ano = mul(&ju_anual, &saldo);
                let raw = div(
                    &add(&amort_ciclo, &juros_ano),
                    &Decimal::from_i64(ciclo_recalc_i64),
                )?;
                prestacao_ciclo = round_or_half_down(&raw, use_half_down)?;
            }
        }
        let saldo_anterior = saldo.clone();
        let saldo_com_tr =
            round_or_half_down(&mul(&saldo_anterior, &add(&one, &tr)), use_half_down)?;
        let correcao_tr = round_money(&sub(&saldo_com_tr, &saldo_anterior))?;
        let mut juros = round_or_half_down(&mul(&saldo_com_tr, &ju_mensal), use_half_down)?;
        let mut amortizacao;
        let mut prestacao_base;
        let is_last = m == total_meses;
        if sistema == "SAC" {
            amortizacao = if is_last {
                saldo_com_tr.clone()
            } else {
                round_or_half_down(
                    &div(&saldo_com_tr, &Decimal::from_i64(meses_restantes))?,
                    use_half_down,
                )?
            };
            prestacao_base = round_money(&add(&amortizacao, &juros))?;
        } else if sistema == "SACRE" {
            if is_last {
                amortizacao = saldo_com_tr.clone();
                prestacao_base = round_money(&add(&amortizacao, &juros))?;
            } else {
                prestacao_base = prestacao_ciclo.clone();
                let amort_calc = round_or_half_down(&sub(&prestacao_base, &juros), use_half_down)?;
                let exceeds = amort_calc.gt(&saldo_com_tr);
                amortizacao = if exceeds {
                    saldo_com_tr.clone()
                } else {
                    amort_calc
                };
                if exceeds {
                    prestacao_base = round_money(&add(&amortizacao, &juros))?;
                }
            }
        } else {
            if is_last {
                amortizacao = saldo_com_tr.clone();
                prestacao_base = round_money(&add(&amortizacao, &juros))?;
            } else {
                prestacao_base = prestacao_ciclo.clone();
                amortizacao = round_or_half_down(&sub(&prestacao_base, &juros), use_half_down)?;
                if amortizacao.gt(&saldo_com_tr) {
                    amortizacao = saldo_com_tr.clone();
                    prestacao_base = round_money(&add(&amortizacao, &juros))?;
                }
            }
        }
        let saldo_final = if is_last {
            Decimal::zero()
        } else {
            round_or_half_down(&sub(&saldo_com_tr, &amortizacao), use_half_down)?
        };
        if use_half_down {
            if is_last {
                amortizacao = saldo_anterior.clone();
                juros = round_money(&sub(&prestacao_base, &amortizacao))?;
            } else {
                amortizacao = round_money(&sub(&saldo_anterior, &saldo_final))?;
                juros = round_money(&sub(&prestacao_base, &amortizacao))?;
            }
        }
        saldo = saldo_final.clone();
        let seguro_mip = round_money(&mul(&saldo_com_tr, &mip_pct))?;
        let seguro_dfi = round_money(&mul(&valor_imovel, &dfi_pct))?;
        let prestacao_total = round_money(&add(
            &add(&add(&prestacao_base, &seguro_mip), &seguro_dfi),
            &tca,
        ))?;
        if prestacao_total.gt(&maior_prestacao) {
            maior_prestacao = prestacao_total.clone();
        }
        total_tr = add(&total_tr, &correcao_tr);
        total_amort = add(&total_amort, &amortizacao);
        total_juros = add(&total_juros, &juros);
        total_encargos = add(&total_encargos, &add(&add(&seguro_mip, &seguro_dfi), &tca));
        total_pago = add(&total_pago, &prestacao_total);
        cronograma.push(SfhCronogramaRow {
            mes: m,
            ano_contrato,
            saldo_atualizado_tr: fixed(&saldo_com_tr, 2)?,
            correcao_tr: fixed(&correcao_tr, 2)?,
            amortizacao: fixed(&amortizacao, 2)?,
            juros: fixed(&juros, 2)?,
            prestacao_base: fixed(&prestacao_base, 2)?,
            seguro_mip: fixed(&seguro_mip, 2)?,
            seguro_dfi: fixed(&seguro_dfi, 2)?,
            taxa_adm: fixed(&tca, 2)?,
            prestacao_total: fixed(&prestacao_total, 2)?,
            saldo_devedor_final: fixed(&saldo_final, 2)?,
        });
    }
    let primeira = cronograma
        .first()
        .map(|row| row.prestacao_total.clone())
        .unwrap_or_else(|| "0.00".to_string());
    let ultima = cronograma
        .last()
        .map(|row| row.prestacao_total.clone())
        .unwrap_or_else(|| "0.00".to_string());
    let resumo = SfhResumo {
        valor_imovel: fixed(&valor_imovel, 2)?,
        valor_financiado: fixed(&valor_financiado, 2)?,
        ltv_pct: fixed(&ltv_pct, 1)?,
        taxa_juros_anual_nominal_pct: fixed(&ju_anual_pct, 2)?,
        tr_mensal_pct: fixed(&tr_mensal_pct, 4)?,
        taxa_mensal_efetiva_com_tr_pct: fixed(&taxa_verdadeira_mensal_pct, 4)?,
        primeira_prestacao_total: primeira,
        maior_prestacao_total: fixed(&maior_prestacao, 2)?,
        ultima_prestacao_total: ultima,
        total_correcao_tr: fixed(&total_tr, 2)?,
        total_amortizado: fixed(&total_amort, 2)?,
        total_juros: fixed(&total_juros, 2)?,
        total_seguros_e_taxas: fixed(&total_encargos, 2)?,
        total: fixed(&total_pago, 2)?,
    };
    Ok(SfhSingleResult {
        sistema: sistema.to_string(),
        prazo_meses: total_meses,
        resumo,
        cronograma,
    })
}

/// Calcula SFH com comparativo entre SACRE, SAC e PRICE.
pub fn build_sfh_calculation(input: &SfhInput) -> Result<SfhResult, SfhCivelError> {
    let sacre = build_single_sfh_internal(input, "SACRE")?;
    let sac = build_single_sfh_internal(input, "SAC")?;
    let price = build_single_sfh_internal(input, "PRICE")?;
    let raw_sys = input.sistema.as_deref().unwrap_or("SACRE").to_uppercase();
    let principal = match raw_sys.as_str() {
        "SAC" => &sac,
        "PRICE" => &price,
        _ => &sacre,
    };
    Ok(SfhResult {
        modalidade: "financiamento_sfh".to_string(),
        sistema_ativo: principal.sistema.clone(),
        prazo_meses: principal.prazo_meses,
        resumo: principal.resumo.clone(),
        comparativo: SfhComparativo {
            sacre: ResumoWrapper {
                resumo: sacre.resumo.clone(),
            },
            sac: ResumoWrapper {
                resumo: sac.resumo.clone(),
            },
            price: ResumoWrapper {
                resumo: price.resumo.clone(),
            },
        },
        cronograma: principal.cronograma.clone(),
    })
}
