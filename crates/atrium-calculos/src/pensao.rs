//! Acumulação de pensões: maior renda integral e demais por faixas de
//! 100/60/40/20 sobre a base, excedente a 10%, em centavos.
//! Espelha `lib/calc/pensao.mjs`.

use crate::decimal::{
    div, money_from_cents, parse_dec, round_div, to_cents, Decimal, RoundingMode,
};
use num_bigint::BigInt;
use num_traits::Signed;
use serde::{Deserialize, Serialize};

/// Erro determinístico de pensão.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PensaoError(pub String);

impl PensaoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Versão da política de acumulação.
pub const PENSAO_POLICY_VERSION: &str = "accumulation_cents_v1";
/// Faixas de acumulação.
pub const FAIXAS_ACUMULACAO: [i64; 5] = [100, 60, 40, 20, 10];
/// Modos de arredondamento.
pub const MODOS_ARREDONDAMENTO: [&str; 2] = ["half-up", "half-even"];

fn normalizar_modo(modo: Option<&str>) -> Result<RoundingMode, PensaoError> {
    match modo {
        None => Ok(RoundingMode::HalfUp),
        Some("half-up") => Ok(RoundingMode::HalfUp),
        Some("half-even") => Ok(RoundingMode::HalfEven),
        Some(other) => Err(PensaoError::new(format!(
            "Modo de arredondamento inválido: {other}."
        ))),
    }
}

fn decimal_de_value(value: &serde_json::Value) -> Option<Decimal> {
    match value {
        serde_json::Value::String(text) => parse_dec(text).ok(),
        serde_json::Value::Number(number) => parse_dec(&number.to_string()).ok(),
        _ => None,
    }
}

fn exigir_centavos(
    value: Option<&serde_json::Value>,
    rotulo: &str,
    permitir_zero: bool,
) -> Result<BigInt, PensaoError> {
    let Some(value) = value else {
        return Err(PensaoError::new(format!("{rotulo} inválido: undefined.")));
    };
    let Some(dec) = decimal_de_value(value) else {
        return Err(PensaoError::new(format!("{rotulo} inválido: {}.", value)));
    };
    let cents = to_cents(&dec, RoundingMode::HalfUp)
        .map_err(|_| PensaoError::new(format!("{rotulo} inválido: {value}.")))?;
    if cents.is_negative() {
        return Err(PensaoError::new(format!("{rotulo} não pode ser negativo.")));
    }
    if !permitir_zero && cents == BigInt::from(0) {
        return Err(PensaoError::new(format!(
            "{rotulo} deve ser maior que zero."
        )));
    }
    Ok(cents)
}

fn moeda(cents: &BigInt) -> String {
    money_from_cents(cents)
}

fn percentual_recebido(
    recebido: &BigInt,
    original: &BigInt,
    mode: RoundingMode,
) -> Result<Option<String>, PensaoError> {
    if original == &BigInt::from(0) {
        return Ok(None);
    }
    let centesimos = round_div(&(recebido * 10000u32), original, mode)
        .map_err(|e| PensaoError::new(e.to_string()))?;
    let inteiro = &centesimos / 100u32;
    let fracao = &centesimos % 100u32;
    let fracao_abs = if fracao.is_negative() {
        -fracao
    } else {
        fracao
    };
    Ok(Some(format!("{}.{:02}", inteiro, fracao_abs)))
}

struct Reducao {
    total: BigInt,
    faixas: Vec<PensaoFaixa>,
}

fn reduzir_renda(
    original: &BigInt,
    base: &BigInt,
    mode: RoundingMode,
) -> Result<Reducao, PensaoError> {
    let mut restante = original.clone();
    let mut total = BigInt::from(0);
    let mut faixas = Vec::new();
    for (indice, percentual) in FAIXAS_ACUMULACAO.iter().enumerate() {
        let ultima = indice == FAIXAS_ACUMULACAO.len() - 1;
        let base_faixa = if ultima || &restante < base {
            restante.clone()
        } else {
            base.clone()
        };
        restante -= &base_faixa;
        let percent_dec = Decimal::from_i64(*percentual)
            .div(&Decimal::from_i64(100))
            .map_err(|e| PensaoError::new(e.to_string()))?;
        let base_dec = Decimal::from_cents(&base_faixa);
        let recebido_dec = base_dec.mul(&percent_dec);
        let recebido =
            to_cents(&recebido_dec, mode).map_err(|e| PensaoError::new(e.to_string()))?;
        total += &recebido;
        faixas.push(PensaoFaixa {
            ordinal: (indice + 1) as i64,
            base_amount: moeda(&base_faixa),
            rate_percent: *percentual,
            received_amount: moeda(&recebido),
        });
    }
    Ok(Reducao { total, faixas })
}

/// Faixa de redução.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PensaoFaixa {
    /// Ordem da faixa.
    pub ordinal: i64,
    /// Base da faixa.
    pub base_amount: String,
    /// Percentual.
    pub rate_percent: i64,
    /// Valor recebido.
    pub received_amount: String,
}

/// Renda avaliada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PensaoRenda {
    /// Índice original.
    pub original_index: i64,
    /// Valor original.
    pub original_amount: String,
    /// Integral?
    pub integral: bool,
    /// Valor recebido.
    pub received_amount: String,
    /// Percentual recebido (null quando original é zero).
    pub received_percentage: Option<String>,
    /// Faixas.
    pub tranches: Vec<PensaoFaixa>,
}

/// Entrada da acumulação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PensaoInput {
    /// Data de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_date: Option<String>,
    /// Rendas.
    #[serde(default)]
    pub incomes: Vec<serde_json::Value>,
    /// Base das faixas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_base: Option<serde_json::Value>,
    /// Modo de arredondamento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rounding: Option<String>,
}

/// Resultado da acumulação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PensaoResult {
    /// Data de referência.
    pub reference_date: String,
    /// Base.
    pub reference_base: String,
    /// Índice da maior renda.
    pub integral_income_index: i64,
    /// Maior renda.
    pub integral_income: String,
    /// Rendas.
    pub incomes: Vec<PensaoRenda>,
    /// Total reduzido.
    pub reduced_total: String,
    /// Total combinado.
    pub combined_total: String,
    /// Modo de arredondamento.
    pub rounding: String,
    /// Explicação.
    pub explanation: Vec<String>,
}

fn data_valida(value: Option<&str>) -> bool {
    let Some(value) = value else {
        return false;
    };
    let bytes = value.as_bytes();
    value.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
}

/// Acumula rendas conforme a política declarada.
pub fn acumular_pensoes(input: &PensaoInput) -> Result<PensaoResult, PensaoError> {
    let mode = normalizar_modo(input.rounding.as_deref())?;
    if !data_valida(input.reference_date.as_deref()) {
        return Err(PensaoError::new(
            "Informe a data de referência (AAAA-MM-DD).",
        ));
    }
    if input.incomes.is_empty() {
        return Err(PensaoError::new("Acumulação exige ao menos uma renda."));
    }
    if input.incomes.len() > 500 {
        return Err(PensaoError::new(
            "Acumulação limitada a 500 rendas por cenário.",
        ));
    }
    let base_centavos =
        exigir_centavos(input.reference_base.as_ref(), "Base de referência", false)?;
    let mut originais = Vec::new();
    for (indice, valor) in input.incomes.iter().enumerate() {
        originais.push(exigir_centavos(
            Some(valor),
            &format!("Renda {}", indice + 1),
            true,
        )?);
    }
    let mut maior = 0usize;
    for i in 1..originais.len() {
        if originais[i] > originais[maior] {
            maior = i;
        }
    }
    let mut resultados = Vec::new();
    let mut total_reduzido = BigInt::from(0);
    for (indice, original) in originais.iter().enumerate() {
        let integral = indice == maior;
        let (total, faixas) = if integral {
            (original.clone(), Vec::new())
        } else {
            let reducao = reduzir_renda(original, &base_centavos, mode)?;
            total_reduzido += &reducao.total;
            (reducao.total, reducao.faixas)
        };
        let percentual = percentual_recebido(&total, original, mode)?;
        resultados.push(PensaoRenda {
            original_index: indice as i64,
            original_amount: moeda(original),
            integral,
            received_amount: moeda(&total),
            received_percentage: percentual,
            tranches: faixas,
        });
    }
    let integral_centavos = originais[maior].clone();
    let total_combinado = &integral_centavos + &total_reduzido;
    let rounding = match mode {
        RoundingMode::HalfEven => "half-even",
        _ => "half-up",
    };
    Ok(PensaoResult {
        reference_date: input
            .reference_date
            .clone()
            .unwrap_or_default(),
        reference_base: moeda(&base_centavos),
        integral_income_index: maior as i64,
        integral_income: moeda(&integral_centavos),
        incomes: resultados,
        reduced_total: moeda(&total_reduzido),
        combined_total: moeda(&total_combinado),
        rounding: rounding.to_string(),
        explanation: vec![
            "Maior renda integral; empate resolvido pela primeira posição, política nova e não observada.".to_string(),
            "Outras rendas: quatro faixas limitadas à base informada, com 100%, 60%, 40%, 20%; excedente com 10%.".to_string(),
            "Cada faixa é arredondada em centavos conforme modo explícito; percentuais são somente apresentação.".to_string(),
        ],
    })
}

/// Dados do envelope de pensão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PensaoEnvelopeData {
    /// Resultado nativo.
    pub native_result: PensaoResult,
}

/// Envelope de domínio da pensão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PensaoEnvelope {
    /// Status.
    pub status: String,
    /// Validação jurídica realizada?
    pub legal_validation_performed: bool,
    /// Direito verificado?
    pub actual_entitlement_verified: bool,
    /// Status da revisão da regra.
    pub rule_review_status: String,
    /// Versão da política.
    pub policy_version: String,
    /// Avisos.
    pub warnings: Vec<String>,
    /// Dados.
    pub data: PensaoEnvelopeData,
}

/// Envelope com as ressalvas da fonte.
pub fn envelope_pensao(input: &PensaoInput) -> Result<PensaoEnvelope, PensaoError> {
    let resultado = acumular_pensoes(input)?;
    Ok(PensaoEnvelope {
        status: "experimental".to_string(),
        legal_validation_performed: false,
        actual_entitlement_verified: false,
        rule_review_status: "declared_scenario_assumptions".to_string(),
        policy_version: PENSAO_POLICY_VERSION.to_string(),
        warnings: vec![
            "Um único cenário foi observado na origem. A base é entrada explícita do operador, não validada oficialmente; outras combinações, desempate e arredondamento são políticas experimentais.".to_string(),
            "Esta acumulação não é cálculo de RMI, não determina direito a benefício e não substitui conferência humana.".to_string(),
            "Confira a carta de concessão e a legislação aplicável à data do fato gerador antes de usar o resultado.".to_string(),
        ],
        data: PensaoEnvelopeData {
            native_result: resultado,
        },
    })
}

// Referências auxiliares mantidas para evolução sem avisos.
#[allow(dead_code)]
fn _keep(a: &Decimal, b: &Decimal) -> Result<Decimal, crate::decimal::DecimalError> {
    div(a, b)
}
