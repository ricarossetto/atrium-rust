//! Fator previdenciário (Lei 9.876/1999) e retorno (ROI) da aposentadoria
//! com 13º, isenção 65+ e IRRF exclusivo. Espelha `lib/calc/retorno.mjs`.

use crate::decimal::{add, cmp, div, mul, parse_dec, sub, to_fixed_string, Decimal, RoundingMode};
use crate::tabelas::{calcular_irrf, calcular_irrf_exclusivo, EntradaIrrf, EntradaIrrfExclusivo};
use serde::{Deserialize, Serialize};

/// Erro determinístico de retorno/fator.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RetornoError(pub String);

impl RetornoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for RetornoError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<crate::tabelas::TabelaFiscalError> for RetornoError {
    fn from(error: crate::tabelas::TabelaFiscalError) -> Self {
        Self(error.to_string())
    }
}

// Divergência legal em aberto no Senda (main d1b2aa7): o código executável usa
// alfa = 0.31 para ambos os sexos e soma 60 meses ao tempo da mulher. O teste
// antigo do próprio Senda esperava alfa = 0.26 (coeficiente clássico da Lei
// 9.876/1999), o que pode indicar regressão jurídica no JS, não apenas teste
// defasado. Por decisão registrada no relatório, este port mantém paridade com
// a produção do Senda; qualquer correção legal exige decisão humana, novo
// oráculo e atualização conjunta dos testes.
const ALFA: &str = "0.31";
const ACRESCIMO_MULHER_MESES: i64 = 60;
const ISENCAO_65: &str = "1903.98";

fn fixed(value: &Decimal, decimals: u32) -> Result<String, RetornoError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| RetornoError::new(e.to_string()))
}

fn parse_json_f64(value: &serde_json::Value) -> Option<f64> {
    match value {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().replace(',', ".").parse::<f64>().ok(),
        _ => None,
    }
}

fn parse_json_meses(
    value: Option<&serde_json::Value>,
    label: &str,
    maximo: i64,
) -> Result<i64, RetornoError> {
    let Some(value) = value else {
        return Err(RetornoError::new(format!(
            "{label} deve ser um número inteiro entre 0 e {maximo}."
        )));
    };
    let numero = match value {
        serde_json::Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.fract() == 0.0).map(|f| f as i64)),
        serde_json::Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    match numero {
        Some(n) if (0..=maximo).contains(&n) => Ok(n),
        _ => Err(RetornoError::new(format!(
            "{label} deve ser um número inteiro entre 0 e {maximo}."
        ))),
    }
}

fn parse_decimal_optional(value: Option<&str>) -> Option<Decimal> {
    let raw = value?.trim();
    if raw.is_empty() {
        return None;
    }
    parse_dec(&raw.replace(',', ".")).ok()
}

/// Resultado do fator previdenciário.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FatorPrevidenciarioResult {
    /// Sexo.
    pub sexo: String,
    /// Idade em anos.
    pub idade_anos: f64,
    /// Tempo de contribuição em anos (4 casas).
    pub tempo_contribuicao_anos: String,
    /// Acréscimo legal da mulher em anos.
    pub acrescimo_mulher_anos: f64,
    /// Tempo efetivo em anos (4 casas).
    pub tempo_contribuicao_efetivo_anos: String,
    /// Expectativa de sobrevida em anos.
    pub expectativa_sobrevida_anos: f64,
    /// Alfa.
    pub alfa: String,
    /// Fator (4 casas).
    pub fator: String,
    /// Fórmula.
    pub formula: String,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Calcula o fator previdenciário.
pub fn fator_previdenciario(
    sexo: &str,
    idade_anos: f64,
    tempo_contribuicao_meses: i64,
    expectativa_sobrevida_anos: Option<&str>,
) -> Result<FatorPrevidenciarioResult, RetornoError> {
    if !["masculino", "feminino"].contains(&sexo) {
        return Err(RetornoError::new(format!("Sexo inválido: {sexo}.")));
    }
    if !idade_anos.is_finite() || !(0.0..=110.0).contains(&idade_anos) {
        return Err(RetornoError::new("Idade inválida."));
    }
    if !(0..=1200).contains(&tempo_contribuicao_meses) {
        return Err(RetornoError::new(
            "Tempo de contribuição deve ser um número inteiro entre 0 e 1200.",
        ));
    }
    let expectativa = parse_decimal_optional(expectativa_sobrevida_anos);
    let Some(expectativa_dec) = expectativa.filter(|v| v.is_positive()) else {
        return Err(RetornoError::new(
            "Expectativa de sobrevida deve ser informada em anos (fonte IBGE) e maior que zero.",
        ));
    };
    let acrescimo_meses = if sexo == "feminino" {
        ACRESCIMO_MULHER_MESES
    } else {
        0
    };
    let tempo_efetivo_meses = tempo_contribuicao_meses + acrescimo_meses;
    let doze = Decimal::from_i64(12);
    let tc_original = div(&Decimal::from_i64(tempo_contribuicao_meses), &doze)?;
    let tc = div(&Decimal::from_i64(tempo_efetivo_meses), &doze)?;
    let alfa = parse_dec(ALFA)?;
    let tc_alfa = mul(&tc, &alfa);
    let primeira_parte = div(&tc_alfa, &expectativa_dec)?;
    let idade_dec = parse_dec(&format!("{idade_anos}"))?;
    let cem = Decimal::from_i64(100);
    let segunda_parte = add(&Decimal::one(), &div(&add(&idade_dec, &tc_alfa), &cem)?);
    let fator = mul(&primeira_parte, &segunda_parte);
    let mut avisos = Vec::new();
    if acrescimo_meses > 0 {
        avisos.push(
            "Aplicado acréscimo legal de 5 anos no tempo de contribuição da mulher (Lei 8.213/1991, art. 29, § 9º, I)."
                .to_string(),
        );
    }
    avisos.push(
        "Fator previdenciário é opcional e só se aplica às regras que o admitem; confirme a regra aplicável antes de usar."
            .to_string(),
    );
    avisos.push(
        "A expectativa de sobrevida deve vir da tábua IBGE vigente na data da DIB (fonte oficial), não de estimativa própria."
            .to_string(),
    );
    Ok(FatorPrevidenciarioResult {
        sexo: sexo.to_string(),
        idade_anos,
        tempo_contribuicao_anos: fixed(&tc_original, 4)?,
        acrescimo_mulher_anos: acrescimo_meses as f64 / 12.0,
        tempo_contribuicao_efetivo_anos: fixed(&tc, 4)?,
        expectativa_sobrevida_anos: expectativa_dec.to_f64(),
        alfa: ALFA.to_string(),
        fator: fixed(&fator, 4)?,
        formula: "(Tc × a / Es) × [1 + (Id + Tc × a) / 100]".to_string(),
        avisos,
    })
}

/// Entrada do cálculo de retorno.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RetornoInput {
    /// RMI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rmi: Option<String>,
    /// Meses de recebimento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meses_recebimento: Option<serde_json::Value>,
    /// Idade em anos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idade_anos: Option<serde_json::Value>,
    /// Considerar 13º.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimo_terceiro: Option<bool>,
    /// Contribuições totais.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contribuicoes_totais: Option<String>,
    /// Dependentes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependentes: Option<serde_json::Value>,
}

/// Resultado do retorno.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetornoResult {
    /// RMI arredondada.
    pub rmi: String,
    /// Meses de recebimento.
    pub meses_recebimento: i64,
    /// 13º considerado?
    pub decimo_terceiro: bool,
    /// Quantidade de 13º.
    pub decimos: i64,
    /// Bruto mensal.
    pub bruto: String,
    /// Bruto com 13º.
    pub bruto_com_decimo: String,
    /// IRRF mensal.
    pub irrf_mensal: String,
    /// IRRF do 13º.
    pub irrf_decimo: String,
    /// Isento 65+?
    pub isento_65: bool,
    /// Líquido.
    pub liquido: String,
    /// Contribuições totais.
    pub contribuicoes_totais: Option<String>,
    /// Retorno sobre contribuições.
    pub retorno: Option<String>,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Calcula o retorno (ROI) estimado da aposentadoria.
pub fn calcular_retorno(input: &RetornoInput) -> Result<RetornoResult, RetornoError> {
    let Some(valor) = parse_decimal_optional(input.rmi.as_deref()) else {
        return Err(RetornoError::new("RMI inválida para o cálculo de retorno."));
    };
    if !valor.is_positive() {
        return Err(RetornoError::new("RMI inválida para o cálculo de retorno."));
    }
    let quantidade = parse_json_meses(
        input.meses_recebimento.as_ref(),
        "Meses de recebimento",
        1200,
    )?;
    if quantidade == 0 {
        return Err(RetornoError::new(
            "Informe meses de recebimento maiores que zero.",
        ));
    }
    let idade = match &input.idade_anos {
        None => None,
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Bool(_)) => {
            return Err(RetornoError::new("Idade inválida."));
        }
        Some(serde_json::Value::Object(_)) | Some(serde_json::Value::Array(_)) => {
            return Err(RetornoError::new("Idade inválida."));
        }
        Some(value) => {
            let idade_num =
                parse_json_f64(value).ok_or_else(|| RetornoError::new("Idade inválida."))?;
            if !(0.0..=110.0).contains(&idade_num) {
                return Err(RetornoError::new("Idade inválida."));
            }
            Some(idade_num)
        }
    };
    let dependentes = match &input.dependentes {
        Some(value) if !value.is_null() => parse_json_meses(Some(value), "Dependentes", 20)?,
        _ => 0,
    };
    let decimo_terceiro = input.decimo_terceiro.unwrap_or(true);
    let rmi_arredondada = fixed(&valor, 2)?;
    let isencao_dec = parse_dec(ISENCAO_65)?;
    let isento_65 = idade.is_some_and(|i| i >= 65.0)
        && cmp(&valor, &isencao_dec) != std::cmp::Ordering::Greater;
    let irrf_mensal = if isento_65 {
        "0.00".to_string()
    } else {
        let mut entrada = EntradaIrrf::new(&rmi_arredondada, "0");
        entrada.dependentes = dependentes;
        entrada.ano = 2026;
        calcular_irrf(&entrada)?.irrf
    };
    let irrf_decimo = if decimo_terceiro {
        calcular_irrf_exclusivo(&EntradaIrrfExclusivo {
            rendimento: &rmi_arredondada,
            inss: "0",
            dependentes,
            ano: 2026,
        })?
        .irrf
    } else {
        "0.00".to_string()
    };
    let irrf_mensal_dec = parse_dec(&irrf_mensal)?;
    let irrf_decimo_dec = parse_dec(&irrf_decimo)?;
    let rmi_liquida = sub(&valor, &irrf_mensal_dec);
    let quantidade_dec = Decimal::from_i64(quantidade);
    let bruto = mul(&valor, &quantidade_dec);
    let meses_com_decimo = if decimo_terceiro { quantidade / 12 } else { 0 };
    let decimos_dec = Decimal::from_i64(meses_com_decimo);
    let bruto_decimo = mul(&decimos_dec, &valor);
    let liquido_mensal_total = mul(&rmi_liquida, &quantidade_dec);
    let liquido_decimo_total = if decimo_terceiro {
        mul(&decimos_dec, &sub(&valor, &irrf_decimo_dec))
    } else {
        Decimal::zero()
    };
    let liquido = add(&liquido_mensal_total, &liquido_decimo_total);
    let bruto_com_decimo = add(&bruto, &bruto_decimo);
    let contribuicoes = match input.contribuicoes_totais.as_deref() {
        None => None,
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                let parsed = parse_dec(&trimmed.replace(',', "."))
                    .map_err(|_| RetornoError::new("Contribuições totais inválidas."))?;
                if parsed.is_negative() {
                    return Err(RetornoError::new("Contribuições totais inválidas."));
                }
                Some(parsed)
            }
        }
    };
    let retorno = match &contribuicoes {
        Some(value) if value.is_positive() => Some(fixed(&div(&liquido, value)?, 2)?),
        _ => None,
    };
    let avisos = vec![
        "Projeção estimada: usa meses de recebimento informados (expectativa de sobrevida), sem reajustes, juros ou correção futura.".to_string(),
        if isento_65 {
            format!("Isenção de IRRF para 65+ aplicada porque a RMI não excede R$ {ISENCAO_65} (art. 6º, XV, Lei 7.713/1988).")
        } else {
            "IRRF calculado pela tabela vigente de 2026 sobre a RMI; a parcela isenta de 65+ é limitada por lei e pode não zerar o imposto.".to_string()
        },
        if decimo_terceiro {
            "13º tributado exclusivamente na fonte, como rendimento de aposentadoria.".to_string()
        } else {
            "13º não considerado nesta projeção.".to_string()
        },
    ];
    Ok(RetornoResult {
        rmi: rmi_arredondada,
        meses_recebimento: quantidade,
        decimo_terceiro,
        decimos: meses_com_decimo,
        bruto: fixed(&bruto, 2)?,
        bruto_com_decimo: fixed(&bruto_com_decimo, 2)?,
        irrf_mensal,
        irrf_decimo,
        isento_65,
        liquido: fixed(&liquido, 2)?,
        contribuicoes_totais: contribuicoes.map(|value| fixed(&value, 2)).transpose()?,
        retorno,
        avisos,
    })
}
