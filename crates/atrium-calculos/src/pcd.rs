//! Aposentadoria da pessoa com deficiência (LC 142/2013): tempo mínimo por
//! grau e sexo, carência de 180 meses e RMI de 100% do salário de benefício.
//! Espelha `lib/calc/pcd.mjs`.

use crate::decimal::{parse_dec, to_fixed_string, Decimal, RoundingMode};
use serde::{Deserialize, Serialize};

/// Erro determinístico de PcD.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PcdError(pub String);

impl PcdError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for PcdError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Graus de deficiência.
pub const GRAUS_PCD: [&str; 3] = ["leve", "moderada", "grave"];

const CARENCIA_MESES: i64 = 180;

/// Tempo mínimo em meses por grau e sexo.
pub fn tempo_minimo_pcd(grau: &str, sexo: &str) -> Result<i64, PcdError> {
    if !GRAUS_PCD.contains(&grau) {
        return Err(PcdError::new(format!(
            "Grau de deficiência inválido: {grau}."
        )));
    }
    if !["masculino", "feminino"].contains(&sexo) {
        return Err(PcdError::new(format!("Sexo inválido: {sexo}.")));
    }
    let anos = match grau {
        "grave" => {
            if sexo == "masculino" {
                25
            } else {
                20
            }
        }
        "moderada" => {
            if sexo == "masculino" {
                29
            } else {
                24
            }
        }
        _ => {
            if sexo == "masculino" {
                33
            } else {
                28
            }
        }
    };
    Ok(anos * 12)
}

fn parse_json_integer(
    value: Option<&serde_json::Value>,
    label: &str,
    minimo: i64,
    maximo: i64,
) -> Result<i64, PcdError> {
    let Some(value) = value else {
        return Err(PcdError::new(format!(
            "{label} deve ser um número inteiro entre {minimo} e {maximo}."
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
        Some(n) if (minimo..=maximo).contains(&n) => Ok(n),
        _ => Err(PcdError::new(format!(
            "{label} deve ser um número inteiro entre {minimo} e {maximo}."
        ))),
    }
}

fn parse_optional_string(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn decimal_opcional(value: &Option<String>, label: &str) -> Result<Option<Decimal>, PcdError> {
    let Some(raw) = parse_optional_string(value) else {
        return Ok(None);
    };
    let normalized = raw.replace(',', ".");
    let parsed =
        parse_dec(&normalized).map_err(|_| PcdError::new(format!("{label} inválido: {raw}.")))?;
    if parsed.is_negative() {
        return Err(PcdError::new(format!("{label} não pode ser negativo.")));
    }
    Ok(Some(parsed))
}

/// Entrada de avaliação PcD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PcdInput {
    /// Sexo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sexo: Option<String>,
    /// Grau.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grau: Option<String>,
    /// Tempo de contribuição em meses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tempo_meses: Option<serde_json::Value>,
    /// Carência em meses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carencia_meses: Option<serde_json::Value>,
    /// Idade em anos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idade_anos: Option<serde_json::Value>,
    /// Média.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<String>,
    /// Teto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teto: Option<String>,
    /// Piso.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piso: Option<String>,
}

/// Requisito avaliado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequisitoPcd {
    /// Nome.
    pub requisito: String,
    /// Mínimo em meses.
    pub minimo_meses: i64,
    /// Atual em meses.
    pub atual_meses: i64,
    /// Cumprido?
    pub cumprido: bool,
}

/// Falta de requisito.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FaltaPcd {
    /// Requisito.
    pub requisito: String,
    /// Meses faltantes.
    pub faltam_meses: i64,
}

/// Resultado PcD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PcdResult {
    /// Grau.
    pub grau: String,
    /// Sexo.
    pub sexo: String,
    /// Tempo mínimo em meses.
    pub tempo_minimo_meses: i64,
    /// Carência mínima em meses.
    pub carencia_minima_meses: i64,
    /// Idade em anos.
    pub idade_anos: Option<i64>,
    /// Elegível?
    pub elegivel: bool,
    /// Requisitos.
    pub requisitos: Vec<RequisitoPcd>,
    /// Faltantes.
    pub faltantes: Vec<FaltaPcd>,
    /// Coeficiente.
    pub coeficiente: Option<String>,
    /// RMI.
    pub rmi: Option<String>,
    /// Limite aplicado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limite_aplicado: Option<String>,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Avalia aposentadoria PcD.
pub fn avaliar_aposentadoria_pcd(input: &PcdInput) -> Result<PcdResult, PcdError> {
    let sexo = input.sexo.clone().unwrap_or_default();
    let grau = input.grau.clone().unwrap_or_default();
    let minimo = tempo_minimo_pcd(&grau, &sexo)?;
    let tempo = parse_json_integer(
        input.tempo_meses.as_ref(),
        "Tempo de contribuição (meses)",
        0,
        1200,
    )?;
    let carencia = parse_json_integer(input.carencia_meses.as_ref(), "Carência (meses)", 0, 1200)?;
    let idade = match &input.idade_anos {
        Some(value) if !value.is_null() => Some(parse_json_integer(Some(value), "Idade", 0, 110)?),
        _ => None,
    };
    let requisitos = vec![
        RequisitoPcd {
            requisito: "Tempo de contribuição na condição de PcD".to_string(),
            minimo_meses: minimo,
            atual_meses: tempo,
            cumprido: tempo >= minimo,
        },
        RequisitoPcd {
            requisito: "Carência".to_string(),
            minimo_meses: CARENCIA_MESES,
            atual_meses: carencia,
            cumprido: carencia >= CARENCIA_MESES,
        },
    ];
    let elegivel = requisitos.iter().all(|item| item.cumprido);
    let faltantes: Vec<FaltaPcd> = requisitos
        .iter()
        .filter(|item| !item.cumprido)
        .map(|item| FaltaPcd {
            requisito: item.requisito.clone(),
            faltam_meses: item.minimo_meses - item.atual_meses,
        })
        .collect();
    let mut resultado = PcdResult {
        grau,
        sexo,
        tempo_minimo_meses: minimo,
        carencia_minima_meses: CARENCIA_MESES,
        idade_anos: idade,
        elegivel,
        requisitos,
        faltantes,
        coeficiente: if elegivel { Some("100.00".to_string()) } else { None },
        rmi: None,
        limite_aplicado: None,
        avisos: vec![
            "LC 142/2013: RMI de 100% do salário de benefício para a aposentadoria da PcD, sem fator previdenciário.".to_string(),
            "A avaliação da deficiência (grau, início e agravamento) é biopsicossocial e deve ser instruída por perícia e documentos; o grau informado aqui é declaratório.".to_string(),
            "Conversão de tempo entre condição PcD e comum (Decreto 10.410/2020) não é automática: use o fator de conversão informado e registre o enquadramento.".to_string(),
        ],
    };
    let teto_valor = decimal_opcional(&input.teto, "Teto")?;
    let piso_valor = decimal_opcional(&input.piso, "Piso")?;
    if let (Some(piso), Some(teto)) = (&piso_valor, &teto_valor) {
        if piso.gt(teto) {
            return Err(PcdError::new("Piso não pode ser maior que o teto."));
        }
    }
    let media_valor = decimal_opcional(&input.media, "Média")?;
    if elegivel {
        if let Some(mut rmi) = media_valor {
            let mut limite = None;
            if let Some(teto) = &teto_valor {
                if rmi.gt(teto) {
                    rmi = teto.clone();
                    limite = Some("teto".to_string());
                }
            }
            if limite.is_none() {
                if let Some(piso) = &piso_valor {
                    if rmi.lt(piso) {
                        rmi = piso.clone();
                        limite = Some("piso".to_string());
                    }
                }
            }
            resultado.rmi = Some(
                to_fixed_string(&rmi, 2, RoundingMode::HalfUp)
                    .map_err(|e| PcdError::new(e.to_string()))?,
            );
            resultado.limite_aplicado = limite;
        }
    }
    Ok(resultado)
}
