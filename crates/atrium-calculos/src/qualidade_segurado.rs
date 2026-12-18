//! Qualidade de segurado: regra geral (art. 15) e variante facultativa
//! experimental. Espelha `lib/calc/qualidade-segurado.mjs`.

use crate::calendar::{add_days, month_after, month_of, parts_from_iso};
use crate::tempo_contribuicao::{calcular_periodo_graca, PeriodoGracaInput, PeriodoGracaResult};
use serde::{Deserialize, Serialize};

/// Erro determinístico de qualidade de segurado.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct QualidadeSeguradoError(pub String);

impl QualidadeSeguradoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Categorias de segurado reconhecidas.
pub const CATEGORIAS_SEGURADO: [&str; 4] =
    ["facultative", "employee", "individual_contributor", "other"];
/// Política versionada da variante facultativa.
pub const QUALIDADE_FACULTATIVA_POLICY: &str = "facultative_quality_v1";
/// Meses de graça na variante facultativa.
pub const GRACA_FACULTATIVA_MESES: i64 = 6;
/// Meses até o prazo.
pub const MESES_ATE_PRAZO: i64 = 2;
/// Dia do prazo.
pub const DIA_DO_PRAZO: u32 = 15;

fn exigir_iso(valor: Option<&str>, rotulo: &str) -> Result<String, QualidadeSeguradoError> {
    let Some(valor) = valor else {
        return Err(QualidadeSeguradoError::new(format!(
            "{rotulo} deve estar em AAAA-MM-DD."
        )));
    };
    let bytes = valor.as_bytes();
    if valor.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
        || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return Err(QualidadeSeguradoError::new(format!(
            "{rotulo} deve estar em AAAA-MM-DD."
        )));
    }
    parts_from_iso(valor, rotulo)
        .map_err(|_| QualidadeSeguradoError::new(format!("{rotulo} inválida: {valor}.")))?;
    Ok(valor.to_string())
}

/// Variante facultativa: 6 meses civis, prazo no dia 15 do segundo mês seguinte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeriodoGracaFacultativo {
    /// Meses de graça.
    pub grace_months: i64,
    /// Último mês de graça.
    pub last_grace_month: String,
    /// Prazo experimental.
    pub latest_payment_date: String,
    /// Data de perda.
    pub quality_loss_date: String,
    /// Explicações.
    pub explanation: Vec<String>,
}

/// Calcula a variante facultativa a partir da última contribuição.
pub fn periodo_graca_facultativo(
    last_contribution_date: Option<&str>,
) -> Result<PeriodoGracaFacultativo, QualidadeSeguradoError> {
    let ultima = exigir_iso(last_contribution_date, "Data da última contribuição")?;
    let mut mes = month_of(&ultima).map_err(|e| QualidadeSeguradoError::new(e.to_string()))?;
    for _ in 0..GRACA_FACULTATIVA_MESES {
        mes = month_after(&mes).map_err(|e| QualidadeSeguradoError::new(e.to_string()))?;
    }
    let ultimo_mes_graca = mes.clone();
    let mut mes_prazo = ultimo_mes_graca.clone();
    for _ in 0..MESES_ATE_PRAZO {
        mes_prazo =
            month_after(&mes_prazo).map_err(|e| QualidadeSeguradoError::new(e.to_string()))?;
    }
    let data_prazo = format!("{mes_prazo}-{:02}", DIA_DO_PRAZO);
    let data_perda =
        add_days(&data_prazo, 1).map_err(|e| QualidadeSeguradoError::new(e.to_string()))?;
    Ok(PeriodoGracaFacultativo {
        grace_months: GRACA_FACULTATIVA_MESES,
        last_grace_month: ultimo_mes_graca,
        latest_payment_date: data_prazo,
        quality_loss_date: data_perda,
        explanation: vec![
            "Mês da contribuição informado explicitamente; somam-se seis meses civis ao mês, sem deslocar o dia.".to_string(),
            "Prazo experimental: dia 15 do segundo mês após o último mês de graça.".to_string(),
            "Perda experimental: dia seguinte ao prazo, sem correção de feriados/fins de semana.".to_string(),
        ],
    })
}

/// Entrada da avaliação de qualidade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct QualidadeInput {
    /// Categoria de segurado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub insured_category: Option<String>,
    /// Parou de contribuir?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_contributing: Option<bool>,
    /// Recebe benefício?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currently_receiving_benefit: Option<bool>,
    /// Contribuições mensais.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contribuicoes_meses: Option<serde_json::Value>,
    /// Última contribuição.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_contribution_date: Option<String>,
    /// Data de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_referencia: Option<String>,
    /// Desemprego comprovado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desemprego_comprovado: Option<bool>,
}

/// Resultado nativo da qualidade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct QualidadeNative {
    /// Variante facultativa.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facultativa: Option<PeriodoGracaFacultativo>,
    /// Regra geral.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geral: Option<PeriodoGracaResult>,
}

/// Dados do envelope de qualidade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualidadeData {
    /// Resultado nativo.
    pub native_result: QualidadeNative,
}

/// Envelope de domínio de qualidade de segurado.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualidadeEnvelope {
    /// Status (`experimental` ou `unsupported`).
    pub status: String,
    /// Validação jurídica realizada?
    pub legal_validation_performed: bool,
    /// Direito verificado?
    pub actual_entitlement_verified: bool,
    /// Status da revisão da regra.
    pub rule_review_status: String,
    /// Versão da política.
    pub policy_version: String,
    /// Modelo aplicado.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modelo_aplicado: Option<String>,
    /// Dados.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<QualidadeData>,
    /// Dados faltantes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missing: Option<Vec<String>>,
    /// Avisos.
    pub warnings: Vec<String>,
}

/// Avalia a qualidade de segurado.
pub fn avaliar_qualidade_segurado(
    entrada: &QualidadeInput,
) -> Result<QualidadeEnvelope, QualidadeSeguradoError> {
    if let Some(categoria) = &entrada.insured_category {
        if !CATEGORIAS_SEGURADO.contains(&categoria.as_str()) {
            return Err(QualidadeSeguradoError::new(format!(
                "Categoria de segurado inválida: {categoria}."
            )));
        }
    }
    let parou_de_contribuir = entrada.stopped_contributing.unwrap_or(false);
    let recebe_beneficio = entrada.currently_receiving_benefit.unwrap_or(false);
    let usa_facultativa = parou_de_contribuir
        && !recebe_beneficio
        && entrada.insured_category.as_deref() == Some("facultative");
    let tem_dados_gerais = entrada.contribuicoes_meses.is_some();
    if !usa_facultativa && !tem_dados_gerais {
        return Ok(QualidadeEnvelope {
            status: "unsupported".to_string(),
            legal_validation_performed: false,
            actual_entitlement_verified: false,
            rule_review_status: "unvalidated".to_string(),
            policy_version: QUALIDADE_FACULTATIVA_POLICY.to_string(),
            modelo_aplicado: None,
            data: None,
            missing: Some(vec!["qualidade_modelo_aplicavel".to_string()]),
            warnings: vec![
                "Nenhum modelo de qualidade de segurado se aplica a esta entrada.".to_string(),
                "A variante facultativa exige: contribuição interrompida, sem benefício em curso e categoria facultativa.".to_string(),
                "A regra geral exige o número de contribuições mensais (e, se houver, a última contribuição).".to_string(),
            ],
        });
    }
    let mut nativo = QualidadeNative::default();
    let mut avisos = Vec::new();
    if usa_facultativa {
        let facultativa = periodo_graca_facultativo(entrada.last_contribution_date.as_deref())?;
        nativo.facultativa = Some(facultativa);
        avisos.push(
            "Variante facultativa: deriva de dois vetores observados na origem; outras datas são extrapolação experimental."
                .to_string(),
        );
        avisos.push(
            "A variante facultativa não ajusta feriados nem fins de semana e não determina direito a benefício."
                .to_string(),
        );
    }
    if tem_dados_gerais {
        let geral_input = PeriodoGracaInput {
            ultima_contribuicao: entrada.last_contribution_date.clone(),
            contribuicoes_meses: entrada.contribuicoes_meses.clone(),
            data_referencia: entrada.data_referencia.clone(),
            desemprego_comprovado: entrada.desemprego_comprovado,
        };
        let geral = calcular_periodo_graca(&geral_input)
            .map_err(|e| QualidadeSeguradoError::new(e.to_string()))?;
        nativo.geral = Some(geral);
        avisos.push(
            "Regra geral aplicada: art. 15 da Lei 8.213/1991 (12 meses, prorrogáveis a 24 com 120 ou mais contribuições)."
                .to_string(),
        );
    }
    let modelo_aplicado = if usa_facultativa && tem_dados_gerais {
        "geral_e_facultativa"
    } else if usa_facultativa {
        "facultativa"
    } else {
        "geral"
    };
    let mut warnings = vec![
        "Período de graça é contagem declarada: não determina direito a benefício nem substitui conferência humana."
            .to_string(),
    ];
    warnings.extend(avisos);
    Ok(QualidadeEnvelope {
        status: "experimental".to_string(),
        legal_validation_performed: false,
        actual_entitlement_verified: false,
        rule_review_status: "declared_scenario_assumptions".to_string(),
        policy_version: QUALIDADE_FACULTATIVA_POLICY.to_string(),
        modelo_aplicado: Some(modelo_aplicado.to_string()),
        data: Some(QualidadeData {
            native_result: nativo,
        }),
        missing: None,
        warnings,
    })
}
