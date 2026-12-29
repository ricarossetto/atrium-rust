//! Projeção da primeira DER elegível com contribuições contínuas e salário
//! fixo, usando o comparador de transições e a RMI da regra vencedora.
//! Espelha `lib/calc/projecao.mjs`.

use crate::calendar::{days_in_month_ym, parts_from_iso};
use crate::decimal::{
    add, div, max, min, mul, parse_dec, round_to, sub, to_fixed_string, Decimal, RoundingMode,
};
use crate::plural::plural;
use crate::previdenciario::{coeficiente_progressivo, CompetenciaInput};
use crate::retorno::fator_previdenciario;
use crate::tabelas_atualizacao::teto_vigente;
use crate::transicoes::{build_transicoes, TransicoesInput};
use serde::{Deserialize, Serialize};

/// Erro determinístico de projeção.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ProjecaoError(pub String);

impl ProjecaoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for ProjecaoError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

impl From<crate::retorno::RetornoError> for ProjecaoError {
    fn from(error: crate::retorno::RetornoError) -> Self {
        Self(error.to_string())
    }
}

/// Versão da política de projeção.
pub const PROJECAO_POLICY_VERSION: &str = "projecao-observacional-v1";
/// Limite de simulação (40 anos).
pub const LIMITE_SIMULACAO_MESES: i64 = 480;
/// Competência da reforma.
pub const COMPETENCIA_REFORMA: &str = "2019-11";
/// Início do PBC.
pub const PRIMEIRA_COMPETENCIA_PBC: &str = "1994-07";
/// Regras consideradas na projeção.
pub const REGRAS_PROJETAVEIS: [&str; 5] = [
    "pontos",
    "idade-progressiva",
    "pedagio-50",
    "pedagio-100",
    "idade-permanente",
];

fn fixed(value: &Decimal, decimals: u32) -> Result<String, ProjecaoError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| ProjecaoError::new(e.to_string()))
}

fn round_cents(value: &Decimal) -> Result<Decimal, ProjecaoError> {
    round_to(value, 2, RoundingMode::HalfUp).map_err(|e| ProjecaoError::new(e.to_string()))
}

fn moeda(cents: &Decimal) -> Result<String, ProjecaoError> {
    fixed(cents, 2)
}

fn exigir_competencia(value: &str, rotulo: &str) -> Result<(), ProjecaoError> {
    let bytes = value.as_bytes();
    if value.len() != 7
        || bytes[4] != b'-'
        || !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
    {
        return Err(ProjecaoError::new(format!(
            "{rotulo} deve estar em AAAA-MM."
        )));
    }
    let ano = value[0..4].parse::<i64>().unwrap_or(0);
    let mes = value[5..7].parse::<i64>().unwrap_or(0);
    if !(1900..=9999).contains(&ano) || !(1..=12).contains(&mes) {
        return Err(ProjecaoError::new(format!(
            "{rotulo} fora do intervalo representável: {value}."
        )));
    }
    Ok(())
}

fn exigir_data(value: &str, rotulo: &str) -> Result<(), ProjecaoError> {
    let bytes = value.as_bytes();
    if value.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(|b| b.is_ascii_digit())
        || !bytes[5..7].iter().all(|b| b.is_ascii_digit())
        || !bytes[8..10].iter().all(|b| b.is_ascii_digit())
    {
        return Err(ProjecaoError::new(format!(
            "{rotulo} deve estar em AAAA-MM-DD."
        )));
    }
    parts_from_iso(value, rotulo)
        .map_err(|_| ProjecaoError::new(format!("{rotulo} inválida: {value}.")))?;
    Ok(())
}

fn somar_meses_iso(iso: &str, meses: i64) -> Result<String, ProjecaoError> {
    let parts = parts_from_iso(iso, "data").map_err(|e| ProjecaoError::new(e.to_string()))?;
    let total = i64::from(parts.year) * 12 + i64::from(parts.month - 1) + meses;
    let novo_ano = total.div_euclid(12);
    let novo_mes = (total.rem_euclid(12) + 1) as u32;
    if novo_ano > 9999 {
        return Err(ProjecaoError::new(
            "Data projetada excede o limite representável.",
        ));
    }
    let ultimo_dia = days_in_month_ym(novo_ano as i32, novo_mes);
    let novo_dia = parts.day.min(ultimo_dia);
    Ok(format!("{:04}-{:02}-{:02}", novo_ano, novo_mes, novo_dia))
}

fn parse_json_integer(value: &serde_json::Value) -> Option<i64> {
    match value {
        serde_json::Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|f| f.is_finite() && f.fract() == 0.0)
                .map(|f| f as i64)
        }),
        serde_json::Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn normalizar_meses_anteriores(value: Option<&serde_json::Value>) -> Result<i64, ProjecaoError> {
    let Some(value) = value else {
        return Ok(0);
    };
    if value.is_null() {
        return Ok(0);
    }
    if let serde_json::Value::String(s) = value {
        if s.trim().is_empty() {
            return Ok(0);
        }
    }
    let Some(numero) = parse_json_integer(value) else {
        return Err(ProjecaoError::new(
            "Meses de contribuição anteriores ao PBC devem ser um inteiro não negativo.",
        ));
    };
    if numero < 0 {
        return Err(ProjecaoError::new(
            "Meses de contribuição anteriores ao PBC devem ser um inteiro não negativo.",
        ));
    }
    if numero > 600 {
        return Err(ProjecaoError::new(
            "Meses de contribuição anteriores ao PBC limitados a 600 (50 anos).",
        ));
    }
    Ok(numero)
}

/// Entrada da projeção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ProjecaoInput {
    /// Sexo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sexo: Option<String>,
    /// Data de nascimento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_nascimento: Option<String>,
    /// Data de referência (DER inicial).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_referencia: Option<String>,
    /// Competências.
    #[serde(default)]
    pub competencias: Vec<CompetenciaInput>,
    /// Corrigir salários?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corrigir_salarios: Option<bool>,
    /// Descarte (campo de contrato; não altera o PBC projetado).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descarte: Option<bool>,
    /// Salário de simulação.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salario_simulacao: Option<String>,
    /// Teto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teto: Option<String>,
    /// Piso.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piso: Option<String>,
    /// Aplicar teto vigente na DER.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aplicar_teto_vigente_der: Option<bool>,
    /// Expectativa de sobrevida (anos).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expectativa_sobrevida: Option<serde_json::Value>,
    /// Regra alvo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regra_alvo: Option<String>,
    /// Meses de contribuição anteriores ao PBC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meses_contribuicao_anteriores: Option<serde_json::Value>,
}

/// Regra elegível publicada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegraProjetada {
    /// Identificador.
    pub id: String,
    /// Nome.
    pub nome: String,
    /// Fundamento.
    pub fundamento: String,
    /// Critério de RMI.
    pub criterio: String,
    /// Limite aplicado.
    pub limite: Option<String>,
    /// RMI publicada.
    pub rmi: Option<String>,
    /// Motivo sem RMI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo: Option<String>,
    /// Fator previdenciário.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fator: Option<String>,
    /// Coeficiente.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coeficiente: Option<String>,
}

/// Resultado da projeção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjecaoResult {
    /// Salário de simulação.
    pub salario_simulacao: String,
    /// Meses simulados.
    pub meses_simulados: i64,
    /// DER.
    pub der: Option<String>,
    /// Competência da DER.
    pub competencia_der: Option<String>,
    /// Regra escolhida.
    pub regra_escolhida: Option<String>,
    /// Nome da regra.
    pub regra_nome: Option<String>,
    /// Fundamento da regra.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regra_fundamento: Option<String>,
    /// Critério da RMI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub criterio_rmi: Option<String>,
    /// RMI.
    pub rmi: Option<String>,
    /// RMI sem limite?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rmi_sem_limite: Option<bool>,
    /// Motivo sem RMI calculável.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub motivo_sem_rmi: Option<String>,
    /// Regras elegíveis sem RMI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regras_elegiveis_sem_rmi: Option<Vec<String>>,
    /// Salário de benefício.
    pub salario_beneficio: Option<String>,
    /// Idade na DER em meses.
    pub idade_der_meses: Option<i64>,
    /// Idade na DER em anos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idade_der_anos: Option<i64>,
    /// Tempo na DER em meses.
    pub tempo_der_meses: Option<i64>,
    /// Tempo na DER em anos.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tempo_der_anos: Option<i64>,
    /// Carência na DER.
    pub carencia_der: Option<i64>,
    /// Regra alvo.
    pub regra_alvo: Option<String>,
    /// Regras elegíveis.
    pub regras_elegiveis: Vec<RegraProjetada>,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Dados do envelope de projeção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjecaoData {
    /// Resultado nativo.
    pub native_result: ProjecaoResult,
}

/// Envelope de domínio da projeção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjecaoEnvelope {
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
    /// Dados (null quando sem DER).
    pub data: Option<ProjecaoData>,
    /// Dados faltantes.
    pub missing: Vec<String>,
    /// Avisos.
    pub warnings: Vec<String>,
}

struct RmiAvaliada {
    centavos: Option<Decimal>,
    limite: Option<String>,
    criterio: String,
    motivo: Option<String>,
    fator: Option<String>,
    coeficiente: Option<String>,
}

struct ContextoRmi<'a> {
    sexo: &'a str,
    tempo_total_meses: i64,
    idade_meses: i64,
    salario_beneficio: &'a Decimal,
    teto_centavos: Option<&'a Decimal>,
    piso_centavos: Option<&'a Decimal>,
    expectativa_sobrevida_anos: Option<f64>,
}

fn aplicar_limites(
    valor: &Decimal,
    teto_centavos: Option<&Decimal>,
    piso_centavos: Option<&Decimal>,
) -> Result<(Decimal, Option<String>), ProjecaoError> {
    let centavos = round_cents(valor)?;
    if let Some(teto) = teto_centavos {
        if centavos.gt(teto) {
            return Ok((teto.clone(), Some("teto".to_string())));
        }
    }
    if let Some(piso) = piso_centavos {
        if centavos.lt(piso) {
            return Ok((piso.clone(), Some("piso".to_string())));
        }
    }
    Ok((centavos, None))
}

fn rmi_da_regra(regra_id: &str, contexto: &ContextoRmi<'_>) -> Result<RmiAvaliada, ProjecaoError> {
    if regra_id == "pedagio-100" {
        let (centavos, limite) = aplicar_limites(
            contexto.salario_beneficio,
            contexto.teto_centavos,
            contexto.piso_centavos,
        )?;
        return Ok(RmiAvaliada {
            centavos: Some(centavos),
            limite,
            criterio: "100%-media".to_string(),
            motivo: None,
            fator: None,
            coeficiente: None,
        });
    }
    if regra_id == "pedagio-50" {
        let Some(expectativa) = contexto.expectativa_sobrevida_anos else {
            return Ok(RmiAvaliada {
                centavos: None,
                limite: None,
                criterio: "fator-previdenciario".to_string(),
                motivo: Some("Expectativa de sobrevida do IBGE não informada.".to_string()),
                fator: None,
                coeficiente: None,
            });
        };
        let idade_anos = (contexto.idade_meses / 12) as f64;
        let fator = fator_previdenciario(
            contexto.sexo,
            idade_anos,
            contexto.tempo_total_meses,
            Some(&format!("{expectativa}")),
        )?;
        let bruto = mul(contexto.salario_beneficio, &parse_dec(&fator.fator)?);
        let (centavos, limite) =
            aplicar_limites(&bruto, contexto.teto_centavos, contexto.piso_centavos)?;
        return Ok(RmiAvaliada {
            centavos: Some(centavos),
            limite,
            criterio: "fator-previdenciario".to_string(),
            motivo: None,
            fator: Some(fator.fator),
            coeficiente: None,
        });
    }
    if ["pontos", "idade-progressiva", "idade-permanente"].contains(&regra_id) {
        let coeficiente = min(
            &coeficiente_progressivo(contexto.sexo, contexto.tempo_total_meses)
                .map_err(|e| ProjecaoError::new(e.to_string()))?,
            &Decimal::from_i64(100),
        );
        let bruto = mul(
            contexto.salario_beneficio,
            &div(&coeficiente, &Decimal::from_i64(100))?,
        );
        let (centavos, limite) =
            aplicar_limites(&bruto, contexto.teto_centavos, contexto.piso_centavos)?;
        return Ok(RmiAvaliada {
            centavos: Some(centavos),
            limite,
            criterio: "coeficiente-progressivo".to_string(),
            motivo: None,
            fator: None,
            coeficiente: Some(fixed(&coeficiente, 2)?),
        });
    }
    Ok(RmiAvaliada {
        centavos: None,
        limite: None,
        criterio: "nao-calculado".to_string(),
        motivo: Some(format!(
            "Regra {regra_id} não tem RMI calculável nesta versão."
        )),
        fator: None,
        coeficiente: None,
    })
}

fn publicar_regra(
    id: &str,
    nome: &str,
    fundamento: &str,
    avaliada: &RmiAvaliada,
) -> Result<RegraProjetada, ProjecaoError> {
    Ok(RegraProjetada {
        id: id.to_string(),
        nome: nome.to_string(),
        fundamento: fundamento.to_string(),
        criterio: avaliada.criterio.clone(),
        limite: avaliada.limite.clone(),
        rmi: match &avaliada.centavos {
            Some(cents) => Some(moeda(cents)?),
            None => None,
        },
        motivo: avaliada.motivo.clone(),
        fator: avaliada.fator.clone(),
        coeficiente: avaliada.coeficiente.clone(),
    })
}

/// Projeta a primeira DER elegível.
pub fn projetar_aposentadoria(input: &ProjecaoInput) -> Result<ProjecaoResult, ProjecaoError> {
    let sexo = input.sexo.clone().unwrap_or_default();
    if !["feminino", "masculino"].contains(&sexo.as_str()) {
        return Err(ProjecaoError::new(format!("Sexo inválido: {sexo}.")));
    }
    let data_nascimento = input
        .data_nascimento
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProjecaoError::new("Data de nascimento inválida: ."))?;
    exigir_data(&data_nascimento, "Data de nascimento")?;
    let data_referencia = input
        .data_referencia
        .clone()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ProjecaoError::new("Data de referência inválida: ."))?;
    exigir_data(&data_referencia, "Data de referência")?;
    if data_referencia.as_str() < data_nascimento.as_str() {
        return Err(ProjecaoError::new(
            "Data de referência não pode ser anterior à data de nascimento.",
        ));
    }
    if input.competencias.is_empty() {
        return Err(ProjecaoError::new(
            "A projeção exige ao menos uma competência com salário.",
        ));
    }
    if input.competencias.len() > 1200 {
        return Err(ProjecaoError::new(
            "Projeção limitada a 1200 competências informadas.",
        ));
    }
    let mut vistas = std::collections::BTreeSet::new();
    let mut competencias: Vec<(String, Decimal)> = Vec::new();
    for (indice, item) in input.competencias.iter().enumerate() {
        exigir_competencia(&item.competencia, &format!("Competência {}", indice + 1))?;
        if item.competencia.as_str() < PRIMEIRA_COMPETENCIA_PBC {
            return Err(ProjecaoError::new(format!(
                "Competência {} é anterior a {PRIMEIRA_COMPETENCIA_PBC}; não entra no PBC.",
                item.competencia
            )));
        }
        if !vistas.insert(item.competencia.clone()) {
            return Err(ProjecaoError::new(format!(
                "Competência duplicada: {}.",
                item.competencia
            )));
        }
        let salario = parse_dec(&item.salario).map_err(|_| {
            ProjecaoError::new(format!(
                "Salário da competência {} inválido.",
                item.competencia
            ))
        })?;
        if !salario.is_positive() {
            return Err(ProjecaoError::new(format!(
                "Salário da competência {} deve ser maior que zero.",
                item.competencia
            )));
        }
        competencias.push((item.competencia.clone(), salario));
    }
    competencias.sort_by(|a, b| a.0.cmp(&b.0));
    let regra_alvo = match input.regra_alvo.as_deref() {
        None => None,
        Some("") => None,
        Some(value) => Some(value.to_string()),
    };
    if let Some(alvo) = &regra_alvo {
        if !REGRAS_PROJETAVEIS.contains(&alvo.as_str()) {
            return Err(ProjecaoError::new(format!(
                "Regra alvo desconhecida: {alvo}."
            )));
        }
    }
    let ultima = competencias
        .last()
        .cloned()
        .ok_or_else(|| ProjecaoError::new("Sem competências."))?;
    let salario_simulacao = match input.salario_simulacao.as_deref() {
        None | Some("") => ultima.1.clone(),
        Some(raw) => {
            let parsed =
                parse_dec(raw).map_err(|_| ProjecaoError::new("Salário de simulação inválido."))?;
            if !parsed.is_positive() {
                return Err(ProjecaoError::new(
                    "Salário de simulação deve ser maior que zero.",
                ));
            }
            parsed
        }
    };
    let teto_centavos = match input.teto.as_deref() {
        None | Some("") => None,
        Some(raw) => {
            let parsed =
                parse_dec(raw).map_err(|_| ProjecaoError::new(format!("Teto inválido: {raw}.")))?;
            Some(round_cents(&parsed)?)
        }
    };
    let piso_centavos = match input.piso.as_deref() {
        None | Some("") => None,
        Some(raw) => {
            let parsed =
                parse_dec(raw).map_err(|_| ProjecaoError::new(format!("Piso inválido: {raw}.")))?;
            Some(round_cents(&parsed)?)
        }
    };
    if let (Some(teto), Some(piso)) = (&teto_centavos, &piso_centavos) {
        if piso.gt(teto) {
            return Err(ProjecaoError::new("Piso informado é maior que o teto."));
        }
    }
    let expectativa_sobrevida = match &input.expectativa_sobrevida {
        None => None,
        Some(serde_json::Value::Null) => None,
        Some(value) => {
            let parsed = match value {
                serde_json::Value::String(text) if text.trim().is_empty() => None,
                serde_json::Value::String(text) => {
                    text.trim().replace(',', ".").parse::<f64>().ok()
                }
                serde_json::Value::Number(number) => number.as_f64(),
                _ => None,
            };
            match parsed {
                Some(num) if num.is_finite() && num > 0.0 => Some(num),
                _ => {
                    return Err(ProjecaoError::new(
                        "Expectativa de sobrevida deve ser um número de anos maior que zero.",
                    ));
                }
            }
        }
    };
    let corrigir_salarios = input.corrigir_salarios.unwrap_or(false);
    let meses_anteriores =
        normalizar_meses_anteriores(input.meses_contribuicao_anteriores.as_ref())?;
    let meses_ate_reforma = meses_anteriores
        + competencias
            .iter()
            .filter(|(comp, _)| comp.as_str() <= COMPETENCIA_REFORMA)
            .count() as i64;

    let mut avisos = vec![
        "Projeção assume contribuições contínuas com salário fixo (último salário ou o informado); períodos sem contribuição, tempo especial, rural, militar e concomitância não são simulados."
            .to_string(),
        "A projeção é estimativa e não constitui certidão de tempo de contribuição.".to_string(),
        "A RMI projetada usa a legislação vigente hoje; mudança legislativa altera o resultado.".to_string(),
    ];
    if meses_anteriores > 0 {
        avisos.push(format!(
            "{meses_anteriores} {} anteriores a {PRIMEIRA_COMPETENCIA_PBC} contam para o tempo de contribuição e para o marco da reforma, mas NÃO entram na média do salário de benefício (art. 29 da Lei 8.213/1991).",
            plural(meses_anteriores, "mês", "meses")
        ));
    }
    if corrigir_salarios {
        avisos.push(
            "Correção monetária solicitada: exige série de índices publicada até a competência da DER projetada."
                .to_string(),
        );
    }
    if expectativa_sobrevida.is_none() {
        avisos.push(
            "Sem expectativa de sobrevida do IBGE, a regra de pedágio de 50% não tem RMI calculada e não pode vencer por valor."
                .to_string(),
        );
    }

    let mut competencia_cursor =
        crate::calendar::month_after(&ultima.0).map_err(|e| ProjecaoError::new(e.to_string()))?;
    for m in 0..=LIMITE_SIMULACAO_MESES {
        let competencia_der = competencia_cursor.clone();
        let der = somar_meses_iso(&data_referencia, m)?;
        let tempo_total_meses = meses_anteriores + competencias.len() as i64 + m;
        let transicoes = build_transicoes(&TransicoesInput {
            sexo: Some(sexo.clone()),
            data_nascimento: Some(data_nascimento.clone()),
            data_referencia: Some(der.clone()),
            meses_ate_reforma: Some(meses_ate_reforma),
            meses_apos_reforma: Some(tempo_total_meses - meses_ate_reforma),
            filiado_antes_reforma: None,
        })
        .map_err(|e| ProjecaoError::new(e.to_string()))?;
        let elegiveis: Vec<&crate::transicoes::RegraTransicao> = transicoes
            .regras
            .iter()
            .filter(|regra| regra.elegivel && REGRAS_PROJETAVEIS.contains(&regra.id.as_str()))
            .collect();
        let atende = match &regra_alvo {
            None => !elegiveis.is_empty(),
            Some(alvo) => elegiveis.iter().any(|regra| regra.id == *alvo),
        };
        if !atende {
            competencia_cursor = crate::calendar::month_after(&competencia_cursor)
                .map_err(|e| ProjecaoError::new(e.to_string()))?;
            continue;
        }
        let mut pbc_completo: Vec<Decimal> = competencias.iter().map(|(_, s)| s.clone()).collect();
        let mut cursor_sim = crate::calendar::month_after(&ultima.0)
            .map_err(|e| ProjecaoError::new(e.to_string()))?;
        for i in 0..m {
            if i > 0 {
                cursor_sim = crate::calendar::month_after(&cursor_sim)
                    .map_err(|e| ProjecaoError::new(e.to_string()))?;
            }
            pbc_completo.push(salario_simulacao.clone());
        }
        let _ = cursor_sim;
        if corrigir_salarios {
            return Err(ProjecaoError::new(format!(
                "Correção monetária até {competencia_der} não é possível: a série publicada termina antes da DER projetada. Rode a projeção com salários já corrigidos ou sem correção."
            )));
        }
        let mut soma = Decimal::zero();
        for salario in &pbc_completo {
            soma = add(&soma, salario);
        }
        let salario_beneficio = div(&soma, &Decimal::from_i64(pbc_completo.len() as i64))?;
        let teto_der_centavos = if input.aplicar_teto_vigente_der.unwrap_or(false) {
            let teto_str = teto_vigente(&competencia_der)
                .map_err(|e| ProjecaoError::new(e.to_string()))?
                .1;
            let parsed = parse_dec(&teto_str)?;
            Some(round_cents(&parsed)?)
        } else {
            teto_centavos.clone()
        };
        let contexto = ContextoRmi {
            sexo: &sexo,
            tempo_total_meses,
            idade_meses: transicoes.idade_meses,
            salario_beneficio: &salario_beneficio,
            teto_centavos: teto_der_centavos.as_ref(),
            piso_centavos: piso_centavos.as_ref(),
            expectativa_sobrevida_anos: expectativa_sobrevida,
        };
        let mut avaliadas: Vec<(&crate::transicoes::RegraTransicao, RmiAvaliada)> = Vec::new();
        for regra in &elegiveis {
            let avaliada = rmi_da_regra(&regra.id, &contexto)?;
            avaliadas.push((*regra, avaliada));
        }
        let mut vencedora: Option<usize> = None;
        for (indice, (_, avaliada)) in avaliadas.iter().enumerate() {
            let Some(cents) = &avaliada.centavos else {
                continue;
            };
            let better = match vencedora {
                None => true,
                Some(atual) => {
                    let atual_cents = avaliadas[atual]
                        .1
                        .centavos
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(Decimal::zero);
                    cents.gt(&atual_cents)
                }
            };
            if better {
                vencedora = Some(indice);
            }
        }
        let salario_beneficio_out = moeda(&round_cents(&salario_beneficio)?)?;
        let regras_publicadas: Vec<RegraProjetada> = avaliadas
            .iter()
            .map(|(regra, avaliada)| {
                publicar_regra(&regra.id, &regra.nome, &regra.fundamento, avaliada)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(indice_venc) = vencedora {
            let (regra_venc, aval_venc) = &avaliadas[indice_venc];
            let limites_aplicados: Vec<String> = avaliadas
                .iter()
                .filter(|(_, a)| a.limite.is_some())
                .map(|(regra, a)| format!("{}:{}", regra.id, a.limite.clone().unwrap_or_default()))
                .collect();
            let rmi = moeda(
                aval_venc
                    .centavos
                    .as_ref()
                    .ok_or_else(|| ProjecaoError::new("RMI vencedora ausente."))?,
            )?;
            return Ok(ProjecaoResult {
                salario_simulacao: moeda(&round_cents(&salario_simulacao)?)?,
                meses_simulados: m,
                der: Some(der),
                competencia_der: Some(competencia_der),
                regra_escolhida: Some(regra_venc.id.clone()),
                regra_nome: Some(regra_venc.nome.clone()),
                regra_fundamento: Some(regra_venc.fundamento.clone()),
                criterio_rmi: Some(aval_venc.criterio.clone()),
                rmi: Some(rmi),
                rmi_sem_limite: Some(aval_venc.limite.is_none()),
                motivo_sem_rmi: None,
                regras_elegiveis_sem_rmi: None,
                salario_beneficio: Some(salario_beneficio_out),
                idade_der_meses: Some(transicoes.idade_meses),
                idade_der_anos: Some(transicoes.idade_meses / 12),
                tempo_der_meses: Some(tempo_total_meses),
                tempo_der_anos: Some(tempo_total_meses / 12),
                carencia_der: Some(tempo_total_meses),
                regra_alvo: regra_alvo.clone(),
                regras_elegiveis: regras_publicadas,
                avisos: {
                    let mut all = avisos.clone();
                    all.push(format!(
                        "Regra vencedora escolhida por maior RMI final entre as elegíveis: {}.",
                        regra_venc.id
                    ));
                    if !limites_aplicados.is_empty() {
                        all.push(format!(
                            "Limites aplicados em: {}.",
                            limites_aplicados.join(", ")
                        ));
                    }
                    all
                },
            });
        }
        let ids_elegiveis: Vec<String> = elegiveis.iter().map(|r| r.id.clone()).collect();
        let mut all = avisos.clone();
        all.push(format!(
            "Há regra elegível ({}), mas nenhuma tem RMI calculável com os dados informados. Nenhum valor é apresentado.",
            ids_elegiveis.join(", ")
        ));
        return Ok(ProjecaoResult {
            salario_simulacao: moeda(&round_cents(&salario_simulacao)?)?,
            meses_simulados: m,
            der: Some(der),
            competencia_der: Some(competencia_der),
            regra_escolhida: None,
            regra_nome: None,
            regra_fundamento: None,
            criterio_rmi: None,
            rmi: None,
            rmi_sem_limite: None,
            motivo_sem_rmi: Some("sem_rmi_calculavel".to_string()),
            regras_elegiveis_sem_rmi: Some(ids_elegiveis),
            salario_beneficio: Some(salario_beneficio_out),
            idade_der_meses: Some(transicoes.idade_meses),
            idade_der_anos: Some(transicoes.idade_meses / 12),
            tempo_der_meses: Some(tempo_total_meses),
            tempo_der_anos: Some(tempo_total_meses / 12),
            carencia_der: Some(tempo_total_meses),
            regra_alvo: regra_alvo.clone(),
            regras_elegiveis: regras_publicadas,
            avisos: all,
        });
    }
    avisos.push(format!(
        "Nenhuma regra elegível em {LIMITE_SIMULACAO_MESES} meses de simulação (40 anos)."
    ));
    Ok(ProjecaoResult {
        salario_simulacao: moeda(&round_cents(&salario_simulacao)?)?,
        meses_simulados: LIMITE_SIMULACAO_MESES,
        der: None,
        competencia_der: None,
        regra_escolhida: None,
        regra_nome: None,
        regra_fundamento: None,
        criterio_rmi: None,
        rmi: None,
        rmi_sem_limite: None,
        motivo_sem_rmi: None,
        regras_elegiveis_sem_rmi: None,
        salario_beneficio: None,
        idade_der_meses: None,
        idade_der_anos: None,
        tempo_der_meses: None,
        tempo_der_anos: None,
        carencia_der: None,
        regra_alvo,
        regras_elegiveis: Vec::new(),
        avisos,
    })
}

/// Envelope de domínio da projeção.
pub fn envelope_projecao(input: &ProjecaoInput) -> Result<ProjecaoEnvelope, ProjecaoError> {
    let resultado = projetar_aposentadoria(input)?;
    let sem_der = resultado.der.is_none();
    let warnings = resultado.avisos.clone();
    Ok(ProjecaoEnvelope {
        status: if sem_der {
            "unsupported"
        } else {
            "experimental"
        }
        .to_string(),
        legal_validation_performed: false,
        actual_entitlement_verified: false,
        rule_review_status: if sem_der {
            "unvalidated"
        } else {
            "declared_scenario_assumptions"
        }
        .to_string(),
        policy_version: PROJECAO_POLICY_VERSION.to_string(),
        data: if sem_der {
            None
        } else {
            Some(ProjecaoData {
                native_result: resultado,
            })
        },
        missing: if sem_der {
            vec!["regra_elegivel_no_limite_de_simulacao".to_string()]
        } else {
            Vec::new()
        },
        warnings,
    })
}

// Referências auxiliares.
#[allow(dead_code)]
fn _keep_helpers(a: &Decimal, b: &Decimal) -> Decimal {
    max(&sub(a, b), a)
}
