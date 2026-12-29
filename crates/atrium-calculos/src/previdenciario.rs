//! Motor previdenciário RGPS: média, coeficiente progressivo, RMI, limites,
//! divisor mínimo, correção monetária com teto/INPC e descarte dos 20% menores,
//! comparador EC 103 e taxas de correção. Espelha `lib/calc/previdenciario.mjs`.

use crate::calendar::{assert_period_value, parts_from_iso};
use crate::decimal::{
    add, div, max, min, mul, parse_dec, round_to, sub, to_fixed_string, Decimal, RoundingMode,
};
use crate::tabelas_atualizacao::{
    corrigir_salario, fontes_atualizacao, FontesAtualizacao, OpcoesAtualizacao, SalarioCorrigido,
};
use crate::transicoes::{build_transicoes, TransicoesInput, TransicoesResult};
use serde::{Deserialize, Serialize};

/// Erro determinístico previdenciário.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct PrevidenciarioError(pub String);

impl PrevidenciarioError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for PrevidenciarioError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Sexos aceitos.
pub const SEXOS: [&str; 2] = ["feminino", "masculino"];
const PRIMEIRA_COMPETENCIA: &str = "1994-07";
const DIVISOR_MINIMO: i64 = 108;

fn anos_base(sexo: &str) -> i64 {
    if sexo == "feminino" {
        15
    } else {
        20
    }
}

fn money(value: &Decimal) -> Result<String, PrevidenciarioError> {
    to_fixed_string(value, 2, RoundingMode::HalfUp)
        .map_err(|e| PrevidenciarioError::new(e.to_string()))
}

fn fixed(value: &Decimal, decimals: u32) -> Result<String, PrevidenciarioError> {
    to_fixed_string(value, decimals, RoundingMode::HalfUp)
        .map_err(|e| PrevidenciarioError::new(e.to_string()))
}

fn round_cents(value: &Decimal) -> Result<Decimal, PrevidenciarioError> {
    round_to(value, 2, RoundingMode::HalfUp).map_err(|e| PrevidenciarioError::new(e.to_string()))
}

/// Competência e salário de contribuição.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompetenciaInput {
    /// Competência AAAA-MM.
    pub competencia: String,
    /// Salário de contribuição.
    pub salario: String,
}

/// Entrada do cálculo previdenciário.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct PrevidenciarioInput {
    /// Sexo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sexo: Option<String>,
    /// Competências.
    #[serde(default)]
    pub competencias: Vec<CompetenciaInput>,
    /// Teto.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub teto: Option<String>,
    /// Piso.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piso: Option<String>,
    /// Divisor mínimo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub divisor_minimo: Option<bool>,
    /// Data de nascimento.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_nascimento: Option<String>,
    /// Data de referência.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_referencia: Option<String>,
    /// Competência de referência da correção.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referencia_correcao: Option<String>,
    /// Corrigir salários?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corrigir_salarios: Option<bool>,
    /// Descarte dos 20% menores.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub descarte: Option<bool>,
}

/// Parâmetros do resultado previdenciário.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParametrosPrevidenciario {
    /// Divisor.
    pub divisor: i64,
    /// Divisor mínimo aplicado?
    pub divisor_minimo_aplicado: bool,
    /// Anos completos.
    pub anos: i64,
    /// Meses restantes.
    pub meses_restantes: i64,
    /// Anos-base do coeficiente.
    pub anos_base: i64,
    /// Coeficiente (2 casas).
    pub coeficiente: String,
    /// Correção ativa?
    pub correcao_ativa: bool,
    /// Referência da correção.
    pub referencia_correcao: Option<String>,
    /// Descarte aplicado.
    pub descarte_aplicado: Option<bool>,
}

/// Resumo previdenciário.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumoPrevidenciario {
    /// Competências.
    pub competencias: usize,
    /// Carência em meses.
    pub carencia_meses: usize,
    /// Soma dos salários.
    pub soma_salarios: String,
    /// Salário de benefício.
    pub salario_beneficio: String,
    /// Coeficiente (2 casas).
    pub coeficiente: String,
    /// RMI bruta.
    pub rmi_bruta: String,
    /// RMI.
    pub rmi: String,
    /// Limite aplicado.
    pub limite_aplicado: Option<String>,
    /// Teto.
    pub teto: Option<String>,
    /// Piso.
    pub piso: Option<String>,
}

/// Parcela pública corrigida.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParcelaCorrigidaPublica {
    /// Competência.
    pub competencia: String,
    /// Salário nominal.
    pub salario: String,
    /// Teto.
    pub teto: String,
    /// Considerado.
    pub considerado: String,
    /// Índice.
    pub indice: String,
    /// Corrigido.
    pub corrigido: String,
    /// Fonte.
    pub fonte: String,
}

/// Resultado da correção de PBC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CorrecaoRmiResult {
    /// Referência.
    pub referencia: String,
    /// PBC.
    pub pbc: usize,
    /// Consideradas.
    pub consideradas: usize,
    /// Descartadas.
    pub descartadas: usize,
    /// Parcelas públicas.
    pub parcelas: Vec<ParcelaCorrigidaPublica>,
    /// Competências descartadas.
    pub parcelas_descartadas: Vec<String>,
    /// Soma considerada.
    pub soma_considerada: String,
    /// Média.
    pub media: String,
    /// Salário de benefício.
    pub salario_beneficio: String,
    /// Descarte aplicado?
    pub descarte_aplicado: bool,
    /// Fontes.
    pub fontes: FontesAtualizacao,
}

/// Entrada de memória previdenciária.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoriaPrevidenciaria {
    /// Tipo.
    #[serde(rename = "tipo")]
    pub tipo: String,
    /// Descrição.
    pub descricao: String,
    /// Valor.
    pub valor: String,
}

/// Resultado previdenciário.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrevidenciarioResult {
    /// Sexo.
    pub sexo: String,
    /// Primeira competência.
    pub primeira_competencia: String,
    /// Última competência.
    pub ultima_competencia: String,
    /// Parâmetros.
    pub parametros: ParametrosPrevidenciario,
    /// Resumo.
    pub resumo: ResumoPrevidenciario,
    /// Correção.
    pub correcao: Option<CorrecaoRmiResult>,
    /// Memória.
    pub memoria: Vec<MemoriaPrevidenciaria>,
    /// Transições.
    pub transicoes: Option<TransicoesResult>,
    /// Avisos.
    pub avisos: Vec<String>,
}

/// Descrição resumida da entrada previdenciária.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrevidenciarioDescricao {
    /// Sexo.
    pub sexo: String,
    /// Quantidade de competências.
    pub competencias: usize,
    /// Divisor mínimo.
    pub divisor_minimo: bool,
    /// Teto.
    pub teto: Option<String>,
    /// Piso.
    pub piso: Option<String>,
    /// Data de nascimento.
    pub data_nascimento: Option<String>,
    /// Corrigir salários.
    pub corrigir_salarios: bool,
    /// Referência da correção.
    pub referencia_correcao: Option<String>,
}

struct Validated {
    sexo: String,
    competencias: Vec<(String, Decimal)>,
    teto: Option<Decimal>,
    piso: Option<Decimal>,
    divisor_minimo: bool,
    data_nascimento: Option<String>,
    data_referencia: Option<String>,
}

fn parse_json_non_negative(value: &str, label: &str) -> Result<Decimal, PrevidenciarioError> {
    let parsed = parse_dec(value)
        .map_err(|_| PrevidenciarioError::new(format!("{label} inválido: {value}.")))?;
    if parsed.is_negative() {
        return Err(PrevidenciarioError::new(format!(
            "{label} não pode ser negativo."
        )));
    }
    Ok(parsed)
}

fn validate(input: &PrevidenciarioInput) -> Result<Validated, PrevidenciarioError> {
    let sexo = input.sexo.clone().unwrap_or_default();
    if !SEXOS.contains(&sexo.as_str()) {
        return Err(PrevidenciarioError::new(format!("Sexo inválido: {sexo}.")));
    }
    if input.competencias.is_empty() {
        return Err(PrevidenciarioError::new(
            "Informe ao menos uma competência com salário de contribuição.",
        ));
    }
    let mut vistas = std::collections::BTreeSet::new();
    let mut competencias = Vec::new();
    for (index, item) in input.competencias.iter().enumerate() {
        if assert_period_value(&item.competencia, &format!("Competência {}", index + 1)).is_err() {
            return Err(PrevidenciarioError::new(format!(
                "Competência {} inválida: {}.",
                index + 1,
                item.competencia
            )));
        }
        if item.competencia.as_str() < PRIMEIRA_COMPETENCIA {
            return Err(PrevidenciarioError::new(format!(
                "Competência {} é anterior a {PRIMEIRA_COMPETENCIA}; períodos anteriores não entram no PBC.",
                item.competencia
            )));
        }
        if !vistas.insert(item.competencia.clone()) {
            return Err(PrevidenciarioError::new(format!(
                "Competência duplicada: {}. Concomitância exige conferência manual.",
                item.competencia
            )));
        }
        let salario = parse_json_non_negative(
            &item.salario,
            &format!("Salário da competência {}", item.competencia),
        )?;
        if salario.is_zero() {
            return Err(PrevidenciarioError::new(format!(
                "Salário da competência {} deve ser maior que zero.",
                item.competencia
            )));
        }
        competencias.push((item.competencia.clone(), salario));
    }
    competencias.sort_by(|a, b| a.0.cmp(&b.0));
    let parse_optional_limit =
        |value: &Option<String>, label: &str| -> Result<Option<Decimal>, PrevidenciarioError> {
            match value.as_deref() {
                Some(raw) if !raw.is_empty() => Ok(Some(parse_json_non_negative(raw, label)?)),
                _ => Ok(None),
            }
        };
    let teto = parse_optional_limit(&input.teto, "Teto")?;
    let piso = parse_optional_limit(&input.piso, "Piso")?;
    if let (Some(teto), Some(piso)) = (&teto, &piso) {
        if piso.gt(teto) {
            return Err(PrevidenciarioError::new(
                "Piso informado é maior que o teto.",
            ));
        }
    }
    let data_nascimento = match input.data_nascimento.as_deref() {
        Some(value) if !value.is_empty() => {
            parts_from_iso(value, "Data de nascimento").map_err(|_| {
                PrevidenciarioError::new(format!("Data de nascimento inválida: {value}."))
            })?;
            Some(value.to_string())
        }
        _ => None,
    };
    let data_referencia = match input.data_referencia.as_deref() {
        Some(value) if !value.is_empty() => {
            parts_from_iso(value, "Data de referência").map_err(|_| {
                PrevidenciarioError::new(format!("Data de referência inválida: {value}."))
            })?;
            Some(value.to_string())
        }
        _ => None,
    };
    if let Some(referencia) = input.referencia_correcao.as_deref() {
        if !referencia.is_empty() {
            assert_period_value(referencia, "Competência de referência da correção").map_err(
                |_| {
                    PrevidenciarioError::new(format!(
                        "Competência de referência inválida: {referencia}."
                    ))
                },
            )?;
        }
    }
    Ok(Validated {
        sexo,
        competencias,
        teto,
        piso,
        divisor_minimo: input.divisor_minimo.unwrap_or(false),
        data_nascimento,
        data_referencia,
    })
}

/// Calcula RMI com correção monetária, teto da época, INPC e descarte.
pub fn calcular_rmi_com_correcao(
    competencias: &[CompetenciaInput],
    referencia: &str,
    descarte: bool,
    serie_inpc: Option<&[(&str, &str)]>,
) -> Result<CorrecaoRmiResult, PrevidenciarioError> {
    if competencias.is_empty() {
        return Err(PrevidenciarioError::new(
            "Informe as competências com salários para a correção.",
        ));
    }
    assert_period_value(referencia, "competência de referência").map_err(|_| {
        PrevidenciarioError::new(format!(
            "competência de referência inválida: {referencia}. Use AAAA-MM."
        ))
    })?;
    let opcoes = match serie_inpc {
        Some(serie) => OpcoesAtualizacao {
            serie: Some(serie),
            ..Default::default()
        },
        None => OpcoesAtualizacao::default(),
    };
    let mut parcelas: Vec<SalarioCorrigido> = Vec::new();
    for item in competencias {
        assert_period_value(&item.competencia, "competência").map_err(|_| {
            PrevidenciarioError::new(format!(
                "competência inválida: {}. Use AAAA-MM.",
                item.competencia
            ))
        })?;
        let salario_dec = parse_dec(&item.salario).map_err(|_| {
            PrevidenciarioError::new(format!("salário inválido: {}.", item.salario))
        })?;
        let salario_str = fixed(&salario_dec, 2)?;
        let parcela = corrigir_salario(&item.competencia, &salario_str, referencia, &opcoes)
            .map_err(|error| PrevidenciarioError::new(error.to_string()))?;
        parcelas.push(parcela);
    }
    let pbc = parcelas.len();
    let consideradas = if descarte {
        ((pbc * 4) / 5).max(1)
    } else {
        pbc
    };
    let mut ordenadas = parcelas.clone();
    ordenadas.sort_by(|a, b| b.corrigido_dec.cmp_dec(&a.corrigido_dec));
    let usadas: Vec<&SalarioCorrigido> = ordenadas.iter().take(consideradas).collect();
    let descartadas: Vec<&SalarioCorrigido> = ordenadas.iter().skip(consideradas).collect();
    let mut soma = Decimal::zero();
    for parcela in &usadas {
        soma = add(&soma, &round_cents(&parcela.corrigido_dec)?);
    }
    let media = div(&soma, &Decimal::from_i64(consideradas as i64))?;
    let salario_beneficio = round_cents(&media)?;
    let parcelas_publicas: Vec<ParcelaCorrigidaPublica> = parcelas
        .iter()
        .map(|parcela| ParcelaCorrigidaPublica {
            competencia: parcela.competencia.clone(),
            salario: parcela.salario_nominal.clone(),
            teto: parcela.teto.clone(),
            considerado: parcela.considerado.clone(),
            indice: parcela.indice.clone(),
            corrigido: parcela.corrigido.clone(),
            fonte: parcela.fonte.clone(),
        })
        .collect();
    Ok(CorrecaoRmiResult {
        referencia: referencia.to_string(),
        pbc,
        consideradas,
        descartadas: descartadas.len(),
        parcelas: parcelas_publicas,
        parcelas_descartadas: descartadas
            .iter()
            .map(|parcela| parcela.competencia.clone())
            .collect(),
        soma_considerada: money(&soma)?,
        media: money(&salario_beneficio)?,
        salario_beneficio: money(&salario_beneficio)?,
        descarte_aplicado: descarte,
        fontes: fontes_atualizacao(),
    })
}

/// Calcula o benefício previdenciário RGPS.
pub fn build_previdenciario_calculation(
    input: &PrevidenciarioInput,
) -> Result<PrevidenciarioResult, PrevidenciarioError> {
    let validated = validate(input)?;
    let correcao_ativa = input.corrigir_salarios.unwrap_or(false);
    let correcao = if correcao_ativa {
        let referencia = input
            .referencia_correcao
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                validated
                    .competencias
                    .last()
                    .map(|(comp, _)| comp.clone())
                    .unwrap_or_default()
            });
        let comps_str: Vec<CompetenciaInput> = validated
            .competencias
            .iter()
            .map(|(comp, salario)| CompetenciaInput {
                competencia: comp.clone(),
                salario: fixed(salario, 2).unwrap_or_default(),
            })
            .collect();
        Some(calcular_rmi_com_correcao(
            &comps_str,
            &referencia,
            input.descarte.unwrap_or(true),
            None,
        )?)
    } else {
        None
    };
    let quantidade = validated.competencias.len();
    let mut soma = Decimal::zero();
    for (_, salario) in &validated.competencias {
        soma = add(&soma, salario);
    }
    let divisor = if validated.divisor_minimo && (quantidade as i64) < DIVISOR_MINIMO {
        DIVISOR_MINIMO
    } else {
        quantidade as i64
    };
    let salario_beneficio = match &correcao {
        Some(correcao) => parse_dec(&correcao.salario_beneficio)?,
        None => div(&soma, &Decimal::from_i64(divisor))?,
    };
    let anos = (quantidade as i64) / 12;
    let meses_restantes = (quantidade as i64) % 12;
    let base = anos_base(&validated.sexo);
    let excedente = (anos - base).max(0);
    let coeficiente = min(
        &Decimal::from_i64(100),
        &add(
            &Decimal::from_i64(60),
            &mul(&Decimal::from_i64(2), &Decimal::from_i64(excedente)),
        ),
    );
    let rmi_bruta = mul(
        &salario_beneficio,
        &div(&coeficiente, &Decimal::from_i64(100))?,
    );
    let mut rmi = rmi_bruta.clone();
    let mut limite_aplicado: Option<String> = None;
    if let Some(teto) = &validated.teto {
        if rmi.gt(teto) {
            rmi = teto.clone();
            limite_aplicado = Some("teto".to_string());
        }
    }
    if limite_aplicado.is_none() {
        if let Some(piso) = &validated.piso {
            if rmi.lt(piso) {
                rmi = piso.clone();
                limite_aplicado = Some("piso".to_string());
            }
        }
    }
    let mut avisos = vec![
        if correcao_ativa {
            "Salários nominais corrigidos pelo INPC com o teto da época aplicado antes da correção."
        } else {
            "Informe os salários de contribuição já corrigidos para a mesma data de referência; a correção monetária é etapa separada."
        }
        .to_string(),
        "Regras de transição da EC 103, direito adquirido, tempo especial, rural e concomitância não são calculados nesta fase.".to_string(),
        if correcao_ativa {
            "O descarte aplicado é o dos 20% menores salários corrigidos (regra pré-reforma); o descarte do art. 26, § 6º, da EC 103 não é aplicado."
        } else {
            "O descarte de contribuições do art. 26, § 6º, da EC 103 não é aplicado."
        }
        .to_string(),
        "Confira o CNIS e a carta de concessão antes de usar o resultado.".to_string(),
    ];
    if anos < base {
        avisos.push(format!(
            "Tempo informado ({anos} anos) abaixo do mínimo de {base} anos para o coeficiente cheio; o coeficiente permanece em 60%."
        ));
    }
    if validated.divisor_minimo && (quantidade as i64) < DIVISOR_MINIMO {
        avisos.push(format!(
            "Divisor mínimo aplicado: a soma foi dividida por {DIVISOR_MINIMO} (Lei 14.331/2022), e não por {quantidade} competências."
        ));
    }
    let transicoes = if let Some(data_nascimento) = &validated.data_nascimento {
        let meses_ate_reforma = validated
            .competencias
            .iter()
            .filter(|(comp, _)| comp.as_str() <= "2019-11")
            .count() as i64;
        let input_trans = TransicoesInput {
            sexo: Some(validated.sexo.clone()),
            data_nascimento: Some(data_nascimento.clone()),
            data_referencia: validated.data_referencia.clone(),
            meses_ate_reforma: Some(meses_ate_reforma),
            meses_apos_reforma: Some(quantidade as i64 - meses_ate_reforma),
            filiado_antes_reforma: None,
        };
        Some(build_transicoes(&input_trans).map_err(|e| PrevidenciarioError::new(e.to_string()))?)
    } else {
        None
    };
    if let Some(correcao) = &correcao {
        avisos.push(format!(
            "Salários corrigidos pelo INPC (teto da época aplicado antes) com referência {}; fontes: {}",
            correcao.referencia, correcao.fontes.tetos
        ));
        avisos.push(
            "Competências anteriores a 2001 podem divergir da tabela de transição oficial do INSS; o descarte dos 20% menores costuma absorver a diferença."
                .to_string(),
        );
    }
    let sb_cents = round_cents(&salario_beneficio)?;
    let rmi_bruta_cents = round_cents(&rmi_bruta)?;
    let rmi_cents = round_cents(&rmi)?;
    let soma_salarios = match &correcao {
        Some(correcao) => correcao.soma_considerada.clone(),
        None => money(&round_cents(&soma)?)?,
    };
    let mut memoria = vec![
        MemoriaPrevidenciaria {
            tipo: "media".to_string(),
            descricao: match &correcao {
                Some(correcao) => format!(
                    "Média dos {} maiores salários corrigidos (PBC de {}; {} descartados)",
                    correcao.consideradas, correcao.pbc, correcao.descartadas
                ),
                None => format!("Soma de {quantidade} competências dividida por {divisor}"),
            },
            valor: money(&sb_cents)?,
        },
        MemoriaPrevidenciaria {
            tipo: "coeficiente".to_string(),
            descricao: format!(
                "60% + 2% × {excedente} {} a {base}",
                if excedente == 1 {
                    "ano excedente"
                } else {
                    "anos excedentes"
                }
            ),
            valor: format!("{}%", fixed(&coeficiente, 2)?),
        },
        MemoriaPrevidenciaria {
            tipo: "rmi".to_string(),
            descricao: "Salário de benefício × coeficiente".to_string(),
            valor: money(&rmi_bruta_cents)?,
        },
    ];
    if let Some(limite) = &limite_aplicado {
        memoria.push(MemoriaPrevidenciaria {
            tipo: "limite".to_string(),
            descricao: format!("Limite de {limite} aplicado"),
            valor: money(&rmi_cents)?,
        });
    }
    Ok(PrevidenciarioResult {
        sexo: validated.sexo.clone(),
        primeira_competencia: validated.competencias[0].0.clone(),
        ultima_competencia: validated.competencias[quantidade - 1].0.clone(),
        parametros: ParametrosPrevidenciario {
            divisor,
            divisor_minimo_aplicado: validated.divisor_minimo
                && (quantidade as i64) < DIVISOR_MINIMO,
            anos,
            meses_restantes,
            anos_base: base,
            coeficiente: fixed(&coeficiente, 2)?,
            correcao_ativa,
            referencia_correcao: correcao.as_ref().map(|c| c.referencia.clone()),
            descarte_aplicado: correcao.as_ref().map(|c| c.descarte_aplicado),
        },
        resumo: ResumoPrevidenciario {
            competencias: quantidade,
            carencia_meses: quantidade,
            soma_salarios,
            salario_beneficio: money(&sb_cents)?,
            coeficiente: fixed(&coeficiente, 2)?,
            rmi_bruta: money(&rmi_bruta_cents)?,
            rmi: money(&rmi_cents)?,
            limite_aplicado,
            teto: match &validated.teto {
                Some(v) => Some(money(&round_cents(v)?)?),
                None => None,
            },
            piso: match &validated.piso {
                Some(v) => Some(money(&round_cents(v)?)?),
                None => None,
            },
        },
        correcao,
        memoria,
        transicoes,
        avisos,
    })
}

/// Valida e descreve a entrada previdenciária.
pub fn describe_previdenciario_input(
    input: &PrevidenciarioInput,
) -> Result<PrevidenciarioDescricao, PrevidenciarioError> {
    let validated = validate(input)?;
    Ok(PrevidenciarioDescricao {
        sexo: validated.sexo,
        competencias: input.competencias.len(),
        divisor_minimo: input.divisor_minimo.unwrap_or(false),
        teto: input.teto.clone(),
        piso: input.piso.clone(),
        data_nascimento: input.data_nascimento.clone(),
        corrigir_salarios: input.corrigir_salarios.unwrap_or(false),
        referencia_correcao: input.referencia_correcao.clone(),
    })
}

/// Média aritmética simples de salários.
pub fn media_salarios(competencias: &[CompetenciaInput]) -> Result<Decimal, PrevidenciarioError> {
    if competencias.is_empty() {
        return Err(PrevidenciarioError::new("Média exige competências."));
    }
    let mut soma = Decimal::zero();
    for item in competencias {
        let salario = parse_dec(&item.salario).map_err(|_| {
            PrevidenciarioError::new(format!("salário inválido: {}.", item.salario))
        })?;
        soma = add(&soma, &salario);
    }
    div(&soma, &Decimal::from_i64(competencias.len() as i64))
        .map_err(|e| PrevidenciarioError::new(e.to_string()))
}

/// Coeficiente progressivo EC 103: 60% + 2% por ano excedente.
pub fn coeficiente_progressivo(sexo: &str, meses: i64) -> Result<Decimal, PrevidenciarioError> {
    if !SEXOS.contains(&sexo) {
        return Err(PrevidenciarioError::new(format!("Sexo inválido: {sexo}.")));
    }
    if meses < 0 {
        return Err(PrevidenciarioError::new(format!(
            "Meses inválidos: {meses}."
        )));
    }
    let anos = meses / 12;
    let excedente = (anos - anos_base(sexo)).max(0);
    Ok(min(
        &Decimal::from_i64(100),
        &add(
            &Decimal::from_i64(60),
            &mul(&Decimal::from_i64(2), &Decimal::from_i64(excedente)),
        ),
    ))
}

// Referências auxiliares para futuras extensões (sem uso em produção atual).
#[allow(dead_code)]
fn _keep_helpers(a: &Decimal, b: &Decimal) -> Decimal {
    max(&min(a, b), &sub(a, b))
}
