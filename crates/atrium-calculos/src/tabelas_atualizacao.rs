//! Tabelas oficiais de atualização: tetos de contribuição, salário mínimo,
//! INPC, IGP-DI e IPC-R, com perfis de correção e correção de salário.

use crate::calendar::{assert_period_value, month_after};
use crate::dados::{
    IGPDI_FONTE, IGPDI_MENSAL, INPC_FONTE, INPC_MENSAL, IPCR_FONTE, IPCR_MENSAL,
    SALARIO_MINIMO_FONTE, SALARIO_MINIMO_HISTORICO, TETOS_CONTRIBUICAO, TETOS_FONTE,
};
use crate::decimal::{add, div, min, mul, parse_dec, to_fixed_string, Decimal, RoundingMode};

/// Erro determinístico de atualização.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct AtualizacaoError(pub String);

impl AtualizacaoError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for AtualizacaoError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Faixa de série de um perfil de correção.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FaixaPerfil {
    /// Competência inicial inclusiva.
    pub inicio: String,
    /// Competência final inclusiva (`None` = aberta).
    pub fim: Option<String>,
    /// Série usada.
    pub serie: String,
}

/// Perfil de correção versionado.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PerfilCorrecao {
    /// Identificador.
    pub id: String,
    /// Nome.
    pub nome: String,
    /// Faixas.
    pub faixas: Vec<FaixaPerfil>,
}

/// Perfil TRF3/Prévius.
pub fn perfil_trf3_v1() -> PerfilCorrecao {
    PerfilCorrecao {
        id: "trf3-v1".to_string(),
        nome: "TRF3 / Prévius (IPC-R → INPC → IGP-DI → INPC)".to_string(),
        faixas: vec![
            FaixaPerfil {
                inicio: "1994-07".into(),
                fim: Some("1995-06".into()),
                serie: "IPC-R".into(),
            },
            FaixaPerfil {
                inicio: "1995-07".into(),
                fim: Some("1996-03".into()),
                serie: "INPC".into(),
            },
            FaixaPerfil {
                inicio: "1996-04".into(),
                fim: Some("2004-01".into()),
                serie: "IGP-DI".into(),
            },
            FaixaPerfil {
                inicio: "2004-02".into(),
                fim: None,
                serie: "INPC".into(),
            },
        ],
    }
}

/// Perfil INPC integral.
pub fn perfil_inpc() -> PerfilCorrecao {
    PerfilCorrecao {
        id: "inpc".to_string(),
        nome: "INPC integral (série 188 BCB/IBGE)".to_string(),
        faixas: vec![FaixaPerfil {
            inicio: "1994-07".into(),
            fim: None,
            serie: "INPC".into(),
        }],
    }
}

/// Perfil por identificador.
pub fn perfil_correcao(perfil_id: &str) -> Result<PerfilCorrecao, AtualizacaoError> {
    match perfil_id {
        "trf3-v1" => Ok(perfil_trf3_v1()),
        "inpc" => Ok(perfil_inpc()),
        _ => Err(AtualizacaoError::new(format!(
            "Perfil de correção desconhecido: {perfil_id}."
        ))),
    }
}

/// Teto vigente em uma competência (último teto publicado <= competência).
pub fn teto_vigente(competencia: &str) -> Result<(String, String, &'static str), AtualizacaoError> {
    assert_period_value(competencia, "competência").map_err(|_| {
        AtualizacaoError::new(format!("competência inválida: {competencia}. Use AAAA-MM."))
    })?;
    let mut vigente: Option<(&str, &str)> = None;
    for (comp, teto) in TETOS_CONTRIBUICAO {
        if *comp <= competencia {
            vigente = Some((comp, teto));
        } else {
            break;
        }
    }
    match vigente {
        Some((comp, teto)) => Ok((comp.to_string(), teto.to_string(), TETOS_FONTE)),
        None => Err(AtualizacaoError::new(format!(
            "Sem teto de contribuição cadastrado para {competencia}."
        ))),
    }
}

/// Salário mínimo vigente em uma competência.
pub fn salario_minimo_vigente(
    competencia: &str,
) -> Result<(String, String, &'static str), AtualizacaoError> {
    assert_period_value(competencia, "competência").map_err(|_| {
        AtualizacaoError::new(format!("competência inválida: {competencia}. Use AAAA-MM."))
    })?;
    let mut vigente: Option<(&str, &str)> = None;
    for (comp, valor) in SALARIO_MINIMO_HISTORICO {
        if *comp <= competencia {
            vigente = Some((comp, valor));
        } else {
            break;
        }
    }
    match vigente {
        Some((comp, valor)) => Ok((comp.to_string(), valor.to_string(), SALARIO_MINIMO_FONTE)),
        None => Err(AtualizacaoError::new(format!(
            "Sem salário mínimo cadastrado para {competencia}."
        ))),
    }
}

/// Série aplicável a uma competência em um perfil.
pub fn serie_do_perfil(perfil_id: &str, competencia: &str) -> Result<String, AtualizacaoError> {
    assert_period_value(competencia, "competência").map_err(|_| {
        AtualizacaoError::new(format!("competência inválida: {competencia}. Use AAAA-MM."))
    })?;
    let perfil = perfil_correcao(perfil_id)?;
    for faixa in &perfil.faixas {
        if competencia >= faixa.inicio.as_str()
            && faixa.fim.as_deref().is_none_or(|fim| competencia <= fim)
        {
            return Ok(faixa.serie.clone());
        }
    }
    Err(AtualizacaoError::new(format!(
        "Perfil {perfil_id} sem faixa de série configurada para {competencia}."
    )))
}

type MapaSerie = (
    &'static [(&'static str, &'static str)],
    &'static str,
    Option<&'static str>,
);

fn mapa_serie(serie: &str) -> Option<MapaSerie> {
    match serie {
        "INPC" => Some((INPC_MENSAL, INPC_FONTE, INPC_MENSAL.last().map(|x| x.0))),
        "IGP-DI" => Some((IGPDI_MENSAL, IGPDI_FONTE, IGPDI_MENSAL.last().map(|x| x.0))),
        "IPC-R" => Some((IPCR_MENSAL, IPCR_FONTE, IPCR_MENSAL.last().map(|x| x.0))),
        _ => None,
    }
}

fn taxa_serie(serie: &str, competencia: &str) -> Option<String> {
    let (items, _, _) = mapa_serie(serie)?;
    items
        .iter()
        .find(|(comp, _)| *comp == competencia)
        .map(|(_, taxa)| (*taxa).to_string())
}

fn ultima_serie(serie: &str) -> Option<String> {
    let (_, _, ultima) = mapa_serie(serie)?;
    ultima.map(|s| s.to_string())
}

fn fonte_serie(serie: &str) -> &'static str {
    mapa_serie(serie)
        .map(|(_, fonte, _)| fonte)
        .unwrap_or(INPC_FONTE)
}

/// Resultado do fator de atualização.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FatorAtualizacao {
    /// Fator decimal (18 casas).
    pub fator: Decimal,
    /// Índice com 6 casas.
    pub indice: String,
    /// Quantidade de meses aplicados.
    pub meses: i64,
    /// Perfil usado, quando houver.
    pub perfil: Option<String>,
    /// Séries usadas.
    pub series_usadas: Vec<String>,
    /// Substituições por INPC.
    pub substituicoes_inpc: Vec<String>,
    /// Limite parcial aplicado.
    pub limite_aplicado: Option<String>,
    /// Se houve limite parcial.
    pub parcial: bool,
    /// Fonte.
    pub fonte: String,
}

/// Opções de atualização (perfil, parcialidade, série injetada).
#[derive(Debug, Clone)]
pub struct OpcoesAtualizacao<'a> {
    /// Perfil (`trf3-v1` ou `inpc`).
    pub perfil: Option<&'a str>,
    /// Usar corte parcial pela última competência disponível.
    pub parcial: bool,
    /// Série injetada alternativa (usada apenas sem perfil).
    pub serie: Option<&'a [(&'a str, &'a str)]>,
    /// Fonte textual da série injetada.
    pub fonte: Option<&'a str>,
}

impl<'a> Default for OpcoesAtualizacao<'a> {
    /// Equivale ao JS `options.parcial !== false`: o corte parcial é ativo por
    /// padrão, inclusive quando o chamador só informa `perfil`.
    fn default() -> Self {
        Self {
            perfil: None,
            parcial: true,
            serie: None,
            fonte: None,
        }
    }
}

impl<'a> OpcoesAtualizacao<'a> {
    /// Opções padrão: perfil nenhum; parcial ativo como no Senda.
    pub fn com_perfil(perfil: &'a str) -> Self {
        Self {
            perfil: Some(perfil),
            ..Self::default()
        }
    }
}

/// Fator de atualização por perfil, fiel ao Senda (com corte parcial opcional).
pub fn fator_atualizacao_perfil(
    competencia: &str,
    referencia: &str,
    perfil_id: &str,
    parcial: bool,
) -> Result<FatorAtualizacao, AtualizacaoError> {
    assert_period_value(competencia, "competência").map_err(|_| {
        AtualizacaoError::new(format!("competência inválida: {competencia}. Use AAAA-MM."))
    })?;
    assert_period_value(referencia, "competência de referência").map_err(|_| {
        AtualizacaoError::new(format!(
            "competência de referência inválida: {referencia}. Use AAAA-MM."
        ))
    })?;
    if competencia > referencia {
        return Err(AtualizacaoError::new(format!(
            "Competência {competencia} é posterior à referência {referencia}."
        )));
    }
    let serie_ref = serie_do_perfil(perfil_id, referencia)?;
    let ultima = ultima_serie(&serie_ref).or_else(|| ultima_serie("INPC"));
    let mut limite = referencia.to_string();
    let mut limite_aplicado: Option<String> = None;
    if parcial {
        if let Some(ultima) = ultima {
            if referencia > ultima.as_str() {
                limite = ultima.clone();
                limite_aplicado = Some(ultima);
            }
        }
    }
    if competencia > limite.as_str() {
        let fonte = fonte_serie(&serie_ref);
        return Ok(FatorAtualizacao {
            fator: parse_dec("1").unwrap_or_else(|_| Decimal::one()),
            indice: "1.000000".to_string(),
            meses: 0,
            perfil: Some(perfil_id.to_string()),
            series_usadas: vec![serie_ref],
            substituicoes_inpc: Vec::new(),
            limite_aplicado: limite_aplicado.clone(),
            parcial: limite_aplicado.is_some(),
            // Igual ao JS: no ramo antecipado a fonte é apenas a da série.
            fonte: fonte.to_string(),
        });
    }
    let mut fator = parse_dec("1").unwrap_or_else(|_| Decimal::one());
    let mut meses = 0i64;
    let mut cursor = competencia.to_string();
    let mut series_usadas: Vec<String> = Vec::new();
    let mut substituicoes_inpc: Vec<String> = Vec::new();
    while cursor.as_str() <= limite.as_str() {
        let serie_perfil = serie_do_perfil(perfil_id, &cursor)?;
        let mut serie_usada = serie_perfil.clone();
        let mut taxa = taxa_serie(&serie_perfil, &cursor);
        if taxa.is_none() && serie_perfil != "INPC" {
            if let Some(inpc_taxa) = taxa_serie("INPC", &cursor) {
                taxa = Some(inpc_taxa);
                serie_usada = "INPC".to_string();
                substituicoes_inpc.push(format!("{cursor}: {serie_perfil}→INPC"));
            }
        }
        let taxa = taxa.ok_or_else(|| {
            AtualizacaoError::new(format!("Série {serie_perfil} sem valor para {cursor}."))
        })?;
        if !series_usadas.contains(&serie_usada) {
            series_usadas.push(serie_usada);
        }
        let taxa_dec =
            parse_dec(&taxa).map_err(|error| AtualizacaoError::new(error.to_string()))?;
        let cem = Decimal::from_i64(100);
        let passo =
            div(&taxa_dec, &cem).map_err(|error| AtualizacaoError::new(error.to_string()))?;
        let fator_mes = add(&parse_dec("1").unwrap_or_else(|_| Decimal::one()), &passo);
        fator = mul(&fator, &fator_mes);
        meses += 1;
        cursor = month_after(&cursor).map_err(|error| AtualizacaoError::new(error.to_string()))?;
    }
    let indice = to_fixed_string(&fator, 6, RoundingMode::HalfUp)
        .map_err(|error| AtualizacaoError::new(error.to_string()))?;
    let perfil = perfil_correcao(perfil_id)?;
    let fonte = format!("{} — {}", perfil.nome, INPC_FONTE);
    Ok(FatorAtualizacao {
        fator,
        indice,
        meses,
        perfil: Some(perfil_id.to_string()),
        series_usadas,
        substituicoes_inpc,
        limite_aplicado: limite_aplicado.clone(),
        parcial: limite_aplicado.is_some(),
        fonte,
    })
}

/// Fator de atualização com perfil, série injetada ou INPC embutido.
pub fn fator_atualizacao(
    competencia: &str,
    referencia: &str,
    opcoes: &OpcoesAtualizacao<'_>,
) -> Result<FatorAtualizacao, AtualizacaoError> {
    assert_period_value(competencia, "competência").map_err(|_| {
        AtualizacaoError::new(format!("competência inválida: {competencia}. Use AAAA-MM."))
    })?;
    assert_period_value(referencia, "competência de referência").map_err(|_| {
        AtualizacaoError::new(format!(
            "competência de referência inválida: {referencia}. Use AAAA-MM."
        ))
    })?;
    if competencia > referencia {
        return Err(AtualizacaoError::new(format!(
            "Competência {competencia} é posterior à referência {referencia}."
        )));
    }
    if let Some(perfil) = opcoes.perfil {
        return fator_atualizacao_perfil(competencia, referencia, perfil, opcoes.parcial);
    }
    let serie: Vec<(&str, &str)> = match opcoes.serie {
        Some(custom) => custom.to_vec(),
        None => INPC_MENSAL.to_vec(),
    };
    let mut fator = parse_dec("1").unwrap_or_else(|_| Decimal::one());
    let mut meses = 0i64;
    let mut cursor = competencia.to_string();
    while cursor.as_str() <= referencia {
        let taxa = serie
            .iter()
            .find(|(comp, _)| *comp == cursor)
            .map(|(_, taxa)| *taxa)
            .ok_or_else(|| {
                AtualizacaoError::new(format!("Série de atualização sem valor para {cursor}."))
            })?;
        let taxa_dec = parse_dec(taxa).map_err(|error| AtualizacaoError::new(error.to_string()))?;
        let passo = div(&taxa_dec, &Decimal::from_i64(100))
            .map_err(|error| AtualizacaoError::new(error.to_string()))?;
        let fator_mes = add(&parse_dec("1").unwrap_or_else(|_| Decimal::one()), &passo);
        fator = mul(&fator, &fator_mes);
        meses += 1;
        cursor = month_after(&cursor).map_err(|error| AtualizacaoError::new(error.to_string()))?;
    }
    let indice = to_fixed_string(&fator, 6, RoundingMode::HalfUp)
        .map_err(|error| AtualizacaoError::new(error.to_string()))?;
    let fonte = opcoes.fonte.unwrap_or(INPC_FONTE).to_string();
    Ok(FatorAtualizacao {
        fator,
        indice,
        meses,
        perfil: None,
        series_usadas: Vec::new(),
        substituicoes_inpc: Vec::new(),
        limite_aplicado: None,
        parcial: false,
        fonte,
    })
}

/// Resultado da correção de um salário de contribuição.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SalarioCorrigido {
    /// Competência.
    pub competencia: String,
    /// Salário nominal formatado em 2 casas.
    pub salario_nominal: String,
    /// Teto da época.
    pub teto: String,
    /// Valor considerado após o teto.
    pub considerado: String,
    /// Índice com 6 casas.
    pub indice: String,
    /// Salário corrigido em 2 casas.
    pub corrigido: String,
    /// Salário corrigido decimal (18 casas).
    pub corrigido_dec: Decimal,
    /// Fonte.
    pub fonte: String,
    /// Perfil quando aplicado.
    pub perfil: Option<String>,
    /// Limite parcial aplicado.
    pub limite_aplicado: Option<String>,
    /// Indicador de corte parcial.
    pub parcial: Option<bool>,
}

/// Corrige salário nominal pelo teto da época e fator de atualização.
pub fn corrigir_salario(
    competencia: &str,
    salario_nominal: &str,
    referencia: &str,
    opcoes: &OpcoesAtualizacao<'_>,
) -> Result<SalarioCorrigido, AtualizacaoError> {
    let salario = parse_dec(salario_nominal)
        .map_err(|_| AtualizacaoError::new("Salário de contribuição inválido.".to_string()))?;
    if salario.is_negative() {
        return Err(AtualizacaoError::new(
            "Salário de contribuição não pode ser negativo.",
        ));
    }
    let (_, teto, _) = teto_vigente(competencia)?;
    let teto_dec = parse_dec(&teto).map_err(|error| AtualizacaoError::new(error.to_string()))?;
    let considerado = min(&salario, &teto_dec);
    let atualizacao = fator_atualizacao(competencia, referencia, opcoes)?;
    let corrigido = mul(&considerado, &atualizacao.fator);
    let corrigido_str = to_fixed_string(&corrigido, 2, RoundingMode::HalfUp)
        .map_err(|error| AtualizacaoError::new(error.to_string()))?;
    Ok(SalarioCorrigido {
        competencia: competencia.to_string(),
        salario_nominal: to_fixed_string(&salario, 2, RoundingMode::HalfUp)
            .map_err(|error| AtualizacaoError::new(error.to_string()))?,
        teto,
        considerado: to_fixed_string(&considerado, 2, RoundingMode::HalfUp)
            .map_err(|error| AtualizacaoError::new(error.to_string()))?,
        indice: atualizacao.indice.clone(),
        corrigido: corrigido_str,
        corrigido_dec: corrigido,
        fonte: atualizacao.fonte.clone(),
        perfil: atualizacao.perfil.clone(),
        limite_aplicado: atualizacao.limite_aplicado.clone(),
        parcial: atualizacao.perfil.as_ref().map(|_| atualizacao.parcial),
    })
}

/// Fontes das tabelas de atualização.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FontesAtualizacao {
    /// Tetos.
    pub tetos: String,
    /// INPC.
    pub inpc: String,
    /// IGP-DI.
    pub igpdi: String,
    /// IPC-R.
    pub ipcr: String,
    /// Salário mínimo.
    pub salario_minimo: String,
}

/// Fontes oficiais registradas.
pub fn fontes_atualizacao() -> FontesAtualizacao {
    FontesAtualizacao {
        tetos: TETOS_FONTE.to_string(),
        inpc: INPC_FONTE.to_string(),
        igpdi: IGPDI_FONTE.to_string(),
        ipcr: IPCR_FONTE.to_string(),
        salario_minimo: SALARIO_MINIMO_FONTE.to_string(),
    }
}

/// Última competência de uma série embutida (para conferência de defasagem).
pub fn ultima_competencia_serie(serie: &str) -> Option<String> {
    ultima_serie(serie)
}

/// Mantém a importação de `min` usada em outros módulos.
pub fn manter_min(a: &Decimal, b: &Decimal) -> Decimal {
    min(a, b)
}
