//! Trilhas de regimes civis, taxa legal (Res. CMN 5.171/2024) e comparação
//! com a série publicada. Espelha `lib/calc/regimes.mjs`.

use crate::calendar::parts_from_iso;
use crate::decimal::{add, div, format_br, mul, parse_dec, round_to, sub, Decimal, RoundingMode};
use std::collections::BTreeMap;

/// Erro determinístico de regimes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RegimeError(pub String);

impl RegimeError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for RegimeError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Tipo de juros de um regime.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegimeJuros {
    /// Espécie (`fixed-annual`, `taxa-legal`, `poupanca` etc.).
    pub kind: String,
    /// Percentual anual fixo, quando houver.
    pub rate_percent: Option<String>,
}

/// Regime jurídico de atualização/juros.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Regime {
    /// Identificador.
    pub id: String,
    /// Data inicial.
    pub from: String,
    /// Data final (`None` = aberto).
    pub to: Option<String>,
    /// Critério de correção.
    pub correction: String,
    /// Juros.
    pub interest: RegimeJuros,
    /// Fundamento legal.
    pub legal_basis: String,
    /// Nota.
    pub note: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn regime(
    id: &str,
    from: &str,
    to: Option<&str>,
    correction: &str,
    kind: &str,
    rate: Option<&str>,
    legal_basis: &str,
    note: Option<&str>,
) -> Regime {
    Regime {
        id: id.to_string(),
        from: from.to_string(),
        to: to.map(|s| s.to_string()),
        correction: correction.to_string(),
        interest: RegimeJuros {
            kind: kind.to_string(),
            rate_percent: rate.map(|s| s.to_string()),
        },
        legal_basis: legal_basis.to_string(),
        note: note.map(|s| s.to_string()),
    }
}

/// Regimes cadastrados, na ordem do Senda.
pub fn regimes() -> Vec<Regime> {
    vec![
        regime(
            "CC_1916",
            "1900-01-01",
            Some("2003-01-11"),
            "Conforme título ou lei",
            "fixed-annual",
            Some("6"),
            "CC/1916, art. 1.062",
            None,
        ),
        regime(
            "CC_2002",
            "2003-01-12",
            Some("2024-08-29"),
            "Conforme título ou lei",
            "fixed-annual",
            Some("12"),
            "CC/2002, art. 406 (redação original)",
            None,
        ),
        regime(
            "LEI_14905",
            "2024-08-30",
            None,
            "IPCA quando não convencionado nem previsto em lei",
            "taxa-legal",
            None,
            "Lei 14.905/2024; Res. CMN 5.171/2024",
            None,
        ),
        regime(
            "FAZENDA_PRE_11960",
            "1900-01-01",
            Some("2009-06-29"),
            "Conforme Tema 905/STJ e período",
            "conforme-tema-905",
            None,
            "STJ, Tema 905",
            None,
        ),
        regime(
            "FAZENDA_11960",
            "2009-06-30",
            Some("2021-12-08"),
            "IPCA-E (a partir de 25/03/2015; anteriores conforme Tema 905)",
            "poupanca",
            None,
            "Lei 11.960/2009; STJ, Tema 905",
            None,
        ),
        regime(
            "FAZENDA_EC113",
            "2021-12-09",
            None,
            "SELIC acumulada mensalmente sobre o débito consolidado em 11/2021",
            "selic-unica",
            None,
            "EC 113/2021, art. 3º; Res. CNJ 303/2019",
            None,
        ),
        regime(
            "PRECATORIOS_CNJ_303",
            "2019-12-18",
            None,
            "Linha própria: INPC, UFIR, IPCA-E, TR e SELIC conforme o período",
            "linha-propria",
            None,
            "Res. CNJ 303/2019, 448/2022 e 482/2022",
            None,
        ),
        regime(
            "PRECATORIOS_FEDERAIS_EC136",
            "2025-09-01",
            None,
            "Conforme o título",
            "simples-2aa",
            None,
            "EC 136/2025, art. 3º",
            Some("Trilha específica de débitos federais; conferir leitura do tribunal."),
        ),
    ]
}

fn find_regime_by_id(id: &str) -> Option<Regime> {
    regimes().into_iter().find(|entry| entry.id == id)
}

/// Trilha por nome (`geral`, `fazendaPublica`, `precatorios`, `precatoriosFederais`).
pub fn timeline_for_track(track: &str) -> Result<Vec<Regime>, RegimeError> {
    let ids: &[&str] = match track {
        "geral" => &["CC_1916", "CC_2002", "LEI_14905"],
        "fazendaPublica" => &["FAZENDA_PRE_11960", "FAZENDA_11960", "FAZENDA_EC113"],
        "precatorios" => &["PRECATORIOS_CNJ_303"],
        "precatoriosFederais" => &["PRECATORIOS_FEDERAIS_EC136"],
        _ => {
            return Err(RegimeError::new(format!(
                "Trilha de regime desconhecida: {track}."
            )));
        }
    };
    Ok(ids.iter().filter_map(|id| find_regime_by_id(id)).collect())
}

/// Regime vigente em uma data para a trilha informada.
pub fn regime_for_date(track: &str, date: &str) -> Result<Regime, RegimeError> {
    parts_from_iso(date, "data")
        .map_err(|_| RegimeError::new(format!("data inválida: {date}.")))?;
    let timeline = timeline_for_track(track)?;
    let matches: Vec<Regime> = timeline
        .into_iter()
        .filter(|entry| {
            entry.from.as_str() <= date && entry.to.as_deref().is_none_or(|to| date <= to)
        })
        .collect();
    if matches.len() != 1 {
        return Err(RegimeError::new(format!(
            "Trilha {track}: {} regimes ativos em {date}; a trilha deve ser contínua e sem sobreposição.",
            matches.len()
        )));
    }
    matches
        .into_iter()
        .next()
        .ok_or_else(|| RegimeError::new("Regime não resolvido."))
}

/// Taxa legal mensal: `max(Selic/IPCA - 1, 0) * 100`, 6 casas half-even.
pub fn taxa_legal_from_factors(
    selic_factor: &str,
    ipca_factor: &str,
) -> Result<Decimal, RegimeError> {
    let selic = parse_dec(selic_factor)
        .map_err(|_| RegimeError::new("Fator Selic inválido.".to_string()))?;
    let ipca =
        parse_dec(ipca_factor).map_err(|_| RegimeError::new("Fator IPCA inválido.".to_string()))?;
    if !selic.is_positive() {
        return Err(RegimeError::new("Fator Selic precisa ser positivo."));
    }
    if !ipca.is_positive() {
        return Err(RegimeError::new("Fator IPCA precisa ser positivo."));
    }
    let ratio = div(&selic, &ipca).map_err(|error| RegimeError::new(error.to_string()))?;
    let um = parse_dec("1").unwrap_or_else(|_| Decimal::one());
    let delta = sub(&ratio, &um);
    if delta.is_negative() || delta.is_zero() {
        return Ok(Decimal::zero());
    }
    let percent = mul(&delta, &Decimal::from_i64(100));
    round_to(&percent, 6, RoundingMode::HalfEven)
        .map_err(|error| RegimeError::new(error.to_string()))
}

/// Calcula taxas legais por competência a partir dos pontos normalizados.
pub fn taxa_legal_from_series_mapa(
    selic_rows: &[crate::indices::NormalizedPoint],
    ipca_rows: &[crate::indices::NormalizedPoint],
) -> Result<BTreeMap<String, Decimal>, RegimeError> {
    if selic_rows.is_empty() {
        return Err(RegimeError::new("Série do fator Selic vazia."));
    }
    if ipca_rows.is_empty() {
        return Err(RegimeError::new("Série do fator IPCA vazia."));
    }
    let ipca_by_period: BTreeMap<String, Decimal> = ipca_rows
        .iter()
        .map(|row| (row.period.clone(), row.value.clone()))
        .collect();
    let mut ordered = selic_rows.to_vec();
    ordered.sort_by(|a, b| a.period.cmp(&b.period));
    let mut computed = BTreeMap::new();
    for row in ordered {
        let ipca = ipca_by_period
            .get(&row.period)
            .ok_or_else(|| RegimeError::new(format!("Sem fator IPCA para {}.", row.period)))?;
        let selic_str = row
            .value
            .to_fixed_string(18, RoundingMode::HalfUp)
            .map_err(|error| RegimeError::new(error.to_string()))?;
        let ipca_str = ipca
            .to_fixed_string(18, RoundingMode::HalfUp)
            .map_err(|error| RegimeError::new(error.to_string()))?;
        let taxa = taxa_legal_from_factors(&selic_str, &ipca_str)?;
        computed.insert(row.period.clone(), taxa);
    }
    Ok(computed)
}

/// Soma de taxas mensais em juros simples.
pub fn simple_rates_sum(rates: &[Decimal]) -> Result<Decimal, RegimeError> {
    if rates.is_empty() {
        return Err(RegimeError::new(
            "Soma de juros simples exige taxas mensais.",
        ));
    }
    let mut total = Decimal::zero();
    for rate in rates {
        total = add(&total, rate);
    }
    Ok(total)
}

/// Divergência entre taxa publicada e calculada.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DivergenciaTaxa {
    /// Competência.
    pub period: String,
    /// Publicada (BR, 6 casas).
    pub published: Option<String>,
    /// Calculada (BR, 6 casas).
    pub computed: Option<String>,
    /// Diferença (BR, 6 casas).
    pub difference: Option<String>,
}

/// Compara mapas de taxas com tolerância (padrão 0.000001).
pub fn compare_rate_maps(
    published_map: &BTreeMap<String, Decimal>,
    computed_map: &BTreeMap<String, Decimal>,
    tolerance: &str,
) -> Result<Vec<DivergenciaTaxa>, RegimeError> {
    let tolerance =
        parse_dec(tolerance).map_err(|_| RegimeError::new("Tolerância inválida.".to_string()))?;
    let mut periods = std::collections::BTreeSet::new();
    periods.extend(published_map.keys().cloned());
    periods.extend(computed_map.keys().cloned());
    let mut divergences = Vec::new();
    for period in periods {
        let computed = computed_map.get(&period);
        let published = published_map.get(&period);
        match (computed, published) {
            (None, Some(published)) => divergences.push(DivergenciaTaxa {
                period,
                published: Some(
                    format_br(published, 6, RoundingMode::HalfUp)
                        .map_err(|error| RegimeError::new(error.to_string()))?,
                ),
                computed: None,
                difference: None,
            }),
            (Some(computed), None) => divergences.push(DivergenciaTaxa {
                period,
                published: None,
                computed: Some(
                    format_br(computed, 6, RoundingMode::HalfUp)
                        .map_err(|error| RegimeError::new(error.to_string()))?,
                ),
                difference: None,
            }),
            (Some(computed), Some(published)) => {
                let difference = sub(published, computed);
                let absolute = difference.abs();
                if absolute.gt(&tolerance) {
                    divergences.push(DivergenciaTaxa {
                        period,
                        published: Some(
                            format_br(published, 6, RoundingMode::HalfUp)
                                .map_err(|error| RegimeError::new(error.to_string()))?,
                        ),
                        computed: Some(
                            format_br(computed, 6, RoundingMode::HalfUp)
                                .map_err(|error| RegimeError::new(error.to_string()))?,
                        ),
                        difference: Some(
                            format_br(&difference, 6, RoundingMode::HalfUp)
                                .map_err(|error| RegimeError::new(error.to_string()))?,
                        ),
                    });
                }
            }
            (None, None) => {}
        }
    }
    Ok(divergences)
}

/// Resumo público de um regime.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RegimeSummary {
    /// Identificador.
    pub id: String,
    /// Início.
    pub from: String,
    /// Fim.
    pub to: Option<String>,
    /// Correção.
    pub correction: String,
    /// Tipo de juros.
    pub interest: String,
    /// Fundamento.
    pub legal_basis: String,
    /// Nota.
    pub note: Option<String>,
}

/// Resume um regime.
pub fn regime_summary(entry: &Regime) -> RegimeSummary {
    RegimeSummary {
        id: entry.id.clone(),
        from: entry.from.clone(),
        to: entry.to.clone(),
        correction: entry.correction.clone(),
        interest: entry.interest.kind.clone(),
        legal_basis: entry.legal_basis.clone(),
        note: entry.note.clone(),
    }
}
