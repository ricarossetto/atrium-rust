//! Catálogo de séries oficiais (BCB/SGS), normalização de pontos, fatores
//! acumulados e pró-rata mensal. Espelha `lib/calc/indices.mjs`.
//!
//! A consulta HTTP ao SGS do Senda não é reproduzida aqui: o crate de cálculos
//! é puro e determinístico, sem rede. O catálogo e o cálculo de janelas ficam
//! expostos para transporte injetado na borda.

use crate::calendar::{assert_period_value, month_after};
use crate::decimal::{
    factor_from_percent, mul, parse_dec, to_fixed_string, Decimal, DecimalError, RoundingMode,
};
use std::collections::BTreeMap;
use std::fmt;

/// Erro determinístico de índices.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct IndicesError(pub String);

impl IndicesError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for IndicesError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Base pública do SGS.
pub const SGS_BASE_URL: &str = "https://api.bcb.gov.br/dados/serie";

/// Tipo de série.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SeriesKind {
    /// Variação percentual mensal.
    PercentMonth,
    /// Variação percentual diária (não entra em cadeia mensal).
    PercentDay,
    /// Fator multiplicativo mensal.
    Factor,
}

impl fmt::Display for SeriesKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PercentMonth => f.write_str("percent-month"),
            Self::PercentDay => f.write_str("percent-day"),
            Self::Factor => f.write_str("factor"),
        }
    }
}

/// Entrada do catálogo SGS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SgsSeriesEntry {
    /// Código SGS.
    pub code: u32,
    /// Nome oficial.
    pub name: &'static str,
    /// Tipo de série.
    pub kind: SeriesKind,
    /// Forma de verificação.
    pub verified_via: &'static str,
    /// Nota complementar.
    pub note: Option<&'static str>,
}

/// Catálogo de séries SGS usado pelo Senda.
pub const SGS_SERIES: &[SgsSeriesEntry] = &[
    SgsSeriesEntry { code: 433, name: "IPCA — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: Some("IPCA/IBGE replicado no SGS.") },
    SgsSeriesEntry { code: 13522, name: "IPCA — variação acumulada em 12 meses", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 188, name: "INPC — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 189, name: "IGP-M — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: Some("A Calculadora do Cidadão usa a série 28655 para correção; conferir contra a fonte antes de uso processual.") },
    SgsSeriesEntry { code: 190, name: "IGP-DI — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 192, name: "INCC-DI — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 193, name: "IPC-FIPE — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 7478, name: "IPCA-15 — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 10764, name: "IPCA-E — variação mensal", kind: SeriesKind::PercentMonth, verified_via: "documentacao-publica", note: None },
    SgsSeriesEntry { code: 226, name: "TR — divulgação diária da taxa mensal", kind: SeriesKind::PercentDay, verified_via: "finep-bcb", note: Some("Série diária: use TR_FIRST_DAY (7811) para a TR mensal em cadeias de correção.") },
    SgsSeriesEntry { code: 7811, name: "TR — taxa do dia 1º (série mensal)", kind: SeriesKind::PercentMonth, verified_via: "finep-bcb", note: None },
    SgsSeriesEntry { code: 11, name: "Selic — taxa diária", kind: SeriesKind::PercentDay, verified_via: "ckan-11-taxa-de-juros---selic", note: None },
    SgsSeriesEntry { code: 4390, name: "Selic acumulada no mês", kind: SeriesKind::PercentMonth, verified_via: "ckan-4390-taxa-de-juros---selic-acumulada-no-mes", note: None },
    SgsSeriesEntry { code: 4189, name: "Selic acumulada no mês anualizada base 252", kind: SeriesKind::PercentMonth, verified_via: "ckan-4189-taxa-de-juros---selic-acumulada-no-mes-anualizada-base-252", note: None },
    SgsSeriesEntry { code: 1178, name: "Selic anualizada base 252", kind: SeriesKind::PercentMonth, verified_via: "ckan-1178-taxa-de-juros---selic-anualizada-base-252", note: None },
    SgsSeriesEntry { code: 25, name: "Poupança até 03/05/2012 — rentabilidade no período", kind: SeriesKind::PercentMonth, verified_via: "ckan-25-depositos-de-poupanca-ate-03052012---rentabilidade-no-periodo", note: None },
    SgsSeriesEntry { code: 195, name: "Poupança a partir de 04/05/2012 — rentabilidade no período", kind: SeriesKind::PercentMonth, verified_via: "ckan-195-depositos-de-poupanca-a-partir-de-04052012---rentabilidade-no-periodo", note: None },
    SgsSeriesEntry { code: 29541, name: "Fator da Taxa Selic mensal para a Taxa Legal", kind: SeriesKind::Factor, verified_via: "resolucao-cmn-5171-trf4", note: Some("8 casas decimais por norma.") },
    SgsSeriesEntry { code: 29542, name: "Fator IPCA (IPCA-15) para a Taxa Legal", kind: SeriesKind::Factor, verified_via: "resolucao-cmn-5171-trf4", note: Some("4 casas decimais por norma.") },
    SgsSeriesEntry { code: 29543, name: "Taxa Legal mensal", kind: SeriesKind::PercentMonth, verified_via: "resolucao-cmn-5171-trf4", note: Some("6 casas decimais, NBR 5891.") },
];

/// Busca entrada do catálogo por código.
pub fn sgs_series_entry(code: u32) -> Option<&'static SgsSeriesEntry> {
    SGS_SERIES.iter().find(|entry| entry.code == code)
}

/// Ponto normalizado de uma série.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPoint {
    /// Data ISO.
    pub date: String,
    /// Competência AAAA-MM.
    pub period: String,
    /// Valor decimal (variação percentual ou fator).
    pub value: Decimal,
}

impl NormalizedPoint {
    /// Valor formatado em string.
    pub fn value_string(&self, decimals: u32) -> Result<String, DecimalError> {
        to_fixed_string(&self.value, decimals, RoundingMode::HalfUp)
    }
}

/// Competência de uma data ISO (valida calendário real).
pub fn period_from_date(date: &str) -> Result<String, IndicesError> {
    crate::calendar::month_of(date)
        .map_err(|_| IndicesError::new(format!("data inválida: {date}.")))
}

/// Valida competência.
pub fn assert_period(value: &str, label: &str) -> Result<(), IndicesError> {
    assert_period_value(value, label)
        .map_err(|_| IndicesError::new(format!("{label} inválido: {value}. Use AAAA-MM.")))
}

/// Próxima competência.
pub fn month_after_period(period: &str) -> Result<String, IndicesError> {
    assert_period(period, "período")?;
    month_after(period).map_err(|_| IndicesError::new(format!("período inválido: {period}.")))
}

fn parse_sgs_date(value: &str, label: &str) -> Result<String, IndicesError> {
    let bytes = value.as_bytes();
    if value.len() != 10 || bytes[2] != b'/' || bytes[5] != b'/' {
        return Err(IndicesError::new(format!(
            "{label} inválida na série SGS: {value}."
        )));
    }
    if !bytes[0..2].iter().all(|b| b.is_ascii_digit())
        || !bytes[3..5].iter().all(|b| b.is_ascii_digit())
        || !bytes[6..10].iter().all(|b| b.is_ascii_digit())
    {
        return Err(IndicesError::new(format!(
            "{label} inválida na série SGS: {value}."
        )));
    }
    let iso = format!("{}-{}-{}", &value[6..10], &value[3..5], &value[0..2]);
    crate::calendar::parts_from_iso(&iso, label)
        .map_err(|_| IndicesError::new(format!("{label} inválida na série SGS: {value}.")))?;
    Ok(iso)
}

/// Normaliza linhas cruas `(data dd/mm/aaaa, valor)` do SGS.
pub fn normalize_sgs_rows(
    raw: &[(String, String)],
    label: &str,
) -> Result<Vec<NormalizedPoint>, IndicesError> {
    let mut normalized = Vec::new();
    for (date_raw, value_raw) in raw {
        let iso = parse_sgs_date(date_raw, "Data")?;
        let value = parse_dec(value_raw).map_err(|_| {
            IndicesError::new(format!(
                "{label}: valor inválido em {date_raw}: {value_raw}."
            ))
        })?;
        let period = iso[0..7].to_string();
        normalized.push(NormalizedPoint {
            date: iso,
            period,
            value,
        });
    }
    normalized.sort_by(|a, b| a.date.cmp(&b.date));
    let mut deduped: Vec<NormalizedPoint> = Vec::new();
    for row in normalized {
        if let Some(previous) = deduped.last_mut() {
            if previous.date == row.date {
                *previous = row;
                continue;
            }
        }
        deduped.push(row);
    }
    Ok(deduped)
}

fn factor_of(
    row: &NormalizedPoint,
    kind: SeriesKind,
    label: &str,
) -> Result<Decimal, IndicesError> {
    match kind {
        SeriesKind::PercentMonth => factor_from_percent(&row.value).map_err(|_| {
            IndicesError::new(format!(
                "{label}: ponto não normalizado; use normalize_sgs_rows antes de calcular fatores."
            ))
        }),
        SeriesKind::Factor => Ok(row.value.clone()),
        SeriesKind::PercentDay => Err(IndicesError::new(format!(
            "{label}: série do tipo {kind} exige agregação específica e não é suportada nesta fase."
        ))),
    }
}

/// Fatores acumulados por competência.
pub fn accumulated_factors(
    rows: &[NormalizedPoint],
    kind: SeriesKind,
    label: &str,
) -> Result<BTreeMap<String, Decimal>, IndicesError> {
    if rows.is_empty() {
        return Err(IndicesError::new(format!("{label}: série vazia.")));
    }
    let mut factors = BTreeMap::new();
    let mut running: Option<Decimal> = None;
    for row in rows {
        let factor = factor_of(row, kind, label)?;
        let next = match running {
            Some(previous) => mul(&previous, &factor),
            None => factor,
        };
        factors.insert(row.period.clone(), next.clone());
        running = Some(next);
    }
    Ok(factors)
}

/// Fator entre duas competências (inclusivo conforme `require_from_period`).
pub fn factor_between(
    rows: &[NormalizedPoint],
    from_period: &str,
    to_period: &str,
    kind: SeriesKind,
    label: &str,
    require_from_period: bool,
) -> Result<Decimal, IndicesError> {
    assert_period(from_period, "período inicial")?;
    assert_period(to_period, "período final")?;
    if from_period > to_period {
        return Err(IndicesError::new(format!(
            "{label}: período inicial {from_period} é posterior ao final {to_period}."
        )));
    }
    if !require_from_period {
        if rows.is_empty() {
            return Err(IndicesError::new(format!("{label}: série vazia.")));
        }
        let mut period_factors: BTreeMap<String, Decimal> = BTreeMap::new();
        for row in rows {
            let factor = factor_of(row, kind, label)?;
            let next = match period_factors.get(&row.period) {
                Some(previous) => mul(previous, &factor),
                None => factor,
            };
            period_factors.insert(row.period.clone(), next);
        }
        if from_period == to_period {
            return Ok(parse_dec("1").unwrap_or_else(|_| Decimal::one()));
        }
        let mut result = parse_dec("1").unwrap_or_else(|_| Decimal::one());
        let mut cursor = month_after_period(from_period)?;
        while cursor.as_str() <= to_period {
            let factor = period_factors
                .get(&cursor)
                .ok_or_else(|| IndicesError::new(format!("{label}: sem valor para {cursor}.")))?;
            result = mul(&result, factor);
            cursor = month_after_period(&cursor)?;
        }
        return Ok(result);
    }
    let factors = accumulated_factors(rows, kind, label)?;
    if !factors.contains_key(from_period) {
        return Err(IndicesError::new(format!(
            "{label}: sem valor para {from_period}."
        )));
    }
    if from_period == to_period {
        return Ok(parse_dec("1").unwrap_or_else(|_| Decimal::one()));
    }
    let mut cursor = month_after_period(from_period)?;
    while cursor.as_str() <= to_period {
        if !factors.contains_key(&cursor) {
            return Err(IndicesError::new(format!(
                "{label}: sem valor para {cursor}."
            )));
        }
        cursor = month_after_period(&cursor)?;
    }
    let to_factor = factors
        .get(to_period)
        .ok_or_else(|| IndicesError::new(format!("{label}: sem valor para {to_period}.")))?;
    let from_factor = factors
        .get(from_period)
        .ok_or_else(|| IndicesError::new(format!("{label}: sem valor para {from_period}.")))?;
    to_factor
        .div(from_factor)
        .map_err(|error| IndicesError::new(error.to_string()))
}

/// Taxa mensal pró-rata por dias corridos.
pub fn prorata_monthly_rate(
    rate_percent: &str,
    days: i64,
    days_in_month: i64,
) -> Result<Decimal, IndicesError> {
    if days < 0 {
        return Err(IndicesError::new(format!("Dias inválidos: {days}.")));
    }
    if days_in_month <= 0 {
        return Err(IndicesError::new(format!(
            "Dias do mês inválidos: {days_in_month}."
        )));
    }
    if days > days_in_month {
        return Err(IndicesError::new(format!(
            "Dias {days} excedem o mês de {days_in_month} dias."
        )));
    }
    let rate = parse_dec(rate_percent).map_err(|error| IndicesError::new(error.to_string()))?;
    let numer = mul(&rate, &Decimal::from_i64(days));
    numer
        .div(&Decimal::from_i64(days_in_month))
        .map_err(|error| IndicesError::new(error.to_string()))
}

/// Linhas de janelas de 10 anos (limite do SGS), útil para transporte injetado.
pub fn sgs_windows(from: &str, to: &str) -> Result<Vec<(String, String)>, IndicesError> {
    crate::calendar::parts_from_iso(from, "data inicial").map_err(|_| {
        IndicesError::new(format!("data inicial inválida: {from}. Use AAAA-MM-DD."))
    })?;
    crate::calendar::parts_from_iso(to, "data final")
        .map_err(|_| IndicesError::new(format!("data final inválida: {to}. Use AAAA-MM-DD.")))?;
    if from > to {
        return Err(IndicesError::new(format!(
            "Período inválido: {from} é posterior a {to}."
        )));
    }
    let mut windows = Vec::new();
    let mut cursor = from.to_string();
    while cursor.as_str() <= to {
        let from_year = cursor[0..4].parse::<i32>().unwrap_or(0);
        let ten_years = format!("{:04}-{}", from_year + 10, &cursor[5..]);
        let limit = crate::calendar::add_days(&ten_years, -1)
            .map_err(|error| IndicesError::new(error.to_string()))?;
        let end = if limit.as_str() < to {
            limit
        } else {
            to.to_string()
        };
        windows.push((cursor.clone(), end.clone()));
        cursor = crate::calendar::add_days(&end, 1)
            .map_err(|error| IndicesError::new(error.to_string()))?;
    }
    Ok(windows)
}

/// Descrição pública de uma série.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SeriesDescription {
    /// Código.
    pub code: u32,
    /// Nome.
    pub name: String,
    /// Tipo.
    pub kind: String,
    /// Verificação.
    pub verified_via: String,
    /// Nota.
    pub note: Option<String>,
}

/// Descreve uma entrada do catálogo.
pub fn describe_series(entry: &SgsSeriesEntry) -> SeriesDescription {
    SeriesDescription {
        code: entry.code,
        name: entry.name.to_string(),
        kind: entry.kind.to_string(),
        verified_via: entry.verified_via.to_string(),
        note: entry.note.map(|note| note.to_string()),
    }
}

/// Resumo serializável de fatores acumulados.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FactorSummaryItem {
    /// Competência.
    pub period: String,
    /// Fator com 12 casas.
    pub factor: String,
}

/// Resumo dos fatores acumulados.
pub fn factor_summary(
    rows: &[NormalizedPoint],
    kind: SeriesKind,
    label: &str,
) -> Result<Vec<FactorSummaryItem>, IndicesError> {
    let factors = accumulated_factors(rows, kind, label)?;
    let mut summary = Vec::new();
    for (period, factor) in factors {
        summary.push(FactorSummaryItem {
            period,
            factor: to_fixed_string(&factor, 12, RoundingMode::HalfUp)
                .map_err(|error| IndicesError::new(error.to_string()))?,
        });
    }
    Ok(summary)
}
