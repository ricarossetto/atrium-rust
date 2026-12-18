//! Catálogo de séries, janelas de competência e planos de coleta (incluindo a
//! emenda POUPANÇA 25+195 em 04/05/2012). Porta pura de `lib/calc/source.mjs`;
//! o cache e o transporte HTTP ficam na borda, sem rede neste crate.

use crate::calendar::{days_in_month, iso_from_parts, month_of, parts_from_iso};
use crate::decimal::{to_fixed_string, RoundingMode};
use crate::indices::{sgs_series_entry, NormalizedPoint, SeriesKind, SgsSeriesEntry};
use serde::{Deserialize, Serialize};

/// Erro determinístico de séries.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SerieError(pub String);

impl SerieError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

struct AliasSerie {
    alias: &'static str,
    catalog_code: u32,
    rotulo: &'static str,
}

const ALIASES: [AliasSerie; 12] = [
    AliasSerie {
        alias: "IPCA",
        catalog_code: 433,
        rotulo: "IPCA",
    },
    AliasSerie {
        alias: "INPC",
        catalog_code: 188,
        rotulo: "INPC",
    },
    AliasSerie {
        alias: "IGP-M",
        catalog_code: 189,
        rotulo: "IGP-M",
    },
    AliasSerie {
        alias: "IGP-DI",
        catalog_code: 190,
        rotulo: "IGP-DI",
    },
    AliasSerie {
        alias: "INCC-DI",
        catalog_code: 192,
        rotulo: "INCC-DI",
    },
    AliasSerie {
        alias: "IPCA-15",
        catalog_code: 7478,
        rotulo: "IPCA-15",
    },
    AliasSerie {
        alias: "IPCA-E",
        catalog_code: 10764,
        rotulo: "IPCA-E",
    },
    AliasSerie {
        alias: "IPC-FIPE",
        catalog_code: 193,
        rotulo: "IPC-FIPE",
    },
    AliasSerie {
        alias: "SELIC",
        catalog_code: 4390,
        rotulo: "SELIC mensal",
    },
    AliasSerie {
        alias: "TR",
        catalog_code: 7811,
        rotulo: "TR",
    },
    AliasSerie {
        alias: "POUPANCA",
        catalog_code: 195,
        rotulo: "Poupança",
    },
    AliasSerie {
        alias: "TAXA-LEGAL",
        catalog_code: 29543,
        rotulo: "Taxa legal",
    },
];

/// Série resolvida.
pub struct SerieResolvida {
    /// Chave oficial.
    pub key: String,
    /// Rótulo.
    pub rotulo: String,
    /// Catálogo.
    pub entry: &'static SgsSeriesEntry,
}

/// Resolve um alias de série (case-insensitive).
pub fn resolver_serie(key: &str) -> Result<SerieResolvida, SerieError> {
    let normalized = key.trim().to_uppercase();
    let found = ALIASES
        .iter()
        .find(|entry| entry.alias.to_uppercase() == normalized)
        .ok_or_else(|| SerieError::new(format!("Série não suportada: {key}.")))?;
    let entry = sgs_series_entry(found.catalog_code)
        .ok_or_else(|| SerieError::new(format!("Série {key} sem entrada no catálogo SGS.")))?;
    Ok(SerieResolvida {
        key: found.alias.to_string(),
        rotulo: found.rotulo.to_string(),
        entry,
    })
}

/// Linha serializada de série.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SerializedRow {
    /// Data ISO.
    pub date: String,
    /// Competência.
    pub period: String,
    /// Valor formatado.
    pub value: String,
}

/// Serializa pontos com 6 casas (ou 8 para fatores).
pub fn serialize_rows(
    rows: &[NormalizedPoint],
    kind: SeriesKind,
) -> Result<Vec<SerializedRow>, SerieError> {
    let decimals = if kind == SeriesKind::Factor { 8 } else { 6 };
    rows.iter()
        .map(|row| {
            let value = to_fixed_string(&row.value, decimals, RoundingMode::HalfUp)
                .map_err(|e| SerieError::new(e.to_string()))?;
            Ok(SerializedRow {
                date: row.date.clone(),
                period: row.period.clone(),
                value,
            })
        })
        .collect()
}

/// Última competência das linhas.
pub fn ultima_competencia(rows: &[NormalizedPoint]) -> Option<String> {
    rows.last().map(|row| row.period.clone())
}

/// Janela de competências normalizada.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Janela {
    /// Competência inicial.
    pub from_period: String,
    /// Competência final.
    pub to_period: String,
    /// Primeiro dia.
    pub from: String,
    /// Último dia.
    pub to: String,
}

/// Calcula a janela de competências entre duas datas.
pub fn calcular_janela(from_iso: &str, to_iso: &str) -> Result<Janela, SerieError> {
    let from_period = month_of(from_iso).map_err(|e| SerieError::new(e.to_string()))?;
    let to_period = month_of(to_iso).map_err(|e| SerieError::new(e.to_string()))?;
    let from_year: i32 = from_period[0..4].parse().unwrap_or(0);
    let from_month: u32 = from_period[5..7].parse().unwrap_or(1);
    let to_year: i32 = to_period[0..4].parse().unwrap_or(0);
    let to_month: u32 = to_period[5..7].parse().unwrap_or(1);
    let to_day = days_in_month(&to_period).map_err(|e| SerieError::new(e.to_string()))?;
    Ok(Janela {
        from_period,
        to_period,
        from: iso_from_parts(from_year, from_month, 1),
        to: iso_from_parts(to_year, to_month, to_day),
    })
}

/// Segmento de coleta de uma série SGS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentoColeta {
    /// Código SGS.
    pub code: u32,
    /// Data inicial.
    pub from: String,
    /// Data final.
    pub to: String,
}

/// Plano de coleta de uma série (com emenda automática da POUPANÇA em 2012).
pub fn plano_coleta(
    key: &str,
    from_iso: &str,
    to_iso: &str,
) -> Result<Vec<SegmentoColeta>, SerieError> {
    let resolved = resolver_serie(key)?;
    if resolved.entry.kind == SeriesKind::PercentDay {
        return Err(SerieError::new(format!(
            "Série diária {} exige agregação específica.",
            resolved.key
        )));
    }
    parts_from_iso(from_iso, "data inicial").map_err(|e| SerieError::new(e.to_string()))?;
    parts_from_iso(to_iso, "data final").map_err(|e| SerieError::new(e.to_string()))?;
    if resolved.key == "POUPANCA" && from_iso < "2012-05-01" {
        let mut segments = Vec::new();
        let old_to = if to_iso < "2012-04-30" {
            to_iso.to_string()
        } else {
            "2012-04-30".to_string()
        };
        segments.push(SegmentoColeta {
            code: 25,
            from: from_iso.to_string(),
            to: old_to,
        });
        if to_iso >= "2012-05-01" {
            segments.push(SegmentoColeta {
                code: 195,
                from: "2012-05-01".to_string(),
                to: to_iso.to_string(),
            });
        }
        return Ok(segments);
    }
    Ok(vec![SegmentoColeta {
        code: resolved.entry.code,
        from: from_iso.to_string(),
        to: to_iso.to_string(),
    }])
}

/// Mescla linhas de mais de um segmento, ordenando por data e removendo duplicatas.
pub fn mesclar_linhas(rows: &[NormalizedPoint]) -> Vec<NormalizedPoint> {
    let mut sorted = rows.to_vec();
    sorted.sort_by(|a, b| a.date.cmp(&b.date));
    let mut out: Vec<NormalizedPoint> = Vec::new();
    for row in sorted {
        if let Some(last) = out.last_mut() {
            if last.date == row.date {
                *last = row;
                continue;
            }
        }
        out.push(row);
    }
    out
}

/// Catálogo público de aliases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogoSerie {
    /// Chave.
    pub key: String,
    /// Rótulo.
    pub rotulo: String,
    /// Código.
    pub code: u32,
    /// Tipo.
    pub kind: String,
}

/// Lista os aliases do catálogo.
pub fn catalogo() -> Vec<CatalogoSerie> {
    ALIASES
        .iter()
        .filter_map(|alias| {
            sgs_series_entry(alias.catalog_code).map(|entry| CatalogoSerie {
                key: alias.alias.to_string(),
                rotulo: alias.rotulo.to_string(),
                code: entry.code,
                kind: entry.kind.to_string(),
            })
        })
        .collect()
}
