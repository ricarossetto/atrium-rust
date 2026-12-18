//! Snapshot semanal do funil de publicações.
//!
//! Portado de `lib/publications/publication-funnel-weekly.mjs` do Senda.
//! Cada execução registra (ou atualiza) a semana ISO corrente com quatro
//! leituras independentes do acervo oficial:
//! - `received`: publicações com data de publicação/divulgação na semana
//!   (coorte pela data da fonte, estável entre execuções);
//! - `treated` / `discarded`: publicações cujo tratamento/descarte ocorreu na
//!   semana, pelo fuso America/Sao_Paulo;
//! - `pending`: estoque atual de `untreated` + `in_review` no instante do
//!   snapshot.
//!
//! As semanas passadas ficam congeladas na última gravação; a semana corrente
//! é atualizada a cada execução. Registros fundidos (`mergedInto`) não contam.
//! Este módulo é puro: não lê disco, rede nem relógio do sistema.

use crate::calendar::{date_to_serial, is_valid_date_only, parse_iso_timestamp_ms, serial_to_date};
use crate::entities::{Publicacao, TreatmentStatus};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Teto de semanas mantidas no histórico.
pub const PUBLICATION_FUNNEL_HISTORY_LIMIT: usize = 12;

const SAO_PAULO_OFFSET_HOURS: i64 = 3;
const MS_PER_DAY: i64 = 86_400_000;
fn value_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn is_date_only_format(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

fn is_iso_week_format(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 8 || !bytes[0..4].iter().all(u8::is_ascii_digit) {
        return false;
    }
    if bytes[4] != b'-' || bytes[5] != b'W' {
        return false;
    }
    if !bytes[6].is_ascii_digit() || !bytes[7].is_ascii_digit() {
        return false;
    }
    let week = u32::from(bytes[6] - b'0') * 10 + u32::from(bytes[7] - b'0');
    (1..=53).contains(&week)
}

fn to_iso_utc(ms: i64) -> String {
    let days = ms.div_euclid(MS_PER_DAY);
    let rem = ms.rem_euclid(MS_PER_DAY);
    let date = serial_to_date(days);
    let hours = rem / 3_600_000;
    let minutes = (rem % 3_600_000) / 60_000;
    let seconds = (rem % 60_000) / 1_000;
    let millis = rem % 1_000;
    format!("{date}T{hours:02}:{minutes:02}:{seconds:02}.{millis:03}Z")
}

/// Converte um instante ISO 8601 para a data civil em America/Sao_Paulo
/// (`AAAA-MM-DD`), ou string vazia quando inválido.
///
/// Limitação assumida: usa o offset fixo `UTC-03:00` (regime brasileiro sem
/// horário de verão desde 2019). Datas históricas com DST podem divergir do
/// `Intl.DateTimeFormat('America/Sao_Paulo')` do Senda; entradas fora do
/// formato ISO suportado retornam vazio em vez de lançar erro.
pub fn sao_paulo_date_only(instant: &str) -> String {
    let Some(parsed) = parse_iso_timestamp_ms(instant) else {
        return String::new();
    };
    let local_ms = parsed - SAO_PAULO_OFFSET_HOURS * 3_600_000;
    serial_to_date(local_ms.div_euclid(MS_PER_DAY))
}

/// Semana ISO de uma data civil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsoWeek {
    /// Rótulo `AAAA-Www`.
    pub week: String,
    /// Ano ISO.
    pub iso_year: i64,
    /// Número da semana ISO (1..53).
    pub week_number: i64,
}

/// Limites segunda-domingo da semana ISO de uma data civil.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsoWeekRange {
    /// Segunda-feira (`AAAA-MM-DD`).
    pub week_start: String,
    /// Domingo (`AAAA-MM-DD`).
    pub week_end: String,
}

fn iso_weekday(serial: i64) -> i64 {
    let sunday_based = (serial + 4).rem_euclid(7);
    if sunday_based == 0 {
        7
    } else {
        sunday_based
    }
}

/// Semana ISO (`AAAA-Www`) da data civil, ou `None` para data inválida.
pub fn iso_week_of(date_only: &str) -> Option<IsoWeek> {
    if !is_valid_date_only(date_only) {
        return None;
    }
    let serial = date_to_serial(date_only)?;
    let day = iso_weekday(serial);
    let thursday_serial = serial + 4 - day;
    let thursday = serial_to_date(thursday_serial);
    let iso_year: i64 = thursday.get(0..4)?.parse().ok()?;
    let year_start = date_to_serial(&format!("{iso_year:04}-01-01"))?;
    let diff = thursday_serial - year_start;
    let week_number = (diff + 7) / 7;
    Some(IsoWeek {
        week: format!("{iso_year:04}-W{week_number:02}"),
        iso_year,
        week_number,
    })
}

/// Intervalo segunda-domingo da semana ISO da data civil.
pub fn iso_week_range(date_only: &str) -> Option<IsoWeekRange> {
    if !is_valid_date_only(date_only) {
        return None;
    }
    let serial = date_to_serial(date_only)?;
    let day = iso_weekday(serial);
    let monday = serial - (day - 1);
    Some(IsoWeekRange {
        week_start: serial_to_date(monday),
        week_end: serial_to_date(monday + 6),
    })
}

/// Snapshot semanal do funil.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationFunnelSnapshot {
    /// Semana ISO (`AAAA-Www`).
    pub week: String,
    /// Segunda-feira da semana.
    pub week_start: String,
    /// Domingo da semana.
    pub week_end: String,
    /// Publicações recebidas na semana (coorte pela data da fonte).
    pub received: u64,
    /// Publicações tratadas na semana.
    pub treated: u64,
    /// Publicações descartadas na semana.
    pub discarded: u64,
    /// Estoque pendente no instante do snapshot.
    pub pending: u64,
    /// Instante ISO do snapshot.
    pub at: Option<String>,
}

/// Snapshot semanal do funil calculado sobre o acervo oficial.
///
/// Para `now` inválido o campo `at` preserva o texto informado (o Senda
/// lançaria `RangeError` em `new Date(now).toISOString()`); o crate evita
/// pânico e mantém o determinismo.
pub fn compute_publication_funnel_snapshot(
    intimations: &[Publicacao],
    now: &str,
) -> PublicationFunnelSnapshot {
    let today = sao_paulo_date_only(now);
    let iso_week = iso_week_of(&today);
    let range = iso_week_range(&today);
    let at = parse_iso_timestamp_ms(now)
        .map(to_iso_utc)
        .unwrap_or_else(|| now.trim().to_string());
    let mut snapshot = PublicationFunnelSnapshot {
        week: iso_week.map(|w| w.week).unwrap_or_default(),
        week_start: range
            .as_ref()
            .map(|r| r.week_start.clone())
            .unwrap_or_default(),
        week_end: range
            .as_ref()
            .map(|r| r.week_end.clone())
            .unwrap_or_default(),
        received: 0,
        treated: 0,
        discarded: 0,
        pending: 0,
        at: Some(at),
    };
    if snapshot.week.is_empty() || snapshot.week_start.is_empty() {
        return snapshot;
    }
    for item in intimations {
        if item.is_alias() {
            continue;
        }
        let status = item.treatment_status;
        if status.is_pending() {
            snapshot.pending += 1;
        }
        let published_source = if !item.published_at.is_empty() {
            item.published_at.as_str()
        } else {
            item.disponibilizado_em.as_deref().unwrap_or("")
        };
        let published_date: String = published_source.chars().take(10).collect();
        if is_date_only_format(&published_date)
            && published_date.as_str() >= snapshot.week_start.as_str()
            && published_date.as_str() <= snapshot.week_end.as_str()
        {
            snapshot.received += 1;
        }
        if status == TreatmentStatus::Treated {
            if let Some(treated_at) = item.treated_at.as_deref() {
                if count_week(treated_at, &snapshot.week_start, &snapshot.week_end) {
                    snapshot.treated += 1;
                }
            }
        }
        if status == TreatmentStatus::Discarded {
            if let Some(discarded_at) = item.discarded_at.as_deref() {
                if count_week(discarded_at, &snapshot.week_start, &snapshot.week_end) {
                    snapshot.discarded += 1;
                }
            }
        }
    }
    snapshot
}

fn count_week(value: &str, week_start: &str, week_end: &str) -> bool {
    let date_only = sao_paulo_date_only(value);
    !date_only.is_empty() && date_only.as_str() >= week_start && date_only.as_str() <= week_end
}

fn js_number(value: Option<&Value>) -> f64 {
    let parsed = match value {
        None | Some(Value::Null) => 0.0,
        Some(Value::Bool(true)) => 1.0,
        Some(Value::Bool(false)) => 0.0,
        Some(Value::Number(number)) => number.as_f64().unwrap_or(0.0),
        Some(Value::String(text)) => text.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    if parsed.is_finite() {
        parsed
    } else {
        0.0
    }
}

fn normalize_count(value: Option<&Value>) -> u64 {
    let number = js_number(value);
    if number <= 0.0 || number.is_nan() {
        0
    } else {
        number.floor() as u64
    }
}

/// Normaliza um snapshot vindo de arquivo/JSON (`None` se a semana for
/// inválida).
pub fn normalize_publication_funnel_snapshot(
    raw: Option<&Value>,
) -> Option<PublicationFunnelSnapshot> {
    let raw = raw.filter(|value| value.is_object())?;
    let week = value_str(raw, "week").trim();
    if !is_iso_week_format(week) {
        return None;
    }
    let week_start_raw = value_str(raw, "weekStart");
    let week_end_raw = value_str(raw, "weekEnd");
    let week_start = if is_date_only_format(week_start_raw) {
        week_start_raw.to_string()
    } else {
        String::new()
    };
    let week_end = if is_date_only_format(week_end_raw) {
        week_end_raw.to_string()
    } else {
        String::new()
    };
    let at_raw = value_str(raw, "at");
    let at: String = at_raw.chars().take(40).collect();
    Some(PublicationFunnelSnapshot {
        week: week.to_string(),
        week_start,
        week_end,
        received: normalize_count(raw.get("received")),
        treated: normalize_count(raw.get("treated")),
        discarded: normalize_count(raw.get("discarded")),
        pending: normalize_count(raw.get("pending")),
        at: if at.is_empty() { None } else { Some(at) },
    })
}

/// Histórico durável de snapshots semanais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationFunnelHistory {
    /// Versão do formato.
    pub version: u64,
    /// Instante da última atualização.
    pub updated_at: Option<String>,
    /// Semanas em ordem cronológica (até 12).
    pub weeks: Vec<PublicationFunnelSnapshot>,
}

impl Default for PublicationFunnelHistory {
    fn default() -> Self {
        PublicationFunnelHistory {
            version: 1,
            updated_at: None,
            weeks: Vec::new(),
        }
    }
}

/// Normaliza o histórico: descarta semanas inválidas/duplicadas, ordena e
/// limita às mais recentes.
pub fn normalize_publication_funnel_history(raw: Option<&Value>) -> PublicationFunnelHistory {
    let updated_raw = raw.map(|value| value_str(value, "updatedAt")).unwrap_or("");
    let updated: String = updated_raw.chars().take(40).collect();
    let mut weeks: Vec<PublicationFunnelSnapshot> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(entries) = raw
        .and_then(|value| value.get("weeks"))
        .and_then(Value::as_array)
    {
        for entry in entries {
            let Some(snapshot) = normalize_publication_funnel_snapshot(Some(entry)) else {
                continue;
            };
            if !seen.insert(snapshot.week.clone()) {
                continue;
            }
            weeks.push(snapshot);
        }
    }
    weeks.sort_by(|a, b| a.week.cmp(&b.week));
    let excess = weeks.len().saturating_sub(PUBLICATION_FUNNEL_HISTORY_LIMIT);
    if excess > 0 {
        weeks.drain(0..excess);
    }
    PublicationFunnelHistory {
        version: 1,
        updated_at: if updated.is_empty() {
            None
        } else {
            Some(updated)
        },
        weeks,
    }
}

/// Insere/atualiza o snapshot no histórico (mesma semana é substituída, nunca
/// duplicada) e mantém o teto das semanas mais recentes.
pub fn upsert_publication_funnel_snapshot(
    history: Option<&Value>,
    snapshot: &PublicationFunnelSnapshot,
) -> PublicationFunnelHistory {
    let mut base = normalize_publication_funnel_history(history);
    let value = match serde_json::to_value(snapshot) {
        Ok(value) => value,
        Err(_) => return base,
    };
    let Some(normalized) = normalize_publication_funnel_snapshot(Some(&value)) else {
        return base;
    };
    base.weeks.retain(|entry| entry.week != normalized.week);
    base.weeks.push(normalized.clone());
    base.weeks.sort_by(|a, b| a.week.cmp(&b.week));
    let excess = base
        .weeks
        .len()
        .saturating_sub(PUBLICATION_FUNNEL_HISTORY_LIMIT);
    if excess > 0 {
        base.weeks.drain(0..excess);
    }
    PublicationFunnelHistory {
        version: 1,
        updated_at: normalized.at,
        weeks: base.weeks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn conversao_sao_paulo_e_semana_iso() {
        assert_eq!(
            sao_paulo_date_only("2026-09-21T01:00:00.000Z"),
            "2026-09-20"
        );
        assert_eq!(
            sao_paulo_date_only("2026-09-20T15:00:00.000Z"),
            "2026-09-20"
        );
        assert_eq!(sao_paulo_date_only("texto-invalido"), "");
        let week38 = iso_week_of("2026-09-20");
        assert_eq!(week38.map(|w| w.week), Some("2026-W38".into()));
        assert_eq!(
            iso_week_range("2026-09-20"),
            Some(IsoWeekRange {
                week_start: "2026-09-14".into(),
                week_end: "2026-09-20".into()
            })
        );
        let week39 = iso_week_of("2026-09-21");
        assert_eq!(week39.map(|w| w.week), Some("2026-W39".into()));
        assert_eq!(
            iso_week_range("2026-09-21").map(|r| (r.week_start, r.week_end)),
            Some(("2026-09-21".into(), "2026-09-27".into()))
        );
        assert_eq!(
            iso_week_of("2026-01-01").map(|w| w.week),
            Some("2026-W01".into())
        );
        assert_eq!(
            iso_week_range("2026-01-01").map(|r| (r.week_start, r.week_end)),
            Some(("2025-12-29".into(), "2026-01-04".into()))
        );
        assert_eq!(iso_week_of("invalido"), None);
    }

    fn publicacao(valor: Value) -> Publicacao {
        serde_json::from_value(valor).unwrap_or_default()
    }

    #[test]
    fn snapshot_conta_coorte_fluxo_e_estoque() {
        let intimations = vec![
            publicacao(
                json!({"id": "tratada", "treatmentStatus": "treated", "publishedAt": "2026-09-16", "treatedAt": "2026-09-18T12:00:00.000Z"}),
            ),
            publicacao(
                json!({"id": "descartada", "treatmentStatus": "discarded", "publishedAt": "2026-09-20", "discardedAt": "2026-09-20T23:00:00.000Z"}),
            ),
            publicacao(
                json!({"id": "pendente-antiga", "treatmentStatus": "untreated", "publishedAt": "2026-09-10"}),
            ),
            publicacao(
                json!({"id": "em-analise", "treatmentStatus": "in_review", "disponibilizadoEm": "2026-09-19"}),
            ),
            publicacao(
                json!({"id": "tratada-madrugada", "treatmentStatus": "treated", "publishedAt": "2026-09-14", "treatedAt": "2026-09-21T01:00:00.000Z"}),
            ),
            publicacao(
                json!({"id": "fundida", "treatmentStatus": "treated", "publishedAt": "2026-09-15", "treatedAt": "2026-09-16T12:00:00.000Z", "mergedInto": "tratada"}),
            ),
        ];
        let snapshot =
            compute_publication_funnel_snapshot(&intimations, "2026-09-20T15:00:00.000Z");
        assert_eq!(snapshot.week, "2026-W38");
        assert_eq!(snapshot.week_start, "2026-09-14");
        assert_eq!(snapshot.week_end, "2026-09-20");
        assert_eq!(snapshot.received, 4);
        assert_eq!(snapshot.treated, 2);
        assert_eq!(snapshot.discarded, 1);
        assert_eq!(snapshot.pending, 2);
        assert_eq!(snapshot.at.as_deref(), Some("2026-09-20T15:00:00.000Z"));
    }

    #[test]
    fn semana_iso_rejeita_unicode_sem_panico() {
        assert!(!is_iso_week_format("2026-éa"));
        assert!(!is_iso_week_format("2026-Wéa"));
        assert!(!is_iso_week_format("2026-W0é"));
        assert!(is_iso_week_format("2026-W01"));
    }

    proptest::proptest! {
        #[test]
        fn api_publica_nao_panica_com_entrada_arbitraria(texto in ".*") {
            let _ = sao_paulo_date_only(&texto);
            let _ = iso_week_of(&texto);
            let _ = iso_week_range(&texto);
            let mut snapshot_value = serde_json::Map::new();
            snapshot_value.insert("week".into(), Value::String(texto.clone()));
            snapshot_value.insert("weekStart".into(), Value::String(texto.clone()));
            snapshot_value.insert("weekEnd".into(), Value::String(texto.clone()));
            snapshot_value.insert("at".into(), Value::String(texto.clone()));
            let snapshot_json = Value::Object(snapshot_value);
            let _ = normalize_publication_funnel_snapshot(Some(&snapshot_json));
            let history_json = serde_json::json!({
                "updatedAt": texto,
                "weeks": [{"week": texto, "weekStart": texto, "weekEnd": texto}]
            });
            let history = normalize_publication_funnel_history(Some(&history_json));
            let snapshot = PublicationFunnelSnapshot {
                week: texto.clone(),
                week_start: texto.clone(),
                week_end: texto.clone(),
                received: 1,
                treated: 1,
                discarded: 1,
                pending: 1,
                at: Some(texto.clone()),
            };
            let _ = upsert_publication_funnel_snapshot(Some(&history_json), &snapshot);
            let _ = upsert_publication_funnel_snapshot(
                Some(&history_json),
                &PublicationFunnelSnapshot {
                    week: "2026-W01".into(),
                    week_start: "2026-01-05".into(),
                    week_end: "2026-01-11".into(),
                    at: Some(texto.clone()),
                    ..PublicationFunnelSnapshot::default()
                },
            );
            let _ = compute_publication_funnel_snapshot(&[], &texto);
            let _ = history;
        }
    }

    #[test]
    fn historico_normaliza_upsert_e_limita() {
        let snapshot = PublicationFunnelSnapshot {
            week: "2026-W38".into(),
            week_start: "2026-09-14".into(),
            week_end: "2026-09-20".into(),
            received: 4,
            treated: 2,
            discarded: 1,
            pending: 2,
            at: Some("2026-09-20T15:00:00.000Z".into()),
        };
        let first = upsert_publication_funnel_snapshot(None, &snapshot);
        assert_eq!(first.weeks.len(), 1);
        assert_eq!(
            first.updated_at.as_deref(),
            Some("2026-09-20T15:00:00.000Z")
        );
        let updated_value = serde_json::to_value(&first).unwrap_or(Value::Null);
        let mut next = snapshot.clone();
        next.pending = 5;
        next.at = Some("2026-09-20T19:00:00.000Z".into());
        let updated = upsert_publication_funnel_snapshot(Some(&updated_value), &next);
        assert_eq!(updated.weeks.len(), 1);
        assert_eq!(updated.weeks[0].pending, 5);

        let malformed = normalize_publication_funnel_history(Some(&json!({
            "weeks": [
                {"week": "semana-invalida"},
                {"week": "2026-W39", "weekStart": "2026-09-21", "weekEnd": "2026-09-27", "received": -5, "treated": "2", "pending": 1.9},
                {"week": "2026-W39", "weekStart": "2026-09-21", "weekEnd": "2026-09-27", "received": 99}
            ]
        })));
        assert_eq!(malformed.weeks.len(), 1);
        assert_eq!(malformed.weeks[0].received, 0);
        assert_eq!(malformed.weeks[0].treated, 2);
        assert_eq!(malformed.weeks[0].pending, 1);

        let mut capped = None;
        for index in 0..PUBLICATION_FUNNEL_HISTORY_LIMIT + 4 {
            let snap = PublicationFunnelSnapshot {
                week: format!("2026-W{:02}", index + 1),
                week_start: "2026-01-05".into(),
                week_end: "2026-01-11".into(),
                received: index as u64,
                treated: 0,
                discarded: 0,
                pending: index as u64,
                at: Some("2026-01-11T15:00:00.000Z".into()),
            };
            let history = upsert_publication_funnel_snapshot(capped.as_ref(), &snap);
            capped = serde_json::to_value(&history).ok();
        }
        let capped = normalize_publication_funnel_history(capped.as_ref());
        assert_eq!(capped.weeks.len(), PUBLICATION_FUNNEL_HISTORY_LIMIT);
        assert_eq!(
            capped.weeks.last().map(|w| w.week.as_str()),
            Some("2026-W16")
        );
    }
}
