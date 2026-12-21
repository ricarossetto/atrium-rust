//! Calendário civil determinístico do ATRIUM.
//!
//! Reúne o necessário de `lib/core/business-days.mjs` e de
//! `js/core/suspension-calendar.js` do Senda, sem depender de relógio do
//! sistema:
//!
//! - datas `AAAA-MM-DD` validadas de verdade (considerando anos bissextos);
//! - primeiro dia útil seguinte à disponibilização no DJEN (fins de semana,
//!   feriados nacionais estatutários e Sexta-feira Santa), apenas de forma
//!   informativa — nunca cria prazo;
//! - registro de suspensões e indisponibilidades (`settings.suspensions`),
//!   também somente informativo.
//!
//! Nenhuma função deste módulo altera prazo, ciência judicial ou tratamento.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Escopos aceitos de uma suspensão registrada manualmente.
pub const SUSPENSION_SCOPES: [&str; 5] = ["PJe", "PSPJ", "DJEN", "MNI", "Outro"];

/// Teto de registros em `settings.suspensions`.
pub const MAX_SUSPENSIONS: usize = 100;

/// Aviso exibido junto ao registro de indisponibilidade.
pub const SUSPENSION_NOTE: &str = "Indisponibilidade registrada pelo escritório. \
Pode haver prorrogação de prazos (Res. CNJ 455/2022, arts. 6º a 9º; Res. CNJ \
185/2013, arts. 9º a 12º). Conferir antes de qualquer prazo.";

/// Nota informativa da derivação de publicação do DJEN.
pub const PUBLICATION_DERIVATION_NOTE: &str = "Primeiro dia útil seguinte à \
disponibilização (Lei 11.419/2006 e CPC, art. 224). Feriados locais, pontos \
facultativos e suspensões podem deslocar a data; conferir antes de qualquer prazo.";

/// Data civil `AAAA-MM-DD` válida no calendário gregoriano.
pub fn is_valid_date_only(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let year = match parse_component(&value[0..4]) {
        Some(v) => v,
        None => return false,
    };
    let month = match parse_component(&value[5..7]) {
        Some(v) => v,
        None => return false,
    };
    let day = match parse_component(&value[8..10]) {
        Some(v) => v,
        None => return false,
    };
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    day <= days_in_month(year, month)
}

fn parse_component(part: &str) -> Option<i64> {
    if !part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    part.parse::<i64>().ok()
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Converte uma data civil em número de dias desde 1970-01-01.
pub fn date_to_serial(date: &str) -> Option<i64> {
    if !is_valid_date_only(date) {
        return None;
    }
    let year = parse_component(&date[0..4])?;
    let month = parse_component(&date[5..7])?;
    let day = parse_component(&date[8..10])?;
    // Algoritmo days_from_civil (Howard Hinnant), determinístico e sem relógio.
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Converte dias desde 1970-01-01 em data civil `AAAA-MM-DD`.
pub fn serial_to_date(serial: i64) -> String {
    let z = serial + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}")
}

/// Soma dias a uma data `AAAA-MM-DD` válida (negativo subtrai).
pub fn add_days(date: &str, days: i64) -> Option<String> {
    let serial = date_to_serial(date)?;
    Some(serial_to_date(serial + days))
}

/// Converte `AAAA-MM-DD` no milissegundo do fim do dia no horário de
/// Brasília (23:59:59.999 em UTC-03:00), usado para expiração de concessões.
pub fn date_only_end_of_day_brt_ms(date: &str) -> Option<i64> {
    let serial = date_to_serial(date)?;
    // 23:59:59.999 em UTC-03:00 = dia seguinte 02:59:59.999 UTC.
    Some((serial * 86_400 + 97_200) * 1_000 - 1)
}

/// Interpreta um instante ISO 8601 (`AAAA-MM-DD`, com ou sem hora, fuso `Z`
/// ou `±HH:MM`) em milissegundos desde 1970-01-01 UTC.
///
/// Parser próprio e determinístico, sem relógio de sistema. Datas sem hora
/// são interpretadas como meia-noite UTC, como `Date.parse` no Senda.
pub fn parse_iso_timestamp_ms(value: &str) -> Option<i64> {
    let text = value.trim();
    if text.len() < 10 {
        return None;
    }
    let date = text.get(0..10)?;
    if !is_valid_date_only(date) {
        return None;
    }
    let serial = date_to_serial(date)?;
    if text.len() == 10 {
        return Some(serial * 86_400_000);
    }
    let sep = text.as_bytes().get(10).copied()?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let rest = text.get(11..)?;
    let (time_part, offset_minutes) = split_timezone(rest)?;
    let mut pieces = time_part.split(':');
    let hour: i64 = parse_two(pieces.next()?)?;
    let minute: i64 = parse_two(pieces.next()?)?;
    let seconds_raw = pieces.next().unwrap_or("00");
    if pieces.next().is_some() {
        return None;
    }
    let (seconds_str, fraction_str) = match seconds_raw.split_once('.') {
        Some((s, f)) => (s, Some(f)),
        None => (seconds_raw, None),
    };
    let seconds: i64 = parse_two(seconds_str)?;
    if hour > 23 || minute > 59 || seconds > 59 {
        return None;
    }
    let millis = match fraction_str {
        Some(f) if !f.is_empty() && f.chars().all(|c| c.is_ascii_digit()) => {
            let padded = format!("{f}000");
            padded.get(0..3)?.parse::<i64>().ok()?
        }
        Some(_) => return None,
        None => 0,
    };
    let utc_ms = (serial * 86_400 + hour * 3_600 + minute * 60 + seconds) * 1_000 + millis;
    Some(utc_ms - offset_minutes * 60_000)
}

fn parse_two(part: &str) -> Option<i64> {
    if part.len() != 2 || !part.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    part.parse::<i64>().ok()
}

fn split_timezone(rest: &str) -> Option<(&str, i64)> {
    if let Some(time) = rest.strip_suffix('Z').or_else(|| rest.strip_suffix('z')) {
        return Some((time, 0));
    }
    if let Some(idx) = rest.rfind(['+', '-']) {
        let (time, zone) = rest.split_at(idx);
        let sign = if zone.starts_with('-') { -1 } else { 1 };
        let digits = zone.get(1..)?;
        let offset = if let Some((h, m)) = digits.split_once(':') {
            parse_two(h)? * 60 + parse_two(m)?
        } else if digits.len() == 4 {
            parse_two(digits.get(0..2)?)? * 60 + parse_two(digits.get(2..4)?)?
        } else {
            return None;
        };
        if offset > 14 * 60 {
            return None;
        }
        return Some((time, sign * offset));
    }
    Some((rest, 0))
}

/// Dia da semana (0 = domingo, 6 = sábado) de uma data válida.
fn weekday(date: &str) -> Option<i64> {
    let serial = date_to_serial(date)?;
    // 1970-01-01 foi quinta-feira (4).
    Some((serial + 4).rem_euclid(7))
}

/// Verdadeiro para sábado ou domingo; `false` para data inválida (como no Senda).
pub fn is_weekend(value: &str) -> bool {
    matches!(weekday(value), Some(0 | 6))
}

/// Páscoa (algoritmo de Meeus/Jones/Butcher) no calendário gregoriano.
fn easter_sunday(year: i64) -> Option<String> {
    if !(1..=9999).contains(&year) {
        return None;
    }
    let a = year % 19;
    let b = year / 100;
    let c = year % 100;
    let d = b / 4;
    let e = b % 4;
    let f = (b + 8) / 25;
    let g = (b - f + 1) / 3;
    let h = (19 * a + b - d - g + 15) % 30;
    let i = c / 4;
    let k = c % 4;
    let l = (32 + 2 * e + 2 * i - h - k) % 7;
    let m = (a + 11 * h + 22 * l) / 451;
    let month = (h + l - 7 * m + 114) / 31;
    let day = ((h + l - 7 * m + 114) % 31) + 1;
    Some(format!("{year:04}-{month:02}-{day:02}"))
}

fn good_friday(year: i64) -> Option<String> {
    let easter = easter_sunday(year)?;
    add_days(&easter, -2)
}

/// Feriado nacional estatutário ou Sexta-feira Santa.
pub fn is_national_holiday(value: &str) -> bool {
    if !is_valid_date_only(value) {
        return false;
    }
    let fixed = [
        "01-01", "04-21", "05-01", "09-07", "10-12", "11-02", "11-15", "11-20", "12-25",
    ];
    if fixed.iter().any(|item| value.ends_with(item)) {
        return true;
    }
    parse_component(&value[0..4])
        .and_then(good_friday)
        .is_some_and(|gf| gf == value)
}

/// Verdadeiro quando a data é dia útil (não fim de semana nem feriado nacional).
pub fn is_business_day(value: &str) -> bool {
    is_valid_date_only(value) && !is_weekend(value) && !is_national_holiday(value)
}

/// Próximo dia útil estritamente posterior à data informada.
pub fn next_business_day(value: &str) -> Option<String> {
    let serial = date_to_serial(value)?;
    // Teto defensivo: nenhum calendário tem mais de alguns dias sem dia útil.
    for cursor in (serial + 1..).take(400) {
        let candidate = serial_to_date(cursor);
        if is_business_day(&candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Resultado da derivação informativa de disponibilização → publicação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicationDateDerivation {
    /// Data de disponibilização normalizada (`AAAA-MM-DD`).
    pub available_at: String,
    /// Primeiro dia útil seguinte.
    pub published_at: String,
    /// Verdadeiro quando a publicação não caiu no mesmo dia da disponibilização.
    pub shifted: bool,
    /// Nota informativa (nunca usada como prazo).
    pub note: String,
}

/// Deriva a data de publicação a partir da disponibilização (DJEN).
/// Devolve `None` quando a entrada não é uma data válida.
pub fn derive_publication_date(available_at: &str) -> Option<PublicationDateDerivation> {
    let raw = available_at.trim();
    let head = raw.get(0..10).unwrap_or(raw);
    if !is_valid_date_only(head) {
        return None;
    }
    let published = next_business_day(head)?;
    Some(PublicationDateDerivation {
        available_at: head.to_string(),
        shifted: published != head,
        published_at: published,
        note: PUBLICATION_DERIVATION_NOTE.to_string(),
    })
}

/// Registro normalizado de suspensão/indisponibilidade.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Suspension {
    /// Identificador estável.
    pub id: String,
    /// Início `AAAA-MM-DD`.
    pub start: String,
    /// Fim `AAAA-MM-DD` (inclusivo).
    pub end: String,
    /// Escopo de origem (`PJe`, `PSPJ`, `DJEN`, `MNI`, `Outro`).
    pub scope: String,
    /// URL http(s) da fonte oficial, quando válida.
    pub source_url: String,
    /// Observação curta.
    pub note: String,
    /// Criação declarada.
    pub created_at: String,
}

fn bounded_text(value: Option<&Value>, max: usize) -> String {
    let raw = match value {
        Some(Value::String(s)) => s.as_str(),
        Some(Value::Number(n)) => return truncate_chars(&n.to_string(), max),
        Some(Value::Bool(b)) => return truncate_chars(if *b { "true" } else { "false" }, max),
        _ => "",
    };
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, max)
}

fn truncate_chars(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

fn safe_http_url(value: Option<&Value>) -> String {
    let raw = match value {
        Some(Value::String(s)) => s.split_whitespace().collect::<Vec<_>>().join(" "),
        _ => return String::new(),
    };
    let trimmed = raw.trim();
    if trimmed.len() > 300 {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if (lower.starts_with("https://") || lower.starts_with("http://"))
        && trimmed.len() > lower.find("://").map_or(0, |i| i + 3)
        && !trimmed.chars().any(char::is_whitespace)
    {
        trimmed.to_string()
    } else {
        String::new()
    }
}

/// Normaliza um registro de suspensão (espelho de `normalizeSuspension`).
///
/// Devolve `None` quando as datas são inválidas ou o fim é anterior ao início.
/// `end` ausente/vazio herda `start`; `scope` desconhecido vira `"Outro"`;
/// URL que não seja HTTP(S) é descartada.
pub fn normalize_suspension(value: &Value, index: usize) -> Option<Suspension> {
    let obj = value.as_object()?;
    let start_raw = obj.get("start").and_then(Value::as_str).map(str::trim)?;
    if !is_valid_date_only(start_raw) {
        return None;
    }
    let end = match obj.get("end").and_then(Value::as_str).map(str::trim) {
        None | Some("") => start_raw.to_string(),
        Some(candidate) if is_valid_date_only(candidate) && candidate >= start_raw => {
            candidate.to_string()
        }
        Some(_) => return None,
    };
    let scope_raw = obj.get("scope").and_then(Value::as_str).unwrap_or("");
    let scope = if SUSPENSION_SCOPES.contains(&scope_raw) {
        scope_raw.to_string()
    } else {
        "Outro".to_string()
    };
    let id = bounded_text(obj.get("id"), 80);
    let id = if id.is_empty() {
        format!("suspension:{start_raw}:{end}:{index}")
    } else {
        id
    };
    Some(Suspension {
        id,
        start: start_raw.to_string(),
        end,
        scope,
        source_url: safe_http_url(obj.get("sourceUrl")),
        note: bounded_text(obj.get("note"), 200),
        created_at: bounded_text(obj.get("createdAt"), 40),
    })
}

/// Normaliza uma lista de suspensões: descarta inválidas, deduplica por `id`,
/// limita a [`MAX_SUSPENSIONS`] e ordena por data inicial.
pub fn normalize_suspensions(list: &Value) -> Vec<Suspension> {
    let Some(items) = list.as_array() else {
        return Vec::new();
    };
    let mut out: Vec<Suspension> = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let Some(entry) = normalize_suspension(item, index) else {
            continue;
        };
        if out.iter().any(|existing| existing.id == entry.id) {
            continue;
        }
        out.push(entry);
        if out.len() >= MAX_SUSPENSIONS {
            break;
        }
    }
    out.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| a.id.cmp(&b.id)));
    out
}

/// Primeiro registro que cobre a data informada (limites inclusivos).
pub fn suspension_for_date(date: &str, list: &Value) -> Option<Suspension> {
    if !is_valid_date_only(date) {
        return None;
    }
    normalize_suspensions(list)
        .into_iter()
        .find(|item| item.start.as_str() <= date && date <= item.end.as_str())
}

/// Descreve uma suspensão para exibição em português.
pub fn describe_suspension(value: &Value) -> String {
    let Some(item) = normalize_suspension(value, 0) else {
        return String::new();
    };
    let period = if item.start == item.end {
        item.start.clone()
    } else {
        format!("{} a {}", item.start, item.end)
    };
    if item.note.is_empty() {
        format!("{period} · {}", item.scope)
    } else {
        format!("{period} · {} · {}", item.scope, item.note)
    }
}
