//! Calendário de cálculos: datas ISO reais, competências AAAA-MM, frações de
//! mês (início exclusivo, fim inclusivo), intervalos e dias úteis.
//!
//! Espelha `lib/calc/calendar.mjs`, `lib/calc/calendar-30360.mjs` e
//! `lib/core/business-days.mjs` do ATRIUM Senda.

use time::{Date, Month};

/// Erro determinístico de calendário.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CalendarError(pub String);

impl CalendarError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl From<crate::decimal::DecimalError> for CalendarError {
    fn from(error: crate::decimal::DecimalError) -> Self {
        Self(error.to_string())
    }
}

/// Data decomposta em ano, mês e dia.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct DateParts {
    /// Ano civil.
    pub year: i32,
    /// Mês 1..12.
    pub month: u32,
    /// Dia 1..31.
    pub day: u32,
}

/// Fração de um mês coberto por um intervalo (início exclusivo, fim inclusivo).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MonthFraction {
    /// Competência AAAA-MM.
    pub period: String,
    /// Dias cobertos no mês.
    pub days: u32,
    /// Total de dias do mês.
    pub days_in_month: u32,
    /// Fração textual `dias/total`.
    pub fraction: String,
}

fn digits_ascii(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_digit())
}

/// Lê uma data ISO validando o calendário real.
pub fn parts_from_iso(iso: &str, label: &str) -> Result<DateParts, CalendarError> {
    if iso.len() != 10 {
        return Err(CalendarError::new(format!(
            "{label} inválida: {iso}. Use AAAA-MM-DD."
        )));
    }
    let bytes = iso.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(CalendarError::new(format!(
            "{label} inválida: {iso}. Use AAAA-MM-DD."
        )));
    }
    if !digits_ascii(&iso[0..4]) || !digits_ascii(&iso[5..7]) || !digits_ascii(&iso[8..10]) {
        return Err(CalendarError::new(format!(
            "{label} inválida: {iso}. Use AAAA-MM-DD."
        )));
    }
    let year = iso[0..4].parse::<i32>().unwrap_or(0);
    let month = iso[5..7].parse::<u32>().unwrap_or(0);
    let day = iso[8..10].parse::<u32>().unwrap_or(0);
    let month_enum = u8::try_from(month)
        .ok()
        .and_then(|m| Month::try_from(m).ok());
    let date = month_enum.and_then(|m| Date::from_calendar_date(year, m, day as u8).ok());
    match date {
        Some(_) => Ok(DateParts { year, month, day }),
        None => Err(CalendarError::new(format!("{label} inválida: {iso}."))),
    }
}

/// Monta uma data ISO a partir das partes.
pub fn iso_from_parts(year: i32, month: u32, day: u32) -> String {
    format!("{year:04}-{month:02}-{day:02}")
}

/// Competência AAAA-MM de uma data ISO validada.
pub fn month_of(iso: &str) -> Result<String, CalendarError> {
    parts_from_iso(iso, "data")?;
    Ok(iso[0..7].to_string())
}

/// Valida uma competência AAAA-MM (mês 01..12, ano com quatro dígitos).
pub fn assert_period_value(period: &str, label: &str) -> Result<(), CalendarError> {
    if period.len() != 7
        || period.as_bytes()[4] != b'-'
        || !digits_ascii(&period[0..4])
        || !digits_ascii(&period[5..7])
    {
        return Err(CalendarError::new(format!(
            "{label} inválido: {period}. Use AAAA-MM."
        )));
    }
    let month = period[5..7].parse::<u32>().unwrap_or(0);
    if !(1..=12).contains(&month) {
        return Err(CalendarError::new(format!("{label} inválido: {period}.")));
    }
    Ok(())
}

/// Mês anterior de uma competência.
pub fn month_before(period: &str) -> Result<String, CalendarError> {
    assert_period_value(period, "período")?;
    let year = period[0..4].parse::<i32>().unwrap_or(0);
    let month = period[5..7].parse::<u32>().unwrap_or(1);
    if month == 1 {
        Ok(format!("{:04}-12", year - 1))
    } else {
        Ok(format!("{year:04}-{:02}", month - 1))
    }
}

/// Próxima competência.
pub fn month_after(period: &str) -> Result<String, CalendarError> {
    assert_period_value(period, "período")?;
    let year = period[0..4].parse::<i32>().unwrap_or(0);
    let month = period[5..7].parse::<u32>().unwrap_or(12);
    if month == 12 {
        Ok(format!("{:04}-01", year + 1))
    } else {
        Ok(format!("{year:04}-{:02}", month + 1))
    }
}

fn date_from_parts(parts: DateParts) -> Result<Date, CalendarError> {
    let month =
        Month::try_from(parts.month as u8).map_err(|_| CalendarError::new("Data inválida."))?;
    Date::from_calendar_date(parts.year, month, parts.day as u8)
        .map_err(|_| CalendarError::new("Data inválida."))
}

/// Soma dias corridos preservando o JavaScript `Date.UTC` de normalização.
pub fn add_days(iso: &str, days: i64) -> Result<String, CalendarError> {
    let parts = parts_from_iso(iso, "data")?;
    let date = date_from_parts(parts)?;
    let julian = i64::from(date.to_julian_day()) + days;
    let julian_i32 = i32::try_from(julian)
        .map_err(|_| CalendarError::new(format!("Dias inválidos: {days}.")))?;
    let next = Date::from_julian_day(julian_i32)
        .map_err(|_| CalendarError::new(format!("Dias inválidos: {days}.")))?;
    Ok(iso_from_parts(
        next.year(),
        u32::from(u8::from(next.month())),
        u32::from(next.day()),
    ))
}

/// Soma anos, normalizando overflow de dia como `Date.UTC` (29/02 -> 01/03).
pub fn add_years(iso: &str, years: i64) -> Result<String, CalendarError> {
    let parts = parts_from_iso(iso, "data")?;
    let target_year = parts
        .year
        .checked_add(
            i32::try_from(years)
                .map_err(|_| CalendarError::new(format!("Anos inválidos: {years}.")))?,
        )
        .ok_or_else(|| CalendarError::new(format!("Anos inválidos: {years}.")))?;
    let month_start = iso_from_parts(target_year, parts.month, 1);
    let month_start_date = date_from_parts(parts_from_iso(&month_start, "data")?)?;
    let julian = i64::from(month_start_date.to_julian_day()) + i64::from(parts.day) - 1;
    let next = Date::from_julian_day(julian as i32)
        .map_err(|_| CalendarError::new(format!("Anos inválidos: {years}.")))?;
    Ok(iso_from_parts(
        next.year(),
        u32::from(u8::from(next.month())),
        u32::from(next.day()),
    ))
}

/// Dias corridos entre duas datas (pode ser negativo).
pub fn days_between(from_iso: &str, to_iso: &str) -> Result<i64, CalendarError> {
    let from = parts_from_iso(from_iso, "data inicial")?;
    let to = parts_from_iso(to_iso, "data final")?;
    let from_date = date_from_parts(from)?;
    let to_date = date_from_parts(to)?;
    Ok(i64::from(to_date.to_julian_day()) - i64::from(from_date.to_julian_day()))
}

/// Quantidade de dias de uma competência.
pub fn days_in_month(period: &str) -> Result<u32, CalendarError> {
    assert_period_value(period, "período")?;
    let year = period[0..4].parse::<i32>().unwrap_or(0);
    let month = period[5..7].parse::<u32>().unwrap_or(1);
    Ok(days_in_month_ym(year, month))
}

/// Dias do mês para ano/mês.
pub fn days_in_month_ym(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Frações mensais de um intervalo (início exclusivo, fim inclusivo).
pub fn month_fractions(from_iso: &str, to_iso: &str) -> Result<Vec<MonthFraction>, CalendarError> {
    let from_parts = parts_from_iso(from_iso, "data inicial")?;
    let to_parts = parts_from_iso(to_iso, "data final")?;
    if from_parts.year < crate::limits::MIN_OPERATIONAL_YEAR
        || from_parts.year > crate::limits::MAX_OPERATIONAL_YEAR
        || to_parts.year < crate::limits::MIN_OPERATIONAL_YEAR
        || to_parts.year > crate::limits::MAX_OPERATIONAL_YEAR
    {
        return Err(CalendarError::new(format!(
            "Datas fora da faixa operacional ({} a {}).",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    if to_iso <= from_iso {
        return Ok(Vec::new());
    }
    let span_months = (to_parts.year - from_parts.year) * 12
        + (to_parts.month as i32 - from_parts.month as i32)
        + 1;
    if span_months < 0 || span_months as usize > crate::limits::MAX_MONTH_SPAN {
        return Err(CalendarError::new(format!(
            "Intervalo excede o limite de {} meses.",
            crate::limits::MAX_MONTH_SPAN
        )));
    }
    let last_period = from_month_of(to_iso)?;
    let mut fractions = Vec::new();
    let mut cursor_period = from_month_of(from_iso)?;
    while cursor_period <= last_period {
        let total = days_in_month(&cursor_period)?;
        let year = cursor_period[0..4].parse::<i32>().unwrap_or(0);
        let month = cursor_period[5..7].parse::<u32>().unwrap_or(1);
        let month_start = iso_from_parts(year, month, 1);
        let month_end = iso_from_parts(year, month, total);
        let overlap_start = if from_iso >= month_start.as_str() {
            add_days(from_iso, 1)?
        } else {
            month_start
        };
        let overlap_end = if to_iso <= month_end.as_str() {
            to_iso.to_string()
        } else {
            month_end
        };
        if overlap_start.as_str() <= overlap_end.as_str() {
            let days = days_between(&overlap_start, &overlap_end)? + 1;
            if days > 0 {
                let days_u32 = days as u32;
                fractions.push(MonthFraction {
                    period: cursor_period.clone(),
                    days: days_u32,
                    days_in_month: total,
                    fraction: format!("{days_u32}/{total}"),
                });
            }
        }
        cursor_period = month_after(&cursor_period)?;
    }
    Ok(fractions)
}

fn from_month_of(iso: &str) -> Result<String, CalendarError> {
    Ok(iso[0..7].to_string())
}

fn parse_operational_period(period: &str, label: &str) -> Result<(i32, i32), CalendarError> {
    assert_period_value(period, label)?;
    let year = period[0..4]
        .parse::<i32>()
        .map_err(|_| CalendarError::new(format!("{label} inválido: {period}.")))?;
    let month = period[5..7]
        .parse::<i32>()
        .map_err(|_| CalendarError::new(format!("{label} inválido: {period}.")))?;
    if !(crate::limits::MIN_OPERATIONAL_YEAR..=crate::limits::MAX_OPERATIONAL_YEAR).contains(&year)
    {
        return Err(CalendarError::new(format!(
            "{label} fora da faixa operacional ({}-{}): {period}.",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    Ok((year, month))
}

/// Competências de um intervalo, inclusive.
pub fn periods_in_range(from_period: &str, to_period: &str) -> Result<Vec<String>, CalendarError> {
    let (from_y, from_m) = parse_operational_period(from_period, "período inicial")?;
    let (to_y, to_m) = parse_operational_period(to_period, "período final")?;
    if from_period > to_period {
        return Err(CalendarError::new(format!(
            "Período inicial {from_period} é posterior ao final {to_period}."
        )));
    }
    let span_months = i64::from(to_y - from_y) * 12 + i64::from(to_m - from_m);
    if span_months < 0 || span_months as usize > crate::limits::MAX_MONTH_SPAN {
        return Err(CalendarError::new(format!(
            "Intervalo entre {from_period} e {to_period} excede o limite de {} meses.",
            crate::limits::MAX_MONTH_SPAN
        )));
    }
    let mut periods = Vec::new();
    let mut cursor = from_period.to_string();
    while cursor.as_str() <= to_period {
        periods.push(cursor.clone());
        cursor = month_after(&cursor)?;
    }
    Ok(periods)
}

/// Competências entre a inicial (exclusiva) e a final (inclusiva).
pub fn previous_periods_between(
    from_period: &str,
    to_period: &str,
) -> Result<Vec<String>, CalendarError> {
    let (from_y, from_m) = parse_operational_period(from_period, "período inicial")?;
    let (to_y, to_m) = parse_operational_period(to_period, "período final")?;
    if from_period >= to_period {
        return Ok(Vec::new());
    }
    let span_months = i64::from(to_y - from_y) * 12 + i64::from(to_m - from_m);
    if span_months < 0 || span_months as usize > crate::limits::MAX_MONTH_SPAN {
        return Err(CalendarError::new(format!(
            "Intervalo entre {from_period} e {to_period} excede o limite de {} meses.",
            crate::limits::MAX_MONTH_SPAN
        )));
    }
    let mut periods = Vec::new();
    let mut cursor = month_after(from_period)?;
    while cursor.as_str() <= to_period {
        periods.push(cursor.clone());
        cursor = month_after(&cursor)?;
    }
    Ok(periods)
}

/* ------------------------------ Dias úteis ------------------------------ */

/// Versão da tabela de dias úteis embutida.
pub const BUSINESS_DAYS_VERSION: &str = "2026.1";

/// Nota de derivação da data de publicação.
pub const PUBLICATION_DERIVATION_NOTE: &str = "Primeiro dia útil seguinte à disponibilização (Lei 11.419/2006 e CPC, art. 224). Feriados locais, pontos facultativos e suspensões podem deslocar a data; conferir antes de qualquer prazo.";

/// Feriados nacionais estatutários fixos (mês-dia).
const FIXED_NATIONAL_HOLIDAYS: &[&str] = &[
    "01-01", "04-21", "05-01", "09-07", "10-12", "11-02", "11-15", "11-20", "12-25",
];

fn parse_date_only(value: &str) -> Option<Date> {
    let raw = value.trim();
    // `get(..10)` só devolve fatia quando o índice 10 é fronteira de caractere;
    // entradas multibyte curtas ou desalinhadas retornam None sem pânico.
    let candidate = raw.get(..10)?;
    let parts = parts_from_iso(candidate, "data").ok()?;
    date_from_parts(parts).ok()
}

/// Domingo? (time::Weekday)
fn easter_sunday(year: i32) -> Date {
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
    let month_enum = Month::try_from(month as u8).unwrap_or(Month::January);
    Date::from_calendar_date(year, month_enum, day as u8)
        .unwrap_or(Date::from_ordinal_date(year, 1).unwrap_or(Date::MIN))
}

fn good_friday(year: i32) -> Date {
    let easter = easter_sunday(year);
    let julian = easter.to_julian_day() - 2;
    Date::from_julian_day(julian).unwrap_or(easter)
}

/// Fim de semana?
pub fn is_weekend(value: &str) -> bool {
    match parse_date_only(value) {
        Some(date) => matches!(
            time::Date::weekday(date),
            time::Weekday::Saturday | time::Weekday::Sunday
        ),
        None => false,
    }
}

/// Feriado nacional estatutário ou Sexta-feira Santa?
pub fn is_national_holiday(value: &str) -> bool {
    let Some(date) = parse_date_only(value) else {
        return false;
    };
    let iso = iso_from_parts(
        date.year(),
        u32::from(u8::from(date.month())),
        u32::from(date.day()),
    );
    let month_day = &iso[5..];
    if FIXED_NATIONAL_HOLIDAYS.contains(&month_day) {
        return true;
    }
    good_friday(date.year()) == date
}

/// Dia útil?
pub fn is_business_day(value: &str) -> bool {
    if parse_date_only(value).is_none() {
        return false;
    }
    !is_weekend(value) && !is_national_holiday(value)
}

/// Próximo dia útil estritamente posterior.
pub fn next_business_day(value: &str) -> Option<String> {
    let date = parse_date_only(value)?;
    let mut julian = date.to_julian_day();
    loop {
        julian += 1;
        let next = Date::from_julian_day(julian).ok()?;
        let iso = iso_from_parts(
            next.year(),
            u32::from(u8::from(next.month())),
            u32::from(next.day()),
        );
        if is_business_day(&iso) {
            return Some(iso);
        }
    }
}

/// Resultado da derivação de data de publicação.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PublicationDerivation {
    /// Data de disponibilização (ou `None` se inválida).
    pub available_at: Option<String>,
    /// Data de publicação (ou `None` se inválida).
    pub published_at: Option<String>,
    /// Houve deslocamento?
    pub shifted: bool,
    /// Nota explicativa.
    pub note: Option<String>,
}

/// Deriva a publicação como o primeiro dia útil seguinte à disponibilização.
pub fn derive_publication_date(available_at: &str) -> PublicationDerivation {
    let available = parse_date_only(available_at);
    let Some(date) = available else {
        return PublicationDerivation {
            available_at: None,
            published_at: None,
            shifted: false,
            note: None,
        };
    };
    let available_iso = iso_from_parts(
        date.year(),
        u32::from(u8::from(date.month())),
        u32::from(date.day()),
    );
    let published_at = next_business_day(&available_iso);
    let shifted = published_at.as_deref() != Some(available_iso.as_str());
    PublicationDerivation {
        available_at: Some(available_iso),
        published_at,
        shifted,
        note: Some(PUBLICATION_DERIVATION_NOTE.to_string()),
    }
}

/* --------------------- Convenção 30/360 (perfil LC 142) -------------------- */

/// Erro da convenção 30/360.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Lc142CalendarError(pub String);

impl Lc142CalendarError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Nome versionado da convenção 30/360 do perfil LC 142.
pub const LC142_TIME_CONVENTION: &str = "declared_30_360_inclusive_union";
const LC142_MIN_YEAR: i32 = 1900;
const LC142_MAX_YEAR: i32 = 2100;

fn ascii_only(text: &str) -> bool {
    text.bytes().all(|b| b <= 127)
}

/// Valida e decompõe data ISO na faixa operacional 1900–2100.
pub fn parse_iso_date_lc142(value: &str) -> Result<DateParts, Lc142CalendarError> {
    if value.len() != 10 || !ascii_only(value) {
        return Err(Lc142CalendarError::new("Data ISO inválida."));
    }
    let bytes = value.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(Lc142CalendarError::new("Data ISO inválida."));
    }
    if !digits_ascii(&value[0..4]) || !digits_ascii(&value[5..7]) || !digits_ascii(&value[8..10]) {
        return Err(Lc142CalendarError::new("Data ISO inválida."));
    }
    let year = value[0..4].parse::<i32>().unwrap_or(0);
    let month = value[5..7].parse::<u32>().unwrap_or(0);
    let day = value[8..10].parse::<u32>().unwrap_or(0);
    if !(1..=12).contains(&month) || day < 1 {
        return Err(Lc142CalendarError::new("Data ISO inválida."));
    }
    if day > days_in_month_ym(year, month) {
        return Err(Lc142CalendarError::new("Data ISO inválida."));
    }
    if !(LC142_MIN_YEAR..=LC142_MAX_YEAR).contains(&year) {
        return Err(Lc142CalendarError::new(
            "Data fora do intervalo operacional 1900–2100.",
        ));
    }
    Ok(DateParts { year, month, day })
}

/// Data ISO válida na faixa do perfil?
pub fn is_valid_iso_date(value: &str) -> bool {
    parse_iso_date_lc142(value).is_ok()
}

/// Valida competência AAAA-MM do perfil.
pub fn parse_competence_lc142(value: &str) -> Result<(), Lc142CalendarError> {
    if value.len() != 7 || !ascii_only(value) || value.as_bytes()[4] != b'-' {
        return Err(Lc142CalendarError::new("Competência AAAA-MM inválida."));
    }
    if !digits_ascii(&value[0..4]) || !digits_ascii(&value[5..7]) {
        return Err(Lc142CalendarError::new("Competência AAAA-MM inválida."));
    }
    match parse_iso_date_lc142(&format!("{value}-01")) {
        Ok(_) => Ok(()),
        Err(_) => Err(Lc142CalendarError::new("Competência AAAA-MM inválida.")),
    }
}

/// Competência válida?
pub fn is_valid_competence_lc142(value: &str) -> bool {
    parse_competence_lc142(value).is_ok()
}

/// Formata um inteiro de 2 dígitos com zero à esquerda (espelha `pad2` de `calendar-30360.mjs`).
pub fn pad2(value: u32) -> String {
    format!("{value:02}")
}

/// Formata um ano de 4 dígitos com zero à esquerda (espelha `pad4` de `calendar-30360.mjs`).
pub fn pad4(value: i32) -> String {
    format!("{value:04}")
}

/// Compara duas strings ISO lexicograficamente, devolvendo `-1`, `0` ou `1`
/// (espelha `compareIso` de `calendar-30360.mjs`).
pub fn compare_iso(a: &str, b: &str) -> i8 {
    match a.cmp(b) {
        std::cmp::Ordering::Less => -1,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    }
}

/// Competência de uma data decomposta.
pub fn competence_of_lc142(date: &DateParts) -> String {
    format!("{}-{}", pad4(date.year), pad2(date.month))
}

/// Próxima competência.
pub fn next_competence_lc142(competence: &str) -> Result<String, Lc142CalendarError> {
    parse_competence_lc142(competence)?;
    let year = competence[0..4].parse::<i32>().unwrap_or(0);
    let month = competence[5..7].parse::<u32>().unwrap_or(1);
    if month == 12 {
        Ok(format!("{:04}-01", year + 1))
    } else {
        Ok(format!("{year:04}-{:02}", month + 1))
    }
}

/// Soma dias em data ISO com validação do perfil em tempo O(1) via dias julianos
/// e checagem da faixa operacional `1900..=2100`.
pub fn add_days_iso_lc142(iso: &str, days: i64) -> Result<String, Lc142CalendarError> {
    let parts = parse_iso_date_lc142(iso)?;
    let month = Month::try_from(parts.month as u8)
        .map_err(|_| Lc142CalendarError::new(format!("Data inválida: {iso}.")))?;
    let date = Date::from_calendar_date(parts.year, month, parts.day as u8)
        .map_err(|_| Lc142CalendarError::new(format!("Data inválida: {iso}.")))?;
    let target_julian = i64::from(date.to_julian_day())
        .checked_add(days)
        .and_then(|j| i32::try_from(j).ok())
        .ok_or_else(|| {
            Lc142CalendarError::new(format!(
                "Data resultante fora da faixa operacional ({}-{}).",
                crate::limits::MIN_OPERATIONAL_YEAR,
                crate::limits::MAX_OPERATIONAL_YEAR
            ))
        })?;
    let target = Date::from_julian_day(target_julian).map_err(|_| {
        Lc142CalendarError::new(format!(
            "Data resultante fora da faixa operacional ({}-{}).",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        ))
    })?;
    let year = target.year();
    if !(crate::limits::MIN_OPERATIONAL_YEAR..=crate::limits::MAX_OPERATIONAL_YEAR).contains(&year)
    {
        return Err(Lc142CalendarError::new(format!(
            "Data resultante fora da faixa operacional ({}-{}): {year:04}.",
            crate::limits::MIN_OPERATIONAL_YEAR,
            crate::limits::MAX_OPERATIONAL_YEAR
        )));
    }
    Ok(format!(
        "{:04}-{:02}-{:02}",
        year,
        u8::from(target.month()),
        target.day()
    ))
}

/// Dias 30/360 inclusivos, com dia limitado a 30 nas duas pontas.
pub fn period_days_30_360(start_iso: &str, end_iso: &str) -> Result<i64, Lc142CalendarError> {
    let start = parse_iso_date_lc142(start_iso)?;
    let end = parse_iso_date_lc142(end_iso)?;
    Ok(i64::from(end.year - start.year) * 360
        + i64::from(end.month as i32 - start.month as i32) * 30
        + i64::from(end.day.min(30) as i32 - start.day.min(30) as i32)
        + 1)
}

/// Une trechos sobrepostos ou adjacentes.
pub fn merge_periods(
    periods: &[(String, String)],
) -> Result<Vec<(String, String)>, Lc142CalendarError> {
    let mut sorted: Vec<(String, String)> = periods.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    let mut merged: Vec<(String, String)> = Vec::new();
    for (start, end) in sorted {
        if let Some(last) = merged.last_mut() {
            let day_after = add_days_iso_lc142(&last.1, 1)?;
            if start.as_str() <= day_after.as_str() {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
        }
        merged.push((start, end));
    }
    Ok(merged)
}

/// Duração 30/360 acumulada até um corte.
pub fn duration_until(
    periods: &[(String, String)],
    until_iso: &str,
) -> Result<Duration30_360, Lc142CalendarError> {
    parse_iso_date_lc142(until_iso)?;
    let mut days = 0i64;
    for (start, end) in periods {
        if start.as_str() > until_iso {
            continue;
        }
        let clipped_end = if end.as_str() <= until_iso {
            end.as_str()
        } else {
            until_iso
        };
        days += period_days_30_360(start, clipped_end)?;
    }
    Ok(duration_from_days(days))
}

/// Duração decomposta a partir de dias 30/360.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Duration30_360 {
    /// Total de dias 30/360.
    pub days_30_360: i64,
    /// Anos completos.
    pub years: i64,
    /// Meses restantes.
    pub months: i64,
    /// Dias restantes.
    pub days: i64,
}

/// Converte dias 30/360 em anos/meses/dias.
pub fn duration_from_days(days: i64) -> Duration30_360 {
    Duration30_360 {
        days_30_360: days,
        years: days / 360,
        months: (days % 360) / 30,
        days: days % 30,
    }
}

/// Dias da competência cobertos pelos trechos unidos.
pub fn salary_days_30_360(
    merged_periods: &[(String, String)],
    competence: &str,
) -> Result<i64, Lc142CalendarError> {
    parse_competence_lc142(competence)?;
    let year = competence[0..4].parse::<i32>().unwrap_or(0);
    let month = competence[5..7].parse::<u32>().unwrap_or(1);
    let start_iso = format!("{competence}-01");
    let end_of_month_iso = format!("{competence}-{:02}", days_in_month_ym(year, month));
    let mut total = 0i64;
    for (period_start, period_end) in merged_periods {
        if period_start.as_str() > end_of_month_iso.as_str() {
            continue;
        }
        if period_end.as_str() < start_iso.as_str() {
            continue;
        }
        let clipped_start = if period_start.as_str() <= start_iso.as_str() {
            start_iso.as_str()
        } else {
            period_start.as_str()
        };
        let clipped_end = if period_end.as_str() <= end_of_month_iso.as_str() {
            period_end.as_str()
        } else {
            end_of_month_iso.as_str()
        };
        let first_parts = parse_iso_date_lc142(clipped_start)?;
        let first_day = first_parts.day.min(30) as i64;
        let last_day = if clipped_end == end_of_month_iso.as_str() {
            30
        } else {
            let last_parts = parse_iso_date_lc142(clipped_end)?;
            last_parts.day.min(30) as i64
        };
        total += last_day - first_day + 1;
    }
    Ok(total.min(30))
}

/// Competências distintas cobertas pelos trechos unidos.
pub fn covered_competences(
    merged_periods: &[(String, String)],
) -> Result<std::collections::BTreeSet<String>, Lc142CalendarError> {
    let mut months = std::collections::BTreeSet::new();
    for (start, end) in merged_periods {
        let start_parts = parse_iso_date_lc142(start)?;
        let end_parts = parse_iso_date_lc142(end)?;
        let mut cursor = competence_of_lc142(&start_parts);
        let last = competence_of_lc142(&end_parts);
        while cursor.as_str() <= last.as_str() {
            months.insert(cursor.clone());
            cursor = next_competence_lc142(&cursor)?;
        }
    }
    Ok(months)
}

/// Competências de um intervalo, inclusive, em ordem ascendente.
pub fn competences_between_lc142(
    first: &str,
    last_exclusive: &str,
) -> Result<Vec<String>, Lc142CalendarError> {
    parse_competence_lc142(first)?;
    parse_competence_lc142(last_exclusive)?;
    let mut list = Vec::new();
    let mut cursor = first.to_string();
    while cursor.as_str() < last_exclusive {
        list.push(cursor.clone());
        cursor = next_competence_lc142(&cursor)?;
    }
    Ok(list)
}
