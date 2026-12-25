//! Datas ISO 8601 UTC sem dependência externa, compartilhadas pelo instalador e
//! pelo servidor.

/// 2024-01-01 a 2100-01-01, em segundos.
const REPAIRED_RANGE: std::ops::Range<i64> = 1_704_067_200..4_102_444_800;

/// Formata um instante Unix (segundos) como `AAAA-MM-DDTHH:MM:SSZ` em UTC.
pub fn format_iso8601_utc(unix_seconds: i64) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let secs_of_day = unix_seconds.rem_euclid(86_400);
    let (hour, minute, second) = (
        secs_of_day / 3600,
        (secs_of_day % 3600) / 60,
        secs_of_day % 60,
    );
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z",
        year = year,
        month = month,
        day = day,
        hour = hour,
        minute = minute,
        second = second
    )
}

/// Valida e normaliza um timestamp ISO-8601 UTC. Datas fora do calendário são
/// descartadas. Valores gravados por engano com milissegundos tratados como
/// segundos (ex.: ano 58951) voltam ao instante real, desde que o resultado caia
/// na época em que o ATRIUM existe (2024 a 2100).
pub fn sanitize_iso8601_utc(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let (year, seconds) = parse_iso8601_utc_to_unix(trimmed)?;
    if (1970..=9999).contains(&year) {
        return Some(format_iso8601_utc(seconds));
    }
    let repaired = seconds / 1000;
    (year > 9999 && REPAIRED_RANGE.contains(&repaired)).then(|| format_iso8601_utc(repaired))
}

fn parse_iso8601_utc_to_unix(raw: &str) -> Option<(i64, i64)> {
    let (date, time) = raw.strip_suffix('Z')?.split_once('T')?;
    let (year_text, month_text, day_text) = {
        let mut parts = date.split('-');
        let year = parts.next()?;
        let month = parts.next()?;
        let day = parts.next()?;
        if parts.next().is_some() || year.is_empty() || month.len() != 2 || day.len() != 2 {
            return None;
        }
        (year, month, day)
    };
    // Seis dígitos cobrem 2100 com milissegundos lidos como segundos (ano ~132 mil).
    if year_text.len() > 6 || !year_text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i64 = year_text.parse().ok()?;
    let month: i64 = month_text.parse().ok()?;
    let day: i64 = day_text.parse().ok()?;
    if !time
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b':' | b'.'))
        || time.find(':') != Some(2)
        || time.get(5..6) != Some(":")
    {
        return None;
    }
    let mut time_parts = time.split(':');
    let hour: i64 = time_parts.next()?.parse().ok()?;
    let minute: i64 = time_parts.next()?.parse().ok()?;
    let second_part = time_parts.next()?;
    if time_parts.next().is_some() {
        return None;
    }
    let second_text = second_part.split('.').next()?;
    if second_text.len() != 2 {
        return None;
    }
    let second: i64 = second_text.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let days = days_from_civil(year, month as u32, day as u32);
    if civil_from_days(days) != (year, month as u32, day as u32) {
        return None;
    }
    Some((year, days * 86_400 + hour * 3_600 + minute * 60 + second))
}

/// Algoritmo civil inverso (Howard Hinnant, domínio público).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 {
        i64::from(month) - 3
    } else {
        i64::from(month) + 9
    };
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Algoritmo civil a partir de dias desde 1970-01-01 (Howard Hinnant, domínio público).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(test)]
mod tests {
    use super::{format_iso8601_utc, sanitize_iso8601_utc};

    #[test]
    fn ano_absurdo_e_descartado_sem_estourar() {
        for year in ["9223372036854775807", "99999999999", "10000000"] {
            let raw = format!("{year}-01-01T00:00:00Z");
            assert_eq!(sanitize_iso8601_utc(&raw), None, "{raw}");
        }
    }

    #[test]
    fn epoch_e_bissexto() {
        assert_eq!(format_iso8601_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_iso8601_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_iso8601_utc(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn sanitiza_valor_valido_e_corrige_ano_absurdo_de_milissegundos() {
        assert_eq!(
            sanitize_iso8601_utc("2026-12-24T12:30:00Z").as_deref(),
            Some("2026-12-24T12:30:00Z")
        );

        // O valor com milissegundos tratados como segundos gera um ano enorme;
        // ao salvar/ler, converte de volta para o instante real.
        let real_seconds = 1_765_000_000_i64;
        let buggy = format_iso8601_utc(real_seconds * 1000);
        assert_eq!(buggy, "57900-08-16T17:46:40Z");
        let repaired = sanitize_iso8601_utc(&buggy).expect("repara valor");
        assert_eq!(repaired, format_iso8601_utc(real_seconds));
        assert_eq!(repaired, "2025-12-06T05:46:40Z");

        for invalid in [
            "",
            "2026-13-01T00:00:00Z",
            "2026-02-31T00:00:00Z",
            "2026-01-01T25:00:00Z",
            "2026-01-01T00:00:00",
            "10000-01-01T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "+026-01-01T00:00:00Z",
            "2026-01-01T0:00:00Z",
            "abc",
        ] {
            assert_eq!(sanitize_iso8601_utc(invalid), None, "{invalid}");
        }
    }
}
