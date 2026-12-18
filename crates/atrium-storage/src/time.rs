//! Relógio, formatação ISO 8601 UTC e utilidades de timestamp.
//!
//! O armazenamento não lê o relógio diretamente em regras de negócio: o
//! chamador pode injetar um [`StorageClock`] (útil para testes determinísticos
//! de migração, backup e quarentena). O relógio padrão usa `SystemTime`.

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Fonte de tempo do armazenamento (milissegundos desde a época Unix).
pub trait StorageClock: Send + Sync {
    /// Instante atual em milissegundos desde 1970-01-01T00:00:00Z.
    fn now_ms(&self) -> i64;
}

/// Relógio do sistema operacional.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl StorageClock for SystemClock {
    fn now_ms(&self) -> i64 {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(duration) => i64::try_from(duration.as_millis()).unwrap_or(i64::MAX),
            Err(_) => 0,
        }
    }
}

/// Relógio fixo para testes e execuções determinísticas.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedClock {
    /// Milissegundos desde a época Unix.
    pub now_ms: i64,
}

impl FixedClock {
    /// Cria o relógio fixo no instante informado.
    pub fn new(now_ms: i64) -> Self {
        Self { now_ms }
    }

    /// Cria o relógio fixo a partir de um ISO 8601 UTC.
    pub fn from_iso(iso: &str) -> Option<Self> {
        atrium_core::calendar::parse_iso_timestamp_ms(iso).map(Self::new)
    }
}

impl StorageClock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.now_ms
    }
}

/// Formata milissegundos Unix em ISO 8601 UTC com precisão de milissegundos
/// (`2026-01-01T00:00:00.000Z`), igual a `new Date(ms).toISOString()`.
pub fn format_iso8601_ms(ms: i64) -> String {
    const DAY_MS: i64 = 86_400_000;
    let days = ms.div_euclid(DAY_MS);
    let remainder = ms.rem_euclid(DAY_MS);
    let date = atrium_core::calendar::serial_to_date(days);
    let hour = remainder / 3_600_000;
    let minute = (remainder % 3_600_000) / 60_000;
    let second = (remainder % 60_000) / 1_000;
    let milli = remainder % 1_000;
    format!("{date}T{hour:02}:{minute:02}:{second:02}.{milli:03}Z")
}

/// Converte um instante ISO 8601 em milissegundos Unix, quando reconhecido.
pub fn parse_iso8601_ms(iso: &str) -> Option<i64> {
    atrium_core::calendar::parse_iso_timestamp_ms(iso)
}

/// Versão do ISO 8601 adequada a nomes de arquivo (substitui `:` e `.` por
/// `-`), como `new Date().toISOString().replace(/[:.]/g, '-')` no Senda.
pub fn timestamp_slug(iso: &str) -> String {
    iso.replace([':', '.'], "-")
}

/// Instante atual em ISO 8601 UTC para o relógio informado.
pub fn now_iso8601(clock: &dyn StorageClock) -> String {
    format_iso8601_ms(clock.now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formata_instantes_conhecidos() {
        assert_eq!(format_iso8601_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_iso8601_ms(1_767_225_600_123),
            "2026-01-01T00:00:00.123Z"
        );
        assert_eq!(
            format_iso8601_ms(1_767_225_599_999),
            "2025-12-31T23:59:59.999Z"
        );
        assert_eq!(
            timestamp_slug("2026-01-01T00:00:00.000Z"),
            "2026-01-01T00-00-00-000Z"
        );
        assert_eq!(
            parse_iso8601_ms("2026-01-01T00:00:00.123Z"),
            Some(1_767_225_600_123)
        );
    }

    #[test]
    fn relogio_fixo_e_iso() {
        let clock = FixedClock::from_iso("2026-01-01T00:00:00.000Z").expect("iso válido");
        let iso = now_iso8601(&clock);
        assert_eq!(iso, "2026-01-01T00:00:00.000Z");
        assert!(SystemClock.now_ms() > 0);
    }
}
