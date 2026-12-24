//! Instantes Unix e ISO 8601 UTC usados nas respostas do servidor.
//!
//! A formatação e a validação ficam em `atrium_installer::timestamp`, para que o
//! estado da instalação e a API tratem datas pela mesma regra.

pub use atrium_installer::timestamp::{format_iso8601_utc, sanitize_iso8601_utc};

/// Segundos desde a época Unix no momento atual.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}
