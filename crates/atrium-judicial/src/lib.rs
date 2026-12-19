//! Integrações judiciais somente leitura do ATRIUM em Rust.
//!
//! Porta parsers e normalizadores de DJEN, DataJud, eproc (chave pública), PJe
//! e Domicílio Eletrônico (PDPJ), com transporte HTTP(S) concreto somente
//! leitura em [`http::ConcreteHttpClient`] (TLS verificado, allowlist, limite
//! de corpo, timeouts, redirects validados e retry/backoff limitado). Nenhuma
//! operação de escrita, ciência ou prática de ato em portal é permitida.
//!
//! Os helpers de mascaramento local de sigilo ficam em [`secrecy`] e devem ser
//! substituídos pela autoridade de privacidade do `atrium-core` na integração.

#![forbid(unsafe_code)]

pub mod a1;
pub mod cnj;
pub mod collector_runner;
pub mod datajud;
pub mod dates;
pub mod djen;
pub mod domicilio;
pub mod eproc;
pub mod error;
pub mod hash;
pub mod http;
pub mod identities;
pub mod pje;
pub mod secrecy;
pub mod sidecar;
pub mod text;

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-judicial";

pub use error::{redact_secrets, sanitize_error_message, JudicialError};
