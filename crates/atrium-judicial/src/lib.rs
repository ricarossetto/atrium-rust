//! Integrações judiciais somente leitura do ATRIUM em Rust.
//!
//! Porta parsers e normalizadores de DJEN, DataJud, eproc (chave pública), PJe
//! e Domicílio Eletrônico (PDPJ). Nenhuma operação de escrita, ciência ou
//! prática de ato em portal é permitida.

pub mod cnj;
pub mod dates;
pub mod error;
pub mod hash;
pub mod http;
pub mod text;

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-judicial";

pub use error::{redact_secrets, sanitize_error_message, JudicialError};
