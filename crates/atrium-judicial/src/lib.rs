//! Integrações judiciais somente leitura do ATRIUM em Rust.
//!
//! Porta parsers e normalizadores de DJEN, DataJud, eproc (chave pública), PJe
//! e Domicílio Eletrônico (PDPJ). Nenhuma operação de escrita, ciência ou
//! prática de ato em portal é permitida.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-judicial";
