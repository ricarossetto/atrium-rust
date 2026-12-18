//! Servidor HTTP do ATRIUM em Rust (axum + tokio).
//!
//! Expõe as rotas equivalentes do ATRIUM Senda (`/api/health`, `/api/version`,
//! autenticação, `/api/state`, etc.), CSP e estáticos com allowlist.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-server";
