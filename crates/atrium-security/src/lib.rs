//! Primitivas de segurança do ATRIUM em Rust.
//!
//! Cobre AES-256-GCM e envelopes de estado/documento/credencial, revisão
//! base64url, sessão/CSRF, TOTP RFC 6238 anti-replay, RBAC, throttle de
//! autenticação persistido e lock de instância por diretório de dados.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-security";
