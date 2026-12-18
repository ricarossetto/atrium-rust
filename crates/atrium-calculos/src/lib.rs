//! Cálculos jurídicos do ATRIUM em Rust.
//!
//! Porta os cálculos do ATRIUM Senda conforme `specs/calculations*.md`:
//! Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de contribuição.
//! Aritmética decimal exata, datas de calendário e memória de cálculo auditável.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-calculos";
