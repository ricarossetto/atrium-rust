//! Persistência do ATRIUM em Rust.
//!
//! Implementa escrita atômica do app-state JSON (temp + fsync + rename),
//! revisão otimista com conflito 409, backups `.atrium-backup` compatíveis com
//! o schema 12 do Senda, migrações determinísticas 1→12 e recuperação.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-storage";
