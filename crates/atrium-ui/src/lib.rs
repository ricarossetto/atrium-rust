//! Interface do ATRIUM em Rust, compilada para WebAssembly (escopo Basic).
//!
//! Telas: Dashboard, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos,
//! Cálculos e Integrações/Fontes. O conteúdo específico de DOM deve ser
//! compilado apenas para `wasm32`; a lógica de estado/visualização é testável
//! no host.

/// Nome lógico do crate, usado em diagnósticos.
pub const CRATE_NAME: &str = "atrium-ui";
