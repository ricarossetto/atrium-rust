//! Interface do ATRIUM em Rust, compilada para WebAssembly (escopo Basic).
//!
//! Telas: Visão geral, Processos, Publicações, Tarefas/Kanban, Agenda, Contatos,
//! Financeiro, Cálculos e Integrações/Fontes. O conteúdo específico de DOM deve ser
//! compilado apenas para `wasm32`; a lógica de estado/visualização é testável
//! no host.
//!
//! Arquitetura:
//! - [`model`]: entidades, regras puras de apresentação/formatação, cálculo
//!   demonstrativo e dados sintéticos;
//! - [`state`]: store único (`App`) com fluxo unidirecional e transições;
//! - [`render`]: função pura `App -> HTML` (shell + 9 telas);
//! - [`api`]: DTOs e mapeamento de erros HTTP (401/403/409/5xx);
//! - [`qr`]: geração SVG e decodificação pure-Rust de QR Code (host e `wasm32`);
//! - `wasm`: entrada `wasm-bindgen`, fetch de `/api/...` e delegação de eventos
//!   (somente em `target_arch = "wasm32"`).

pub mod api;
pub mod cadastros;
pub mod model;
pub mod qr;
pub mod render;
pub mod state;

#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// Nome lógico do crate, usado em diagnósticos.
pub const CRATE_NAME: &str = "atrium-ui";
