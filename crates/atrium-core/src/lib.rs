//! Núcleo de domínio e contratos compartilhados do ATRIUM em Rust.
//!
//! Este crate concentra o modelo de estado e as regras de domínio portadas do
//! ATRIUM Senda: processos, publicações, tarefas, contatos, agenda, cálculos
//! salvos, numeração CNJ, privacidade/merge, busca full-text e validação do
//! estado (schema 12). Não faz rede, disco nem efeitos colaterais.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-core";
