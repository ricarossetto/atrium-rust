//! Cálculos jurídicos do ATRIUM em Rust.
//!
//! Porta os cálculos do ATRIUM Senda conforme `specs/calculations*.md`:
//! Cível/Financeira, Trabalhista, Previdenciário/CNIS e tempo de contribuição.
//! Aritmética decimal exata, datas de calendário e memória de cálculo auditável.
//!
//! Justificativa de `expect` em produção: as únicas ocorrências são a compilação
//! de expressões regulares literais constantes em `OnceLock`; o padrão é fixo no
//! código e coberto pelos testes, nunca vem de entrada do usuário.

/// Nome lógico do crate, usado em diagnósticos e na rota `/api/version`.
pub const CRATE_NAME: &str = "atrium-calculos";

pub mod calendar;
pub mod civel;
pub mod civel_amortizacao;
pub mod civel_correcao;
pub mod civel_htm_import;
pub mod civel_juros_tvm;
pub mod civel_reajuste;
pub mod civel_sfh;
pub mod cnis;
pub mod cnis_extrato;
pub mod cnis_oficial;
pub mod cnis_pdf;
pub mod cnis_planilha;
pub mod cnis_xlsx;
pub mod conferencia_indices;
pub mod dados;
pub mod decimal;
pub mod fabrica;
pub mod indices;
pub mod lc142;
pub mod lc142_overlays;
pub mod lc142_persistence;
pub mod lc142_profile;
pub mod lc142_snapshot;
pub mod lc142_snapshot_source;
pub mod limits;
pub mod memorial;
pub mod pcd;
pub mod pensao;
pub mod persistence;
pub mod plural;
pub mod previdenciario;
pub mod projecao;
pub mod qualidade_segurado;
pub mod regimes;
pub mod retorno;
mod sha256;
pub mod source;
pub mod tabelas;
pub mod tabelas_atualizacao;
pub mod tempo_contribuicao;
pub mod trabalhista;
pub mod transicoes;
pub mod tribunais;
