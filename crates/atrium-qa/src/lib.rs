//! Infraestrutura de QA do workspace `atrium-rust`: geradores determinísticos,
//! fixture de estáticos e apoio aos binários `qa-fuzz`/`qa-bench`.
//!
//! Este crate complementa (não substitui) os testes de cada crate: aqui ficam
//! testes de propriedades com `proptest`, um harness de fuzz determinístico
//! (sem `libfuzzer`) e microbenchmarks com `std::time::Instant`. Só APIs
//! públicas de `atrium-security`, `atrium-server`, `atrium-core`,
//! `atrium-storage`, `atrium-calculos`, `atrium-judicial` e `atrium-ui` são
//! usadas, sempre com dados sintéticos.
//!
//! Documentação de uso, cobertura e lacunas: `crates/atrium-qa/README.md`.

#![forbid(unsafe_code)]

pub mod corpus;
pub mod rng;
pub mod static_fixture;
pub mod wave2_fixtures;
pub mod wave3_fixtures;
pub mod wave4_fixtures;

pub use rng::DeterministicRng;
pub use static_fixture::StaticFixture;

/// Resultado de uma checagem de QA: `Ok(())` ou a descrição da falha.
pub type CheckResult = Result<(), String>;
