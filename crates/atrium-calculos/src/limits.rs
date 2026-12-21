//! Limites defensivos compartilhados dos motores de cálculo.
//!
//! Protegem CPU e memória contra explosão exponencial de dígitos BigInt,
//! janelas seculares extremas e payloads abusivos via HTTP.

/// Percentual máximo aceito para taxas de juros e encargos (10.000%).
pub const MAX_RATE_PCT: i64 = 10_000;

/// Percentual máximo aceito para taxas diárias compostas (`dia_365`/`dia_360`).
pub const MAX_DAILY_RATE_PCT: i64 = 100;

/// Número máximo de períodos (`nper`) aceito em solvers financeiros.
pub const MAX_NPER: i64 = 6_000;

/// Janela máxima de meses iterada em cálculos de juros ou tempo de contribuição (100 anos).
pub const MAX_MONTH_SPAN: usize = 1_200;

/// Quantidade máxima de itens ou vínculos por requisição de cálculo.
pub const MAX_CALC_ITEMS: usize = 500;

/// Ano mínimo aceito na faixa operacional de datas de cálculo.
pub const MIN_OPERATIONAL_YEAR: i32 = 1900;

/// Ano máximo aceito na faixa operacional de datas de cálculo.
pub const MAX_OPERATIONAL_YEAR: i32 = 2100;

/// Expoente/grau absoluto máximo aceito em `pow_int` e `nth_root`.
pub const MAX_POW_EXPONENT: i64 = 1_200;

/// Limite máximo de bits no inteiro escalado `BigInt` durante exponenciação/composto.
pub const MAX_DECIMAL_BITS: u64 = 4_096;
