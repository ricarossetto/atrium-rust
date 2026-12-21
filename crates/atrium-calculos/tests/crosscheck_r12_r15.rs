//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classe 9 — Limites em `atrium-calculos`).

use atrium_calculos::calendar::{add_days_iso_lc142, periods_in_range, previous_periods_between};
use atrium_calculos::civel::CivelDeps;
use atrium_calculos::civel_correcao::{compute_correcao_chain, CorrecaoChainInput};
use atrium_calculos::trabalhista::{build_trabalhista_calculation, TrabalhistaInput};
use std::time::Instant;

#[test]
fn classe9_trabalhista_rejeita_anos_fora_da_faixa_e_intervalo_excessivo() {
    let out_of_range = TrabalhistaInput {
        salario: "3000.00".into(),
        admissao: "0001-01-01".into(),
        desligamento: "9998-12-31".into(),
        tipo_desligamento: "sem_justa_causa".into(),
        dias_trabalhados: Some(30),
        aviso: None,
        ferias_vencidas: None,
        saldo_fgts: None,
        descontos: None,
        tributacao: None,
    };
    let start = Instant::now();
    assert!(build_trabalhista_calculation(&out_of_range).is_err());
    assert!(start.elapsed().as_millis() < 200);

    // Dentro de 1900..=2100 mas excedendo MAX_MONTH_SPAN (1200 meses = 100 anos).
    let huge_span = TrabalhistaInput {
        salario: "3000.00".into(),
        admissao: "1910-01-01".into(),
        desligamento: "2050-01-01".into(),
        tipo_desligamento: "sem_justa_causa".into(),
        dias_trabalhados: Some(30),
        aviso: None,
        ferias_vencidas: None,
        saldo_fgts: None,
        descontos: None,
        tributacao: None,
    };
    assert!(build_trabalhista_calculation(&huge_span).is_err());
}

#[test]
fn classe9_calendar_periods_e_add_days_lc142_impem_faixa_e_o1() {
    assert!(periods_in_range("1800-01", "1800-02").is_err());
    assert!(periods_in_range("2101-01", "2101-02").is_err());
    assert!(periods_in_range("1900-01", "2050-01").is_err());
    assert!(previous_periods_between("1800-01", "1800-05").is_err());
    assert!(previous_periods_between("1900-01", "2050-01").is_err());
    assert_eq!(
        periods_in_range("2025-01", "2025-03").expect("ok"),
        vec!["2025-01", "2025-02", "2025-03"]
    );

    assert_eq!(
        add_days_iso_lc142("2024-02-28", 2).expect("bissexto"),
        "2024-03-01"
    );
    assert_eq!(
        add_days_iso_lc142("2024-03-01", -2).expect("reverso"),
        "2024-02-28"
    );
    let started = Instant::now();
    assert!(add_days_iso_lc142("2025-01-01", 10_000_000).is_err());
    assert!(add_days_iso_lc142("2025-01-01", i64::MAX).is_err());
    assert!(add_days_iso_lc142("1900-01-01", -1).is_err());
    assert!(add_days_iso_lc142("2100-12-31", 1).is_err());
    assert!(
        started.elapsed().as_millis() < 100,
        "add_days_iso_lc142 deve ser O(1)"
    );
}

struct NoopDeps;
impl CivelDeps for NoopDeps {}

#[test]
fn classe9_civel_correcao_rejeita_faixa_e_span_excessivos() {
    let deps = NoopDeps;
    let out_of_range = CorrecaoChainInput {
        serie: "ipca",
        data_inicial: "1800-01-01",
        data_final: "1801-01-01",
        pro_rata: false,
        expurgar_deflacao: false,
    };
    assert!(compute_correcao_chain(&out_of_range, &deps).is_err());

    let huge_span = CorrecaoChainInput {
        serie: "ipca",
        data_inicial: "1900-01-01",
        data_final: "2050-01-01",
        pro_rata: false,
        expurgar_deflacao: false,
    };
    assert!(compute_correcao_chain(&huge_span, &deps).is_err());
}
