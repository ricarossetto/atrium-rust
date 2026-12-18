//! Testes de propriedades e invariantes de `atrium-calculos`.
//!
//! Cobrem aritmética decimal exata (parse/format roundtrip), funções de
//! calendário com entradas arbitrárias (nunca pânico), fator previdenciário
//! (alfa por sexo, sem o acréscimo artificial de 5 anos) e um smoke de
//! Cível/LC142. Somente dados sintéticos, sem rede.

use atrium_calculos::calendar::{
    add_days, add_days_iso_lc142, add_years, assert_period_value, covered_competences,
    days_between, days_in_month, derive_publication_date, duration_from_days, duration_until,
    is_business_day, is_national_holiday, is_valid_competence_lc142, is_valid_iso_date, is_weekend,
    merge_periods, month_after, month_before, month_fractions, next_business_day,
    next_competence_lc142, parse_competence_lc142, parse_iso_date_lc142, parts_from_iso,
    period_days_30_360, periods_in_range, previous_periods_between, salary_days_30_360,
};
use atrium_calculos::decimal::{
    add, div, mul, parse_dec, sub, to_money_string, Decimal, RoundingMode,
};
use atrium_calculos::lc142::{calculate_case, parse_rule_policy};
use atrium_calculos::retorno::fator_previdenciario;
use proptest::prelude::*;
use serde_json::json;

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=64).prop_map(|chars| chars.into_iter().collect())
}

fn arb_decimal_text() -> impl Strategy<Value = String> {
    (
        any::<bool>(),
        0i64..=1_000_000_000,
        proptest::collection::vec(0u8..=9, 0..=18),
    )
        .prop_map(|(negative, integer, fraction)| {
            let sign = if negative { "-" } else { "" };
            let fraction: String = fraction
                .iter()
                .map(|digit| char::from(b'0' + digit))
                .collect();
            if fraction.is_empty() {
                format!("{sign}{integer}")
            } else {
                format!("{sign}{integer}.{fraction}")
            }
        })
}

fn arb_sexo() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("masculino".to_string()),
        Just("feminino".to_string()),
        arb_text(),
    ]
}

fn arb_expectativa() -> impl Strategy<Value = String> {
    prop_oneof![Just("24".to_string()), Just("25.5".to_string()), arb_text(),]
}

fn arb_periods() -> impl Strategy<Value = Vec<(String, String)>> {
    proptest::collection::vec((arb_text(), arb_text()), 0..=4)
}

// ----- Decimal -----

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn decimal_parse_format_roundtrip(text in arb_decimal_text()) {
        let value = parse_dec(&text)
            .map_err(|error| TestCaseError::fail(format!("{text:?} deveria parsear: {error}")))?;
        // O formato completo de 18 casas reparseia para o mesmo valor.
        let full = value
            .to_fixed_string(18, RoundingMode::HalfUp)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let reparsed = parse_dec(&full)
            .map_err(|error| TestCaseError::fail(format!("{full:?}: {error}")))?;
        prop_assert!(value.eq_dec(&reparsed), "{text} -> {full} divergiu");

        // Formato brasileiro de 2 casas volta ao valor arredondado.
        let br = value
            .format_br(2, RoundingMode::HalfUp)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        let plain = br.replace('.', "").replace(',', ".");
        let from_br = parse_dec(&plain)
            .map_err(|error| TestCaseError::fail(format!("{br:?}: {error}")))?;
        let rounded = value
            .round_to(2, RoundingMode::HalfUp)
            .map_err(|error| TestCaseError::fail(error.to_string()))?;
        prop_assert!(from_br.eq_dec(&rounded), "{br} não volta ao arredondado");

        // Determinismo de formatação.
        prop_assert_eq!(&to_money_string(&value), &to_money_string(&value));
    }

    #[test]
    fn decimal_parse_nunca_panica(text in arb_text()) {
        if let Ok(value) = parse_dec(&text) {
            let _ = value.to_fixed_string(0, RoundingMode::HalfUp);
            let _ = value.to_fixed_string(18, RoundingMode::HalfEven);
            let _ = value.to_fixed_string(19, RoundingMode::HalfDown);
            let _ = value.format_br(2, RoundingMode::HalfUp);
            let _ = value.to_cents(RoundingMode::HalfUp);
            let _ = value.to_f64();
        }
    }
}

#[test]
fn decimal_exato_para_dinheiro() {
    let um_decimo = parse_dec("0.1").expect("0.1");
    let dois_decimos = parse_dec("0.2").expect("0.2");
    let soma = add(&um_decimo, &dois_decimos);
    assert!(soma.eq_dec(&parse_dec("0.3").expect("0.3")));
    assert_eq!(to_money_string(&soma), "0.30");

    let produto = mul(
        &parse_dec("10.5").expect("10.5"),
        &parse_dec("3").expect("3"),
    );
    assert_eq!(to_money_string(&produto), "31.50");

    let diferenca = sub(
        &parse_dec("100").expect("100"),
        &parse_dec("99.99").expect("99.99"),
    );
    assert_eq!(to_money_string(&diferenca), "0.01");

    assert!(div(&um_decimo, &Decimal::zero()).is_err());
    assert_eq!(to_money_string(&Decimal::zero()), "0.00");
}

// ----- Calendário -----

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn calendar_nunca_panica_com_strings_arbitrarias(
        text in arb_text(),
        other in arb_text(),
        days in -500i64..=500,
        periods in arb_periods(),
    ) {
        let _ = parts_from_iso(&text, &other);
        let _ = month_before(&text);
        let _ = month_after(&text);
        let _ = assert_period_value(&text, &other);
        let _ = add_days(&text, days);
        let _ = add_years(&text, days);
        let _ = days_between(&text, &other);
        let _ = days_in_month(&text);
        let _ = month_fractions(&text, &other);
        let _ = periods_in_range(&text, &other);
        let _ = previous_periods_between(&text, &other);
        let _ = is_weekend(&text);
        let _ = is_national_holiday(&text);
        let _ = is_business_day(&text);
        let _ = next_business_day(&text);
        let _ = derive_publication_date(&text);
        let _ = parse_iso_date_lc142(&text);
        let _ = is_valid_iso_date(&text);
        let _ = parse_competence_lc142(&text);
        let _ = is_valid_competence_lc142(&text);
        let _ = next_competence_lc142(&text);
        let _ = add_days_iso_lc142(&text, days);
        let _ = period_days_30_360(&text, &other);
        let _ = merge_periods(&periods);
        let _ = duration_until(&periods, &text);
        let _ = salary_days_30_360(&periods, &text);
        let _ = covered_competences(&periods);
    }

    #[test]
    fn fator_previdenciario_nunca_panica(
        sexo in arb_sexo(),
        idade in any::<f64>(),
        meses in any::<i64>(),
        expectativa in arb_expectativa(),
    ) {
        if let Ok(factor) = fator_previdenciario(&sexo, idade, meses, Some(&expectativa)) {
            prop_assert!(factor.alfa == "0.26" || factor.alfa == "0.31");
            prop_assert_eq!(factor.acrescimo_mulher_anos, 0.0);
            prop_assert_eq!(
                &factor.tempo_contribuicao_anos,
                &factor.tempo_contribuicao_efetivo_anos
            );
            if sexo == "feminino" {
                prop_assert_eq!(factor.alfa.as_str(), "0.26");
            }
            if sexo == "masculino" {
                prop_assert_eq!(factor.alfa.as_str(), "0.31");
            }
        }
        let _ = fator_previdenciario(&sexo, idade, meses, None);
    }
}

#[test]
fn calendar_datas_validas_conhecidas() {
    assert!(parts_from_iso("2024-02-29", "data").is_ok());
    assert!(parts_from_iso("2023-02-29", "data").is_err());
    assert_eq!(month_before("2024-01").expect("janeiro"), "2023-12");
    assert_eq!(month_after("2024-12").expect("dezembro"), "2025-01");
    assert_eq!(add_days("2024-02-28", 1).expect("bissexto"), "2024-02-29");
    assert_eq!(days_between("2024-01-01", "2024-01-31").expect("dias"), 30);
    assert_eq!(days_in_month("2024-02").expect("fevereiro"), 29);
    assert_eq!(
        duration_from_days(400),
        atrium_calculos::calendar::Duration30_360 {
            days_30_360: 400,
            years: 1,
            months: 1,
            days: 10,
        }
    );
}

// ----- Fator previdenciário -----

#[test]
fn fator_previdenciario_alfa_por_sexo_sem_acrescimo_de_cinco_anos() {
    let mulher = fator_previdenciario("feminino", 60.0, 360, Some("24")).expect("mulher");
    assert_eq!(mulher.alfa, "0.26");
    assert_eq!(mulher.fator, "0.5454");
    assert_eq!(mulher.tempo_contribuicao_anos, "30.0000");
    assert_eq!(mulher.tempo_contribuicao_efetivo_anos, "30.0000");
    assert_eq!(mulher.acrescimo_mulher_anos, 0.0);
    assert!(!mulher.avisos.iter().any(|aviso| aviso.contains("5 anos")));

    let homem = fator_previdenciario("masculino", 55.0, 420, Some("25")).expect("homem");
    assert_eq!(homem.alfa, "0.31");
    assert_eq!(homem.fator, "0.7198");
    assert_eq!(homem.tempo_contribuicao_anos, "35.0000");
    assert_eq!(homem.tempo_contribuicao_efetivo_anos, "35.0000");
    assert_eq!(homem.acrescimo_mulher_anos, 0.0);
    assert_eq!(homem.formula, "(Tc × a / Es) × [1 + (Id + Tc × a) / 100]");

    // O alfa depende do sexo também em outras combinações.
    let mulher_outra = fator_previdenciario("feminino", 55.0, 300, Some("25")).expect("mulher");
    assert_eq!(mulher_outra.alfa, "0.26");
    assert_eq!(mulher_outra.tempo_contribuicao_efetivo_anos, "25.0000");
    let homem_outro = fator_previdenciario("masculino", 60.0, 360, Some("24")).expect("homem");
    assert_eq!(homem_outro.alfa, "0.31");
    assert_eq!(homem_outro.fator, "0.6560");

    // Entradas inválidas são erros determinísticos, nunca pânico.
    assert!(fator_previdenciario("outro", 55.0, 420, Some("25")).is_err());
    assert!(fator_previdenciario("masculino", 55.0, 420, Some("0")).is_err());
    assert!(fator_previdenciario("masculino", f64::NAN, 420, Some("25")).is_err());
    assert!(fator_previdenciario("masculino", 55.0, -1, Some("25")).is_err());
}

// ----- Cível/LC142 smoke -----

#[test]
fn civel_e_lc142_smoke_sem_panico() {
    for case in [
        json!({}),
        json!({ "itens": [] }),
        json!({ "itens": [{ "especie": "debito", "valor": "100,00" }] }),
        json!({ "options": { "rule_policy": "{ não é json" } }),
        json!({ "options": { "rule_policy": "{\"lc142\": {}}" } }),
    ] {
        // O contrato pode aceitar ou recusar, mas nunca entrar em pânico.
        let _ = calculate_case(&case);
    }
    assert!(parse_rule_policy(Some(&json!("{ não json"))).is_err());
    assert!(parse_rule_policy(Some(&json!(42))).is_ok());
    // Determinismo: a mesma entrada produz o mesmo resultado.
    let case = json!({ "itens": [{ "especie": "debito", "valor": "100,00" }] });
    assert_eq!(calculate_case(&case), calculate_case(&case));
}
