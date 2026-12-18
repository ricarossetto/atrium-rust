use atrium_calculos::calendar::*;
use atrium_calculos::dados::INPC_FONTE;
use atrium_calculos::decimal::*;
use atrium_calculos::indices::*;
use atrium_calculos::regimes::*;
use atrium_calculos::tabelas::*;
use atrium_calculos::tabelas_atualizacao::*;
use num_bigint::BigInt;
use proptest::prelude::*;

fn dec(value: &str) -> Decimal {
    parse_dec(value).expect("decimal de teste")
}

#[test]
fn decimal_basics_and_rounding() {
    assert_eq!(DECIMAL_SCALE, 18);
    assert_eq!(
        to_fixed_string(&add(&dec("0.1"), &dec("0.2")), 1, RoundingMode::HalfUp).unwrap(),
        "0.3"
    );
    assert_eq!(
        to_fixed_string(&add(&dec("0.1"), &dec("0.2")), 18, RoundingMode::HalfUp).unwrap(),
        "0.300000000000000000"
    );
    assert_eq!(
        to_fixed_string(
            &sub(&dec("1"), &dec("0.999999999999999999")),
            18,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "0.000000000000000001"
    );
    assert_eq!(
        to_fixed_string(&dec("1.005"), 2, RoundingMode::HalfUp).unwrap(),
        "1.01"
    );
    assert_eq!(
        to_fixed_string(&dec("1.005"), 2, RoundingMode::HalfEven).unwrap(),
        "1.00"
    );
    assert_eq!(
        to_fixed_string(&dec("2.675"), 2, RoundingMode::HalfUp).unwrap(),
        "2.68"
    );
    assert_eq!(
        to_fixed_string(&dec("2.5"), 0, RoundingMode::HalfEven).unwrap(),
        "2"
    );
    assert_eq!(
        to_fixed_string(&dec("3.5"), 0, RoundingMode::HalfEven).unwrap(),
        "4"
    );
    assert_eq!(
        to_fixed_string(&dec("0.125"), 2, RoundingMode::HalfEven).unwrap(),
        "0.12"
    );
    assert_eq!(
        to_fixed_string(&dec("0.135"), 2, RoundingMode::HalfEven).unwrap(),
        "0.14"
    );
    assert_eq!(
        to_fixed_string(&dec("2.5000001"), 0, RoundingMode::HalfEven).unwrap(),
        "3"
    );
    assert_eq!(
        to_fixed_string(&dec("-1.005"), 2, RoundingMode::HalfEven).unwrap(),
        "-1.00"
    );
    assert_eq!(
        to_fixed_string(
            &mul(&dec("1234.56"), &dec("1.0035")),
            5,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1238.88096"
    );
    assert_eq!(
        to_fixed_string(&div(&dec("1"), &dec("3")).unwrap(), 6, RoundingMode::HalfUp).unwrap(),
        "0.333333"
    );
    assert_eq!(
        to_fixed_string(&div(&dec("2"), &dec("3")).unwrap(), 6, RoundingMode::HalfUp).unwrap(),
        "0.666667"
    );
    assert!(div(&dec("10"), &dec("0")).is_err());
    assert_eq!(
        format_br(&dec("1,5"), 2, RoundingMode::HalfUp).unwrap(),
        "1,50"
    );
    assert_eq!(
        to_fixed_string(&dec("0.0000000000000000005"), 18, RoundingMode::HalfUp).unwrap(),
        "0.000000000000000001"
    );
    assert!(parse_dec("1,2,3").is_err());
    assert!(parse_dec("abc").is_err());
    assert!(parse_dec("").is_err());
    assert!(parse_dec("3.").is_err());
    assert!(parse_dec(&"9".repeat(49)).is_err());
    assert!(parse_dec("1e-7").is_err());
    assert_eq!(
        dec("2.675").to_cents(RoundingMode::HalfUp).unwrap(),
        BigInt::from(268)
    );
    assert_eq!(money_from_cents(&BigInt::from(268)), "2.68");
    assert_eq!(
        format_br(&dec("1234567.891"), 2, RoundingMode::HalfUp).unwrap(),
        "1.234.567,89"
    );
    assert_eq!(
        format_br(&dec("-45.5"), 2, RoundingMode::HalfUp).unwrap(),
        "-45,50"
    );
    assert_eq!(
        format_br(&dec("-0.001"), 2, RoundingMode::HalfUp).unwrap(),
        "0,00"
    );
    assert_eq!(
        to_fixed_string(&neg(&dec("12.5")), 2, RoundingMode::HalfUp).unwrap(),
        "-12.50"
    );
    assert_eq!(
        to_fixed_string(&abs(&dec("-12.5")), 2, RoundingMode::HalfUp).unwrap(),
        "12.50"
    );
    assert!(dec("2").lt(&dec("10")));
    assert_eq!(dec("1.000").cmp_dec(&dec("1")), std::cmp::Ordering::Equal);
    assert_eq!(
        to_fixed_string(&min(&dec("2"), &dec("3")), 2, RoundingMode::HalfUp).unwrap(),
        "2.00"
    );
    assert_eq!(
        to_fixed_string(&max(&dec("2"), &dec("3")), 2, RoundingMode::HalfUp).unwrap(),
        "3.00"
    );
    assert_eq!(
        to_fixed_string(
            &sum_dec(&[dec("0.1"), dec("0.2"), dec("0.3")]),
            1,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "0.6"
    );
    assert_eq!(
        to_fixed_string(
            &factor_from_percent(&dec("1")).unwrap(),
            4,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1.0100"
    );
    assert_eq!(
        to_fixed_string(
            &percent_of(&dec("1000"), &dec("1.5")),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "15.00"
    );
    assert_eq!(
        to_fixed_string(
            &percent_of(&dec("100"), &dec("0.605306")),
            6,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "0.605306"
    );
    assert_eq!(
        to_fixed_string(
            &round_to(&dec("1.23456"), 3, RoundingMode::HalfUp).unwrap(),
            3,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1.235"
    );
    assert!(round_to(&dec("1"), 19, RoundingMode::HalfUp).is_err());
    assert_eq!(to_number(&dec("123.45")), 123.45);
}

#[test]
fn calendar_matches_senda_vectors() {
    assert_eq!(
        parts_from_iso("2026-09-18", "data").unwrap(),
        DateParts {
            year: 2026,
            month: 9,
            day: 18
        }
    );
    assert!(parts_from_iso("2026-02-30", "data").is_err());
    assert!(parts_from_iso("18/09/2026", "data").is_err());
    assert_eq!(iso_from_parts(2026, 9, 8), "2026-09-08");
    assert_eq!(month_of("2026-09-18").unwrap(), "2026-09");
    assert!(month_of("2026-13-01").is_err());
    assert_eq!(month_before("2026-01").unwrap(), "2025-12");
    assert_eq!(month_before("2026-09").unwrap(), "2026-08");
    assert_eq!(month_before("2026-12").unwrap(), "2026-11");
    assert!(month_before("2026-00").is_err());
    assert_eq!(add_days("2026-12-31", 1).unwrap(), "2027-01-01");
    assert_eq!(add_days("2024-02-28", 1).unwrap(), "2024-02-29");
    assert_eq!(add_days("2026-02-28", 1).unwrap(), "2026-03-01");
    assert_eq!(add_days("2026-01-01", -1).unwrap(), "2025-12-31");
    assert_eq!(add_years("2026-09-18", 10).unwrap(), "2036-09-18");
    assert_eq!(days_between("2026-01-01", "2026-01-31").unwrap(), 30);
    assert_eq!(days_between("2026-01-31", "2026-02-01").unwrap(), 1);
    assert_eq!(days_between("2026-02-01", "2026-01-01").unwrap(), -31);
    assert_eq!(days_in_month("2026-02").unwrap(), 28);
    assert_eq!(days_in_month("2024-02").unwrap(), 29);
    assert_eq!(days_in_month("2026-01").unwrap(), 31);
    assert_eq!(days_in_month("2026-04").unwrap(), 30);
    assert!(days_in_month("2026-13").is_err());

    let fractions = month_fractions("2026-01-15", "2026-04-20").unwrap();
    assert_eq!(fractions.len(), 4);
    assert_eq!(fractions[0].period, "2026-01");
    assert_eq!(fractions[0].days, 16);
    assert_eq!(fractions[0].days_in_month, 31);
    assert_eq!(fractions[0].fraction, "16/31");
    assert_eq!(fractions[1].days, 28);
    assert_eq!(fractions[1].days_in_month, 28);
    assert_eq!(fractions[2].days, 31);
    assert_eq!(fractions[2].days_in_month, 31);
    assert_eq!(fractions[3].days, 20);
    assert_eq!(fractions[3].days_in_month, 30);

    let one = month_fractions("2026-03-01", "2026-03-31").unwrap();
    assert_eq!(one[0].days, 30);
    assert_eq!(one[0].days_in_month, 31);
    let feb = month_fractions("2026-02-01", "2026-02-28").unwrap();
    assert_eq!(feb[0].days, 27);
    assert_eq!(feb[0].days_in_month, 28);
    let cross = month_fractions("2026-01-31", "2026-02-01").unwrap();
    assert_eq!(cross.len(), 1);
    assert_eq!(cross[0].period, "2026-02");
    assert_eq!(cross[0].days, 1);
    assert_eq!(cross[0].days_in_month, 28);
    assert!(month_fractions("2026-03-10", "2026-03-10")
        .unwrap()
        .is_empty());
    assert!(month_fractions("2026-03-10", "2026-03-05")
        .unwrap()
        .is_empty());
    assert_eq!(
        periods_in_range("2026-01", "2026-03").unwrap(),
        vec!["2026-01", "2026-02", "2026-03"]
    );
    assert!(periods_in_range("2026-03", "2026-01").is_err());
    assert_eq!(
        previous_periods_between("2026-01", "2026-04").unwrap(),
        vec!["2026-02", "2026-03", "2026-04"]
    );
    assert!(previous_periods_between("2026-01", "2026-01")
        .unwrap()
        .is_empty());
    assert!(previous_periods_between("2026-04", "2026-01")
        .unwrap()
        .is_empty());
}

#[test]
fn business_days_vectors() {
    assert_eq!(BUSINESS_DAYS_VERSION, "2026.1");
    assert!(is_weekend("2026-09-19"));
    assert!(!is_weekend("2026-09-18"));
    assert!(is_national_holiday("2026-09-07"));
    assert!(is_national_holiday("2026-04-03")); // Sexta-feira Santa de 2026
    assert!(!is_national_holiday("2026-04-02"));
    assert!(is_business_day("2026-09-18"));
    assert!(!is_business_day("2026-09-07"));
    assert_eq!(next_business_day("2026-09-18").unwrap(), "2026-09-21");
    assert_eq!(next_business_day("2026-09-17").unwrap(), "2026-09-18");
    assert_eq!(next_business_day("2026-09-19").unwrap(), "2026-09-21");
    assert!(next_business_day("invalid").is_none());
    let derived = derive_publication_date("2026-09-18");
    assert_eq!(derived.available_at.as_deref(), Some("2026-09-18"));
    assert_eq!(derived.published_at.as_deref(), Some("2026-09-21"));
    assert!(derived.shifted);
    let invalid = derive_publication_date("bad");
    assert!(invalid.published_at.is_none());
    assert!(!invalid.shifted);
}

#[test]
fn lc142_calendar_vectors() {
    assert_eq!(parse_iso_date_lc142("2020-02-29").unwrap().day, 29);
    assert_eq!(
        parse_iso_date_lc142("2020-02-30").unwrap_err().0,
        "Data ISO inválida."
    );
    assert_eq!(
        parse_iso_date_lc142("1899-12-31").unwrap_err().0,
        "Data fora do intervalo operacional 1900–2100."
    );
    assert_eq!(next_competence_lc142("2020-12").unwrap(), "2021-01");
    assert_eq!(add_days_iso_lc142("2020-02-28", 1).unwrap(), "2020-02-29");
    assert_eq!(period_days_30_360("2020-01-31", "2020-02-29").unwrap(), 30);
    assert_eq!(
        duration_from_days(400),
        Duration30_360 {
            days_30_360: 400,
            years: 1,
            months: 1,
            days: 10
        }
    );
    let merged = merge_periods(&[
        ("2020-01-01".to_string(), "2020-06-30".to_string()),
        ("2020-06-30".to_string(), "2020-12-31".to_string()),
    ])
    .unwrap();
    assert_eq!(merged.len(), 1);
    assert_eq!(merged[0].1, "2020-12-31");
    assert_eq!(salary_days_30_360(&merged, "2020-02").unwrap(), 30);
    let covered = covered_competences(&merged).unwrap();
    assert_eq!(covered.len(), 12);
    assert_eq!(
        competences_between_lc142("2019-11", "2020-01").unwrap(),
        vec!["2019-11", "2019-12"]
    );
}

fn sgs_rows(pairs: &[(&str, &str)]) -> Vec<NormalizedPoint> {
    normalize_sgs_rows(
        &pairs
            .iter()
            .map(|(data, valor)| (data.to_string(), valor.to_string()))
            .collect::<Vec<_>>(),
        "fixture",
    )
    .expect("fixture SGS")
}

#[test]
fn indices_match_senda_vectors() {
    let rows_variation = sgs_rows(&[
        ("31/01/2026", "1.00"),
        ("28/02/2026", "2.00"),
        ("31/03/2026", "-0.50"),
    ]);
    assert_eq!(rows_variation.len(), 3);
    assert_eq!(rows_variation[0].date, "2026-01-31");
    assert_eq!(rows_variation[0].period, "2026-01");
    assert_eq!(rows_variation[0].value_string(2).unwrap(), "1.00");
    let reversed = normalize_sgs_rows(
        &[
            ("31/03/2026".to_string(), "-0.50".to_string()),
            ("28/02/2026".to_string(), "2.00".to_string()),
            ("31/01/2026".to_string(), "1.00".to_string()),
        ],
        "fixture",
    )
    .unwrap();
    assert_eq!(
        reversed
            .iter()
            .map(|r| r.period.as_str())
            .collect::<Vec<_>>(),
        vec!["2026-01", "2026-02", "2026-03"]
    );
    let deduped = normalize_sgs_rows(
        &[
            ("31/01/2026".to_string(), "1.00".to_string()),
            ("31/01/2026".to_string(), "1.25".to_string()),
        ],
        "fixture",
    )
    .unwrap();
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].value_string(2).unwrap(), "1.25");
    assert!(normalize_sgs_rows(&[("31/13/2026".into(), "1.00".into())], "x").is_err());
    assert!(normalize_sgs_rows(&[("31/01/2026".into(), "abc".into())], "x").is_err());

    let points = sgs_rows(&[
        ("31/01/2026", "1.00"),
        ("28/02/2026", "2.00"),
        ("31/03/2026", "-0.50"),
    ]);
    let factors = accumulated_factors(&points, SeriesKind::PercentMonth, "fixture").unwrap();
    assert_eq!(
        to_fixed_string(factors.get("2026-01").unwrap(), 6, RoundingMode::HalfUp).unwrap(),
        "1.010000"
    );
    assert_eq!(
        to_fixed_string(factors.get("2026-02").unwrap(), 6, RoundingMode::HalfUp).unwrap(),
        "1.030200"
    );
    assert_eq!(
        to_fixed_string(factors.get("2026-03").unwrap(), 6, RoundingMode::HalfUp).unwrap(),
        "1.025049"
    );
    assert!(accumulated_factors(&[], SeriesKind::PercentMonth, "fixture").is_err());
    assert!(accumulated_factors(&points, SeriesKind::PercentDay, "fixture").is_err());

    assert_eq!(
        to_fixed_string(
            &factor_between(
                &points,
                "2026-01",
                "2026-03",
                SeriesKind::PercentMonth,
                "fixture",
                true
            )
            .unwrap(),
            6,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1.014900"
    );
    assert_eq!(
        to_fixed_string(
            &factor_between(
                &points,
                "2026-02",
                "2026-02",
                SeriesKind::PercentMonth,
                "fixture",
                true
            )
            .unwrap(),
            6,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1.000000"
    );
    assert!(factor_between(
        &points,
        "2026-03",
        "2026-01",
        SeriesKind::PercentMonth,
        "fixture",
        true
    )
    .is_err());
    assert!(factor_between(
        &points,
        "2025-12",
        "2026-03",
        SeriesKind::PercentMonth,
        "fixture",
        true
    )
    .is_err());
    assert!(factor_between(
        &points,
        "2026-01",
        "2026-05",
        SeriesKind::PercentMonth,
        "fixture",
        true
    )
    .is_err());
    let with_gap = sgs_rows(&[("31/01/2026", "1.00"), ("31/03/2026", "1.00")]);
    assert!(factor_between(
        &with_gap,
        "2026-01",
        "2026-03",
        SeriesKind::PercentMonth,
        "gap",
        true
    )
    .is_err());

    let factor_rows = sgs_rows(&[("31/08/2024", "1.00060000"), ("30/09/2024", "1.00090000")]);
    assert_eq!(
        to_fixed_string(
            &factor_between(
                &factor_rows,
                "2024-08",
                "2024-09",
                SeriesKind::Factor,
                "fatores",
                true
            )
            .unwrap(),
            8,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1.00090000"
    );
    assert_eq!(
        to_fixed_string(
            accumulated_factors(&factor_rows, SeriesKind::Factor, "fatores")
                .unwrap()
                .get("2024-09")
                .unwrap(),
            8,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1.00150054"
    );

    assert_eq!(
        to_fixed_string(
            &prorata_monthly_rate("0.605306", 15, 31).unwrap(),
            6,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "0.292890"
    );
    assert!(prorata_monthly_rate("1", 32, 31).is_err());
    assert_eq!(period_from_date("2026-09-18").unwrap(), "2026-09");
    assert!(period_from_date("2026-02-30").is_err());
    assert_eq!(month_after_period("2026-12").unwrap(), "2027-01");
    assert!(month_after_period("2026-13").is_err());

    assert_eq!(sgs_series_entry(433).unwrap().code, 433);
    assert_eq!(sgs_series_entry(188).unwrap().code, 188);
    assert_eq!(sgs_series_entry(226).unwrap().kind, SeriesKind::PercentDay);
    assert_eq!(
        sgs_series_entry(29543).unwrap().verified_via,
        "resolucao-cmn-5171-trf4"
    );
    let desc = describe_series(sgs_series_entry(29543).unwrap());
    assert_eq!(desc.verified_via, "resolucao-cmn-5171-trf4");
    let summary = factor_summary(&points, SeriesKind::PercentMonth, "fixture").unwrap();
    assert_eq!(summary[2].factor, "1.025049000000");
    let windows = sgs_windows("2000-01-01", "2024-12-31").unwrap();
    assert_eq!(windows.len(), 3);
    assert_eq!(
        windows[0],
        ("2000-01-01".to_string(), "2009-12-31".to_string())
    );
    assert_eq!(
        windows[1],
        ("2010-01-01".to_string(), "2019-12-31".to_string())
    );
    assert_eq!(
        windows[2],
        ("2020-01-01".to_string(), "2024-12-31".to_string())
    );
}

#[test]
fn atualizacao_vectors() {
    assert_eq!(teto_vigente("1998-08").unwrap().1, "1081.50");
    assert_eq!(teto_vigente("2004-01").unwrap().1, "2400.00");
    assert_eq!(teto_vigente("2004-06").unwrap().1, "2508.72");
    assert_eq!(teto_vigente("2025-02").unwrap().1, "8157.41");
    assert_eq!(teto_vigente("2026-01").unwrap().1, "8475.55");
    assert_eq!(teto_vigente("2026-09").unwrap().1, "8475.55");
    assert!(teto_vigente("1990-01").is_err());
    assert!(teto_vigente("2026-13").is_err());
    let fontes = fontes_atualizacao();
    assert!(fontes.tetos.contains("Portarias Interministeriais"));
    assert!(fontes.inpc.contains("SGS/BCB"));

    let options = OpcoesAtualizacao::default();
    let fator2004 = fator_atualizacao("2004-01", "2025-02", &options).unwrap();
    assert_eq!(fator2004.indice, "3.189917");
    assert_eq!(
        fator_atualizacao("2024-01", "2025-02", &options)
            .unwrap()
            .indice,
        "1.063185"
    );
    assert_eq!(
        fator_atualizacao("2025-02", "2025-02", &options)
            .unwrap()
            .indice,
        "1.014800"
    );
    assert_eq!(
        fator_atualizacao("2025-01", "2025-02", &options)
            .unwrap()
            .indice,
        "1.014800"
    );
    assert!(fator_atualizacao("2025-03", "2025-02", &options).is_err());
    let empty: &[(&str, &str)] = &[];
    assert!(fator_atualizacao(
        "2025-02",
        "2025-02",
        &OpcoesAtualizacao {
            serie: Some(empty),
            ..Default::default()
        }
    )
    .is_err());

    let serie = [("2024-01", "1.00"), ("2024-02", "2.00")];
    let opt_serie = OpcoesAtualizacao {
        serie: Some(&serie),
        ..Default::default()
    };
    assert_eq!(
        fator_atualizacao("2024-01", "2024-02", &opt_serie)
            .unwrap()
            .indice,
        "1.030200"
    );
    assert_eq!(
        fator_atualizacao("2024-02", "2024-02", &opt_serie)
            .unwrap()
            .indice,
        "1.020000"
    );

    let corrigido = corrigir_salario("2004-01", "3000.00", "2025-02", &options).unwrap();
    assert_eq!(corrigido.teto, "2400.00");
    assert_eq!(corrigido.considerado, "2400.00");
    assert_eq!(corrigido.indice, "3.189917");
    assert_eq!(corrigido.corrigido, "7655.80");
    assert_eq!(
        corrigir_salario("2004-01", "1000.00", "2025-02", &options)
            .unwrap()
            .considerado,
        "1000.00"
    );
    assert!(corrigir_salario("2004-01", "-1", "2025-02", &options).is_err());

    // Perfil TRF3 com série histórica e substituição por INPC.
    let perfil = OpcoesAtualizacao::com_perfil("trf3-v1");
    let fator_perfil = fator_atualizacao_perfil("2004-01", "2025-02", "trf3-v1", true).unwrap();
    assert_eq!(fator_perfil.indice, "3.188967");
    assert!(fator_perfil.series_usadas.contains(&"INPC".to_string()));
    assert!(fator_perfil.series_usadas.contains(&"IGP-DI".to_string()));
    assert_eq!(fator_perfil.meses, 254);
    let _ = perfil;
    assert_eq!(serie_do_perfil("trf3-v1", "1994-08").unwrap(), "IPC-R");
    assert_eq!(serie_do_perfil("trf3-v1", "1995-08").unwrap(), "INPC");
    assert_eq!(serie_do_perfil("trf3-v1", "1996-05").unwrap(), "IGP-DI");
    assert_eq!(serie_do_perfil("trf3-v1", "2004-02").unwrap(), "INPC");
    assert_eq!(salario_minimo_vigente("2026-09").unwrap().1, "1621.00");
}

#[test]
fn regimes_and_taxa_legal_vectors() {
    let regime = regime_for_date("geral", "2003-01-11").unwrap();
    assert_eq!(regime.id, "CC_1916");
    assert_eq!(regime.interest.rate_percent.as_deref(), Some("6"));
    assert_eq!(
        regime_for_date("geral", "2003-01-12").unwrap().id,
        "CC_2002"
    );
    assert_eq!(
        regime_for_date("geral", "2024-08-30").unwrap().id,
        "LEI_14905"
    );
    assert_eq!(
        regime_for_date("fazendaPublica", "2021-12-09").unwrap().id,
        "FAZENDA_EC113"
    );
    assert!(regime_for_date("desconhecida", "2026-01-01").is_err());
    assert_eq!(timeline_for_track("geral").unwrap().len(), 3);
    let summary = regime_summary(&regime);
    assert_eq!(summary.id, "CC_1916");

    assert_eq!(
        to_fixed_string(
            &taxa_legal_from_factors("1.005", "1.004").unwrap(),
            6,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "0.099602"
    );
    assert!(taxa_legal_from_factors("0.9", "1.0").unwrap().is_zero());
    assert!(taxa_legal_from_factors("0", "1").is_err());
    let selic = sgs_rows(&[("31/01/2026", "1.005"), ("28/02/2026", "1.004")]);
    let ipca = sgs_rows(&[("31/01/2026", "1.004"), ("28/02/2026", "1.004")]);
    let map = taxa_legal_from_series_mapa(&selic, &ipca).unwrap();
    assert_eq!(map.len(), 2);
    assert_eq!(sum_rates(&map), "0.099602");
    assert!(simple_rates_sum(&[]).is_err());
    let diff = compare_rate_maps(&map, &map, "0.000001").unwrap();
    assert!(diff.is_empty());
}

fn sum_rates(map: &std::collections::BTreeMap<String, Decimal>) -> String {
    let mut total = Decimal::zero();
    for value in map.values() {
        total = add(&total, value);
    }
    to_fixed_string(&total, 6, RoundingMode::HalfUp).unwrap()
}

#[test]
fn fiscal_tables_2026_vectors() {
    assert!(vigencia_fiscal(2025).is_err());
    let resumo = vigencia_resumo(2026).unwrap();
    assert_eq!(resumo.salario_minimo, "1621.00");
    assert_eq!(resumo.teto_salario_contribuicao, "8475.55");
    assert_eq!(resumo.dependente, "189.59");
    assert_eq!(resumo.desconto_simplificado, "607.20");
    assert!(resumo.fontes.iter().any(|f| f.contains("13/2026")));
    assert!(resumo.fontes.iter().any(|f| f.contains("15.270")));

    let minimo = calcular_inss("1621.00", 2026).unwrap();
    assert_eq!(minimo.total, "121.58");
    assert_eq!(minimo.detalhe.len(), 1);
    assert_eq!(minimo.detalhe[0].aliquota, "7,5%");
    assert_eq!(minimo.detalhe[0].faixa_ate, "1621.00");
    assert_eq!(minimo.detalhe[0].base, "1621.00");
    assert_eq!(minimo.detalhe[0].valor, "121.58");

    let teto = calcular_inss("8475.55", 2026).unwrap();
    assert_eq!(teto.total, "988.09");
    assert_eq!(teto.detalhe.len(), 4);
    assert_eq!(calcular_inss("2000.00", 2026).unwrap().total, "155.69");
    assert_eq!(calcular_inss("20000.00", 2026).unwrap().total, "988.09");
    assert!(calcular_inss("-1", 2026).is_err());

    assert_eq!(
        to_fixed_string(
            &calcular_redutor_irrf("5000.00", 2026).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "312.89"
    );
    assert_eq!(
        to_fixed_string(
            &calcular_redutor_irrf("7000.00", 2026).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "46.61"
    );
    assert!(calcular_redutor_irrf("8000.00", 2026).unwrap().is_zero());

    let inss5000 = calcular_inss("5000.00", 2026).unwrap();
    let irrf5000 = calcular_irrf(&EntradaIrrf::new("5000.00", &inss5000.total)).unwrap();
    assert!(irrf5000.isento);
    assert_eq!(irrf5000.irrf, "0.00");

    let inss7000 = calcular_inss("7000.00", 2026).unwrap();
    let mut entrada7000 = EntradaIrrf::new("7000.00", &inss7000.total);
    entrada7000.ano = 2026;
    let irrf7000 = calcular_irrf(&entrada7000).unwrap();
    assert_eq!(irrf7000.redutor, "46.61");
    assert_eq!(irrf7000.metodo, "legal");

    let inss12000 = calcular_inss("12000.00", 2026).unwrap();
    let mut entrada12000 = EntradaIrrf::new("12000.00", &inss12000.total);
    entrada12000.ano = 2026;
    let irrf12000 = calcular_irrf(&entrada12000).unwrap();
    assert_eq!(irrf12000.redutor, "0.00");
    assert_eq!(irrf12000.metodo, "legal");

    let mut com_dep = EntradaIrrf::new("7000.00", &inss7000.total);
    com_dep.dependentes = 2;
    com_dep.ano = 2026;
    assert_eq!(calcular_irrf(&com_dep).unwrap().metodo, "legal");

    let inss1000 = calcular_inss("1000.00", 2026).unwrap();
    let mut baixa = EntradaIrrf::new("1000.00", &inss1000.total);
    baixa.ano = 2026;
    let irrf_baixa = calcular_irrf(&baixa).unwrap();
    assert_eq!(irrf_baixa.metodo, "simplificado");
    assert_eq!(irrf_baixa.irrf, "0.00");

    let mut zero = EntradaIrrf::new("0", "0");
    zero.ano = 2026;
    assert_eq!(calcular_irrf(&zero).unwrap().irrf, "0.00");
    let mut bad_method = EntradaIrrf::new("1000", "0");
    bad_method.metodo = "outro";
    assert!(calcular_irrf(&bad_method).is_err());
    let mut bad_dep = EntradaIrrf::new("1000", "0");
    bad_dep.dependentes = 21;
    assert!(calcular_irrf(&bad_dep).is_err());
    let mut bad_year = EntradaIrrf::new("1000", "0");
    bad_year.ano = 1998;
    assert!(calcular_irrf(&bad_year).is_err());

    let inss3000 = calcular_inss("3000.00", 2026).unwrap();
    let decimo3000 = calcular_irrf_exclusivo(&EntradaIrrfExclusivo {
        rendimento: "3000.00",
        inss: &inss3000.total,
        dependentes: 0,
        ano: 2026,
    })
    .unwrap();
    assert_eq!(decimo3000.irrf, "0.00");
    assert!(parse_dec(&decimo3000.redutor).unwrap().is_positive());

    let inss10000 = calcular_inss("10000.00", 2026).unwrap();
    let decimo10000 = calcular_irrf_exclusivo(&EntradaIrrfExclusivo {
        rendimento: "10000.00",
        inss: &inss10000.total,
        dependentes: 1,
        ano: 2026,
    })
    .unwrap();
    assert!(parse_dec(&decimo10000.irrf).unwrap().is_positive());
    assert_eq!(decimo10000.metodo, "legal");
    assert!(calcular_irrf_exclusivo(&EntradaIrrfExclusivo {
        rendimento: "1000",
        inss: "0",
        dependentes: -1,
        ano: 2026
    })
    .is_err());
}

#[test]
fn multibyte_dates_do_not_panic_and_profile_defaults_match_js() {
    // Regressão B2: entradas multibyte não podem cruzar a fronteira do byte 10.
    for invalid in ["aééééé", "éééééééééé", "😀😀😀😀😀", "202é-01-01"] {
        assert!(!is_weekend(invalid));
        assert!(!is_business_day(invalid));
        assert!(!is_national_holiday(invalid));
        assert!(next_business_day(invalid).is_none());
        let derivado = derive_publication_date(invalid);
        assert!(derivado.available_at.is_none());
        assert!(derivado.published_at.is_none());
        assert!(!derivado.shifted);
    }
    // Prefixo ASCII de 10 bytes seguido de multibyte continua válido como no JS slice(0,10).
    assert!(is_business_day("2026-09-18é"));
    assert_eq!(next_business_day("2026-09-18é").unwrap(), "2026-09-21");

    // Regressão S1: default de opções equivale a options.parcial !== false (true).
    let padrao = OpcoesAtualizacao {
        perfil: Some("trf3-v1"),
        ..Default::default()
    };
    assert!(padrao.parcial);
    let antecipado = fator_atualizacao("2026-11", "2026-12", &padrao).unwrap();
    assert_eq!(antecipado.meses, 0);
    assert_eq!(antecipado.indice, "1.000000");
    assert_eq!(antecipado.fator, dec("1"));
    assert_eq!(antecipado.limite_aplicado.as_deref(), Some("2026-10"));
    // Ramo antecipado devolve apenas a fonte da série, como no JS.
    assert_eq!(antecipado.fonte, INPC_FONTE);
    let direto = fator_atualizacao_perfil("2026-11", "2026-12", "trf3-v1", true).unwrap();
    assert_eq!(direto.fonte, INPC_FONTE);
    // Parcial=false explícito continua respeitado e falha ao faltar valor.
    let sem_parcial = OpcoesAtualizacao {
        perfil: Some("trf3-v1"),
        parcial: false,
        ..Default::default()
    };
    assert!(fator_atualizacao("2026-11", "2026-12", &sem_parcial).is_err());
}

proptest! {
    #[test]
    fn prop_calendar_text_inputs_never_panic(chars in proptest::collection::vec(proptest::char::any(), 0..40)) {
        let text: String = chars.into_iter().collect();
        let _ = is_weekend(&text);
        let _ = is_business_day(&text);
        let _ = is_national_holiday(&text);
        let _ = next_business_day(&text);
        let _ = derive_publication_date(&text);
    }

    #[test]
    fn prop_decimal_add_sub_identity(text in "[0-9]{1,6}\\.[0-9]{2}") {
        let value = dec(&text);
        let zero = Decimal::zero();
        prop_assert!(value.add(&zero).eq_dec(&value));
        prop_assert!(value.sub(&value).is_zero());
    }

    #[test]
    fn prop_calendar_day_roundtrip(days in 0i64..3650) {
        let start = "2020-01-01";
        let later = add_days(start, days).expect("data válida");
        let back = days_between(start, &later).expect("diferença");
        prop_assert_eq!(back, days);
    }

    #[test]
    fn prop_month_fractions_sum_to_days(
        from_day in 1u32..29,
        to_day in 1u32..29,
        from_month in 1u32..13,
        to_month in 1u32..13,
    ) {
        let from = format!("2024-{from_month:02}-{from_day:02}");
        let to = format!("2025-{to_month:02}-{to_day:02}");
        let fractions = month_fractions(&from, &to).expect("frações");
        if let Ok(total_days) = days_between(&from, &to) {
            let summed: i64 = fractions.iter().map(|f| i64::from(f.days)).sum();
            prop_assert_eq!(summed, total_days);
        }
    }

    #[test]
    fn prop_decimal_cents_roundtrip(cents in -100000i64..100000) {
        let big = BigInt::from(cents);
        let value = Decimal::from_cents(&big);
        prop_assert_eq!(value.to_cents(RoundingMode::HalfUp).unwrap(), big);
    }
}
