use atrium_calculos::calendar::month_fractions;
use atrium_calculos::civel::{build_civel_calculation, CivelDeps, CivelInput};
use atrium_calculos::civel_amortizacao::{build_amortizacao_calculation, AmortizacaoInput};
use atrium_calculos::civel_juros_tvm::{convert_equivalent_rates, solve_tvm, TvmInput};
use atrium_calculos::civel_sfh::{build_sfh_calculation, SfhInput};
use atrium_calculos::decimal::{nth_root, parse_dec, pow_int, Decimal};
use atrium_calculos::indices::NormalizedPoint;
use atrium_calculos::pensao::{acumular_pensoes, PensaoInput};
use atrium_calculos::previdenciario::CompetenciaInput;
use atrium_calculos::projecao::{projetar_aposentadoria, ProjecaoInput};
use atrium_calculos::tempo_contribuicao::{calcular_tempo_contribuicao, TempoInput, VinculoInput};
use atrium_calculos::transicoes::{build_transicoes, TransicoesInput};
use std::collections::BTreeMap;
use std::time::Instant;

struct EmptyDeps;

impl CivelDeps for EmptyDeps {
    fn series_rows(&self, key: &str) -> Result<Vec<NormalizedPoint>, String> {
        Err(format!("série indisponível: {key}"))
    }
    fn taxa_legal_rates(&self) -> Result<BTreeMap<String, Decimal>, String> {
        Ok(BTreeMap::new())
    }
}

#[test]
fn decimal_pow_int_e_nth_root_impedem_explosao_bigint() {
    let start = Instant::now();
    let base = parse_dec("10000").expect("base");
    assert!(pow_int(&base, 1_201).is_err());
    assert!(pow_int(&base, -1_201).is_err());
    assert!(pow_int(&base, 500).is_err());
    assert!(nth_root(&base, 1_201).is_err());
    assert!(start.elapsed().as_millis() < 500);
}

#[test]
fn civel_composto_rejeita_taxa_extrema_e_seculo_extremo_rapidamente() {
    let start = Instant::now();
    let input_taxa: CivelInput = serde_json::from_value(serde_json::json!({
        "atualizacaoAte": "2026-01-01",
        "itens": [{
            "id": "1",
            "especie": "debito",
            "data": "2020-01-01",
            "valor": "1000",
            "incideJuros": true
        }],
        "correcao": { "tipo": "sem" },
        "juros": {
            "tipo": "percentual-fixo",
            "percentual": "1000000",
            "capitalizacao": "composto"
        }
    }))
    .expect("json taxa");
    assert!(build_civel_calculation(&input_taxa, &EmptyDeps).is_err());

    let input_datas: CivelInput = serde_json::from_value(serde_json::json!({
        "atualizacaoAte": "9999-12-31",
        "itens": [{
            "id": "1",
            "especie": "debito",
            "data": "0001-01-01",
            "valor": "1000",
            "incideJuros": true
        }],
        "correcao": { "tipo": "sem" },
        "juros": {
            "tipo": "percentual-fixo",
            "percentual": "1",
            "capitalizacao": "composto"
        }
    }))
    .expect("json datas");
    assert!(build_civel_calculation(&input_datas, &EmptyDeps).is_err());
    assert!(month_fractions("0001-01-01", "9999-12-31").is_err());
    assert!(start.elapsed().as_millis() < 500);
}

#[test]
fn tempo_contribuicao_rejeita_datas_fora_da_faixa_operacional_e_muitos_vinculos() {
    let start = Instant::now();
    let input_seculo = TempoInput {
        vinculos: vec![VinculoInput {
            tipo: Some("empregado".to_string()),
            empresa: None,
            inicio: "0001-01-01".to_string(),
            fim: Some("9999-12-31".to_string()),
            fator: None,
        }],
        data_referencia: None,
    };
    assert!(calcular_tempo_contribuicao(&input_seculo).is_err());

    let muitos: Vec<VinculoInput> = (0..501)
        .map(|_| VinculoInput {
            tipo: Some("empregado".to_string()),
            empresa: None,
            inicio: "2020-01-01".to_string(),
            fim: Some("2020-01-31".to_string()),
            fator: None,
        })
        .collect();
    assert!(calcular_tempo_contribuicao(&TempoInput {
        vinculos: muitos,
        data_referencia: None,
    })
    .is_err());
    assert!(start.elapsed().as_millis() < 500);
}

#[test]
fn convert_equivalent_rates_bloqueia_dos_diario_rapidamente() {
    let start = Instant::now();
    assert!(convert_equivalent_rates("1000000", "dia_365", "composto").is_err());
    assert!(convert_equivalent_rates("1500", "dia_360", "composto").is_err());
    assert!(start.elapsed().as_millis() < 500);
}

#[test]
fn solve_tvm_limita_nper_e_trata_nper_fracionario_corretamente() {
    let start = Instant::now();
    let res_overflow = solve_tvm(&TvmInput {
        solve_for: Some("rate".to_string()),
        capitalizacao: Some("composto".to_string()),
        pv: Some("1000".to_string()),
        fv: Some("2000".to_string()),
        pmt: Some("0".to_string()),
        nper: Some("100000".to_string()),
        ..Default::default()
    });
    assert!(res_overflow.is_err());
    assert!(start.elapsed().as_millis() < 500);

    // nper = 1.5 com PV = 1000 e FV = 1000 * 1.44^1.5 = 1728 => taxa exata = 44%
    let res_frac = solve_tvm(&TvmInput {
        solve_for: Some("rate".to_string()),
        capitalizacao: Some("composto".to_string()),
        pv: Some("1000".to_string()),
        fv: Some("1728".to_string()),
        pmt: Some("0".to_string()),
        nper: Some("1.5".to_string()),
        ..Default::default()
    })
    .expect("nper fracionário deve resolver sem truncar para 1");
    assert_eq!(res_frac.rate_pct, "44.000000");
}

#[test]
fn sfh_rejeita_encargos_negativos_e_amortizacao_rejeita_carencia_negativa() {
    let base_sfh = SfhInput {
        valor_imovel: Some("300000".to_string()),
        valor_financiado: Some("200000".to_string()),
        taxa_juros_anual_nominal_pct: Some("9.5".to_string()),
        tr_mensal_pct: Some("0.1".to_string()),
        prazo_anos: Some(20),
        ..Default::default()
    };

    let mut neg_mip = base_sfh.clone();
    neg_mip.mip_pct_mensal = Some("-0.05".to_string());
    assert!(build_sfh_calculation(&neg_mip).is_err());

    let mut neg_dfi = base_sfh.clone();
    neg_dfi.dfi_pct_mensal = Some("-0.02".to_string());
    assert!(build_sfh_calculation(&neg_dfi).is_err());

    let mut neg_tca = base_sfh.clone();
    neg_tca.taxa_administracao_mensal = Some("-25".to_string());
    assert!(build_sfh_calculation(&neg_tca).is_err());

    let mut tiny_neg_tca = base_sfh;
    tiny_neg_tca.taxa_administracao_mensal = Some("-0.004".to_string());
    assert!(build_sfh_calculation(&tiny_neg_tca).is_err());

    let amort_neg_carencia = AmortizacaoInput {
        valor_bem: Some("100000".to_string()),
        taxa_juros: Some("1.2".to_string()),
        prazo_meses: Some(24),
        carencia_meses: Some(-5),
        ..Default::default()
    };
    assert!(build_amortizacao_calculation(&amort_neg_carencia).is_err());
}

#[test]
fn pensao_rejeita_datas_impossiveis_de_calendario() {
    for bad_date in ["2025-02-29", "2026-13-45"] {
        let input = PensaoInput {
            reference_date: Some(bad_date.to_string()),
            reference_base: Some(serde_json::json!("1518.00")),
            incomes: vec![serde_json::json!("3000.00"), serde_json::json!("2000.00")],
            rounding: None,
        };
        assert!(
            acumular_pensoes(&input).is_err(),
            "data impossível {bad_date} deve ser rejeitada"
        );
    }
}

#[test]
fn projecao_e_transicoes_rejeitam_referencia_anterior_ao_nascimento() {
    let start = Instant::now();
    let proj = projetar_aposentadoria(&ProjecaoInput {
        sexo: Some("feminino".to_string()),
        data_nascimento: Some("1990-05-10".to_string()),
        data_referencia: Some("1985-01-01".to_string()),
        competencias: vec![CompetenciaInput {
            competencia: "2010-01".to_string(),
            salario: "3000.00".to_string(),
        }],
        ..Default::default()
    });
    assert!(proj.is_err());
    assert!(start.elapsed().as_millis() < 500);

    let trans = build_transicoes(&TransicoesInput {
        sexo: Some("masculino".to_string()),
        data_nascimento: Some("1990-05-10".to_string()),
        data_referencia: Some("1985-01-01".to_string()),
        meses_ate_reforma: Some(120),
        meses_apos_reforma: Some(60),
        filiado_antes_reforma: Some(true),
    });
    assert!(trans.is_err());
}
