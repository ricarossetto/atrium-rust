use atrium_calculos::civel::*;
use atrium_calculos::civel_amortizacao::*;
use atrium_calculos::civel_correcao::{self, build_correcao_calculation};
use atrium_calculos::civel_juros_tvm::*;
use atrium_calculos::civel_reajuste::*;
use atrium_calculos::civel_sfh::*;
use atrium_calculos::decimal::*;
use atrium_calculos::indices::NormalizedPoint;
use std::collections::BTreeMap;

struct MockDeps {
    series: BTreeMap<String, Vec<NormalizedPoint>>,
    legal: BTreeMap<String, Decimal>,
}

impl CivelDeps for MockDeps {
    fn series_rows(&self, key: &str) -> Result<Vec<NormalizedPoint>, String> {
        self.series
            .get(key)
            .cloned()
            .ok_or_else(|| format!("série desconhecida: {key}"))
    }
    fn taxa_legal_rates(&self) -> Result<BTreeMap<String, Decimal>, String> {
        Ok(self.legal.clone())
    }
}

fn points(pairs: &[(&str, &str)]) -> Vec<NormalizedPoint> {
    pairs
        .iter()
        .map(|(period, value)| NormalizedPoint {
            date: format!("{period}-01"),
            period: (*period).to_string(),
            value: parse_dec(value).expect("valor de fixture"),
        })
        .collect()
}

fn fixture_deps() -> MockDeps {
    let mut series = BTreeMap::new();
    series.insert(
        "IPCA".to_string(),
        points(&[
            ("2026-01", "0.50"),
            ("2026-02", "0.40"),
            ("2026-03", "0.30"),
            ("2026-04", "0.20"),
        ]),
    );
    series.insert(
        "INPC".to_string(),
        points(&[("2026-01", "0.50"), ("2026-02", "0.60")]),
    );
    series.insert(
        "SELIC_MONTH".to_string(),
        points(&[
            ("2026-01", "0.50"),
            ("2026-02", "0.50"),
            ("2026-03", "0.40"),
            ("2026-04", "0.40"),
        ]),
    );
    let mut legal = BTreeMap::new();
    legal.insert("2026-01".to_string(), parse_dec("0.500000").unwrap());
    legal.insert("2026-02".to_string(), parse_dec("0.500000").unwrap());
    legal.insert("2026-03".to_string(), parse_dec("0.400000").unwrap());
    legal.insert("2026-04".to_string(), parse_dec("0.400000").unwrap());
    MockDeps { series, legal }
}

fn parse_input(value: serde_json::Value) -> CivelInput {
    serde_json::from_value(value).expect("entrada cível válida")
}

#[test]
fn civel_matches_senda_vectors() {
    let deps = fixture_deps();
    let simples = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20",
            "correcao": {"serie": "IPCA"},
            "juros": {"tipo": "taxa-legal"},
            "itens": [{"id": "principal", "especie": "debito", "descricao": "Dano material", "data": "2026-01-15", "valor": "1000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(simples.itens[0].fator_correcao, "1.009026024000");
    assert_eq!(simples.itens[0].valor_corrigido, "1009.03");
    assert_eq!(simples.itens[0].juros, "14.38");
    assert_eq!(simples.itens[0].total, "1023.41");
    assert_eq!(simples.resumo.debitos_atualizados, "1009.03");
    assert_eq!(simples.resumo.custas_despesas, "0.00");
    assert_eq!(simples.resumo.juros, "14.38");
    assert_eq!(simples.resumo.multa, "0.00");
    assert_eq!(simples.resumo.honorarios, "0.00");
    assert_eq!(simples.resumo.abatimentos, "0.00");
    assert_eq!(simples.resumo.total, "1023.41");
    let memoria_juros = simples.memoria.iter().find(|e| e.tipo == "juros").unwrap();
    let meses = memoria_juros.meses.as_ref().unwrap();
    assert_eq!(meses.len(), 4);
    assert_eq!(meses[0].periodo, "2026-01");
    assert_eq!(meses[0].dias, 16);
    assert_eq!(meses[0].dias_no_mes, 31);
    assert_eq!(meses[0].taxa, "0.500000");
    assert_eq!(meses[0].taxa_aplicada, "0.258064516129");
    assert_eq!(meses[3].periodo, "2026-04");
    assert_eq!(meses[3].dias, 20);
    assert_eq!(meses[3].dias_no_mes, 30);
    assert_eq!(meses[3].taxa, "0.400000");
    assert_eq!(meses[3].taxa_aplicada, "0.266666666667");
    assert_eq!(memoria_juros.taxa_total.as_deref(), Some("1.424731182796"));
    assert_eq!(memoria_juros.base.as_deref(), Some("1009.03"));
    assert_eq!(memoria_juros.valor.as_deref(), Some("14.38"));
    assert_eq!(simples.fontes.len(), 2);
    assert_eq!(simples.fontes[0].serie, "IPCA");
    assert_eq!(simples.fontes[0].de, "2026-02");
    assert_eq!(simples.fontes[0].ate, "2026-04");
    assert_eq!(simples.fontes[1].serie, "taxa-legal (SGS 29543)");
    let serialized = serde_json::to_string(&simples).unwrap();
    assert!(serialized.contains("valorCorrigido"));

    let com_encargos = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20",
            "correcao": {"serie": "IPCA"},
            "juros": {"tipo": "sem"},
            "multa": {"percentual": "10", "base": "debitos-atualizados"},
            "honorarios": {"percentual": "10", "base": "debitos-atualizados"},
            "itens": [
                {"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1000.00"},
                {"id": "b", "especie": "debito", "data": "2026-02-10", "valor": "500.00"}
            ]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(com_encargos.itens[0].valor_corrigido, "1009.03");
    assert_eq!(com_encargos.itens[1].valor_corrigido, "502.50");
    assert_eq!(com_encargos.resumo.debitos_atualizados, "1511.53");
    assert_eq!(com_encargos.resumo.multa, "151.15");
    assert_eq!(com_encargos.resumo.honorarios, "151.15");
    assert_eq!(com_encargos.resumo.total, "1813.83");
    assert_eq!(
        com_encargos
            .memoria
            .iter()
            .filter(|e| e.tipo == "multa")
            .count(),
        1
    );
    assert_eq!(
        com_encargos
            .memoria
            .iter()
            .filter(|e| e.tipo == "honorarios")
            .count(),
        1
    );

    let abatimento = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20",
            "correcao": {"serie": "IPCA"},
            "juros": {"tipo": "sem"},
            "itens": [
                {"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1000.00"},
                {"id": "custas", "especie": "custas", "data": "2026-02-10", "valor": "100.00"},
                {"id": "pagamento", "especie": "amortizacao", "data": "2026-02-10", "valor": "200.00"}
            ]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(abatimento.itens[1].valor_corrigido, "100.50");
    assert_eq!(abatimento.itens[2].valor_corrigido, "201.00");
    assert_eq!(abatimento.resumo.custas_despesas, "100.50");
    assert_eq!(abatimento.resumo.abatimentos, "201.00");
    assert_eq!(abatimento.resumo.total, "908.53");
    assert!(abatimento.memoria.iter().any(|e| e.tipo == "abatimento"));

    let timeline = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20",
            "correcao": {"timeline": [
                {"de": "2026-01", "ate": "2026-02", "serie": "INPC"},
                {"de": "2026-03", "ate": null, "serie": "IPCA"}
            ]},
            "juros": {"tipo": "sem"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(timeline.itens[0].fator_correcao, "1.011036036000");
    assert_eq!(timeline.itens[0].valor_corrigido, "1011.04");
    let correcao_memoria = timeline
        .memoria
        .iter()
        .find(|e| e.tipo == "correcao")
        .unwrap();
    let segmentos = correcao_memoria.segmentos.as_ref().unwrap();
    assert_eq!(segmentos[0].serie, "INPC");
    assert_eq!(segmentos[0].de, "2026-02");
    assert_eq!(segmentos[0].ate, "2026-02");
    assert_eq!(segmentos[0].fator, "1.006000000000");
    assert_eq!(segmentos[1].serie, "IPCA");
    assert_eq!(segmentos[1].de, "2026-03");
    assert_eq!(segmentos[1].ate, "2026-04");
    assert_eq!(segmentos[1].fator, "1.005006000000");

    let pro_rata = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-03-31",
            "juros": {"tipo": "percentual-fixo", "percentual": "1"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-03-01", "valor": "1000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(pro_rata.itens[0].fator_correcao, "1.000000000000");
    assert_eq!(pro_rata.itens[0].juros, "9.68");

    let fevereiro = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-02-28",
            "juros": {"tipo": "percentual-fixo", "percentual": "1"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-02-01", "valor": "1000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(fevereiro.itens[0].juros, "9.64");

    let por_serie = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-02-28",
            "juros": {"tipo": "serie-mensal", "serie": "SELIC_MONTH"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-01-31", "valor": "1000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(por_serie.itens[0].juros, "5.00");
    assert_eq!(por_serie.fontes[0].serie, "SELIC_MONTH");

    assert_eq!(
        describe_civel_input(&parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20",
            "correcao": {"serie": "IPCA"},
            "juros": {"tipo": "taxa-legal"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
        })))
        .unwrap()
        .correcao,
        "serie"
    );
    assert_eq!(
        describe_civel_input(&parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20",
            "correcao": {"timeline": [{"de": "2026-01", "ate": null, "serie": "IPCA"}]},
            "juros": {"tipo": "sem"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
        })))
        .unwrap()
        .correcao,
        "timeline"
    );

    // Guardas
    let bad = |value: serde_json::Value| -> Result<CivelResult, CivelError> {
        build_civel_calculation(&parse_input(value), &deps)
    };
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-01-10", "correcao": {"serie": "IPCA"}, "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "juros": {"tipo": "percentual-fixo", "percentual": "1"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "jurosDe": "2026-05-01", "valor": "1"}]
    })).is_err());
    let no_legal = MockDeps {
        series: deps.series.clone(),
        legal: BTreeMap::from([("2026-01".to_string(), parse_dec("0.5").unwrap())]),
    };
    assert!(build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20", "juros": {"tipo": "taxa-legal"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
        })),
        &no_legal
    )
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20",
        "correcao": {"timeline": [{"de": "2026-01", "ate": "2026-01", "serie": "IPCA"}, {"de": "2026-03", "ate": null, "serie": "IPCA"}]},
        "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    })).is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20",
        "correcao": {"timeline": [{"de": "2026-01", "ate": "2026-03", "serie": "IPCA"}, {"de": "2026-03", "ate": null, "serie": "INPC"}]},
        "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    })).is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "invalida", "data": "2026-01-15", "valor": "1"}]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "juros": {"tipo": "sem"},
        "itens": [
            {"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"},
            {"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}
        ]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "-1"}]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "correcao": {"serie": "AUSENTE"}, "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-02-30", "juros": {"tipo": "sem"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "juros": {"tipo": "percentual-fixo"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    }))
    .is_err());
    assert!(bad(serde_json::json!({
        "atualizacaoAte": "2026-04-20", "juros": {"tipo": "sem"},
        "multa": {"percentual": "10", "base": "base-invalida"},
        "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
    }))
    .is_err());
    let empty = SemDependencias;
    assert!(build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2026-04-20", "correcao": {"serie": "IPCA"}, "juros": {"tipo": "sem"},
            "itens": [{"id": "a", "especie": "debito", "data": "2026-01-15", "valor": "1"}]
        })),
        &empty
    )
    .is_err());
}

#[test]
fn civel_suite_matches_senda_vectors() {
    let mut series = BTreeMap::new();
    series.insert(
        "IPCA".to_string(),
        points(&[
            ("2024-01", "0.42"),
            ("2024-02", "0.83"),
            ("2024-03", "0.16"),
            ("2024-04", "0.38"),
            ("2024-05", "0.46"),
            ("2024-06", "0.21"),
            ("2024-07", "0.38"),
            ("2024-08", "-0.02"),
            ("2024-09", "0.44"),
            ("2024-10", "0.56"),
            ("2024-11", "0.39"),
            ("2024-12", "0.52"),
        ]),
    );
    series.insert(
        "INPC".to_string(),
        points(&[
            ("2024-03", "0.19"),
            ("2024-04", "0.37"),
            ("2024-05", "0.46"),
            ("2024-06", "0.25"),
            ("2024-07", "0.26"),
            ("2024-08", "-0.14"),
            ("2024-09", "0.48"),
            ("2024-10", "0.61"),
            ("2024-11", "0.33"),
        ]),
    );
    series.insert(
        "IGP-M".to_string(),
        points(&[
            ("2023-01", "0.21"),
            ("2023-02", "-0.06"),
            ("2023-03", "0.05"),
            ("2023-04", "-0.95"),
            ("2023-05", "-1.84"),
            ("2023-06", "-1.93"),
            ("2023-07", "-0.72"),
            ("2023-08", "-0.14"),
            ("2023-09", "0.37"),
            ("2023-10", "0.50"),
            ("2023-11", "0.59"),
            ("2023-12", "0.74"),
        ]),
    );
    let mut legal = BTreeMap::new();
    legal.insert("2024-08".into(), parse_dec("0.600000").unwrap());
    legal.insert("2024-09".into(), parse_dec("0.500000").unwrap());
    let deps = MockDeps { series, legal };

    // 1. Correção direta, reversa e pró-rata.
    let fwd = build_correcao_calculation(
        &serde_json::from_value(serde_json::json!({
            "valor": "10000.00", "dataInicial": "2024-01-01", "dataFinal": "2025-01-01",
            "serie": "IPCA", "proRata": false, "expurgarDeflacao": false
        }))
        .unwrap(),
        &deps,
    )
    .unwrap();
    assert_eq!(fwd.resumo.valor_corrigido, "10483.13");
    assert_eq!(fwd.dias_corridos, 366);

    let rev = build_correcao_calculation(
        &serde_json::from_value(serde_json::json!({
            "valor": "10000.00", "dataInicial": "2025-01-01", "dataFinal": "2024-01-01",
            "serie": "IPCA", "proRata": false, "expurgarDeflacao": false
        }))
        .unwrap(),
        &deps,
    )
    .unwrap();
    assert_eq!(rev.direcao, "reversa");
    assert_eq!(rev.resumo.valor_corrigido, "9539.14");

    let pro_rata = build_correcao_calculation(
        &serde_json::from_value(serde_json::json!({
            "valor": "10000.00", "dataInicial": "2024-03-15", "dataFinal": "2024-11-20",
            "serie": "INPC", "proRata": true, "expurgarDeflacao": false
        }))
        .unwrap(),
        &deps,
    )
    .unwrap();
    assert_eq!(pro_rata.dias_corridos, 250);
    assert_eq!(pro_rata.resumo.valor_corrigido, "10263.13");

    // 2. Amortização PRICE e SAC.
    let amort = build_amortizacao_calculation(
        &serde_json::from_value(serde_json::json!({
            "sistema": "COMPARATIVO", "valorBem": "100000.00", "taxaJuros": "1.00",
            "periodicidadeTaxa": "mensal", "prazoMeses": 12
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(amort.comparativo.price.resumo.primeira_prestacao, "8884.88");
    assert_eq!(amort.comparativo.price.resumo.ultima_prestacao, "8884.85");
    assert_eq!(amort.comparativo.sac.cronograma.len(), 12);
    assert_eq!(amort.comparativo.sac.resumo.total_amortizado, "100000.00");
    assert_eq!(amort.comparativo.sac.cronograma[11].saldo_final, "0.00");

    // 3. SFH SACRE 120 meses.
    let sfh = build_sfh_calculation(
        &serde_json::from_value(serde_json::json!({
            "sistema": "SACRE", "valorImovel": "120000.00", "valorFinanciado": "120000.00",
            "taxaJurosAnualNominalPct": "12.00", "trMensalPct": "0.50", "prazoAnos": 10,
            "usarArredondamentoBancario": true
        }))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(sfh.cronograma.len(), 120);
    assert_eq!(sfh.cronograma[0].prestacao_total, "2200.00");
    assert_eq!(sfh.cronograma[0].amortizacao, "394.00");
    assert_eq!(sfh.cronograma[0].juros, "1806.00");
    assert_eq!(sfh.cronograma[0].saldo_devedor_final, "119606.00");
    assert_eq!(sfh.cronograma[119].prestacao_total, "1452.60");
    assert_eq!(sfh.cronograma[119].amortizacao, "1431.06");
    assert_eq!(sfh.cronograma[119].juros, "21.54");
    assert_eq!(sfh.cronograma[119].saldo_devedor_final, "0.00");

    // 4. Equivalência e TVM.
    let eq = convert_equivalent_rates("1", "mes", "composto").unwrap();
    let eq_anual = eq.equivalents.iter().find(|e| e.basis == "ano").unwrap();
    assert_eq!(&eq_anual.rate_pct[..7], "12.6825");
    let tvm_fv_comp = solve_tvm(&TvmInput {
        solve_for: Some("fv".into()),
        capitalizacao: Some("composto".into()),
        timing: Some("vencido".into()),
        pv: Some("10000".into()),
        pmt: Some("0".into()),
        rate_pct: Some("1".into()),
        nper: Some("12".into()),
        fv: None,
    })
    .unwrap();
    assert_eq!(tvm_fv_comp.fv, "11268.25");
    let tvm_fv_simp = solve_tvm(&TvmInput {
        solve_for: Some("fv".into()),
        capitalizacao: Some("simples".into()),
        timing: Some("vencido".into()),
        pv: Some("10000".into()),
        pmt: Some("0".into()),
        rate_pct: Some("1".into()),
        nper: Some("12".into()),
        fv: None,
    })
    .unwrap();
    assert_eq!(tvm_fv_simp.fv, "11200.00");
    let tvm_pmt = build_juros_tvm_calculation(&JurosTvmInput {
        rate_pct: Some("1".into()),
        basis: Some("mes".into()),
        tvm: Some(TvmInput {
            solve_for: Some("pmt".into()),
            capitalizacao: Some("composto".into()),
            timing: Some("vencido".into()),
            pv: Some("100000".into()),
            fv: Some("0".into()),
            rate_pct: Some("1".into()),
            nper: Some("12".into()),
            pmt: None,
        }),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(tvm_pmt.tvm.unwrap().pmt, "8884.88");

    let tvm_fv_com_pmt = solve_tvm(&TvmInput {
        solve_for: Some("fv".into()),
        capitalizacao: Some("composto".into()),
        timing: Some("vencido".into()),
        pv: Some("100000".into()),
        pmt: Some("8884.88".into()),
        rate_pct: Some("1".into()),
        nper: Some("12".into()),
        fv: None,
    })
    .unwrap();
    let fv_quase_zero: f64 = tvm_fv_com_pmt.fv.parse().unwrap();
    assert!(
        fv_quase_zero.abs() < 0.02,
        "FV com PMT deve descontar as parcelas, não somar: {}",
        tvm_fv_com_pmt.fv
    );
    let tvm_fv_com_pmt_positivo = solve_tvm(&TvmInput {
        solve_for: Some("fv".into()),
        capitalizacao: Some("composto".into()),
        timing: Some("vencido".into()),
        pv: Some("100000".into()),
        pmt: Some("5000".into()),
        rate_pct: Some("1".into()),
        nper: Some("12".into()),
        fv: None,
    })
    .unwrap();
    assert_eq!(tvm_fv_com_pmt_positivo.fv, "49269.99");
    let tvm_fv_sem_juro = solve_tvm(&TvmInput {
        solve_for: Some("fv".into()),
        capitalizacao: Some("composto".into()),
        timing: Some("vencido".into()),
        pv: Some("10000".into()),
        pmt: Some("500".into()),
        rate_pct: Some("0".into()),
        nper: Some("12".into()),
        fv: None,
    })
    .unwrap();
    assert_eq!(tvm_fv_sem_juro.fv, "4000.00");

    // 5. Reajuste com piso anti-deflação.
    let reaj = build_reajuste_calculation(
        &serde_json::from_value(serde_json::json!({
            "valorInicial": "3000.00", "competenciaInicio": "2023-01", "competenciaFim": "2023-12",
            "periodicidadeMeses": 12, "serie": "IGP-M", "congelarDeflacao": true
        }))
        .unwrap(),
        &deps,
    )
    .unwrap();
    assert!(reaj.ciclos[0].deflacao_congelada);
    assert_eq!(reaj.resumo.valor_atual, "3000.00");

    // 7. Transição automática Lei 14.905/2024.
    let transicao = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2024-09-30",
            "correcao": {"tipo": "sem"},
            "juros": {"tipo": "transicao-lei-14905"},
            "itens": [{"id": "1", "especie": "debito", "descricao": "Título", "data": "2024-07-31", "valor": "10000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert!(parse_dec(&transicao.resumo.juros)
        .unwrap()
        .gt(&parse_dec("100").unwrap()));
    let memoria = &transicao.memoria[0];
    let meses = memoria.meses.as_ref().unwrap();
    assert!(meses
        .iter()
        .any(|m| m.regime.as_deref().unwrap_or("").contains("CC/2002")));
    assert!(meses
        .iter()
        .any(|m| m.regime.as_deref().unwrap_or("").contains("Lei 14.905")));

    // 8. Juros compostos 12 meses.
    let composto = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2025-01-31",
            "correcao": {"tipo": "sem"},
            "juros": {"tipo": "percentual-fixo", "percentual": "1", "capitalizacao": "composto"},
            "itens": [{"id": "comp-1", "especie": "debito", "descricao": "Principal", "data": "2024-01-31", "valor": "10000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(composto.resumo.juros, "1268.25");
    assert_eq!(composto.resumo.total, "11268.25");

    // 9. Desapropriação: compensatórios.
    let base_desapr = serde_json::json!({
        "atualizacaoAte": "2024-04-30",
        "correcao": {"tipo": "sem"},
        "juros": {"tipo": "percentual-fixo", "percentual": "0.5"},
        "jurosCompensatorios": {"percentual": "0.5", "incidirMoratoriosSobreCompensatorios": false},
        "itens": [{"id": "imovel", "especie": "debito", "descricao": "Indenização", "data": "2024-01-31", "valor": "10000.00"}]
    });
    let sem_sobre = build_civel_calculation(&parse_input(base_desapr.clone()), &deps).unwrap();
    assert_eq!(
        sem_sobre.resumo.juros_compensatorios.as_deref(),
        Some("150.00")
    );
    assert_eq!(sem_sobre.resumo.juros, "150.00");
    assert_eq!(sem_sobre.resumo.total, "10300.00");
    let mut com_sobre_json = base_desapr;
    com_sobre_json["jurosCompensatorios"]["incidirMoratoriosSobreCompensatorios"] =
        serde_json::json!(true);
    let com_sobre = build_civel_calculation(&parse_input(com_sobre_json), &deps).unwrap();
    assert_eq!(
        com_sobre.resumo.juros_compensatorios.as_deref(),
        Some("150.00")
    );
    assert_eq!(com_sobre.resumo.juros, "152.25");
    assert_eq!(com_sobre.resumo.total, "10302.25");

    // 10. Multa contratual + art. 523 + custas finais.
    let encargos = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2024-01-31",
            "correcao": {"tipo": "sem"},
            "juros": {"tipo": "sem"},
            "multaContratual": {"percentual": "2", "base": "debitos-atualizados"},
            "art523": "multa_e_honorarios_10",
            "custasFinais": "350.00",
            "itens": [{"id": "deb-enc", "especie": "debito", "descricao": "Contrato", "data": "2024-01-01", "valor": "1000.00"}]
        })),
        &deps,
    )
    .unwrap();
    assert_eq!(encargos.resumo.multa_contratual.as_deref(), Some("20.00"));
    assert_eq!(encargos.resumo.multa_art523.as_deref(), Some("102.00"));
    assert_eq!(encargos.resumo.honorarios_art523.as_deref(), Some("102.00"));
    assert_eq!(encargos.resumo.custas_finais.as_deref(), Some("350.00"));
    assert_eq!(encargos.resumo.total, "1574.00");
}

#[test]
fn cível_property_helpers() {
    // Propriedade: fator de correção direta e reversa se invertem (dentro do arredondamento de 6 casas).
    let mut series = BTreeMap::new();
    series.insert(
        "IPCA".to_string(),
        points(&[
            ("2024-01", "0.42"),
            ("2024-02", "0.83"),
            ("2024-03", "0.16"),
        ]),
    );
    let deps = MockDeps {
        series,
        legal: BTreeMap::new(),
    };
    let input = civel_correcao::CorrecaoInput {
        valor: "1000.00".into(),
        data_inicial: "2024-01-01".into(),
        data_final: "2024-04-01".into(),
        serie: Some("IPCA".into()),
        indice: None,
        pro_rata: Some(false),
        expurgar_deflacao: Some(false),
        juros_mensal_pct: None,
        capitalizacao_juros: None,
        multa_pct: None,
        honorarios_pct: None,
        series_comparadas: None,
    };
    let fwd = build_correcao_calculation(&input, &deps).unwrap();
    let rev_input = civel_correcao::CorrecaoInput {
        data_inicial: "2024-04-01".into(),
        data_final: "2024-01-01".into(),
        ..input
    };
    let rev = build_correcao_calculation(&rev_input, &deps).unwrap();
    let product = mul(
        &fwd.resumo.fator_correcao.parse_dec_test(),
        &rev.resumo.fator_correcao.parse_dec_test(),
    );
    assert!(
        (product.to_f64() - 1.0).abs() < 0.00001,
        "fator direto x reverso deve ser ~1, obtido {}",
        product.to_fixed_string(6, RoundingMode::HalfUp).unwrap()
    );
}

trait ParseDecTest {
    fn parse_dec_test(&self) -> Decimal;
}
impl ParseDecTest for String {
    fn parse_dec_test(&self) -> Decimal {
        parse_dec(self).unwrap()
    }
}

#[test]
fn civel_regressoes_vazios_e_overflow() {
    // Regressão I1: vetor sintético comparado ao Node/Senda (mesma entrada).
    let a = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2024-02-29",
            "juros": {"tipo": "percentual-fixo", "percentual": "1"},
            "itens": [{
                "id": "a", "especie": "debito", "descricao": "",
                "data": "2024-01-01", "jurosDe": "", "valor": "1000.00"
            }]
        })),
        &SemDependencias,
    )
    .unwrap();
    assert!(a.itens[0].descricao.is_none());
    assert_eq!(a.itens[0].juros_de, "2024-01-01");
    assert_eq!(a.itens[0].juros, "19.68");
    assert_eq!(a.itens[0].total, "1019.68");
    let item_json = serde_json::to_value(&a.itens[0]).unwrap();
    assert!(item_json.get("descricao").unwrap().is_null());
    let memoria = a.memoria.iter().find(|m| m.tipo == "juros").unwrap();
    assert_eq!(memoria.de.as_deref(), Some("2024-01-01"));
    assert_eq!(memoria.taxa_total.as_deref(), Some("1.967741935484"));
    let meses = memoria.meses.as_ref().unwrap();
    assert_eq!(meses.len(), 2);
    assert_eq!(meses[0].dias, 30);
    assert_eq!(meses[0].dias_no_mes, 31);
    assert_eq!(meses[0].taxa_aplicada, "0.967741935484");
    assert_eq!(meses[1].dias, 29);
    assert_eq!(meses[1].dias_no_mes, 29);

    let b = build_civel_calculation(
        &parse_input(serde_json::json!({
            "atualizacaoAte": "2024-02-29",
            "juros": {"tipo": "percentual-fixo", "percentual": "0.5"},
            "jurosCompensatorios": {
                "percentual": "0.5", "jurosDe": "", "capitalizacao": "simples"
            },
            "itens": [{
                "id": "b", "especie": "debito", "descricao": "Dano",
                "data": "2024-01-01", "valor": "1000.00"
            }]
        })),
        &SemDependencias,
    )
    .unwrap();
    assert_eq!(b.itens[0].juros_compensatorios.as_deref(), Some("9.84"));
    assert_eq!(b.itens[0].juros, "9.84");
    assert_eq!(b.itens[0].total, "1019.68");
    let memoria_comp = b
        .memoria
        .iter()
        .find(|m| m.tipo == "juros-compensatorios")
        .unwrap();
    assert_eq!(memoria_comp.de.as_deref(), Some("2024-01-01"));
    let memoria_juros = b.memoria.iter().find(|m| m.tipo == "juros").unwrap();
    assert_eq!(memoria_juros.de.as_deref(), Some("2024-01-01"));

    // Regressão I2: prazo_anos extremo não pode estourar i64 antes da validação.
    let sfh_input: SfhInput = serde_json::from_value(serde_json::json!({
        "sistema": "SACRE",
        "valorImovel": "120000.00",
        "valorFinanciado": "120000.00",
        "taxaJurosAnualNominalPct": "12.00",
        "trMensalPct": "0.50",
        "prazoAnos": i64::MAX
    }))
    .unwrap();
    let erro_sfh = build_sfh_calculation(&sfh_input).unwrap_err();
    assert!(erro_sfh.0.contains("prazo"));

    // Regressão I3: carência gigante é rejeitada antes de qualquer laço/alocação.
    let amort_input: AmortizacaoInput = serde_json::from_value(serde_json::json!({
        "sistema": "COMPARATIVO",
        "valorBem": "100000.00",
        "taxaJuros": "1.00",
        "prazoMeses": 12,
        "carenciaMeses": i64::MAX
    }))
    .unwrap();
    let erro_amort = build_amortizacao_calculation(&amort_input).unwrap_err();
    assert!(erro_amort.0.contains("carência"));
    let amort_601: AmortizacaoInput = serde_json::from_value(serde_json::json!({
        "sistema": "COMPARATIVO",
        "valorBem": "100000.00",
        "taxaJuros": "1.00",
        "prazoMeses": 12,
        "carenciaMeses": 601
    }))
    .unwrap();
    assert!(build_amortizacao_calculation(&amort_601).is_err());
}

#[test]
fn regressao_audit2_s04_civel_htm_import_respeita_limite_defensivo_2mib() {
    use atrium_calculos::civel_htm_import::{audit_legacy_htm_sheet, MAX_HTM_BYTES};

    let oversized = format!(
        "<table><tr><td>{}</td></tr></table>",
        "a".repeat(MAX_HTM_BYTES)
    );
    let err =
        audit_legacy_htm_sheet(&oversized).expect_err("HTML acima de 2 MiB deve ser recusado");
    assert!(
        err.0.contains("2 MiB"),
        "mensagem inesperada para limite de HTML: {}",
        err.0
    );
}
