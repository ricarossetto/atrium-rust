use atrium_calculos::decimal::*;
use atrium_calculos::pcd::*;
use atrium_calculos::pensao::*;
use atrium_calculos::previdenciario::*;
use atrium_calculos::projecao::*;
use atrium_calculos::qualidade_segurado::*;
use atrium_calculos::retorno::*;
use atrium_calculos::tempo_contribuicao::*;
use atrium_calculos::transicoes::*;

fn comps(de: &str, quantidade: usize, salario: &str) -> Vec<CompetenciaInput> {
    let (ano_str, mes_str) = de.split_once('-').unwrap();
    let ano: i32 = ano_str.parse().unwrap();
    let mes: i32 = mes_str.parse().unwrap();
    let mut lista = Vec::new();
    for indice in 0..quantidade {
        let total = mes - 1 + indice as i32;
        let year = ano + total / 12;
        let month = (total % 12) + 1;
        lista.push(CompetenciaInput {
            competencia: format!("{year:04}-{month:02}"),
            salario: salario.to_string(),
        });
    }
    lista
}

#[test]
fn tempo_contribuicao_matches_senda_vectors() {
    let simples: TempoInput = serde_json::from_value(serde_json::json!({
        "vinculos": [{"inicio": "2015-01-01", "fim": "2024-12-31", "empresa": "Empresa Teste"}]
    }))
    .unwrap();
    let simples = calcular_tempo_contribuicao(&simples).unwrap();
    assert_eq!(simples.total_dias, 3653);
    assert_eq!(simples.total.anos, 10);
    assert_eq!(simples.total.meses, 0);
    assert_eq!(simples.carencia_meses, 120);
    assert!(!simples.vinculos[0].concomitante);
    assert_eq!(simples.marcos.ate_ec20, 0);
    assert_eq!(simples.marcos.ate_ec103, 1778);
    assert_eq!(simples.marcos.apos_ec103, 1875);

    let concomitantes: TempoInput = serde_json::from_value(serde_json::json!({
        "dataReferencia": "2026-01-31",
        "vinculos": [
            {"inicio": "2024-01-01", "fim": "2024-06-30", "tipo": "empregado"},
            {"inicio": "2024-04-01", "fim": "2024-09-30", "tipo": "contribuinte_individual"}
        ]
    }))
    .unwrap();
    let concomitantes = calcular_tempo_contribuicao(&concomitantes).unwrap();
    assert_eq!(concomitantes.vinculos.len(), 2);
    assert_eq!(concomitantes.vinculos[0].dias, 182);
    assert!(concomitantes.vinculos[1].concomitante);
    assert_eq!(concomitantes.vinculos[1].dias, 92);
    assert!(concomitantes
        .avisos
        .iter()
        .any(|a| a.contains("concomitante")));
    assert_eq!(concomitantes.carencia_meses, 9);

    let com_fator: TempoInput = serde_json::from_value(serde_json::json!({
        "vinculos": [{"inicio": "2010-01-01", "fim": "2010-12-31", "tipo": "especial", "fator": 1.4}]
    }))
    .unwrap();
    let com_fator = calcular_tempo_contribuicao(&com_fator).unwrap();
    assert_eq!(com_fator.total_dias, 365);
    assert_eq!(com_fator.total_dias_efetivos, 511);
    assert!((com_fator.vinculos[0].fator - 1.4).abs() < 1e-9);

    let em_aberto: TempoInput = serde_json::from_value(serde_json::json!({
        "dataReferencia": "2026-01-10",
        "vinculos": [{"inicio": "2025-12-01"}]
    }))
    .unwrap();
    let em_aberto = calcular_tempo_contribuicao(&em_aberto).unwrap();
    assert_eq!(em_aberto.vinculos[0].fim, "2026-01-10");
    assert_eq!(em_aberto.vinculos[0].dias, 41);

    let bad = |value: serde_json::Value| -> bool {
        let parsed: Result<TempoInput, _> = serde_json::from_value(value);
        match parsed {
            Ok(input) => calcular_tempo_contribuicao(&input).is_err(),
            Err(_) => true,
        }
    };
    assert!(bad(serde_json::json!({})));
    assert!(bad(
        serde_json::json!({"vinculos": [{"inicio": "2024-13-01", "fim": "2024-12-01"}]})
    ));
    assert!(bad(
        serde_json::json!({"vinculos": [{"inicio": "2024-06-01", "fim": "2024-01-01"}]})
    ));
    assert!(bad(
        serde_json::json!({"vinculos": [{"inicio": "2024-01-01", "fim": "2024-12-31", "tipo": "inventado"}]})
    ));
    assert!(bad(
        serde_json::json!({"vinculos": [{"inicio": "2024-01-01", "fim": "2024-12-31", "fator": 9}]})
    ));
    assert!(bad(
        serde_json::json!({"vinculos": [{"inicio": "2024-01-01"}]})
    ));

    let graca12: PeriodoGracaInput = serde_json::from_value(serde_json::json!({
        "ultimaContribuicao": "2025-06-15", "contribuicoesMeses": 30, "dataReferencia": "2026-06-30"
    }))
    .unwrap();
    let graca12 = calcular_periodo_graca(&graca12).unwrap();
    assert_eq!(graca12.meses_periodo, 12);
    assert_eq!(graca12.fim_periodo, "2026-06-30");
    assert_eq!(graca12.mantem_qualidade, Some(true));

    let graca24: PeriodoGracaInput = serde_json::from_value(serde_json::json!({
        "ultimaContribuicao": "2025-06-15", "contribuicoesMeses": 130, "dataReferencia": "2026-12-31"
    }))
    .unwrap();
    let graca24 = calcular_periodo_graca(&graca24).unwrap();
    assert!(graca24.prorrogacao);
    assert_eq!(graca24.meses_periodo, 24);
    assert_eq!(graca24.fim_periodo, "2027-06-30");
    assert_eq!(graca24.mantem_qualidade, Some(true));
    assert!(graca24.avisos.iter().any(|a| a.contains("24 meses")));

    let perdida: PeriodoGracaInput = serde_json::from_value(serde_json::json!({
        "ultimaContribuicao": "2024-01-10", "contribuicoesMeses": 40, "dataReferencia": "2026-01-01"
    }))
    .unwrap();
    let perdida = calcular_periodo_graca(&perdida).unwrap();
    assert_eq!(perdida.fim_periodo, "2025-01-31");
    assert_eq!(perdida.mantem_qualidade, Some(false));

    let desempregado: PeriodoGracaInput = serde_json::from_value(serde_json::json!({
        "ultimaContribuicao": "2025-01-05", "contribuicoesMeses": 30,
        "desempregoComprovado": true, "dataReferencia": "2026-03-01"
    }))
    .unwrap();
    let desempregado = calcular_periodo_graca(&desempregado).unwrap();
    assert_eq!(desempregado.acrescimo_desemprego, 12);
    assert_eq!(desempregado.fim_periodo, "2027-01-31");
    assert_eq!(desempregado.mantem_qualidade, Some(true));

    assert!(calcular_periodo_graca(
        &serde_json::from_value(serde_json::json!({
            "ultimaContribuicao": "2025-06-15", "contribuicoesMeses": -1
        }))
        .unwrap()
    )
    .is_err());
    assert!(calcular_periodo_graca(
        &serde_json::from_value(serde_json::json!({
            "ultimaContribuicao": "15/06/2025", "contribuicoesMeses": 10
        }))
        .unwrap()
    )
    .is_err());
}

#[test]
fn transicoes_match_senda_vectors() {
    assert_eq!(pontos_exigidos("masculino", 2019).unwrap(), 96);
    assert_eq!(pontos_exigidos("feminino", 2026).unwrap(), 93);
    assert_eq!(pontos_exigidos("masculino", 2035).unwrap(), 105);
    assert_eq!(pontos_exigidos("feminino", 2040).unwrap(), 100);
    assert_eq!(idade_exigida_meses("feminino", 2019).unwrap(), 56 * 12);
    assert_eq!(idade_exigida_meses("feminino", 2031).unwrap(), 62 * 12);
    assert_eq!(idade_exigida_meses("feminino", 2040).unwrap(), 62 * 12);
    assert_eq!(idade_exigida_meses("masculino", 2027).unwrap(), 65 * 12);
    assert!(pontos_exigidos("outro", 2026).is_err());

    let input = |v: serde_json::Value| -> TransicoesInput { serde_json::from_value(v).unwrap() };
    let homem = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1964-05-10",
        "mesesAteReforma": 397, "mesesAposReforma": 47, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert_eq!(homem.idade_anos, 62);
    assert_eq!(homem.tempo_total_anos, 37);
    assert!(
        !homem
            .regras
            .iter()
            .find(|r| r.id == "direito-adquirido")
            .unwrap()
            .elegivel
    );
    let regra_pontos = homem.regras.iter().find(|r| r.id == "pontos").unwrap();
    assert!(!regra_pontos.elegivel);
    assert_eq!(regra_pontos.faltas.as_ref().unwrap().pontos, Some(4));
    assert!(
        !homem
            .regras
            .iter()
            .find(|r| r.id == "idade-progressiva")
            .unwrap()
            .elegivel
    );
    let p50 = homem.regras.iter().find(|r| r.id == "pedagio-50").unwrap();
    assert!(p50.elegivel);
    assert_eq!(p50.rmi, "fator-previdenciario");
    assert!(p50
        .observacao
        .as_deref()
        .unwrap()
        .contains("fator previdenciário"));
    assert!(
        homem
            .regras
            .iter()
            .find(|r| r.id == "pedagio-100")
            .unwrap()
            .elegivel
    );
    assert_eq!(
        homem
            .regras
            .iter()
            .find(|r| r.id == "pedagio-100")
            .unwrap()
            .rmi,
        "100%-media"
    );
    assert!(
        !homem
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap()
            .elegivel
    );
    assert_eq!(homem.observacoes.len(), 3);

    let mulher = build_transicoes(&input(serde_json::json!({
        "sexo": "feminino", "dataNascimento": "1970-10-01",
        "mesesAteReforma": 240, "mesesAposReforma": 90, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert_eq!(mulher.idade_anos, 55);
    let p50m = mulher.regras.iter().find(|r| r.id == "pedagio-50").unwrap();
    assert_eq!(p50m.faltas.as_ref().unwrap().aplicavel, Some(false));
    assert!(p50m
        .observacao
        .as_deref()
        .unwrap()
        .contains("não aplicável"));
    let p100m = mulher
        .regras
        .iter()
        .find(|r| r.id == "pedagio-100")
        .unwrap();
    assert_eq!(p100m.faltas.as_ref().unwrap().tempo_meses, Some(150));
    assert_eq!(p100m.faltas.as_ref().unwrap().idade_meses, Some(13));

    let mulher_elegivel = build_transicoes(&input(serde_json::json!({
        "sexo": "feminino", "dataNascimento": "1966-03-01",
        "mesesAteReforma": 360, "mesesAposReforma": 60, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert!(
        mulher_elegivel
            .regras
            .iter()
            .find(|r| r.id == "direito-adquirido")
            .unwrap()
            .elegivel
    );
    assert!(
        mulher_elegivel
            .regras
            .iter()
            .find(|r| r.id == "pontos")
            .unwrap()
            .elegivel
    );
    assert!(
        mulher_elegivel
            .regras
            .iter()
            .find(|r| r.id == "idade-progressiva")
            .unwrap()
            .elegivel
    );
    assert_eq!(
        mulher_elegivel
            .regras
            .iter()
            .find(|r| r.id == "pedagio-100")
            .unwrap()
            .faltas
            .as_ref()
            .unwrap()
            .aplicavel,
        Some(false)
    );
    assert_eq!(
        mulher_elegivel
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap()
            .faltas
            .as_ref()
            .unwrap()
            .idade_meses,
        Some(18)
    );

    assert!(build_transicoes(&input(serde_json::json!({"sexo": "feminino"}))).is_err());
    assert!(build_transicoes(&input(
        serde_json::json!({"sexo": "outro", "dataNascimento": "1970-01-01"})
    ))
    .is_err());
    assert!(build_transicoes(&input(serde_json::json!({"sexo": "feminino", "dataNascimento": "1970-01-01", "mesesAteReforma": -1}))).is_err());
    assert!(build_transicoes(&input(
        serde_json::json!({"sexo": "feminino", "dataNascimento": "1970-13-01"})
    ))
    .is_err());

    let mulher28 = build_transicoes(&input(serde_json::json!({
        "sexo": "feminino", "dataNascimento": "1970-10-01",
        "mesesAteReforma": 336, "mesesAposReforma": 36, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert!(
        !mulher28
            .regras
            .iter()
            .find(|r| r.id == "pedagio-50")
            .unwrap()
            .elegivel
    );
    let mulher28mais = build_transicoes(&input(serde_json::json!({
        "sexo": "feminino", "dataNascimento": "1970-10-01",
        "mesesAteReforma": 337, "mesesAposReforma": 35, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert!(
        mulher28mais
            .regras
            .iter()
            .find(|r| r.id == "pedagio-50")
            .unwrap()
            .elegivel
    );
    let homem33 = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1964-05-10",
        "mesesAteReforma": 396, "mesesAposReforma": 48, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert!(
        !homem33
            .regras
            .iter()
            .find(|r| r.id == "pedagio-50")
            .unwrap()
            .elegivel
    );
    let homem33mais = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1964-05-10",
        "mesesAteReforma": 397, "mesesAposReforma": 47, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    let h50 = homem33mais
        .regras
        .iter()
        .find(|r| r.id == "pedagio-50")
        .unwrap();
    assert!(h50.elegivel);
    assert_eq!(h50.requisitos[0], "Faltavam menos de 2 anos em 13/11/2019");

    let homem_pos15 = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1961-12-05",
        "mesesAteReforma": 0, "mesesAposReforma": 180, "dataReferencia": "2026-12-05"
    })))
    .unwrap();
    let regra_pos15 = homem_pos15
        .regras
        .iter()
        .find(|r| r.id == "idade-permanente")
        .unwrap();
    assert_eq!(regra_pos15.fundamento, "EC 103/2019, art. 19");
    assert!(!regra_pos15.elegivel);
    assert_eq!(regra_pos15.faltas.as_ref().unwrap().tempo_meses, Some(60));
    assert!(regra_pos15
        .faltas
        .as_ref()
        .unwrap()
        .carencia_meses
        .is_none());

    let homem_pos20 = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1961-12-05",
        "mesesAteReforma": 0, "mesesAposReforma": 240, "dataReferencia": "2026-12-05"
    })))
    .unwrap();
    assert!(
        homem_pos20
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap()
            .elegivel
    );
    let mulher_pos15 = build_transicoes(&input(serde_json::json!({
        "sexo": "feminino", "dataNascimento": "1964-12-05",
        "mesesAteReforma": 0, "mesesAposReforma": 180, "dataReferencia": "2026-12-05"
    })))
    .unwrap();
    let regra_mulher = mulher_pos15
        .regras
        .iter()
        .find(|r| r.id == "idade-permanente")
        .unwrap();
    assert_eq!(regra_mulher.fundamento, "EC 103/2019, art. 19");
    assert!(regra_mulher.elegivel);

    let pre_reforma = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1956-03-01",
        "mesesAteReforma": 305, "mesesAposReforma": 115, "dataReferencia": "2026-09-18"
    })))
    .unwrap();
    assert_eq!(
        pre_reforma
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap()
            .fundamento,
        "EC 103/2019, art. 18"
    );
    assert!(
        pre_reforma
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap()
            .elegivel
    );

    for (data_ref, esperada) in [
        ("2019-11-13", "60"),
        ("2020-11-13", "60,5"),
        ("2021-11-13", "61"),
        ("2022-11-13", "61,5"),
        ("2023-11-13", "62"),
        ("2026-11-13", "62"),
    ] {
        let r = build_transicoes(&input(serde_json::json!({
            "sexo": "feminino", "dataNascimento": "1959-11-13",
            "mesesAteReforma": 300, "mesesAposReforma": 0, "dataReferencia": data_ref
        })))
        .unwrap();
        let regra = r
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap();
        assert_eq!(regra.fundamento, "EC 103/2019, art. 18");
        assert!(
            regra.requisitos[0].contains(&format!("{esperada} anos")),
            "{}",
            regra.requisitos[0]
        );
    }

    let pos_reforma = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1961-12-05",
        "mesesAteReforma": 0, "mesesAposReforma": 480, "dataReferencia": "2026-12-05"
    })))
    .unwrap();
    let pontos_pos = pos_reforma
        .regras
        .iter()
        .find(|r| r.id == "pontos")
        .unwrap();
    let idade_pos = pos_reforma
        .regras
        .iter()
        .find(|r| r.id == "idade-progressiva")
        .unwrap();
    assert!(!pontos_pos.elegivel);
    assert_eq!(pontos_pos.faltas.as_ref().unwrap().aplicavel, Some(false));
    assert!(!idade_pos.elegivel);
    assert_eq!(idade_pos.faltas.as_ref().unwrap().aplicavel, Some(false));
    assert!(pos_reforma
        .regras
        .iter()
        .find(|r| r.id == "idade-permanente")
        .unwrap()
        .observacao
        .as_deref()
        .unwrap()
        .contains("Enquadramento pós-reforma inferido"));

    let pre_flag = build_transicoes(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1961-12-05",
        "mesesAteReforma": 0, "mesesAposReforma": 480, "dataReferencia": "2026-12-05",
        "filiadoAntesReforma": true
    })))
    .unwrap();
    assert!(
        pre_flag
            .regras
            .iter()
            .find(|r| r.id == "pontos")
            .unwrap()
            .elegivel
    );
    assert!(
        pre_flag
            .regras
            .iter()
            .find(|r| r.id == "idade-progressiva")
            .unwrap()
            .elegivel
    );
    assert!(!pre_flag
        .regras
        .iter()
        .find(|r| r.id == "idade-permanente")
        .unwrap()
        .observacao
        .as_deref()
        .unwrap()
        .contains("Enquadramento pós-reforma inferido"));
}

#[test]
fn previdenciario_matches_senda_vectors() {
    let input =
        |v: serde_json::Value| -> PrevidenciarioInput { serde_json::from_value(v).unwrap() };
    let _ = input;
    let mulher25 = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2000-01", 300, "2000.00"),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(mulher25.resumo.competencias, 300);
    assert_eq!(mulher25.resumo.carencia_meses, 300);
    assert_eq!(mulher25.resumo.soma_salarios, "600000.00");
    assert_eq!(mulher25.resumo.salario_beneficio, "2000.00");
    assert_eq!(mulher25.resumo.coeficiente, "80.00");
    assert_eq!(mulher25.resumo.rmi, "1600.00");
    assert!(mulher25.resumo.limite_aplicado.is_none());
    assert_eq!(mulher25.parametros.anos, 25);
    assert_eq!(mulher25.parametros.meses_restantes, 0);
    assert_eq!(mulher25.parametros.divisor, 300);
    assert_eq!(mulher25.primeira_competencia, "2000-01");
    assert_eq!(mulher25.ultima_competencia, "2024-12");
    assert_eq!(mulher25.memoria.len(), 3);
    assert!(serde_json::to_string(&mulher25).is_ok());

    let homem20 = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("masculino".into()),
        competencias: comps("2000-01", 240, "1500.00"),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(homem20.resumo.salario_beneficio, "1500.00");
    assert_eq!(homem20.resumo.coeficiente, "60.00");
    assert_eq!(homem20.resumo.rmi, "900.00");

    let mulher14 = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2000-01", 168, "1000.00"),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(mulher14.parametros.anos, 14);
    assert_eq!(mulher14.resumo.coeficiente, "60.00");
    assert!(mulher14
        .avisos
        .iter()
        .any(|a| a.contains("abaixo do mínimo")));

    let com_teto = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2000-01", 300, "10000.00"),
        teto: Some("7000.00".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(com_teto.resumo.rmi_bruta, "8000.00");
    assert_eq!(com_teto.resumo.rmi, "7000.00");
    assert_eq!(com_teto.resumo.limite_aplicado.as_deref(), Some("teto"));
    assert!(com_teto.memoria.iter().any(|m| m.tipo == "limite"));

    let com_piso = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("masculino".into()),
        competencias: comps("2026-01", 12, "1000.00"),
        piso: Some("1518.00".into()),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(com_piso.resumo.rmi_bruta, "600.00");
    assert_eq!(com_piso.resumo.rmi, "1518.00");
    assert_eq!(com_piso.resumo.limite_aplicado.as_deref(), Some("piso"));

    let com_divisor = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2022-01", 50, "1000.00"),
        divisor_minimo: Some(true),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(com_divisor.parametros.divisor, 108);
    assert!(com_divisor.parametros.divisor_minimo_aplicado);
    assert_eq!(com_divisor.resumo.salario_beneficio, "462.96");
    assert_eq!(com_divisor.resumo.coeficiente, "60.00");
    assert_eq!(com_divisor.resumo.rmi, "277.78");
    assert!(com_divisor
        .avisos
        .iter()
        .any(|a| a.contains("Divisor mínimo")));
    assert_eq!(
        com_divisor.memoria[0].descricao,
        "Soma de 50 competências dividida por 108"
    );

    let sem_divisor = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2022-01", 50, "1000.00"),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(sem_divisor.resumo.salario_beneficio, "1000.00");
    assert_eq!(sem_divisor.resumo.rmi, "600.00");

    assert_eq!(
        to_fixed_string(
            &media_salarios(&[
                CompetenciaInput {
                    competencia: "2020-01".into(),
                    salario: "1000".into()
                },
                CompetenciaInput {
                    competencia: "2020-02".into(),
                    salario: "2000".into()
                }
            ])
            .unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "1500.00"
    );
    assert_eq!(
        to_fixed_string(
            &coeficiente_progressivo("feminino", 180).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "60.00"
    );
    assert_eq!(
        to_fixed_string(
            &coeficiente_progressivo("feminino", 240).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "70.00"
    );
    assert_eq!(
        to_fixed_string(
            &coeficiente_progressivo("masculino", 240).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "60.00"
    );
    assert_eq!(
        to_fixed_string(
            &coeficiente_progressivo("masculino", 300).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "70.00"
    );
    assert!(coeficiente_progressivo("outro", 240).is_err());
    assert_eq!(
        to_fixed_string(
            &coeficiente_progressivo("feminino", 480).unwrap(),
            2,
            RoundingMode::HalfUp
        )
        .unwrap(),
        "100.00"
    );
    assert!(media_salarios(&[]).is_err());

    let mulher_40_anos = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("1994-07", 480, "5000.00"),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(mulher_40_anos.resumo.salario_beneficio, "5000.00");
    assert_eq!(mulher_40_anos.resumo.coeficiente, "100.00");
    assert_eq!(mulher_40_anos.resumo.rmi, "5000.00");

    let desc = describe_previdenciario_input(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2026-01", 3, "1000"),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(desc.competencias, 3);
    let desc2 = describe_previdenciario_input(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2026-01", 3, "1000"),
        divisor_minimo: Some(true),
        corrigir_salarios: Some(true),
        ..Default::default()
    })
    .unwrap();
    assert!(desc2.divisor_minimo);
    assert!(desc2.corrigir_salarios);

    let mut comps_correcao = vec![CompetenciaInput {
        competencia: "2004-01".into(),
        salario: "3000.00".into(),
    }];
    comps_correcao.extend(comps("2004-02", 9, "2000.00"));
    let com_correcao = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        corrigir_salarios: Some(true),
        referencia_correcao: Some("2025-02".into()),
        competencias: comps_correcao,
        ..Default::default()
    })
    .unwrap();
    assert!(com_correcao.parametros.correcao_ativa);
    assert_eq!(
        com_correcao.parametros.referencia_correcao.as_deref(),
        Some("2025-02")
    );
    assert_eq!(com_correcao.parametros.descarte_aplicado, Some(true));
    let correcao = com_correcao.correcao.as_ref().unwrap();
    assert_eq!(correcao.parcelas[0].corrigido, "7655.80");
    assert_eq!(correcao.consideradas, 8);
    assert_eq!(
        com_correcao.resumo.salario_beneficio,
        correcao.salario_beneficio
    );
    assert!(com_correcao.avisos.iter().any(|a| a.contains("INPC")));
    assert!(com_correcao
        .avisos
        .iter()
        .any(|a| a.contains("anteriores a 2001")));

    let bad = |v: serde_json::Value| match serde_json::from_value::<PrevidenciarioInput>(v) {
        Ok(input) => build_previdenciario_calculation(&input).is_err(),
        Err(_) => true,
    };
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "corrigirSalarios": true, "referenciaCorrecao": "2026-13", "competencias": [{"competencia": "2026-01", "salario": "1000"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": []})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "outro", "competencias": [{"competencia": "2026-01", "salario": "1000"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [{"competencia": "1990-01", "salario": "1000"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [{"competencia": "2026-13", "salario": "1000"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [{"competencia": "2026-01", "salario": "1000"}, {"competencia": "2026-01", "salario": "1000"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [{"competencia": "2026-01", "salario": "0"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [{"competencia": "2026-01", "salario": "-1"}]})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [{"competencia": "2026-01", "salario": "1000"}, {"competencia": "2026-02", "salario": "1000"}, {"competencia": "2026-03", "salario": "1000"}], "piso": "2000", "teto": "1000"})
    ));
    assert!(bad(
        serde_json::json!({"sexo": "feminino", "competencias": [null]})
    ));

    let mut trans_comp = comps("1994-07", 305, "1000.00");
    trans_comp.extend(comps("2019-12", 115, "2000.00"));
    let com_transicoes = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("masculino".into()),
        data_nascimento: Some("1956-03-01".into()),
        data_referencia: Some("2026-09-18".into()),
        competencias: trans_comp,
        ..Default::default()
    })
    .unwrap();
    let trans = com_transicoes.transicoes.as_ref().unwrap();
    assert_eq!(trans.regras.len(), 6);
    assert_eq!(trans.tempo_total_meses, 420);
    assert_eq!(trans.tempo_ate_reforma_meses, 305);
    assert!(
        trans
            .regras
            .iter()
            .find(|r| r.id == "pontos")
            .unwrap()
            .elegivel
    );
    assert!(
        trans
            .regras
            .iter()
            .find(|r| r.id == "idade-permanente")
            .unwrap()
            .elegivel
    );
    assert_eq!(
        trans
            .regras
            .iter()
            .find(|r| r.id == "pedagio-50")
            .unwrap()
            .faltas
            .as_ref()
            .unwrap()
            .aplicavel,
        Some(false)
    );

    let sem_nascimento = build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2024-01", 3, "2000.00"),
        ..Default::default()
    })
    .unwrap();
    assert!(sem_nascimento.transicoes.is_none());
    assert!(build_previdenciario_calculation(&PrevidenciarioInput {
        sexo: Some("feminino".into()),
        competencias: comps("2024-01", 3, "2000.00"),
        data_nascimento: Some("1966-13-01".into()),
        ..Default::default()
    })
    .is_err());

    let rmi_corrigida = calcular_rmi_com_correcao(
        &[
            CompetenciaInput {
                competencia: "2004-01".into(),
                salario: "3000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-02".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-03".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-04".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-05".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-06".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-07".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-08".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-09".into(),
                salario: "2000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-10".into(),
                salario: "50.00".into(),
            },
        ],
        "2025-02",
        true,
        None,
    )
    .unwrap();
    assert_eq!(rmi_corrigida.pbc, 10);
    assert_eq!(rmi_corrigida.consideradas, 8);
    assert_eq!(rmi_corrigida.descartadas, 2);
    assert_eq!(rmi_corrigida.parcelas[0].teto, "2400.00");
    assert_eq!(rmi_corrigida.parcelas[0].considerado, "2400.00");
    assert_eq!(rmi_corrigida.parcelas[0].corrigido, "7655.80");
    assert!(rmi_corrigida
        .parcelas_descartadas
        .contains(&"2004-10".to_string()));
    assert!(!rmi_corrigida
        .parcelas_descartadas
        .contains(&"2004-01".to_string()));
    assert!(rmi_corrigida.fontes.tetos.contains("Portarias"));
    assert!(rmi_corrigida.fontes.inpc.contains("SGS/BCB"));

    let sem_descarte = calcular_rmi_com_correcao(
        &[
            CompetenciaInput {
                competencia: "2004-01".into(),
                salario: "1000.00".into(),
            },
            CompetenciaInput {
                competencia: "2004-02".into(),
                salario: "1000.00".into(),
            },
        ],
        "2025-02",
        false,
        None,
    )
    .unwrap();
    assert_eq!(sem_descarte.consideradas, 2);
    assert_eq!(sem_descarte.descartadas, 0);
    assert!(calcular_rmi_com_correcao(&[], "2025-02", true, None).is_err());
    assert!(calcular_rmi_com_correcao(
        &[CompetenciaInput {
            competencia: "2026-13".into(),
            salario: "1000".into()
        }],
        "2025-02",
        true,
        None
    )
    .is_err());
}

#[test]
fn pcd_e_retorno_match_senda_vectors() {
    assert_eq!(tempo_minimo_pcd("grave", "feminino").unwrap(), 240);
    assert_eq!(tempo_minimo_pcd("grave", "masculino").unwrap(), 300);
    assert_eq!(tempo_minimo_pcd("moderada", "feminino").unwrap(), 288);
    assert_eq!(tempo_minimo_pcd("leve", "masculino").unwrap(), 396);
    assert!(tempo_minimo_pcd("inventado", "feminino").is_err());
    assert!(tempo_minimo_pcd("grave", "outro").is_err());

    let pcd_elegivel: PcdInput = serde_json::from_value(serde_json::json!({
        "sexo": "feminino", "grau": "grave", "tempoMeses": 260, "carenciaMeses": 210,
        "idadeAnos": 57, "media": "6554.10", "teto": "8157.41", "piso": "1518.00"
    }))
    .unwrap();
    let pcd_elegivel = avaliar_aposentadoria_pcd(&pcd_elegivel).unwrap();
    assert!(pcd_elegivel.elegivel);
    assert_eq!(pcd_elegivel.coeficiente.as_deref(), Some("100.00"));
    assert_eq!(pcd_elegivel.rmi.as_deref(), Some("6554.10"));
    assert!(pcd_elegivel.limite_aplicado.is_none());
    assert!(pcd_elegivel
        .avisos
        .iter()
        .any(|a| a.contains("100% do salário de benefício")));

    let pcd_faltante: PcdInput = serde_json::from_value(serde_json::json!({
        "sexo": "masculino", "grau": "moderada", "tempoMeses": 300, "carenciaMeses": 150
    }))
    .unwrap();
    let pcd_faltante = avaliar_aposentadoria_pcd(&pcd_faltante).unwrap();
    assert!(!pcd_faltante.elegivel);
    assert_eq!(pcd_faltante.faltantes.len(), 2);
    assert_eq!(
        pcd_faltante.faltantes[0].requisito,
        "Tempo de contribuição na condição de PcD"
    );
    assert_eq!(pcd_faltante.faltantes[0].faltam_meses, 48);
    assert_eq!(pcd_faltante.faltantes[1].faltam_meses, 30);
    assert!(pcd_faltante.rmi.is_none());

    let pcd_teto: PcdInput = serde_json::from_value(serde_json::json!({
        "sexo": "feminino", "grau": "grave", "tempoMeses": 240, "carenciaMeses": 180,
        "media": "9000.00", "teto": "8157.41"
    }))
    .unwrap();
    let pcd_teto = avaliar_aposentadoria_pcd(&pcd_teto).unwrap();
    assert_eq!(pcd_teto.rmi.as_deref(), Some("8157.41"));
    assert_eq!(pcd_teto.limite_aplicado.as_deref(), Some("teto"));

    assert!(avaliar_aposentadoria_pcd(
        &serde_json::from_value(serde_json::json!({
            "sexo": "feminino", "grau": "grave", "tempoMeses": -1, "carenciaMeses": 180
        }))
        .unwrap()
    )
    .is_err());
    assert!(avaliar_aposentadoria_pcd(&serde_json::from_value(serde_json::json!({
        "sexo": "feminino", "grau": "grave", "tempoMeses": 240, "carenciaMeses": 180, "media": "-5"
    })).unwrap()).is_err());

    let fator = fator_previdenciario("masculino", 55.0, 420, Some("25")).unwrap();
    assert_eq!(fator.tempo_contribuicao_anos, "35.0000");
    assert_eq!(fator.alfa, "0.31");
    assert_eq!(fator.fator, "0.7198");
    assert_eq!(fator.acrescimo_mulher_anos, 0.0);
    assert_eq!(
        fator.tempo_contribuicao_efetivo_anos,
        fator.tempo_contribuicao_anos
    );
    let fator_mulher = fator_previdenciario("feminino", 60.0, 360, Some("24")).unwrap();
    assert_eq!(fator_mulher.alfa, "0.26");
    assert_eq!(fator_mulher.fator, "0.5454");
    assert_eq!(fator_mulher.tempo_contribuicao_anos, "30.0000");
    assert_eq!(fator_mulher.acrescimo_mulher_anos, 0.0);
    assert_eq!(fator_mulher.tempo_contribuicao_efetivo_anos, "30.0000");
    assert!(!fator_mulher
        .avisos
        .iter()
        .any(|aviso| aviso.contains("5 anos")));
    assert!(!fator_mulher
        .avisos
        .iter()
        .any(|aviso| aviso.contains("acréscimo legal")));
    // Alfa depende do sexo também em outras idades/tempos (sem +5 anos artificiais).
    let mulher_outra = fator_previdenciario("feminino", 55.0, 300, Some("25")).unwrap();
    assert_eq!(mulher_outra.alfa, "0.26");
    assert_eq!(mulher_outra.tempo_contribuicao_anos, "25.0000");
    assert_eq!(mulher_outra.tempo_contribuicao_efetivo_anos, "25.0000");
    assert_eq!(mulher_outra.acrescimo_mulher_anos, 0.0);
    assert_eq!(mulher_outra.fator, "0.4199");
    let homem_outro = fator_previdenciario("masculino", 60.0, 360, Some("24")).unwrap();
    assert_eq!(homem_outro.alfa, "0.31");
    assert_eq!(homem_outro.tempo_contribuicao_anos, "30.0000");
    assert_eq!(homem_outro.tempo_contribuicao_efetivo_anos, "30.0000");
    assert_eq!(homem_outro.acrescimo_mulher_anos, 0.0);
    assert_eq!(homem_outro.fator, "0.6560");
    assert_eq!(
        homem_outro.formula,
        "(Tc × a / Es) × [1 + (Id + Tc × a) / 100]"
    );
    assert!(fator_previdenciario("outro", 55.0, 420, Some("25")).is_err());
    assert!(fator_previdenciario("masculino", 55.0, 420, Some("0")).is_err());

    let retorno: RetornoInput = serde_json::from_value(serde_json::json!({
        "rmi": "6554.10", "mesesRecebimento": 300, "idadeAnos": 57, "contribuicoesTotais": "250000.00"
    }))
    .unwrap();
    let retorno = calcular_retorno(&retorno).unwrap();
    assert_eq!(retorno.meses_recebimento, 300);
    assert_eq!(retorno.decimos, 25);
    assert_eq!(retorno.bruto_com_decimo, format!("{:.2}", 6554.10 * 325.0));
    assert!(parse_dec(&retorno.irrf_mensal).unwrap().is_positive());
    assert!(parse_dec(&retorno.liquido)
        .unwrap()
        .lt(&parse_dec(&retorno.bruto_com_decimo).unwrap()));
    assert!(parse_dec(retorno.retorno.as_deref().unwrap())
        .unwrap()
        .gt(&parse_dec("1").unwrap()));

    let isento: RetornoInput = serde_json::from_value(serde_json::json!({
        "rmi": "1800.00", "mesesRecebimento": 120, "idadeAnos": 66, "contribuicoesTotais": "100000.00"
    }))
    .unwrap();
    let isento = calcular_retorno(&isento).unwrap();
    assert!(isento.isento_65);
    assert_eq!(isento.irrf_mensal, "0.00");
    assert!(isento.avisos.iter().any(|a| a.contains("Isenção de IRRF")));

    let sem13: RetornoInput = serde_json::from_value(serde_json::json!({
        "rmi": "3000.00", "mesesRecebimento": 24, "decimoTerceiro": false
    }))
    .unwrap();
    let sem13 = calcular_retorno(&sem13).unwrap();
    assert_eq!(sem13.decimos, 0);
    assert_eq!(sem13.bruto_com_decimo, sem13.bruto);
    assert!(sem13.retorno.is_none());

    assert!(calcular_retorno(
        &serde_json::from_value(serde_json::json!({"rmi": "0", "mesesRecebimento": 12})).unwrap()
    )
    .is_err());
    assert!(calcular_retorno(
        &serde_json::from_value(serde_json::json!({"rmi": "3000", "mesesRecebimento": 0})).unwrap()
    )
    .is_err());
    assert!(calcular_retorno(
        &serde_json::from_value(
            serde_json::json!({"rmi": "3000", "mesesRecebimento": 12, "contribuicoesTotais": "-1"})
        )
        .unwrap()
    )
    .is_err());
}

#[test]
fn qualidade_segurado_match_senda_vectors() {
    let r = periodo_graca_facultativo(Some("2026-03-10")).unwrap();
    assert_eq!(r.grace_months, 6);
    assert_eq!(r.last_grace_month, "2026-09");
    assert_eq!(r.latest_payment_date, "2026-11-15");
    assert_eq!(r.quality_loss_date, "2026-11-16");
    assert_eq!(r.explanation.len(), 3);
    let virada = periodo_graca_facultativo(Some("2026-10-05")).unwrap();
    assert_eq!(virada.last_grace_month, "2027-04");
    assert_eq!(virada.latest_payment_date, "2027-06-15");
    assert_eq!(virada.quality_loss_date, "2027-06-16");
    let inicio = periodo_graca_facultativo(Some("2026-01-01")).unwrap();
    let fim = periodo_graca_facultativo(Some("2026-01-31")).unwrap();
    assert_eq!(inicio.last_grace_month, fim.last_grace_month);
    assert_eq!(inicio.latest_payment_date, fim.latest_payment_date);
    assert!(periodo_graca_facultativo(Some("10/03/2026")).is_err());
    assert!(periodo_graca_facultativo(None).is_err());
    assert!(periodo_graca_facultativo(Some("2026-02-30")).is_err());

    let e: QualidadeInput = serde_json::from_value(serde_json::json!({
        "stoppedContributing": true, "currentlyReceivingBenefit": false,
        "insuredCategory": "facultative", "lastContributionDate": "2026-03-10"
    }))
    .unwrap();
    let e = avaliar_qualidade_segurado(&e).unwrap();
    assert_eq!(e.status, "experimental");
    assert_eq!(e.modelo_aplicado.as_deref(), Some("facultativa"));
    assert!(!e.legal_validation_performed);
    assert!(!e.actual_entitlement_verified);
    assert_eq!(e.policy_version, QUALIDADE_FACULTATIVA_POLICY);
    assert_eq!(
        e.data
            .as_ref()
            .unwrap()
            .native_result
            .facultativa
            .as_ref()
            .unwrap()
            .quality_loss_date,
        "2026-11-16"
    );
    assert!(e.warnings.iter().any(|w| w.contains("experimental")));

    let unsupported: QualidadeInput = serde_json::from_value(serde_json::json!({
        "stoppedContributing": false, "currentlyReceivingBenefit": false,
        "insuredCategory": "employee", "lastContributionDate": "2026-03-10"
    }))
    .unwrap();
    let unsupported = avaliar_qualidade_segurado(&unsupported).unwrap();
    assert_eq!(unsupported.status, "unsupported");
    assert!(unsupported.data.is_none());
    assert!(unsupported
        .missing
        .as_ref()
        .unwrap()
        .contains(&"qualidade_modelo_aplicavel".to_string()));

    let benef: QualidadeInput = serde_json::from_value(serde_json::json!({
        "stoppedContributing": true, "currentlyReceivingBenefit": true,
        "insuredCategory": "facultative", "lastContributionDate": "2026-03-10"
    }))
    .unwrap();
    assert_eq!(
        avaliar_qualidade_segurado(&benef).unwrap().status,
        "unsupported"
    );

    let geral: QualidadeInput = serde_json::from_value(serde_json::json!({
        "stoppedContributing": true, "currentlyReceivingBenefit": false,
        "insuredCategory": "employee", "lastContributionDate": "2026-03-10",
        "contribuicoesMeses": 36, "dataReferencia": "2026-12-01"
    }))
    .unwrap();
    let geral = avaliar_qualidade_segurado(&geral).unwrap();
    assert_eq!(geral.status, "experimental");
    assert_eq!(geral.modelo_aplicado.as_deref(), Some("geral"));
    let g = geral
        .data
        .as_ref()
        .unwrap()
        .native_result
        .geral
        .as_ref()
        .unwrap();
    assert_eq!(g.meses_periodo, 12);
    assert!(!g.prorrogacao);
    assert_eq!(g.mantem_qualidade, Some(true));

    let prorrog: QualidadeInput = serde_json::from_value(serde_json::json!({
        "contribuicoesMeses": 120, "lastContributionDate": "2026-03-10", "dataReferencia": "2027-06-01"
    }))
    .unwrap();
    let prorrog = avaliar_qualidade_segurado(&prorrog).unwrap();
    let g = prorrog
        .data
        .as_ref()
        .unwrap()
        .native_result
        .geral
        .as_ref()
        .unwrap();
    assert_eq!(g.meses_periodo, 24);
    assert!(g.prorrogacao);

    let ambos: QualidadeInput = serde_json::from_value(serde_json::json!({
        "stoppedContributing": true, "currentlyReceivingBenefit": false,
        "insuredCategory": "facultative", "lastContributionDate": "2026-03-10",
        "contribuicoesMeses": 12, "dataReferencia": "2026-10-01"
    }))
    .unwrap();
    let ambos = avaliar_qualidade_segurado(&ambos).unwrap();
    assert_eq!(
        ambos.modelo_aplicado.as_deref(),
        Some("geral_e_facultativa")
    );
    let nativo = &ambos.data.as_ref().unwrap().native_result;
    assert!(nativo.facultativa.is_some() && nativo.geral.is_some());
    assert_ne!(
        nativo.facultativa.as_ref().unwrap().quality_loss_date,
        nativo.geral.as_ref().unwrap().fim_periodo
    );
    assert!(serde_json::to_string(&ambos).is_ok());
    assert_eq!(GRACA_FACULTATIVA_MESES, 6);
    assert_eq!(CATEGORIAS_SEGURADO.len(), 4);
    assert!(avaliar_qualidade_segurado(
        &serde_json::from_value(serde_json::json!({
            "insuredCategory": "invalida", "contribuicoesMeses": 12
        }))
        .unwrap()
    )
    .is_err());
}

#[test]
fn pensao_acumulacao_match_senda_vectors() {
    let parse = |v: serde_json::Value| -> PensaoInput { serde_json::from_value(v).unwrap() };
    let r = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19",
        "incomes": ["3000.00", "2500.00"],
        "referenceBase": "1000.00"
    })))
    .unwrap();
    assert_eq!(r.integral_income_index, 0);
    assert_eq!(r.integral_income, "3000.00");
    assert!(!r.incomes[1].integral);
    assert_eq!(r.incomes[1].received_amount, "1800.00");
    assert_eq!(r.reduced_total, "1800.00");
    assert_eq!(r.combined_total, "4800.00");
    assert_eq!(r.incomes[1].received_percentage.as_deref(), Some("72.00"));
    let faixas = &r.incomes[1].tranches;
    assert_eq!(faixas.len(), 5);
    assert_eq!(faixas[0].base_amount, "1000.00");
    assert_eq!(faixas[0].rate_percent, 100);
    assert_eq!(faixas[0].received_amount, "1000.00");
    assert_eq!(faixas[1].base_amount, "1000.00");
    assert_eq!(faixas[1].received_amount, "600.00");
    assert_eq!(faixas[2].base_amount, "500.00");
    assert_eq!(faixas[2].received_amount, "200.00");
    assert_eq!(faixas[3].base_amount, "0.00");
    assert_eq!(faixas[4].base_amount, "0.00");
    let soma_faixas: i64 = faixas
        .iter()
        .map(|f| (parse_dec(&f.received_amount).unwrap().to_f64() * 100.0).round() as i64)
        .sum();
    assert_eq!(
        soma_faixas,
        (parse_dec(&r.incomes[1].received_amount).unwrap().to_f64() * 100.0).round() as i64
    );

    let r2 = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["3000.00", "500.00"], "referenceBase": "1000.00"
    })))
    .unwrap();
    assert_eq!(r2.incomes[1].received_amount, "500.00");
    assert_eq!(r2.incomes[1].received_percentage.as_deref(), Some("100.00"));
    assert_eq!(r2.combined_total, "3500.00");

    let r3 = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["2000.00", "2000.00"], "referenceBase": "1000.00"
    })))
    .unwrap();
    assert_eq!(r3.integral_income_index, 0);
    assert!(r3.incomes[0].integral);
    assert!(!r3.incomes[1].integral);
    assert_eq!(r3.incomes[1].received_amount, "1600.00");

    let r4 = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["1234.56"], "referenceBase": "1000.00"
    })))
    .unwrap();
    assert_eq!(r4.integral_income_index, 0);
    assert_eq!(r4.reduced_total, "0.00");
    assert_eq!(r4.combined_total, "1234.56");

    let r5 = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["1000.00", "0.00"], "referenceBase": "1000.00"
    })))
    .unwrap();
    assert!(r5.incomes[1].received_percentage.is_none());
    assert_eq!(r5.incomes[1].received_amount, "0.00");
    assert_eq!(r5.incomes[1].tranches.len(), 5);

    let r6 = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["50000.00", "10000.00"], "referenceBase": "1000.00"
    }))).unwrap();
    assert_eq!(r6.incomes[1].received_amount, "2800.00");
    assert_eq!(r6.incomes[1].tranches[4].base_amount, "6000.00");
    assert_eq!(r6.incomes[1].tranches[4].received_amount, "600.00");
    assert_eq!(r6.incomes[1].received_percentage.as_deref(), Some("28.00"));

    let r7 = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["10000.00", "3333.33"], "referenceBase": "1111.11"
    }))).unwrap();
    assert_eq!(r7.incomes[1].received_amount, "2222.22");
    assert_eq!(r7.combined_total, "12222.22");

    let bad = |v: serde_json::Value| acumular_pensoes(&parse(v)).is_err();
    assert!(bad(
        serde_json::json!({"referenceDate": "2026-10-19", "incomes": [], "referenceBase": "1000.00"})
    ));
    assert!(bad(
        serde_json::json!({"referenceDate": "2026-10-19", "incomes": ["100.00"], "referenceBase": "0.00"})
    ));
    assert!(bad(
        serde_json::json!({"referenceDate": "2026-10-19", "incomes": ["100.00"], "referenceBase": "-1.00"})
    ));
    assert!(bad(
        serde_json::json!({"referenceDate": "2026-10-19", "incomes": ["-5.00"], "referenceBase": "1000.00"})
    ));
    assert!(bad(
        serde_json::json!({"referenceDate": "19/10/2026", "incomes": ["100.00"], "referenceBase": "1000.00"})
    ));
    assert!(bad(
        serde_json::json!({"referenceDate": "2026-10-19", "incomes": ["100.00"], "referenceBase": "1000.00", "rounding": "banqueiro"})
    ));
    assert!(bad(
        serde_json::json!({"referenceDate": "2026-10-19", "incomes": ["abc"], "referenceBase": "1000.00"})
    ));

    let um = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["1000.00", "1000.05"], "referenceBase": "0.05", "rounding": "half-up"
    }))).unwrap();
    let dois = acumular_pensoes(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["1000.00", "1000.05"], "referenceBase": "0.05", "rounding": "half-even"
    }))).unwrap();
    assert_eq!(um.rounding, "half-up");
    assert_eq!(dois.rounding, "half-even");
    assert_eq!(um.combined_total, dois.combined_total);

    let e = envelope_pensao(&parse(serde_json::json!({
        "referenceDate": "2026-10-19", "incomes": ["3000.00", "2500.00"], "referenceBase": "1000.00"
    })))
    .unwrap();
    assert_eq!(e.status, "experimental");
    assert!(!e.legal_validation_performed);
    assert!(!e.actual_entitlement_verified);
    assert_eq!(e.policy_version, PENSAO_POLICY_VERSION);
    assert!(e.warnings.len() >= 3);
    assert_eq!(e.data.native_result.combined_total, "4800.00");
    assert!(serde_json::to_string(&e).is_ok());
}

#[test]
fn projecao_match_senda_vectors() {
    let input = |v: serde_json::Value| -> ProjecaoInput { serde_json::from_value(v).unwrap() };
    let base = serde_json::json!({
        "sexo": "masculino",
        "dataNascimento": "1966-05-10",
        "dataReferencia": "2026-10-09",
        "competencias": serde_json::to_value(comps("1996-06", 360, "3000.00")).unwrap(),
        "corrigirSalarios": false,
        "descarte": false
    });
    let r = projetar_aposentadoria(&input(base.clone())).unwrap();
    assert_eq!(r.der.as_deref(), Some("2031-06-09"));
    assert_eq!(r.competencia_der.as_deref(), Some("2031-02"));
    assert_eq!(r.meses_simulados, 56);
    assert_eq!(r.idade_der_anos, Some(65));
    assert_eq!(r.regra_escolhida.as_deref(), Some("idade-permanente"));
    assert_eq!(r.salario_beneficio.as_deref(), Some("3000.00"));
    assert_eq!(r.tempo_der_anos, Some(34));
    assert_eq!(r.rmi.as_deref(), Some("2640.00"));
    assert_eq!(r.criterio_rmi.as_deref(), Some("coeficiente-progressivo"));

    let r2 = projetar_aposentadoria(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1966-05-10", "dataReferencia": "2026-10-09",
        "competencias": serde_json::to_value(comps("1996-06", 360, "3000.00")).unwrap()
    })))
    .unwrap();
    assert!(!r2
        .regras_elegiveis
        .iter()
        .any(|x| x.id == "direito-adquirido"));
    assert!(r2
        .regras_elegiveis
        .iter()
        .all(|x| REGRAS_PROJETAVEIS.contains(&x.id.as_str())));
    assert!(r2.avisos.iter().any(|a| a.contains("maior RMI final")));
    assert!(r2.regras_elegiveis.iter().all(|x| x
        .rmi
        .as_deref()
        .is_none_or(|v| v.split('.').nth(1).is_some_and(|f| f.len() == 2))));
    assert!(serde_json::to_string(
        &envelope_projecao(&input(serde_json::json!({
            "sexo": "masculino", "dataNascimento": "1966-05-10", "dataReferencia": "2026-10-09",
            "competencias": serde_json::to_value(comps("1996-06", 360, "3000.00")).unwrap()
        })))
        .unwrap()
    )
    .is_ok());

    let mut com_sim = base.clone();
    com_sim["salarioSimulacao"] = serde_json::json!("5000.00");
    let sem_sim = projetar_aposentadoria(&input(base.clone())).unwrap();
    let com_sim = projetar_aposentadoria(&input(com_sim)).unwrap();
    assert_eq!(sem_sim.rmi.as_deref(), Some("2640.00"));
    assert_eq!(com_sim.salario_simulacao, "5000.00");
    let total_centavos = 360f64 * 300000.0 + 56.0 * 500000.0;
    let media_esperada = to_fixed_string(
        &div(
            &from_cents(&num_bigint::BigInt::from(total_centavos as i64)),
            &parse_dec("416").unwrap(),
        )
        .unwrap(),
        2,
        RoundingMode::HalfUp,
    )
    .unwrap();
    assert_eq!(
        com_sim.salario_beneficio.as_deref(),
        Some(media_esperada.as_str())
    );
    assert_eq!(com_sim.salario_beneficio.as_deref(), Some("3269.23"));
    let rmi_esperada = to_fixed_string(
        &mul(
            &parse_dec(&media_esperada).unwrap(),
            &parse_dec("0.88").unwrap(),
        ),
        2,
        RoundingMode::HalfUp,
    )
    .unwrap();
    assert_eq!(com_sim.rmi.as_deref(), Some(rmi_esperada.as_str()));
    assert_eq!(com_sim.rmi.as_deref(), Some("2876.92"));
    assert_ne!(com_sim.salario_beneficio.as_deref(), Some("5000.00"));

    let mut com_teto = base.clone();
    com_teto["teto"] = serde_json::json!("2000.00");
    let com_teto = projetar_aposentadoria(&input(com_teto)).unwrap();
    assert_eq!(com_teto.rmi.as_deref(), Some("2000.00"));
    assert_eq!(com_teto.rmi_sem_limite, Some(false));
    assert!(com_teto
        .avisos
        .iter()
        .any(|a| a.contains("Limites aplicados")));
    let perm = com_teto
        .regras_elegiveis
        .iter()
        .find(|x| x.id == "idade-permanente")
        .unwrap();
    assert_eq!(perm.limite.as_deref(), Some("teto"));

    let mut com_piso = base.clone();
    com_piso["competencias"] = serde_json::to_value(comps("1996-06", 360, "1000.00")).unwrap();
    com_piso["piso"] = serde_json::json!("1500.00");
    let com_piso = projetar_aposentadoria(&input(com_piso)).unwrap();
    assert_eq!(com_piso.rmi.as_deref(), Some("1500.00"));
    assert_eq!(com_piso.rmi_sem_limite, Some(false));

    let comum = serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1965-01-01", "dataReferencia": "2019-12-31",
        "competencias": serde_json::to_value(comps("1994-07", 305, "2500.00")).unwrap(),
        "mesesContribuicaoAnteriores": 91
    });
    // Comportamento da produção atual (Senda d1b2aa7): com 396 meses até a
    // reforma (91 anteriores + 305 competências), o pedágio de 50% exige mais
    // de 28 anos (não se aplica) e a regra atingida é o pedágio de 100%.
    let sem_expectativa = projetar_aposentadoria(&input(comum.clone())).unwrap();
    assert_eq!(sem_expectativa.der.as_deref(), Some("2025-01-31"));
    assert_eq!(
        sem_expectativa.regra_escolhida.as_deref(),
        Some("pedagio-100")
    );
    assert_eq!(sem_expectativa.rmi.as_deref(), Some("2500.00"));
    assert_eq!(
        sem_expectativa.salario_beneficio.as_deref(),
        Some("2500.00")
    );
    assert!(sem_expectativa
        .avisos
        .iter()
        .any(|a| a.contains("Sem expectativa de sobrevida")));
    assert!(sem_expectativa
        .avisos
        .iter()
        .any(|a| a.contains("anteriores a 1994-07")));

    let mut com_expectativa_json = comum.clone();
    com_expectativa_json["expectativaSobrevida"] = serde_json::json!("25");
    let com_expectativa = projetar_aposentadoria(&input(com_expectativa_json)).unwrap();
    assert_eq!(
        com_expectativa.regra_escolhida.as_deref(),
        Some("pedagio-100")
    );
    assert_eq!(com_expectativa.criterio_rmi.as_deref(), Some("100%-media"));
    assert_eq!(
        com_expectativa.carencia_der,
        com_expectativa.tempo_der_meses
    );

    // Fator previdenciário calculado separadamente para o ramo de 50%.
    let fator = fator_previdenciario("masculino", 55.0, 420, Some("25")).unwrap();
    let esperado = to_fixed_string(
        &mul(
            &parse_dec("2500.00").unwrap(),
            &parse_dec(&fator.fator).unwrap(),
        ),
        2,
        RoundingMode::HalfUp,
    )
    .unwrap();
    assert_eq!(esperado, "1799.50");

    let sem_anteriores = projetar_aposentadoria(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1965-01-01", "dataReferencia": "2019-12-31",
        "competencias": serde_json::to_value(comps("1994-07", 305, "2500.00")).unwrap()
    })))
    .unwrap();
    assert_eq!(sem_anteriores.der.as_deref(), Some("2030-01-31"));
    assert_eq!(
        sem_anteriores.regra_escolhida.as_deref(),
        Some("idade-progressiva")
    );
    assert_eq!(sem_anteriores.rmi.as_deref(), Some("2250.00"));

    let mut com_alvo = base.clone();
    com_alvo["regraAlvo"] = serde_json::json!("pontos");
    let com_alvo = projetar_aposentadoria(&input(com_alvo)).unwrap();
    assert!(com_alvo.der.is_none() || com_alvo.regra_escolhida.as_deref() == Some("pontos"));
    if com_alvo.der.is_none() {
        assert_eq!(com_alvo.meses_simulados, LIMITE_SIMULACAO_MESES);
    }

    let jovem = projetar_aposentadoria(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "2006-01-01", "dataReferencia": "2026-01-01",
        "competencias": serde_json::to_value(comps("2025-01", 12, "2000.00")).unwrap()
    })))
    .unwrap();
    assert!(jovem.der.is_none());
    assert!(jovem.rmi.is_none());
    assert_eq!(jovem.meses_simulados, LIMITE_SIMULACAO_MESES);
    assert!(jovem
        .avisos
        .iter()
        .any(|a| a.contains("Nenhuma regra elegível")));
    let env = envelope_projecao(&input(serde_json::json!({
        "sexo": "masculino", "dataNascimento": "2006-01-01", "dataReferencia": "2026-01-01",
        "competencias": serde_json::to_value(comps("2025-01", 12, "2000.00")).unwrap()
    })))
    .unwrap();
    assert_eq!(env.status, "unsupported");
    assert!(env.data.is_none());
    assert!(!env.legal_validation_performed);
    assert!(env
        .missing
        .contains(&"regra_elegivel_no_limite_de_simulacao".to_string()));

    let env_exp = envelope_projecao(&input(base.clone())).unwrap();
    assert_eq!(env_exp.status, "experimental");
    assert!(!env_exp.actual_entitlement_verified);
    assert_eq!(env_exp.policy_version, PROJECAO_POLICY_VERSION);
    assert_eq!(
        env_exp.data.as_ref().unwrap().native_result.rmi.as_deref(),
        Some("2640.00")
    );
    assert!(env_exp
        .warnings
        .iter()
        .any(|a| a.contains("não constitui certidão")));
    assert!(env_exp
        .warnings
        .iter()
        .any(|a| a.contains("tempo especial")));

    let mut corrigido = base.clone();
    corrigido["corrigirSalarios"] = serde_json::json!(true);
    let erro = projetar_aposentadoria(&input(corrigido)).unwrap_err();
    assert!(erro.0.contains("série publicada termina"));

    let base_bad = serde_json::json!({
        "sexo": "masculino", "dataNascimento": "1966-05-10", "dataReferencia": "2026-10-09",
        "competencias": serde_json::to_value(comps("1996-06", 12, "3000.00")).unwrap()
    });
    let bad = |mutate: &dyn Fn(&mut serde_json::Value)| -> bool {
        let mut v = base_bad.clone();
        mutate(&mut v);
        let parsed: Result<ProjecaoInput, _> = serde_json::from_value(v);
        match parsed {
            Ok(input) => projetar_aposentadoria(&input).is_err(),
            Err(_) => true,
        }
    };
    assert!(bad(&|v| v["sexo"] = serde_json::json!("outro")));
    assert!(bad(
        &|v| v["dataNascimento"] = serde_json::json!("10/05/1966")
    ));
    assert!(bad(&|v| v["competencias"] = serde_json::json!([])));
    assert!(bad(
        &|v| v["competencias"] = serde_json::to_value(comps("1990-01", 3, "100.00")).unwrap()
    ));
    assert!(bad(
        &|v| v["competencias"] = serde_json::json!([{"competencia": "2020-01", "salario": "0"}])
    ));
    assert!(bad(
        &|v| v["competencias"] = serde_json::json!([{"competencia": "2020-01", "salario": "-5"}])
    ));
    assert!(bad(&|v| v["salarioSimulacao"] = serde_json::json!("0")));
    assert!(bad(&|v| v["regraAlvo"] = serde_json::json!("inventada")));
    assert!(bad(&|v| v["expectativaSobrevida"] = serde_json::json!("-3")));
    assert!(bad(&|v| {
        v["piso"] = serde_json::json!("9000.00");
        v["teto"] = serde_json::json!("1000.00");
    }));
    assert!(bad(&|v| v["competencias"] = serde_json::json!([
        {"competencia":"2020-01","salario":"100.00"},
        {"competencia":"2020-02","salario":"100.00"},
        {"competencia":"2020-01","salario":"200.00"}
    ])));
    assert!(bad(
        &|v| v["mesesContribuicaoAnteriores"] = serde_json::json!(-1)
    ));
    assert!(bad(
        &|v| v["mesesContribuicaoAnteriores"] = serde_json::json!(601)
    ));
    assert!(bad(
        &|v| v["mesesContribuicaoAnteriores"] = serde_json::json!(1.5)
    ));
    assert_eq!(LIMITE_SIMULACAO_MESES, 480);
    assert_eq!(REGRAS_PROJETAVEIS.len(), 5);
}

#[test]
fn projecao_limita_coeficiente_progressivo_a_100_por_cento() {
    let input = |v: serde_json::Value| -> ProjecaoInput { serde_json::from_value(v).unwrap() };
    let proj = projetar_aposentadoria(&input(serde_json::json!({
        "sexo": "feminino",
        "dataNascimento": "1970-01-01",
        "dataReferencia": "2026-01-01",
        "competencias": [{"competencia": "1994-07", "salario": "5000.00"}],
        "mesesContribuicaoAnteriores": 479
    })))
    .unwrap();
    assert_eq!(proj.rmi.as_deref(), Some("5000.00"));
    let coeficientes: Vec<&str> = proj
        .regras_elegiveis
        .iter()
        .filter_map(|r| r.coeficiente.as_deref())
        .collect();
    assert!(!coeficientes.is_empty());
    let numericos: Vec<f64> = coeficientes
        .iter()
        .map(|c| c.parse::<f64>().unwrap())
        .collect();
    assert!(numericos.iter().all(|c| *c <= 100.0));
    assert!(numericos.iter().any(|c| *c == 100.0));

    let proj_menor = projetar_aposentadoria(&input(serde_json::json!({
        "sexo": "masculino",
        "dataNascimento": "1966-05-10",
        "dataReferencia": "2026-10-09",
        "competencias": serde_json::to_value(comps("1996-06", 360, "3000.00")).unwrap(),
        "corrigirSalarios": false,
        "descarte": false
    })))
    .unwrap();
    let coeficientes_menor: Vec<f64> = proj_menor
        .regras_elegiveis
        .iter()
        .filter_map(|r| r.coeficiente.as_deref())
        .map(|c| c.parse::<f64>().unwrap())
        .collect();
    assert!(!coeficientes_menor.is_empty());
    assert!(coeficientes_menor.iter().all(|c| *c <= 100.0));
    assert!(coeficientes_menor.iter().any(|c| *c < 100.0));
}
