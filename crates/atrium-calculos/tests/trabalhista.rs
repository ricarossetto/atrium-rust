use atrium_calculos::trabalhista::*;

fn input(value: serde_json::Value) -> TrabalhistaInput {
    serde_json::from_value(value).expect("entrada trabalhista válida")
}

#[test]
fn trabalhista_matches_senda_vectors() {
    let sem_justa = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00",
        "admissao": "2024-03-10",
        "desligamento": "2026-04-15",
        "tipoDesligamento": "sem_justa_causa",
        "diasTrabalhados": 15,
        "aviso": "indenizado",
        "feriasVencidas": 1,
        "saldoFgts": "10000.00"
    })))
    .unwrap();
    assert_eq!(sem_justa.parametros.anos_completos, 2);
    assert_eq!(sem_justa.parametros.aviso_dias_base, 36);
    assert_eq!(
        sem_justa.parametros.projecao_ate.as_deref(),
        Some("2026-05-21")
    );
    assert_eq!(sem_justa.parametros.avos.decimo, 5);
    assert_eq!(sem_justa.parametros.avos.ferias, 2);
    assert_eq!(sem_justa.resumo.saldo, "1500.00");
    assert_eq!(sem_justa.resumo.decimo, "1250.00");
    assert_eq!(sem_justa.resumo.ferias_proporcionais, "666.67");
    assert_eq!(sem_justa.resumo.ferias_vencidas, "4000.00");
    assert_eq!(sem_justa.resumo.aviso, "3600.00");
    assert_eq!(sem_justa.resumo.multa_fgts, "4000.00");
    assert_eq!(sem_justa.resumo.proventos, "15016.67");
    assert_eq!(sem_justa.resumo.descontos, "0.00");
    assert_eq!(sem_justa.resumo.liquido, "15016.67");
    assert_eq!(sem_justa.verbas.len(), 6);
    assert!(sem_justa
        .memoria
        .iter()
        .all(|entry| entry.tipo != "verba" || entry.fundamento.is_some()));
    assert!(serde_json::to_string(&sem_justa).is_ok());

    let pedido = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "2000.00",
        "admissao": "2025-01-05",
        "desligamento": "2026-02-10",
        "tipoDesligamento": "pedido_demissao",
        "diasTrabalhados": 10,
        "aviso": "descontado",
        "feriasVencidas": 0,
        "saldoFgts": "5000.00"
    })))
    .unwrap();
    assert_eq!(pedido.parametros.aviso_dias, 30);
    assert!(pedido.parametros.projecao_ate.is_none());
    assert_eq!(pedido.resumo.saldo, "666.67");
    assert_eq!(pedido.resumo.decimo, "166.67");
    assert_eq!(pedido.resumo.ferias_proporcionais, "222.22");
    assert_eq!(pedido.resumo.aviso, "0.00");
    assert_eq!(pedido.resumo.multa_fgts, "0.00");
    assert_eq!(pedido.resumo.proventos, "1055.56");
    assert_eq!(pedido.resumo.descontos, "2000.00");
    assert_eq!(pedido.resumo.liquido, "-944.44");
    assert!(pedido
        .memoria
        .iter()
        .any(|entry| entry.tipo == "verba" && entry.natureza.as_deref() == Some("desconto")));

    let acordo = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "4000.00",
        "admissao": "2023-06-01",
        "desligamento": "2026-06-30",
        "tipoDesligamento": "acordo_484a",
        "diasTrabalhados": 30,
        "aviso": "indenizado",
        "feriasVencidas": 0,
        "saldoFgts": "20000.00"
    })))
    .unwrap();
    assert_eq!(acordo.parametros.aviso_dias_base, 39);
    assert_eq!(
        acordo.parametros.projecao_ate.as_deref(),
        Some("2026-07-19")
    );
    assert_eq!(acordo.parametros.multa_percentual, "20");
    assert_eq!(acordo.resumo.saldo, "4000.00");
    assert_eq!(acordo.resumo.decimo, "2333.33");
    assert_eq!(acordo.resumo.ferias_proporcionais, "888.89");
    assert_eq!(acordo.resumo.aviso, "2600.00");
    assert_eq!(acordo.resumo.multa_fgts, "4000.00");
    assert_eq!(acordo.resumo.liquido, "13822.22");

    let justa = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "2500.00",
        "admissao": "2025-08-01",
        "desligamento": "2026-09-10",
        "tipoDesligamento": "justa_causa",
        "diasTrabalhados": 10,
        "feriasVencidas": 0,
        "saldoFgts": "3000.00"
    })))
    .unwrap();
    assert_eq!(justa.resumo.saldo, "833.33");
    assert_eq!(justa.resumo.decimo, "0.00");
    assert_eq!(justa.resumo.ferias_proporcionais, "0.00");
    assert_eq!(justa.resumo.aviso, "0.00");
    assert_eq!(justa.resumo.multa_fgts, "0.00");
    assert_eq!(justa.resumo.liquido, "833.33");
    assert_eq!(justa.parametros.avos.decimo, 0);
    assert_eq!(justa.parametros.avos.ferias, 0);
    assert!(justa.parametros.restricao_justa_causa.is_some());
    assert_eq!(justa.avisos.len(), 3);

    let com_descontos = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00",
        "admissao": "2024-03-10",
        "desligamento": "2026-04-15",
        "tipoDesligamento": "sem_justa_causa",
        "saldoFgts": "10000.00",
        "descontos": [
            {"descricao": "INSS informado", "valor": "120.00"},
            {"descricao": "IRRF informado", "valor": "80.00"}
        ]
    })))
    .unwrap();
    assert_eq!(com_descontos.resumo.descontos, "200.00");
    assert_eq!(com_descontos.resumo.liquido, "12316.67");

    let desc_simples = describe_trabalhista_input(&input(serde_json::json!({
        "salario": "1", "admissao": "2026-01-01", "desligamento": "2026-01-31", "tipoDesligamento": "pedido_demissao"
    })))
    .unwrap();
    assert_eq!(desc_simples.aviso, "descontado");
    let desc_multa = describe_trabalhista_input(&input(serde_json::json!({
        "salario": "1", "admissao": "2026-01-01", "desligamento": "2026-01-31", "tipoDesligamento": "sem_justa_causa", "saldoFgts": "0"
    })))
    .unwrap();
    assert_eq!(desc_multa.multa_percentual, "40");
    assert!(desc_multa.tributacao.is_none());

    let assert_err = |value: serde_json::Value| {
        assert!(
            build_trabalhista_calculation(&input(value.clone())).is_err(),
            "esperava erro para {value}"
        );
    };
    assert_err(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "sem_justa_causa"
    }));
    assert_err(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "sem_justa_causa",
        "saldoFgts": "1000", "diasTrabalhados": 31
    }));
    assert_err(serde_json::json!({
        "salario": "3000.00", "admissao": "2026-04-15", "desligamento": "2024-03-10", "tipoDesligamento": "sem_justa_causa", "saldoFgts": "1000"
    }));
    assert_err(serde_json::json!({
        "salario": "0", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "sem_justa_causa", "saldoFgts": "1000"
    }));
    assert_err(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "invalido", "saldoFgts": "1000"
    }));
    assert_err(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "sem_justa_causa", "saldoFgts": "1000",
        "descontos": [{"valor": "10"}]
    }));

    let com_tributacao = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15",
        "tipoDesligamento": "sem_justa_causa", "diasTrabalhados": 15, "aviso": "indenizado",
        "feriasVencidas": 1, "saldoFgts": "10000.00", "tributacao": {"ano": 2026}
    })))
    .unwrap();
    let trib = com_tributacao.tributacao.as_ref().unwrap();
    assert_eq!(trib.ano, 2026);
    assert_eq!(trib.inss.saldo, "112.50");
    assert_eq!(trib.irrf.saldo, "0.00");
    assert_eq!(trib.inss.decimo, "93.75");
    assert_eq!(trib.irrf.decimo, "0.00");
    assert_eq!(com_tributacao.resumo.descontos, "206.25");
    assert_eq!(com_tributacao.resumo.liquido, "14810.42");
    assert!(com_tributacao
        .avisos
        .iter()
        .any(|a| a.contains("Tributação automática")));
    assert!(com_tributacao
        .verbas
        .iter()
        .any(|v| v.descricao.contains("INSS sobre o saldo")));
    assert!(com_tributacao
        .verbas
        .iter()
        .any(|v| v.descricao.contains("IRRF exclusivo sobre o 13º")));
    assert!(trib.fontes.iter().any(|f| f.contains("15.270")));

    let tributacao_alta = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "6000.00", "admissao": "2024-01-10", "desligamento": "2026-03-31",
        "tipoDesligamento": "sem_justa_causa", "diasTrabalhados": 30, "aviso": "indenizado",
        "saldoFgts": "20000.00", "tributacao": {"ano": 2026}
    })))
    .unwrap();
    let trib_alta = tributacao_alta.tributacao.as_ref().unwrap();
    assert_eq!(
        tributacao_alta.parametros.projecao_ate.as_deref(),
        Some("2026-05-06")
    );
    assert_eq!(tributacao_alta.resumo.saldo, "6000.00");
    assert_eq!(tributacao_alta.resumo.decimo, "2000.00");
    assert_eq!(tributacao_alta.resumo.ferias_proporcionais, "2666.67");
    assert_eq!(tributacao_alta.resumo.aviso, "7200.00");
    assert_eq!(trib_alta.inss.saldo, "641.51");
    assert_eq!(trib_alta.metodo_saldo, "legal");
    assert_eq!(trib_alta.irrf.saldo, "385.10");
    assert_eq!(trib_alta.redutor.saldo, "179.75");
    assert_eq!(trib_alta.inss.decimo, "155.69");
    assert_eq!(trib_alta.irrf.decimo, "0.00");
    assert_eq!(tributacao_alta.resumo.descontos, "1182.30");
    assert_eq!(tributacao_alta.resumo.liquido, "24684.37");

    assert!(build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "sem_justa_causa",
        "saldoFgts": "1000", "tributacao": {"ano": 2025}
    })))
    .is_err());
    assert!(build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2024-03-10", "desligamento": "2026-04-15", "tipoDesligamento": "sem_justa_causa",
        "saldoFgts": "1000", "tributacao": {"ano": 2026, "dependentes": 21}
    })))
    .is_err());

    // Regressões de férias por período aquisitivo.
    let ferias17 = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2026-01-20", "desligamento": "2026-02-05",
        "tipoDesligamento": "pedido_demissao", "aviso": "nao_aplicavel", "diasTrabalhados": 5
    })))
    .unwrap();
    assert_eq!(ferias17.parametros.avos.ferias, 1);
    assert_eq!(ferias17.resumo.ferias_proporcionais, "333.33");
    let ferias14 = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2026-01-20", "desligamento": "2026-02-02",
        "tipoDesligamento": "pedido_demissao", "aviso": "nao_aplicavel", "diasTrabalhados": 2
    })))
    .unwrap();
    assert_eq!(ferias14.parametros.avos.ferias, 0);
    let ferias1m19 = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2026-01-20", "desligamento": "2026-03-10",
        "tipoDesligamento": "pedido_demissao", "aviso": "nao_aplicavel", "diasTrabalhados": 10
    })))
    .unwrap();
    assert_eq!(ferias1m19.parametros.avos.ferias, 2);
    let ferias1m11 = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2026-01-10", "desligamento": "2026-02-20",
        "tipoDesligamento": "pedido_demissao", "aviso": "nao_aplicavel", "diasTrabalhados": 20
    })))
    .unwrap();
    assert_eq!(ferias1m11.parametros.avos.ferias, 1);
    let ferias12 = build_trabalhista_calculation(&input(serde_json::json!({
        "salario": "3000.00", "admissao": "2025-01-10", "desligamento": "2026-01-09",
        "tipoDesligamento": "pedido_demissao", "aviso": "nao_aplicavel", "diasTrabalhados": 9
    })))
    .unwrap();
    assert_eq!(ferias12.parametros.avos.ferias, 12);
}
