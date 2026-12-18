use atrium_calculos::civel::{build_civel_calculation, CivelDeps, CivelInput};
use atrium_calculos::civel_htm_import::*;
use atrium_calculos::decimal::*;
use atrium_calculos::indices::{NormalizedPoint, SeriesKind};
use atrium_calculos::persistence::*;
use atrium_calculos::source::*;
use atrium_calculos::tribunais::*;
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[test]
fn persistence_matches_senda_vectors() {
    let record = |id: &str, extra: Value| -> Value {
        let mut base = json!({
            "id": id,
            "tipo": "civel",
            "titulo": "Cálculo sintético",
            "entrada": {"atualizacaoAte": "2026-04-20", "itens": [{"id": "item-1", "especie": "debito", "data": "2026-01-15", "valor": "1000.00"}]},
            "resultado": {"atualizacaoAte": "2026-04-20", "resumo": {"total": "1023.41"}, "itens": [], "memoria": [], "fontes": []},
            "createdAt": "2026-09-18T12:00:00.000Z",
            "createdBy": "Advogada Teste"
        });
        if let (Some(obj), Some(extra_obj)) = (base.as_object_mut(), extra.as_object()) {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
        base
    };
    assert!(validate_calculation_record(&record("calc-1", json!({}))).unwrap());
    assert!(validate_calculation_record(&Value::Null).is_err());
    assert!(validate_calculation_record(&record("", json!({}))).is_err());
    assert!(validate_calculation_record(&record("calc-1", json!({"tipo": "outro"}))).is_err());
    assert!(validate_calculation_record(&record("calc-1", json!({"entrada": null}))).is_err());
    assert!(validate_calculation_record(&record("calc-1", json!({"resultado": []}))).is_err());
    assert!(
        validate_calculation_record(&record("calc-1", json!({"titulo": "x".repeat(161)}))).is_err()
    );
    assert!(validate_calculation_record(&record(
        "calc-1",
        json!({"resultado": {"texto": "x".repeat(160_000)}})
    ))
    .is_err());
    assert!(validate_calculation_record(&record("calc-1", json!({"createdAt": 123}))).is_err());

    let pequeno = compact_resultado(
        &json!({"resumo": {"total": "10.00"}, "memoria": [{"tipo": "multa", "valor": "1.00"}]}),
        MAX_RESULT_CHARACTERS,
    )
    .unwrap();
    assert_eq!(
        pequeno,
        json!({"resumo": {"total": "10.00"}, "memoria": [{"tipo": "multa", "valor": "1.00"}]})
    );

    let meses: Vec<Value> = (0..200)
        .map(|index| {
            json!({
                "periodo": format!("20{:02}-01", 10 + (index % 90)),
                "dias": 30,
                "diasNoMes": 30,
                "taxa": "0.500000",
                "taxaAplicada": "0.500000000000"
            })
        })
        .collect();
    let memoria: Vec<Value> = (0..30)
        .map(|index| {
            json!({
                "tipo": "juros",
                "itemId": format!("item-{index}"),
                "taxaTotal": "1.5",
                "base": "1000.00",
                "valor": "15.00",
                "meses": meses
            })
        })
        .collect();
    let grande = json!({"resumo": {"total": "1.00"}, "memoria": memoria});
    assert!(serde_json::to_string(&grande).unwrap().len() > 120_000);
    let compactado = compact_resultado(&grande, MAX_RESULT_CHARACTERS).unwrap();
    assert_eq!(compactado["memoriaCompactada"], json!(true));
    assert!(compactado["memoria"]
        .as_array()
        .unwrap()
        .iter()
        .all(|entry| entry.get("meses").is_none()
            && entry.get("memoriaMensalRemovida") == Some(&json!(true))));
    assert_eq!(compactado["memoria"][0]["valor"], json!("15.00"));
    assert!(serde_json::from_str::<Value>(&serde_json::to_string(&compactado).unwrap()).is_ok());
    assert!(compact_resultado(
        &json!({"resumo": {}, "memoria": [], "texto": "x".repeat(130_000)}),
        MAX_RESULT_CHARACTERS
    )
    .is_err());

    let poluido: Value = serde_json::from_str(
        r#"{"id":"calc-x","tipo":"civel","entrada":{"__proto__":{"hack":true},"ok":1},"resultado":{"resumo":{}}}"#,
    )
    .unwrap();
    let sanitizados = sanitize_calculations(
        &json!([
            poluido,
            record("calc-a", json!({})),
            record("calc-b", json!({})),
            record("calc-a", json!({"titulo": "Versão mais nova"})),
            {"id": "", "tipo": "civel"},
            "junk"
        ]),
        MAX_CALCULATIONS,
    );
    assert_eq!(sanitizados.len(), 3);
    let calc_a = sanitizados
        .iter()
        .find(|item| item["id"] == json!("calc-a"))
        .unwrap();
    assert_eq!(calc_a["titulo"], json!("Versão mais nova"));
    let calc_x = sanitizados
        .iter()
        .find(|item| item["id"] == json!("calc-x"))
        .unwrap();
    assert!(calc_x["entrada"].get("__proto__").is_none());
    assert!(sanitizados
        .iter()
        .all(|item| item["schemaVersion"] == json!(1)));

    let lista: Vec<Value> = (0..5)
        .map(|index| record(&format!("calc-{index}"), json!({})))
        .collect();
    let limitados = sanitize_calculations(&Value::Array(lista), 3);
    let ids: Vec<&str> = limitados
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["calc-2", "calc-3", "calc-4"]);

    let resumo = summarize_calculation(&record(
        "calc-1",
        json!({"entrada": {}, "resultado": {"atualizacaoAte": "2026-04-20", "resumo": {"total": "1023.41"}}}),
    ))
    .unwrap();
    assert_eq!(
        resumo,
        json!({
            "id": "calc-1",
            "tipo": "civel",
            "titulo": "Cálculo sintético",
            "createdAt": "2026-09-18T12:00:00.000Z",
            "createdBy": "Advogada Teste",
            "valor": "1023.41",
            "referencia": "2026-04-20",
            "memoriaCompactada": false
        })
    );
    assert_eq!(
        summarize_calculation(&record(
            "calc-2",
            json!({"tipo": "trabalhista", "resultado": {"resumo": {"liquido": "-944.44"}}})
        ))
        .unwrap()["valor"],
        json!("-944.44")
    );
    assert_eq!(
        summarize_calculation(&record(
            "calc-3",
            json!({"tipo": "previdenciario", "resultado": {"resumo": {"rmi": "1518.00"}, "ultimaCompetencia": "2024-12"}})
        ))
        .unwrap()["referencia"],
        json!("2024-12")
    );
    assert!(summarize_calculation(&Value::Null).is_err());
}

#[test]
fn tribunais_matches_senda_vectors() {
    let resumo = validar_catalogo().unwrap();
    assert!(resumo.total >= 20);
    assert_eq!(resumo.por_status.automatica, 9);
    assert!(resumo.por_status.pendente_curadoria >= 10);
    assert!(resumo.orgaos.contains(&"CNJ".to_string()));
    assert!(resumo.orgaos.contains(&"TJRS".to_string()));
    assert!(resumo.orgaos.contains(&"JF".to_string()));

    let tjrs = tabela("tjrs-igpm").unwrap();
    assert_eq!(tjrs.fonte.url, "https://www.tjrs.jus.br/");
    assert_eq!(tabela("federal-taxa-legal").unwrap().fonte.tipo, "api");
    assert!(tabela("federal-taxa-legal")
        .unwrap()
        .fonte
        .documento
        .as_deref()
        .unwrap()
        .contains("trf4.jus.br"));
    assert!(tabela("cnj-303-je-np")
        .unwrap()
        .fonte
        .url
        .starts_with("https://atos.cnj.jus.br"));
    assert_eq!(tabela("tst-ipcae").unwrap().categoria, "justica-trabalho");
    assert!(tabela("inexistente").is_err());

    assert_eq!(tabelas_por_orgao("CNJ").unwrap().len(), 2);
    assert_eq!(tabelas_por_orgao("jf").unwrap().len(), 3);
    assert_eq!(tabelas_por_orgao("BCB").unwrap().len(), 3);
    assert_eq!(tabelas_por_orgao("BCB/IBGE").unwrap().len(), 4);
    assert!(tabelas_por_orgao("").is_err());
    let automaticas = tabelas_por_status("automatica").unwrap();
    assert_eq!(automaticas.len(), 9);
    assert!(automaticas.iter().all(|e| e.fonte.tipo == "api"));
    assert!(automaticas
        .iter()
        .all(|e| e.fonte.url.contains("api.bcb.gov.br")));
    assert!(tabelas_por_status("pendente-curadoria")
        .unwrap()
        .iter()
        .all(|e| e.nota.as_deref().map(|n| !n.is_empty()).unwrap_or(false)));
    assert!(tabelas_por_status("outro").is_err());

    let urls = fontes_oficiais();
    assert!(!urls.is_empty());
    assert!(urls.iter().all(|url| url.starts_with("https://")));
    let mut sorted = urls.clone();
    sorted.sort();
    assert_eq!(urls, sorted);
    let unique: std::collections::BTreeSet<&String> = urls.iter().collect();
    assert_eq!(unique.len(), urls.len());

    assert_eq!(meses_de_defasagem("2026-01", "2026-01").unwrap(), 0);
    assert_eq!(meses_de_defasagem("2026-01", "2026-04").unwrap(), 3);
    assert_eq!(meses_de_defasagem("2026-05", "2026-04").unwrap(), 0);
    assert!(meses_de_defasagem("", "2026-04").is_err());
    assert_eq!(
        alerta_defasagem("federal-sgs-ipca", "2026-04", "2026-07").unwrap(),
        AlertaDefasagem {
            tabela: "federal-sgs-ipca".into(),
            defasagem_meses: 3,
            situacao: "desatualizada".into(),
        }
    );
    assert_eq!(
        alerta_defasagem("federal-sgs-inpc", "2026-07", "2026-07")
            .unwrap()
            .situacao,
        "atualizada"
    );
    assert_eq!(
        alerta_defasagem("tjrs-igpm", "2026-04", "2026-07")
            .unwrap()
            .situacao,
        "curadoria-pendente"
    );
    assert!(alerta_defasagem("inexistente", "2026-04", "2026-07").is_err());
}

#[test]
fn source_and_htm_match_senda_vectors() {
    let resolved = resolver_serie("ipca").unwrap();
    assert_eq!(resolved.key, "IPCA");
    assert_eq!(resolved.entry.code, 433);
    assert!(resolver_serie("desconhecida").is_err());
    let rows = vec![NormalizedPoint {
        date: "2024-01-31".into(),
        period: "2024-01".into(),
        value: parse_dec("0.42").unwrap(),
    }];
    let serialized = serialize_rows(&rows, SeriesKind::PercentMonth).unwrap();
    assert_eq!(serialized[0].value, "0.420000");
    assert_eq!(ultima_competencia(&rows).as_deref(), Some("2024-01"));
    let janela = calcular_janela("2026-01-15", "2026-04-20").unwrap();
    assert_eq!(janela.from_period, "2026-01");
    assert_eq!(janela.to_period, "2026-04");
    assert_eq!(janela.from, "2026-01-01");
    assert_eq!(janela.to, "2026-04-30");

    let plano = plano_coleta("POUPANCA", "2012-04-01", "2012-05-31").unwrap();
    assert_eq!(plano.len(), 2);
    assert_eq!(plano[0].code, 25);
    assert_eq!(plano[0].to, "2012-04-30");
    assert_eq!(plano[1].code, 195);
    assert_eq!(plano[1].from, "2012-05-01");
    let plano_tr = plano_coleta("TR", "2020-01-01", "2020-01-31").unwrap();
    assert_eq!(plano_tr[0].code, 7811);
    assert_eq!(catalogo().len(), 12);
    let merged = mesclar_linhas(&[
        NormalizedPoint {
            date: "2012-05-31".into(),
            period: "2012-05".into(),
            value: parse_dec("0.4").unwrap(),
        },
        NormalizedPoint {
            date: "2012-04-30".into(),
            period: "2012-04".into(),
            value: parse_dec("0.5").unwrap(),
        },
    ]);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].period, "2012-04");
    assert_eq!(merged[1].period, "2012-05");

    let html = "<html><head><title>Planilha Judicial</title></head><body><script src=\"http://exemplo.local/calc.js\"></script><table><tr><td>10/01/2024</td><td>Principal</td><td>R$ 5.000,00</td></tr></table></body></html>";
    let diag = audit_legacy_htm_sheet(html).unwrap();
    assert!(diag.affected_by_pre2023_ssl_bug);
    assert_eq!(diag.detected_http_legacy_urls, 1);
    assert_eq!(diag.extracted_items.len(), 1);
    assert_eq!(diag.extracted_items[0].valor, "5000.00");
    assert!(diag.repaired_html.contains("https://exemplo.local/calc.js"));
    assert_eq!(diag.page_title, "Planilha Judicial");
    assert!(audit_legacy_htm_sheet("   ").is_err());
}

struct AnchorDeps {
    series: BTreeMap<String, Vec<NormalizedPoint>>,
}
impl CivelDeps for AnchorDeps {
    fn series_rows(&self, key: &str) -> Result<Vec<NormalizedPoint>, String> {
        self.series
            .get(key)
            .cloned()
            .ok_or_else(|| format!("Série inesperada na âncora: {key}"))
    }
}

fn official_series(pairs: &[(&str, &str)]) -> Vec<NormalizedPoint> {
    pairs
        .iter()
        .map(|(period, taxa)| {
            let year: i32 = period[0..4].parse().unwrap();
            let month: u32 = period[5..7].parse().unwrap();
            let dim = atrium_calculos::calendar::days_in_month_ym(year, month);
            let value = parse_dec(taxa).unwrap();
            NormalizedPoint {
                date: format!("{year:04}-{month:02}-{dim:02}"),
                period: (*period).to_string(),
                value: mul(&value, &Decimal::from_i64(100)),
            }
        })
        .collect()
}

#[test]
fn civel_anchor_official_tables() {
    let ipca = official_series(&[
        ("2025-01", "0.0016"),
        ("2025-02", "0.0131"),
        ("2025-03", "0.0056"),
        ("2025-04", "0.0043"),
        ("2025-05", "0.0026"),
        ("2025-06", "0.0024"),
        ("2025-07", "0.0026"),
        ("2025-08", "-0.0011"),
        ("2025-09", "0.0048"),
        ("2025-10", "0.0009"),
        ("2025-11", "0.0018"),
        ("2025-12", "0.0033"),
    ]);
    let inpc = official_series(&[
        ("2025-01", "0"),
        ("2025-02", "0.0148"),
        ("2025-03", "0.0051"),
        ("2025-04", "0.0048"),
        ("2025-05", "0.0035"),
        ("2025-06", "0.0023"),
        ("2025-07", "0.0021"),
        ("2025-08", "-0.0021"),
        ("2025-09", "0.0052"),
        ("2025-10", "0.0003"),
        ("2025-11", "0.0003"),
        ("2025-12", "0.0021"),
    ]);
    let mut series = BTreeMap::new();
    series.insert("IPCA".to_string(), ipca);
    series.insert("INPC".to_string(), inpc);
    let deps = AnchorDeps { series };

    let simples: CivelInput = serde_json::from_value(json!({
        "atualizacaoAte": "2025-12-31",
        "correcao": {"serie": "IPCA"},
        "itens": [{"id": "principal", "especie": "debito", "data": "2025-01-15", "valor": "1000.00"}]
    }))
    .unwrap();
    let simples = build_civel_calculation(&simples, &deps).unwrap();
    assert_eq!(simples.itens[0].fator_correcao, "1.040978283792");
    assert_eq!(simples.fontes.len(), 1);
    assert_eq!(simples.fontes[0].de, "2025-02");
    assert_eq!(simples.fontes[0].ate, "2025-12");

    let timeline: CivelInput = serde_json::from_value(json!({
        "atualizacaoAte": "2025-12-31",
        "correcao": {"timeline": [
            {"serie": "IPCA", "de": "2025-01", "ate": "2025-06"},
            {"serie": "INPC", "de": "2025-07", "ate": "2025-12"}
        ]},
        "itens": [{"id": "principal", "especie": "debito", "data": "2025-01-15", "valor": "1000.00"}]
    }))
    .unwrap();
    let timeline = build_civel_calculation(&timeline, &deps).unwrap();
    assert_eq!(timeline.itens[0].fator_correcao, "1.036410884649");
    assert_eq!(timeline.fontes[0].serie, "INPC");
    assert_eq!(timeline.fontes[1].serie, "IPCA");

    let julho: CivelInput = serde_json::from_value(json!({
        "atualizacaoAte": "2025-12-31",
        "correcao": {"serie": "IPCA"},
        "itens": [{"id": "principal", "especie": "debito", "data": "2025-06-15", "valor": "1000.00"}]
    }))
    .unwrap();
    let julho = build_civel_calculation(&julho, &deps).unwrap();
    assert_eq!(julho.itens[0].fator_correcao, "1.012352753994");
    assert_eq!(julho.fontes[0].de, "2025-07");
    assert_eq!(julho.fontes[0].ate, "2025-12");
}
