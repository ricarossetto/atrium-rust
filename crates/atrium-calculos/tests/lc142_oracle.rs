//! Paridade sintética do perfil LC 142 contra o oráculo Rust.
//! Fixture: `tests/fixtures/lc142-rust-oracle.json` (34 cenários sintéticos,
//! origem previdenciar.io commit 8ec45ec2, licença MIT; ver NOTICE.md do Senda
//! e o relatório CALCULOS-RELATORIO.md). Nenhum dado de segurado real.

use atrium_calculos::lc142::{calculate_case, calculate_lc142};
use serde_json::{json, Value};

fn semantic_outcome(value: &Value) -> Value {
    assert_eq!(
        value.get("legal_validation_performed"),
        Some(&json!(false)),
        "envelope não pode certificar validação jurídica"
    );
    let status = value.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "blocked" {
        assert!(value.get("data").map(Value::is_null).unwrap_or(false));
        let blockers = value
            .get("blockers")
            .and_then(Value::as_array)
            .expect("bloqueio exige blockers");
        assert!(!blockers.is_empty());
        let mapped: Vec<Value> = blockers
            .iter()
            .map(|b| json!({"code": b.get("code"), "field": b.get("field")}))
            .collect();
        return json!({
            "status": "blocked",
            "legal_validation_performed": false,
            "blockers": mapped
        });
    }
    assert_eq!(status, "experimental", "estado desconhecido: {status}");
    let native = value
        .get("data")
        .and_then(|d| d.get("native_result"))
        .expect("native_result ausente");
    assert!(native.is_object());
    let warnings = value
        .get("warnings")
        .and_then(Value::as_array)
        .expect("avisos");
    assert!(!warnings.is_empty(), "avisos não podem ser suprimidos");
    assert_eq!(
        native
            .get("pcd")
            .and_then(|p| p.get("actual_entitlement_verified")),
        Some(&json!(false))
    );
    for nome in ["resumo", "parametros", "correcao", "tempo", "pcd"] {
        assert!(native.get(nome).map(Value::is_object).unwrap_or(false));
    }
    let pick = |source: &Value, campos: &[&str]| -> Value {
        let mut out = serde_json::Map::new();
        for campo in campos {
            out.insert(
                (*campo).to_string(),
                source.get(*campo).cloned().unwrap_or(Value::Null),
            );
        }
        Value::Object(out)
    };
    let resumo = pick(
        &native["resumo"],
        &[
            "competencias",
            "carencia_meses",
            "soma_salarios",
            "salario_beneficio",
            "coeficiente",
            "rmi_bruta",
            "rmi",
            "teto",
            "piso",
        ],
    );
    let parametros = pick(
        &native["parametros"],
        &[
            "divisor",
            "correcao_ativa",
            "referencia_correcao",
            "descarte_aplicado",
            "divisor_minimo_aplicado",
            "coeficiente",
        ],
    );
    let correcao_src = &native["correcao"];
    let parcelas: Vec<Value> = correcao_src["parcelas"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|linha| {
            pick(
                linha,
                &[
                    "competencia",
                    "salario",
                    "teto",
                    "considerado",
                    "indice",
                    "corrigido",
                    "origem",
                    "dias",
                    "descartada",
                ],
            )
        })
        .collect();
    let correcao = json!({
        "referencia": correcao_src.get("referencia"),
        "pbc": correcao_src.get("pbc"),
        "consideradas": correcao_src.get("consideradas"),
        "descartadas": correcao_src.get("descartadas"),
        "soma_considerada": correcao_src.get("soma_considerada"),
        "media": correcao_src.get("media"),
        "salario_beneficio": correcao_src.get("salario_beneficio"),
        "descarte_aplicado": correcao_src.get("descarte_aplicado"),
        "parcelas": parcelas,
        "parcelas_descartadas": correcao_src.get("parcelas_descartadas").cloned().unwrap_or(Value::Null)
    });
    let tempo_src = &native["tempo"];
    let vinculos: Vec<Value> = tempo_src["vinculos"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|v| pick(v, &["inicio", "fim", "dias_30_360"]))
        .collect();
    let tempo = json!({
        "total": tempo_src.get("total"),
        "sem_projecao": tempo_src.get("sem_projecao"),
        "carencia_meses": tempo_src.get("carencia_meses"),
        "convention": tempo_src.get("convention"),
        "vinculos": vinculos
    });
    let pcd = pick(
        &native["pcd"],
        &[
            "grau",
            "anos_exigidos",
            "tempo_atingido_no_cenario",
            "projection_count",
            "filled_minimum_count",
            "actual_entitlement_verified",
            "snapshot_sha256",
            "source_sha256",
            "assumptions_confirmed",
            "calculation_date",
            "review_evidence",
            "disability_evidence",
        ],
    );
    let memoria_presente = native
        .get("memoria")
        .and_then(Value::as_array)
        .map(|m| !m.is_empty())
        .unwrap_or(false);
    json!({
        "status": "experimental",
        "legal_validation_performed": false,
        "rule_review_status": value.get("rule_review_status"),
        "engine_id": native.get("engine_id"),
        "resumo": resumo,
        "parametros": parametros,
        "correcao": correcao,
        "tempo": tempo,
        "pcd": pcd,
        "memoria_presente": memoria_presente
    })
}

#[test]
fn lc142_parity_34_cases() {
    let oracle: Value = serde_json::from_str(include_str!("fixtures/lc142-rust-oracle.json"))
        .expect("oráculo JSON");
    assert_eq!(oracle.get("syntheticOnly"), Some(&json!(true)));
    assert_eq!(
        oracle.get("sourceCommit").and_then(Value::as_str),
        Some("8ec45ec2501418ec62193d053a63f96caa4b05c3")
    );
    let cases = oracle
        .get("cases")
        .and_then(Value::as_array)
        .expect("cases");
    assert_eq!(cases.len(), 34);
    let mut passed = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for entry in cases {
        let id = entry.get("id").and_then(Value::as_str).unwrap_or("");
        assert_eq!(entry.get("synthetic"), Some(&json!(true)));
        let calculation = entry.get("calculation").expect("calculation");
        let original = calculation.clone();
        let expected = entry.get("expected").expect("expected");
        let kind = expected.get("kind").and_then(Value::as_str).unwrap_or("");
        let outcome = std::panic::catch_unwind(|| calculate_case(calculation));
        assert_eq!(
            calculation, &original,
            "motor não pode mutar a entrada em {id}"
        );
        match outcome {
            Ok(Ok(output)) => {
                if kind != "outcome" {
                    failures.push(format!(
                        "{id}: esperava erro {:?}, obteve {:?}",
                        expected.get("message"),
                        output
                    ));
                    continue;
                }
                let expected_value = expected.get("value").expect("value");
                let got = semantic_outcome(&output);
                let want = semantic_outcome(expected_value);
                if got == want {
                    passed += 1;
                } else {
                    failures.push(format!(
                        "{id}: divergência semântica\n  got={}\n  want={}",
                        got, want
                    ));
                }
            }
            Ok(Err(error)) => {
                if kind == "error" {
                    let want = expected
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if error.0 == want {
                        passed += 1;
                    } else {
                        failures.push(format!(
                            "{id}: mensagem divergente: got={:?} want={:?}",
                            error.0, want
                        ));
                    }
                } else {
                    failures.push(format!("{id}: erro inesperado: {}", error.0));
                }
            }
            Err(_) => failures.push(format!("{id}: panic no motor")),
        }
    }
    if !failures.is_empty() {
        panic!(
            "Paridade LC 142 falhou ({} de 34):\n{}",
            failures.len(),
            failures.join("\n")
        );
    }
    assert_eq!(passed, 34);

    // Contratos adicionais (sem política LC 142 não há cálculo silencioso).
    let sem_politica = cases[0]["calculation"].clone();
    let mut sem = sem_politica.clone();
    sem["options"]["rule_policy"] = json!("{}");
    let saida = calculate_case(&sem).expect("envelope");
    assert_eq!(saida["status"], "blocked");
    assert!(saida["data"].is_null());

    // Erros de validação preservam a mensagem exata e identidade não certifica.
    for entry in cases {
        let expected = &entry["expected"];
        if expected["kind"] == "error" {
            let err = calculate_case(&entry["calculation"]).unwrap_err();
            assert_eq!(err.0, expected["message"].as_str().unwrap());
        }
    }

    // Chamada direta com objeto de política isolado também funciona.
    let base = &cases[0]["calculation"];
    let policy: Value =
        serde_json::from_str(base["options"]["rule_policy"].as_str().unwrap()).unwrap();
    let direto = calculate_lc142(base, policy.get("lc142")).unwrap();
    assert_eq!(direto["status"], "experimental");
    assert_eq!(
        semantic_outcome(&direto),
        semantic_outcome(&cases[0]["expected"]["value"])
    );
}

#[test]
fn lc142_manual_salaries_em_reais_nao_em_centavos() {
    let oracle: Value =
        serde_json::from_str(include_str!("fixtures/lc142-rust-oracle.json")).expect("oráculo");
    let mut calculation = oracle["cases"][0]["calculation"].clone();
    let entries = calculation["cnis"]["salary_entries"]
        .as_array()
        .expect("salary_entries")
        .clone();
    let mut records = Vec::new();
    let mut before = Vec::new();
    let mut manual = Vec::new();
    for entry in entries {
        let idx = entry["source"]["index"].clone();
        let comp = entry["competence"].clone();
        let centavos = entry["amount_centavos"].as_i64().expect("centavos");
        let amount = format!("{}.{:02}", centavos / 100, centavos % 100);
        let key = format!("source:{}", idx.as_i64().expect("index"));
        before.push(json!({
            "key": key,
            "competence": comp,
            "amount": amount,
            "currency": "unconfirmed",
            "confirmed": false,
            "excluded": false,
            "evidence": "",
            "indicators": "",
            "source_indices": [idx],
            "link_sequence": null
        }));
        let record = json!({
            "key": key,
            "competence": comp,
            "amount": amount,
            "currency": "BRL",
            "confirmed": true,
            "excluded": false,
            "evidence": "revisão sintética",
            "indicators": "",
            "source_indices": [idx],
            "link_sequence": null
        });
        records.push(record);
        manual.push(json!({
            "competence": comp,
            "amount": amount,
            "indicators": "",
            "confirmed": true
        }));
    }
    let review = json!({
        "version": 1,
        "source_sha256": null,
        "applied": true,
        "records": records,
        "history": [{
            "sequence": 1,
            "action": "confirm",
            "reason": "revisão sintética de teste",
            "at": "2026-12-29T12:00:00Z",
            "before": before,
            "after": records
        }]
    });
    calculation["manual_salaries"] = json!(manual);
    calculation["contribution_review"] = review;
    let out = calculate_case(&calculation).expect("envelope");
    assert_eq!(out["status"], json!("experimental"));
    let resumo = &out["data"]["native_result"]["resumo"];
    assert_eq!(resumo["salario_beneficio"], json!("2550.00"));
    assert_eq!(resumo["rmi"], json!("2550.00"));
}
