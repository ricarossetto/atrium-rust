#![allow(clippy::field_reassign_with_default)]
//! Testes de contrato do estado schema 12, sanitização e cálculos salvos.
//! Fixtures estritamente sintéticas.

use atrium_core::calculations::{
    compact_resultado, sanitize_calculation_record, sanitize_calculations, summarize_calculation,
    validate_calculation_record, MAX_CALCULATIONS, MAX_RECORD_CHARS,
};
use atrium_core::state::{
    find_dangerous_key, sanitize_array, sanitize_state, sanitize_value, validate_state,
    validate_state_current, AppState, CURRENT_DATA_VERSION, CURRENT_RUNTIME_SCHEMA_VERSION,
    CURRENT_SCHEMA_VERSION, CURRENT_UI_SCHEMA_VERSION, MAX_COLLECTION_ITEMS, MAX_SUSPENSIONS,
};
use atrium_core::CoreError;
use proptest::prelude::*;
use proptest::strategy::{BoxedStrategy, Just};
use serde_json::{json, Value};

fn json_leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        "[a-zA-Z0-9_çãéô]{0,20}".prop_map(Value::String),
    ]
}

fn json_value() -> BoxedStrategy<Value> {
    json_leaf()
        .prop_recursive(4, 64, 8, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
                prop::collection::vec(("[a-zA-Z0-9_]{1,8}", inner), 0..5)
                    .prop_map(|pairs| Value::Object(pairs.into_iter().collect())),
            ]
        })
        .boxed()
}

fn minimal_state() -> Value {
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "agenda": [],
        "contacts": [],
        "documents": [],
        "calculations": [],
        "officeExpenses": [],
        "officeRecurringExpenses": [],
        "officeImportRules": [],
        "audit": [],
        "customPrompts": [],
        "customLinks": [],
        "communications": [],
        "settings": {},
        "configuration": {},
        "migrationHistory": []
    })
}

fn calc_record(id: &str, resultado: Value) -> Value {
    json!({
        "id": id,
        "tipo": "civel",
        "titulo": "Cálculo sintético",
        "entrada": {
            "atualizacaoAte": "2026-04-20",
            "itens": [{"id": "item-1", "data": "2026-01-15", "valor": "1000.00"}]
        },
        "resultado": resultado,
        "createdAt": "2026-09-18T12:00:00.000Z",
        "createdBy": "Advogada Teste"
    })
}

fn big_monthly_memory_result() -> Value {
    let meses: Vec<Value> = (0..200)
        .map(|i| {
            json!({
                "periodo": format!("20{:02}-01", 10 + (i % 90)),
                "dias": 30,
                "taxa": "0.500000",
                "taxaAplicada": "0.500000000000000"
            })
        })
        .collect();
    let memoria: Vec<Value> = (0..30)
        .map(|i| {
            json!({
                "tipo": "juros",
                "itemId": format!("item-{i}"),
                "taxaTotal": "1.5",
                "base": "1000.00",
                "valor": "15.00",
                "meses": meses
            })
        })
        .collect();
    json!({
        "resumo": {"total": "1023.41", "liquido": "1023.41"},
        "memoria": memoria
    })
}

#[test]
fn constantes_do_schema() {
    assert_eq!(CURRENT_SCHEMA_VERSION, 12);
    assert_eq!(CURRENT_DATA_VERSION, 12);
    assert_eq!(CURRENT_RUNTIME_SCHEMA_VERSION, 2);
    assert_eq!(CURRENT_UI_SCHEMA_VERSION, 2);
}

#[test]
fn schema_12_valido_e_futuro_recusado_com_422() {
    let state = minimal_state();
    let summary = validate_state_current(&state).expect("schema 12 deve validar");
    assert_eq!(summary.schema_version, 12);
    assert_eq!(summary.data_version, 12);
    assert!(AppState::from_current_value(&state).is_ok());

    let mut future = state.clone();
    future["schemaVersion"] = json!(13);
    let error = validate_state(&future, Some(12)).expect_err("schema futuro deve falhar");
    assert_eq!(
        error,
        CoreError::FutureSchema {
            found: 13,
            current: 12
        }
    );
    assert_eq!(error.status_code(), 422);
    assert!(error.to_string().contains("schema 13 > 12"));

    let mut numeric_string = state.clone();
    numeric_string["schemaVersion"] = json!("12");
    assert!(validate_state(&numeric_string, Some(12)).is_ok());

    let mut legacy = state.clone();
    legacy
        .as_object_mut()
        .expect("objeto")
        .remove("schemaVersion");
    legacy["version"] = json!(0);
    let summary = validate_state(&legacy, None).expect("legado aceito sem esperado");
    assert_eq!(summary.schema_version, 1, "0 normaliza para 1");
    assert!(validate_state_current(&legacy).is_err());
}

#[test]
fn chaves_perigosas_rejeitadas_e_removidas_na_sanitizacao() {
    let state = json!({
        "schemaVersion": 12,
        "tasks": [{
            "id": "task-1",
            "constructor": {"poluido": true},
            "nested": {"prototype": [1, 2], "__proto__": {"x": 1}}
        }]
    });
    let path = find_dangerous_key(&state, "").expect("deve localizar chave perigosa");
    assert_eq!(path, "tasks[0].constructor");
    let error = validate_state(&state, None).expect_err("estado com chave perigosa deve falhar");
    assert!(error.to_string().contains("Chave perigosa rejeitada"));
    assert_eq!(error.status_code(), 500);

    let clean = sanitize_value(&state);
    assert!(find_dangerous_key(&clean, "").is_none());
    assert_eq!(clean["tasks"][0]["nested"], json!({}));
    assert_eq!(clean["tasks"][0]["id"], "task-1");
}

#[test]
fn sanitizacao_de_profundidade_e_arrays() {
    let mut nested = json!("fim");
    for _ in 0..15 {
        nested = json!({ "nivel": nested });
    }
    let sanitized = sanitize_value(&nested);
    let mut cursor = &sanitized;
    let mut levels = 0usize;
    while let Some(next) = cursor.get("nivel") {
        cursor = next;
        levels += 1;
    }
    assert_eq!(levels, 13, "mantém 13 níveis e corta o restante");
    assert_eq!(cursor, &Value::Null, "profundidade > 12 vira null");

    let array: Value = Value::Array((0..10_050).map(|i| json!({"n": i})).collect());
    let sanitized = sanitize_value(&array);
    assert_eq!(sanitized.as_array().map(Vec::len), Some(10_000));

    let mixed = json!([{"id": "ok"}, "texto", 1, null, [1], {"id": "tambem"}]);
    let records = sanitize_array(&mixed, 10);
    assert_eq!(records.len(), 2);
    assert_eq!(records[1]["id"], "tambem");
    assert!(sanitize_array(&json!("x"), 10).is_empty());
}

#[test]
fn validacao_e_compactacao_de_calculos() {
    let small = calc_record("calc-1", json!({"resumo": {"total": "10.00"}}));
    validate_calculation_record(&small).expect("registro pequeno válido");
    let summary = summarize_calculation(&small).expect("resumo");
    assert_eq!(summary.id, "calc-1");
    assert_eq!(summary.valor, json!("10.00"));
    assert!(!summary.memoria_compactada);

    let tiny = compact_resultado(
        &json!({"resumo": {"total": "10.00"}, "memoria": [{"tipo": "multa", "valor": "1.00"}]}),
        120_000,
    )
    .expect("sem compactação");
    assert!(tiny["memoria"][0].get("meses").is_none());

    let big = big_monthly_memory_result();
    assert!(serde_json::to_string(&big).expect("json").chars().count() > 120_000);
    let compacted = compact_resultado(&big, 120_000).expect("deve compactar");
    assert_eq!(compacted["memoriaCompactada"], json!(true));
    assert_eq!(compacted["resumo"]["total"], json!("1023.41"));
    for entry in compacted["memoria"].as_array().expect("memoria") {
        assert!(entry.get("meses").is_none());
        assert_eq!(entry["memoriaMensalRemovida"], json!(true));
        assert_eq!(entry["valor"], json!("15.00"));
    }
    assert!(compact_resultado(
        &json!({"resumo": {}, "texto": "x".repeat(130_000)}),
        120_000
    )
    .is_err());

    let huge_text = calc_record("calc-gigante", json!({"texto": "x".repeat(160_000)}));
    let error = validate_calculation_record(&huge_text).expect_err("acima de 150k");
    assert_eq!(error.status_code(), 422);

    let draft = json!({
        "id": "calc-rascunho",
        "tipo": "trabalhista",
        "status": "rascunho",
        "entrada": {}
    });
    validate_calculation_record(&draft).expect("rascunho sem resultado");

    let invalid = json!({"id": "x", "tipo": "outro", "entrada": {}, "resultado": {}});
    assert!(validate_calculation_record(&invalid).is_err());
    let missing = json!({"id": "x", "tipo": "civel", "entrada": {}});
    assert!(validate_calculation_record(&missing).is_err());

    let poluido = json!({
        "id": "calc-x",
        "tipo": "civel",
        "entrada": {"__proto__": {"hack": true}, "ok": 1},
        "resultado": {"resumo": {}, "memoria": []}
    });
    let sanitized = sanitize_calculations(
        &json!([
            poluido,
            calc_record("calc-a", json!({"resumo": {}})),
            calc_record("calc-b", json!({"resumo": {}})),
            {
                "id": "calc-a",
                "tipo": "civel",
                "titulo": "Versão mais nova",
                "entrada": {},
                "resultado": {"resumo": {}}
            },
            {"id": "", "tipo": "civel"},
            "lixo"
        ]),
        MAX_CALCULATIONS,
    );
    assert_eq!(sanitized.len(), 3);
    assert_eq!(
        sanitized
            .iter()
            .find(|item| item["id"] == "calc-a")
            .expect("calc-a")["titulo"],
        "Versão mais nova"
    );
    assert!(sanitized[0]["entrada"].get("__proto__").is_none());
    assert!(sanitized
        .iter()
        .all(|item| item["schemaVersion"] == json!(1)));

    let limited = sanitize_calculations(
        &json!((0..5)
            .map(|i| calc_record(&format!("calc-{i}"), json!({"resumo": {}})))
            .collect::<Vec<_>>()),
        3,
    );
    assert_eq!(
        limited
            .iter()
            .map(|item| item["id"].as_str().unwrap_or(""))
            .collect::<Vec<_>>(),
        vec!["calc-2", "calc-3", "calc-4"]
    );

    let oversized_result = calc_record("calc-extenso", big_monthly_memory_result());
    let sanitized_record = sanitize_calculation_record(&oversized_result).expect("compacta");
    assert_eq!(
        sanitized_record["resultado"]["memoriaCompactada"],
        json!(true)
    );
    assert_eq!(
        sanitized_record["resultado"]["resumo"]["total"],
        json!("1023.41")
    );
    assert!(
        serde_json::to_string(&sanitized_record)
            .expect("json")
            .chars()
            .count()
            <= MAX_RECORD_CHARS
    );
}

#[test]
fn limites_do_estado_e_colecoes() {
    let mut state = minimal_state();
    state["tasks"] = json!("nao-array");
    assert!(validate_state_current(&state).is_err());

    let mut state = minimal_state();
    state["tasks"] = Value::Array(vec![Value::Null; MAX_COLLECTION_ITEMS + 1]);
    let error = validate_state_current(&state).expect_err("limite de coleção");
    assert!(error.to_string().contains("excede limite de segurança"));

    let mut state = minimal_state();
    state["calculations"] = json!((0..=MAX_CALCULATIONS)
        .map(|i| calc_record(&format!("calc-{i}"), json!({"resumo": {}})))
        .collect::<Vec<_>>());
    assert!(validate_state_current(&state)
        .expect_err("limite de cálculos")
        .to_string()
        .contains("cálculos salvos"));

    let mut state = minimal_state();
    state["officeExpenses"] = json!([{
        "id": "desp-1",
        "description": "Despesa sintética",
        "amount": 10.5,
        "status": "pago",
        "tags": ["a", "b"],
        "notes": "observação sintética"
    }]);
    assert!(validate_state_current(&state).is_ok());
    state["officeExpenses"][0]["status"] = json!("invalido");
    assert!(validate_state_current(&state).is_err());
    state["officeExpenses"][0]["status"] = json!("pago");
    state["officeExpenses"][0]["tags"] = json!(["1", "2", "3", "4", "5", "6", "7", "8", "9"]);
    assert!(validate_state_current(&state).is_err());

    let recurring = json!({
        "id": "rec-1",
        "description": "Aluguel sintético",
        "amount": 100.0,
        "dayOfMonth": 5,
        "startMonth": "2026-01",
        "endMonth": "",
        "active": true
    });
    let mut state = minimal_state();
    state["officeRecurringExpenses"] = json!([recurring]);
    assert!(
        validate_state_current(&state).is_ok(),
        "endMonth vazio é válido"
    );
    state["officeRecurringExpenses"][0]["endMonth"] = json!("2025-12");
    assert!(
        validate_state_current(&state).is_err(),
        "fim anterior ao início"
    );
    state["officeRecurringExpenses"][0]["endMonth"] = json!("2026-12");
    assert!(validate_state_current(&state).is_ok());
    state["officeRecurringExpenses"][0]["dayOfMonth"] = json!(32);
    assert!(validate_state_current(&state).is_err());

    let mut state = minimal_state();
    state["officeImportRules"] = json!([{
        "id": "rule-1",
        "pattern": "tarifa sintética",
        "direction": "out",
        "linkId": "process:proc-1",
        "tags": ["financeiro"]
    }]);
    assert!(validate_state_current(&state).is_ok());
    state["officeImportRules"][0]["linkId"] = json!("process:com espaco");
    assert!(validate_state_current(&state).is_err());
    state["officeImportRules"][0]["linkId"] = json!("office");
    state["officeImportRules"][0]["direction"] = json!("in");
    assert!(validate_state_current(&state).is_err());

    let mut state = minimal_state();
    state["settings"] = json!({"dashboardWidgets": {"enabled": true, "hidden": ["invalido"]}});
    assert!(validate_state_current(&state).is_err());
    state["settings"] = json!({"dashboardWidgets": {"enabled": true, "hidden": ["tasks"]}});
    assert!(validate_state_current(&state).is_ok());
    state["settings"] = json!({"suspensions": [{"start": "2026-02-30", "end": "2026-03-01"}]});
    assert!(
        validate_state_current(&state).is_err(),
        "data inexistente rejeitada"
    );
    state["settings"] = json!({"suspensions": [{"start": "2026-09-22", "end": "2026-09-21"}]});
    assert!(validate_state_current(&state).is_err());
    state["settings"] = json!({"suspensions": [{"start": "2026-09-21", "scope": "Inexistente"}]});
    assert!(validate_state_current(&state).is_ok());
    state["settings"]["suspensions"] = Value::Array(
        (0..=MAX_SUSPENSIONS)
            .map(|_| json!({"start": "2026-09-21"}))
            .collect(),
    );
    assert!(validate_state_current(&state).is_err());

    let mut state = minimal_state();
    state["settings"] = json!("invalido");
    assert!(validate_state_current(&state).is_err());
    let mut state = minimal_state();
    state["configuration"] = json!([]);
    assert!(validate_state_current(&state).is_err());
}

#[test]
fn sanitize_state_compacta_calculo_extenso_sem_alterar_totais() {
    let state = json!({
        "schemaVersion": 12,
        "tasks": [{"id": "t1", "__proto__": {"x": 1}}],
        "calculations": [calc_record("calc-1", big_monthly_memory_result())]
    });
    let clean = sanitize_state(&state);
    assert!(find_dangerous_key(&clean, "").is_none());
    let result = &clean["calculations"][0]["resultado"];
    assert_eq!(result["memoriaCompactada"], json!(true));
    assert_eq!(result["resumo"]["total"], json!("1023.41"));
    assert_eq!(result["resumo"]["liquido"], json!("1023.41"));
    assert_eq!(
        clean["tasks"][0]["id"],
        json!("t1"),
        "campos válidos permanecem"
    );
}

#[test]
fn app_state_roundtrip_preserva_extensoes_e_defaults_seguros() {
    let mut process = atrium_core::Processo::default();
    process.id = "proc-1".into();
    process.number = "0000001-00.2026.8.21.0001".into();
    process.client = "Cliente Teste".into();
    process
        .extra
        .insert("customField".into(), json!({"mantido": true}));
    let state = AppState {
        processes: vec![process],
        settings: json!({"officeName": "Escritório Teste"}),
        ..AppState::default()
    };
    let value = state.to_value().expect("serializar");
    assert_eq!(value["schemaVersion"], json!(12));
    assert_eq!(value["processes"][0]["customField"]["mantido"], json!(true));
    let roundtrip = AppState::from_current_value(&value).expect("desserializar");
    assert_eq!(
        roundtrip.processes[0].extra.get("customField"),
        Some(&json!({"mantido": true}))
    );
    assert_eq!(roundtrip.settings["officeName"], json!("Escritório Teste"));

    let invalid_future = json!({"schemaVersion": 99});
    assert!(matches!(
        AppState::from_current_value(&invalid_future),
        Err(CoreError::FutureSchema { .. })
    ));

    let mut empty = AppState::new();
    empty.apply_safe_defaults();
    let ids: Vec<String> = empty.sources.iter().map(|s| s.id.clone()).collect();
    assert_eq!(
        ids,
        vec![
            "external-calendar",
            "djen-cnj",
            "datajud-cnj",
            "a1",
            "inpi-rpi"
        ]
    );
    assert_eq!(empty.terms.len(), 1);
    assert_eq!(empty.terms[0]["id"], json!("term-principal"));
    assert!(empty
        .settings
        .get("suspensions")
        .is_some_and(Value::is_array));
    assert_eq!(empty.settings["officeName"], json!("Meu Escritório"));
}

proptest! {
    #[test]
    fn sanitizacao_e_idempotente_e_sem_chaves_perigosas(valor in json_value()) {
        let first = sanitize_value(&valor);
        let second = sanitize_value(&first);
        prop_assert_eq!(&first, &second);
        prop_assert!(find_dangerous_key(&first, "").is_none());
    }

    #[test]
    fn compactacao_preserva_total_arbitrario(
        total in "\\d{1,6}\\.\\d{2}",
        entradas in 1usize..8,
        meses in 20usize..200,
    ) {
        let monthly: Vec<Value> = (0..meses).map(|i| json!({"periodo": format!("2026-{:02}", (i % 12) + 1), "taxa": "0.100000"})).collect();
        let memoria: Vec<Value> = (0..entradas).map(|i| json!({"itemId": format!("i-{i}"), "valor": "10.00", "meses": monthly})).collect();
        let resultado = json!({"resumo": {"total": total.clone()}, "memoria": memoria});
        let compactado = compact_resultado(&resultado, 120_000).expect("deve compactar ou caber");
        prop_assert_eq!(compactado["resumo"]["total"].as_str(), Some(total.as_str()));
        if serde_json::to_string(&resultado).unwrap_or_default().chars().count() > 120_000 {
            prop_assert_eq!(compactado["memoriaCompactada"].as_bool(), Some(true));
        }
    }
}
