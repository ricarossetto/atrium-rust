//! Testes das migrações determinísticas 1→12 (fixtures estritamente sintéticas).

use atrium_core::state::validate_state;
use atrium_security::sha256_hex;
use atrium_storage::{
    apply_safe_defaults, backfill_duplicate_intimations, migrate_10_to_11, migrate_11_to_12,
    migrate_1_to_2, migrate_2_to_3, migrate_3_to_4, migrate_4_to_5, migrate_5_to_6, migrate_6_to_7,
    migrate_7_to_8, migrate_8_to_9, migrate_9_to_10, run_state_migrations, MigrationContext,
    StorageError, CURRENT_DATA_VERSION, CURRENT_SCHEMA_VERSION,
};
use serde_json::{json, Value};

const NOW_ISO: &str = "2026-01-01T00:00:00.000Z";
const NOW_MS: i64 = 1_767_225_600_000;
const APP_VERSION: &str = "3.5.1";

fn ctx() -> MigrationContext {
    MigrationContext::new(APP_VERSION, NOW_ISO)
}

fn legacy_v1() -> Value {
    json!({
        "version": 1,
        "terms": [
            {
                "id": "term-1",
                "name": "Advogada Teste",
                "registration": "OAB/RS 000000",
                "active": true,
                "primary": true
            }
        ],
        "sources": [
            { "id": "djen", "name": "DJEN Antigo", "short": "CNJ", "status": "ok" },
            { "id": "datajud", "name": "DataJud Antigo", "short": "DJD", "status": "ok" }
        ],
        "intimations": [
            { "id": "intimation-legacy", "title": "Publicação sintética", "status": "nova", "source": "manual" }
        ],
        "tasks": [
            { "id": "task-1", "title": "Tarefa sintética", "status": "triagem", "priority": "normal" },
            { "id": "task-2", "title": "Tarefa pendente", "status": "andamento", "priority": "urgente" }
        ],
        "processes": [
            {
                "id": "process-1",
                "number": "0000000-00.0000.0.00.0000",
                "client": "Cliente Teste",
                "rpvAmount": 15000,
                "feeStatus": "pago"
            },
            {
                "id": "process-2",
                "number": "0000001-00.0000.0.00.0000",
                "client": "Cliente Teste",
                "economicValue": 30000
            }
        ],
        "contacts": [{ "id": "contact-1", "name": "Cliente Teste", "email": "teste@example.test" }],
        "agenda": [{ "id": "agenda-1", "title": "Audiência sintética", "date": "2026-06-15", "time": "09:00" }],
        "audit": [
            { "id": "audit-1", "at": "2026-01-01T00:00:00.000Z", "action": "Sistema inicializado", "actor": "Sistema" }
        ],
        "settings": {
            "officeName": "Escritório Teste",
            "lawyerName": "Advogada Teste",
            "geminiApiKey": "marcador-legado-sintetico",
            "demoMode": false
        }
    })
}

#[test]
fn migracao_completa_v1_para_v12_preserva_dados_e_historico() {
    let original = legacy_v1();
    let outcome = run_state_migrations(&original, APP_VERSION, NOW_ISO).expect("migração");
    assert!(outcome.migrated);
    assert_eq!(outcome.from_version, 1);
    assert_eq!(outcome.to_version, CURRENT_SCHEMA_VERSION);
    assert_eq!(outcome.migrations_applied.len(), 11);
    assert_eq!(
        outcome.migrations_applied.first().map(String::as_str),
        Some("1->2")
    );
    assert_eq!(
        outcome.migrations_applied.last().map(String::as_str),
        Some("11->12")
    );
    let state = &outcome.state;
    assert_eq!(state["schemaVersion"], 12);
    assert_eq!(state["dataVersion"], 12);
    assert_eq!(state["appVersion"], APP_VERSION);
    assert_eq!(state["migratedAt"], NOW_ISO);

    // Contagens preservadas (sem duplicação nem remoção).
    for collection in [
        "processes",
        "contacts",
        "tasks",
        "intimations",
        "agenda",
        "audit",
    ] {
        assert_eq!(
            state[collection].as_array().map(Vec::len),
            original[collection].as_array().map(Vec::len),
            "contagem divergente em {collection}"
        );
    }

    // Fontes normalizadas e oficiais sem duplicatas.
    let sources = state["sources"].as_array().expect("sources");
    assert_eq!(
        sources
            .iter()
            .filter(|source| source["id"] == "djen-cnj")
            .count(),
        1
    );
    assert_eq!(
        sources
            .iter()
            .filter(|source| source["id"] == "datajud-cnj")
            .count(),
        1
    );
    assert!(!sources
        .iter()
        .any(|source| source["id"] == "djen" || source["id"] == "datajud"));
    for official in [
        "external-calendar",
        "djen-cnj",
        "datajud-cnj",
        "a1",
        "inpi-rpi",
    ] {
        assert!(
            sources.iter().any(|source| source["id"] == official),
            "fonte ausente: {official}"
        );
    }

    // Campos financeiros euais de OAB.
    let processes = state["processes"].as_array().expect("processes");
    assert_eq!(processes[0]["requisitionAmount"], 15000);
    assert_eq!(processes[0]["feeStatus"], "repassado");
    assert_eq!(processes[1]["requisitionAmount"], 30000);
    let term = &state["terms"][0];
    assert_eq!(term["oabUf"], "RS");
    assert_eq!(term["oabNumber"], "");
    assert_eq!(term["active"], true);
    assert_eq!(term["primary"], true);

    // Chave de IA legada removida do estado durável.
    assert!(state["settings"].get("geminiApiKey").is_none());
    assert_eq!(state["settings"]["officeName"], "Escritório Teste");
    assert_eq!(state["settings"]["lawyerName"], "Advogada Teste");
    assert_eq!(state["settings"]["lawyerOab"], "OAB/UF 000000");
    assert_eq!(state["settings"]["demoMode"], false);

    // Histórico da migração.
    let history = state["migrationHistory"].as_array().expect("history");
    let last = history.last().expect("entrada de histórico");
    assert_eq!(last["from"], 1);
    assert_eq!(last["to"], 12);
    assert_eq!(last["at"], NOW_ISO);
    assert_eq!(
        last["applied"].as_array().map(Vec::len),
        Some(11),
        "passos aplicados"
    );

    // Estado final válido no schema 12.
    validate_state(state, Some(CURRENT_SCHEMA_VERSION)).expect("schema 12 válido");
}

#[test]
fn migracao_e_idempotente_e_estavel_em_dez_execucoes() {
    let first = run_state_migrations(&legacy_v1(), APP_VERSION, NOW_ISO).expect("primeira");
    let second = run_state_migrations(&first.state, APP_VERSION, NOW_ISO).expect("segunda");
    assert!(!second.migrated);
    assert!(second.migrations_applied.is_empty());
    assert_eq!(second.from_version, 12);
    assert_eq!(second.state, first.state);

    let mut current = first.state.clone();
    let counts: Vec<usize> = ["processes", "contacts", "tasks", "sources", "intimations"]
        .iter()
        .map(|collection| current[*collection].as_array().map(Vec::len).unwrap_or(0))
        .collect();
    for _ in 0..10 {
        current = run_state_migrations(&current, APP_VERSION, NOW_ISO)
            .expect("reexecução")
            .state;
        let next_counts: Vec<usize> = ["processes", "contacts", "tasks", "sources", "intimations"]
            .iter()
            .map(|collection| current[*collection].as_array().map(Vec::len).unwrap_or(0))
            .collect();
        assert_eq!(next_counts, counts, "execução repetida duplicou dados");
    }
}

#[test]
fn migracao_e_deterministica_para_mesmo_contexto() {
    let a = run_state_migrations(&legacy_v1(), APP_VERSION, NOW_ISO).expect("a");
    let b = run_state_migrations(&legacy_v1(), APP_VERSION, NOW_ISO).expect("b");
    assert_eq!(a.state, b.state);

    let input = json!({"version": 4, "tasks": [{"title": ""}], "agenda": [{}]});
    let first = migrate_4_to_5(&input, &ctx()).expect("passo");
    let second = migrate_4_to_5(&input, &ctx()).expect("passo");
    assert_eq!(first, second);
    let other = migrate_4_to_5(
        &input,
        &MigrationContext::new(APP_VERSION, "2026-02-02T03:04:05.000Z"),
    )
    .expect("outro contexto");
    assert_ne!(first, other);
}

#[test]
fn schema_futuro_recusado_com_422_e_estado_invalido_tipado() {
    let future = json!({"schemaVersion": 99, "terms": [], "settings": {}});
    let error = run_state_migrations(&future, APP_VERSION, NOW_ISO).expect_err("futuro");
    assert!(matches!(
        error,
        StorageError::FutureSchema {
            found: 99,
            current: 12
        }
    ));
    assert_eq!(error.status_code(), 422);
    assert!(error.to_string().contains("schema 99 > 12"));

    let error = run_state_migrations(&json!([]), APP_VERSION, NOW_ISO).expect_err("array");
    assert_eq!(error.status_code(), 500);

    let error = run_state_migrations(
        &json!({"schemaVersion": "abc", "terms": []}),
        APP_VERSION,
        NOW_ISO,
    )
    .expect_err("versão inválida");
    assert_eq!(error.status_code(), 500);
    assert!(error.to_string().contains("Versão de schema inválida"));

    let error = run_state_migrations(&legacy_v1(), "x", "timestamp-invalido")
        .expect("timestamp inválido usa fallback 0");
    assert!(error.state.get("migratedAt").is_some());

    let dangerous = json!({"schemaVersion": 12, "tasks": [{"__proto__": {"x": 1}}]});
    let error = run_state_migrations(&dangerous, APP_VERSION, NOW_ISO).expect_err("perigosa");
    assert_eq!(error.status_code(), 500);
    assert!(error.to_string().contains("Chave perigosa"));
}

#[test]
fn passo_1_para_2_normaliza_termos_e_oab() {
    let input = json!({
        "version": 1,
        "terms": [
            {"registration": "OAB/RS 12345"},
            {"id": "t2", "name": "Advogada Teste", "registration": "OAB/UF 000000", "oabUf": "UF", "oabNumber": "", "active": false, "primary": 0},
            {"id": "t3", "registration": "OAB/SP 65432", "active": true, "primary": true, "oabUf": "RJ"}
        ]
    });
    let result = migrate_1_to_2(&input, &ctx()).expect("passo 1→2");
    assert_eq!(result["schemaVersion"], 2);
    let terms = result["terms"].as_array().expect("terms");
    assert_eq!(terms[0]["id"], format!("term-{NOW_MS}-0"));
    assert_eq!(terms[0]["name"], "Advogado(a) Titular");
    assert_eq!(terms[0]["oabUf"], "RS");
    assert_eq!(terms[0]["oabNumber"], "12345");
    assert_eq!(terms[0]["active"], true);
    assert_eq!(terms[0]["primary"], false);
    assert_eq!(terms[1]["oabUf"], "");
    assert_eq!(terms[1]["oabNumber"], "");
    assert_eq!(terms[1]["active"], false);
    assert_eq!(terms[1]["primary"], false);
    // UF existente e diferente de "UF" é preservada.
    assert_eq!(terms[2]["oabUf"], "RJ");
    assert_eq!(terms[2]["oabNumber"], "65432");
}

#[test]
fn passo_2_para_3_normaliza_fontes_sem_duplicar() {
    let input = json!({
        "schemaVersion": 2,
        "sources": [
            {"id": "djen-cnj", "name": "DJEN Atual"},
            {"id": "djen"},
            {"id": "datajud", "name": "DataJud Antigo"},
            {"id": "sem-id"},
            {"name": "sem id"}
        ]
    });
    let result = migrate_2_to_3(&input, &ctx()).expect("passo 2→3");
    assert_eq!(result["schemaVersion"], 3);
    let sources = result["sources"].as_array().expect("sources");
    assert_eq!(
        sources
            .iter()
            .filter(|source| source["id"] == "djen-cnj")
            .count(),
        1
    );
    assert_eq!(
        sources
            .iter()
            .find(|source| source["id"] == "djen-cnj")
            .and_then(|source| source["name"].as_str()),
        Some("DJEN Atual"),
        "primeiro registro existente preservado"
    );
    assert!(sources.iter().any(|source| source["id"] == "datajud-cnj"));
    assert!(!sources.iter().any(|source| source["id"] == "djen"));
    assert!(sources
        .iter()
        .all(|source| source["id"].as_str().is_some_and(|id| !id.is_empty())));
    for official in [
        "external-calendar",
        "djen-cnj",
        "datajud-cnj",
        "a1",
        "inpi-rpi",
    ] {
        assert!(sources.iter().any(|source| source["id"] == official));
    }
    let djen = sources
        .iter()
        .find(|source| source["id"] == "djen-cnj")
        .expect("djen");
    assert_eq!(djen["lastCheck"], Value::Null);
}

#[test]
fn passo_3_para_4_normaliza_campos_financeiros() {
    let input = json!({
        "schemaVersion": 3,
        "processes": [
            {"id": "p1", "rpvAmount": 5000, "feeStatus": "pago", "requisitionStatus": "quitado"},
            {"id": "p2", "economicValue": 30000},
            {"id": "p3", "rpvAmount": null, "economicValue": 1234, "requisitionAmount": null},
            {"id": "p4", "requisitionAmount": 777, "feeStatus": "pendente"}
        ]
    });
    let result = migrate_3_to_4(&input, &ctx()).expect("passo 3→4");
    assert_eq!(result["schemaVersion"], 4);
    let processes = result["processes"].as_array().expect("processes");
    assert_eq!(processes[0]["requisitionAmount"], 5000);
    assert_eq!(processes[0]["feeStatus"], "repassado");
    assert_eq!(processes[0]["requisitionStatus"], "repassado");
    assert_eq!(processes[1]["requisitionAmount"], 30000);
    // `requisitionAmount` presente com null é mantido (não é undefined).
    assert_eq!(processes[2]["requisitionAmount"], Value::Null);
    assert_eq!(processes[3]["requisitionAmount"], 777);
    assert_eq!(processes[3]["feeStatus"], "pendente");
}

#[test]
fn passo_4_para_5_completa_tarefas_e_agenda() {
    let input = json!({
        "schemaVersion": 4,
        "tasks": [
            {},
            {"id": "task-existente", "title": "Tarefa sintética", "status": "andamento", "priority": "urgente", "responsible": "Advogada Teste", "createdAt": "2026-01-02T00:00:00.000Z"}
        ],
        "agenda": [{}, {"id": "agenda-existente", "title": "Compromisso", "date": "2026-06-15"}]
    });
    let result = migrate_4_to_5(&input, &ctx()).expect("passo 4→5");
    assert_eq!(result["schemaVersion"], 5);
    let tasks = result["tasks"].as_array().expect("tasks");
    assert_eq!(tasks[0]["title"], "Tarefa sem título");
    assert_eq!(tasks[0]["status"], "triagem");
    assert_eq!(tasks[0]["priority"], "normal");
    assert_eq!(tasks[0]["responsible"], "Advogado");
    assert_eq!(tasks[0]["createdAt"], NOW_ISO);
    let id = tasks[0]["id"].as_str().expect("id");
    assert!(id.starts_with(&format!("task-{NOW_MS}-")));
    assert_eq!(id.trim_start_matches(&format!("task-{NOW_MS}-")).len(), 6);
    assert_eq!(tasks[1]["id"], "task-existente");
    assert_eq!(tasks[1]["title"], "Tarefa sintética");
    let agenda = result["agenda"].as_array().expect("agenda");
    assert_eq!(agenda[0]["title"], "Compromisso");
    assert_eq!(agenda[0]["date"], "2026-01-01");
    assert!(agenda[0]["id"]
        .as_str()
        .is_some_and(|value| value.starts_with(&format!("agenda-{NOW_MS}-"))));
    assert_eq!(agenda[1]["id"], "agenda-existente");
}

#[test]
fn passo_5_para_6_remove_chave_de_ia_e_garante_colecoes() {
    let input = json!({
        "schemaVersion": 5,
        "settings": {"geminiApiKey": "marcador-legado-sintetico", "officeName": "Escritório Teste"}
    });
    let result = migrate_5_to_6(&input, &ctx()).expect("passo 5→6");
    assert_eq!(result["schemaVersion"], 6);
    assert!(result["settings"].get("geminiApiKey").is_none());
    assert_eq!(result["settings"]["officeName"], "Escritório Teste");
    for collection in ["contacts", "customPrompts", "customLinks", "intimations"] {
        assert!(result[collection].is_array(), "{collection}");
    }
    let without_settings =
        migrate_5_to_6(&json!({"schemaVersion": 5}), &ctx()).expect("sem settings");
    assert_eq!(without_settings["settings"], json!({}));
}

#[test]
fn passo_6_para_7_inicializa_catalogos_e_historico() {
    let input = json!({
        "schemaVersion": 6,
        "configuration": {"taskDefinitions": [{"id": "def-1"}]}
    });
    let result = migrate_6_to_7(&input, &ctx()).expect("passo 6→7");
    assert_eq!(result["schemaVersion"], 7);
    assert_eq!(result["dataVersion"], 7);
    let configuration = result["configuration"].as_object().expect("configuration");
    for key in [
        "taskDefinitions",
        "actionGroups",
        "actionTypes",
        "stages",
        "goals",
        "origins",
        "partners",
        "inboxSections",
        "notificationAssignments",
        "integrations",
        "sourceProducts",
        "users",
        "monitoredTerms",
    ] {
        assert!(configuration.get(key).is_some_and(Value::is_array), "{key}");
    }
    assert_eq!(configuration["taskDefinitions"], json!([{"id": "def-1"}]));
    assert!(result["audit"].is_array());
    assert!(result["migrationHistory"].is_array());
}

#[test]
fn passo_7_para_8_normaliza_triagem_de_publicacoes() {
    let input = json!({
        "schemaVersion": 7,
        "intimations": [
            {"id": "i1", "title": "Publicação nova", "status": "nova", "text": "Texto original", "publishedAt": "2026-08-20"},
            {"id": "i2", "title": "Publicação arquivada", "status": "arquivada", "text": "Texto arquivado", "publishedAt": "2026-08-20", "linkedTaskId": "task-9"},
            {"id": "i3", "title": "Publicação conferida", "status": "prazo", "text": "Texto conferido", "publishedAt": "2026-08-20", "taskId": "task-10"},
            {"id": "i4", "treatmentStatus": "treated", "treatedBy": "Advogada Teste", "treatedAt": "2026-08-21T10:00:00.000Z", "linkedTaskIds": ["task-1"]}
        ]
    });
    let result = migrate_7_to_8(&input, &ctx()).expect("passo 7→8");
    assert_eq!(result["schemaVersion"], 8);
    assert_eq!(result["dataVersion"], 8);
    let items = result["intimations"].as_array().expect("intimations");
    assert_eq!(items[0]["treatmentStatus"], "untreated");
    assert_eq!(items[0]["text"], "Texto original");
    assert_eq!(items[0]["treatedAt"], Value::Null);
    assert_eq!(items[0]["discardedAt"], Value::Null);
    assert_eq!(items[0]["linkedTaskIds"], json!([]));
    assert_eq!(items[1]["treatmentStatus"], "discarded");
    assert_eq!(
        items[1]["discardedAt"],
        Value::Null,
        "não fabrica timestamp"
    );
    assert_eq!(items[1]["discardedBy"], "Sistema (Migração)");
    assert_eq!(items[1]["linkedTaskIds"], json!(["task-9"]));
    assert_eq!(items[2]["treatmentStatus"], "treated");
    assert_eq!(items[2]["treatedAt"], Value::Null);
    assert_eq!(items[2]["treatedBy"], "Sistema (Migração)");
    assert_eq!(items[2]["linkedTaskIds"], json!(["task-10"]));
    assert_eq!(items[3]["treatmentStatus"], "treated");
    assert_eq!(items[3]["treatedBy"], "Advogada Teste");
    assert_eq!(items[3]["linkedTaskIds"], json!(["task-1"]));
}

#[test]
fn passo_8_para_9_limpa_timestamps_fabricados() {
    let input = json!({
        "schemaVersion": 8,
        "intimations": [
            {
                "id": "i1",
                "treatmentStatus": "treated",
                "treatedBy": "Sistema (Migração)",
                "treatedAt": "2026-08-20",
                "publishedAt": "2026-08-20"
            },
            {
                "id": "i2",
                "treatmentStatus": "treated",
                "treatedBy": "Advogada Teste",
                "treatedAt": "2026-08-20T10:00:00.000Z",
                "publishedAt": "2026-08-20"
            },
            {
                "id": "i3",
                "treatmentStatus": "discarded",
                "discardedBy": "Sistema (Migração)",
                "discardedAt": "2026-08-20",
                "publishedAt": "2026-08-20"
            }
        ]
    });
    let result = migrate_8_to_9(&input, &ctx()).expect("passo 8→9");
    assert_eq!(result["schemaVersion"], 9);
    assert_eq!(result["dataVersion"], 9);
    let items = result["intimations"].as_array().expect("intimations");
    assert_eq!(items[0]["treatedAt"], Value::Null);
    assert_eq!(items[1]["treatedAt"], "2026-08-20T10:00:00.000Z");
    assert_eq!(items[2]["discardedAt"], Value::Null);
}

#[test]
fn passo_9_para_10_inicializa_metadados_documentais_sem_inventar_arquivos() {
    let input = json!({
        "schemaVersion": 9,
        "dataVersion": 9,
        "settings": {"officeName": "Escritório preservado", "documentNamingTemplate": 123}
    });
    let result = migrate_9_to_10(&input, &ctx()).expect("passo 9→10");
    assert_eq!(result["schemaVersion"], 10);
    assert_eq!(result["dataVersion"], 10);
    assert_eq!(result["documents"], json!([]));
    assert_eq!(result["settings"]["documentNamingTemplate"], "");
    assert_eq!(result["settings"]["officeName"], "Escritório preservado");
    let without_settings =
        migrate_9_to_10(&json!({"schemaVersion": 9}), &ctx()).expect("sem settings");
    assert_eq!(
        without_settings["settings"],
        json!({"documentNamingTemplate": ""})
    );
}

#[test]
fn passo_10_para_11_funde_duplicatas_com_alias_e_reaponta_tarefas() {
    let input = json!({
        "schemaVersion": 10,
        "intimations": [
            {
                "id": "int-keeper",
                "type": "eproc",
                "externalId": "eproc:dup-keeper",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético da publicação.",
                "treatmentStatus": "untreated"
            },
            {
                "id": "int-loser",
                "externalId": "djen:dup-loser",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético da publicação.",
                "treatmentStatus": "untreated",
                "taskId": "task-1"
            }
        ],
        "tasks": [
            {
                "id": "task-1",
                "title": "Tarefa vinculada",
                "intimationId": "int-loser",
                "sourceIntimationId": "djen:dup-loser",
                "publicationId": "int-loser"
            },
            {
                "id": "task-2",
                "title": "Tarefa de outro registro",
                "publicationId": "int-keeper"
            }
        ],
        "audit": []
    });
    let result = migrate_10_to_11(&input, &ctx()).expect("passo 10→11");
    assert_eq!(result["schemaVersion"], 11);
    assert_eq!(result["dataVersion"], 11);
    let intimations = result["intimations"].as_array().expect("intimations");
    assert_eq!(intimations.len(), 2, "nada é removido fisicamente");
    assert_eq!(intimations[0]["id"], "int-keeper");
    assert_eq!(intimations[1]["id"], "int-loser");
    assert_eq!(intimations[1]["mergedInto"], "int-keeper");
    assert_eq!(intimations[1]["mergedAt"], NOW_ISO);
    assert_eq!(intimations[1]["mergeReason"], "duplicate-identity");
    let aliases = intimations[1]["sourceAliases"]
        .as_array()
        .expect("sourceAliases");
    assert!(aliases.iter().any(|value| value == "djen:dup-loser"));
    assert!(aliases.iter().any(|value| value == "int-loser"));

    let tasks = result["tasks"].as_array().expect("tasks");
    assert_eq!(tasks[0]["intimationId"], "int-keeper");
    assert_eq!(tasks[0]["sourceIntimationId"], "int-keeper");
    assert_eq!(tasks[0]["publicationId"], "int-keeper");
    assert_eq!(tasks[1]["publicationId"], "int-keeper");
    assert_eq!(
        intimations[0]["linkedTaskIds"],
        json!(["task-1"]),
        "tarefas reapontadas ficam vinculadas ao keeper"
    );
    assert_eq!(intimations[0]["taskId"], "task-1");

    let audit = result["audit"].as_array().expect("audit");
    let merge_entry = audit
        .iter()
        .find(|entry| entry["action"] == "Publicações duplicadas fundidas")
        .expect("auditoria de fusão");
    assert_eq!(merge_entry["actor"], "Sistema (Migração)");
    assert_eq!(merge_entry["at"], NOW_ISO);
    let detail = merge_entry["detail"].as_str().expect("detail");
    assert!(detail.contains("int-keeper") && detail.contains("int-loser"));
    assert!(detail.contains("eproc+djen"));

    // Reexecutar o backfill sobre o estado já processado é no-op.
    let mut rerun = result.clone();
    let outcome = backfill_duplicate_intimations(&mut rerun, NOW_ISO, "Sistema (Migração)")
        .expect("reexecução");
    assert!(!outcome.changed);
    assert!(outcome.merges.is_empty());
    assert_eq!(rerun, result);
}

#[test]
fn passo_10_para_11_registra_conflito_de_tratamento_deterministico() {
    let input = json!({
        "schemaVersion": 10,
        "intimations": [
            {
                "id": "int-a",
                "externalId": "djen:conflito-a",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "treated",
                "treatedAt": "2026-08-29T10:00:00.000Z",
                "treatedBy": "Advogada Teste"
            },
            {
                "id": "int-b",
                "externalId": "djen:conflito-b",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "discarded",
                "discardedAt": "2026-08-30T10:00:00.000Z",
                "discardedBy": "Advogada Teste"
            }
        ],
        "audit": []
    });
    let mut state = input.clone();
    let outcome = backfill_duplicate_intimations(&mut state, NOW_ISO, "Sistema (Migração)")
        .expect("backfill");
    assert!(outcome.changed);
    assert!(outcome.merges.is_empty());
    assert_eq!(outcome.conflicts.len(), 1);
    let conflict = &outcome.conflicts[0];
    assert_eq!(conflict.reason, "treatment-conflict");
    let intimations = state["intimations"].as_array().expect("intimations");
    assert!(intimations
        .iter()
        .all(|item| item.get("mergedInto").is_none()));

    let expected_hash = sha256_hex(b"int-a|int-b");
    let expected_id = format!("aud-merge-conflict-{}", &expected_hash[..24]);
    let audit = state["audit"].as_array().expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["id"], expected_id);
    assert_eq!(
        audit[0]["action"],
        "Publicações duplicadas com conflito de tratamento"
    );
    assert_eq!(audit[0]["actor"], "Sistema (Migração)");
    let detail = audit[0]["detail"].as_str().expect("detail");
    assert!(detail.contains("Revisão manual necessária"));
    assert!(detail.contains("motivo treatment-conflict"));

    let mut rerun = state.clone();
    let again = backfill_duplicate_intimations(&mut rerun, NOW_ISO, "Sistema (Migração)")
        .expect("reexecução");
    assert!(!again.changed);
    assert_eq!(again.conflicts.len(), 1, "conflito continua reportado");
    assert_eq!(rerun, state, "auditoria de conflito não duplica");
}

#[test]
fn passo_11_para_12_separa_disponibilizacao_e_publicacao_djen() {
    let input = json!({
        "schemaVersion": 11,
        "intimations": [
            {
                "id": "i1",
                "type": "djen",
                "externalId": "djen:semana",
                "publishedAt": "2026-08-28"
            },
            {
                "id": "i2",
                "externalId": "djen:feriado",
                "disponibilizadoEm": "2026-09-04",
                "publishedAt": "2026-09-04"
            },
            {
                "id": "i3",
                "externalId": "intimation:djen:sabado",
                "publishedAt": "2026-08-29"
            },
            {
                "id": "i4",
                "type": "eproc",
                "externalId": "eproc:nao-mexer",
                "publishedAt": "2026-08-28"
            },
            {
                "id": "i5",
                "externalId": "djen:data-invalida",
                "publishedAt": "data-invalida"
            }
        ]
    });
    let result = migrate_11_to_12(&input, &ctx()).expect("passo 11→12");
    assert_eq!(result["schemaVersion"], 12);
    assert_eq!(result["dataVersion"], 12);
    let items = result["intimations"].as_array().expect("intimations");
    assert_eq!(items[0]["disponibilizadoEm"], "2026-08-28");
    assert_eq!(items[0]["publishedAt"], "2026-08-31", "sexta → segunda");
    assert_eq!(items[1]["disponibilizadoEm"], "2026-09-04");
    assert_eq!(
        items[1]["publishedAt"], "2026-09-08",
        "feriado 07/09 desloca"
    );
    assert_eq!(items[2]["disponibilizadoEm"], "2026-08-29");
    assert_eq!(items[2]["publishedAt"], "2026-08-31", "sábado → segunda");
    assert_eq!(items[3]["publishedAt"], "2026-08-28");
    assert!(
        items[3].get("disponibilizadoEm").is_none(),
        "eproc intocado"
    );
    assert_eq!(items[4]["publishedAt"], "data-invalida");
    assert!(items[4].get("disponibilizadoEm").is_none());
}

#[test]
fn defaults_seguros_nao_sobrescrevem_dados_existentes() {
    let state = json!({
        "schemaVersion": 12,
        "terms": [],
        "settings": {"officeName": "Escritório Personalizado"},
        "configuration": {
            "notificationAssignments": [
                {"event": "Texto", "responsibles": " Pessoa A, Pessoa B; Pessoa C "},
                {"event": "Lista", "responsibles": [" Pessoa D ", null, ""]},
                {"event": "Nulo", "responsibles": null},
                {"event": "Malformado", "responsibles": {"inesperado": true}},
                {"event": "Outro", "responsibles": 42}
            ],
            "integrations": [{"name": "Sistema Sintético"}]
        }
    });
    let result = apply_safe_defaults(&state).expect("defaults");
    assert_eq!(result["settings"]["officeName"], "Escritório Personalizado");
    assert_eq!(result["settings"]["lawyerName"], "Advogado(a) Titular");
    assert_eq!(result["settings"]["documentNamingTemplate"], "");
    assert_eq!(result["settings"]["documentLetterhead"], Value::Null);
    assert_eq!(result["terms"].as_array().map(Vec::len), Some(1));
    assert_eq!(result["terms"][0]["id"], "term-principal");
    assert_eq!(result["sources"].as_array().map(Vec::len), Some(5));
    assert_eq!(result["documents"], json!([]));
    assert_eq!(result["documentTemplates"], json!([]));
    assert_eq!(result["calculations"], json!([]));
    let assignments = result["configuration"]["notificationAssignments"]
        .as_array()
        .expect("assignments");
    assert_eq!(
        assignments[0]["responsibles"],
        json!(["Pessoa A", "Pessoa B", "Pessoa C"])
    );
    assert_eq!(assignments[1]["responsibles"], json!(["Pessoa D"]));
    assert_eq!(assignments[2]["responsibles"], json!([]));
    assert_eq!(assignments[3]["responsibles"], json!([]));
    assert_eq!(assignments[4]["responsibles"], json!([]));
    let integrations = result["configuration"]["integrations"]
        .as_array()
        .expect("integrations");
    assert_eq!(integrations.len(), 2);
    assert_eq!(integrations[1]["name"], "INPI / RPI Marcas");

    let existing_terms = json!({
        "schemaVersion": 12,
        "terms": [{"id": "custom", "name": "Advogada Teste"}],
        "configuration": {"integrations": [{"name": "INPI / RPI Marcas"}]}
    });
    let result = apply_safe_defaults(&existing_terms).expect("defaults 2");
    assert_eq!(result["terms"].as_array().map(Vec::len), Some(1));
    assert_eq!(result["terms"][0]["name"], "Advogada Teste");
    assert_eq!(
        result["configuration"]["integrations"]
            .as_array()
            .map(Vec::len),
        Some(1),
        "não duplica integração INPI existente"
    );
    assert_eq!(CURRENT_DATA_VERSION, 12);
}

#[test]
fn now_iso_unicode_nao_entra_em_panico_e_usa_fallback_seguro() {
    for (now_iso, expected_date) in [
        ("2026-01-0é", "1970-01-01"),
        ("éééééééééé", "1970-01-01"),
        ("2026-01-0🎉", "1970-01-01"),
        ("2026-13-40", "1970-01-01"),
        ("", "1970-01-01"),
        ("data-invalida", "1970-01-01"),
        ("2026-01-01extra-multibyte-é", "2026-01-01"),
    ] {
        let context = MigrationContext::new(APP_VERSION, now_iso);
        let input = json!({"schemaVersion": 4, "tasks": [{}], "agenda": [{}]});
        let result = migrate_4_to_5(&input, &context).expect("passo 4→5 sem pânico");
        assert_eq!(
            result["agenda"][0]["date"], expected_date,
            "data inválida deve cair no fallback para now_iso={now_iso:?}"
        );
        assert_eq!(result["tasks"][0]["createdAt"], now_iso);
        assert_eq!(result["agenda"][0]["title"], "Compromisso");

        let legacy = json!({
            "version": 1,
            "terms": [],
            "sources": [],
            "intimations": [],
            "tasks": [{}],
            "processes": [],
            "contacts": [],
            "agenda": [{}],
            "audit": [],
            "settings": {}
        });
        let outcome = run_state_migrations(&legacy, APP_VERSION, now_iso)
            .expect("executor sem pânico com data Unicode");
        assert_eq!(outcome.to_version, 12);
        assert_eq!(outcome.state["agenda"][0]["date"], expected_date);
        assert_eq!(outcome.state["migratedAt"], now_iso);
    }

    // Uma data ASCII válida nos 10 primeiros caracteres continua sendo usada.
    let context = MigrationContext::new(APP_VERSION, "2026-03-15T12:00:00.000Z");
    let result = migrate_4_to_5(&json!({"schemaVersion": 4, "agenda": [{}]}), &context)
        .expect("data válida");
    assert_eq!(result["agenda"][0]["date"], "2026-03-15");

    // Prova direta do probe da revisão: `&iso[..10]` cairia dentro de 'é'.
    let context = MigrationContext::new(APP_VERSION, "2026-01-0é");
    let result = migrate_4_to_5(&json!({"schemaVersion": 4, "agenda": [{}]}), &context)
        .expect("entrada Unicode");
    assert_eq!(result["agenda"][0]["date"], "1970-01-01");
}

#[test]
fn passo_10_para_11_funde_treatment_status_divergente_sem_timestamps_como_senda() {
    let input = json!({
        "schemaVersion": 10,
        "intimations": [
            {
                "id": "int-a",
                "externalId": "djen:status-a",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "treated",
                "treatedAt": null,
                "treatedBy": "Sistema (Migração)",
                "treatmentStartedAt": null,
                "treatmentStartedBy": null,
                "discardedAt": null,
                "discardedBy": null,
                "treatmentNote": null
            },
            {
                "id": "int-b",
                "externalId": "djen:status-b",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "discarded",
                "treatedAt": null,
                "treatedBy": null,
                "treatmentStartedAt": null,
                "treatmentStartedBy": null,
                "discardedAt": null,
                "discardedBy": "Sistema (Migração)",
                "treatmentNote": null
            }
        ],
        "audit": []
    });
    let mut state = input.clone();
    let outcome = backfill_duplicate_intimations(&mut state, NOW_ISO, "Sistema (Migração)")
        .expect("backfill");
    assert!(
        outcome.changed,
        "Senda funde status divergente sem timestamps"
    );
    assert_eq!(outcome.merges.len(), 1, "Senda: merges=1");
    assert!(outcome.conflicts.is_empty(), "Senda: conflicts=0");
    assert_eq!(outcome.merges[0].keeper_id, "int-a");
    assert_eq!(outcome.merges[0].loser_id, "int-b");
    let intimations = state["intimations"].as_array().expect("intimations");
    assert_eq!(intimations[0]["id"], "int-a");
    assert_eq!(intimations[0]["treatmentStatus"], "treated");
    assert_eq!(intimations[1]["id"], "int-b");
    assert_eq!(intimations[1]["mergedInto"], "int-a");
    let audit = state["audit"].as_array().expect("audit");
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0]["action"], "Publicações duplicadas fundidas");
    assert!(audit
        .iter()
        .all(|entry| entry["action"] != "Publicações duplicadas com conflito de tratamento"));

    // Timestamp cruzado em apenas um lado também não é conflito no Senda.
    let one_timestamp = json!({
        "schemaVersion": 10,
        "intimations": [
            {
                "id": "int-c",
                "externalId": "djen:ts-a",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "treated",
                "treatedAt": "2026-08-29T10:00:00.000Z",
                "discardedAt": null
            },
            {
                "id": "int-d",
                "externalId": "djen:ts-b",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "discarded",
                "treatedAt": null,
                "discardedAt": null
            }
        ],
        "audit": []
    });
    let mut state_two = one_timestamp;
    let outcome_two = backfill_duplicate_intimations(&mut state_two, NOW_ISO, "Sistema (Migração)")
        .expect("backfill timestamp unilateral");
    assert_eq!(outcome_two.merges.len(), 1);
    assert!(outcome_two.conflicts.is_empty());
    assert_eq!(state_two["intimations"][1]["mergedInto"], "int-c");
    assert_eq!(state_two["intimations"][0]["treatmentStatus"], "treated");
}

#[test]
fn passo_10_para_11_normaliza_registros_com_tipos_divergentes() {
    let input = json!({
        "schemaVersion": 10,
        "intimations": [
            {
                "id": 1001,
                "externalId": "djen:norm-a",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "desconhecido",
                "linkedTaskIds": ["task-1", 42, null, ""]
            },
            {
                "id": "int-b",
                "externalId": "djen:norm-b",
                "process": "0000000-00.0000.0.00.0000",
                "publishedAt": "2026-08-28",
                "title": "Intimação sintética",
                "text": "Texto sintético.",
                "treatmentStatus": "untreated"
            }
        ],
        "tasks": [{
            "id": "task-1",
            "intimationId": "int-b",
            "sourceIntimationId": "djen:norm-b",
            "publicationId": "int-b"
        }],
        "audit": []
    });
    let mut state = input;
    let outcome = backfill_duplicate_intimations(&mut state, NOW_ISO, "Sistema (Migração)")
        .expect("backfill com tipos divergentes");
    assert_eq!(
        outcome.merges.len(),
        1,
        "registro legado não pode ser silenciosamente descartado"
    );
    assert!(outcome.conflicts.is_empty());
    assert_eq!(outcome.merges[0].keeper_id, "1001");
    assert_eq!(outcome.merges[0].loser_id, "int-b");
    let intimations = state["intimations"].as_array().expect("intimations");
    assert_eq!(intimations.len(), 2);
    assert_eq!(intimations[0]["id"], "1001");
    assert_eq!(intimations[0]["treatmentStatus"], "in_review");
    assert_eq!(intimations[1]["id"], "int-b");
    assert_eq!(intimations[1]["mergedInto"], "1001");
    let linked = intimations[0]["linkedTaskIds"].as_array().expect("linked");
    assert!(linked.iter().any(|id| id == "task-1"));
    assert!(linked.iter().any(|id| id == "42"));
    let tasks = state["tasks"].as_array().expect("tasks");
    assert_eq!(tasks[0]["intimationId"], "1001");
    assert_eq!(tasks[0]["publicationId"], "1001");
    atrium_core::state::validate_state(&state, None).expect("estado normalizado válido");
}
