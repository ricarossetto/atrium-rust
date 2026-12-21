use atrium_core::{validate_state, AppState, CURRENT_SCHEMA_VERSION};
use atrium_storage::run_state_migrations;
use serde_json::json;

#[test]
fn migracao_v10_e_v11_com_settings_configuration_null_e_colecoes_mistas_saneia_para_v12() {
    for legacy_version in [10u32, 11u32] {
        let legacy = json!({
            "schemaVersion": legacy_version,
            "dataVersion": legacy_version,
            "appVersion": "1.0.0",
            "settings": null,
            "configuration": null,
            "processes": [
                null,
                "lixo",
                42,
                { "id": "proc-1", "number": "0001234-56.2025.8.26.0100", "title": "Ação Cível" }
            ],
            "intimations": [
                null,
                true,
                { "id": "int-1", "title": "Intimação válida", "treatmentStatus": "untreated" }
            ],
            "tasks": [
                null,
                123,
                { "id": "task-1", "title": "Prazo válido" }
            ],
            "contacts": [
                null,
                "invalido",
                { "id": "ct-1", "name": "Cliente Válido" }
            ],
            "documents": [
                null,
                { "id": "doc-1", "name": "Petição.pdf" }
            ],
            "agenda": [
                null,
                { "id": "ag-1", "title": "Audiência" }
            ],
            "audit": [
                null,
                "string-avulsa",
                { "id": "aud-1", "action": "login" }
            ]
        });

        let outcome =
            run_state_migrations(&legacy, "2.0.0", "2026-04-01T12:00:00Z").expect("migração limpa");
        assert_eq!(outcome.to_version, CURRENT_SCHEMA_VERSION);
        assert!(outcome.state.get("settings").is_some_and(|v| v.is_object()));
        assert!(outcome
            .state
            .get("configuration")
            .is_some_and(|v| v.is_object()));

        for (col, expected_id) in [
            ("processes", "proc-1"),
            ("intimations", "int-1"),
            ("tasks", "task-1"),
            ("contacts", "ct-1"),
            ("documents", "doc-1"),
            ("agenda", "ag-1"),
            ("audit", "aud-1"),
        ] {
            let items = outcome.state[col]
                .as_array()
                .expect("coleção deve ser array");
            assert_eq!(
                items.len(),
                1,
                "coleção {col} (v{legacy_version}) deve conter apenas o objeto válido"
            );
            assert_eq!(items[0]["id"], expected_id);
        }

        validate_state(&outcome.state, Some(CURRENT_SCHEMA_VERSION))
            .expect("estado migrado deve passar em validate_state");
        let typed = AppState::from_value(&outcome.state)
            .expect("AppState::from_value deve desserializar estado migrado");
        assert_eq!(typed.processes.len(), 1);
        assert_eq!(typed.intimations.len(), 1);
        assert_eq!(typed.tasks.len(), 1);
        assert_eq!(typed.contacts.len(), 1);
    }
}

#[test]
fn validate_state_v12_rejeita_elementos_nao_objeto_em_colecoes_principais() {
    let invalid_v12 = json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "dataVersion": CURRENT_SCHEMA_VERSION,
        "processes": [null, { "id": "proc-1" }]
    });
    assert!(validate_state(&invalid_v12, Some(CURRENT_SCHEMA_VERSION)).is_err());

    let invalid_sources_v12 = json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "dataVersion": CURRENT_SCHEMA_VERSION,
        "sources": [null]
    });
    assert!(validate_state(&invalid_sources_v12, Some(CURRENT_SCHEMA_VERSION)).is_err());
}

#[test]
fn migracao_v11_saneia_sources_com_lixo_e_preenche_fontes_oficiais_quando_vazio() {
    // Caso 1: sources misto preserva apenas o objeto válido.
    let legacy_mixed = json!({
        "schemaVersion": 11,
        "dataVersion": 11,
        "appVersion": "1.0.0",
        "sources": [
            null,
            "lixo",
            42,
            { "id": "djen-cnj", "name": "DJEN CNJ", "active": true }
        ]
    });
    let outcome_mixed =
        run_state_migrations(&legacy_mixed, "2.0.0", "2026-04-01T12:00:00Z").expect("migração v11");
    validate_state(&outcome_mixed.state, Some(CURRENT_SCHEMA_VERSION))
        .expect("estado v12 migrado com sources misto deve passar em validate_state");
    let typed_mixed = AppState::from_value(&outcome_mixed.state)
        .expect("AppState::from_value deve desserializar sources saneado");
    assert_eq!(typed_mixed.sources.len(), 1);
    assert_eq!(typed_mixed.sources[0].id, "djen-cnj");

    // Caso 2: sources apenas com null/primitivos é esvaziado e preenchido com official_sources().
    let legacy_only_junk = json!({
        "schemaVersion": 11,
        "dataVersion": 11,
        "appVersion": "1.0.0",
        "sources": [null, "lixo"]
    });
    let outcome_junk = run_state_migrations(&legacy_only_junk, "2.0.0", "2026-04-01T12:00:00Z")
        .expect("migração v11 com sources só lixo");
    validate_state(&outcome_junk.state, Some(CURRENT_SCHEMA_VERSION))
        .expect("estado v12 migrado deve passar em validate_state");
    let typed_junk = AppState::from_value(&outcome_junk.state)
        .expect("AppState::from_value deve desserializar sources padrão");
    assert!(
        !typed_junk.sources.is_empty(),
        "sources composto apenas por lixo deve ser preenchido com fontes oficiais"
    );
}
