//! Bloqueios da revisão dos cadastros. Cada teste descreve o comportamento
//! exigido; dados 100% sintéticos.

use atrium_ui::api::{ApiError, AuthUser};
use atrium_ui::cadastros::{
    amount_value_to_cents, cents_to_amount_json, contact_has_links, delete_process, upsert_contact,
    upsert_finance, upsert_process, validate_finance, ContactDraft, FinanceDraft, FinanceKind,
    ProcessDraft,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{App, DataSource, LoadState, Screen};
use serde_json::json;

fn api_app() -> App {
    let mut app = App {
        auth_checked: true,
        auth_configured: Some(true),
        source: DataSource::Api,
        load: LoadState::ApiReady,
        ..App::default()
    };
    app.auth_signed_in(
        AuthUser {
            id: "u-admin".into(),
            username: "admin.teste".into(),
            display_name: "Admin Teste".into(),
            email: "admin@example.test".into(),
            role: "admin".into(),
            office_role_id: "admin".into(),
            permissions: vec!["finance.read".into(), "finance.write".into()],
            ..AuthUser::default()
        },
        Some("csrf-sintetico".into()),
    );
    app.source = DataSource::Api;
    app.load = LoadState::ApiReady;
    app.raw_state = Some(json!({
        "schemaVersion": 12,
        "contacts": [],
        "processes": [],
        "officeExpenses": [],
        "tasks": [],
        "documents": [],
        "agenda": []
    }));
    app.state_etag = Some("rev-1".into());
    app
}

#[test]
fn conflito_409_mantem_formulario_e_texto() {
    let mut app = api_app();
    app.open_contact_create();
    app.contact_draft.name = "Digitado no Conflito".into();
    app.contact_draft.email = "teste@example.test".into();
    app.save_contact_draft("contact-sintetico".into(), "2026-12-24T12:00:00Z")
        .expect("gravação preparada");
    app.state_mutation_failed(
        &ApiError::Conflict("Outra pessoa salvou antes de você.".into()),
        false,
    );
    assert!(
        app.contact_form_open,
        "o formulário precisa continuar aberto"
    );
    assert_eq!(app.contact_draft.name, "Digitado no Conflito");
    assert_eq!(app.contact_draft.email, "teste@example.test");
    assert!(
        app.cadastro_form_error
            .as_deref()
            .is_some_and(|text| text.contains("não foi gravada") || text.contains("salvou")),
        "a mensagem de conflito precisa aparecer no formulário"
    );
}

#[test]
fn falha_403_mantem_formulario_financeiro() {
    let mut app = api_app();
    app.open_finance_create();
    app.finance_draft.amount_text = "50,00".into();
    app.finance_draft.description = "Custas sinteticas".into();
    app.finance_draft.date = "2026-12-24".into();
    app.save_finance_draft("fin-sintetico".into(), "2026-12-24T12:00:00Z")
        .expect("gravação preparada");
    app.state_mutation_failed(
        &ApiError::Forbidden {
            detail: Some("Sem permissão.".into()),
        },
        false,
    );
    assert!(app.finance_form_open);
    assert_eq!(app.finance_draft.description, "Custas sinteticas");
    assert_eq!(app.finance_draft.amount_text, "50,00");
}

#[test]
fn excluir_processo_preserva_lancamentos_e_desvincula_todas_as_formas() {
    let mut state = json!({
        "processes": [{
            "id": "p-1",
            "number": "5000001-79.2026.8.21.0016",
            "client": "Cliente Teste",
            "expenses": [{
                "id": "exp-1",
                "description": "Custas sinteticas",
                "amount": 10,
                "status": "pendente"
            }]
        }],
        "officeExpenses": [],
        "tasks": [
            { "id": "t-1", "processId": "p-1", "title": "Tarefa A" },
            { "id": "t-2", "ownerType": "process", "ownerId": "p-1", "title": "Tarefa B" },
            { "id": "t-3", "process": "5000001-79.2026.8.21.0016", "title": "Tarefa C" }
        ],
        "documents": [{ "id": "d-1", "process": "5000001-79.2026.8.21.0016", "name": "Doc sintetico" }]
    });
    delete_process(&mut state, "p-1").expect("exclusão");
    assert!(state["processes"].as_array().unwrap().is_empty());
    let office = state["officeExpenses"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let kept = office.iter().any(|item| item["id"] == "exp-1")
        || state
            .get("financialEntries")
            .and_then(|v| v.as_array())
            .is_some_and(|items| items.iter().any(|item| item["id"] == "exp-1"));
    assert!(kept, "o lançamento aninhado precisa ser preservado");
    let preserved = office
        .iter()
        .find(|item| item["id"] == "exp-1")
        .expect("lançamento preservado no escritório");
    assert_ne!(
        preserved.get("processId").and_then(|v| v.as_str()),
        Some("p-1"),
        "o lançamento preservado não pode continuar apontando para o processo excluído"
    );
    for task in state["tasks"].as_array().unwrap() {
        assert_ne!(task.get("processId").and_then(|v| v.as_str()), Some("p-1"));
        assert_ne!(task.get("ownerId").and_then(|v| v.as_str()), Some("p-1"));
        assert_ne!(
            task.get("process").and_then(|v| v.as_str()),
            Some("5000001-79.2026.8.21.0016")
        );
    }
    assert_ne!(
        state["documents"][0]
            .get("process")
            .and_then(|v| v.as_str()),
        Some("5000001-79.2026.8.21.0016")
    );
}

#[test]
fn processo_da_tela_grava_contact_id_e_nome_avisa_na_exclusao() {
    let mut state = json!({
        "contacts": [{ "id": "c-1", "name": "Cliente Teste" }],
        "processes": []
    });
    let draft = ProcessDraft {
        client: "Cliente Teste".into(),
        contact_id: "c-1".into(),
        no_number_reason: "Ainda nao distribuido".into(),
        ..ProcessDraft::default()
    };
    upsert_process(
        &mut state,
        &draft,
        "p-novo",
        Some("u-1"),
        "2026-12-24T12:00:00Z",
    )
    .unwrap();
    assert_eq!(state["processes"][0]["contactId"], "c-1");

    let legado = json!({
        "contacts": [{ "id": "c-1", "name": "Cliente Teste" }],
        "processes": [{ "id": "p-legado", "client": "Cliente Teste" }]
    });
    assert!(
        contact_has_links(&legado, "c-1"),
        "vínculo só pelo nome também impede exclusão silenciosa"
    );
}

#[test]
fn editar_lancamento_e_processo_preserva_campos_ocultos() {
    let mut state = json!({
        "processes": [{
            "id": "p-1",
            "client": "Cliente Teste",
            "court": "Vara A",
            "actionType": "Ação Especial",
            "area": "Cível",
            "noNumberReason": "Ainda nao distribuido"
        }],
        "officeExpenses": [{
            "id": "fin-1",
            "description": "Custas sinteticas",
            "amount": 50,
            "status": "pendente",
            "date": "2026-12-24",
            "tags": ["urgente"],
            "category": "custas",
            "createdAt": "2026-01-01T00:00:00Z",
            "custom": "manter"
        }]
    });
    let process = ProcessDraft {
        id: Some("p-1".into()),
        client: "Cliente Teste".into(),
        court: "Vara Editada".into(),
        area: "Cível".into(),
        action_type: "Ação Especial".into(),
        no_number_reason: "Ainda nao distribuido".into(),
        ..ProcessDraft::default()
    };
    upsert_process(
        &mut state,
        &process,
        "p-1",
        Some("u-1"),
        "2026-12-24T13:00:00Z",
    )
    .unwrap();
    assert_eq!(state["processes"][0]["area"], "Cível");
    assert_eq!(state["processes"][0]["actionType"], "Ação Especial");
    assert_eq!(state["processes"][0]["court"], "Vara Editada");

    let finance = FinanceDraft {
        id: Some("fin-1".into()),
        description: "Custas editadas".into(),
        amount_text: "50,00".into(),
        date: "2026-12-24".into(),
        ..FinanceDraft::default()
    };
    upsert_finance(
        &mut state,
        &finance,
        "fin-1",
        Some("u-1"),
        "2026-12-24T13:00:00Z",
    )
    .unwrap();
    let saved = &state["officeExpenses"][0];
    assert_eq!(saved["description"], "Custas editadas");
    assert_eq!(saved["tags"], json!(["urgente"]));
    assert_eq!(saved["category"], "custas");
    assert_eq!(saved["createdAt"], "2026-01-01T00:00:00Z");
    assert_eq!(saved["custom"], "manter");
}

#[test]
fn dinheiro_sem_float_com_teto_e_valor_ilegivel() {
    let stored = cents_to_amount_json(123_456);
    assert!(
        !stored.is_f64(),
        "a gravação não pode passar por ponto flutuante"
    );
    assert_eq!(amount_value_to_cents(&stored), Some(123_456));
    assert_eq!(amount_value_to_cents(&json!(1234.56)), Some(123_456));
    assert_eq!(amount_value_to_cents(&json!("nao-e-valor")), None);

    let huge = FinanceDraft {
        amount_text: "10000000000,00".into(),
        description: "Valor alto".into(),
        date: "2026-12-24".into(),
        ..FinanceDraft::default()
    };
    assert!(validate_finance(&huge).is_err());

    let mut state = json!({
        "officeExpenses": [{
            "id": "fin-ruim",
            "description": "Valor ilegivel",
            "amount": "nao-e-valor",
            "status": "pendente"
        }]
    });
    let listed = atrium_ui::cadastros::list_finance_entries(&state);
    assert_eq!(listed.len(), 1);
    assert_ne!(listed[0].amount_label(), "R$ 0,00");
    let _ = &mut state;
}

#[test]
fn criacao_recusa_id_existente() {
    let mut state = json!({
        "contacts": [{ "id": "contact-1", "name": "Cliente Teste" }]
    });
    let draft = ContactDraft {
        name: "Outro Cliente".into(),
        ..ContactDraft::default()
    };
    let err = upsert_contact(
        &mut state,
        &draft,
        "contact-1",
        Some("u-1"),
        "2026-12-24T12:00:00Z",
    )
    .unwrap_err();
    assert!(err.contains("já existe") || err.contains("identificador"));
    assert_eq!(state["contacts"].as_array().unwrap().len(), 1);
    assert_eq!(state["contacts"][0]["name"], "Cliente Teste");
}

#[test]
fn data_impossivel_e_recusada() {
    for date in ["2026-02-30", "2026-13-01", "0000-00-00", "2026-04-31"] {
        let draft = FinanceDraft {
            amount_text: "10,00".into(),
            description: "Custas sinteticas".into(),
            date: date.into(),
            kind: FinanceKind::Despesa,
            ..FinanceDraft::default()
        };
        assert!(validate_finance(&draft).is_err(), "{date}");
    }
}

#[test]
fn select_financeiro_inclui_contato_arquivado() {
    let mut app = App {
        raw_state: Some(json!({
            "contacts": [{
                "id": "c-arq",
                "name": "Cliente Arquivado",
                "archivedAt": "2026-12-01T00:00:00Z"
            }],
            "processes": [],
            "officeExpenses": []
        })),
        ..App::default()
    };
    app.data.contacts.clear();
    app.finance_entries = vec![atrium_ui::cadastros::FinanceEntry {
        id: "fin-1".into(),
        kind: FinanceKind::Despesa,
        owner: "contact:c-arq".into(),
        owner_label: "Cliente Arquivado".into(),
        description: "Custas sinteticas".into(),
        amount_cents: 1000,
        amount_ok: true,
        status: "pendente".into(),
        date: "2026-12-24".into(),
        notes: String::new(),
        private_scope: false,
    }];
    app.navigate(Screen::Financeiro);
    app.open_finance_edit("fin-1");
    let html = render_app(&app);
    assert!(
        html.contains("contact:c-arq"),
        "o vínculo atual precisa continuar no select"
    );
}

#[test]
fn filtro_ativo_nao_usa_classe_de_botao_primario() {
    let css = include_str!("../styles.css");
    let active = css
        .split(".chip.is-active")
        .nth(1)
        .unwrap_or("")
        .split('}')
        .next()
        .unwrap_or("");
    assert!(
        !active.contains("--v2-action-primary-bg"),
        "o filtro ativo não pode repetir o botão primário"
    );
}
