//! Bloqueios da revisão dos cadastros. Cada teste descreve o comportamento
//! exigido; dados 100% sintéticos.

use atrium_ui::api::{ApiError, AuthUser};
use atrium_ui::cadastros::{
    amount_value_to_cents, cents_to_amount_json, contact_link_count, delete_process,
    upsert_contact, upsert_finance, upsert_process, validate_finance, ContactDraft, Draft,
    FinanceDraft, FinanceKind, ProcessDraft,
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
            .as_ref()
            .is_some_and(|error| error.message.contains("salvou antes de você")),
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
    assert_eq!(
        contact_link_count(&legado, "c-1"),
        1,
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
    assert!(validate_finance(&huge, None).is_err());

    let state = json!({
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
    assert_eq!(err.message, "Este identificador já existe.");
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
        assert!(validate_finance(&draft, None).is_err(), "{date}");
    }
}

#[test]
fn select_financeiro_inclui_contato_arquivado() {
    let mut app = App {
        raw_state: Some(json!({
            "contacts": [{
                "id": "c-arq",
                "name": "Cliente Arquivado",
                "archivedAt": "2026-12-01T00:00:00Z",
                "expenses": [{
                    "id": "fin-1",
                    "description": "Custas sinteticas",
                    "amount": "10",
                    "status": "pendente",
                    "date": "2026-12-24"
                }]
            }],
            "processes": [],
            "officeExpenses": []
        })),
        ..App::default()
    };
    app.data.contacts.clear();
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

/// Estado como o servidor o entrega: todo item com id.
fn opened(mut state: serde_json::Value) -> serde_json::Value {
    atrium_core::record_rules::normalize_legacy_records(&mut state);
    atrium_core::item_ids::ensure_item_ids(&mut state, &[7; 32]);
    state
}

#[test]
fn excluir_processo_nao_perde_nem_recusa_lancamento_de_id_igual_sem_caixa() {
    use atrium_core::{
        merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
        WriteMergePolicy,
    };
    let expense = |id: &str, text: &str| {
        json!({ "id": id, "description": text, "amount": 10, "status": "pendente",
            "date": "2026-12-01" })
    };
    let who = PrincipalContext::from_role("u-a", "a.teste", PrincipalRole::OfficeManager);
    for contact in [true, false] {
        let mut process = json!({ "id": "p-1", "client": "Cliente",
            "expenses": [expense(" E-1 ", "Do processo")] });
        // O primeiro sufixo também já existe, com outra caixa.
        let existing = json!([expense("e-1", "Primeira"), expense("e-1-2", "Segunda")]);
        let mut state =
            json!({ "schemaVersion": 12, "contacts": [{ "id": "c-1", "name": "Cliente" }] });
        if contact {
            process["contactId"] = json!("c-1");
            state["contacts"][0]["expenses"] = existing;
        } else {
            state["officeExpenses"] = existing;
        }
        state["processes"] = json!([process]);
        let state = opened(state);
        let mut sent = project_state_for_principal(&state, &who).unwrap().state;
        delete_process(&mut sent, "p-1").expect("excluir");
        let saved = merge_projected_write(&state, &sent, &who, &WriteMergePolicy::default());
        let saved = saved.expect("a gravação precisa ser aceita").state;
        let list = if contact {
            &saved["contacts"][0]["expenses"]
        } else {
            &saved["officeExpenses"]
        };
        assert_eq!(list.as_array().unwrap().len(), 3, "{list}");
        for text in ["Primeira", "Segunda", "Do processo"] {
            assert!(list.to_string().contains(text), "{text} sumiu: {list}");
        }
    }
}

#[test]
fn id_com_espacos_edita_e_exclui_pela_tela() {
    let mut app = api_app();
    let state = opened(json!({
        "schemaVersion": 12,
        "contacts": [{ "id": " c-1 ", "name": "Contato" }, { "id": "c-1", "name": "Repetido" }],
        "processes": [{ "id": " p-1 ", "client": "Processo", "noNumberReason": "Sem número",
            "contactId": "c-1 ", "notes": "Texto antigo" }]
    }));
    let body = json!({ "stateStatus": "READY", "state": state, "revision": "r" }).to_string();
    app.api_loaded_state(atrium_ui::api::parse_state(&body).expect("estado"));
    let mut state = app.raw_state.clone().expect("estado");
    let process = app.data.processes[0].id.clone();
    let mut draft = ProcessDraft::from_state(&state, &process).expect("abre para edição");
    assert_eq!(draft.notes, "Texto antigo");
    assert_eq!(draft.contact_id, app.data.contacts[0].id);
    draft.client = "Editado".into();
    upsert_process(&mut state, &draft, &process, None, "2026-12-25T00:00:00Z").expect("salvar");
    assert_eq!(state["processes"][0]["client"], "Editado");
    assert_eq!(state["processes"].as_array().unwrap().len(), 1);
    for contact in &app.data.contacts {
        assert!(ContactDraft::from_state(&state, &contact.id).is_some());
    }
    delete_process(&mut state, &process).expect("excluir");
    assert_eq!(state["processes"], json!([]));
}

#[test]
fn conflito_em_acao_da_lista_continua_visivel_depois_da_releitura() {
    const MESSAGE: &str = "salvou antes de você.";
    let body = json!({ "stateStatus": "READY", "revision": "r2", "state": {
        "schemaVersion": 12,
        "tasks": [{ "id": "t-1", "title": "Tarefa", "status": "triagem" }],
        "intimations": [{ "id": "i-1", "summary": "Publicação" }]
    } })
    .to_string();
    let read = || atrium_ui::api::parse_state(&body).expect("estado");
    for action in 0..3 {
        let mut app = api_app();
        app.api_loaded_state(read());
        app.state_etag = Some("rev-1".into());
        let plan = match action {
            0 => app.prepare_task_status_save("t-1", atrium_ui::model::TaskStatus::Done),
            1 => app.prepare_publication_read_save("i-1", true),
            _ => {
                app.prepare_publication_treatment_save("i-1", atrium_ui::model::Treatment::Treated)
            }
        };
        plan.expect("gravação preparada");
        app.state_mutation_failed(&ApiError::Conflict("revisão".into()), false);
        assert!(render_app(&app).contains(MESSAGE));
        app.api_reread_state(read());
        app.navigate(Screen::Publicacoes);
        assert!(render_app(&app).contains(MESSAGE), "ação {action}");

        // Recarregar os dados tira o aviso.
        app.api_loaded_state(read());
        assert!(!render_app(&app).contains(MESSAGE));
    }
}

/// Processo `P-1`, contato `C-1` e publicação `I-1`; quem aponta usa minúsculas.
fn app_with_links() -> App {
    let mut app = api_app();
    let body = json!({ "stateStatus": "READY", "revision": "r", "state": {
        "schemaVersion": 12,
        "processes": [
            { "id": "P-0", "number": "5000002-61.2026.8.21.0016", "client": "Outro" },
            { "id": "P-1", "number": "5000001-79.2026.8.21.0016", "client": "Sigiloso", "secrecy": true }
        ],
        "contacts": [{ "id": "C-1", "name": "Contato" }],
        "tasks": [{ "id": "t-1", "title": "Tarefa", "processId": " p-1 " }],
        "intimations": [
            { "id": "I-0", "summary": "Outra", "processId": "p-0" },
            { "id": "I-1", "summary": "Publicação", "processId": "p-1" }
        ],
        "agenda": [{ "id": "a-1", "title": "Evento", "date": "2026-12-25", "processId": "p-1" }]
    } })
    .to_string();
    app.api_loaded_state(atrium_ui::api::parse_state(&body).expect("estado"));
    app
}

#[test]
fn segredo_do_processo_vale_para_vinculo_em_outra_caixa() {
    let data = app_with_links().data;
    assert!(data.tasks[0].secrecy, "tarefa");
    assert!(data.publications[1].secrecy, "publicação");
    assert!(data.agenda[0].secrecy, "agenda");
    assert!(!data.publications[0].secrecy, "processo sem segredo");
}

fn documents_html(app: &mut App) -> String {
    app.navigate(Screen::Processos);
    app.processes_tab = atrium_ui::state::ProcessesTab::Documents;
    render_app(app)
}

#[test]
fn documento_mostra_o_processo_com_o_id_em_outra_caixa() {
    let mut app = app_with_links();
    let body = json!({ "ok": true, "documents": [{ "id": "d-1", "name": "arquivo.txt",
        "mimeType": "text/plain", "sizeBytes": 1, "processId": "p-0" }] });
    app.documents_loaded(atrium_ui::api::parse_documents(&body.to_string()).expect("lista"));
    let html = documents_html(&mut app);
    let row = html.split("arquivo.txt").nth(1).expect("linha");
    assert!(row.contains("5000002-61.2026.8.21.0016"), "{row}");
}

#[test]
fn envio_de_documento_mantem_o_processo_escolhido_em_outra_caixa() {
    let mut app = app_with_links();
    app.document_upload_process_id = "p-0".into();
    let html = documents_html(&mut app);
    assert!(html.contains("<option value=\"P-0\" selected>"));
}

#[test]
fn busca_abre_processo_e_publicacao_com_o_id_em_outra_caixa() {
    let mut app = app_with_links();
    app.open_global_search_item("process", "p-1");
    assert_eq!(app.selected_process.as_deref(), Some("P-1"));
    app.open_global_search_item("publication", "i-1");
    assert_eq!(app.selected_publication.as_deref(), Some("I-1"));
}

#[test]
fn escolher_contato_em_outra_caixa_preenche_o_cliente() {
    let mut app = app_with_links();
    app.open_process_create();
    app.edit_cadastro_field("process-contact", "c-1");
    assert_eq!(app.process_draft.client, "Contato");
}
