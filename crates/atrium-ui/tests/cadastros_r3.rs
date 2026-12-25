//! Terceira rodada dos cadastros: edição concorrente, vínculos, estado antigo
//! e mensagens. Dados sintéticos.

use atrium_ui::api::{parse_state, ApiError, AuthUser};
use atrium_ui::render::render_app;
use atrium_ui::state::{App, DataSource, LoadState, Screen};
use serde_json::{json, Value};

const NOW: &str = "2026-12-25T12:00:00Z";
const NUMBER: &str = "5000001-79.2026.8.21.0016";
const DIGITS: &str = "50000017920268210016";

fn load(app: &mut App, state: &Value, revision: u32) {
    let body = json!({ "state": state, "revision": revision.to_string() }).to_string();
    app.api_loaded_state(parse_state(&body).expect("estado"));
}

fn app_with(state: Value) -> App {
    let mut app = App {
        auth_checked: true,
        auth_configured: Some(true),
        ..App::default()
    };
    app.auth_signed_in(
        AuthUser {
            id: "u-admin".into(),
            username: "admin.teste".into(),
            role: "admin".into(),
            permissions: vec!["finance.read".into(), "finance.write".into()],
            ..AuthUser::default()
        },
        Some("csrf-sintetico".into()),
    );
    load(&mut app, &state, 1);
    app
}

fn base(extra: Value) -> Value {
    let mut state = json!({
        "schemaVersion": 12, "processes": [], "contacts": [], "tasks": [],
        "documents": [], "agenda": [], "officeExpenses": []
    });
    for (key, value) in extra.as_object().unwrap() {
        state[key] = value.clone();
    }
    state
}

fn screen(app: &mut App, screen: Screen) -> String {
    app.navigate(screen);
    render_app(app)
}

// ----- B1 -----

#[test]
fn b1_area_e_tipo_de_acao_aparecem_juntos() {
    let mut app = app_with(base(json!({ "processes": [
        { "id": "p-1", "client": "Cliente Duplo", "area": "Cível", "actionType": "Ação Especial" },
        { "id": "p-2", "client": "Cliente Alias", "number": "1", "processNumber": "1",
          "clientName": "Cliente Alias", "area": "Cível", "legalArea": "Cível" }
    ] })));
    let html = screen(&mut app, Screen::Processos);
    for text in ["Cliente Duplo", "Cliente Alias", "Cível", "Ação Especial"] {
        assert!(html.contains(text), "{text}");
    }
}

#[test]
fn b1_registro_ilegivel_gera_aviso_em_cada_tela() {
    let mut app = app_with(base(json!({
        "processes": ["solto", { "id": "p-1", "client": "Cliente Teste",
            "expenses": [{ "legacyValue": "sem identificador" }] }],
        "contacts": [42, null],
        "tasks": ["solta"]
    })));
    assert!(screen(&mut app, Screen::Processos).contains("1 registro não pôde ser lido"));
    assert!(screen(&mut app, Screen::Contatos).contains("2 registros não puderam ser lidos"));
    assert!(screen(&mut app, Screen::Tarefas).contains("1 registro não pôde ser lido"));
    assert!(screen(&mut app, Screen::Financeiro).contains("1 registro não pôde ser lido"));
    assert!(!screen(&mut app, Screen::Agenda).contains("ser lido"));
}

// ----- B2 -----

fn three_records() -> Value {
    base(json!({
        "contacts": [{ "id": "c-1", "name": "Contato", "contactRole": "cliente",
            "email": "original@example.test", "phone": "51911110000", "scope": "office" }],
        "processes": [{ "id": "p-1", "client": "Contato", "noNumberReason": "Sem protocolo",
            "court": "Vara A", "area": "Cível", "scope": "office" }],
        "officeExpenses": [{ "id": "e-1", "description": "Custas", "amount": "10",
            "status": "pendente", "date": "2026-12-20", "notes": "antes", "scope": "office" }]
    }))
}

fn conflict(app: &mut App, other: &Value) {
    app.state_mutation_failed(&ApiError::Conflict("revisão".into()), false);
    load(app, other, 2);
}

#[test]
fn b2_reenvio_apos_409_preserva_o_que_a_outra_pessoa_mudou() {
    let mut other = three_records();
    other["contacts"][0]["email"] = json!("outra@example.test");
    other["processes"][0]["area"] = json!("Família");
    other["officeExpenses"][0]["notes"] = json!("depois");

    let mut app = app_with(three_records());
    app.open_contact_edit("c-1");
    app.contact_draft.phone = "51922220000".into();
    app.save_contact_draft("x".into(), NOW).expect("envio");
    conflict(&mut app, &other);
    let plan = app.save_contact_draft("x".into(), NOW).unwrap().unwrap();
    let saved = &plan.next_raw_state["contacts"][0];
    assert_eq!(saved["email"], "outra@example.test");
    assert_eq!(saved["phone"], "51922220000");

    let mut app = app_with(three_records());
    app.open_process_edit("p-1");
    app.process_draft.court = "Vara B".into();
    app.save_process_draft("x".into(), NOW).expect("envio");
    conflict(&mut app, &other);
    let plan = app.save_process_draft("x".into(), NOW).unwrap().unwrap();
    let saved = &plan.next_raw_state["processes"][0];
    assert_eq!(saved["area"], "Família");
    assert_eq!(saved["court"], "Vara B");

    let mut app = app_with(three_records());
    app.open_finance_edit("e-1");
    app.finance_draft.amount_text = "20,00".into();
    app.save_finance_draft("x".into(), NOW).expect("envio");
    conflict(&mut app, &other);
    let plan = app.save_finance_draft("x".into(), NOW).unwrap().unwrap();
    let saved = &plan.next_raw_state["officeExpenses"][0];
    assert_eq!(saved["notes"], "depois");
    assert_eq!(saved["amount"], "20");
}

/// Muda o mesmo campo dos dois lados e devolve a tela parada na escolha.
fn both_changed(field: &'static str, mine: &str, other: &Value) -> App {
    let mut app = app_with(three_records());
    match field.split('-').next() {
        Some("contact") => app.open_contact_edit("c-1"),
        Some("process") => app.open_process_edit("p-1"),
        _ => app.open_finance_edit("e-1"),
    }
    app.edit_cadastro_field(field, mine);
    save(&mut app).expect("envio");
    conflict(&mut app, other);
    app
}

fn save(app: &mut App) -> Result<Value, String> {
    let plan = if app.contact_form_open {
        app.save_contact_draft("x".into(), NOW)
    } else if app.process_form_open {
        app.save_process_draft("x".into(), NOW)
    } else {
        app.save_finance_draft("x".into(), NOW)
    };
    plan.map(|plan| plan.expect("plano").next_raw_state)
}

#[test]
fn b2_mesmo_campo_mostra_os_dois_valores_e_exige_escolha() {
    let mut other = three_records();
    other["contacts"][0]["phone"] = json!("51933330000");
    other["processes"][0]["court"] = json!("Vara C");
    other["officeExpenses"][0]["amount"] = json!("30");
    for (field, mine, theirs, path, mine_saved, theirs_saved) in [
        (
            "contact-phone",
            "51922220000",
            "51933330000",
            "/contacts/0/phone",
            "51922220000",
            "51933330000",
        ),
        (
            "process-court",
            "Vara B",
            "Vara C",
            "/processes/0/court",
            "Vara B",
            "Vara C",
        ),
        (
            "finance-amount",
            "20,00",
            "30,00",
            "/officeExpenses/0/amount",
            "20",
            "30",
        ),
    ] {
        for keep_mine in [true, false] {
            let mut app = both_changed(field, mine, &other);
            let screens = [Screen::Contatos, Screen::Processos, Screen::Financeiro];
            app.screen = screens[["contact", "process", "finance"]
                .iter()
                .position(|kind| field.starts_with(kind))
                .unwrap()];
            let html = render_app(&app);
            for value in [mine, theirs] {
                assert!(
                    html.contains(&format!("<strong>{value}</strong>")),
                    "{field}: {value}"
                );
            }
            assert!(!html.contains(&format!("data-conflict=\"{field}\" checked")));
            assert!(save(&mut app).unwrap_err().contains("Escolha qual valor"));
            app.choose_cadastro_value(field, keep_mine);
            let saved = save(&mut app).expect("gravação depois da escolha");
            let expected = if keep_mine { mine_saved } else { theirs_saved };
            assert_eq!(saved.pointer(path).unwrap(), expected, "{field}");
        }
    }
}

#[test]
fn b2_registro_excluido_por_outra_pessoa_nao_e_recriado() {
    let mut other = three_records();
    other["contacts"] = json!([]);
    let mut app = both_changed("contact-phone", "51922220000", &other);
    assert!(save(&mut app).unwrap_err().contains("foi excluído"));
    assert_eq!(app.contact_draft.phone, "51922220000");
}

#[test]
fn b2_sem_conflito_nao_aparece_depois_de_trocar_de_registro() {
    let mut other = three_records();
    other["contacts"][0]["phone"] = json!("51933330000");
    let mut app = both_changed("contact-phone", "51922220000", &other);
    assert_eq!(app.cadastro_conflicts.len(), 1);
    app.open_contact_create();
    assert!(app.cadastro_conflicts.is_empty() && app.contact_draft.phone.is_empty());
    app.auth_signed_out(None);
    assert!(app.contact_original.is_none());
}

// ----- B3 -----

fn process_with(finance: Value, contact_id: Option<&str>) -> Value {
    let mut process = json!({ "id": "p-1", "client": "Cliente Teste", "scope": "office" });
    for (key, value) in finance.as_object().unwrap() {
        process[key] = value.clone();
    }
    if let Some(id) = contact_id {
        process["contactId"] = json!(id);
    }
    base(json!({
        "processes": [process],
        "contacts": [{ "id": "c-1", "name": "Cliente Teste", "scope": "office" }]
    }))
}

fn delete(app: &mut App, kind: &str, id: &str) -> Result<Value, String> {
    app.ask_delete_cadastro(kind, id);
    app.confirm_delete_cadastro(NOW)
        .map(|plan| plan.expect("plano").next_raw_state)
}

#[test]
fn b3_parcela_e_recebimento_vao_para_o_contato_sem_mudar_tipo_nem_situacao() {
    let finance = json!({
        "expenses": [{ "id": "e-1", "description": "Custas", "amount": "1", "status": "pago" }],
        "feeInstallments": [{ "id": "f-1", "description": "Parcela", "amount": "2",
            "status": "pendente", "dueDate": "2027-01-10" }],
        "receipts": [{ "id": "r-1", "description": "Honorários", "amount": "3", "status": "recebido",
            "processId": "p-1" }]
    });
    let mut app = app_with(process_with(finance.clone(), Some("c-1")));
    let next = delete(&mut app, "process", "p-1").expect("exclusão");
    assert_eq!(next["processes"], json!([]));
    assert_eq!(next["officeExpenses"], json!([]));
    let contact = &next["contacts"][0];
    assert_eq!(contact["expenses"][0]["status"], "pago");
    assert_eq!(contact["feeInstallments"][0], finance["feeInstallments"][0]);
    assert_eq!(contact["receipts"][0]["status"], "recebido");
    assert!(contact["receipts"][0].get("processId").is_none());
}

#[test]
fn b3_sem_contato_recusa_em_vez_de_converter() {
    let receipts = json!({ "receipts": [
        { "id": "r-1", "description": "Honorários", "amount": "3", "status": "recebido" }] });
    let mut app = app_with(process_with(receipts, None));
    let before = app.raw_state.clone();
    let message = delete(&mut app, "process", "p-1").expect_err("recusa");
    assert!(message.contains("contato"), "{message}");
    assert_eq!(app.raw_state, before);
}

#[test]
fn b3_lancamento_de_processo_particular_nao_vira_publico() {
    let mut state = process_with(
        json!({ "expenses": [{ "id": "e-1", "description": "Custas", "amount": "1", "status": "pago" }] }),
        Some("c-1"),
    );
    state["processes"][0]["scope"] = json!("private");
    state["processes"][0]["privateOwnerUserId"] = json!("u-admin");
    let mut app = app_with(state);
    let next = delete(&mut app, "process", "p-1").expect("exclusão");
    let moved = &next["contacts"][0]["expenses"][0];
    assert_eq!(moved["scope"], "private");
    assert_eq!(moved["privateOwnerUserId"], "u-admin");
}

// ----- B4 -----

#[test]
fn b4_aviso_e_exclusao_usam_todas_as_formas_de_vinculo() {
    let mut app = app_with(base(json!({
        "processes": [{ "id": "p-1", "number": NUMBER, "client": "Cliente Teste" }],
        "tasks": [
            { "id": "t-1", "linkId": "process:p-1" },
            { "id": "t-2", "entrada": { "processId": "p-1" } },
            { "id": "t-3", "process": DIGITS }
        ],
        "contacts": [{ "id": "c-1", "name": "Contato", "relatedProcessNumbers": [DIGITS] }],
        "documents": [{ "id": "d-1", "processNumber": DIGITS }]
    })));
    app.navigate(Screen::Processos);
    app.ask_delete_cadastro("process", "p-1");
    assert!(render_app(&app).contains("5 registros vinculados"));
    let next = delete(&mut app, "process", "p-1")
        .expect("exclusão")
        .to_string();
    assert!(!next.contains("p-1") && !next.contains(DIGITS), "{next}");
}

#[test]
fn b4_contato_ligado_por_outras_formas_e_arquivado() {
    for task in [
        json!({ "id": "t", "ownerType": "contact", "ownerId": "c-1" }),
        json!({ "id": "t", "linkId": "contact:c-1" }),
        json!({ "id": "t", "clientContactId": "c-1" }),
        json!({ "id": "t", "entrada": { "contactId": "c-1" } }),
    ] {
        let mut app = app_with(base(json!({
            "contacts": [{ "id": "c-1", "name": "Contato" }], "tasks": [task]
        })));
        app.select_contact("c-1");
        assert!(screen(&mut app, Screen::Contatos).contains("Arquivar contato"));
        let next = delete(&mut app, "contact", "c-1").expect("arquivamento");
        assert_eq!(next["contacts"][0]["archivedAt"], NOW);
    }
}

// ----- B6 -----

#[test]
fn b6_editar_nao_envia_escopo_que_nao_mudou() {
    let mut app = app_with(base(json!({ "processes": [
        { "id": "p-1", "client": "Cliente", "noNumberReason": "Sem protocolo", "scope": "particular" },
        { "id": "p-2", "client": "Cliente", "noNumberReason": "Sem protocolo" }
    ] })));
    for (index, expected) in [(0, Some("particular")), (1, None)] {
        app.state_save_busy = false;
        app.open_process_edit(["p-1", "p-2"][index]);
        app.process_draft.court = "Vara B".into();
        let plan = app.save_process_draft("x".into(), NOW).unwrap().unwrap();
        let saved = &plan.next_raw_state["processes"][index];
        assert_eq!(saved["court"], "Vara B");
        assert_eq!(saved.get("scope").and_then(Value::as_str), expected);
    }
}

// ----- B5 e B7 -----

#[test]
fn b7_numero_json_e_decimal_com_ponto_e_ilegivel_nao_vira_zero() {
    for (amount, legacy) in [
        (json!(12.345), Value::Null),
        (json!("12.345"), Value::Null),
        (Value::Null, json!(12.345)),
    ] {
        let mut app = app_with(base(
            json!({ "officeExpenses": [{ "id": "e-1", "description": "Custas",
            "amount": amount, "legacyAmount": legacy, "status": "pendente" }] }),
        ));
        let html = screen(&mut app, Screen::Financeiro);
        assert!(html.contains("12.345"), "o original precisa aparecer");
        assert!(!html.contains("12.345,00") && !html.contains("R$ 0,00"));
        app.open_finance_edit("e-1");
        assert_eq!(app.finance_draft.amount_text, "");
        app.finance_draft.description = "Custas novas".into();
        let plan = app.save_finance_draft("x".into(), NOW).unwrap().unwrap();
        let saved = &plan.next_raw_state["officeExpenses"][0];
        assert_eq!(saved["description"], "Custas novas");
        assert_eq!(saved["amount"], amount);
        assert_eq!(saved["legacyAmount"], legacy);
    }
}

#[test]
fn anotacoes_com_quebra_de_linha_ficam_inteiras() {
    let mut state = three_records();
    state["contacts"][0]["notes"] = json!("linha 1\nlinha 2");
    let mut app = app_with(state);
    app.navigate(Screen::Contatos);
    app.open_contact_edit("c-1");
    assert!(render_app(&app).contains(">\nlinha 1\nlinha 2</textarea>"));
}

// ----- B8 e B9 -----

#[test]
fn b8_erro_de_gravacao_nao_usa_faixa_no_fluxo() {
    for error in [
        ApiError::Conflict("revisão".into()),
        ApiError::Forbidden { detail: None },
        ApiError::Validation("Inválido.".into()),
    ] {
        let mut app = app_with(three_records());
        app.navigate(Screen::Contatos);
        app.open_contact_edit("c-1");
        app.save_contact_draft("x".into(), NOW).unwrap();
        app.state_mutation_failed(&error, false);
        let html = render_app(&app);
        assert_eq!(app.load, LoadState::ApiReady);
        assert!(!html.contains("possível carregar os dados"));
        for banner in html.split("<div class=\"banner").skip(1) {
            let class = banner.split('"').next().unwrap();
            assert!(class.contains("is-toast"), "faixa no fluxo: {class}");
        }
    }
}

#[test]
fn b8_erro_marca_o_campo_errado() {
    let mut app = app_with(three_records());
    app.navigate(Screen::Contatos);
    app.open_contact_edit("c-1");
    app.contact_draft.email = "email-invalido".into();
    app.save_contact_draft("x".into(), NOW).unwrap_err();
    let html = render_app(&app);
    let tag = |id: &str| {
        let at = html.find(&format!("id=\"{id}\"")).expect("campo");
        html[at..].split('>').next().unwrap().to_string()
    };
    assert!(tag("contact-email").contains("aria-invalid=\"true\""));
    assert!(!tag("contact-name").contains("aria-invalid"));
}

#[test]
fn b9_excluir_lancamento_avisa_o_que_sai() {
    let mut app = app_with(three_records());
    app.navigate(Screen::Financeiro);
    app.open_finance_edit("e-1");
    app.ask_delete_cadastro("finance", "e-1");
    let html = render_app(&app);
    let warning = html.split("delete-confirm").nth(1).expect("aviso");
    assert!(warning.contains("Custas") && warning.contains("R$ 10,00"));
}

// ----- Outros achados -----

#[test]
fn trocar_o_tipo_limpa_as_datas_do_tipo_antigo() {
    let mut state = process_with(
        json!({ "feeInstallments": [{ "id": "f-1", "description": "Parcela", "amount": "2",
            "status": "pago", "dueDate": "2026-12-24", "paidAt": "2026-12-24" }] }),
        None,
    );
    state["processes"][0]["noNumberReason"] = json!("Sem protocolo");
    let mut app = app_with(state);
    app.open_finance_edit("f-1");
    app.finance_draft.kind = atrium_ui::cadastros::FinanceKind::Despesa;
    let plan = app.save_finance_draft("x".into(), NOW).unwrap().unwrap();
    let saved = &plan.next_raw_state["processes"][0]["expenses"][0];
    assert_eq!(saved["date"], "2026-12-24");
    assert!(saved.get("dueDate").is_none() && saved.get("paidAt").is_none());
}

#[test]
fn valor_negativo_tem_mensagem_propria() {
    let mut app = app_with(three_records());
    app.open_finance_edit("e-1");
    app.finance_draft.amount_text = "-10,00".into();
    let message = app.save_finance_draft("x".into(), NOW).unwrap_err();
    assert_eq!(message, "O valor não pode ser negativo.");
}

#[test]
fn situacao_e_data_que_o_formulario_nao_conhece_ficam_como_estavam() {
    let mut app = app_with(process_with(
        json!({ "feeInstallments": [{ "id": "f-1", "description": "Parcela", "amount": "2",
            "status": "atrasado", "dueDate": "2026-12-24T10:00:00Z" }] }),
        None,
    ));
    app.navigate(Screen::Financeiro);
    app.open_finance_edit("f-1");
    assert!(render_app(&app).contains("<option value=\"atrasado\" selected>"));
    app.finance_draft.description = "Parcela nova".into();
    let plan = app.save_finance_draft("x".into(), NOW).unwrap().unwrap();
    let saved = &plan.next_raw_state["processes"][0]["feeInstallments"][0];
    assert_eq!(saved["status"], "atrasado");
    assert_eq!(saved["dueDate"], "2026-12-24T10:00:00Z");
}

#[test]
fn demonstracao_avisa_antes_de_arquivar_contato_ligado() {
    let mut app = App::default();
    assert_ne!(app.source, DataSource::Api);
    let id = app
        .data
        .contacts
        .iter()
        .find(|contact| contact.name == "Cliente Teste")
        .expect("contato da demonstração")
        .id
        .clone();
    app.navigate(Screen::Contatos);
    app.select_contact(&id);
    assert!(render_app(&app).contains("Arquivar contato"));
}

#[test]
fn recusa_da_exclusao_e_simples_e_mantem_o_cadastro() {
    for (kind, id, target) in [
        ("contact", "c-1", Screen::Contatos),
        ("process", "p-1", Screen::Processos),
    ] {
        let mut app = app_with(three_records());
        app.navigate(target);
        let before = app.raw_state.clone();
        app.selected_contact = Some("c-1".into());
        app.ask_delete_cadastro(kind, id);
        assert!(app.confirm_delete_cadastro(NOW).unwrap().is_some());
        let detail = Some("Você não tem permissão para realizar esta alteração.".into());
        app.state_mutation_failed(&ApiError::Forbidden { detail }, false);
        assert_eq!(app.raw_state, before, "o cadastro continua");
        let html = render_app(&app);
        assert!(html.contains("Você não tem permissão para excluir este cadastro."));
        assert!(!html.contains("(403)"));
        assert!(html.contains("cadastro-delete-cancel"));
    }
}
