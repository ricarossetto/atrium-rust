//! Cadastros de contato, processo e financeiro na interface.

use atrium_ui::api::AuthUser;
use atrium_ui::cadastros::FinanceFilter;
use atrium_ui::cadastros::{validate_contact, ContactDraft};
use atrium_ui::render::render_app;
use atrium_ui::state::{parse_deep_link, App, DataSource, Screen};

fn signed_in(role: &str, permissions: &[&str]) -> App {
    let mut app = App {
        auth_checked: true,
        auth_configured: Some(true),
        source: DataSource::Api,
        load: atrium_ui::state::LoadState::ApiReady,
        ..App::default()
    };
    app.auth_signed_in(
        AuthUser {
            id: "u-assoc".to_string(),
            username: "assoc.teste".to_string(),
            display_name: "Associado Teste".to_string(),
            email: "assoc@example.test".to_string(),
            role: role.to_string(),
            office_role_id: role.to_string(),
            permissions: permissions.iter().map(|item| (*item).to_string()).collect(),
            ..AuthUser::default()
        },
        Some("csrf-sintetico".to_string()),
    );
    app.source = DataSource::Api;
    app
}

#[test]
fn telas_de_cadastro_mostram_acoes_de_criar() {
    let mut app = App::default();
    app.navigate(Screen::Contatos);
    let html = render_app(&app);
    assert!(html.contains("Novo contato"));
    assert!(html.contains("data-action=\"select-contact\""));

    app.navigate(Screen::Processos);
    let html = render_app(&app);
    assert!(html.contains("Cadastrar processo"));
    assert!(html.contains("Editar processo"));

    app.navigate(Screen::Financeiro);
    let html = render_app(&app);
    assert!(html.contains("Novo lançamento"));
    assert!(html.contains("Filtrar lançamentos"));
}

#[test]
fn associado_sem_permissao_nao_ve_financeiro() {
    let mut app = signed_in("associate", &["processes.create"]);
    app.navigate(Screen::Financeiro);
    let html = render_app(&app);
    assert!(html.contains("Você não tem acesso ao financeiro."));
    assert!(!html.contains("Novo lançamento"));
    assert!(!html.contains("R$"));
}

#[test]
fn contato_exige_nome_no_formulario() {
    let draft = ContactDraft::default();
    assert_eq!(
        validate_contact(&draft, None).unwrap_err().message,
        "Informe o nome."
    );
}

#[test]
fn cria_e_edita_contato_na_demonstracao() {
    let mut app = App::default();
    app.open_contact_create();
    app.contact_draft.name = "Cliente Teste".to_string();
    app.contact_draft.email = "teste@example.test".to_string();
    app.save_contact_draft("c-teste".to_string(), "2026-12-24T12:00:00Z")
        .expect("contato válido");
    assert!(app
        .data
        .contacts
        .iter()
        .any(|item| item.name == "Cliente Teste"));

    app.open_contact_edit("c-teste");
    app.contact_draft.name = "Cliente Teste Editado".to_string();
    app.save_contact_draft("c-teste".to_string(), "2026-12-24T12:05:00Z")
        .expect("edição válida");
    assert!(app
        .data
        .contacts
        .iter()
        .any(|item| item.name == "Cliente Teste Editado"));
}

#[test]
fn cria_processo_e_lancamento_em_centavos() {
    let mut app = App::default();
    app.open_contact_create();
    app.contact_draft.name = "Cliente Teste".to_string();
    app.save_contact_draft("c-teste".to_string(), "2026-12-24T12:00:00Z")
        .unwrap();

    app.open_process_create();
    app.process_draft.client = "Cliente Teste".to_string();
    app.process_draft.no_number_reason = "Ainda nao distribuido".to_string();
    app.save_process_draft("p-teste".to_string(), "2026-12-24T12:01:00Z")
        .expect("processo válido");
    assert!(app.data.processes.iter().any(|item| item.id == "p-teste"));

    app.open_finance_create();
    app.finance_draft.amount_text = "50,00".to_string();
    app.finance_draft.description = "Custas sinteticas".to_string();
    app.finance_draft.date = "2026-12-24".to_string();
    app.save_finance_draft("fin-teste".to_string(), "2026-12-24T12:02:00Z")
        .expect("lançamento válido");
    assert_eq!(app.finance_entries[0].amount_cents, Some(5_000));
    app.navigate(Screen::Financeiro);
    let html = render_app(&app);
    assert!(html.contains("R$ 50,00"));
}

#[test]
fn filtro_financeiro_vai_e_volta_na_url() {
    let link = parse_deep_link("?screen=financeiro&filter=despesa").expect("filtro válido");
    assert_eq!(link.finance_filter, Some(FinanceFilter::Despesa));
    let mut app = App::default();
    app.apply_deep_link(link);
    assert_eq!(app.screen, Screen::Financeiro);
    assert_eq!(app.finance_filter, FinanceFilter::Despesa);
    assert_eq!(app.deep_link_query(), "?screen=financeiro&filter=despesa");
}
