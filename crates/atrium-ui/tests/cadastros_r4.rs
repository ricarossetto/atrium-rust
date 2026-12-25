//! Quarta rodada: contatos homônimos.

use atrium_ui::api::parse_state;
use atrium_ui::cadastros::{
    contact_link_count, delete_contact, upsert_contact, ContactDraft, Draft,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{App, Screen};
use serde_json::{json, Value};

#[test]
fn n2_homonimo_sem_vinculo_e_excluido_e_o_outro_processo_fica_intacto() {
    let mut state = json!({
        "contacts": [
            { "id": "c-1", "name": "Joana Teste" },
            { "id": "c-2", "name": "Joana Teste" }
        ],
        "processes": [
            { "id": "p-2", "contactId": "c-2", "client": "Joana Teste" },
            { "id": "p-antigo", "client": "Joana Teste" }
        ]
    });
    let processes = state["processes"].clone();
    assert_eq!(contact_link_count(&state, "c-1"), 0);
    assert_eq!(contact_link_count(&state, "c-2"), 1);
    delete_contact(&mut state, "c-1").expect("sem vínculo, pode excluir");
    assert_eq!(state["processes"], processes);
    assert_eq!(
        contact_link_count(&state, "c-2"),
        2,
        "sem homônimo, o processo antigo só com nome volta a contar"
    );
}

#[test]
fn contato_com_lista_de_anotacoes_guarda_a_do_formulario_sem_apagar_as_outras() {
    let other = json!({ "id": "n-1", "text": "Outra" });
    let mut state =
        json!({ "contacts": [{ "id": "c-1", "name": "Joana Teste", "notes": [other] }] });
    for text in ["Minha", "Minha, editada", ""] {
        let mut draft = ContactDraft::from_state(&state, "c-1").expect("contato");
        draft.set("contact-notes", text);
        upsert_contact(&mut state, &draft, "c-1", None, "2026-12-25T12:00:00Z").expect("edição");
        let notes = state["contacts"][0]["notes"].as_array().expect("lista");
        assert_eq!(notes[0], other);
        assert_eq!(notes.len(), if text.is_empty() { 1 } else { 2 });
        let reopened = ContactDraft::from_state(&state, "c-1").expect("contato");
        assert_eq!(reopened.get("contact-notes"), text);
    }
}

fn contact_detail(notes: Value) -> String {
    let body = json!({ "revision": "1", "state": { "schemaVersion": 12, "contacts": [
        { "id": "c-1", "name": "Joana Teste", "notes": notes, "relatedProcessNumbers": ["0001234"] }
    ] } });
    let mut app = App::default();
    app.api_loaded_state(parse_state(&body.to_string()).expect("estado"));
    app.selected_contact = Some("c-1".into());
    app.navigate(Screen::Contatos);
    render_app(&app)
}

#[test]
fn detalhe_do_contato_mostra_o_texto_das_anotacoes_em_lista() {
    let html = contact_detail(json!([
        { "id": "n-1", "text": "Primeira" }, { "text": "<b>Segunda</b>" }, "Terceira"
    ]));
    assert!(
        html.contains("<dt>Anotações</dt><dd>Primeira\n&lt;b&gt;Segunda&lt;/b&gt;\nTerceira</dd>"),
        "{html}"
    );
    assert!(!html.contains("n-1"));
    for empty in [json!([]), json!([{ "id": "n-1" }])] {
        assert!(!contact_detail(empty).contains("<dt>Anotações</dt>"));
    }
    let text = contact_detail(json!("Texto simples"));
    assert!(text.contains("<dt>Anotações</dt><dd>Texto simples</dd>"));
}
