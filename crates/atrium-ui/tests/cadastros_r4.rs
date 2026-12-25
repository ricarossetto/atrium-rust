//! Quarta rodada: contatos homônimos.

use atrium_ui::cadastros::{
    contact_link_count, delete_contact, upsert_contact, ContactDraft, Draft,
};
use serde_json::json;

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
