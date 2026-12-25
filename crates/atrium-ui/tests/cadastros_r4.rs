//! Quarta rodada: contatos homônimos.

use atrium_ui::cadastros::{contact_link_count, delete_contact};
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
