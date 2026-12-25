//! Vínculos: a mesma leitura vale para contar, avisar e desfazer.

use atrium_core::links::{count_links, unlink_all, LinkTarget};
use serde_json::{json, Value};

const NUMBER: &str = "5000001-79.2026.8.21.0016";
const DIGITS: &str = "50000017920268210016";

fn state() -> Value {
    json!({
        "processes": [
            { "id": "p-1", "number": NUMBER, "client": "Cliente Teste" },
            { "id": "p-2", "client": "Outro", "linkedProcessIds": ["p-1", "p-9"] }
        ],
        "contacts": [
            { "id": "c-1", "name": "Cliente Teste" },
            { "id": "c-2", "relatedProcessNumbers": [DIGITS, "outro"] }
        ],
        "tasks": [
            { "id": "t-1", "processId": "p-1", "contactId": "c-1" },
            { "id": "t-2", "processId": DIGITS },
            { "id": "t-3", "ownerType": "Process", "ownerId": " p-1 " },
            { "id": "t-4", "linkId": "process:p-1" },
            { "id": "t-5", "process": DIGITS },
            { "id": "t-6", "entrada": { "processId": "p-1", "texto": "manter" } },
            { "id": "t-7", "linkId": "contact:c-1" },
            { "id": "t-8", "clientContactId": "c-1" },
            { "id": "t-9", "ownerType": "contact", "ownerId": "c-1" },
            { "id": "t-10", "processId": "p-2", "process": "alheio" }
        ],
        "documents": [{ "id": "d-1", "processNumber": NUMBER }],
        "calculations": [{ "id": "k-1", "processId": "p-1" }],
        "audit": [{ "id": "a-1", "processId": "p-1" }]
    })
}

#[test]
fn conta_e_desfaz_todas_as_formas_do_processo() {
    let mut state = state();
    let target = LinkTarget::process(&state, &state["processes"][0].clone());
    assert_eq!(count_links(&state, &target), 10);
    assert_eq!(unlink_all(&mut state, &target), 10);
    assert_eq!(count_links(&state, &target), 0);
    assert_eq!(state["tasks"][5]["entrada"], json!({ "texto": "manter" }));
    assert_eq!(
        state["contacts"][1]["relatedProcessNumbers"],
        json!(["outro"])
    );
    assert_eq!(state["processes"][1]["linkedProcessIds"], json!(["p-9"]));
    assert_eq!(state["processes"][0]["number"], NUMBER);
    assert_eq!(state["tasks"][9]["processId"], "p-2");
    assert_eq!(state["tasks"][0]["contactId"], "c-1");
    assert_eq!(
        state["audit"][0]["processId"], "p-1",
        "o histórico não muda"
    );
}

#[test]
fn numero_repetido_em_outro_processo_nao_e_desvinculado() {
    let mut state = state();
    state["processes"][1]["number"] = json!(DIGITS);
    let target = LinkTarget::process(&state, &state["processes"][0].clone());
    unlink_all(&mut state, &target);
    assert_eq!(state["tasks"][4]["process"], DIGITS);
    assert!(state["tasks"][0].get("processId").is_none());
}

#[test]
fn contato_ligado_por_qualquer_forma_e_contado() {
    let state = state();
    let target = LinkTarget::contact(&state["contacts"][0]);
    assert_eq!(count_links(&state, &target), 5);
}
