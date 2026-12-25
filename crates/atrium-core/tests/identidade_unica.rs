//! O id é reconhecido pela mesma regra em toda lista. Dados sintéticos.

use atrium_core::item_ids::ensure_item_ids;
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
    ProjectionError, WriteMergePolicy,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;

const FINANCE_LISTS: [&str; 3] = ["financialEntries", "invoices", "officeExpenses"];

fn person(id: &str) -> PrincipalContext {
    PrincipalContext::from_role(id, format!("{id}.teste"), PrincipalRole::OfficeManager)
}

fn opened(mut state: Value) -> Value {
    ensure_item_ids(&mut state, &[7; 32]);
    state
}

fn view(state: &Value, who: &str) -> Value {
    let projected = project_state_for_principal(state, &person(who));
    projected.expect("projeção").state
}

/// Troca a lista na visão de `u-a` e grava.
fn send(state: &Value, list: &str, items: Value) -> Result<Value, ProjectionError> {
    let mut sent = view(state, "u-a");
    sent[list] = items;
    let policy = WriteMergePolicy {
        allow_private_creation: true,
        ..WriteMergePolicy::default()
    };
    merge_projected_write(state, &sent, &person("u-a"), &policy).map(|merged| merged.state)
}

fn entry(id: &str, text: &str) -> Value {
    json!({ "id": id, "description": text, "amount": 10, "status": "pendente", "date": "2026-12-01" })
}

fn private(id: &str, text: &str, owner: &str) -> Value {
    let mut item = entry(id, text);
    item["scope"] = json!("private");
    item["privateOwnerUserId"] = json!(owner);
    item
}

fn without_id(mut item: Value) -> Value {
    item.as_object_mut().expect("item").remove("id");
    item
}

#[test]
fn financeiro_do_topo_reconhece_o_item_pela_regra_das_outras_listas() {
    for list in FINANCE_LISTS {
        for hidden in [false, true] {
            let mut items = vec![entry("f-1", "Comum"), private("f-2", "Minha", "u-a")];
            if hidden {
                items.push(private("f-3", "Alheia", "u-b"));
            }
            let state = opened(json!({ "schemaVersion": 12, list: items }));
            let seen = view(&state, "u-a")[list].clone();
            let (common, mine) = (seen[0].clone(), seen[1].clone());
            // Só os ids: a gravação põe os ocultos na frente.
            let ids = |state: &Value| -> BTreeSet<String> {
                let items = state[list].as_array().expect("lista").iter();
                items.map(|item| item["id"].to_string()).collect()
            };

            // Despesa do escritório sem id nem passa da validação.
            let strict = list == "officeExpenses";

            // Idêntico sem id é o mesmo item.
            let sent = json!([without_id(common.clone()), without_id(mine.clone())]);
            match send(&state, list, sent) {
                Ok(saved) => assert_eq!(ids(&saved), ids(&state), "{list} {hidden}"),
                Err(error) => assert!(strict, "{list} {hidden}: {error:?}"),
            }

            // Só a caixa ou os espaços mudaram: o id gravado fica.
            let mut same = common.clone();
            same["id"] = json!(" F-1 ");
            let saved = send(&state, list, json!([same, mine])).expect("mesma id");
            assert_eq!(ids(&saved), ids(&state), "{list} {hidden}");

            // Id repetido, inclusive só na caixa.
            for id in ["f-1", "F-1"] {
                let copy = entry(id, "Cópia");
                let result = send(&state, list, json!([common, mine, copy]));
                assert_eq!(result.err(), Some(ProjectionError::OutdatedItems), "{list}");
            }

            // O particular de quem grava falta e chega item novo sem id.
            let mut edited = without_id(entry("", "Minha editada"));
            for external in [false, true] {
                if external {
                    edited["externalId"] = json!("ext-1");
                }
                let error = send(&state, list, json!([common, edited])).expect_err(list);
                assert!(
                    strict || error == ProjectionError::OutdatedItems,
                    "{error:?}"
                );
            }

            // Remover sem acrescentar continua valendo, e o alheio fica.
            let saved = send(&state, list, json!([common])).expect("remover");
            assert_eq!(ids(&saved).len(), 1 + usize::from(hidden), "{list}");
        }
    }
}

#[test]
fn item_com_referencia_externa_e_sem_id_nao_escapa_da_recusa() {
    let state = opened(json!({ "schemaVersion": 12, "tasks": [
        { "id": "t-1", "title": "Minha", "scope": "private", "privateOwnerUserId": "u-a" }
    ] }));
    let result = send(
        &state,
        "tasks",
        json!([{ "title": "Minha editada", "externalId": "ext-1" }]),
    );
    assert_eq!(result.err(), Some(ProjectionError::OutdatedItems));
}

#[test]
fn ids_e_vinculos_perdem_os_espacos_e_a_primeira_repeticao_mantem_o_id() {
    let state = opened(json!({
        "schemaVersion": 12,
        "contacts": [{ "id": " c-1 ", "name": "Contato" }],
        "processes": [
            { "id": "p-1", "client": "Primeiro", "contactId": "c-1 ", "notes": [{ "id": " n-1", "text": "Nota" }] },
            { "id": " P-1 ", "client": "Segundo" }
        ],
        "tasks": [{ "id": "t-1 ", "title": " Título ", "processId": " p-1", "linkedTaskIds": [" t-2 "] }]
    }));
    assert_eq!(state["contacts"][0]["id"], "c-1");
    let first = &state["processes"][0];
    assert_eq!(first["id"], "p-1");
    assert_eq!(first["contactId"], "c-1");
    assert_eq!(first["notes"][0]["id"], "n-1");
    let second = state["processes"][1]["id"].as_str().expect("id");
    assert!(second.starts_with("item-"), "{second}");
    let task = &state["tasks"][0];
    assert_eq!(
        (&task["id"], &task["processId"]),
        (&json!("t-1"), &json!("p-1"))
    );
    assert_eq!(task["linkedTaskIds"], json!(["t-2"]));
    assert_eq!(task["title"], " Título ", "o texto não muda");
}
