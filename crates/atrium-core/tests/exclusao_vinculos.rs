//! Exclusão de processo ou contato: o vínculo é desfeito também no que quem
//! exclui não vê, sem ampliar quem vê cada registro.

use atrium_core::{
    merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
    WriteMergePolicy,
};
use serde_json::{json, Value};

const NUMBER: &str = "5000001-79.2026.8.21.0016";
const DIGITS: &str = "50000017920268210016";
const LINKED: [&str; 8] = [
    "tasks",
    "agenda",
    "events",
    "documents",
    "calculations",
    "intimations",
    "leads",
    "officeExpenses",
];

fn person(id: &str) -> PrincipalContext {
    PrincipalContext::from_role(id, format!("{id}.teste"), PrincipalRole::OfficeManager)
        .with_workspace("ws-alpha")
}

fn policy() -> WriteMergePolicy {
    WriteMergePolicy {
        allow_private_creation: true,
        ..WriteMergePolicy::default()
    }
}

fn view(state: &Value, who: &PrincipalContext) -> Value {
    project_state_for_principal(state, who)
        .expect("projeção")
        .state
}

fn save(state: &Value, incoming: &Value, who: &PrincipalContext) -> Value {
    merge_projected_write(state, incoming, who, &policy())
        .expect("gravação")
        .state
}

fn find<'a>(state: &'a Value, collection: &str, id: &str) -> Option<&'a Value> {
    state[collection]
        .as_array()?
        .iter()
        .find(|item| item["id"] == id)
}

fn remove(state: &mut Value, collection: &str, id: &str) {
    state[collection]
        .as_array_mut()
        .expect("coleção")
        .retain(|item| item["id"] != id);
}

/// Registro válido em qualquer coleção vinculada.
fn record(name: &str, link: Value, scope: Value) -> Value {
    let mut out = json!({
        "id": format!("r-{name}"), "title": "Registro sintetico", "name": "Registro sintetico",
        "description": "Registro sintetico", "amount": 10, "status": "pendente",
        "date": "2026-12-24", "tipo": "civel", "titulo": "Registro sintetico",
        "entrada": { "valor": 1 }, "resultado": { "resumo": { "total": "1" } }
    });
    if name == "leads" {
        out.as_object_mut().unwrap().remove("status");
    }
    for extra in [link, scope] {
        for (key, value) in extra.as_object().unwrap() {
            if key == "entrada" {
                out["entrada"]["processId"] = value["processId"].clone();
            } else {
                out[key] = value.clone();
            }
        }
    }
    out
}

fn base(link: &Value, record_scope: &Value, parent_scope: &Value) -> Value {
    let mut process = json!({ "id": "p-pai", "number": NUMBER, "client": "Cliente Teste" });
    let mut contact = json!({ "id": "c-pai", "name": "Cliente Teste" });
    for (key, value) in parent_scope.as_object().unwrap() {
        process[key] = value.clone();
        contact[key] = value.clone();
    }
    let mut state =
        json!({ "schemaVersion": 12, "processes": [process], "contacts": [contact], "audit": [] });
    for name in LINKED {
        state[name] = json!([record(name, link.clone(), record_scope.clone())]);
    }
    state
}

fn forms() -> Vec<(&'static str, Value)> {
    vec![
        ("processes", json!({ "processId": "p-pai" })),
        ("processes", json!({ "processId": DIGITS })),
        (
            "processes",
            json!({ "ownerType": "process", "ownerId": "p-pai" }),
        ),
        ("processes", json!({ "linkId": "process:p-pai" })),
        ("processes", json!({ "entrada": { "processId": "p-pai" } })),
        ("contacts", json!({ "contactId": "c-pai" })),
        ("contacts", json!({ "clientContactId": "c-pai" })),
        (
            "contacts",
            json!({ "ownerType": "contact", "ownerId": "c-pai" }),
        ),
        ("contacts", json!({ "linkId": "contact:c-pai" })),
    ]
}

fn parent_id(kind: &str) -> &'static str {
    if kind == "processes" {
        "p-pai"
    } else {
        "c-pai"
    }
}

#[test]
fn dono_continua_vendo_e_editando_depois_que_outra_pessoa_exclui_o_pai() {
    let (a, b) = (person("u-a"), person("u-b"));
    let private = json!({ "scope": "private", "privateOwnerUserId": "u-b" });
    for (kind, link) in forms() {
        let state = base(&link, &private, &json!({}));
        let mut incoming = view(&state, &a);
        remove(&mut incoming, kind, parent_id(kind));
        let after = save(&state, &incoming, &a);
        let mut mine = view(&after, &b);
        for name in LINKED {
            let id = format!("r-{name}");
            assert!(find(&view(&after, &a), name, &id).is_none(), "{name} vazou");
            assert!(find(&mine, name, &id).is_some(), "{name} sumiu: {link}");
            mine[name][0]["title"] = json!("Editado pelo dono");
        }
        let edited = save(&after, &mine, &b);
        assert_eq!(edited["tasks"][0]["title"], "Editado pelo dono");
    }
}

#[test]
fn processo_e_contato_particulares_ligados_ao_pai_continuam_editaveis() {
    let (a, b) = (person("u-a"), person("u-b"));
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-pai", "client": "Cliente Teste" },
            { "id": "p-b", "client": "Cliente Teste", "contactId": "c-pai",
              "scope": "private", "privateOwnerUserId": "u-b",
              "tasks": [{ "id": "n-1", "title": "Interna", "processId": "p-pai" }] },
            { "id": "p-b-nome", "client": "Cliente Teste",
              "scope": "private", "privateOwnerUserId": "u-b" }
        ],
        "contacts": [
            { "id": "c-pai", "name": "Cliente Teste" },
            { "id": "c-b", "name": "Contato Particular", "processId": "p-pai",
              "linkedProcessIds": ["p-pai", "p-b"],
              "scope": "private", "privateOwnerUserId": "u-b" }
        ]
    });
    let mut incoming = view(&state, &a);
    incoming["processes"] = json!([]);
    incoming["contacts"] = json!([]);
    let after = save(&state, &incoming, &a);
    let mut mine = view(&after, &b);
    let process = find(&mine, "processes", "p-b").expect("processo do dono");
    assert_eq!(process["client"], "Cliente Teste", "o nome não se perde");
    assert_eq!(process["tasks"][0]["id"], "n-1", "o item interno não some");
    assert_eq!(
        find(&mine, "processes", "p-b-nome").unwrap()["client"],
        "Cliente Teste"
    );
    let contact = find(&mine, "contacts", "c-b").expect("contato do dono");
    assert_eq!(contact["linkedProcessIds"], json!(["p-b"]));
    for name in ["processes", "contacts"] {
        for item in mine[name].as_array_mut().unwrap() {
            item["title"] = json!("Editado");
        }
    }
    save(&after, &mine, &b);
}

#[test]
fn excluir_pai_particular_nao_mostra_o_registro_comum_ao_escritorio() {
    let (a, b) = (person("u-a"), person("u-b"));
    let private = json!({ "scope": "private", "privateOwnerUserId": "u-a" });
    for ui_unlinks in [false, true] {
        for (kind, link) in forms() {
            let state = base(&link, &json!({ "scope": "office" }), &private);
            let mut incoming = view(&state, &a);
            remove(&mut incoming, kind, parent_id(kind));
            for name in LINKED {
                let id = format!("r-{name}");
                assert!(find(&view(&state, &b), name, &id).is_none(), "{name}");
                assert!(find(&incoming, name, &id).is_some(), "{name}");
                if ui_unlinks {
                    incoming[name] = json!([record(name, json!({}), json!({ "scope": "office" }))]);
                }
            }
            let after = save(&state, &incoming, &a);
            for name in LINKED {
                let id = format!("r-{name}");
                assert!(
                    find(&view(&after, &b), name, &id).is_none(),
                    "{name} apareceu para outra pessoa: {link}"
                );
                assert!(
                    find(&view(&after, &a), name, &id).is_some(),
                    "{name} sumiu para quem via: {link}"
                );
            }
        }
    }
}

#[test]
fn efeito_em_cadeia_e_item_interno_nao_aparecem_para_o_escritorio() {
    let (a, b) = (person("u-a"), person("u-b"));
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-pai", "number": NUMBER, "client": "Cliente",
              "scope": "private", "privateOwnerUserId": "u-a" },
            { "id": "p-comum", "client": "Outro",
              "tasks": [{ "id": "n-1", "title": "Interna", "processId": "p-pai" }] }
        ],
        "contacts": [{ "id": "c-1", "name": "Contato", "linkedProcessIds": ["p-pai"] }],
        "tasks": [
            { "id": "t-contato", "title": "Pelo contato", "contactId": "c-1" },
            { "id": "t-numero", "title": "Pelo número", "process": NUMBER },
            { "id": "t-livre", "title": "Livre" }
        ]
    });
    let before = view(&state, &b).to_string();
    for hidden in ["n-1", "c-1", "t-contato", "t-numero"] {
        assert!(!before.contains(hidden), "{hidden}");
    }
    let mut incoming = view(&state, &a);
    remove(&mut incoming, "processes", "p-pai");
    let after = save(&state, &incoming, &a);
    let others = view(&after, &b).to_string();
    let mine = view(&after, &a).to_string();
    for hidden in ["n-1", "c-1", "t-contato", "t-numero"] {
        assert!(!others.contains(hidden), "{hidden} apareceu");
        assert!(mine.contains(hidden), "{hidden} sumiu para quem via");
    }
    assert!(others.contains("t-livre"));
    assert_eq!(
        find(&after, "tasks", "t-livre"),
        find(&state, "tasks", "t-livre")
    );
}

#[test]
fn quem_exclui_recebe_o_mesmo_com_e_sem_registro_oculto() {
    let a = person("u-a");
    let private = json!({ "scope": "private", "privateOwnerUserId": "u-b" });
    for (kind, link) in forms() {
        let with = base(&link, &private, &json!({}));
        let mut without = with.clone();
        for name in LINKED {
            without[name] = json!([]);
        }
        let results = [&with, &without].map(|state| {
            let mut incoming = view(state, &a);
            remove(&mut incoming, kind, parent_id(kind));
            let result = merge_projected_write(state, &incoming, &a, &policy()).expect("exclusão");
            (view(&result.state, &a), result.modified_collections)
        });
        assert_eq!(results[0], results[1], "{link}");
    }
}

#[test]
fn gravacao_sem_exclusao_nao_toca_no_oculto() {
    let a = person("u-a");
    let private = json!({ "scope": "private", "privateOwnerUserId": "u-b" });
    // Vínculo já quebrado antes: só a exclusão desfaz vínculos.
    let state = base(&json!({ "processId": "p-antigo" }), &private, &json!({}));
    let state = save(&state, &view(&state, &a), &a);
    let mut incoming = view(&state, &a);
    incoming["processes"][0]["client"] = json!("Outro nome");
    let after = save(&state, &incoming, &a);
    for name in LINKED {
        assert_eq!(after[name], state[name], "{name}");
    }
}

#[test]
fn numero_repetido_em_outro_processo_mantem_o_vinculo_oculto() {
    let (a, b) = (person("u-a"), person("u-b"));
    let private = json!({ "scope": "private", "privateOwnerUserId": "u-b" });
    let mut state = base(&json!({ "processId": DIGITS }), &private, &json!({}));
    let twin = json!({ "id": "p-outro", "number": DIGITS, "client": "Outro" });
    state["processes"].as_array_mut().unwrap().push(twin);
    let mut incoming = view(&state, &a);
    remove(&mut incoming, "processes", "p-pai");
    let after = save(&state, &incoming, &a);
    let task = find(&view(&after, &b), "tasks", "r-tasks")
        .cloned()
        .unwrap();
    assert_eq!(task["processId"], DIGITS);
}

#[test]
fn financeiro_oculto_dentro_do_pai_continua_recusando_a_exclusao() {
    let a = person("u-a");
    let state = json!({
        "schemaVersion": 12,
        "processes": [{ "id": "p-pai", "client": "Cliente", "expenses": [{
            "id": "e-1", "description": "Oculta", "amount": 1, "status": "pendente",
            "scope": "private", "privateOwnerUserId": "u-b"
        }] }]
    });
    let mut incoming = view(&state, &a);
    incoming["processes"] = json!([]);
    let error = merge_projected_write(&state, &incoming, &a, &policy()).unwrap_err();
    assert!(!format!("{error:?}").contains("e-1"));
}
