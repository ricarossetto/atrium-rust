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

const INNER: [&str; 8] = [
    "movements",
    "notes",
    "deadlines",
    "events",
    "documents",
    "tasks",
    "publications",
    "intimations",
];

fn private_of(owner: &str, mut item: Value) -> Value {
    item["scope"] = json!("private");
    item["privateOwnerUserId"] = json!(owner);
    item
}

/// Exclui os registros indicados e devolve o resultado da gravação.
fn delete(
    state: &Value,
    who: &PrincipalContext,
    ids: &[&str],
) -> Result<Value, atrium_core::ProjectionError> {
    let mut incoming = view(state, who);
    for name in ["processes", "contacts", "leads"] {
        if let Some(items) = incoming.get_mut(name).and_then(Value::as_array_mut) {
            items.retain(|item| !ids.iter().any(|id| item["id"] == *id));
        }
    }
    merge_projected_write(state, &incoming, who, &policy()).map(|result| result.state)
}

#[test]
fn id_repetido_em_outro_pai_nao_torna_particular_o_item_comum() {
    let (a, b) = (person("u-a"), person("u-b"));
    for list in INNER.iter().chain(&["expenses", "receipts"]) {
        for hidden_first in [false, true] {
            let item = |text: &str| json!({ "id": "dup", "text": text, "description": text, "amount": 1, "status": "pendente" });
            let mut parents = vec![
                json!({ "id": "p-comum", "client": "Um", *list: [item("Comum")] }),
                json!({ "id": "p-oculto", "client": "Dois", *list: [private_of("u-b", item("De B"))] }),
            ];
            if hidden_first {
                parents.reverse();
            }
            parents.push(json!({ "id": "p-sai", "client": "Sai" }));
            let state = json!({ "schemaVersion": 12, "processes": parents,
                "contacts": [{ "id": "c-sai", "name": "Sai" }] });
            for gone in [&["p-sai"][..], &["c-sai"], &["p-sai", "c-sai"]] {
                let after = delete(&state, &a, gone).expect("exclusão");
                for id in ["p-comum", "p-oculto"] {
                    assert_eq!(
                        find(&after, "processes", id).unwrap()[*list],
                        find(&state, "processes", id).unwrap()[*list],
                        "{list} de {id}"
                    );
                }
                assert!(view(&after, &b).to_string().contains("Comum"), "{list}");
            }
        }
    }
}

#[test]
fn item_repetido_ou_sem_id_so_muda_quando_dependia_do_pai_excluido() {
    let (a, b) = (person("u-a"), person("u-b"));
    let parent = private_of("u-a", json!({ "id": "p-pai", "client": "Particular" }));
    let linked = |id: &str| json!({ "id": id, "title": "Ligada", "processId": "p-pai" });
    let no_id = |title: &str| json!({ "title": title });
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            parent,
            { "id": "p-1", "client": "Um", "tasks": [
                { "id": "dup", "title": "Comum" }, linked("dup"),
                no_id("Sem id comum"),
                { "title": "Sem id ligada", "processId": "p-pai" }
            ] },
            { "id": "p-2", "client": "Dois", "tasks": [{ "id": "dup", "title": "Comum dois" }] }
        ],
        "tasks": [no_id("Topo comum"), { "title": "Topo ligada", "processId": "p-pai" }]
    });
    for ui_unlinks in [false, true] {
        let mut incoming = view(&state, &a);
        remove(&mut incoming, "processes", "p-pai");
        if ui_unlinks {
            let lists = ["/processes/0/tasks/1", "/processes/0/tasks/3", "/tasks/1"];
            for path in lists {
                let item = incoming.pointer_mut(path).unwrap().as_object_mut().unwrap();
                assert!(item.remove("processId").is_some(), "{path}");
            }
        }
        let after = save(&state, &incoming, &a);
        let others = view(&after, &b).to_string();
        for title in ["\"Comum\"", "Comum dois", "Sem id comum", "Topo comum"] {
            assert!(others.contains(title), "{title} sumiu: {after}");
        }
        for title in ["\"Ligada\"", "Sem id ligada", "Topo ligada"] {
            assert!(!others.contains(title), "{title} apareceu: {after}");
            assert!(view(&after, &a).to_string().contains(title), "{title}");
        }
    }
}

#[test]
fn pai_com_id_repetido_nao_torna_particular_o_item_comum() {
    let a = person("u-a");
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-sai", "client": "Sai" },
            { "id": "p-dup", "client": "Um", "scope": "private", "privateOwnerUserId": "u-b",
              "notes": [private_of("u-b", json!({ "id": "n", "text": "De B" }))] },
            { "id": "p-outro", "client": "Dois", "notes": [{ "id": "n", "text": "Comum" }] }
        ],
        "contacts": [
            { "id": "p-outro", "name": "Mesmo id", "notes": [
                private_of("u-b", json!({ "id": "n", "text": "De B" }))] }
        ]
    });
    let after = delete(&state, &a, &["p-sai"]).expect("exclusão");
    assert_eq!(
        find(&after, "processes", "p-outro"),
        find(&state, "processes", "p-outro")
    );

    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-sai", "client": "Sai" },
            { "id": "p-dup", "client": "Um", "tasks": [
                { "id": "n", "title": "Quebrada", "processId": "p-inexistente", "captureSuppressed": true }] },
            { "id": "p-dup", "client": "Dois", "tasks": [{ "id": "n", "title": "Comum" }] }
        ]
    });
    let after = delete(&state, &a, &["p-sai"]).expect("exclusão");
    let task = &find(&after, "processes", "p-dup").unwrap()["tasks"][0];
    assert_eq!(task, &json!({ "id": "n", "title": "Comum" }));
}

#[test]
fn mudanca_de_escopo_na_mesma_gravacao_nao_e_desfeita_pela_exclusao() {
    let a = person("u-a");
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-sai", "client": "Sai" },
            private_of("u-a", json!({ "id": "p-meu", "client": "Meu" })),
            { "id": "p-comum", "client": "Comum" }
        ],
        "tasks": [{ "id": "t", "title": "Tarefa", "processId": "p-meu" }]
    });
    let mut incoming = view(&state, &a);
    remove(&mut incoming, "processes", "p-sai");
    // Escolha explícita, sem relação com o processo excluído.
    incoming["tasks"][0]["processId"] = json!("p-comum");
    let after = save(&state, &incoming, &a);
    assert!(after["tasks"][0].get("privateOwnerUserId").is_none());
}

#[test]
fn item_particular_alheio_dentro_do_pai_recusa_a_exclusao() {
    let (a, b) = (person("u-a"), person("u-b"));
    for (kind, id) in [("processes", "x-1"), ("contacts", "x-1"), ("leads", "x-1")] {
        for list in INNER {
            if (kind, list) == ("leads", "notes") {
                continue; // Em lead, anotação é texto.
            }
            let hidden = private_of(
                "u-b",
                json!({ "id": "i-b", "text": "Segredo", "title": "Segredo" }),
            );
            let parent = json!({ "id": id, "client": "Cliente", "name": "Cliente",
                list: [{ "id": "i-a", "text": "Comum", "title": "Comum" }, hidden] });
            let state =
                json!({ "schemaVersion": 12, kind: [parent, { "id": "x-2", "name": "Outro" }] });
            // Sozinho ou junto de outro pai, na mesma gravação.
            for ids in [&["x-1"][..], &["x-2", "x-1"]] {
                let error = delete(&state, &a, ids).expect_err(list);
                let expected = {
                    let expense = private_of("u-b", json!({ "id": "e", "amount": 1 }));
                    let state = json!({ "schemaVersion": 12,
                        kind: [{ "id": "x-1", "name": "Cliente", "expenses": [expense] }] });
                    delete(&state, &a, &["x-1"]).expect_err("financeiro")
                };
                assert_eq!(
                    format!("{error:?}"),
                    format!("{expected:?}"),
                    "mesma recusa do financeiro"
                );
            }
            assert!(delete(&state, &a, &["x-2"]).is_ok(), "{list}");
            let after = delete(&state, &b, &["x-1"]).expect("o dono pode excluir");
            assert!(find(&after, kind, "x-1").is_none());
        }
    }
}

#[test]
fn item_ligado_a_processo_particular_alheio_recusa_a_exclusao() {
    let a = person("u-a");
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-1", "client": "Cliente",
              "tasks": [{ "id": "t", "title": "Tarefa", "processId": "p-b" }] },
            private_of("u-b", json!({ "id": "p-b", "client": "De B" }))
        ]
    });
    assert!(delete(&state, &a, &["p-1"]).is_err());
}

#[test]
fn item_suprimido_ou_unificado_nao_prende_a_exclusao() {
    let a = person("u-a");
    let private = |item| private_of("u-b", item);
    let items = [
        json!({ "id": "i", "captureSuppressed": true }),
        private(json!({ "id": "i", "captureSuppressed": true })),
        json!({ "id": "i", "mergedInto": "outro" }),
        private(json!({ "id": "i", "mergedInto": "outro" })),
        json!({ "id": "i", "title": "Tarefa", "sourceIntimationId": "pub" }),
        json!({ "id": "i", "title": "Tarefa", "entrada": { "publicationId": "pub" } }),
        json!({ "id": "i", "title": "Tarefa", "processId": "p-suprimido" }),
        private_of("u-a", json!({ "id": "i", "title": "Minha" })),
        json!({ "id": "i", "title": "Comum", "processId": "p-1" }),
    ];
    for item in items {
        for list in INNER {
            let state = json!({
                "schemaVersion": 12,
                "processes": [
                    { "id": "p-1", "client": "Cliente", list: [item] },
                    { "id": "p-suprimido", "client": "Fora", "captureSuppressed": true }
                ],
                "intimations": [{ "id": "pub", "title": "Fora", "captureSuppressed": true }]
            });
            let after = delete(&state, &a, &["p-1"]);
            assert!(after.is_ok(), "{list}: {item}: {after:?}");
        }
    }
}

fn inner_state(kind: &str, list: &str) -> Value {
    let item = |id: &str, text: &str| json!({ "id": id, "text": text, "title": text, "description": text, "amount": 1, "status": "pendente" });
    json!({ "schemaVersion": 12, kind: [{ "id": "x-1", "name": "Cliente", "client": "Cliente",
        list: [item("i-a", "Comum"), private_of("u-b", item("i-b", "Segredo"))] }] })
}

#[test]
fn item_particular_dentro_do_cadastro_so_aparece_para_o_dono() {
    let (a, b) = (person("u-a"), person("u-b"));
    for kind in ["processes", "contacts", "leads"] {
        for list in INNER
            .iter()
            .chain(&["expenses", "feeInstallments", "receipts"])
        {
            if (kind, *list) == ("leads", "notes") {
                continue; // Em lead, anotação é texto.
            }
            let state = inner_state(kind, list);
            let mut seen = view(&state, &a);
            assert!(!seen.to_string().contains("i-b"), "{kind}.{list}: {seen}");
            assert!(!seen.to_string().contains("Segredo"), "{kind}.{list}");
            assert!(seen.to_string().contains("Comum"), "{kind}.{list}");
            assert!(view(&state, &b).to_string().contains("Segredo"));

            // Editar o cadastro, a lista visível ou omiti-la não apaga o oculto.
            seen[kind][0]["title"] = json!("Editado");
            let mut emptied = seen.clone();
            emptied[kind][0][*list] = json!([]);
            let mut omitted = seen.clone();
            omitted[kind][0].as_object_mut().unwrap().remove(*list);
            for incoming in [seen, emptied, omitted] {
                let after = save(&state, &incoming, &a);
                assert!(!view(&after, &a).to_string().contains("Segredo"));
                let mine = view(&after, &b);
                assert_eq!(mine[kind][0]["title"], "Editado");
                let kept = mine[kind][0][*list].as_array().unwrap();
                let kept = kept.iter().find(|item| item["id"] == "i-b");
                assert_eq!(kept, Some(&state[kind][0][*list][1]), "{kind}.{list}");
            }
        }
    }
}

#[test]
fn contato_com_anotacao_em_texto_continua_editavel() {
    let a = person("u-a");
    let state = json!({ "schemaVersion": 12,
        "contacts": [{ "id": "c-1", "name": "Um", "notes": "Texto" }, { "id": "c-2", "name": "Dois" }] });
    let mut incoming = view(&state, &a);
    assert_eq!(incoming["contacts"][0]["notes"], "Texto");
    incoming["contacts"][0]["notes"] = json!("Texto novo");
    incoming["contacts"][1]["notes"] = json!("Primeiro");
    incoming["contacts"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "id": "c-3", "name": "Três", "notes": "Criado" }));
    let after = save(&state, &incoming, &a);
    for (index, text) in ["Texto novo", "Primeiro", "Criado"].iter().enumerate() {
        assert_eq!(after["contacts"][index]["notes"], *text);
    }
}

#[test]
fn trocar_lista_do_contato_por_texto_e_recusado_com_e_sem_item_oculto() {
    let a = person("u-a");
    let with = inner_state("contacts", "notes");
    let mut without = with.clone();
    without["contacts"][0]["notes"]
        .as_array_mut()
        .unwrap()
        .pop();
    let errors = [with, without].map(|state| {
        let mut incoming = view(&state, &a);
        incoming["contacts"][0]["notes"] = json!("Texto");
        format!(
            "{:?}",
            merge_projected_write(&state, &incoming, &a, &policy()).unwrap_err()
        )
    });
    assert_eq!(errors[0], errors[1]);
}

/// Exclui `p-pai` (particular de u-a) enviando `sent` como a lista de `p-1`, que
/// antes era `old`. Devolve a lista gravada e os títulos que outra pessoa vê.
fn save_list(list: &str, old: &Value, sent: &Value) -> (Vec<Value>, Vec<String>) {
    let (a, b) = (person("u-a"), person("u-b"));
    let state = json!({ "schemaVersion": 12, "processes": [
        private_of("u-a", json!({ "id": "p-pai", "client": "Particular" })),
        { "id": "p-1", "client": "Comum", list: old }
    ] });
    let mut incoming = view(&state, &a);
    remove(&mut incoming, "processes", "p-pai");
    incoming["processes"][0][list] = sent.clone();
    let after = save(&state, &incoming, &a);
    let titles = |state: &Value| -> Vec<String> {
        let items = state["processes"][0][list].as_array().expect("lista");
        items
            .iter()
            .map(|item| item["title"].as_str().unwrap().to_string())
            .collect()
    };
    let mine = titles(&view(&after, &a));
    assert_eq!(mine.len(), sent.as_array().unwrap().len(), "nada se perde");
    let stored = after["processes"][0][list].as_array().unwrap().clone();
    (stored, titles(&view(&after, &b)))
}

#[test]
fn item_sem_id_sem_origem_certa_fica_particular_de_quem_grava() {
    let linked = |title: &str| json!({ "title": title, "processId": "p-pai" });
    let free = |title: &str| json!({ "title": title });
    // Nome, lista antiga, lista enviada, o que outra pessoa vê depois.
    let cases = [
        (
            "editar e desvincular",
            json!([linked("L")]),
            json!([free("L2")]),
            vec![],
        ),
        (
            "só editar",
            json!([linked("L")]),
            json!([linked("L2")]),
            vec![],
        ),
        (
            "só desvincular",
            json!([linked("L")]),
            json!([free("L")]),
            vec![],
        ),
        (
            "reordenar",
            json!([free("C"), linked("L"), free("D")]),
            json!([free("D"), linked("L"), free("C")]),
            vec!["D", "C"],
        ),
        (
            "reordenar e desvincular",
            json!([free("C"), linked("L")]),
            json!([free("L"), free("C")]),
            vec!["C"],
        ),
        (
            "um comum intacto e um afetado editado",
            json!([free("C"), linked("L")]),
            json!([free("C"), free("L2")]),
            vec!["C"],
        ),
        (
            "comum editado e afetado intacto",
            json!([free("C"), linked("L")]),
            json!([free("C2"), free("L")]),
            vec!["C2"],
        ),
        (
            "comum editado e afetado ainda ligado",
            json!([free("C"), linked("L")]),
            json!([free("C2"), linked("L")]),
            vec!["C2"],
        ),
        (
            "novo com o afetado intacto",
            json!([linked("L")]),
            json!([free("L"), free("Novo")]),
            vec!["Novo"],
        ),
        (
            "novo com o afetado editado: ambíguo, os dois ficam particulares",
            json!([linked("L")]),
            json!([free("L2"), free("Novo")]),
            vec![],
        ),
        (
            "textos iguais: só um continua comum",
            json!([free("X"), linked("X")]),
            json!([free("X"), free("X")]),
            vec!["X"],
        ),
        (
            "afetado editado para o texto do comum",
            json!([free("C"), linked("L")]),
            json!([free("C"), free("C")]),
            vec!["C"],
        ),
        (
            "afetado ganha id ao ser editado",
            json!([free("C"), linked("L")]),
            json!([free("C"), { "id": "n", "title": "L2" }]),
            vec!["C"],
        ),
        (
            "lista que a exclusão não afeta",
            json!([free("C")]),
            json!([free("C2"), free("Novo")]),
            vec!["C2", "Novo"],
        ),
        (
            "id próprio identifica a origem",
            json!([{ "id": "c", "title": "C" }, linked("L")]),
            json!([{ "id": "c", "title": "C2" }, free("L2")]),
            vec!["C2"],
        ),
        (
            "id repetido, afetado editado",
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([{ "id": "d", "title": "C" }, { "id": "d", "title": "L2" }]),
            vec!["C"],
        ),
        (
            "afetado com id perde o id",
            json!([{ "id": "d", "title": "L", "processId": "p-pai" }]),
            json!([free("L2")]),
            vec![],
        ),
    ];
    for list in ["tasks", "notes", "documents"] {
        for (name, old, sent, others) in &cases {
            let (stored, seen) = save_list(list, old, sent);
            assert_eq!(&seen, others, "{list}, {name}: {stored:?}");
            for item in &stored {
                let private = item["scope"] == "private";
                assert_eq!(item["privateOwnerUserId"] == "u-a", private, "{name}");
            }
        }
    }
}

#[test]
fn item_sem_id_da_colecao_segue_a_mesma_regra() {
    let (a, b) = (person("u-a"), person("u-b"));
    let state = json!({ "schemaVersion": 12,
        "processes": [private_of("u-a", json!({ "id": "p-pai", "client": "Particular" }))],
        "tasks": [{ "title": "Comum" }, { "title": "Ligada", "processId": "p-pai" }] });
    let mut incoming = view(&state, &a);
    remove(&mut incoming, "processes", "p-pai");
    incoming["tasks"] = json!([{ "title": "Editada" }, { "title": "Comum" }]);
    let after = save(&state, &incoming, &a);
    let others = view(&after, &b).to_string();
    assert!(
        others.contains("Comum") && !others.contains("Editada"),
        "{others}"
    );
    assert!(view(&after, &a).to_string().contains("Editada"));
}
