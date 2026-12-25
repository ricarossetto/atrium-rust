//! Depois de uma exclusão, as gravações seguintes passam e não mudam quem vê
//! cada item, inclusive com o cofre fechado e reaberto.

#[path = "../../atrium-core/tests/casos_exclusao/mod.rs"]
mod casos_exclusao;

use atrium_core::{
    merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
    ProjectionError, WriteMergePolicy,
};
use atrium_security::EncryptionKey;
use atrium_storage::{StateStore, WorkspacePaths};
use serde_json::{json, Value};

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
const FINANCE: [&str; 3] = ["expenses", "feeInstallments", "receipts"];
const TOP: [&str; 5] = ["tasks", "agenda", "documents", "events", "intimations"];

fn person(id: &str) -> PrincipalContext {
    PrincipalContext::from_role(id, format!("{id}.teste"), PrincipalRole::OfficeManager)
}

fn view(state: &Value, who: &PrincipalContext) -> Value {
    project_state_for_principal(state, who)
        .expect("projeção")
        .state
}

fn try_save(state: &Value, sent: &Value, who: &PrincipalContext) -> Result<Value, ProjectionError> {
    let policy = WriteMergePolicy {
        allow_private_creation: true,
        ..WriteMergePolicy::default()
    };
    merge_projected_write(state, sent, who, &policy).map(|result| result.state)
}

/// Onde a lista fica: no topo (`kind` vazio) ou dentro do cadastro `x-1`.
#[derive(Clone, Copy, Debug)]
struct Place(&'static str, &'static str);

impl Place {
    fn items<'a>(&self, state: &'a mut Value) -> &'a mut Value {
        let Place(kind, list) = *self;
        if kind.is_empty() {
            return &mut state[list];
        }
        let records = state[kind].as_array_mut().expect("cadastros");
        let record = records.iter_mut().find(|item| item["id"] == "x-1");
        &mut record.expect("cadastro")[list]
    }

    fn titles(&self, state: &Value, who: &PrincipalContext) -> Vec<String> {
        let mut seen = view(state, who);
        let items = self.items(&mut seen).as_array().expect("lista").clone();
        let title = |item: &Value| item["title"].as_str().expect("título").to_string();
        let mut titles: Vec<String> = items.iter().map(title).collect();
        titles.sort();
        titles
    }

    fn state(&self, list: &Value) -> Value {
        let mut state = json!({ "schemaVersion": 12,
            "processes": [
                { "id": "p-pai", "client": "Particular", "scope": "private", "privateOwnerUserId": "u-a" },
                { "id": "p-2", "client": "Outro" }
            ],
            "contacts": [], "leads": [] });
        if !self.0.is_empty() {
            let record = json!({ "id": "x-1", "client": "Comum", "name": "Comum" });
            state[self.0]
                .as_array_mut()
                .expect("cadastros")
                .push(record);
        }
        *self.items(&mut state) = list.clone();
        state
    }
}

fn places() -> Vec<Place> {
    let mut out: Vec<Place> = TOP.iter().map(|list| Place("", list)).collect();
    for kind in ["processes", "contacts", "leads"] {
        for list in INNER.iter().chain(&FINANCE) {
            if (kind, *list) != ("leads", "notes") {
                out.push(Place(kind, list)); // Em lead, anotação é texto.
            }
        }
    }
    out
}

fn is_private(item: &Value) -> bool {
    item["scope"] == "private"
}

fn edit_other_field(state: &mut Value) {
    let records = state["processes"].as_array_mut().expect("processos");
    let other = records.iter_mut().find(|item| item["id"] == "p-2");
    other.expect("processo")["client"] = json!("Outro editado");
    for kind in ["processes", "contacts", "leads"] {
        for record in state[kind].as_array_mut().into_iter().flatten() {
            if record["id"] == "x-1" {
                record["client"] = json!("Comum editado");
            }
        }
    }
}

/// Três gravações depois de `state`. `others` é o que outra pessoa vê, sempre.
fn next_saves(place: Place, state: &Value, others: &[String], case: &str) -> Value {
    let (a, b) = (person("u-a"), person("u-b"));
    let mine = place.titles(state, &a);
    let step = |state: &Value, sent: &Value, who: &PrincipalContext, step: &str| {
        let after = try_save(state, sent, who)
            .unwrap_or_else(|error| panic!("{place:?}, {case}, {step}: {error:?}"));
        assert_eq!(
            place.titles(&after, &b),
            others,
            "{place:?}, {case}, {step}"
        );
        after
    };

    // (a) O dono reenvia o que leu.
    let state = step(state, &view(state, &a), &a, "dono reenvia");
    assert_eq!(place.titles(&state, &a), mine, "{place:?}, {case}");

    // (c) Outra pessoa reenvia e edita um campo.
    let state = step(&state, &view(&state, &b), &b, "outra pessoa reenvia");
    let mut sent = view(&state, &b);
    edit_other_field(&mut sent);
    let mut state = step(&state, &sent, &b, "outra pessoa edita");
    assert_eq!(place.titles(&state, &a), mine, "{place:?}, {case}");

    // (b) O dono edita outro campo, cada item particular e depois os remove.
    let mut sent = view(&state, &a);
    edit_other_field(&mut sent);
    state = step(&state, &sent, &a, "dono edita outro campo");
    for with_scope in [true, false] {
        let mut sent = view(&state, &a);
        let items = place.items(&mut sent).as_array_mut().expect("lista");
        for item in items.iter_mut().filter(|item| is_private(item)) {
            item["title"] = json!(format!("{} *", item["title"].as_str().unwrap()));
            if !with_scope {
                let item = item.as_object_mut().unwrap();
                item.remove("scope");
                item.remove("privateOwnerUserId");
            }
        }
        state = step(&state, &sent, &a, "dono edita o item");
        assert_eq!(place.titles(&state, &a).len(), mine.len());
    }
    let kept = state.clone();
    loop {
        let mut sent = view(&state, &a);
        let items = place.items(&mut sent).as_array_mut().expect("lista");
        let Some(index) = items.iter().position(is_private) else {
            break;
        };
        items.remove(index);
        state = step(&state, &sent, &a, "dono remove o item");
    }
    assert_eq!(place.titles(&state, &a), others, "{place:?}, {case}");
    kept
}

/// Um teste por cadastro, para rodarem ao mesmo tempo.
macro_rules! depois_da_exclusao_todos_continuam_gravando {
    ($($name:ident: $kind:literal),*) => {
        $(#[test]
        fn $name() {
            todos_continuam_gravando_sem_mudar_quem_ve($kind);
        })*
    };
}
depois_da_exclusao_todos_continuam_gravando! {
    depois_da_exclusao_no_topo: "",
    depois_da_exclusao_em_processo: "processes",
    depois_da_exclusao_em_contato: "contacts",
    depois_da_exclusao_em_lead: "leads"
}

fn todos_continuam_gravando_sem_mudar_quem_ve(kind: &str) {
    let dir = tempfile::tempdir().expect("pasta");
    let open = || {
        let key = EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");
        let paths = WorkspacePaths::default_workspace(dir.path()).expect("pasta");
        StateStore::new(paths, key.expect("chave"), "0.1.0-beta.3").expect("cofre")
    };
    let (a, b) = (person("u-a"), person("u-b"));
    let mut revision = None;
    for place in places().into_iter().filter(|place| place.0 == kind) {
        for (case, old, sent, _) in casos_exclusao::cases() {
            let complete = |list: &Value| {
                let mut list = list.clone();
                for item in list.as_array_mut().expect("lista") {
                    item["date"] = json!("2026-12-28");
                    if FINANCE.contains(&place.1) {
                        item["amount"] = json!(10);
                        item["status"] = json!("pendente");
                    }
                }
                list
            };
            let state = place.state(&complete(&old));
            let mut incoming = view(&state, &a);
            let processes = incoming["processes"].as_array_mut().expect("processos");
            processes.retain(|item| item["id"] != "p-pai");
            *place.items(&mut incoming) = complete(&sent);
            let after = try_save(&state, &incoming, &a).expect("exclusão");
            let others = place.titles(&after, &b);

            let after = next_saves(place, &after, &others, case);

            // Salvar, reabrir o cofre e repetir.
            let info = open().save(&after, revision.as_deref()).expect("salvar");
            revision = Some(info.revision);
            let reopened = open().load().expect("abrir").expect("estado").state;
            next_saves(place, &reopened, &others, case);
        }
    }
}

const SECRET: &str = "Segredo de outra pessoa";

/// Dado antigo: particulares sem id das duas pessoas, com textos iguais.
fn old_data(place: Place) -> Value {
    let item = |title: &str, owner: Option<&str>| {
        let mut item =
            json!({ "title": title, "date": "2026-12-28", "amount": 1, "status": "pendente" });
        if let Some(owner) = owner {
            item["scope"] = json!("private");
            item["privateOwnerUserId"] = json!(owner);
        }
        item
    };
    place.state(&json!([
        item("Igual", None),
        item("Igual", Some("u-a")),
        item("Igual", Some("u-a")),
        item(SECRET, Some("u-b")),
        item("Só minha", Some("u-a"))
    ]))
}

#[test]
fn dado_antigo_particular_sem_id_continua_editavel_e_o_alheio_intacto() {
    let b = person("u-b");
    for place in places() {
        let state = old_data(place);
        let others = place.titles(&state, &b);
        assert_eq!(others, ["Igual", SECRET]);
        let after = owner_edits_and_removes(place, &state);
        assert_eq!(place.titles(&after, &b), others, "{place:?}");
    }
}

/// O dono edita e remove, um a um, os particulares dele.
fn owner_edits_and_removes(place: Place, state: &Value) -> Value {
    let a = person("u-a");
    let mut state = try_save(state, &view(state, &a), &a).expect("reenvio");
    for left in (0..3).rev() {
        let mut sent = view(&state, &a);
        let items = place.items(&mut sent).as_array_mut().expect("lista");
        let index = items.iter().position(is_private).expect("particular");
        items[index]["title"] = json!("Editado");
        state = try_save(&state, &sent, &a).expect("edição");
        assert!(place.titles(&state, &a).contains(&"Editado".to_string()));
        let mut sent = view(&state, &a);
        let items = place.items(&mut sent).as_array_mut().expect("lista");
        items.retain(|item| item["title"] != "Editado");
        state = try_save(&state, &sent, &a).expect("remoção");
        assert_eq!(place.titles(&state, &a).len(), left + 1, "{place:?}");
    }
    state
}

#[test]
fn reconhecer_o_item_sem_id_nao_abre_criacao_nem_troca_de_dono_ou_escopo() {
    let a = person("u-a");
    for place in places()
        .into_iter()
        .filter(|place| INNER.contains(&place.1))
    {
        if place.0.is_empty() {
            continue;
        }
        let refused = |change: &dyn Fn(&mut Vec<Value>)| {
            let state = old_data(place);
            let mut sent = view(&state, &a);
            change(place.items(&mut sent).as_array_mut().expect("lista"));
            let error = try_save(&state, &sent, &a).expect_err("precisa recusar");
            assert!(!format!("{error:?}").contains(SECRET), "{error:?}");
            // A mesma resposta sem o item oculto: o erro não o revela.
            let mut without = state.clone();
            let items = place.items(&mut without).as_array_mut().expect("lista");
            items.retain(|item| item["title"] != SECRET);
            let plain = try_save(&without, &sent, &a).expect_err("precisa recusar");
            assert_eq!(format!("{error:?}"), format!("{plain:?}"), "{place:?}");
        };
        let mine = |title: &str| json!({ "title": title, "scope": "private", "privateOwnerUserId": "u-a" });
        let last = |items: &mut Vec<Value>| {
            let index = items.iter().position(|item| item["title"] == "Só minha");
            index.expect("item")
        };
        // Particular novo, com e sem id, sem que outro tenha sumido.
        refused(&|items| items.push(mine("Novo")));
        refused(&|items| items.push(mine("Igual")));
        refused(&|items| {
            let mut new = mine("Novo");
            new["id"] = json!("novo");
            items.push(new);
        });
        // Dois no lugar de um.
        refused(&|items| {
            let index = last(items);
            items[index]["title"] = json!("Editada");
            items.push(mine("Novo"));
        });
        // Em nome de outra pessoa, novo ou trocando o dono do existente.
        refused(&|items| {
            let mut new = mine("Novo");
            new["privateOwnerUserId"] = json!("u-b");
            items.push(new);
        });
        refused(&|items| {
            let index = last(items);
            items[index]["privateOwnerUserId"] = json!("u-b");
        });
        refused(&|items| {
            let index = last(items);
            items[index]["title"] = json!(SECRET);
            items[index]["privateOwnerUserId"] = json!("u-b");
        });
        // Existente não vira comum, com ou sem mudança no texto.
        for title in ["Só minha", "Editada"] {
            refused(&|items| {
                let index = last(items);
                items[index] = json!({ "title": title, "scope": "office" });
            });
        }
        // Comum não vira particular.
        refused(&|items| {
            let index = items.iter().position(|item| !is_private(item));
            let item = &mut items[index.expect("comum")];
            item["scope"] = json!("private");
            item["privateOwnerUserId"] = json!("u-a");
        });
    }
}
