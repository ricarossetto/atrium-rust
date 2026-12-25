//! Depois de uma exclusão, as gravações seguintes passam e não mudam quem vê
//! cada item, inclusive com o cofre fechado e reaberto.

#[path = "../../atrium-core/tests/casos_exclusao/mod.rs"]
mod casos_exclusao;

use atrium_core::item_ids::ensure_item_ids;
use atrium_core::{
    merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
    ProjectionError, WriteMergePolicy,
};
use atrium_security::{EncryptionKey, Revision, StateEnvelope};
use atrium_storage::{StateStore, WorkspacePaths};
use serde_json::{json, Value};
use std::collections::BTreeSet;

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

fn key() -> EncryptionKey {
    EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").expect("chave")
}

fn open(dir: &std::path::Path) -> StateStore {
    let paths = WorkspacePaths::default_workspace(dir).expect("pasta");
    StateStore::new(paths, key(), "0.1.0-beta.3").expect("cofre")
}

fn person(id: &str) -> PrincipalContext {
    PrincipalContext::from_role(id, format!("{id}.teste"), PrincipalRole::OfficeManager)
}

fn view(state: &Value, who: &PrincipalContext) -> Value {
    project_state_for_principal(state, who)
        .expect("projeção")
        .state
}

/// Estado como o servidor o abre e grava: todo item com id.
fn opened(mut state: Value) -> Value {
    ensure_item_ids(&mut state, &[7; 32]);
    state
}

fn try_save(state: &Value, sent: &Value, who: &PrincipalContext) -> Result<Value, ProjectionError> {
    let policy = WriteMergePolicy {
        allow_private_creation: true,
        ..WriteMergePolicy::default()
    };
    merge_projected_write(state, sent, who, &policy).map(|result| opened(result.state))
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
        opened(state)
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
    let open = || open(dir.path());
    let (a, b) = (person("u-a"), person("u-b"));
    let mut revision = None;
    for place in places().into_iter().filter(|place| place.0 == kind) {
        for case in casos_exclusao::cases() {
            let complete = |mut list: Value| {
                for item in list.as_array_mut().expect("lista") {
                    item["date"] = json!("2026-12-28");
                    if FINANCE.contains(&place.1) {
                        item["amount"] = json!(10);
                        item["status"] = json!("pendente");
                    }
                }
                list
            };
            let mut state = place.state(&complete(case.old.clone()));
            for (with_ids, expected) in [(false, &case.others_without_ids), (true, &case.others)] {
                let sent = complete(case.sent(place.items(&mut state), with_ids));
                let mut incoming = view(&state, &a);
                let processes = incoming["processes"].as_array_mut().expect("processos");
                processes.retain(|item| item["id"] != "p-pai");
                *place.items(&mut incoming) = sent;
                let after = try_save(&state, &incoming, &a);
                let Some(expected) = expected else {
                    let error = after.expect_err(case.name);
                    assert_eq!(error, ProjectionError::OutdatedItems, "{place:?}");
                    continue;
                };
                let after = after.expect(case.name);
                let others = place.titles(&after, &b);
                let mut expected = expected.clone();
                expected.sort();
                assert_eq!(others, expected, "{place:?}, {}", case.name);

                let after = next_saves(place, &after, &others, case.name);

                // Salvar, reabrir o cofre e repetir.
                let info = open().save(&after, revision.as_deref()).expect("salvar");
                revision = Some(info.revision);
                let reopened = open().load().expect("abrir").expect("estado").state;
                next_saves(place, &reopened, &others, case.name);
            }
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
        // Existente não vira comum, com ou sem mudança no texto, com ou sem id.
        for title in ["Só minha", "Editada"] {
            for with_id in [true, false] {
                for scope in [json!("office"), Value::Null] {
                    if with_id && scope.is_null() {
                        continue; // Escopo omitido é restaurado, não recusado.
                    }
                    refused(&|items| {
                        let index = last(items);
                        let id = items[index]["id"].clone();
                        items[index] = json!({ "title": title, "scope": scope });
                        if with_id {
                            items[index]["id"] = id;
                        }
                    });
                }
            }
        }
        // Id repetido no envio.
        refused(&|items| {
            let copy = items[0].clone();
            items.push(copy);
        });
        // Comum não vira particular.
        refused(&|items| {
            let index = items.iter().position(|item| !is_private(item));
            let item = &mut items[index.expect("comum")];
            item["scope"] = json!("private");
            item["privateOwnerUserId"] = json!("u-a");
        });
    }
}

/// Grava o envelope como a beta.2 deixou, sem passar pela gravação atual.
fn write_beta2(dir: &std::path::Path, state: &Value) {
    write_schema(dir, state, 12);
}

fn write_schema(dir: &std::path::Path, state: &Value, schema: u32) {
    let envelope = StateEnvelope::encrypt(
        &key(),
        &serde_json::to_vec(state).expect("json"),
        schema,
        "0.1.0-beta.2",
        Revision::generate(),
        "2026-12-20T12:00:00.000Z",
    );
    let paths = WorkspacePaths::default_workspace(dir).expect("pasta");
    std::fs::create_dir_all(paths.app_state_file().parent().unwrap()).expect("pasta");
    let bytes = serde_json::to_vec(&envelope.expect("envelope")).expect("json");
    std::fs::write(paths.app_state_file(), bytes).expect("gravar");
}

/// Ids e demais campos de cada lista, na ordem.
fn lists(state: &mut Value) -> Vec<Vec<Value>> {
    let mut all = Vec::new();
    for place in places() {
        let list = place.items(state).as_array().cloned();
        all.push(list.unwrap_or_default());
    }
    all
}

#[test]
fn dado_da_beta2_recebe_ids_estaveis_ao_abrir_e_ao_restaurar_backup() {
    let mut old = json!({ "schemaVersion": 12, "dataVersion": 12 });
    for kind in ["processes", "contacts", "leads"] {
        old[kind] = json!([{ "id": "x-1", "name": "Comum", "client": "Comum" }]);
    }
    for place in places() {
        let mut list = json!([
            { "title": "Igual" }, { "title": "Igual" },
            { "id": "rep", "title": "Primeira" }, { "id": "REP ", "title": "Segunda" },
            { "id": 7, "title": "Número" }, { "id": "", "title": "Vazio" },
            { "title": "Minha", "scope": "private", "privateOwnerUserId": "u-a" },
            { "title": SECRET, "scope": "private", "privateOwnerUserId": "u-b" }
        ]);
        if FINANCE.contains(&place.1) {
            for item in list.as_array_mut().unwrap() {
                item["amount"] = json!(10);
                item["status"] = json!("pendente");
            }
        }
        *place.items(&mut old) = list;
    }
    let before = lists(&mut old.clone());

    let dir = tempfile::tempdir().expect("pasta");
    write_beta2(dir.path(), &old);
    let file = WorkspacePaths::default_workspace(dir.path()).unwrap();
    let bytes = std::fs::read(file.app_state_file()).expect("arquivo");
    let first = open(dir.path()).load().expect("abrir").expect("estado");
    let second = open(dir.path()).load().expect("abrir").expect("estado");
    assert_eq!(first.state, second.state, "reiniciar dá os mesmos ids");
    assert_eq!(first.revision, second.revision);
    let untouched = std::fs::read(file.app_state_file()).expect("arquivo");
    assert_eq!(bytes, untouched, "ler não grava");

    let check = |state: &mut Value| {
        for (old, new) in before.iter().zip(lists(state)) {
            let ids: BTreeSet<&str> = new.iter().map(|i| i["id"].as_str().unwrap()).collect();
            assert_eq!(ids.len(), old.len(), "{new:?}");
            assert_eq!([&new[2]["id"], &new[4]["id"]], [&json!("rep"), &json!("7")]);
            for (old, new) in old.iter().zip(&new) {
                let without_id = |item: &Value| {
                    let mut item = item.clone();
                    item.as_object_mut().unwrap().remove("id");
                    item
                };
                assert_eq!(without_id(old), without_id(new), "só o id muda");
            }
        }
    };
    check(&mut first.state.clone());

    // Gravar mantém os ids, e o backup da beta.2 também os recebe.
    let store = open(dir.path());
    let backup = store.build_backup_payload(&old, "teste", None, None);
    let backup = serde_json::to_string(&backup.expect("backup")).expect("json");
    store
        .save(&first.state, Some(&first.revision))
        .expect("salvar");
    let mut saved = open(dir.path()).load().expect("abrir").expect("estado");
    assert_eq!(lists(&mut saved.state), lists(&mut first.state.clone()));
    store
        .restore_backup_text(&backup, "teste")
        .expect("restaurar");
    let mut restored = open(dir.path()).load().expect("abrir").expect("estado");
    check(&mut restored.state);
    let again = open(dir.path()).load().expect("abrir").expect("estado");
    assert_eq!(restored.state, again.state);
}

/// Cada anotação leva o id final do seu processo.
fn check_legacy_notes(state: &Value) {
    let processes = state["processes"].as_array().expect("processos");
    let mut ids = BTreeSet::new();
    for process in processes {
        let id = process["id"].as_str().expect("id");
        assert_eq!(id, id.trim());
        assert!(ids.insert(id.to_ascii_lowercase()), "{id} repetido");
        let notes = process["notes"].as_array().expect("lista");
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0]["id"], format!("anotacoes-{id}"));
        assert_eq!(notes[0]["text"], process["client"]);
    }
    assert_eq!([&processes[0]["id"], &processes[2]["id"]], ["7", "rep"]);
    assert_eq!(processes[4]["id"], "pad");
    assert_eq!(state["tasks"][0]["processId"], "pad");
    assert_eq!(state["officeExpenses"][0]["id"], "9");
}

#[test]
fn anotacao_antiga_acompanha_o_id_final_em_todos_os_caminhos() {
    let process = |id: Value, name: &str| json!({ "id": id, "client": name, "notes": name });
    let mut old = json!({
        "schemaVersion": 12, "dataVersion": 12, "contacts": [], "leads": [],
        "processes": [
            process(json!(7), "Numérico"), process(json!(""), "Ausente"),
            process(json!("rep"), "Primeiro"), process(json!("REP"), "Repetido"),
            process(json!(" pad "), "Com espaços")
        ],
        "tasks": [{ "id": "t-1", "title": "Tarefa", "processId": " pad" }],
        "officeExpenses": [{ "id": 9, "description": "Despesa", "amount": 10,
            "status": "pendente", "date": "2026-12-01" }]
    });
    // Leitura.
    let read = tempfile::tempdir().expect("pasta");
    write_beta2(read.path(), &old);
    let store = open(read.path());
    let loaded = store.load().expect("abrir").expect("estado");
    check_legacy_notes(&loaded.state);

    // Gravação do que foi lido, reaberta.
    store
        .save(&loaded.state, Some(&loaded.revision))
        .expect("salvar");
    let saved = open(read.path()).load().expect("abrir").expect("estado");
    assert_eq!(saved.state["processes"], loaded.state["processes"]);

    // Backup, inclusive com id numérico em lista de validação estrita.
    let backup = store.build_backup_payload(&old, "teste", None, None);
    let backup = serde_json::to_string(&backup.expect("backup")).expect("json");
    store
        .restore_backup_text(&backup, "teste")
        .expect("restaurar");
    let restored = store.load().expect("abrir").expect("estado");
    check_legacy_notes(&restored.state);

    // Migração.
    old["schemaVersion"] = json!(11);
    old["dataVersion"] = json!(11);
    let migrated = tempfile::tempdir().expect("pasta");
    write_schema(migrated.path(), &old, 11);
    let migrated = open(migrated.path()).load().expect("migrar");
    check_legacy_notes(&migrated.expect("estado").state);
}

#[test]
fn gravar_id_com_espacos_guarda_sem_eles() {
    let dir = tempfile::tempdir().expect("pasta");
    let store = open(dir.path());
    let state = json!({
        "schemaVersion": 12, "dataVersion": 12,
        "processes": [{ "id": " p-1 ", "client": "Cliente" }, { "id": "P-1", "client": "Outro" }],
        "tasks": [{ "id": "t-1", "title": "Tarefa", "processId": "p-1 " }]
    });
    store.save(&state, None).expect("salvar");
    let saved = store.load().expect("abrir").expect("estado").state;
    assert_eq!(saved["processes"][0]["id"], "p-1");
    assert!(saved["processes"][1]["id"]
        .as_str()
        .unwrap()
        .starts_with("item-"));
    assert_eq!(saved["tasks"][0]["processId"], "p-1");
}
