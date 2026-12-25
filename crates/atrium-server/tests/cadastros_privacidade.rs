//! Servidor real: privacidade financeira entre dois usuários e recusa direta.
mod support;

use atrium_ui::cadastros::{
    delete_process, upsert_contact, upsert_finance, upsert_process, ContactDraft, Draft,
    FinanceDraft, FormResult, ProcessDraft,
};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use support::{get, post_json, save_state, setup_admin, test_config, Session};

const OTHER_PASSWORD: &str = "Senha-Leitura-2026!";

/// Convida e entra. `overrides` acrescenta permissões às do papel.
async fn invite_and_login(
    router: &axum::Router,
    admin: &Session,
    role: &str,
    overrides: &[&str],
) -> Session {
    let invite = support::post_json_step_up(
        router,
        "/api/admin/invites",
        admin,
        "admin:users",
        &json!({ "email": "leitura@example.test", "role": role, "permissionOverrides": overrides }),
    )
    .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{}", invite.text());
    let token = invite.json()["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_string();
    let accept = post_json(
        router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": token,
            "username": "leitura.teste",
            "displayName": "Leitura Sintetica",
            "email": "leitura@example.test",
            "password": OTHER_PASSWORD,
        }),
    )
    .await;
    assert_eq!(accept.status, StatusCode::CREATED, "{}", accept.text());
    let login = post_json(
        router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "leitura.teste", "password": OTHER_PASSWORD }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    Session {
        cookie: login.session_cookie(),
        csrf: login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    }
}

/// Papel `finance`: lê e escreve o financeiro.
#[tokio::test]
async fn quem_escreve_o_financeiro_nao_ve_nem_apaga_lancamento_privado_alheio() {
    outra_pessoa_nao_ve_nem_apaga("finance", &["processes.read_all"]).await;
}

/// Só `finance.read`, sem escrita.
#[tokio::test]
async fn quem_so_le_o_financeiro_nao_ve_nem_apaga_lancamento_privado_alheio() {
    let overrides = ["finance.read", "processes.read_all", "clients.read_all"];
    outra_pessoa_nao_ve_nem_apaga("associate", &overrides).await;
}

async fn outra_pessoa_nao_ve_nem_apaga(role: &str, overrides: &[&str]) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data");
    let router = atrium_server::build_router(test_config(&data_dir, &temp.path().join("ui")))
        .expect("router");
    let admin = setup_admin(&router).await;
    let reader = invite_and_login(&router, &admin, role, overrides).await;

    let current = get(&router, "/api/state", Some(&admin.cookie)).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.text());
    let revision = current
        .json()
        .get("revision")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let session = get(&router, "/api/auth/status", Some(&admin.cookie)).await;
    let owner_id = session.json()["user"]["id"]
        .as_str()
        .unwrap_or("")
        .to_string();
    assert!(
        !owner_id.is_empty(),
        "id do administrador: {}",
        session.text()
    );

    let state = json!({
        "schemaVersion": 12,
        "processes": [{
            "id": "p-office",
            "number": "0000101-59.2026.8.21.0001",
            "client": "Cliente Teste",
            "scope": "office",
            "expenses": [{
                "id": "exp-proc-publica",
                "description": "Despesa do processo",
                "amount": 5,
                "status": "pendente"
            }, {
                "id": "exp-proc-privada",
                "description": "Despesa privada processo",
                "amount": 77.77,
                "status": "pendente",
                "scope": "private",
                "privateOwnerUserId": owner_id
            }]
        }],
        "contacts": [{
            "id": "c-office",
            "name": "Cliente Teste",
            "scope": "office",
            "expenses": [{
                "id": "exp-contact-privada",
                "description": "Despesa privada contato",
                "amount": 66.66,
                "status": "pendente",
                "scope": "private",
                "privateOwnerUserId": owner_id
            }]
        }],
        "officeExpenses": []
    });
    let saved = save_state(&router, &admin, state, revision.as_deref()).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());

    let leaked = get(&router, "/api/state", Some(&reader.cookie)).await;
    assert_eq!(leaked.status, StatusCode::OK, "{}", leaked.text());
    let body = leaked.text();
    assert!(
        body.contains("exp-proc-publica"),
        "a pessoa precisa ler o financeiro comum: {body}"
    );
    assert!(
        !body.contains("exp-proc-privada") && !body.contains("77.77"),
        "leitor não pode receber lançamento privado do processo"
    );
    assert!(
        !body.contains("exp-contact-privada") && !body.contains("66.66"),
        "leitor não pode receber lançamento privado do contato"
    );

    let search = get(
        &router,
        "/api/search?q=Despesa%20privada",
        Some(&reader.cookie),
    )
    .await;
    assert_eq!(search.status, StatusCode::OK, "{}", search.text());
    assert!(
        !search.text().contains("exp-proc-privada") && !search.text().contains("77.77"),
        "a busca não pode devolver lançamento privado de outro usuário"
    );

    let reader_state = leaked.json();
    let reader_revision = reader_state
        .get("revision")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mut reader_write = reader_state
        .get("state")
        .cloned()
        .unwrap_or_else(|| reader_state.clone());
    if let Some(processes) = reader_write
        .get_mut("processes")
        .and_then(|v| v.as_array_mut())
    {
        if let Some(process) = processes.first_mut() {
            process["client"] = json!("Cliente Teste Editado");
        }
    }
    let preserved = save_state(&router, &reader, reader_write, reader_revision.as_deref()).await;
    assert_eq!(preserved.status, StatusCode::OK, "{}", preserved.text());
    let admin_after = get(&router, "/api/state", Some(&admin.cookie)).await;
    assert!(
        admin_after.text().contains("exp-proc-privada"),
        "salvar o processo visível não pode apagar o lançamento oculto"
    );
    assert!(admin_after.text().contains("Cliente Teste Editado"));
    assert!(
        admin_after.text().contains("exp-contact-privada"),
        "salvar o contato visível não pode apagar o lançamento oculto"
    );

    let current_reader = get(&router, "/api/state", Some(&reader.cookie)).await;
    assert_eq!(
        current_reader.status,
        StatusCode::OK,
        "{}",
        current_reader.text()
    );
    let delete_parent = current_reader.json();
    let delete_revision = delete_parent
        .get("revision")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let mut delete_state = delete_parent
        .get("state")
        .cloned()
        .unwrap_or_else(|| delete_parent.clone());
    delete_state["contacts"] = json!([]);
    if delete_state.get("processes").is_some() {
        delete_state["processes"] = json!([]);
    }
    let deleted = save_state(&router, &reader, delete_state, delete_revision.as_deref()).await;
    assert_eq!(
        deleted.status,
        StatusCode::FORBIDDEN,
        "leitor não pode apagar o pai e o lançamento oculto: {}",
        deleted.text()
    );
    let admin_kept = get(&router, "/api/state", Some(&admin.cookie)).await;
    assert!(admin_kept.text().contains("exp-proc-privada"));
    assert!(admin_kept.text().contains("exp-contact-privada"));

    let no_csrf = post_json(
        &router,
        "/api/state",
        Some(&reader.cookie),
        None,
        &json!({ "state": { "schemaVersion": 12 }, "expectedRevision": null }),
    )
    .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
}

const ALL_READ: [&str; 7] = [
    "processes.read_all",
    "clients.read_all",
    "tasks.read_all",
    "agenda.read_all",
    "documents.read_all",
    "publications.read_all",
    "finance.read",
];

async fn read_state(router: &axum::Router, who: &Session) -> (Value, Option<String>) {
    let response = get(router, "/api/state", Some(&who.cookie)).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    let body = response.json();
    let revision = body["revision"].as_str().map(str::to_string);
    (body["state"].clone(), revision)
}

async fn write_state(router: &axum::Router, who: &Session, state: Value, revision: Option<&str>) {
    let saved = save_state(router, who, state, revision).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
}

/// Duas pessoas no mesmo escritório: o administrador e uma advogada com leitura ampla.
async fn two_people(temp: &tempfile::TempDir) -> (axum::Router, Session, Session) {
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data");
    let router = atrium_server::build_router(test_config(&data_dir, &temp.path().join("ui")))
        .expect("router");
    let admin = setup_admin(&router).await;
    let other = invite_and_login(&router, &admin, "associate", &ALL_READ).await;
    (router, admin, other)
}

/// Registros ligados ao processo `p` e ao contato `c`, nas quatro coleções.
fn linked_records(prefix: &str, p: &str, c: &str) -> Value {
    let id = |kind: &str| format!("{prefix}-{kind}");
    json!({
        "tasks": [
            { "id": id("tarefa-p"), "title": "Tarefa", "processId": p },
            { "id": id("tarefa-c"), "title": "Tarefa", "contactId": c }
        ],
        "agenda": [
            { "id": id("evento-p"), "title": "Evento", "date": "2026-12-28", "processId": p },
            { "id": id("evento-c"), "title": "Evento", "date": "2026-12-28", "contactId": c }
        ],
        "documents": [
            { "id": id("doc-p"), "title": "Documento", "processId": p },
            { "id": id("doc-c"), "title": "Documento", "contactId": c }
        ]
    })
}

/// Exclui processo e contato compartilhados e devolve o que quem excluiu recebeu.
async fn delete_shared_parents(with_hidden: bool) -> Vec<Value> {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let (_, revision) = read_state(&router, &admin).await;
    let shared = json!({
        "schemaVersion": 12,
        "processes": [{ "id": "p-comum", "client": "Cliente Teste" }],
        "contacts": [{ "id": "c-comum", "name": "Cliente Teste" }],
        "tasks": [], "agenda": [], "documents": []
    });
    write_state(&router, &admin, shared, revision.as_deref()).await;

    let (mut state, revision) = read_state(&router, &other).await;
    if with_hidden {
        let records = linked_records("oculto", "p-comum", "c-comum");
        for (name, items) in records.as_object().unwrap() {
            state[name] = items.clone();
            for item in state[name].as_array_mut().unwrap() {
                item["scope"] = json!("private");
            }
        }
        state["processes"].as_array_mut().unwrap().push(json!({
            "id": "oculto-processo", "client": "Cliente Teste",
            "contactId": "c-comum", "scope": "private"
        }));
    }
    write_state(&router, &other, state, revision.as_deref()).await;
    let (mut stale, stale_revision) = read_state(&router, &other).await;

    let mut seen = Vec::new();
    for name in ["processes", "contacts"] {
        let (mut state, revision) = read_state(&router, &admin).await;
        assert!(!state.to_string().contains("oculto"), "{state}");
        state[name] = json!([]);
        let mut response = save_state(&router, &admin, state, revision.as_deref()).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        let mut body = response.json();
        for key in ["revision", "updatedAt"] {
            assert!(body.as_object_mut().unwrap().remove(key).is_some());
        }
        response.headers.remove("etag");
        let mut headers: Vec<String> = response.headers.keys().map(|k| k.to_string()).collect();
        headers.sort();
        seen.push(json!({
            "body": body, "headers": headers, "state": read_state(&router, &admin).await.0
        }));
    }
    if !with_hidden {
        return seen;
    }

    // A outra sessão, aberta antes, recebe conflito, lê a versão nova e salva.
    stale["tasks"][0]["title"] = json!("Minha alteração");
    let conflict = save_state(&router, &other, stale, stale_revision.as_deref()).await;
    assert_eq!(conflict.status, StatusCode::CONFLICT, "{}", conflict.text());
    let (mut mine, revision) = read_state(&router, &other).await;
    for (name, count) in [
        ("tasks", 2),
        ("agenda", 2),
        ("documents", 2),
        ("processes", 1),
    ] {
        let items = mine[name].as_array_mut().unwrap();
        assert_eq!(items.len(), count, "{name} do dono sumiu");
        for item in items {
            assert_eq!(item["scope"], "private");
            item["title"] = json!("Minha alteração");
        }
    }
    write_state(&router, &other, mine, revision.as_deref()).await;
    let (mine, _) = read_state(&router, &other).await;
    assert_eq!(mine.to_string().matches("Minha alteração").count(), 7);
    let (admin_view, _) = read_state(&router, &admin).await;
    assert!(!admin_view.to_string().contains("oculto"), "{admin_view}");
    seen
}

#[tokio::test]
async fn excluir_pai_comum_solta_o_registro_particular_alheio_sem_revelar() {
    let (with, without) = tokio::join!(delete_shared_parents(true), delete_shared_parents(false));
    assert_eq!(
        with, without,
        "a resposta não pode mudar por causa do oculto"
    );
}

#[tokio::test]
async fn excluir_pai_particular_nao_mostra_registro_nem_arquivo_ao_escritorio() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let (_, revision) = read_state(&router, &other).await;
    write_state(
        &router,
        &other,
        json!({
            "schemaVersion": 12,
            "processes": [{ "id": "p-meu", "client": "Cliente", "scope": "private" }],
            "contacts": [{ "id": "c-meu", "name": "Contato", "scope": "private" }]
        }),
        revision.as_deref(),
    )
    .await;
    let (mut state, revision) = read_state(&router, &other).await;
    let records = linked_records("comum", "p-meu", "c-meu");
    for (name, items) in records.as_object().unwrap() {
        state[name] = items.clone();
    }
    write_state(&router, &other, state, revision.as_deref()).await;
    let upload = post_json(
        &router,
        "/api/documents",
        Some(&other.cookie),
        Some(&other.csrf),
        &json!({
            "name": "arquivo-comum.txt", "mimeType": "text/plain", "processId": "p-meu",
            "contentBase64": STANDARD.encode(b"texto sintetico")
        }),
    )
    .await;
    assert_eq!(upload.status, StatusCode::CREATED, "{}", upload.text());
    let files = |who: &Session| {
        let cookie = who.cookie.clone();
        let router = router.clone();
        async move { get(&router, "/api/documents", Some(&cookie)).await.text() }
    };
    assert!(!files(&admin).await.contains("arquivo-comum"));

    // A tela desfaz os vínculos visíveis da tarefa; os demais seguem como estavam.
    let (mut state, revision) = read_state(&router, &other).await;
    state["processes"] = json!([]);
    state["contacts"] = json!([]);
    for task in state["tasks"].as_array_mut().unwrap() {
        let task = task.as_object_mut().unwrap();
        task.remove("processId");
        task.remove("contactId");
    }
    write_state(&router, &other, state, revision.as_deref()).await;

    let (admin_view, _) = read_state(&router, &admin).await;
    assert!(!admin_view.to_string().contains("comum-"), "{admin_view}");
    assert!(!files(&admin).await.contains("arquivo-comum"));
    let (mine, _) = read_state(&router, &other).await;
    for name in ["tasks", "agenda", "documents"] {
        assert_eq!(mine[name].as_array().unwrap().len(), 2, "{name}");
    }
    assert!(files(&other).await.contains("arquivo-comum"));
}

type Upsert<D> = fn(&mut Value, &D, &str, Option<&str>, &str) -> FormResult;

/// Preenche o formulário inteiro, salva no servidor, reabre e compara campo a
/// campo; depois faz o mesmo editando. Campo novo sem valor aqui reprova.
async fn fill_save_reopen<D: Draft + Default>(
    router: &axum::Router,
    who: &Session,
    id: &str,
    upsert: Upsert<D>,
    blank: &[&str],
    values: &[(&str, &str, &str)],
) {
    for (field, _) in D::FIELDS {
        assert!(
            blank.contains(field) || values.iter().any(|(name, _, _)| name == field),
            "{field} não tem valor no teste"
        );
    }
    for editing in [false, true] {
        let (mut state, revision) = read_state(router, who).await;
        let mut draft = if editing {
            D::from_state(&state, id).expect("registro salvo")
        } else {
            D::default()
        };
        for (field, first, second) in values {
            draft.set(field, if editing { second } else { first });
        }
        upsert(&mut state, &draft, id, None, "2026-12-25T12:00:00Z")
            .unwrap_or_else(|error| panic!("{id}: {error:?}"));
        let saved = save_state(router, who, state, revision.as_deref()).await;
        assert_eq!(saved.status, StatusCode::OK, "{id}: {}", saved.text());
        let (state, _) = read_state(router, who).await;
        let reopened = D::from_state(&state, id).expect("registro reaberto");
        for (field, first, second) in values {
            let expected = if editing { second } else { first };
            assert_eq!(&reopened.get(field), expected, "{id}: {field}");
        }
    }
}

#[tokio::test]
async fn todos_os_campos_dos_tres_formularios_salvam_e_voltam_iguais() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data");
    let router = atrium_server::build_router(test_config(&data_dir, &temp.path().join("ui")))
        .expect("router");
    let admin = setup_admin(&router).await;
    let (_, revision) = read_state(&router, &admin).await;
    let empty = json!({ "schemaVersion": 12, "contacts": [], "processes": [] });
    write_state(&router, &admin, empty, revision.as_deref()).await;

    for (id, private) in [("c-1", "false"), ("c-2", "true")] {
        fill_save_reopen::<ContactDraft>(
            &router,
            &admin,
            id,
            upsert_contact,
            &[],
            &[
                ("contact-name", "Contato Teste", "Contato Editado"),
                ("contact-document", "529.982.247-25", "11.222.333/0001-81"),
                ("contact-email", "um@example.test", "dois@example.test"),
                ("contact-phone", "(51) 99999-0000", "(51) 98888-0000"),
                ("contact-city", "Porto Alegre", "Canoas"),
                ("contact-state", "RS", "SC"),
                ("contact-address", "Rua Um, 1", "Rua Dois, 2"),
                ("contact-role-draft", "perito", "testemunha"),
                ("contact-notes", "Linha um\nLinha dois", "Outra\nnota"),
                ("contact-private", private, private),
            ],
        )
        .await;
    }
    // Número e motivo se excluem: um processo com cada.
    for (id, private, number, reason) in [
        (
            "p-1",
            "false",
            Some((
                "process-number",
                "5000001-79.2026.8.21.0016",
                "5000001-79.2026.8.21.0016",
            )),
            None,
        ),
        (
            "p-2",
            "true",
            None,
            Some((
                "process-no-number-reason",
                "Ainda não distribuído",
                "Aguardando protocolo",
            )),
        ),
    ] {
        let mut values = vec![
            ("process-contact", "c-1", "c-2"),
            ("process-client", "Cliente Teste", "Cliente Editado"),
            ("process-opposing", "Parte Um", "Parte Dois"),
            ("process-court", "Vara Um", "Vara Dois"),
            ("process-area", "Cível", "Trabalhista"),
            ("process-action-type", "Cobrança", "Reclamação"),
            ("process-notes", "Linha um\nLinha dois", "Outra\nnota"),
            ("process-secrecy", "true", "false"),
            ("process-private", private, private),
        ];
        let blank = if number.is_some() {
            ["process-no-number-reason"]
        } else {
            ["process-number"]
        };
        values.extend(number.into_iter().chain(reason));
        fill_save_reopen::<ProcessDraft>(&router, &admin, id, upsert_process, &blank, &values)
            .await;
    }
    for (id, kind, owner, status, private) in [
        (
            "f-1",
            "despesa",
            ["office", "p-1"],
            ["pendente", "reembolsado"],
            "false",
        ),
        (
            "f-2",
            "parcela",
            ["p-1", "contact:c-1"],
            ["pendente", "pago"],
            "false",
        ),
        (
            "f-3",
            "recebimento",
            ["contact:c-1", "p-1"],
            ["recebido", "estornado"],
            "true",
        ),
    ] {
        fill_save_reopen::<FinanceDraft>(
            &router,
            &admin,
            id,
            upsert_finance,
            &[],
            &[
                ("finance-kind", kind, kind),
                ("finance-owner", owner[0], owner[1]),
                ("finance-amount", "1234,56", "0,07"),
                ("finance-description", "Lançamento", "Lançamento editado"),
                ("finance-date", "2026-12-24", "2027-01-31"),
                ("finance-status", status[0], status[1]),
                ("finance-notes", "Linha um\nLinha dois", "Outra\nnota"),
                ("finance-private", private, private),
            ],
        )
        .await;
    }
}

#[tokio::test]
async fn anotacao_do_formulario_nao_apaga_a_de_outra_pessoa() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let (_, revision) = read_state(&router, &admin).await;
    let process = json!({
        "id": "p-1", "client": "Cliente", "noNumberReason": "Teste",
        "notes": [{ "id": "n-antiga", "text": "Nota antiga", "createdAt": "2026-01-02" }]
    });
    let state = json!({ "schemaVersion": 12, "processes": [process] });
    write_state(&router, &admin, state, revision.as_deref()).await;
    let (mut state, revision) = read_state(&router, &other).await;
    state["processes"][0]["notes"]
        .as_array_mut()
        .expect("lista")
        .push(json!({ "id": "n-outra", "text": "Nota da outra pessoa" }));
    write_state(&router, &other, state, revision.as_deref()).await;
    let (before, _) = read_state(&router, &admin).await;
    let listed = before["processes"][0]["notes"].as_array().unwrap().clone();
    assert_eq!(listed.len(), 2);

    for text in ["Do formulário", "Do formulário, editada", ""] {
        let (mut state, revision) = read_state(&router, &admin).await;
        let mut draft = ProcessDraft::from_state(&state, "p-1").expect("processo");
        draft.set("process-notes", text);
        draft.set("process-court", &format!("Vara {text}"));
        upsert_process(&mut state, &draft, "p-1", None, "2026-12-25T12:00:00Z").expect("edição");
        write_state(&router, &admin, state, revision.as_deref()).await;
        let (seen, _) = read_state(&router, &other).await;
        let notes = seen["processes"][0]["notes"].as_array().expect("lista");
        assert_eq!(notes[..2], listed[..], "nota existente mudou");
        assert_eq!(notes.len(), if text.is_empty() { 2 } else { 3 });
        let reopened = ProcessDraft::from_state(&seen, "p-1").expect("processo");
        assert_eq!(reopened.get("process-notes"), text);
        let found = get(
            &router,
            "/api/search?q=formul%C3%A1rio",
            Some(&other.cookie),
        )
        .await;
        assert_eq!(found.text().contains("p-1"), !text.is_empty(), "busca");
    }
}

/// Escreve o arquivo do cofre como a beta.2 deixou, com itens sem id.
fn seed_old_state(temp: &tempfile::TempDir, state: &Value) {
    let key = atrium_server::EncryptionKey::from_base64(support::TEST_ENCRYPTION_KEY);
    let envelope = atrium_security::StateEnvelope::encrypt(
        &key.expect("chave"),
        &serde_json::to_vec(state).expect("json"),
        12,
        "0.1.0-beta.2",
        atrium_security::Revision::generate(),
        "2026-12-20T12:00:00.000Z",
    );
    let paths = atrium_storage::WorkspacePaths::default_workspace(temp.path().join("data"));
    let file = paths.expect("pasta").app_state_file();
    std::fs::create_dir_all(file.parent().unwrap()).expect("pasta");
    let bytes = serde_json::to_vec(&envelope.expect("envelope")).expect("json");
    std::fs::write(file, bytes).expect("estado antigo");
}

/// Duas pessoas no servidor real; o mesmo id de anotação existe em dois processos.
#[tokio::test]
async fn exclusao_nao_esconde_item_comum_nem_apaga_item_particular_alheio() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let status = get(&router, "/api/auth/status", Some(&other.cookie)).await;
    let other_id = status.json()["user"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    let hidden = |id: &str| {
        json!({ "id": id, "text": "Segredo da outra pessoa", "title": "Segredo da outra pessoa",
            "scope": "private", "privateOwnerUserId": other_id })
    };
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-comum", "client": "Um", "notes": [{ "id": "dup", "text": "Nota comum" }] },
            { "id": "p-oculto", "client": "Dois", "notes": [hidden("dup")] },
            { "id": "p-tarefa", "client": "Três", "tasks": [hidden("t-1")] },
            { "id": "p-sai", "client": "Sai" }
        ],
        "contacts": [
            { "id": "c-oculto", "name": "Contato", "deadlines": [hidden("d-1")] },
            { "id": "c-sai", "name": "Sai" }
        ]
    });
    seed_old_state(&temp, &state);

    // Quem não vê o item não apaga o pai; a recusa é a mesma do financeiro.
    for ids in [
        &["p-oculto"][..],
        &["p-tarefa"],
        &["c-oculto"],
        &["p-sai", "c-sai", "p-tarefa"],
    ] {
        let (mut state, revision) = read_state(&router, &admin).await;
        for name in ["processes", "contacts"] {
            let items = state[name].as_array_mut().expect("lista");
            items.retain(|item| !ids.iter().any(|id| item["id"] == *id));
        }
        let refused = save_state(&router, &admin, state, revision.as_deref()).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{ids:?}");
        let body = refused.json();
        assert_eq!(body["code"], "FORBIDDEN", "{body}");
        for leak in [
            "Segredo",
            "dup",
            "t-1",
            "d-1",
            "notes",
            "tasks",
            "particular",
        ] {
            assert!(!refused.text().contains(leak), "{leak}: {body}");
        }
        let (kept, same) = read_state(&router, &admin).await;
        assert_eq!(same, revision, "nada foi gravado");
        assert_eq!(kept["processes"].as_array().unwrap().len(), 4);
        assert_eq!(kept["contacts"].as_array().unwrap().len(), 2);
    }

    // Excluir processo e contato sem relação não muda a nota de ninguém.
    let (mut state, revision) = read_state(&router, &admin).await;
    for name in ["processes", "contacts"] {
        let items = state[name].as_array_mut().expect("lista");
        items.retain(|item| item["id"] != "p-sai" && item["id"] != "c-sai");
    }
    write_state(&router, &admin, state, revision.as_deref()).await;
    let (mine, revision) = read_state(&router, &other).await;
    assert_eq!(mine["processes"].as_array().unwrap().len(), 3);
    assert_eq!(
        mine.to_string().matches("\"text\":\"Segredo").count(),
        3,
        "{mine}"
    );
    for who in [&admin, &other] {
        let (seen, _) = read_state(&router, who).await;
        let process = seen["processes"].as_array().unwrap().iter();
        let process = process.clone().find(|item| item["id"] == "p-comum");
        let note = &process.unwrap()["notes"][0];
        assert_eq!(note["text"], "Nota comum");
        assert!(note.get("privateOwnerUserId").is_none(), "{note}");
    }

    // O dono do item exclui normalmente.
    let mut mine = mine;
    mine["processes"] = json!([]);
    mine["contacts"] = json!([]);
    write_state(&router, &other, mine, revision.as_deref()).await;
}

#[tokio::test]
async fn item_particular_dentro_do_contato_so_chega_ao_dono() {
    const LISTS: [&str; 8] = [
        "movements",
        "notes",
        "deadlines",
        "events",
        "documents",
        "tasks",
        "publications",
        "intimations",
    ];
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let status = get(&router, "/api/auth/status", Some(&other.cookie)).await;
    let other_id = status.json()["user"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    let mut parent = json!({ "id": "c-1", "name": "Contato Comum" });
    for list in LISTS {
        parent[list] = json!([
            { "id": format!("a-{list}"), "text": "Aberto", "title": "Aberto" },
            { "id": format!("oculto-{list}"), "text": "Sigiloso", "title": "Sigiloso",
              "scope": "private", "privateOwnerUserId": other_id }
        ]);
    }
    let mut process = parent.clone();
    process["id"] = json!("p-1");
    process["client"] = json!("Contato Comum");
    let state = json!({ "schemaVersion": 12, "contacts": [parent], "processes": [process] });
    seed_old_state(&temp, &state);

    let clean = |place: &str, text: String| {
        for leak in ["Sigiloso", "oculto-", other_id.as_str()] {
            assert!(!text.contains(leak), "{place} mostrou {leak}: {text}");
        }
    };
    let search = |who: &Session| {
        let cookie = who.cookie.clone();
        let router = router.clone();
        async move {
            let found = get(&router, "/api/search?q=sigiloso", Some(&cookie)).await;
            assert_eq!(found.status, StatusCode::OK, "{}", found.text());
            found
        }
    };
    let routes = [
        "/api/state",
        "/api/search?q=contato",
        "/api/search?q=aberto",
        "/api/documents",
        "/api/communications",
    ];
    for route in routes {
        let response = get(&router, route, Some(&admin.cookie)).await;
        assert_eq!(response.status, StatusCode::OK, "{route}");
        clean(route, response.text());
    }
    assert_eq!(search(&admin).await.json()["total"], 0, "busca");
    let own = search(&other).await.text();
    assert!(own.contains("c-1") && own.contains("p-1"), "{own}");

    // Edita o contato sem ver o oculto: salva, não perde e não é informada.
    let (mut state, revision) = read_state(&router, &admin).await;
    let stale = state.clone();
    state["contacts"][0]["phone"] = json!("51999990000");
    state["contacts"][0]["tasks"] = json!([]);
    let saved = save_state(&router, &admin, state, revision.as_deref()).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
    clean("gravação", saved.text());

    let conflict = save_state(&router, &admin, stale, revision.as_deref()).await;
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    clean("conflito", conflict.text());

    // Reusar o id oculto ou trocar a lista por texto falha sem dizer o que há.
    for value in [
        json!([{ "id": "oculto-notes", "text": "x" }]),
        json!("texto"),
    ] {
        let (mut state, revision) = read_state(&router, &admin).await;
        state["contacts"][0]["notes"] = value;
        let refused = save_state(&router, &admin, state, revision.as_deref()).await;
        assert!(refused.status.is_client_error(), "{}", refused.status);
        clean("recusa", refused.text());
    }

    let (seen, _) = read_state(&router, &admin).await;
    clean("depois", seen.to_string());
    let (mine, _) = read_state(&router, &other).await;
    let contact = &mine["contacts"][0];
    assert_eq!(contact["phone"], "51999990000");
    for list in LISTS {
        let items = contact[list].as_array().expect("lista").iter();
        let hidden = items.filter(|item| item["text"] == "Sigiloso").count();
        assert_eq!(hidden, 1, "{list} do dono");
    }
}

/// Tudo por `POST /api/state`: item sem id, editado e desvinculado enquanto o
/// processo particular é excluído, não aparece para o escritório.
#[tokio::test]
async fn item_sem_id_editado_na_exclusao_do_pai_nao_chega_a_outra_pessoa() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let (_, revision) = read_state(&router, &other).await;
    let private = json!({ "id": "p-meu", "client": "Particular", "scope": "private" });
    let state = json!({ "schemaVersion": 12, "processes": [private] });
    write_state(&router, &other, state, revision.as_deref()).await;
    let (mut state, revision) = read_state(&router, &other).await;
    state["processes"].as_array_mut().unwrap().push(json!({
        "id": "p-comum", "client": "Comum",
        "tasks": [{ "title": "Aberta" }, { "title": "Reservada", "processId": "p-meu" }]
    }));
    write_state(&router, &other, state, revision.as_deref()).await;
    let (seen, _) = read_state(&router, &admin).await;
    assert!(seen.to_string().contains("Aberta"));
    assert!(!seen.to_string().contains("Reservada"));

    let (mut state, revision) = read_state(&router, &other).await;
    let processes = state["processes"].as_array_mut().unwrap();
    processes.retain(|process| process["id"] == "p-comum");
    let task = processes[0]["tasks"].as_array_mut().unwrap().iter_mut();
    let task = task.into_iter().find(|task| task["title"] == "Reservada");
    let task = task.unwrap().as_object_mut().unwrap();
    task.insert("title".into(), json!("Alterada"));
    task.remove("processId");
    write_state(&router, &other, state, revision.as_deref()).await;

    let (seen, _) = read_state(&router, &admin).await;
    assert!(seen.to_string().contains("Aberta"), "{seen}");
    assert!(!seen.to_string().contains("Alterada"), "{seen}");
    let found = get(&router, "/api/search?q=alterada", Some(&admin.cookie)).await;
    assert!(!found.text().contains("p-comum"), "{}", found.text());
    let (mine, _) = read_state(&router, &other).await;
    assert!(mine.to_string().contains("Alterada"), "{mine}");
}

/// Pela tela: excluir o processo particular e seguir editando o processo comum
/// que tinha tarefa e anotação sem id ligadas a ele.
#[tokio::test]
async fn depois_de_excluir_o_particular_as_duas_pessoas_continuam_gravando() {
    const NOW: &str = "2026-12-25T12:00:00Z";
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, owner) = two_people(&temp).await;
    let (_, revision) = read_state(&router, &owner).await;
    let state = json!({ "schemaVersion": 12, "processes": [
        { "id": "p-meu", "client": "Particular", "scope": "private" }
    ] });
    write_state(&router, &owner, state, revision.as_deref()).await;
    let (mut state, revision) = read_state(&router, &owner).await;
    let linked = json!([{ "title": "Aberta" }, { "title": "Reservada", "processId": "p-meu" }]);
    state["processes"].as_array_mut().unwrap().push(json!({
        "id": "p-comum", "client": "Comum", "noNumberReason": "Sem número", "tasks": linked,
        "movements": linked
    }));
    state["contacts"] = json!([{ "id": "c-1", "name": "Contato", "documents": linked }]);
    write_state(&router, &owner, state, revision.as_deref()).await;

    let (mut state, revision) = read_state(&router, &owner).await;
    delete_process(&mut state, "p-meu").expect("exclusão");
    write_state(&router, &owner, state, revision.as_deref()).await;

    let titles = |state: &Value| -> Vec<Vec<String>> {
        let process = state["processes"].as_array().unwrap();
        let process = process.iter().find(|item| item["id"] == "p-comum");
        let process = process.expect("processo");
        [
            &process["tasks"],
            &process["movements"],
            &state["contacts"][0]["documents"],
        ]
        .iter()
        .map(|list| {
            let items = list.as_array().unwrap().iter();
            let mut titles: Vec<String> = items
                .map(|item| item["title"].as_str().unwrap().into())
                .collect();
            titles.sort();
            titles
        })
        .collect()
    };
    let both = vec![vec!["Aberta".to_string(), "Reservada".to_string()]; 3];
    let common = vec![vec!["Aberta".to_string()]; 3];

    // Reenvio igual e edição pela tela, uma pessoa depois da outra.
    for who in [&owner, &admin, &owner] {
        let (state, revision) = read_state(&router, who).await;
        write_state(&router, who, state, revision.as_deref()).await;
        let (mut state, revision) = read_state(&router, who).await;
        let mut draft = ProcessDraft::from_state(&state, "p-comum").expect("processo");
        draft.set("process-court", "Vara editada");
        upsert_process(&mut state, &draft, "p-comum", None, NOW).expect("edição");
        write_state(&router, who, state, revision.as_deref()).await;
        assert_eq!(titles(&read_state(&router, &owner).await.0), both);
        assert_eq!(titles(&read_state(&router, &admin).await.0), common);
    }

    // Cofre fechado e reaberto; o dono edita e remove os itens.
    drop(router);
    let data_dir = temp.path().join("data");
    let router = atrium_server::build_router(test_config(&data_dir, &temp.path().join("ui")))
        .expect("router");
    for text in [Some("Alterada"), None] {
        let (mut state, revision) = read_state(&router, &owner).await;
        assert!(state.to_string().contains("private"), "{state}");
        let processes = state["processes"].as_array_mut().unwrap();
        let process = processes.iter_mut().find(|item| item["id"] == "p-comum");
        let process = process.unwrap();
        for list in ["tasks", "movements"] {
            let items = process[list].as_array_mut().unwrap();
            let index = items.iter().position(|item| item["scope"] == "private");
            match text {
                Some(text) => items[index.unwrap()]["title"] = json!(text),
                None => {
                    items.remove(index.unwrap());
                }
            }
        }
        write_state(&router, &owner, state, revision.as_deref()).await;
        let (mine, _) = read_state(&router, &owner).await;
        assert_eq!(mine.to_string().contains("Alterada"), text.is_some());
        assert_eq!(titles(&read_state(&router, &admin).await.0), common);
    }
}

async fn user_id(router: &axum::Router, who: &Session) -> String {
    let status = get(router, "/api/auth/status", Some(&who.cookie)).await;
    let id = status.json()["user"]["id"].as_str().map(str::to_string);
    id.expect("id")
}

/// Dado da beta.2 com itens sem id e ids repetidos, com as duas pessoas: ler
/// duas vezes, reiniciar, editar, excluir o pai e restaurar um backup.
#[tokio::test]
async fn dado_antigo_sem_id_segue_editavel_e_o_particular_nao_vira_comum() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, owner) = two_people(&temp).await;
    let (owner_id, admin_id) = (
        user_id(&router, &owner).await,
        user_id(&router, &admin).await,
    );
    let private = |title: &str, id: &str| json!({ "title": title, "scope": "private", "privateOwnerUserId": id });
    let list = json!([
        { "title": "Comum" }, { "title": "Comum" }, private("Minha", &owner_id),
        private("Do administrador", &admin_id),
        { "title": "Ligada", "processId": "p-meu" },
        { "id": "rep", "title": "Repetida um" }, { "id": "rep", "title": "Repetida dois" }
    ]);
    let mut parent = private("", &owner_id);
    parent["id"] = json!("p-meu");
    parent["client"] = json!("Particular");
    seed_old_state(
        &temp,
        &json!({ "schemaVersion": 12, "tasks": list,
            "processes": [parent, { "id": "p-1", "client": "Um", "tasks": list }],
            "contacts": [{ "id": "c-1", "name": "Contato", "notes": list }] }),
    );
    let open = || {
        let data_dir = temp.path().join("data");
        atrium_server::build_router(test_config(&data_dir, &temp.path().join("ui")))
            .expect("router")
    };

    let first = read_state(&router, &owner).await;
    assert_eq!(first, read_state(&router, &owner).await);
    drop(router);
    let router = open();
    assert_eq!(first, read_state(&router, &owner).await, "reiniciar");

    fn lists(state: &mut Value) -> Vec<&mut Vec<Value>> {
        let state = state.as_object_mut().unwrap();
        let mut out = Vec::new();
        for (name, value) in state.iter_mut() {
            match name.as_str() {
                "tasks" => out.push(value.as_array_mut().unwrap()),
                "processes" | "contacts" => {
                    for record in value.as_array_mut().unwrap() {
                        for (name, list) in record.as_object_mut().unwrap() {
                            if name == "tasks" || name == "notes" {
                                out.extend(list.as_array_mut());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        out
    }
    let titles = |mut state: Value| -> Vec<Vec<String>> {
        let lists = lists(&mut state).into_iter();
        lists
            .map(|list| {
                let ids: std::collections::BTreeSet<_> = list
                    .iter()
                    .map(|item| item["id"].as_str().unwrap())
                    .collect();
                assert_eq!(ids.len(), list.len(), "id único em cada lista");
                let titles = list
                    .iter()
                    .map(|item| item["title"].as_str().unwrap().into());
                let mut titles: Vec<String> = titles.collect();
                titles.sort();
                titles
            })
            .collect()
    };
    let three = |titles: &[&str]| vec![titles.iter().map(|t| t.to_string()).collect::<Vec<_>>(); 3];
    let admin_sees = [
        "Comum",
        "Comum",
        "Do administrador",
        "Repetida dois",
        "Repetida um",
    ];
    assert_eq!(
        titles(read_state(&router, &admin).await.0),
        three(&admin_sees)
    );

    let backup = support::post_json_step_up(
        &router,
        "/api/system/backups",
        &admin,
        "backup:create",
        &json!({}),
    )
    .await;

    // Sem id e editado junto com um comum: recusa, com e sem `office`.
    for scope in [None, Some("office")] {
        let (mut state, revision) = read_state(&router, &owner).await;
        for list in lists(&mut state) {
            for item in list.iter_mut() {
                if item["title"] == "Minha" || item["title"] == "Comum" {
                    let title = format!("{} sem id", item["title"].as_str().unwrap());
                    *item = json!({ "title": title });
                    if let Some(scope) = scope {
                        item["scope"] = json!(scope);
                    }
                }
            }
        }
        let refused = save_state(&router, &owner, state, revision.as_deref()).await;
        assert_eq!(refused.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            refused.json()["message"],
            "Recarregue os dados e tente de novo."
        );
    }

    // Com os ids lidos, o dono edita tudo e exclui o pai na mesma gravação.
    let (mut state, revision) = read_state(&router, &owner).await;
    let processes = state["processes"].as_array_mut().unwrap();
    processes.retain(|process| process["id"] != "p-meu");
    for list in lists(&mut state) {
        for item in list.iter_mut() {
            let title = format!("{} *", item["title"].as_str().unwrap());
            item["title"] = json!(title);
            let item = item.as_object_mut().unwrap();
            item.remove("processId");
            item.remove("scope");
            item.remove("privateOwnerUserId");
        }
        list.push(json!({ "title": "Novo" }));
    }
    write_state(&router, &owner, state, revision.as_deref()).await;
    let admin_sees = [
        "Comum *",
        "Comum *",
        "Do administrador",
        "Novo",
        "Repetida dois *",
        "Repetida um *",
    ];
    let owner_sees = [
        "Comum *",
        "Comum *",
        "Ligada *",
        "Minha *",
        "Novo",
        "Repetida dois *",
        "Repetida um *",
    ];
    drop(router);
    let router = open();
    for who in [&owner, &admin, &owner] {
        assert_eq!(
            titles(read_state(&router, &admin).await.0),
            three(&admin_sees)
        );
        assert_eq!(
            titles(read_state(&router, &owner).await.0),
            three(&owner_sees)
        );
        let (state, revision) = read_state(&router, who).await;
        write_state(&router, who, state, revision.as_deref()).await;
    }

    // O backup feito antes volta com os itens e os ids em ordem.
    assert!(backup.status.is_success(), "{}", backup.text());
    let name = backup.json()["backup"]["name"].clone();
    let restored = support::post_json_step_up(
        &router,
        "/api/system/backups/restore",
        &admin,
        "backup:restore",
        &json!({ "name": name }),
    )
    .await;
    assert_eq!(restored.status, StatusCode::OK, "{}", restored.text());
    let (state, revision) = read_state(&router, &owner).await;
    assert_eq!(state["tasks"], first.0["tasks"]);
    write_state(&router, &owner, state, revision.as_deref()).await;
}

/// A marca que a beta.2 calculava, sem `|ids|`, e a de agora, para conferir a conta.
async fn beta2_etag(router: &axum::Router, who: &Session, revision: &str) -> (String, String) {
    let status = get(router, "/api/auth/status", Some(&who.cookie)).await;
    let user = status.json()["user"].clone();
    let text = |name: &str| user[name].as_str().unwrap_or_default().to_string();
    let list = |name: &str| -> Vec<String> {
        serde_json::from_value(user[name].clone()).unwrap_or_default()
    };
    let is_principal = user["isPrincipal"] == true;
    let account = atrium_server::AuthUser {
        id: text("id"),
        username: text("username"),
        display_name: text("displayName"),
        email: text("email"),
        role: text("role"),
        oab: None,
        oab_uf: None,
        judicial_monitoring_enabled: false,
        workspace_id: text("workspaceId"),
        office_role_id: text("officeRoleId"),
        permissions: list("permissions"),
        is_principal,
        team_ids: list("teamIds"),
        mfa_enabled: false,
    };
    let session = atrium_server::SessionInfo {
        workspace_id: account.workspace_id.clone(),
        access_mode: "shadow".into(),
        office_role_id: account.office_role_id.clone(),
        permissions: account.permissions.clone(),
        is_principal,
        team_ids: account.team_ids.clone(),
        user: account,
        csrf_token: String::new(),
        expires_at_unix: 0,
    };
    let security = atrium_security::principal_tag(
        &session.workspace_id,
        &session.user.username,
        &session.access_mode,
        &session.office_role_id,
        is_principal,
        &session.team_ids,
        &session.permissions,
    );
    let principal = atrium_server::app::principal_context_from_session(&session, 0).principal_tag();
    (
        atrium_security::state_etag(revision, &format!("{security}|{principal}")),
        atrium_security::state_etag(revision, &format!("{security}|ids|{principal}")),
    )
}

/// Página aberta antes de todo item ter id: lê tudo de novo e não grava por cima.
#[tokio::test]
async fn etag_da_beta2_faz_ler_de_novo_antes_de_gravar() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    seed_old_state(
        &temp,
        &json!({ "schemaVersion": 12, "dataVersion": 12, "tasks": [{ "title": "Sem id" }] }),
    );
    let read = |who: &Session, etag: String| {
        let (router, cookie) = (router.clone(), who.cookie.clone());
        async move {
            let headers = [
                ("cookie", cookie.as_str()),
                ("if-none-match", etag.as_str()),
            ];
            support::get_with_headers(&router, "/api/state", &headers).await
        }
    };
    let first = read(&admin, String::new()).await;
    assert_eq!(first.status, StatusCode::OK);
    let current = first.header("etag").expect("etag").to_string();
    let body = first.json();
    let revision = body["revision"].as_str().expect("revisão");
    let (old, expected) = beta2_etag(&router, &admin, revision).await;
    assert_eq!(current, expected, "a conta do teste é a do servidor");

    assert_eq!(
        read(&admin, current.clone()).await.status,
        StatusCode::NOT_MODIFIED
    );
    let again = read(&admin, old.clone()).await;
    assert_eq!(again.status, StatusCode::OK);
    assert!(again.json()["state"]["tasks"][0]["id"].is_string());
    assert_eq!(read(&other, current.clone()).await.status, StatusCode::OK);

    for (etag, status) in [(old, StatusCode::CONFLICT), (current, StatusCode::OK)] {
        let headers = [
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("if-match".to_string(), etag),
        ];
        let sent = serde_json::to_vec(&json!({ "state": body["state"] })).expect("json");
        let saved = support::send(&router, "POST", "/api/state", &headers, sent).await;
        assert_eq!(saved.status, status, "{}", saved.text());
    }
}

/// O arquivo segue o processo pelo id, sem distinguir caixa.
#[tokio::test]
async fn arquivo_segue_o_processo_mesmo_com_o_id_em_outra_caixa() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (router, admin, other) = two_people(&temp).await;
    let (_, revision) = read_state(&router, &other).await;
    let state = json!({ "schemaVersion": 12, "processes": [
        { "id": "p-meu", "client": "Cliente", "scope": "private" },
        { "id": "p-comum", "client": "Cliente" }
    ] });
    write_state(&router, &other, state, revision.as_deref()).await;
    for id in ["P-MEU", "P-COMUM"] {
        let upload = post_json(
            &router,
            "/api/documents",
            Some(&other.cookie),
            Some(&other.csrf),
            &json!({
                "name": format!("arquivo-{id}.txt"), "mimeType": "text/plain", "processId": id,
                "contentBase64": STANDARD.encode(b"texto sintetico")
            }),
        )
        .await;
        assert_eq!(upload.status, StatusCode::CREATED, "{}", upload.text());
    }
    let seen = get(&router, "/api/documents", Some(&admin.cookie)).await;
    assert!(!seen.text().contains("arquivo-P-MEU"), "{}", seen.text());

    // Reenviar o processo com o id em outra caixa não é excluí-lo.
    let (mut state, revision) = read_state(&router, &other).await;
    for process in state["processes"].as_array_mut().unwrap() {
        process["id"] = json!(process["id"].as_str().unwrap().to_uppercase());
    }
    write_state(&router, &other, state, revision.as_deref()).await;
    let list = "/api/documents?processId=p-comum";
    let linked = get(&router, list, Some(&other.cookie)).await;
    assert!(
        linked.text().contains("arquivo-P-COMUM"),
        "{}",
        linked.text()
    );
}
