//! Servidor real: privacidade financeira entre dois usuários e recusa direta.
mod support;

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
