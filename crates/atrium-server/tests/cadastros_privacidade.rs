//! Servidor real: privacidade financeira entre dois usuários e recusa direta.
mod support;

use axum::http::StatusCode;
use serde_json::json;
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
