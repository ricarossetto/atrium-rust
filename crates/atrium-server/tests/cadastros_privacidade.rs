//! Servidor real: privacidade financeira entre dois usuários e recusa direta.
mod support;

use axum::http::StatusCode;
use serde_json::json;
use support::{get, post_json, save_state, setup_admin, test_config, Session};

const OTHER_PASSWORD: &str = "Senha-Leitura-2026!";

async fn invite_finance_reader(router: &axum::Router, admin: &Session) -> Session {
    let invite = support::post_json_step_up(
        router,
        "/api/admin/invites",
        admin,
        "admin:users",
        &json!({ "email": "leitura@example.test", "role": "finance" }),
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

#[tokio::test]
async fn dois_usuarios_nao_compartilham_lancamento_privado_aninhado() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data");
    let router = atrium_server::build_router(test_config(&data_dir, &temp.path().join("ui")))
        .expect("router");
    let admin = setup_admin(&router).await;
    let reader = invite_finance_reader(&router, &admin).await;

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
    if preserved.status == StatusCode::OK {
        let admin_after = get(&router, "/api/state", Some(&admin.cookie)).await;
        assert!(
            admin_after.text().contains("exp-proc-privada"),
            "salvar o processo visível não pode apagar o lançamento oculto"
        );
        assert!(
            admin_after.text().contains("exp-contact-privada"),
            "salvar o contato visível não pode apagar o lançamento oculto"
        );
    } else {
        assert_eq!(
            preserved.status,
            StatusCode::FORBIDDEN,
            "{}",
            preserved.text()
        );
        let admin_after = get(&router, "/api/state", Some(&admin.cookie)).await;
        assert!(admin_after.text().contains("exp-proc-privada"));
        assert!(admin_after.text().contains("exp-contact-privada"));
    }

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
