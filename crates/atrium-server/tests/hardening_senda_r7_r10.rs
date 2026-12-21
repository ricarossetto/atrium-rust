mod support;

use std::time::Instant;

use atrium_server::SCHEMA_VERSION;
use axum::http::StatusCode;
use serde_json::json;

use support::{env_without_static, get, get_with_headers, post_json, save_state, setup_admin};

#[tokio::test]
async fn class2_http_calculations_run_bloqueia_dos_civel_e_tempo_contribuicao_rapidamente() {
    let env = env_without_static();
    let admin = setup_admin(&env.router).await;

    let payloads = [
        json!({
            "kind": "civel",
            "input": {
                "atualizacaoAte": "2026-01-01",
                "itens": [{
                    "id": "1",
                    "especie": "debito",
                    "data": "2020-01-01",
                    "valor": "1000",
                    "incideJuros": true
                }],
                "correcao": { "tipo": "sem" },
                "juros": {
                    "tipo": "percentual-fixo",
                    "percentual": "1000000",
                    "capitalizacao": "composto"
                }
            }
        }),
        json!({
            "kind": "civel",
            "input": {
                "atualizacaoAte": "9999-12-31",
                "itens": [{
                    "id": "1",
                    "especie": "debito",
                    "data": "0001-01-01",
                    "valor": "1000",
                    "incideJuros": true
                }],
                "correcao": { "tipo": "sem" },
                "juros": {
                    "tipo": "percentual-fixo",
                    "percentual": "1",
                    "capitalizacao": "composto"
                }
            }
        }),
        json!({
            "kind": "tempo_contribuicao",
            "input": {
                "vinculos": [{
                    "tipo": "empregado",
                    "inicio": "0001-01-01",
                    "fim": "9999-12-31"
                }]
            }
        }),
    ];

    for payload in payloads {
        let start = Instant::now();
        let resp = post_json(
            &env.router,
            "/api/calculations/run",
            Some(&admin.cookie),
            Some(&admin.csrf),
            &payload,
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "esperado HTTP 400 para payload DoS, recebido {}: {}",
            resp.status,
            resp.text()
        );
        assert!(
            start.elapsed().as_millis() < 500,
            "resposta DoS demorou {} ms",
            start.elapsed().as_millis()
        );
    }
}

#[tokio::test]
async fn class6_api_state_emite_no_store_em_200_e_304_mantendo_etag() {
    let env = env_without_static();
    let admin = setup_admin(&env.router).await;

    let saved = save_state(
        &env.router,
        &admin,
        json!({
            "schemaVersion": SCHEMA_VERSION,
            "dataVersion": SCHEMA_VERSION,
            "settings": { "officeName": "Escritório Cache Hardening" },
            "tasks": []
        }),
        None,
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK);

    let first = get(&env.router, "/api/state", Some(&admin.cookie)).await;
    assert_eq!(first.status, StatusCode::OK);
    let cc_200 = first.header("cache-control").unwrap_or_default();
    assert!(
        cc_200.contains("no-store"),
        "GET /api/state 200 deve conter no-store, veio: {cc_200}"
    );
    let etag = first.header("etag").expect("ETag presente").to_string();

    let not_mod = get_with_headers(
        &env.router,
        "/api/state",
        &[("cookie", &admin.cookie), ("if-none-match", &etag)],
    )
    .await;
    assert_eq!(not_mod.status, StatusCode::NOT_MODIFIED);
    let cc_304 = not_mod.header("cache-control").unwrap_or_default();
    assert!(
        cc_304.contains("no-store"),
        "GET /api/state 304 deve conter no-store, veio: {cc_304}"
    );
}

#[tokio::test]
async fn class8_intern_nao_trata_publicacao_via_post_api_state_recebe_403() {
    let env = env_without_static();
    let admin = setup_admin(&env.router).await;

    let invite = post_json(
        &env.router,
        "/api/admin/invites",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "email": "estagiario@example.test",
            "role": "collaborator",
            "officeRoleId": "intern"
        }),
    )
    .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{}", invite.text());
    let token = invite.json()["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_string();

    let pass = "SenhaEstagiario#2026!";
    let accept = post_json(
        &env.router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": token,
            "username": "estagiario1",
            "displayName": "Estagiário Teste",
            "email": "estagiario@example.test",
            "password": pass
        }),
    )
    .await;
    assert_eq!(accept.status, StatusCode::CREATED, "{}", accept.text());
    let intern_id = accept.json()["user"]["id"]
        .as_str()
        .expect("user.id")
        .to_string();

    let login = post_json(
        &env.router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "estagiario1", "password": pass }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    let intern = support::Session {
        cookie: login.session_cookie(),
        csrf: login.json()["csrfToken"]
            .as_str()
            .expect("csrfToken")
            .to_string(),
    };

    let seed = save_state(
        &env.router,
        &admin,
        json!({
            "schemaVersion": SCHEMA_VERSION,
            "dataVersion": SCHEMA_VERSION,
            "processes": [{
                "id": "proc-int-1",
                "number": "0001234-56.2025.8.26.0100",
                "responsibleUserIds": [intern_id]
            }],
            "intimations": [{
                "id": "int-1",
                "processId": "proc-int-1",
                "title": "Intimação DJE",
                "treatmentStatus": "untreated"
            }]
        }),
        None,
    )
    .await;
    assert_eq!(seed.status, StatusCode::OK, "{}", seed.text());

    let intern_get = get(&env.router, "/api/state", Some(&intern.cookie)).await;
    assert_eq!(intern_get.status, StatusCode::OK);
    let intern_rev = intern_get.json()["revision"]
        .as_str()
        .expect("revision")
        .to_string();
    let mut intern_state = intern_get.json()["state"].clone();
    intern_state["intimations"][0]["treatmentStatus"] = json!("treated");

    let forbidden = save_state(&env.router, &intern, intern_state, Some(&intern_rev)).await;
    assert_eq!(
        forbidden.status,
        StatusCode::FORBIDDEN,
        "intern não pode tratar publicação via POST /api/state: {}",
        forbidden.text()
    );

    let after = get(&env.router, "/api/state", Some(&admin.cookie)).await;
    assert_eq!(after.status, StatusCode::OK);
    assert_eq!(
        after.json()["state"]["intimations"][0]["treatmentStatus"],
        "untreated",
        "estado deve permanecer intacto após tentativa não autorizada"
    );

    let admin_rev = after.json()["revision"]
        .as_str()
        .expect("revision")
        .to_string();
    let mut admin_state = after.json()["state"].clone();
    admin_state["intimations"][0]["treatmentStatus"] = json!("treated");
    let ok_admin = save_state(&env.router, &admin, admin_state, Some(&admin_rev)).await;
    assert_eq!(ok_admin.status, StatusCode::OK, "{}", ok_admin.text());
}
