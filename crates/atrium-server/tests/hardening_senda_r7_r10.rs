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

    let invite = support::post_json_step_up(
        &env.router,
        "/api/admin/invites",
        &admin,
        "admin:users",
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

#[tokio::test]
async fn class4_step_up_obrigatorio_escopo_e_anti_replay_nas_6_rotas_sensiveis() {
    let env = env_without_static();
    let admin = setup_admin(&env.router).await;

    // 1. POST /api/admin/invites (admin:users)
    let invite_payload = json!({
        "email": "membro.stepup@example.test",
        "role": "associate"
    });
    let no_su = post_json(
        &env.router,
        "/api/admin/invites",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &invite_payload,
    )
    .await;
    assert_eq!(no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(no_su.json()["code"], "STEP_UP_REQUIRED");

    let wrong_scope = support::issue_step_up(&env.router, &admin, "backup:create").await;
    let bad_scope = support::post_json_with_step_up(
        &env.router,
        "/api/admin/invites",
        &admin,
        &wrong_scope,
        &invite_payload,
    )
    .await;
    assert_eq!(bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let inv_token_su = support::issue_step_up(&env.router, &admin, "admin:users").await;
    let inv_ok = support::post_json_with_step_up(
        &env.router,
        "/api/admin/invites",
        &admin,
        &inv_token_su,
        &invite_payload,
    )
    .await;
    assert_eq!(inv_ok.status, StatusCode::CREATED, "{}", inv_ok.text());
    let invite_token = inv_ok.json()["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_string();

    let inv_replay = support::post_json_with_step_up(
        &env.router,
        "/api/admin/invites",
        &admin,
        &inv_token_su,
        &json!({ "email": "outro@example.test", "role": "associate" }),
    )
    .await;
    assert_eq!(inv_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(inv_replay.json()["code"], "STEP_UP_REQUIRED");

    // Aceita convite para obter user_id alvo das rotas de status e papel.
    let accept = post_json(
        &env.router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite_token,
            "username": "membro_su",
            "displayName": "Membro StepUp",
            "email": "membro.stepup@example.test",
            "password": "SenhaMembro#2026!"
        }),
    )
    .await;
    assert_eq!(accept.status, StatusCode::CREATED, "{}", accept.text());
    let member_id = accept.json()["user"]["id"]
        .as_str()
        .expect("user.id")
        .to_string();

    // 2. POST /api/admin/users/{id}/role (admin:users)
    let role_uri = format!("/api/admin/users/{member_id}/role");
    let role_payload = json!({ "role": "partner" });
    let role_no_su = post_json(
        &env.router,
        &role_uri,
        Some(&admin.cookie),
        Some(&admin.csrf),
        &role_payload,
    )
    .await;
    assert_eq!(role_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(role_no_su.json()["code"], "STEP_UP_REQUIRED");

    let role_bad_scope = support::post_json_with_step_up(
        &env.router,
        &role_uri,
        &admin,
        &wrong_scope,
        &role_payload,
    )
    .await;
    assert_eq!(role_bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(role_bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let role_su = support::issue_step_up(&env.router, &admin, "admin:users").await;
    let role_ok =
        support::post_json_with_step_up(&env.router, &role_uri, &admin, &role_su, &role_payload)
            .await;
    assert_eq!(role_ok.status, StatusCode::OK, "{}", role_ok.text());

    let role_replay = support::post_json_with_step_up(
        &env.router,
        &role_uri,
        &admin,
        &role_su,
        &json!({ "role": "associate" }),
    )
    .await;
    assert_eq!(role_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(role_replay.json()["code"], "STEP_UP_REQUIRED");

    // 3. POST /api/admin/users/{id}/status (admin:users)
    let status_uri = format!("/api/admin/users/{member_id}/status");
    let status_payload = json!({ "status": "suspended" });
    let status_no_su = post_json(
        &env.router,
        &status_uri,
        Some(&admin.cookie),
        Some(&admin.csrf),
        &status_payload,
    )
    .await;
    assert_eq!(status_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(status_no_su.json()["code"], "STEP_UP_REQUIRED");

    let status_bad_scope = support::post_json_with_step_up(
        &env.router,
        &status_uri,
        &admin,
        &wrong_scope,
        &status_payload,
    )
    .await;
    assert_eq!(status_bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(status_bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let status_su = support::issue_step_up(&env.router, &admin, "admin:users").await;
    let status_ok = support::post_json_with_step_up(
        &env.router,
        &status_uri,
        &admin,
        &status_su,
        &status_payload,
    )
    .await;
    assert_eq!(status_ok.status, StatusCode::OK, "{}", status_ok.text());

    let status_replay = support::post_json_with_step_up(
        &env.router,
        &status_uri,
        &admin,
        &status_su,
        &json!({ "status": "active" }),
    )
    .await;
    assert_eq!(status_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(status_replay.json()["code"], "STEP_UP_REQUIRED");

    // 4. POST & DELETE /api/judicial/credentials (vault:write)
    let cred_payload = json!({
        "portal": "pje",
        "label": "Credencial StepUp",
        "holderName": "Advogada StepUp",
        "oabNumber": "123456",
        "oabUf": "SP",
        "totpSecret": "JBSWY3DPEHPK3PXP"
    });
    let cred_no_su = post_json(
        &env.router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &cred_payload,
    )
    .await;
    assert_eq!(cred_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(cred_no_su.json()["code"], "STEP_UP_REQUIRED");

    let cred_bad_scope = support::post_json_with_step_up(
        &env.router,
        "/api/judicial/credentials",
        &admin,
        &wrong_scope,
        &cred_payload,
    )
    .await;
    assert_eq!(cred_bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(cred_bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let vault_su = support::issue_step_up(&env.router, &admin, "vault:write").await;
    let cred_ok = support::post_json_with_step_up(
        &env.router,
        "/api/judicial/credentials",
        &admin,
        &vault_su,
        &cred_payload,
    )
    .await;
    assert_eq!(cred_ok.status, StatusCode::CREATED, "{}", cred_ok.text());
    let cred_id = cred_ok.json()["credential"]["id"]
        .as_str()
        .expect("credential.id")
        .to_string();

    let cred_replay = support::post_json_with_step_up(
        &env.router,
        "/api/judicial/credentials",
        &admin,
        &vault_su,
        &cred_payload,
    )
    .await;
    assert_eq!(cred_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(cred_replay.json()["code"], "STEP_UP_REQUIRED");

    let del_uri = format!("/api/judicial/credentials/{cred_id}");
    let del_no_su = support::send(
        &env.router,
        "DELETE",
        &del_uri,
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(del_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(del_no_su.json()["code"], "STEP_UP_REQUIRED");

    let del_bad_scope =
        support::delete_with_step_up(&env.router, &del_uri, &admin, &wrong_scope).await;
    assert_eq!(del_bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(del_bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let del_su = support::issue_step_up(&env.router, &admin, "vault:write").await;
    let del_ok = support::delete_with_step_up(&env.router, &del_uri, &admin, &del_su).await;
    assert_eq!(del_ok.status, StatusCode::OK, "{}", del_ok.text());

    let del_replay = support::delete_with_step_up(&env.router, &del_uri, &admin, &del_su).await;
    assert_eq!(del_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(del_replay.json()["code"], "STEP_UP_REQUIRED");

    // 5. POST /api/system/backups (backup:create)
    let saved = save_state(
        &env.router,
        &admin,
        json!({
            "schemaVersion": SCHEMA_VERSION,
            "dataVersion": SCHEMA_VERSION,
            "tasks": []
        }),
        None,
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK);

    let bkp_no_su = post_json(
        &env.router,
        "/api/system/backups",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(bkp_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(bkp_no_su.json()["code"], "STEP_UP_REQUIRED");

    let wrong_bkp_scope = support::issue_step_up(&env.router, &admin, "admin:users").await;
    let bkp_bad_scope = support::post_json_with_step_up(
        &env.router,
        "/api/system/backups",
        &admin,
        &wrong_bkp_scope,
        &json!({}),
    )
    .await;
    assert_eq!(bkp_bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(bkp_bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let bkp_ok = support::post_json_with_step_up(
        &env.router,
        "/api/system/backups",
        &admin,
        &wrong_scope, // backup:create emitido acima e ainda não consumido
        &json!({}),
    )
    .await;
    assert_eq!(bkp_ok.status, StatusCode::CREATED, "{}", bkp_ok.text());

    let bkp_replay = support::post_json_with_step_up(
        &env.router,
        "/api/system/backups",
        &admin,
        &wrong_scope,
        &json!({}),
    )
    .await;
    assert_eq!(bkp_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(bkp_replay.json()["code"], "STEP_UP_REQUIRED");

    // 6. POST /api/auth/password/change (account:password)
    let new_pwd = "Nova-Senha-StepUp-2026!";
    let pwd_payload = json!({
        "currentPassword": support::PASSWORD,
        "newPassword": new_pwd
    });
    let pwd_no_su = post_json(
        &env.router,
        "/api/auth/password/change",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &pwd_payload,
    )
    .await;
    assert_eq!(pwd_no_su.status, StatusCode::FORBIDDEN);
    assert_eq!(pwd_no_su.json()["code"], "STEP_UP_REQUIRED");

    let pwd_bad_scope = support::post_json_with_step_up(
        &env.router,
        "/api/auth/password/change",
        &admin,
        &wrong_bkp_scope,
        &pwd_payload,
    )
    .await;
    assert_eq!(pwd_bad_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(pwd_bad_scope.json()["code"], "STEP_UP_REQUIRED");

    let pwd_su = support::issue_step_up(&env.router, &admin, "account:password").await;
    let pwd_ok = support::post_json_with_step_up(
        &env.router,
        "/api/auth/password/change",
        &admin,
        &pwd_su,
        &pwd_payload,
    )
    .await;
    assert_eq!(pwd_ok.status, StatusCode::OK, "{}", pwd_ok.text());

    // A troca de senha emite sessão nova; a prova já consumida continua inválida nela.
    let rotated = support::session_from(&pwd_ok);
    let pwd_replay = support::post_json_with_step_up(
        &env.router,
        "/api/auth/password/change",
        &rotated,
        &pwd_su,
        &json!({
            "currentPassword": new_pwd,
            "newPassword": "Outra-Senha-StepUp-2026!"
        }),
    )
    .await;
    assert_eq!(pwd_replay.status, StatusCode::FORBIDDEN);
    assert_eq!(pwd_replay.json()["code"], "STEP_UP_REQUIRED");
}
