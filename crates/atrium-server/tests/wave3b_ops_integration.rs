//! Testes de integração ponta a ponta da Onda 3B-1:
//! - Backups e restauração com RBAC + step-up `backup:restore` (uso único);
//! - Importação CNIS (texto/CSV/XLSX/PDF) e `/api/calculations/run`;
//! - Busca global com projeção estrita por principal (zero vazamento);
//! - Fila durável de coleta (`dryRun: true` offline), comunicações, documentos
//!   cifrados (`0600`) e isolamento de workspaces.

mod support;

use std::fs;
use std::path::Path;
use std::sync::Arc;

use atrium_security::EncryptionKey;
use atrium_server::{
    build_router, build_router_with_ports, CoreStateValidator, SecurityAuthService,
    StateRepository, StorageStateRepository, SystemClock,
};
use atrium_storage::{
    CollectorPortal, CollectorQueueStore, CommunicationSource, CommunicationsStore,
    NewCommunication, WorkspaceRegistry,
};
use axum::http::StatusCode;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use support::{
    get, post_json, save_state, send, setup_admin, test_config, Session, PASSWORD,
    TEST_ENCRYPTION_KEY, USERNAME,
};

const PDF_BASE64: &str = "JVBERi0xLjQKJeLjz9MKMSAwIG9iago8PCAvVHlwZSAvQ2F0YWxvZyAvUGFnZXMgMiAwIFIgPj4KZW5kb2JqCjIgMCBvYmoKPDwgL1R5cGUgL1BhZ2VzIC9LaWRzIFs0IDAgUl0gL0NvdW50IDEgPj4KZW5kb2JqCjMgMCBvYmoKPDwgL1R5cGUgL0ZvbnQgL1N1YnR5cGUgL1R5cGUxIC9CYXNlRm9udCAvSGVsdmV0aWNhID4+CmVuZG9iago0IDAgb2JqCjw8IC9UeXBlIC9QYWdlIC9QYXJlbnQgMiAwIFIgL01lZGlhQm94IFswIDAgNjEyIDc5Ml0gL1Jlc291cmNlcyA8PCAvRm9udCA8PCAvRjEgMyAwIFIgPj4gPj4gL0NvbnRlbnRzIDUgMCBSID4+CmVuZG9iago1IDAgb2JqCjw8IC9MZW5ndGggODI5ID4+CnN0cmVhbQpCVAovRjEgMTIgVGYKNzIgNzIwIFRkCihFeHRyYXRvIFByZXZpZGVuY2lhcmlvIENOSVMgZml4dHVyZSBzaW50ZXRpY2EpIFRqCjAgLTE0IFRkCihFbXByZXNhIEV4ZW1wbG8gQWxmYSBMdGRhIDAxLzIwMjQgMS4yMzQsNTYgUEVYVCkgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKMCAtMTQgVGQKKGRlIGRhIGRvIGRhcyBkb3MgZW1wcmVzYSBiZW5lZmljaW8gY29udHJpYnVpY2FvIHJlbXVuZXJhY2FvIHJlbGFjb2VzIHByZXZpZGVuY2lhcmlhcyBzZWd1cmFkbyBjb21wZXRlbmNpYSBpbmRpY2Fkb3IgdmluY3VsbykgVGoKRVQKCmVuZHN0cmVhbQplbmRvYmoKeHJlZgowIDYKMDAwMDAwMDAwMCA2NTUzNSBmIAowMDAwMDAwMDE1IDAwMDAwIG4gCjAwMDAwMDAwNjQgMDAwMDAgbiAKMDAwMDAwMDEyMSAwMDAwMCBuIAowMDAwMDAwMTkxIDAwMDAwIG4gCjAwMDAwMDAzMTcgMDAwMDAgbiAKdHJhaWxlcgo8PCAvU2l6ZSA2IC9Sb290IDEgMCBSID4+CnN0YXJ0eHJlZgoxMTk3CiUlRU9GCg==";

const XLSX_MODELO: &str = "UEsDBBQAAAAIABljkl1uYbgN/gAAAC0CAAATAAAAW0NvbnRlbnRfVHlwZXNdLnhtbK2RzU7DMBCEX8XytYqdckAIJe2BnyNwKA+w2JvEiv/kdUv69jhp4YAKXDit7JnZb2Q328lZdsBEJviWr0XNGXoVtPF9y193j9UNZ5TBa7DBY8uPSHy7aXbHiMRK1lPLh5zjrZSkBnRAIkT0RelCcpDLMfUyghqhR3lV19dSBZ/R5yrPO/imuccO9jazh6lcn3oktMTZ3ck4s1oOMVqjIBddHrz+RqnOBFGSi4cGE2lVDFxeJMzKz4Bz7rk8TDIa2Quk/ASuuORk5XtI41sIo/h9yYWWoeuMQh3U3pWIoJgQNA2I2VmxTOHA+NXf/MVMchnrfy7ytf+zh1y+e/MBUEsDBBQAAAAIABljkl2Y2uuLrgAAACcBAAALAAAAX3JlbHMvLnJlbHONz8EOgjAMBuBXWXqXgQdjDIOLMeFq8AHmVgYB1mWbCm/vjmI8eGz69/vTsl7miT3Rh4GsgCLLgaFVpAdrBNzay+4ILERptZzIooAVA9RVecVJxnQS+sEFlgwbBPQxuhPnQfU4y5CRQ5s2HflZxjR6w51UozTI93l+4P7TgK3JGi3AN7oA1q4O/7Gp6waFZ1KPGW38UfGVSLL0BqOAZeIv8uOdaMwSCrwq+ebB6g1QSwMEFAAAAAgAGWOSXZLihaK/AAAAHgEAAA8AAAB4bC93b3JrYm9vay54bWyNj7tuwzAMRX9F4N7I7hAUhu0sRYFsHdoPYC06EiKRBqn08fdVm2bvxBfu4b3j4bNk905qSXiCfteBI14kJD5N8PrydPcAzipywCxME3yRwWEeP0TPbyJn1+RsE8Rat8F7WyIVtJ1sxO2yihasbdSTt00Jg0WiWrK/77q9L5gYroRB/8OQdU0LPcpyKcT1ClHKWJt5i2kzmMffD/ZXHWNppp8zcsoR+5blZ30MLSo4HVJr9Bh68PPob0p/Czd/A1BLAwQUAAAACAAZY5JdWv2Ca7EAAAAoAQAAGgAAAHhsL19yZWxzL3dvcmtib29rLnhtbC5yZWxzjc/JCsJADAbgVxlyt2k9iEinXkToVeoDDNN0oZ2Fybj07R08iAUPnkLyky+kPD7NLO4UeHRWQpHlIMhq1462l3Btzps9CI7Ktmp2liQsxHCsygvNKqYVHkbPIhmWJQwx+gMi64GM4sx5sinpXDAqpjb06JWeVE+4zfMdhm8D1qaoWwmhbgsQzeLpH9t13ajp5PTNkI0/TuDDhYkHophQFXqKEj4jxncpsqQCViWuPqxeUEsDBBQAAAAIABljkl3zq0rsjgEAAHYFAAAYAAAAeGwvd29ya3NoZWV0cy9zaGVldDEueG1sldTdatswFMDx+z2F0HVjfSQdo9gu+fBgY5SwttBbYZ8kYpZkJG3NnmcXhb5GXqxKwpZSdMJ6YbAt/4/NT+Dyemt68gt80M5WVBScErCt67RdV/T+7vPoEyUhKtup3lmo6G8I9Lr+UD46/yNsACJJA2yo6CbG4Yqx0G7AqFC4AWxaWTlvVEyXfs3C4EF1h8j0THL+kRmlLU3TOm3A7j+BeFhVdCqumkvK0sLh6YWKKp1790h8+sZ90O7PpoKSWFFte23hNnpalzrUZaznzgwQd8+21apksS7Z/j5r/4YzLPwO5qcFr3ZPuz8uV87RV94sv+aCBRY0JnGsVed8Lmuw7IvtdJupWNI5GcmTkUQGcZG2QE6yPFgjC875BedZGSwSohDHg6VajITIOmH5wSko0mzBDL0j036lyLfYZTe2waac1RqftMaYlsS1sOasFhb9pxaWv08Lm3JWa3LSmmBaY1wLa2RxiWuhkSzk8ThqSZnVwvK3WjOIitwW0yKrhU1ZNg93eTH2+vfF/v0y6xdQSwECFAMUAAAACAAZY5JdbmG4Df4AAAAtAgAAEwAAAAAAAAAAAAAAgAEAAAAAW0NvbnRlbnRfVHlwZXNdLnhtbFBLAQIUAxQAAAAIABljkl2Y2uuLrgAAACcBAAALAAAAAAAAAAAAAACAAS8BAABfcmVscy8ucmVsc1BLAQIUAxQAAAAIABljkl2S4oWivwAAAB4BAAAPAAAAAAAAAAAAAACAAQYCAAB4bC93b3JrYm9vay54bWxQSwECFAMUAAAACAAZY5JdWv2Ca7EAAAAoAQAAGgAAAAAAAAAAAAAAgAHyAgAAeGwvX3JlbHMvd29ya2Jvb2sueG1sLnJlbHNQSwECFAMUAAAACAAZY5Jd86tK7I4BAAB2BQAAGAAAAAAAAAAAAAAAgAHbAwAAeGwvd29ya3NoZWV0cy9zaGVldDEueG1sUEsFBgAAAAAFAAUARQEAAJ8FAAAAAA==";

const COLLAB_PASSWORD: &str = "Senha-Colab-2026!";

fn build_real_env() -> (tempfile::TempDir, std::path::PathBuf, Router) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let config = test_config(&data_dir, &static_dir);
    let router = build_router(config).expect("build_router");
    (temp, data_dir, router)
}

async fn invite_and_login_user(
    router: &Router,
    admin: &Session,
    email: &str,
    username: &str,
    role: &str,
) -> (String, Session) {
    invite_and_login_user_with_office_role(router, admin, email, username, role, None).await
}

async fn invite_and_login_user_with_office_role(
    router: &Router,
    admin: &Session,
    email: &str,
    username: &str,
    role: &str,
    office_role_id: Option<&str>,
) -> (String, Session) {
    let mut payload = json!({
        "email": email,
        "role": role,
    });
    if let Some(office) = office_role_id {
        payload["officeRoleId"] = json!(office);
    }
    let invite_resp =
        support::post_json_step_up(router, "/api/admin/invites", admin, "admin:users", &payload)
            .await;
    assert_eq!(
        invite_resp.status,
        StatusCode::CREATED,
        "convite falhou: {}",
        invite_resp.text()
    );
    let invite_token = invite_resp.json()["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_string();

    let accept_resp = post_json(
        router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite_token,
            "username": username,
            "displayName": format!("Usuário {username}"),
            "email": email,
            "password": COLLAB_PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        accept_resp.status,
        StatusCode::CREATED,
        "aceite de convite falhou: {}",
        accept_resp.text()
    );
    let user_id = accept_resp.json()["user"]["id"]
        .as_str()
        .expect("user.id")
        .to_string();

    let login_resp = post_json(
        router,
        "/api/auth/login",
        None,
        None,
        &json!({
            "username": username,
            "password": COLLAB_PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        login_resp.status,
        StatusCode::OK,
        "login falhou: {}",
        login_resp.text()
    );
    let csrf = login_resp.json()["csrfToken"]
        .as_str()
        .expect("csrfToken")
        .to_string();
    (
        user_id,
        Session {
            cookie: login_resp.session_cookie(),
            csrf,
        },
    )
}

async fn issue_step_up(router: &Router, session: &Session, scope: &str) -> String {
    let resp = post_json(
        router,
        "/api/auth/step-up",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({
            "scope": scope,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "step-up {scope} falhou: {}",
        resp.text()
    );
    resp.json()["stepUpToken"]
        .as_str()
        .expect("stepUpToken")
        .to_string()
}

#[cfg(unix)]
fn assert_mode_0600(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "esperava 0600 em {}, obteve {mode:o}",
        path.display()
    );
}

fn minimal_state(marker: &str) -> Value {
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "processes": [
            {
                "id": "proc-1",
                "title": marker,
                "number": "5001234-12.2024.4.04.7100",
                "client": "Cliente Sintético",
                "court": "TRF4"
            }
        ],
        "contacts": [],
        "tasks": [],
        "publications": [],
        "intimations": [],
        "agenda": [],
        "calculations": []
    })
}

#[tokio::test]
async fn backups_listar_criar_e_restaurar_com_step_up_de_uso_unico() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let (_, collab) = invite_and_login_user(
        &router,
        &admin,
        "colab@example.test",
        "colab",
        "collaborator",
    )
    .await;

    // Sem autenticação -> 401.
    let unauth = get(&router, "/api/system/backups", None).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    // Colaborador não-admin -> 403 em listar, criar e restaurar.
    assert_eq!(
        get(&router, "/api/system/backups", Some(&collab.cookie))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_json(
            &router,
            "/api/system/backups",
            Some(&collab.cookie),
            Some(&collab.csrf),
            &json!({})
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Grava estado v1 e cria backup.
    let saved_v1 = save_state(&router, &admin, minimal_state("Versão Original"), None).await;
    assert_eq!(saved_v1.status, StatusCode::OK, "{}", saved_v1.text());
    let rev_v1 = saved_v1.json()["revision"]
        .as_str()
        .expect("rev_v1")
        .to_string();

    // Criar backup sem step-up -> 403 STEP_UP_REQUIRED.
    let created_no_step_up = post_json(
        &router,
        "/api/system/backups",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(created_no_step_up.status, StatusCode::FORBIDDEN);
    assert_eq!(created_no_step_up.json()["code"], "STEP_UP_REQUIRED");

    let backup_create_token = issue_step_up(&router, &admin, "backup:create").await;
    let created = support::post_json_with_step_up(
        &router,
        "/api/system/backups",
        &admin,
        &backup_create_token,
        &json!({}),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    // Reuso do mesmo token de step-up -> 403 (anti-replay).
    let replay_create = support::post_json_with_step_up(
        &router,
        "/api/system/backups",
        &admin,
        &backup_create_token,
        &json!({}),
    )
    .await;
    assert_eq!(replay_create.status, StatusCode::FORBIDDEN);
    assert_eq!(replay_create.json()["code"], "STEP_UP_REQUIRED");
    let created_json = created.json();
    assert_eq!(created_json["ok"], true);
    let backup_name = created_json["backup"]["name"]
        .as_str()
        .expect("backup.name")
        .to_string();
    assert!(backup_name.ends_with(".atrium-backup"));
    assert!(created_json["backup"]["sizeBytes"].as_u64().unwrap_or(0) > 0);
    #[cfg(unix)]
    assert_mode_0600(&data_dir.join("backups").join(&backup_name));

    let listed = get(&router, "/api/system/backups", Some(&admin.cookie)).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(listed.json()["backups"]
        .as_array()
        .expect("backups array")
        .iter()
        .any(|item| item["name"].as_str() == Some(backup_name.as_str())));

    // Atualiza estado para v2.
    let saved_v2 = save_state(
        &router,
        &admin,
        minimal_state("Versão Alterada"),
        Some(&rev_v1),
    )
    .await;
    assert_eq!(saved_v2.status, StatusCode::OK);

    // Restore sem step-up -> 403 STEP_UP_REQUIRED.
    let no_step_up = post_json(
        &router,
        "/api/system/backups/restore",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "name": backup_name }),
    )
    .await;
    assert_eq!(no_step_up.status, StatusCode::FORBIDDEN);
    assert_eq!(no_step_up.json()["code"], "STEP_UP_REQUIRED");

    // Restore com escopo errado (`office:ownership`) -> 403 STEP_UP_REQUIRED.
    let wrong_scope_token = issue_step_up(&router, &admin, "office:ownership").await;
    let wrong_scope = send(
        &router,
        "POST",
        "/api/system/backups/restore",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("x-step-up-token".to_string(), wrong_scope_token),
        ],
        serde_json::to_vec(&json!({ "name": backup_name })).expect("json"),
    )
    .await;
    assert_eq!(wrong_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(wrong_scope.json()["code"], "STEP_UP_REQUIRED");

    // Path traversal -> 400.
    let restore_token = issue_step_up(&router, &admin, "backup:restore").await;
    let traversal = send(
        &router,
        "POST",
        "/api/system/backups/restore",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("x-step-up-token".to_string(), restore_token.clone()),
        ],
        serde_json::to_vec(&json!({ "name": "../segredo.atrium-backup" })).expect("json"),
    )
    .await;
    assert_eq!(traversal.status, StatusCode::BAD_REQUEST);

    // Origem cruzada -> 403.
    let bad_origin = send(
        &router,
        "POST",
        "/api/system/backups/restore",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("x-step-up-token".to_string(), restore_token.clone()),
            ("host".to_string(), "localhost:3000".to_string()),
            ("origin".to_string(), "https://evil.example".to_string()),
        ],
        serde_json::to_vec(&json!({ "name": backup_name })).expect("json"),
    )
    .await;
    assert_eq!(bad_origin.status, StatusCode::FORBIDDEN);

    // Restore válido -> 200 e estado restaurado para v1.
    let restored = send(
        &router,
        "POST",
        "/api/system/backups/restore",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("x-step-up-token".to_string(), restore_token.clone()),
        ],
        serde_json::to_vec(&json!({ "name": backup_name })).expect("json"),
    )
    .await;
    assert_eq!(restored.status, StatusCode::OK, "{}", restored.text());
    let restored_json = restored.json();
    assert_eq!(restored_json["ok"], true);
    assert_eq!(restored_json["restoredFrom"], backup_name);
    assert!(!restored_json["revision"].as_str().unwrap_or("").is_empty());

    let after_restore = get(&router, "/api/state", Some(&admin.cookie)).await;
    assert_eq!(after_restore.status, StatusCode::OK);
    assert_eq!(
        after_restore.json()["state"]["processes"][0]["title"],
        "Versão Original"
    );

    // Replay do mesmo token de step-up -> 403 STEP_UP_REQUIRED.
    let replay = send(
        &router,
        "POST",
        "/api/system/backups/restore",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("x-step-up-token".to_string(), restore_token),
        ],
        serde_json::to_vec(&json!({ "name": backup_name })).expect("json"),
    )
    .await;
    assert_eq!(replay.status, StatusCode::FORBIDDEN);
    assert_eq!(replay.json()["code"], "STEP_UP_REQUIRED");
}

#[tokio::test]
async fn cnis_import_e_calculos_run_respeitam_contratos_e_fator_previdenciario() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let router = build_router(test_config(&data_dir, &static_dir)).expect("build_router");
    let admin = setup_admin(&router).await;
    let _ = invite_and_login_user_with_office_role(
        &router,
        &admin,
        "sec@example.test",
        "sec",
        "collaborator",
        Some("paralegal"),
    )
    .await;

    // Marca o papel legado como `secretary` em security.json (como contas legadas).
    let sec_path = data_dir.join("security.json");
    let mut sec_json: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("read security.json")).expect("json");
    if let Some(users) = sec_json["users"].as_array_mut() {
        for user in users {
            if user["username"] == "sec" {
                user["role"] = json!("secretary");
            }
        }
    }
    fs::write(
        &sec_path,
        serde_json::to_vec_pretty(&sec_json).expect("serialize"),
    )
    .expect("write security.json");
    let router = build_router(test_config(&data_dir, &static_dir)).expect("rebuild router");
    let admin_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(admin_login.status, StatusCode::OK);
    let admin = Session {
        cookie: admin_login.session_cookie(),
        csrf: admin_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };
    let sec_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "sec", "password": COLLAB_PASSWORD }),
    )
    .await;
    assert_eq!(sec_login.status, StatusCode::OK);
    let secretary = Session {
        cookie: sec_login.session_cookie(),
        csrf: sec_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // Secretaria é bloqueada em cálculos.
    assert_eq!(
        post_json(
            &router,
            "/api/calculations/run",
            Some(&secretary.cookie),
            Some(&secretary.csrf),
            &json!({ "kind": "previdenciario", "payload": {} })
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Content-Type inválido -> 415.
    let bad_ct = send(
        &router,
        "POST",
        "/api/calculations/cnis/import",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("content-type".to_string(), "text/plain".to_string()),
        ],
        b"01/2024 3000,00".to_vec(),
    )
    .await;
    assert_eq!(bad_ct.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Importação por texto.
    let text_resp = post_json(
        &router,
        "/api/calculations/cnis/import",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "format": "text",
            "text": "01/2024 2.500,00\n02/2024 2.700,00\n",
        }),
    )
    .await;
    assert_eq!(text_resp.status, StatusCode::OK, "{}", text_resp.text());
    assert_eq!(text_resp.json()["ok"], true);
    assert_eq!(text_resp.json()["source"], "text");
    assert!(!text_resp.json()["links"]
        .as_array()
        .expect("links")
        .is_empty());

    // Importação CSV.
    let csv_body = "Competência;Remuneração;CNPJ;Empregador;Indicador\n01/2024;2.000,00;11.111.111/0001-11;Alfa Ltda;\n02/2024;2.500,00;22.222.222/0001-22;Beta Ltda;PEXT\n";
    let csv_resp = post_json(
        &router,
        "/api/calculations/cnis/import",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "format": "csv",
            "contentBase64": STANDARD.encode(csv_body.as_bytes()),
        }),
    )
    .await;
    assert_eq!(csv_resp.status, StatusCode::OK, "{}", csv_resp.text());
    assert_eq!(csv_resp.json()["source"], "csv");
    assert_eq!(csv_resp.json()["links"].as_array().expect("links").len(), 2);

    // Importação XLSX sintética.
    let xlsx_resp = post_json(
        &router,
        "/api/calculations/cnis/import",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "format": "xlsx",
            "contentBase64": XLSX_MODELO,
        }),
    )
    .await;
    assert_eq!(xlsx_resp.status, StatusCode::OK, "{}", xlsx_resp.text());
    assert_eq!(xlsx_resp.json()["source"], "xlsx");
    assert_eq!(
        xlsx_resp.json()["links"].as_array().expect("links").len(),
        2
    );

    // Importação PDF sintética.
    let pdf_resp = post_json(
        &router,
        "/api/calculations/cnis/import",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "format": "pdf",
            "contentBase64": PDF_BASE64,
        }),
    )
    .await;
    assert_eq!(pdf_resp.status, StatusCode::OK, "{}", pdf_resp.text());
    assert_eq!(pdf_resp.json()["source"], "pdf");
    assert!(!pdf_resp.json()["links"]
        .as_array()
        .expect("links")
        .is_empty());

    // Previdenciário: fator previdenciário com alfa 0.31 (homem) e 0.26 (mulher) sem +5 anos.
    let fator_m = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "sexo": "masculino",
                "idadeAnos": 60,
                "tempoContribuicaoMeses": 420,
                "expectativaSobrevidaAnos": "22.5"
            }
        }),
    )
    .await;
    assert_eq!(fator_m.status, StatusCode::OK, "{}", fator_m.text());
    assert_eq!(fator_m.json()["result"]["alfa"], "0.31");
    assert_eq!(fator_m.json()["result"]["acrescimoMulherAnos"], 0.0);

    let fator_f = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "sexo": "feminino",
                "idadeAnos": 60,
                "tempoContribuicaoMeses": 360,
                "expectativaSobrevidaAnos": "25.0"
            }
        }),
    )
    .await;
    assert_eq!(fator_f.status, StatusCode::OK, "{}", fator_f.text());
    assert_eq!(fator_f.json()["result"]["alfa"], "0.26");
    assert_eq!(fator_f.json()["result"]["acrescimoMulherAnos"], 0.0);

    // Previdenciário com competências.
    let prev_resp = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "sexo": "masculino",
                "competencias": [
                    { "competencia": "2024-01", "salario": "3000.00" },
                    { "competencia": "2024-02", "salario": "3000.00" }
                ]
            }
        }),
    )
    .await;
    assert_eq!(prev_resp.status, StatusCode::OK, "{}", prev_resp.text());
    assert_eq!(prev_resp.json()["kind"], "previdenciario");
    assert!(prev_resp.json()["result"]["resumo"]["rmi"].is_string());

    // Cível.
    let civel_resp = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "civel",
            "payload": {
                "atualizacaoAte": "2025-01-01",
                "itens": [
                    {
                        "id": "i-1",
                        "especie": "debito",
                        "data": "2024-01-01",
                        "valor": "1000.00"
                    }
                ]
            }
        }),
    )
    .await;
    assert_eq!(civel_resp.status, StatusCode::OK, "{}", civel_resp.text());
    assert_eq!(civel_resp.json()["kind"], "civel");
    assert!(civel_resp.json()["result"]["resumo"].is_object());

    // Tipo inválido -> 400.
    let invalid_kind = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "kind": "inexistente", "payload": {} }),
    )
    .await;
    assert_eq!(invalid_kind.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn busca_global_isola_registros_privados_equipes_e_financeiro_oculto() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let config = test_config(&data_dir, &static_dir);

    let clock = Arc::new(SystemClock);
    let repository = atrium_server::StorageStateRepository::new(
        &data_dir,
        config.encryption_key().expect("key"),
        config.version.clone(),
        Default::default(),
    )
    .expect("repo");
    repository.init().expect("init");
    let auth = SecurityAuthService::new(
        &data_dir,
        config.encryption_key().expect("key"),
        config.session_secret_bytes().expect("secret").to_vec(),
        clock.clone(),
    )
    .expect("auth");
    let router = build_router_with_ports(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
    );

    let admin = setup_admin(&router).await;
    let admin_status = get(&router, "/api/auth/status", Some(&admin.cookie)).await;
    let admin_id = admin_status.json()["user"]["id"]
        .as_str()
        .expect("admin_id")
        .to_string();

    let _ = invite_and_login_user(
        &router,
        &admin,
        "colab2@example.test",
        "colab2",
        "collaborator",
    )
    .await;

    // Força modo `enforced` no security.json para exercitar isolamento de equipe/privacidade.
    let sec_path = data_dir.join("security.json");
    let mut sec_json: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("read security.json")).expect("json");
    if let Some(ws) = sec_json["workspaces"].as_array_mut() {
        for item in ws {
            item["accessMode"] = json!("enforced");
        }
    }
    fs::write(
        &sec_path,
        serde_json::to_vec_pretty(&sec_json).expect("serialize"),
    )
    .expect("write security.json");

    // Reconstrói o roteador recarregando security.json em modo `enforced`.
    let config2 = test_config(&data_dir, &static_dir);
    let router = build_router(config2).expect("rebuild enforced");
    let admin_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    )
    .await;
    assert_eq!(admin_login.status, StatusCode::OK);
    let admin = Session {
        cookie: admin_login.session_cookie(),
        csrf: admin_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };
    let collab_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "colab2", "password": COLLAB_PASSWORD }),
    )
    .await;
    assert_eq!(collab_login.status, StatusCode::OK);
    let collab = Session {
        cookie: collab_login.session_cookie(),
        csrf: collab_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    let rich_state = json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "processes": [
            {
                "id": "proc-pub",
                "title": "Ação Previdenciária Pública",
                "number": "5000100-10.2024.4.04.7100",
                "client": "Maria Pública",
                "scope": "office",
                "responsibleUserIds": ["colab2"],
                "feeNotes": "HonorarioSigilosoXYZ"
            },
            {
                "id": "proc-priv",
                "title": "Processo Privado Titular",
                "number": "5000200-20.2024.4.04.7100",
                "scope": "private",
                "privateOwnerUserId": admin_id,
                "ownerUserId": admin_id
            },
            {
                "id": "proc-team-b",
                "title": "Caso Equipe Beta Exclusivo",
                "number": "5000300-30.2024.4.04.7100",
                "scope": "office",
                "assignedTeamIds": ["team-beta"],
                "notes": "password=SuperSecretSearchValue999"
            }
        ],
        "contacts": [
            {
                "id": "ct-priv",
                "name": "Contato Privado Alpha",
                "scope": "private",
                "privateOwnerUserId": admin_id
            }
        ],
        "tasks": [
            {
                "id": "task-pub",
                "title": "Petição de Apelação",
                "scope": "office",
                "processId": "proc-pub",
                "assignee": "colab2"
            }
        ],
        "publications": [],
        "intimations": [],
        "agenda": [],
        "calculations": []
    });
    let saved = save_state(&router, &admin, rich_state, None).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());

    // Busca sem acento pelo colaborador encontra tarefa pública.
    let pub_hit = get(
        &router,
        "/api/search?q=peticao+apelacao&limit=10",
        Some(&collab.cookie),
    )
    .await;
    assert_eq!(pub_hit.status, StatusCode::OK, "{}", pub_hit.text());
    assert!(pub_hit.json()["total"].as_u64().unwrap_or(0) >= 1);

    // Colaborador NÃO encontra processo privado, contato privado, equipe alheia ou financeiro oculto.
    for forbidden_term in [
        "Privado",
        "Equipe%20Beta",
        "HonorarioSigilosoXYZ",
        "SuperSecretSearchValue999",
    ] {
        let resp = get(
            &router,
            &format!("/api/search?q={forbidden_term}&limit=25"),
            Some(&collab.cookie),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(
            resp.json()["total"],
            0,
            "vazamento detectado para termo '{forbidden_term}': {}",
            resp.text()
        );
    }

    // Admin (titular) encontra seu próprio processo privado e financeiro.
    let admin_priv = get(&router, "/api/search?q=Privado", Some(&admin.cookie)).await;
    assert_eq!(admin_priv.status, StatusCode::OK);
    assert!(admin_priv.json()["total"].as_u64().unwrap_or(0) >= 1);

    let admin_fee = get(
        &router,
        "/api/search?q=HonorarioSigilosoXYZ",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(admin_fee.status, StatusCode::OK);
    assert_eq!(admin_fee.json()["total"], 1);

    // Segredo nunca é retornado nem para admin.
    let secret_search = get(
        &router,
        "/api/search?q=SuperSecretSearchValue999",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(secret_search.status, StatusCode::OK);
    assert_eq!(secret_search.json()["total"], 0);

    // Consulta > 200 chars -> 400.
    let long_q = "a".repeat(201);
    assert_eq!(
        get(
            &router,
            &format!("/api/search?q={long_q}"),
            Some(&admin.cookie)
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );

    // Limit funciona corretamente.
    let limited = get(&router, "/api/search?q=proc&limit=1", Some(&admin.cookie)).await;
    assert_eq!(limited.status, StatusCode::OK);
    assert!(limited.json()["items"].as_array().expect("items").len() <= 1);
    let _ = admin_id;
    let _ = collab;
}

#[tokio::test]
async fn jobs_coleta_comunicacoes_documentos_cifrados_e_workspaces() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let (_, collab) = invite_and_login_user(
        &router,
        &admin,
        "docuser@example.test",
        "docuser",
        "collaborator",
    )
    .await;

    // 1. Fila de coleta (admin apenas, dryRun offline).
    assert_eq!(
        get(&router, "/api/judicial/jobs", Some(&collab.cookie))
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let enqueue = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "djen",
            "oab": "123456",
            "uf": "RS",
            "dryRun": true,
        }),
    )
    .await;
    assert_eq!(enqueue.status, StatusCode::CREATED, "{}", enqueue.text());
    let job_id = enqueue.json()["job"]["id"]
        .as_str()
        .expect("job.id")
        .to_string();
    assert_eq!(enqueue.json()["job"]["status"], "pending");
    assert_eq!(enqueue.json()["job"]["dryRun"], true);
    assert_eq!(enqueue.json()["job"]["oabNumber"], "123456");
    assert_eq!(enqueue.json()["job"]["oabUf"], "RS");
    assert!(enqueue.json()["job"]["maxAttempts"].as_u64().unwrap_or(0) >= 1);
    assert!(!enqueue.json()["job"]["createdAt"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    let list_jobs = get(&router, "/api/judicial/jobs", Some(&admin.cookie)).await;
    assert_eq!(list_jobs.status, StatusCode::OK);
    assert_eq!(list_jobs.json()["jobs"].as_array().expect("jobs").len(), 1);

    let run_job = post_json(
        &router,
        &format!("/api/judicial/jobs/{job_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "dryRun": true }),
    )
    .await;
    assert_eq!(run_job.status, StatusCode::OK, "{}", run_job.text());
    assert_eq!(run_job.json()["job"]["status"], "pending");
    assert_eq!(run_job.json()["job"]["attempts"], 0);
    assert_eq!(run_job.json()["job"]["dryRun"], true);
    assert_eq!(run_job.json()["report"]["dryRun"], true);
    assert_eq!(run_job.json()["report"]["readOnly"], true);
    assert_eq!(run_job.json()["report"]["queueMutated"], false);
    assert_eq!(run_job.json()["report"]["watermarkAdvanced"], false);

    // dryRun jamais pode marcar first_capture_completed nem avançar watermark_ms (B-02).
    let key_for_queue = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let queue_store =
        CollectorQueueStore::for_workspace(&data_dir, "ws-default", key_for_queue).expect("queue");
    let djen_state = queue_store
        .portal_state(CollectorPortal::Djen)
        .expect("portal_state");
    assert!(!djen_state.first_capture_completed);
    assert_eq!(djen_state.watermark_ms, None);

    // 2. Comunicações cifradas no store real.
    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let comms_store =
        CommunicationsStore::for_workspace(&data_dir, "ws-default", key).expect("comms");
    comms_store
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("ext-1".to_string()),
                process_number: Some("5009999-11.2024.4.04.7100".to_string()),
                organ: Some("TRF4".to_string()),
                published_at: Some("2024-11-10T10:00:00Z".to_string()),
                summary: "Intimação sintética de teste".to_string(),
                body: None,
                deadline_ref: None,
            }],
            1_767_225_600_000,
        )
        .expect("upsert comm");
    let comms_resp = get(&router, "/api/communications?limit=10", Some(&admin.cookie)).await;
    assert_eq!(comms_resp.status, StatusCode::OK, "{}", comms_resp.text());
    let comms = comms_resp.json()["communications"]
        .as_array()
        .expect("comms array")
        .clone();
    assert_eq!(comms.len(), 1);
    assert_eq!(comms[0]["source"], "djen");
    assert_eq!(comms[0]["organ"], "TRF4");
    assert_eq!(comms[0]["summary"], "Intimação sintética de teste");

    // I-07: em AccessMode::Shadow (padrão), colaborador sem `publications.read_all`
    // vê comunicação de escritório não vinculada a processo privado alheio (alinhado
    // a `GET /api/state` e `GET /api/documents`).
    let collab_comms = get(
        &router,
        "/api/communications?limit=10",
        Some(&collab.cookie),
    )
    .await;
    assert_eq!(collab_comms.status, StatusCode::OK);
    assert_eq!(
        collab_comms.json()["communications"]
            .as_array()
            .expect("collab comms")
            .len(),
        1
    );

    // 3. Documentos cifrados (0600, sem plaintext em disco, anti-traversal, limite 5 MiB).
    let secret_payload = b"CONTEUDO_ALTAMENTE_CONFIDENCIAL_DOCUMENTO_SINTETICO";
    let uploaded = post_json(
        &router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "peticao-inicial-10%.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(secret_payload),
            "private": true,
        }),
    )
    .await;
    assert_eq!(uploaded.status, StatusCode::CREATED, "{}", uploaded.text());
    assert_eq!(uploaded.json()["document"]["encrypted"], true);
    assert!(!uploaded.json()["document"]["sha256"]
        .as_str()
        .unwrap_or("")
        .is_empty());
    let doc_id = uploaded.json()["document"]["id"]
        .as_str()
        .expect("document.id")
        .to_string();

    // Verifica que o arquivo cifrado em disco está 0600 e não expõe texto puro.
    let docs_dir = data_dir.join("documents");
    let mut found_blob = false;
    for entry in fs::read_dir(&docs_dir).expect("read docs dir") {
        let path = entry.expect("entry").path();
        #[cfg(unix)]
        assert_mode_0600(&path);
        let raw = fs::read_to_string(&path).expect("read file");
        assert!(
            !raw.contains("CONTEUDO_ALTAMENTE_CONFIDENCIAL_DOCUMENTO_SINTETICO"),
            "plaintext vazou em {}",
            path.display()
        );
        if path.to_string_lossy().ends_with(".doc.enc.json") {
            found_blob = true;
        }
    }
    assert!(found_blob, "blob cifrado do documento não encontrado");

    // Documento privado invisível ao colaborador na listagem, busca e DELETE.
    let collab_docs = get(&router, "/api/documents?limit=10", Some(&collab.cookie)).await;
    assert_eq!(collab_docs.status, StatusCode::OK);
    assert_eq!(
        collab_docs.json()["documents"]
            .as_array()
            .expect("docs")
            .len(),
        0
    );
    let collab_search = get(
        &router,
        "/api/search?q=peticao-inicial",
        Some(&collab.cookie),
    )
    .await;
    assert_eq!(collab_search.json()["total"], 0);
    let collab_del = send(
        &router,
        "DELETE",
        &format!("/api/documents/{doc_id}"),
        &[
            ("cookie".to_string(), collab.cookie.clone()),
            ("x-csrf-token".to_string(), collab.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(collab_del.status, StatusCode::NOT_FOUND);

    // Traversal no nome -> 400.
    let bad_doc = post_json(
        &router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "../escape.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(b"ok"),
        }),
    )
    .await;
    assert_eq!(bad_doc.status, StatusCode::BAD_REQUEST);

    // Documento > 5 MiB decodificado -> 413.
    let oversized = vec![b'A'; 5 * 1024 * 1024 + 1];
    let too_big = post_json(
        &router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "grande.bin",
            "mimeType": "application/octet-stream",
            "contentBase64": STANDARD.encode(&oversized),
        }),
    )
    .await;
    assert_eq!(too_big.status, StatusCode::PAYLOAD_TOO_LARGE);

    // Admin lista e remove o documento.
    let admin_docs = get(&router, "/api/documents?limit=10", Some(&admin.cookie)).await;
    assert_eq!(admin_docs.status, StatusCode::OK);
    assert_eq!(
        admin_docs.json()["documents"]
            .as_array()
            .expect("docs")
            .len(),
        1
    );
    let deleted = send(
        &router,
        "DELETE",
        &format!("/api/documents/{doc_id}"),
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK);
    assert_eq!(deleted.json()["deleted"], true);

    let deleted_again = send(
        &router,
        "DELETE",
        &format!("/api/documents/{doc_id}"),
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(deleted_again.status, StatusCode::NOT_FOUND);

    // 4. Workspaces: registra outro workspace no disco e confirma isolamento.
    let registry = WorkspaceRegistry::new(&data_dir);
    registry
        .register("ws-outro-escritorio", "Outro Escritório", 1_767_225_600_000)
        .expect("register extra workspace");
    let ws_resp = get(&router, "/api/workspaces", Some(&admin.cookie)).await;
    assert_eq!(ws_resp.status, StatusCode::OK, "{}", ws_resp.text());
    let ws_json = ws_resp.json();
    assert_eq!(ws_json["currentWorkspaceId"], "ws-default");
    let workspaces = ws_json["workspaces"].as_array().expect("workspaces array");
    assert_eq!(workspaces.len(), 1);
    assert_eq!(workspaces[0]["id"], "ws-default");
    assert_eq!(workspaces[0]["active"], true);
    assert!(!ws_resp.text().contains("ws-outro-escritorio"));
}

// ---------------------------------------------------------------------------
// Regressões R2 (S-04: B-01..B-04, I-01..I-06, S-01..S-05)
// ---------------------------------------------------------------------------

fn enable_enforced_and_set_roles(
    data_dir: &Path,
    static_dir: &Path,
    legacy_roles: &[(&str, &str)],
) -> Router {
    let sec_path = data_dir.join("security.json");
    let mut sec_json: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("read security.json")).expect("json");
    if let Some(ws) = sec_json["workspaces"].as_array_mut() {
        for item in ws {
            item["accessMode"] = json!("enforced");
        }
    }
    if let Some(users) = sec_json["users"].as_array_mut() {
        for user in users {
            for (uname, role) in legacy_roles {
                if user["username"] == *uname {
                    user["role"] = json!(*role);
                }
            }
        }
    }
    fs::write(
        &sec_path,
        serde_json::to_vec_pretty(&sec_json).expect("serialize"),
    )
    .expect("write security.json");
    build_router(test_config(data_dir, static_dir)).expect("rebuild enforced router")
}

async fn login_user(router: &Router, username: &str, password: &str) -> Session {
    let resp = post_json(
        router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": username, "password": password }),
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "login de {username} falhou: {}",
        resp.text()
    );
    let csrf = resp.json()["csrfToken"]
        .as_str()
        .expect("csrfToken")
        .to_string();
    Session {
        cookie: resp.session_cookie(),
        csrf,
    }
}

#[tokio::test]
async fn jobs_contrato_ui_oab_number_uf_dry_run_tjrs_e_run_vazio() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;

    // Payload exato da UI: oabNumber, oabUf, dryRun: true.
    let enqueue = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "djen",
            "dryRun": true,
            "kind": "capture",
            "oabNumber": "987654",
            "oabUf": "rs",
        }),
    )
    .await;
    assert_eq!(enqueue.status, StatusCode::CREATED, "{}", enqueue.text());
    let job = &enqueue.json()["job"];
    let job_id = job["id"].as_str().expect("job.id").to_string();
    assert_eq!(job["dryRun"], true);
    assert_eq!(job["mode"], "dry_run");
    assert_eq!(job["oabNumber"], "987654");
    assert_eq!(job["oabUf"], "RS");

    // UI clica "Executar" enviando corpo vazio `{}`: deve manter dryRun: true sem tocar rede nem watermark.
    let run_empty = post_json(
        &router,
        &format!("/api/judicial/jobs/{job_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(run_empty.status, StatusCode::OK, "{}", run_empty.text());
    assert_eq!(run_empty.json()["job"]["status"], "pending");
    assert_eq!(run_empty.json()["job"]["attempts"], 0);
    assert_eq!(run_empty.json()["job"]["dryRun"], true);
    assert_eq!(run_empty.json()["report"]["dryRun"], true);
    assert_eq!(run_empty.json()["report"]["queueMutated"], false);
    assert_eq!(run_empty.json()["report"]["watermarkAdvanced"], false);

    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let queue_store = CollectorQueueStore::for_workspace(&data_dir, "ws-default", key).expect("q");
    let djen_state = queue_store
        .portal_state(CollectorPortal::Djen)
        .expect("djen portal_state");
    assert!(!djen_state.first_capture_completed);
    assert_eq!(djen_state.watermark_ms, None);

    // Portal `tjrs` aceito e preservado no retorno (I-04).
    let tjrs = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "tjrs",
            "dryRun": true,
            "oabNumber": "12345",
            "oabUf": "RS",
        }),
    )
    .await;
    assert_eq!(tjrs.status, StatusCode::CREATED, "{}", tjrs.text());
    assert_eq!(tjrs.json()["job"]["portal"], "tjrs");
    assert_eq!(tjrs.json()["job"]["dryRun"], true);
    assert_eq!(tjrs.json()["job"]["oabNumber"], "12345");
    assert_eq!(tjrs.json()["job"]["oabUf"], "RS");

    let tjrs_default = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "tjrs",
            "dryRun": true,
        }),
    )
    .await;
    assert_eq!(tjrs_default.status, StatusCode::CREATED);
    assert_eq!(tjrs_default.json()["job"]["portal"], "tjrs");
    assert_eq!(tjrs_default.json()["job"]["portalId"], "tjrs-eproc-1g");
}

#[tokio::test]
async fn jobs_run_segundo_job_pendente_retorna_409_sem_corromper_primeiro() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;

    let enq_a = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "portal": "djen", "oabNumber": "111111", "oabUf": "RS", "dryRun": false }),
    )
    .await;
    assert_eq!(enq_a.status, StatusCode::CREATED, "{}", enq_a.text());
    let job_a_id = enq_a.json()["job"]["id"]
        .as_str()
        .expect("job_a.id")
        .to_string();

    let enq_b = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "portal": "djen", "oabNumber": "222222", "oabUf": "RS", "dryRun": false }),
    )
    .await;
    assert_eq!(enq_b.status, StatusCode::CREATED, "{}", enq_b.text());
    let job_b_id = enq_b.json()["job"]["id"]
        .as_str()
        .expect("job_b.id")
        .to_string();
    assert_ne!(job_a_id, job_b_id);

    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let queue_store = CollectorQueueStore::for_workspace(&data_dir, "ws-default", key).expect("q");
    let before = queue_store
        .list_jobs(None, None)
        .expect("list before")
        .into_iter()
        .find(|j| j.job_id == job_a_id)
        .expect("job_a before");

    let run_b = post_json(
        &router,
        &format!("/api/judicial/jobs/{job_b_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(run_b.status, StatusCode::CONFLICT, "{}", run_b.text());
    assert_eq!(run_b.json()["code"], "JOB_NOT_CLAIMABLE");

    let after = queue_store
        .list_jobs(None, None)
        .expect("list after")
        .into_iter()
        .find(|j| j.job_id == job_a_id)
        .expect("job_a after");
    assert_eq!(after.attempts, 0);
    assert_eq!(after.next_attempt_at_ms, before.next_attempt_at_ms);
    assert_eq!(after.last_error_kind, None);
    let portal_state = queue_store
        .portal_state(CollectorPortal::Djen)
        .expect("portal state");
    assert_eq!(portal_state.consecutive_failures, 0);
    assert!(portal_state.active_lease.is_none());
}

#[tokio::test]
async fn documentos_delete_rbac_e_privacidade_em_cascata() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let router = build_router(test_config(&data_dir, &static_dir)).expect("build_router");

    let admin = setup_admin(&router).await;
    let (manager_id, _) = invite_and_login_user_with_office_role(
        &router,
        &admin,
        "manager@example.test",
        "manager",
        "admin",
        Some("office_manager"),
    )
    .await;
    let (collab_id, _) = invite_and_login_user(
        &router,
        &admin,
        "owner@example.test",
        "owner",
        "collaborator",
    )
    .await;
    let _ = invite_and_login_user_with_office_role(
        &router,
        &admin,
        "sec@example.test",
        "sec",
        "collaborator",
        Some("paralegal"),
    )
    .await;
    let _ = manager_id;

    // Grava estado direto no store para simular processo privado pertencente a `owner`.
    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let repo = StorageStateRepository::new(
        &data_dir,
        key,
        test_config(&data_dir, &static_dir).version,
        Default::default(),
    )
    .expect("repo");
    repo.save(
        None,
        json!({
            "schemaVersion": 12,
            "dataVersion": 12,
            "processes": [
                {
                    "id": "proc-pub",
                    "title": "Processo Público",
                    "number": "5001111-11.2024.4.04.7100",
                    "scope": "office",
                    "responsibleUserIds": [collab_id]
                },
                {
                    "id": "proc-priv-owner",
                    "title": "Processo Particular Advogada",
                    "number": "5007777-77.2024.4.04.7100",
                    "scope": "private",
                    "privateOwnerUserId": collab_id,
                    "ownerUserId": collab_id
                }
            ],
            "contacts": [],
            "tasks": [],
            "intimations": [],
            "agenda": [],
            "calculations": []
        }),
    )
    .expect("save state");

    // Comunicação ligada ao processo privado de `owner`.
    let comms_store = CommunicationsStore::for_workspace(
        &data_dir,
        "ws-default",
        EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key"),
    )
    .expect("comms");
    comms_store
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("comm-priv-cascade".to_string()),
                process_number: Some("5007777-77.2024.4.04.7100".to_string()),
                organ: Some("TRF4".to_string()),
                published_at: Some("2024-12-01T10:00:00Z".to_string()),
                summary: "Comunicação do processo privado".to_string(),
                body: None,
                deadline_ref: None,
            }],
            1_767_225_600_000,
        )
        .expect("upsert comm");

    let router = enable_enforced_and_set_roles(&data_dir, &static_dir, &[("sec", "secretary")]);
    let admin = login_user(&router, USERNAME, PASSWORD).await;
    let manager = login_user(&router, "manager", COLLAB_PASSWORD).await;
    let owner = login_user(&router, "owner", COLLAB_PASSWORD).await;
    let sec = login_user(&router, "sec", COLLAB_PASSWORD).await;

    // Admin envia doc Workspace no processo público e doc Workspace sem processId.
    let admin_pub_doc = post_json(
        &router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "doc-publico-admin.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(b"conteudo-admin-pub"),
            "processId": "proc-pub",
        }),
    )
    .await;
    assert_eq!(admin_pub_doc.status, StatusCode::CREATED);
    let admin_pub_doc_id = admin_pub_doc.json()["document"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    let admin_orphan_doc = post_json(
        &router,
        "/api/documents",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "name": "doc-geral-escritorio.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(b"conteudo-admin-geral"),
        }),
    )
    .await;
    assert_eq!(admin_orphan_doc.status, StatusCode::CREATED);
    let admin_orphan_doc_id = admin_orphan_doc.json()["document"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    // Colaborador enxerga doc do processo público, mas NÃO vê doc sem processId em enforced.
    let owner_docs = get(&router, "/api/documents?limit=20", Some(&owner.cookie)).await;
    assert_eq!(owner_docs.status, StatusCode::OK);
    let owner_docs_json = owner_docs.json();
    let owner_ids: Vec<&str> = owner_docs_json["documents"]
        .as_array()
        .expect("docs")
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert!(owner_ids.contains(&admin_pub_doc_id.as_str()));
    assert!(!owner_ids.contains(&admin_orphan_doc_id.as_str()));

    // Colaborador e secretária NÃO conseguem deletar doc Workspace do admin.
    let collab_del = send(
        &router,
        "DELETE",
        &format!("/api/documents/{admin_pub_doc_id}"),
        &[
            ("cookie".to_string(), owner.cookie.clone()),
            ("x-csrf-token".to_string(), owner.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(collab_del.status, StatusCode::FORBIDDEN);

    let sec_del = send(
        &router,
        "DELETE",
        &format!("/api/documents/{admin_pub_doc_id}"),
        &[
            ("cookie".to_string(), sec.cookie.clone()),
            ("x-csrf-token".to_string(), sec.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert!(
        matches!(
            sec_del.status,
            StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
        ),
        "secretária apagou doc do admin: {}",
        sec_del.status
    );

    // Owner envia doc Workspace ligado a seu processo PRIVADO e um doc explicitamente privado.
    let priv_proc_doc = post_json(
        &router,
        "/api/documents",
        Some(&owner.cookie),
        Some(&owner.csrf),
        &json!({
            "name": "doc-vinculado-privado.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(b"segredo-cascata"),
            "processId": "proc-priv-owner",
        }),
    )
    .await;
    assert_eq!(priv_proc_doc.status, StatusCode::CREATED);
    let priv_proc_doc_id = priv_proc_doc.json()["document"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    let priv_doc = post_json(
        &router,
        "/api/documents",
        Some(&owner.cookie),
        Some(&owner.csrf),
        &json!({
            "name": "nota-privada-owner.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(b"segredo-priv"),
            "private": true,
        }),
    )
    .await;
    assert_eq!(priv_doc.status, StatusCode::CREATED);
    let priv_doc_id = priv_doc.json()["document"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    // Cascata de privacidade: nem office_manager nem admin veem ou deletam doc/comunicação privados de terceiro.
    for (label, session) in [("manager", &manager), ("admin", &admin)] {
        let docs_resp = get(&router, "/api/documents?limit=20", Some(&session.cookie)).await;
        assert_eq!(docs_resp.status, StatusCode::OK);
        let text = docs_resp.text();
        assert!(
            !text.contains(&priv_proc_doc_id),
            "{label} viu doc em cascata do processo privado"
        );
        assert!(
            !text.contains(&priv_doc_id),
            "{label} viu doc privado de terceiro"
        );

        let del_priv_proc = send(
            &router,
            "DELETE",
            &format!("/api/documents/{priv_proc_doc_id}"),
            &[
                ("cookie".to_string(), session.cookie.clone()),
                ("x-csrf-token".to_string(), session.csrf.clone()),
            ],
            Vec::new(),
        )
        .await;
        assert_eq!(del_priv_proc.status, StatusCode::NOT_FOUND);

        let del_priv = send(
            &router,
            "DELETE",
            &format!("/api/documents/{priv_doc_id}"),
            &[
                ("cookie".to_string(), session.cookie.clone()),
                ("x-csrf-token".to_string(), session.csrf.clone()),
            ],
            Vec::new(),
        )
        .await;
        assert_eq!(del_priv.status, StatusCode::NOT_FOUND);

        let comms_resp = get(
            &router,
            "/api/communications?limit=20",
            Some(&session.cookie),
        )
        .await;
        assert_eq!(comms_resp.status, StatusCode::OK);
        assert!(
            !comms_resp
                .text()
                .contains("Comunicação do processo privado"),
            "{label} viu comunicação do processo privado de terceiro"
        );

        let upload_into_priv = post_json(
            &router,
            "/api/documents",
            Some(&session.cookie),
            Some(&session.csrf),
            &json!({
                "name": "tentativa.pdf",
                "mimeType": "application/pdf",
                "contentBase64": STANDARD.encode(b"x"),
                "processId": "proc-priv-owner",
            }),
        )
        .await;
        assert_eq!(upload_into_priv.status, StatusCode::FORBIDDEN);
    }

    // Owner continua vendo sua própria comunicação e seus documentos.
    let owner_comms = get(&router, "/api/communications?limit=20", Some(&owner.cookie)).await;
    assert_eq!(owner_comms.status, StatusCode::OK);
    assert!(owner_comms
        .text()
        .contains("Comunicação do processo privado"));
}

#[tokio::test]
async fn busca_global_bloqueia_publications_legada_mascara_segredo_e_pagina_comunicacoes() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let router = build_router(test_config(&data_dir, &static_dir)).expect("build_router");

    let admin = setup_admin(&router).await;
    let admin_status = get(&router, "/api/auth/status", Some(&admin.cookie)).await;
    let admin_id = admin_status.json()["user"]["id"]
        .as_str()
        .expect("admin_id")
        .to_string();
    let (collab_id, _) = invite_and_login_user(
        &router,
        &admin,
        "busca@example.test",
        "buscac",
        "collaborator",
    )
    .await;
    let _ = invite_and_login_user_with_office_role(
        &router,
        &admin,
        "secb@example.test",
        "secb",
        "collaborator",
        Some("paralegal"),
    )
    .await;

    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let repo = StorageStateRepository::new(
        &data_dir,
        key,
        test_config(&data_dir, &static_dir).version,
        Default::default(),
    )
    .expect("repo");
    repo.save(
        None,
        json!({
            "schemaVersion": 12,
            "dataVersion": 12,
            "processes": [
                {
                    "id": "proc-vis",
                    "title": "Processo Visível Busca",
                    "number": "5001000-10.2024.4.04.7100",
                    "scope": "office",
                    "responsibleUserIds": [collab_id]
                },
                {
                    "id": "proc-sigilo",
                    "title": "SegredoTituloUltra",
                    "number": "5009999-00.2024.4.04.7100",
                    "client": "ClienteSegredoUltra",
                    "scope": "office",
                    "segredoJustica": true
                },
                {
                    "id": "proc-sem-titulo",
                    "number": "5008888-11.2024.4.04.7100",
                    "client": "Cliente Sem Titulo",
                    "scope": "office"
                }
            ],
            "contacts": [],
            "tasks": [],
            "publications": [
                {
                    "id": "leg-priv",
                    "title": "PubPrivadaUnica",
                    "scope": "private",
                    "privateOwnerUserId": admin_id
                },
                {
                    "id": "leg-beta",
                    "title": "PubBetaEquipe",
                    "scope": "office",
                    "assignedTeamIds": ["team-beta"]
                },
                {
                    "id": "leg-colab",
                    "title": "PubColabVisivel",
                    "scope": "office",
                    "processId": "proc-vis"
                }
            ],
            "intimations": [],
            "agenda": [],
            "calculations": []
        }),
    )
    .expect("save state");

    // 205 comunicações: 5 antigas visíveis (`proc-vis`) e 200 recentes invisíveis (`proc-outro`).
    let comms_store = CommunicationsStore::for_workspace(
        &data_dir,
        "ws-default",
        EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key"),
    )
    .expect("comms");
    let mut batch = Vec::with_capacity(205);
    for i in 0..5 {
        batch.push(NewCommunication {
            source: CommunicationSource::Djen,
            external_id: Some(format!("old-vis-{i}")),
            process_number: Some("5001000-10.2024.4.04.7100".to_string()),
            organ: Some("TRF4".to_string()),
            published_at: Some(format!("2024-01-0{}T10:00:00Z", i + 1)),
            summary: format!("AntigaVisivel item {i}"),
            body: None,
            deadline_ref: None,
        });
    }
    for i in 0..200 {
        batch.push(NewCommunication {
            source: CommunicationSource::Djen,
            external_id: Some(format!("new-hid-{i}")),
            process_number: Some("5005555-55.2024.4.04.7100".to_string()),
            organ: Some("TJRS".to_string()),
            published_at: Some("2024-12-15T10:00:00Z".to_string()),
            summary: format!("RecenteOculta item {i}"),
            body: None,
            deadline_ref: None,
        });
    }
    comms_store
        .upsert_batch(&batch, 1_767_225_600_000)
        .expect("seed 205 comms");

    let router = enable_enforced_and_set_roles(&data_dir, &static_dir, &[("secb", "secretary")]);
    let admin = login_user(&router, USERNAME, PASSWORD).await;
    let collab = login_user(&router, "buscac", COLLAB_PASSWORD).await;
    let sec = login_user(&router, "secb", COLLAB_PASSWORD).await;

    // B-04: coleção legada `publications` respeita privacidade, equipe e bloqueio de secretary.
    assert_eq!(
        get(
            &router,
            "/api/search?q=PubPrivadaUnica",
            Some(&collab.cookie)
        )
        .await
        .json()["total"],
        0
    );
    assert_eq!(
        get(&router, "/api/search?q=PubBetaEquipe", Some(&collab.cookie))
            .await
            .json()["total"],
        0
    );
    assert_eq!(
        get(
            &router,
            "/api/search?q=PubColabVisivel",
            Some(&collab.cookie)
        )
        .await
        .json()["total"],
        1
    );
    for term in ["PubPrivadaUnica", "PubBetaEquipe", "PubColabVisivel"] {
        assert_eq!(
            get(&router, &format!("/api/search?q={term}"), Some(&sec.cookie))
                .await
                .json()["total"],
            0,
            "secretária acessou publication legada '{term}'"
        );
    }

    // I-01: processo com segredoJustica é mascarado na busca.
    assert_eq!(
        get(
            &router,
            "/api/search?q=ClienteSegredoUltra",
            Some(&admin.cookie)
        )
        .await
        .json()["total"],
        0
    );
    assert_eq!(
        get(
            &router,
            "/api/search?q=SegredoTituloUltra",
            Some(&admin.cookie)
        )
        .await
        .json()["total"],
        0
    );
    let sigilo_hit = get(&router, "/api/search?q=5009999-00", Some(&admin.cookie)).await;
    assert_eq!(sigilo_hit.status, StatusCode::OK);
    assert_eq!(sigilo_hit.json()["total"], 1);
    assert!(!sigilo_hit.text().contains("ClienteSegredoUltra"));
    assert!(!sigilo_hit.text().contains("SegredoTituloUltra"));

    // S-03: matchedField reporta a chave real `number` quando `title` está ausente.
    let num_hit = get(&router, "/api/search?q=5008888-11", Some(&admin.cookie)).await;
    assert_eq!(num_hit.status, StatusCode::OK);
    assert_eq!(num_hit.json()["items"][0]["matchedField"], "number");

    // I-02: paginação pós-200 itens em /api/communications e /api/search.
    let collab_comms = get(
        &router,
        "/api/communications?limit=10",
        Some(&collab.cookie),
    )
    .await;
    assert_eq!(collab_comms.status, StatusCode::OK);
    let items = collab_comms.json()["communications"]
        .as_array()
        .expect("comms")
        .clone();
    assert_eq!(items.len(), 5, "não paginou além dos 200 itens recentes");

    let search_old_comm = get(&router, "/api/search?q=AntigaVisivel", Some(&collab.cookie)).await;
    assert_eq!(search_old_comm.status, StatusCode::OK);
    assert_eq!(search_old_comm.json()["total"], 5);
}

#[tokio::test]
async fn calculos_lc142_tempo_trabalhista_fator_malformado_e_limites_corpo() {
    let (_temp, _data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;

    // 1. LC 142 (cenário real da fixture sintética 34/34).
    let oracle_raw = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atrium-calculos/tests/fixtures/lc142-rust-oracle.json"
    ))
    .expect("read lc142 oracle fixture");
    let oracle: Value = serde_json::from_str(&oracle_raw).expect("parse lc142 fixture");
    let case_calc = oracle["cases"][0]["calculation"].clone();
    let lc142_resp = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "lc142": case_calc,
            }
        }),
    )
    .await;
    assert_eq!(lc142_resp.status, StatusCode::OK, "{}", lc142_resp.text());
    assert_eq!(
        lc142_resp.json()["result"]["legal_validation_performed"],
        false
    );

    // 2. tempo_contribuicao.
    let tempo_resp = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "tempo_contribuicao",
            "payload": {
                "vinculos": [
                    {
                        "inicio": "2010-01-01",
                        "fim": "2020-01-01",
                        "empresa": "Empresa Sintética SA",
                        "tipo": "empregado"
                    }
                ]
            }
        }),
    )
    .await;
    assert_eq!(tempo_resp.status, StatusCode::OK, "{}", tempo_resp.text());
    assert_eq!(tempo_resp.json()["kind"], "tempo_contribuicao");
    assert!(tempo_resp.json()["result"]["total"].is_object());

    // 3. trabalhista.
    let trab_resp = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "trabalhista",
            "payload": {
                "salario": "3000.00",
                "admissao": "2024-01-01",
                "desligamento": "2025-01-01",
                "tipoDesligamento": "sem_justa_causa",
                "saldoFgts": "3000.00"
            }
        }),
    )
    .await;
    assert_eq!(trab_resp.status, StatusCode::OK, "{}", trab_resp.text());
    assert_eq!(trab_resp.json()["kind"], "trabalhista");
    assert!(trab_resp.json()["result"]["resumo"].is_object());

    // 4. I-05: fatorPrevidenciario malformado junto a competencias -> 400.
    let bad_fator = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "sexo": "masculino",
                "competencias": [
                    { "competencia": "2024-01", "salario": "3000.00" }
                ],
                "fatorPrevidenciario": {
                    "idadeAnos": "abc",
                    "tempoContribuicaoMeses": 360,
                    "expectativaSobrevidaAnos": "22.5"
                }
            }
        }),
    )
    .await;
    assert_eq!(bad_fator.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_fator.json()["code"], "INVALID_CALCULATION_PAYLOAD");

    // Float inteiro (360.0) aceito em tempoContribuicaoMeses.
    let float_int_fator = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "sexo": "feminino",
                "idadeAnos": 60,
                "tempoContribuicaoMeses": 360.0,
                "expectativaSobrevidaAnos": "25.0"
            }
        }),
    )
    .await;
    assert_eq!(
        float_int_fator.status,
        StatusCode::OK,
        "{}",
        float_int_fator.text()
    );
    assert_eq!(float_int_fator.json()["result"]["alfa"], "0.26");

    // 5. S-01: CSV UTF-8 com BOM (`\u{feff}`).
    let bom_csv = "\u{feff}Competência;Remuneração;CNPJ;Empregador;Indicador\n01/2024;2.500,00;11.111.111/0001-11;BOM Ltda;\n";
    let bom_resp = post_json(
        &router,
        "/api/calculations/cnis/import",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "format": "csv",
            "contentBase64": STANDARD.encode(bom_csv.as_bytes()),
        }),
    )
    .await;
    assert_eq!(bom_resp.status, StatusCode::OK, "{}", bom_resp.text());
    assert_eq!(bom_resp.json()["links"].as_array().expect("links").len(), 1);

    // 6. CNIS > 10 MiB decodificado -> 413 PAYLOAD_TOO_LARGE.
    let oversized_cnis = vec![b'X'; 10 * 1024 * 1024 + 1];
    let cnis_413 = post_json(
        &router,
        "/api/calculations/cnis/import",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "format": "xlsx",
            "contentBase64": STANDARD.encode(&oversized_cnis),
        }),
    )
    .await;
    assert_eq!(cnis_413.status, StatusCode::PAYLOAD_TOO_LARGE);

    // 7. Confirma que outra rota (`/api/system/backups/restore`) segue limitada a 64 KiB.
    let restore_token = issue_step_up(&router, &admin, "backup:restore").await;
    let huge_restore_body =
        serde_json::to_vec(&json!({ "name": format!("{}.atrium-backup", "a".repeat(70 * 1024)) }))
            .expect("json");
    let restore_413 = send(
        &router,
        "POST",
        "/api/system/backups/restore",
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
            ("x-step-up-token".to_string(), restore_token),
        ],
        huge_restore_body,
    )
    .await;
    assert_eq!(restore_413.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn jobs_dry_run_nao_bloqueia_job_live_do_mesmo_portal() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;

    // 1. Agenda dryRun: true em DJEN e executa; verifica scheduledAt == createdAt (nunca i64::MAX).
    let enq_djen_dry = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "djen",
            "oabNumber": "111222",
            "oabUf": "RS",
            "dryRun": true,
        }),
    )
    .await;
    assert_eq!(
        enq_djen_dry.status,
        StatusCode::CREATED,
        "{}",
        enq_djen_dry.text()
    );
    let djen_dry_job = &enq_djen_dry.json()["job"];
    let djen_dry_id = djen_dry_job["id"]
        .as_str()
        .expect("djen_dry_id")
        .to_string();
    assert_eq!(djen_dry_job["scheduledAt"], djen_dry_job["createdAt"]);
    assert_eq!(djen_dry_job["dryRun"], true);

    let run_djen_dry = post_json(
        &router,
        &format!("/api/judicial/jobs/{djen_dry_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(
        run_djen_dry.status,
        StatusCode::OK,
        "{}",
        run_djen_dry.text()
    );
    assert_eq!(run_djen_dry.json()["job"]["status"], "pending");
    assert_eq!(run_djen_dry.json()["job"]["attempts"], 0);
    assert_eq!(run_djen_dry.json()["report"]["queueMutated"], false);

    // Fail-closed: tentar forçar dryRun: false em job criado como dryRun retorna 409.
    let force_live = post_json(
        &router,
        &format!("/api/judicial/jobs/{djen_dry_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "dryRun": false }),
    )
    .await;
    assert_eq!(force_live.status, StatusCode::CONFLICT);
    assert_eq!(force_live.json()["code"], "JOB_NOT_CLAIMABLE");

    // 2. Agenda job live (sem termos -> zero rede) no mesmo portal DJEN e executa com `{}`.
    let enq_djen_live = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "djen",
            "dryRun": false,
        }),
    )
    .await;
    assert_eq!(enq_djen_live.status, StatusCode::CREATED);
    let djen_live_id = enq_djen_live.json()["job"]["id"]
        .as_str()
        .expect("djen_live_id")
        .to_string();

    let run_djen_live = post_json(
        &router,
        &format!("/api/judicial/jobs/{djen_live_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(
        run_djen_live.status,
        StatusCode::OK,
        "job dryRun não pode travar job live em DJEN: {}",
        run_djen_live.text()
    );
    assert_eq!(run_djen_live.json()["job"]["status"], "completed");
    assert_eq!(run_djen_live.json()["job"]["attempts"], 1);
    assert_eq!(run_djen_live.json()["report"]["queueMutated"], true);

    // 3. Mesmo cenário entre `tjrs` (dryRun: true) e `eproc` (live), que compartilham CollectorPortal::Eproc.
    let enq_tjrs_dry = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "tjrs",
            "oabNumber": "333444",
            "oabUf": "RS",
            "dryRun": true,
        }),
    )
    .await;
    assert_eq!(enq_tjrs_dry.status, StatusCode::CREATED);
    let tjrs_dry_id = enq_tjrs_dry.json()["job"]["id"]
        .as_str()
        .expect("tjrs_dry_id")
        .to_string();
    assert_eq!(
        enq_tjrs_dry.json()["job"]["scheduledAt"],
        enq_tjrs_dry.json()["job"]["createdAt"]
    );
    let run_tjrs_dry = post_json(
        &router,
        &format!("/api/judicial/jobs/{tjrs_dry_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(run_tjrs_dry.status, StatusCode::OK);

    let enq_eproc_live = post_json(
        &router,
        "/api/judicial/jobs",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "portal": "eproc",
            "dryRun": false,
        }),
    )
    .await;
    assert_eq!(enq_eproc_live.status, StatusCode::CREATED);
    let eproc_live_id = enq_eproc_live.json()["job"]["id"]
        .as_str()
        .expect("eproc_live_id")
        .to_string();

    let run_eproc_live = post_json(
        &router,
        &format!("/api/judicial/jobs/{eproc_live_id}/run"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(
        run_eproc_live.status,
        StatusCode::OK,
        "job dryRun em tjrs não pode travar job live em eproc: {}",
        run_eproc_live.text()
    );
    assert_eq!(run_eproc_live.json()["job"]["attempts"], 1);
    assert_eq!(run_eproc_live.json()["job"]["lastError"], "auth_required");

    // 4. Jobs dryRun permanecem intactos e listagem mantém ordem coerente por createdAt.
    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let queue_store = CollectorQueueStore::for_workspace(&data_dir, "ws-default", key).expect("q");
    for dry_id in [&djen_dry_id, &tjrs_dry_id] {
        let dry = queue_store
            .list_jobs(None, None)
            .expect("list")
            .into_iter()
            .find(|j| &j.job_id == dry_id)
            .expect("dry job");
        assert_eq!(dry.attempts, 0);
        assert_eq!(dry.next_attempt_at_ms, i64::MAX);
    }

    let list_resp = get(&router, "/api/judicial/jobs", Some(&admin.cookie)).await;
    assert_eq!(list_resp.status, StatusCode::OK);
    let jobs = list_resp.json()["jobs"].as_array().expect("jobs").clone();
    assert_eq!(jobs.len(), 4);
    for pair in jobs.windows(2) {
        let left = pair[0]["createdAt"].as_str().unwrap_or("");
        let right = pair[1]["createdAt"].as_str().unwrap_or("");
        assert!(
            left >= right,
            "ordem fora de createdAt DESC: {left} < {right}"
        );
    }
}

#[tokio::test]
async fn privacidade_cascata_cobre_termos_monitorados_privados_e_cross_workspace() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let router = build_router(test_config(&data_dir, &static_dir)).expect("build_router");

    let admin = setup_admin(&router).await;
    let _ = invite_and_login_user_with_office_role(
        &router,
        &admin,
        "mgr2@example.test",
        "mgr2",
        "admin",
        Some("office_manager"),
    )
    .await;
    let (collab_id, _) = invite_and_login_user(
        &router,
        &admin,
        "termowner@example.test",
        "termowner",
        "collaborator",
    )
    .await;

    let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key");
    let repo = StorageStateRepository::new(
        &data_dir,
        key,
        test_config(&data_dir, &static_dir).version,
        Default::default(),
    )
    .expect("repo");
    repo.save(
        None,
        json!({
            "schemaVersion": 12,
            "dataVersion": 12,
            "terms": [
                {
                    "id": "term-priv-collab",
                    "name": "Termo Particular",
                    "scope": "private",
                    "privateOwnerUserId": collab_id,
                    "ownerUserId": collab_id
                },
                {
                    "id": "term-sup",
                    "name": "Termo Suprimido",
                    "scope": "office",
                    "captureSuppressed": true
                }
            ],
            "processes": [
                {
                    "id": "proc-term-priv",
                    "title": "Processo Vinculado a Termo Privado",
                    "number": "5004444-44.2024.4.04.7100",
                    "scope": "office",
                    "responsibleUserIds": [collab_id],
                    "monitoredTermIds": ["term-priv-collab"]
                },
                {
                    "id": "proc-cross-ws",
                    "title": "Processo de Outro Workspace",
                    "number": "5003333-33.2024.4.04.7100",
                    "scope": "office",
                    "workspaceId": "ws-outro"
                }
            ],
            "publications": [
                {
                    "id": "pub-term-priv",
                    "title": "PubTermoPrivadoUnica",
                    "processId": "proc-term-priv",
                    "monitoredTermIds": ["term-priv-collab"]
                },
                {
                    "id": "pub-term-priv-only",
                    "title": "PubTermoPrivadoIsolado",
                    "monitoredTermIds": ["term-priv-collab"]
                },
                {
                    "id": "pub-term-sup",
                    "title": "PubTermoSuprimidoUnica",
                    "monitoredTermIds": ["term-sup"]
                }
            ],
            "contacts": [],
            "tasks": [],
            "intimations": [],
            "agenda": [],
            "calculations": []
        }),
    )
    .expect("save state");

    // Seed de comunicações para proc-term-priv e proc-cross-ws.
    let comms_store = CommunicationsStore::for_workspace(
        &data_dir,
        "ws-default",
        EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key"),
    )
    .expect("comms");
    comms_store
        .upsert_batch(
            &[
                NewCommunication {
                    source: CommunicationSource::Djen,
                    external_id: Some("ext-term-priv".to_string()),
                    process_number: Some("5004444-44.2024.4.04.7100".to_string()),
                    organ: Some("TRF4".to_string()),
                    published_at: Some("2024-12-01T10:00:00Z".to_string()),
                    summary: "ComunicacaoTermoPrivado".to_string(),
                    body: None,
                    deadline_ref: None,
                },
                NewCommunication {
                    source: CommunicationSource::Djen,
                    external_id: Some("ext-cross-ws".to_string()),
                    process_number: Some("5003333-33.2024.4.04.7100".to_string()),
                    organ: Some("TJRS".to_string()),
                    published_at: Some("2024-12-01T11:00:00Z".to_string()),
                    summary: "ComunicacaoCrossWorkspace".to_string(),
                    body: None,
                    deadline_ref: None,
                },
            ],
            1_767_225_600_000,
        )
        .expect("upsert comms");

    // Seed de documento vinculado a proc-cross-ws diretamente no DocumentsStore.
    let docs_store = atrium_storage::DocumentsStore::for_workspace(
        &data_dir,
        "ws-default",
        EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("key"),
    )
    .expect("docs");
    docs_store
        .put(
            atrium_storage::PutDocumentInput {
                id: "doc-cross-ws-0001",
                process_id: Some("proc-cross-ws"),
                title: "doc-cross-ws.pdf",
                mime_type: "application/pdf",
                visibility_scope: atrium_storage::VisibilityScope::Workspace,
                owner_user_id: Some(&collab_id),
                bytes: b"cross-ws",
            },
            1_767_225_600_000,
        )
        .expect("put cross-ws doc");

    let router = enable_enforced_and_set_roles(&data_dir, &static_dir, &[]);
    let admin = login_user(&router, USERNAME, PASSWORD).await;
    let manager = login_user(&router, "mgr2", COLLAB_PASSWORD).await;
    let collab = login_user(&router, "termowner", COLLAB_PASSWORD).await;

    // Owner sobe doc ligado ao processo com termo privado próprio.
    let term_doc = post_json(
        &router,
        "/api/documents",
        Some(&collab.cookie),
        Some(&collab.csrf),
        &json!({
            "name": "doc-termo-priv.pdf",
            "mimeType": "application/pdf",
            "contentBase64": STANDARD.encode(b"termo-priv"),
            "processId": "proc-term-priv",
        }),
    )
    .await;
    assert_eq!(term_doc.status, StatusCode::CREATED, "{}", term_doc.text());
    let term_doc_id = term_doc.json()["document"]["id"]
        .as_str()
        .expect("term_doc_id")
        .to_string();

    // Nem admin nem office_manager veem publications/docs/comms ocultos por termo privado ou cross-ws.
    for (label, session) in [("admin", &admin), ("manager", &manager)] {
        assert_eq!(
            get(
                &router,
                "/api/search?q=PubTermoPrivadoUnica",
                Some(&session.cookie)
            )
            .await
            .json()["total"],
            0,
            "{label} viu publication legada de termo privado"
        );
        assert_eq!(
            get(
                &router,
                "/api/search?q=PubTermoPrivadoIsolado",
                Some(&session.cookie)
            )
            .await
            .json()["total"],
            0,
            "{label} viu publication legada isolada de termo privado"
        );
        assert_eq!(
            get(
                &router,
                "/api/search?q=PubTermoSuprimidoUnica",
                Some(&session.cookie)
            )
            .await
            .json()["total"],
            0,
            "{label} viu publication legada de termo suprimido"
        );
        let docs_text = get(&router, "/api/documents?limit=20", Some(&session.cookie))
            .await
            .text();
        assert!(
            !docs_text.contains(&term_doc_id),
            "{label} viu doc vinculado a processo de termo privado"
        );
        assert!(
            !docs_text.contains("doc-cross-ws-0001"),
            "{label} viu doc vinculado a processo cross-workspace"
        );
        let comms_text = get(
            &router,
            "/api/communications?limit=20",
            Some(&session.cookie),
        )
        .await
        .text();
        assert!(
            !comms_text.contains("ComunicacaoTermoPrivado"),
            "{label} viu comunicação de processo com termo privado"
        );
        assert!(
            !comms_text.contains("ComunicacaoCrossWorkspace"),
            "{label} viu comunicação de processo cross-workspace"
        );
    }

    // Dono do termo privado vê sua publication e sua comunicação, mas não vê termo suprimido nem cross-ws.
    assert_eq!(
        get(
            &router,
            "/api/search?q=PubTermoPrivadoUnica",
            Some(&collab.cookie)
        )
        .await
        .json()["total"],
        1
    );
    assert_eq!(
        get(
            &router,
            "/api/search?q=PubTermoSuprimidoUnica",
            Some(&collab.cookie)
        )
        .await
        .json()["total"],
        0
    );
    let collab_comms = get(
        &router,
        "/api/communications?limit=20",
        Some(&collab.cookie),
    )
    .await
    .text();
    assert!(collab_comms.contains("ComunicacaoTermoPrivado"));
    assert!(!collab_comms.contains("ComunicacaoCrossWorkspace"));
}
