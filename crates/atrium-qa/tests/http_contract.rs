//! Testes de contrato HTTP de `atrium-server` com portas em memória:
//! validação de schema (12 aceito, futuro 422 `FUTURE_SCHEMA`), conflito de
//! revisão (409), CSRF/sessão obrigatórios e ETag/If-None-Match (304).

use std::sync::Arc;

use atrium_server::{
    build_router_with_ports,
    ports::{SchemaVersionValidator, SystemClock},
    reference::{InMemoryStateRepository, ReferenceAuthService},
    ServerConfig,
};
use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tower::ServiceExt;

#[derive(Debug)]
struct TestResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl TestResponse {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("corpo não é JSON válido ({error}): {}", self.text()))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect()
    }
}

fn test_router() -> Router {
    let mut config = ServerConfig::new("dados-qa", "ui-qa");
    config.bind_addr = "127.0.0.1:0"
        .parse()
        .expect("endereço de teste precisa ser válido");
    build_router_with_ports(
        config,
        Arc::new(InMemoryStateRepository::new()),
        Arc::new(ReferenceAuthService::in_memory()),
        Arc::new(SchemaVersionValidator),
        Arc::new(SystemClock),
    )
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
) -> TestResponse {
    let parsed_method = Method::from_bytes(method.as_bytes()).expect("método HTTP válido");
    let mut builder = Request::builder().method(parsed_method).uri(uri);
    let mut has_content_type = false;
    for (name, value) in extra_headers {
        if name.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if !body.is_empty() && !has_content_type {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let request = builder
        .body(Body::from(body))
        .expect("requisição HTTP de teste válida");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("roteador precisa responder");
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("corpo da resposta")
        .to_vec();
    TestResponse {
        status,
        headers,
        body,
    }
}

async fn setup(router: &Router) -> (String, String) {
    let payload = json!({
        "username": "admin",
        "displayName": "Administradora Sintética",
        "email": "admin@example.test",
        "password": "Senha-Forte-2026!",
        "confirmPassword": "Senha-Forte-2026!",
    });
    let response = send(
        router,
        "POST",
        "/api/auth/setup",
        &[],
        serde_json::to_vec(&payload).expect("JSON de setup"),
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "setup falhou: {}",
        response.text()
    );
    let body = response.json();
    let csrf = body["csrfToken"]
        .as_str()
        .expect("csrfToken no setup")
        .to_string();
    let cookie = response
        .set_cookies()
        .into_iter()
        .find_map(|cookie| {
            let first = cookie.split(';').next()?.trim();
            first
                .starts_with("atrium_session=")
                .then(|| first.to_string())
        })
        .expect("cookie atrium_session no setup");
    (cookie, csrf)
}

async fn post_state(
    router: &Router,
    cookie: &str,
    csrf: &str,
    expected_revision: Option<&str>,
    payload: Value,
) -> TestResponse {
    let mut body = payload;
    if let Some(revision) = expected_revision {
        body["expectedRevision"] = json!(revision);
    }
    let mut headers = Vec::new();
    if !cookie.is_empty() {
        headers.push(("cookie".to_string(), cookie.to_string()));
    }
    if !csrf.is_empty() {
        headers.push(("x-csrf-token".to_string(), csrf.to_string()));
    }
    send(
        router,
        "POST",
        "/api/state",
        &headers,
        serde_json::to_vec(&body).expect("JSON de estado"),
    )
    .await
}

async fn get_state(router: &Router, cookie: &str, if_none_match: Option<&str>) -> TestResponse {
    let mut headers = Vec::new();
    if !cookie.is_empty() {
        headers.push(("cookie".to_string(), cookie.to_string()));
    }
    if let Some(value) = if_none_match {
        headers.push(("if-none-match".to_string(), value.to_string()));
    }
    send(router, "GET", "/api/state", &headers, Vec::new()).await
}

#[tokio::test]
async fn schema_12_aceito_schema_futuro_422_e_conflito_409() {
    let router = test_router();
    let (cookie, csrf) = setup(&router).await;

    // Schema 12 (e ausência de schema) é aceito.
    let response = post_state(
        &router,
        &cookie,
        &csrf,
        None,
        json!({ "state": { "schemaVersion": 12, "processos": [] } }),
    )
    .await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "estado válido recusado: {}",
        response.text()
    );
    let revision = response.json()["revision"]
        .as_str()
        .expect("revisão devolvida")
        .to_string();

    let response = post_state(
        &router,
        &cookie,
        &csrf,
        Some(&revision),
        json!({ "state": { "schemaVersion": 12 } }),
    )
    .await;
    assert_eq!(response.status, StatusCode::OK);

    // Schema futuro vira 422 com código FUTURE_SCHEMA (sem gravar).
    let response = post_state(
        &router,
        &cookie,
        &csrf,
        None,
        json!({ "state": { "schemaVersion": 13 } }),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    let body = response.json();
    assert_eq!(body["code"], "FUTURE_SCHEMA");
    assert!(body["message"]
        .as_str()
        .is_some_and(|message| message.contains("schema 13")));

    // dataVersion é o fallback quando schemaVersion não está presente.
    let response = post_state(
        &router,
        &cookie,
        &csrf,
        None,
        json!({ "state": { "dataVersion": 99 } }),
    )
    .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(response.json()["code"], "FUTURE_SCHEMA");

    // Estado não-objeto é 400.
    let response = post_state(&router, &cookie, &csrf, None, json!({ "state": [1, 2, 3] })).await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    // Revisão divergente (corpo ou If-Match) é 409 REVISION_CONFLICT.
    let response = post_state(
        &router,
        &cookie,
        &csrf,
        Some("revisao-inexistente"),
        json!({ "state": { "schemaVersion": 12 } }),
    )
    .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
    assert_eq!(response.json()["code"], "REVISION_CONFLICT");

    let headers = vec![
        ("cookie".to_string(), cookie.clone()),
        ("x-csrf-token".to_string(), csrf.clone()),
        (
            "if-match".to_string(),
            "\"etag-que-nao-existe\"".to_string(),
        ),
    ];
    let response = send(
        &router,
        "POST",
        "/api/state",
        &headers,
        serde_json::to_vec(&json!({ "state": { "schemaVersion": 12 } })).expect("JSON"),
    )
    .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn sessao_e_csrf_sao_obrigatorios() {
    let router = test_router();
    let (cookie, csrf) = setup(&router).await;

    let anonymous = get_state(&router, "", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(anonymous.json()["code"], "NOT_AUTHENTICATED");

    let without_csrf = post_state(
        &router,
        &cookie,
        "",
        None,
        json!({ "state": { "schemaVersion": 12 } }),
    )
    .await;
    assert_eq!(without_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(without_csrf.json()["code"], "INVALID_CSRF_TOKEN");

    let wrong_csrf = post_state(
        &router,
        &cookie,
        "errado",
        None,
        json!({ "state": { "schemaVersion": 12 } }),
    )
    .await;
    assert_eq!(wrong_csrf.status, StatusCode::FORBIDDEN);

    let without_session = post_state(
        &router,
        "",
        &csrf,
        None,
        json!({ "state": { "schemaVersion": 12 } }),
    )
    .await;
    assert_eq!(without_session.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn etag_e_if_none_match_respondem_304_so_para_o_mesmo_principal() {
    let router = test_router();
    let (cookie, csrf) = setup(&router).await;

    let saved = post_state(
        &router,
        &cookie,
        &csrf,
        None,
        json!({ "state": { "schemaVersion": 12, "tarefas": [] } }),
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK);

    let first = get_state(&router, &cookie, None).await;
    assert_eq!(first.status, StatusCode::OK);
    let etag = first
        .header("etag")
        .expect("ETag obrigatória no GET")
        .to_string();
    assert!(etag.starts_with('"') && etag.ends_with('"'));

    let strong = get_state(&router, &cookie, Some(&etag)).await;
    assert_eq!(strong.status, StatusCode::NOT_MODIFIED);
    assert!(strong.body.is_empty());

    let weak = get_state(&router, &cookie, Some(&format!("W/{etag}"))).await;
    assert_eq!(weak.status, StatusCode::NOT_MODIFIED);

    let stale = get_state(&router, &cookie, Some("\"etag-antiga\"")).await;
    assert_eq!(stale.status, StatusCode::OK);
    assert_eq!(stale.header("etag"), Some(etag.as_str()));
}
