//! Apoio comum aos testes de integração do servidor.
#![allow(dead_code)]

pub mod pki;

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use atrium_server::{build_router, ServerConfig};
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use serde_json::{json, Value};
use tempfile::TempDir;
use tower::ServiceExt;

pub const USERNAME: &str = "admin";
pub const DISPLAY_NAME: &str = "Administradora Sintética";
pub const EMAIL: &str = "admin@example.test";
pub const PASSWORD: &str = "Senha-Forte-2026!";
/// Chave sintética de 32 bytes (base64) exclusiva dos testes em diretórios
/// temporários; nunca é usada fora deles.
pub const TEST_ENCRYPTION_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
/// Segredo HMAC sintético de setup (base64url, 48 bytes) para testes.
pub const TEST_SESSION_SECRET: &str =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

pub struct TestEnv {
    pub _temp: TempDir,
    pub root: PathBuf,
    pub data_dir: PathBuf,
    pub static_dir: PathBuf,
    pub router: Router,
}

pub fn test_config(data_dir: &Path, static_dir: &Path) -> ServerConfig {
    let mut config = ServerConfig::new(data_dir, static_dir);
    config.bind_addr = "127.0.0.1:0"
        .parse()
        .expect("endereço de teste precisa ser válido");
    config.commit_sha = "commit-sintetico".to_string();
    config = config
        .with_encryption_key(TEST_ENCRYPTION_KEY)
        .expect("chave sintética válida");
    config = config
        .with_session_secret(TEST_SESSION_SECRET)
        .expect("segredo sintético válido");
    config
}

pub fn env_without_static() -> TestEnv {
    let temp = tempfile::tempdir().expect("diretório temporário");
    let root = temp.path().to_path_buf();
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).expect("cria diretório de dados");
    let static_dir = root.join("ui-ausente");
    let config = test_config(&data_dir, &static_dir);
    let router = build_router(config).expect("monta roteador");
    TestEnv {
        _temp: temp,
        root,
        data_dir,
        static_dir,
        router,
    }
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("cria diretório pai");
    }
    fs::write(path, content).expect("grava arquivo de teste");
}

pub fn env_with_static() -> TestEnv {
    let temp = tempfile::tempdir().expect("diretório temporário");
    let root = temp.path().to_path_buf();
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).expect("cria diretório de dados");
    let static_dir = root.join("ui");
    write_file(
        &static_dir.join("index.html"),
        b"<!doctype html><html><head><title>ATRIUM</title></head><body>painel sintetico</body></html>",
    );
    write_file(&static_dir.join("favicon.ico"), b"\x00\x01\x02\x03");
    write_file(
        &static_dir.join("robots.txt"),
        b"User-agent: *\nDisallow:\n",
    );
    write_file(&static_dir.join("assets/app.css"), b"body { color: #111; }");
    write_file(
        &static_dir.join("assets/fonts/inter-400.ttf"),
        b"fonte-sintetica",
    );
    write_file(&static_dir.join("css/site.css"), b"main { margin: 0; }");
    write_file(
        &static_dir.join("js/app.js"),
        b"export const pronto = true;",
    );
    write_file(&static_dir.join("js/app.exe"), b"binario-negado");
    write_file(
        &static_dir.join(".env"),
        b"SEGREDO_NAO_SERVE=nao-pode-vazar\n",
    );
    write_file(
        &static_dir.join("data/security.json"),
        b"{\"segredo\":\"nao-pode-vazar\"}",
    );
    write_file(&static_dir.join(".git/config"), b"[core]\n\tbare = false\n");
    write_file(
        &static_dir.join("lib/security.mjs"),
        b"export const segredo = 'nao-pode-vazar';",
    );
    write_file(&static_dir.join("tests/x.mjs"), b"nao-pode-vazar");
    write_file(&static_dir.join("package.json"), b"{\"name\":\"negado\"}");
    write_file(
        &static_dir.join("Cargo.toml"),
        b"[package]\nname=\"negado\"",
    );
    write_file(&static_dir.join("extras/pagina.html"), b"<p>negado</p>");
    let config = test_config(&data_dir, &static_dir);
    let router = build_router(config).expect("monta roteador");
    TestEnv {
        _temp: temp,
        root,
        data_dir,
        static_dir,
        router,
    }
}

#[derive(Debug)]
pub struct TestResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl TestResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("corpo não é JSON válido ({error}): {}", self.text()))
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|value| value.to_str().ok())
    }

    pub fn set_cookies(&self) -> Vec<String> {
        self.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(str::to_string))
            .collect()
    }

    pub fn session_cookie(&self) -> String {
        self.set_cookies()
            .iter()
            .find_map(|cookie| {
                let first = cookie.split(';').next()?.trim();
                first
                    .starts_with("atrium_session=")
                    .then(|| first.to_string())
            })
            .expect("resposta precisa emitir cookie atrium_session")
    }

    pub fn is_json(&self) -> bool {
        self.header(header::CONTENT_TYPE.as_str())
            .is_some_and(|value| value.starts_with("application/json"))
    }
}

pub async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    extra_headers: &[(String, String)],
    body: Vec<u8>,
) -> TestResponse {
    send_with_peer(router, method, uri, None, extra_headers, body).await
}

/// Envia requisição injetando `ConnectInfo` (IP/porta do socket) como no
/// servidor real, permitindo testar chaves de throttle derivadas do peer.
pub async fn send_with_peer(
    router: &Router,
    method: &str,
    uri: &str,
    peer: Option<SocketAddr>,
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
    let mut request = builder
        .body(Body::from(body))
        .expect("requisição HTTP de teste válida");
    if let Some(peer) = peer {
        request.extensions_mut().insert(ConnectInfo(peer));
    }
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

pub async fn get(router: &Router, uri: &str, cookie: Option<&str>) -> TestResponse {
    let mut extra = Vec::new();
    if let Some(cookie) = cookie {
        extra.push(("cookie".to_string(), cookie.to_string()));
    }
    send(router, "GET", uri, &extra, Vec::new()).await
}

pub async fn get_with_headers(router: &Router, uri: &str, extra: &[(&str, &str)]) -> TestResponse {
    let extra: Vec<(String, String)> = extra
        .iter()
        .map(|(name, value)| ((*name).to_string(), (*value).to_string()))
        .collect();
    send(router, "GET", uri, &extra, Vec::new()).await
}

pub async fn post_raw(
    router: &Router,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: Vec<u8>,
) -> TestResponse {
    let mut extra = Vec::new();
    if let Some(cookie) = cookie {
        extra.push(("cookie".to_string(), cookie.to_string()));
    }
    if let Some(csrf) = csrf {
        extra.push(("x-csrf-token".to_string(), csrf.to_string()));
    }
    send(router, "POST", uri, &extra, body).await
}

pub async fn post_json(
    router: &Router,
    uri: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    body: &Value,
) -> TestResponse {
    post_raw(
        router,
        uri,
        cookie,
        csrf,
        serde_json::to_vec(body).expect("serializa JSON de teste"),
    )
    .await
}

pub async fn issue_step_up_with_code(
    router: &Router,
    session: &Session,
    scope: &str,
    code: &str,
) -> String {
    let resp = post_json(
        router,
        "/api/auth/step-up",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({ "scope": scope, "password": PASSWORD, "code": code }),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    resp.json()["stepUpToken"]
        .as_str()
        .expect("stepUpToken")
        .to_string()
}

pub async fn issue_step_up_with_password(
    router: &Router,
    session: &Session,
    scope: &str,
    password: &str,
) -> String {
    let resp = post_json(
        router,
        "/api/auth/step-up",
        Some(&session.cookie),
        Some(&session.csrf),
        &json!({
            "scope": scope,
            "password": password,
        }),
    )
    .await;
    assert_eq!(
        resp.status,
        StatusCode::OK,
        "step-up ({scope}) falhou: {}",
        resp.text()
    );
    resp.json()["stepUpToken"]
        .as_str()
        .expect("stepUpToken")
        .to_string()
}

pub async fn issue_step_up(router: &Router, session: &Session, scope: &str) -> String {
    issue_step_up_with_password(router, session, scope, PASSWORD).await
}

pub async fn post_json_with_step_up(
    router: &Router,
    uri: &str,
    session: &Session,
    step_up_token: &str,
    body: &Value,
) -> TestResponse {
    send(
        router,
        "POST",
        uri,
        &[
            ("cookie".to_string(), session.cookie.clone()),
            ("x-csrf-token".to_string(), session.csrf.clone()),
            ("x-step-up-token".to_string(), step_up_token.to_string()),
        ],
        serde_json::to_vec(body).expect("serializa JSON de teste"),
    )
    .await
}

pub async fn post_json_step_up(
    router: &Router,
    uri: &str,
    session: &Session,
    scope: &str,
    body: &Value,
) -> TestResponse {
    let token = issue_step_up(router, session, scope).await;
    post_json_with_step_up(router, uri, session, &token, body).await
}

pub async fn delete_with_step_up(
    router: &Router,
    uri: &str,
    session: &Session,
    step_up_token: &str,
) -> TestResponse {
    send(
        router,
        "DELETE",
        uri,
        &[
            ("cookie".to_string(), session.cookie.clone()),
            ("x-csrf-token".to_string(), session.csrf.clone()),
            ("x-step-up-token".to_string(), step_up_token.to_string()),
        ],
        Vec::new(),
    )
    .await
}

pub async fn delete_step_up(
    router: &Router,
    uri: &str,
    session: &Session,
    scope: &str,
) -> TestResponse {
    let token = issue_step_up(router, session, scope).await;
    delete_with_step_up(router, uri, session, &token).await
}

pub fn setup_payload() -> Value {
    json!({
        "username": USERNAME,
        "displayName": DISPLAY_NAME,
        "email": EMAIL,
        "password": PASSWORD,
        "confirmPassword": PASSWORD,
    })
}

#[derive(Debug, Clone)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
}

/// Sessão contida em uma resposta que emite cookie e `csrfToken` novos.
pub fn session_from(response: &TestResponse) -> Session {
    Session {
        cookie: response.session_cookie(),
        csrf: response.json()["csrfToken"]
            .as_str()
            .expect("csrfToken na resposta")
            .to_string(),
    }
}

pub async fn setup_admin(router: &Router) -> Session {
    let response = post_json(router, "/api/auth/setup", None, None, &setup_payload()).await;
    assert_eq!(
        response.status,
        StatusCode::OK,
        "setup falhou: {}",
        response.text()
    );
    let begin = response.json();
    if begin["authenticated"] == true {
        // Adaptadores de referência (um passo) ainda usados nos testes de contrato.
        let csrf = begin["csrfToken"]
            .as_str()
            .expect("csrfToken no setup")
            .to_string();
        return Session {
            cookie: response.session_cookie(),
            csrf,
        };
    }
    // Fluxo real em duas etapas: conclui sem MFA (skipMfa) para os testes
    // gerais; o fluxo TOTP/recuperação tem testes dedicados.
    let setup_token = begin["setupToken"]
        .as_str()
        .expect("setupToken no desafio de setup")
        .to_string();
    let verify = post_json(
        router,
        "/api/auth/setup/verify",
        None,
        None,
        &json!({ "setupToken": setup_token, "skipMfa": true }),
    )
    .await;
    assert_eq!(
        verify.status,
        StatusCode::OK,
        "setup/verify falhou: {}",
        verify.text()
    );
    let body = verify.json();
    let csrf = body["csrfToken"]
        .as_str()
        .expect("csrfToken no setup/verify")
        .to_string();
    Session {
        cookie: verify.session_cookie(),
        csrf,
    }
}

pub async fn save_state(
    router: &Router,
    session: &Session,
    state: Value,
    expected_revision: Option<&str>,
) -> TestResponse {
    let body = json!({
        "state": state,
        "expectedRevision": expected_revision,
    });
    post_json(
        router,
        "/api/state",
        Some(&session.cookie),
        Some(&session.csrf),
        &body,
    )
    .await
}

pub fn assert_security_headers(response: &TestResponse) {
    let csp = response
        .header("content-security-policy")
        .expect("CSP obrigatória");
    assert_eq!(
        csp,
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; \
         style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; \
         connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; \
         frame-ancestors 'none'"
    );
    assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval'"));
    assert!(!csp.contains("'unsafe-eval'"));
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("object-src 'none'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(csp.contains("base-uri 'self'"));
    assert!(!csp.contains("https:"));
    assert_eq!(response.header("x-frame-options"), Some("DENY"));
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(response.header("referrer-policy"), Some("no-referrer"));
    assert!(response
        .header("permissions-policy")
        .is_some_and(|value| value.contains("camera=()")));
    assert_eq!(
        response.header("cross-origin-opener-policy"),
        Some("same-origin")
    );
    assert_eq!(
        response.header("cross-origin-resource-policy"),
        Some("same-origin")
    );
}

pub fn assert_api_headers(response: &TestResponse) {
    assert_eq!(
        response.header("x-atrium-api-version"),
        Some(atrium_server::API_CONTRACT_VERSION)
    );
    assert_eq!(
        response.header("x-atrium-api-stability"),
        Some(atrium_server::API_STABILITY)
    );
}
