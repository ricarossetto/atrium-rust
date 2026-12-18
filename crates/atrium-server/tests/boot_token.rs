//! Contrato do shell desktop: `ATRIUM_BOOT_TOKEN` → `bootToken` em
//! `GET /api/health`. Binário de teste próprio para manipular o ambiente com
//! segurança (um único teste por processo).

use std::fs;
use std::path::PathBuf;

use atrium_server::{build_router, ServerConfig};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use serde_json::Value;
use tower::ServiceExt;

const KEYS: &[&str] = &[
    "ATRIUM_HOST",
    "ATRIUM_PORT",
    "PORT",
    "ATRIUM_DATA_DIR",
    "JURISFLOW_DATA_DIR",
    "KELLER_DATA_DIR",
    "ATRIUM_STATIC_DIR",
    "ATRIUM_UI_DIR",
    "ATRIUM_COMMIT_SHA",
    "COMMIT_SHA",
    "GIT_SHA",
    "ATRIUM_SECURE_COOKIE",
    "ATRIUM_MAX_STATE_BYTES",
    "ATRIUM_ENV",
    "ATRIUM_ENCRYPTION_KEY",
    "AUTH_ENCRYPTION_KEY",
    "ATRIUM_SESSION_SECRET",
    "AUTH_SESSION_SECRET",
    "ATRIUM_BOOT_TOKEN",
];
const SYNTHETIC_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

struct EnvGuard {
    saved: Vec<(&'static str, Option<String>)>,
    temp: tempfile::TempDir,
}

impl EnvGuard {
    fn new() -> Self {
        let saved = KEYS
            .iter()
            .map(|key| (*key, std::env::var(key).ok()))
            .collect();
        let guard = Self {
            saved,
            temp: tempfile::tempdir().expect("diretório temporário"),
        };
        for key in KEYS {
            std::env::remove_var(key);
        }
        guard
    }

    fn data_dir(&self) -> PathBuf {
        self.temp.path().join("data")
    }

    fn static_dir(&self) -> PathBuf {
        self.temp.path().join("ui")
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.saved {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

async fn get_token_body(router: &Router, uri: &str) -> Value {
    let request = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Body::empty())
        .expect("requisição válida");
    let response = router
        .clone()
        .oneshot(request)
        .await
        .expect("resposta JSON");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .expect("corpo JSON");
    serde_json::from_slice(&body).expect("JSON válido")
}

async fn get_health(router: &Router) -> Value {
    get_token_body(router, "/api/health").await
}

#[tokio::test]
async fn boot_token_de_env_aparece_somente_quando_definido_e_nao_vaza_em_debug() {
    let env = EnvGuard::new();
    let data_dir = env.data_dir();
    fs::create_dir_all(&data_dir).expect("data dir");
    std::env::set_var("ATRIUM_HOST", "127.0.0.1");
    std::env::set_var("ATRIUM_PORT", "0");
    std::env::set_var("ATRIUM_DATA_DIR", &data_dir);
    std::env::set_var("ATRIUM_STATIC_DIR", env.static_dir());
    std::env::set_var("ATRIUM_ENCRYPTION_KEY", SYNTHETIC_KEY);

    // Sem a env: payload atual, sem o campo bootToken.
    let config_without = ServerConfig::from_env().expect("config sem boot token");
    assert_eq!(config_without.boot_token(), None);
    let router_without = build_router(config_without).expect("router sem boot token");
    let body_without = get_health(&router_without).await;
    assert_eq!(body_without["ok"], true);
    assert!(body_without.get("bootToken").is_none());

    // Env vazia ou só espaços equivale a ausente.
    std::env::set_var("ATRIUM_BOOT_TOKEN", "   ");
    let config_empty = ServerConfig::from_env().expect("config boot token vazio");
    assert_eq!(config_empty.boot_token(), None);
    let router_empty = build_router(config_empty).expect("router boot token vazio");
    let body_empty = get_health(&router_empty).await;
    assert!(body_empty.get("bootToken").is_none());

    // Com a env: devolve exatamente o valor em /api/health, sem log/segredo.
    let token = "token-abertura-sintetico-123";
    std::env::set_var("ATRIUM_BOOT_TOKEN", token);
    let config = ServerConfig::from_env().expect("config com boot token");
    assert_eq!(config.boot_token(), Some(token));
    assert!(!format!("{config:?}").contains(token));
    let router = build_router(config).expect("router com boot token");
    let body = get_health(&router).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["bootToken"], token);
    assert_eq!(body["storeStatus"], "NEW_INSTALL");
    assert_eq!(body["storeIntegrity"], "ok");
    // O `/api/version` mantém o payload de saúde sem expor o token.
    let version = get_token_body(&router, "/api/version").await;
    assert_eq!(version["ok"], true);
    assert!(version.get("bootToken").is_none());
}
