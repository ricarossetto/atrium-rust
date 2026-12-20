mod support;

use std::fs;
use std::sync::Arc;

use atrium_judicial::http::{HttpClient, HttpRequest, HttpResponse, TransportError};
use atrium_server::{
    build_router, run_collector_diagnose, CollectorRuntime, DiagnoseRequest, DiagnoseStatus,
    SystemClock,
};
use axum::http::StatusCode;
use serde_json::json;

use support::{
    assert_security_headers, env_with_static, get, post_json, send, setup_admin, test_config,
};

fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

#[tokio::test]
async fn estaticos_etag_304_gzip_cache_control_e_novas_rotas_spa() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    let static_dir = temp.path().join("ui");
    fs::create_dir_all(&data_dir).expect("data_dir");
    fs::create_dir_all(static_dir.join("assets/fonts")).expect("fonts");

    let large_wasm = "WASM-PAYLOAD-REPETITIVO-".repeat(250);
    fs::write(
        static_dir.join("index.html"),
        "<html><body>atrium</body></html>",
    )
    .expect("index");
    fs::write(static_dir.join("atrium_ui_bg.wasm"), large_wasm.as_bytes()).expect("wasm");
    fs::write(
        static_dir.join("assets/fonts/inter-400.woff2"),
        vec![0u8; 2048],
    )
    .expect("woff2");

    let router = build_router(test_config(&data_dir, &static_dir)).expect("router");

    // Novas rotas SPA em PANEL_ROUTES (P2-2).
    for route in [
        "/gestao/calculos",
        "/acesso",
        "/sistema/credenciais-judiciais",
    ] {
        let resp = get(&router, route, None).await;
        assert_eq!(resp.status, StatusCode::OK, "rota SPA {route}");
        assert!(resp.text().contains("atrium"));
        assert_eq!(
            resp.header("cache-control"),
            Some("no-cache, must-revalidate")
        );
        assert!(resp.header("etag").is_some());
    }

    // ETag + 304 Not Modified em estático WASM + compressão gzip.
    let wasm_gz = send(
        &router,
        "GET",
        "/atrium_ui_bg.wasm",
        &hdrs(&[("Accept-Encoding", "gzip, deflate")]),
        Vec::new(),
    )
    .await;
    assert_eq!(wasm_gz.status, StatusCode::OK);
    assert_eq!(wasm_gz.header("content-encoding"), Some("gzip"));
    assert!(wasm_gz
        .header("vary")
        .is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
    assert_eq!(
        wasm_gz.header("cache-control"),
        Some("public, max-age=0, must-revalidate")
    );
    assert!(
        wasm_gz.body.len() < large_wasm.len(),
        "corpo gzip deve ser menor que o bruto"
    );
    let etag = wasm_gz.header("etag").expect("etag presente").to_string();

    let wasm_304 = send(
        &router,
        "GET",
        "/atrium_ui_bg.wasm",
        &hdrs(&[("If-None-Match", &etag), ("Accept-Encoding", "gzip")]),
        Vec::new(),
    )
    .await;
    assert_eq!(wasm_304.status, StatusCode::NOT_MODIFIED);
    assert!(wasm_304.body.is_empty());
    assert_eq!(wasm_304.header("etag"), Some(etag.as_str()));

    // Fonte woff2: cache longo e sem gzip (já comprimida).
    let font = send(
        &router,
        "GET",
        "/assets/fonts/inter-400.woff2",
        &hdrs(&[("Accept-Encoding", "gzip")]),
        Vec::new(),
    )
    .await;
    assert_eq!(font.status, StatusCode::OK);
    assert_eq!(font.header("cache-control"), Some("public, max-age=604800"));
    assert_eq!(font.header("content-encoding"), None);

    // APIs continuam com Cache-Control: no-store.
    let health = get(&router, "/api/health", None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert!(health
        .header("cache-control")
        .is_some_and(|v| v.contains("no-store")));
    assert_security_headers(&health);
}

#[tokio::test]
async fn api_state_304_rapido_e_compressao_gzip_json() {
    let env = env_with_static();
    let admin = setup_admin(&env.router).await;

    // Salva estado grande o suficiente (>= 1 KiB) para acionar gzip.
    let processes: Vec<_> = (0..25)
        .map(|i| {
            json!({
                "id": format!("proc-{i}"),
                "number": format!("50000{:02}-79.2026.8.21.0016", i + 1),
                "title": format!("Processo de teste de compressão número {i}"),
                "status": "Ativo",
                "scope": "office"
            })
        })
        .collect();
    let state_payload = json!({
        "state": {
            "schemaVersion": 12,
            "dataVersion": 12,
            "terms": [],
            "sources": [],
            "intimations": [],
            "tasks": [],
            "processes": processes,
            "agenda": [],
            "contacts": [],
            "documents": [],
            "calculations": [],
            "officeExpenses": [],
            "officeRecurringExpenses": [],
            "officeImportRules": [],
            "audit": [],
            "customPrompts": [],
            "customLinks": [],
            "communications": [],
            "settings": {"officeName": "Escritório Gzip"},
            "configuration": {}
        }
    });
    let saved = post_json(
        &env.router,
        "/api/state",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &state_payload,
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK);
    let etag = saved.header("etag").expect("etag").to_string();

    // GET /api/state com Accept-Encoding: gzip retorna comprimido + Vary.
    let fetched_gz = send(
        &env.router,
        "GET",
        "/api/state",
        &hdrs(&[("Cookie", &admin.cookie), ("Accept-Encoding", "gzip")]),
        Vec::new(),
    )
    .await;
    assert_eq!(fetched_gz.status, StatusCode::OK);
    assert_eq!(fetched_gz.header("content-encoding"), Some("gzip"));
    assert!(fetched_gz.header("vary").is_some_and(
        |v| v.contains("Cookie") && v.to_ascii_lowercase().contains("accept-encoding")
    ));
    assert_eq!(fetched_gz.header("etag"), Some(etag.as_str()));

    // GET /api/state com If-None-Match retorna 304 Not Modified via current_revision.
    let fetched_304 = send(
        &env.router,
        "GET",
        "/api/state",
        &hdrs(&[
            ("Cookie", &admin.cookie),
            ("If-None-Match", &etag),
            ("Accept-Encoding", "gzip"),
        ]),
        Vec::new(),
    )
    .await;
    assert_eq!(fetched_304.status, StatusCode::NOT_MODIFIED);
    assert!(fetched_304.body.is_empty());
    assert_eq!(fetched_304.header("etag"), Some(etag.as_str()));
}

#[test]
fn diagnose_djen_geo_blocked_e_datajud_fallback_chave_wiki() {
    struct MockJudicialClient;
    impl HttpClient for MockJudicialClient {
        fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
            if request.url.contains("comunicaapi") {
                let mut resp = HttpResponse::new(
                    403,
                    "The Amazon CloudFront distribution is configured to block access from your country.",
                );
                resp.headers
                    .push(("server".to_string(), "CloudFront".to_string()));
                resp.headers
                    .push(("x-cache".to_string(), "Error from cloudfront".to_string()));
                return Ok(resp);
            }
            if request.url.contains("datajud-wiki") {
                return Ok(HttpResponse::new(
                    200,
                    "<html><body><p>Authorization: APIKey cDZHYzlZa0JadVREZDJCendQbXY6SkJlTzNjLV9TRENyQk1RdnFKZGRQdw==</p></body></html>",
                ));
            }
            if request.url.contains("_search") {
                assert!(
                    request
                        .header("Authorization")
                        .is_some_and(|v| v.starts_with("APIKey cDZHYzlZa0JadVREZDJCendQbXY")),
                    "deve enviar a chave pública extraída automaticamente da wiki"
                );
                return Ok(HttpResponse::new(
                    200,
                    json!({
                        "hits": {
                            "total": { "value": 0 },
                            "hits": []
                        }
                    })
                    .to_string(),
                ));
            }
            Ok(HttpResponse::new(404, ""))
        }
    }

    let runtime = CollectorRuntime::default().with_http_factory(Arc::new(|_| {
        Box::new(MockJudicialClient) as Box<dyn HttpClient>
    }));
    let clock = SystemClock;

    // 1) DJEN CloudFront 403 -> status geo_blocked com orientação acionável.
    let mut djen_req = DiagnoseRequest::default();
    djen_req.portal = "djen".to_string();
    djen_req.oab_number = Some("000000".to_string());
    djen_req.oab_uf = Some("RS".to_string());
    djen_req.dry_run = false;
    let djen_resp = run_collector_diagnose(None, "ws-default", &djen_req, &runtime, &clock);
    assert_eq!(djen_resp.status, DiagnoseStatus::GeoBlocked);
    assert_eq!(djen_resp.status.as_str(), "geo_blocked");
    assert!(djen_resp.summary.contains("ATRIUM_JUDICIAL_EGRESS_PROXY"));

    // 2) DataJud sem DATAJUD_API_KEY no runtime -> busca automaticamente da wiki e conclui Ok.
    let mut datajud_req = DiagnoseRequest::default();
    datajud_req.portal = "datajud".to_string();
    datajud_req.cnj = Some("5000001-79.2026.8.21.0016".to_string());
    datajud_req.dry_run = false;
    let datajud_resp = run_collector_diagnose(None, "ws-default", &datajud_req, &runtime, &clock);
    assert_eq!(datajud_resp.status, DiagnoseStatus::Ok);
    assert!(datajud_resp.ok);
}
