mod support;

use atrium_server::SCHEMA_VERSION;
use axum::http::StatusCode;

use support::{
    assert_security_headers, env_with_static, env_without_static, get, send, TestResponse,
};

fn assert_not_found_json(response: &TestResponse) {
    assert_eq!(
        response.status,
        StatusCode::NOT_FOUND,
        "corpo inesperado: {}",
        response.text()
    );
    assert!(response.is_json());
    assert_eq!(response.json()["message"], "Arquivo não encontrado.");
    assert_security_headers(response);
}

#[tokio::test]
async fn estaticos_publicos_painel_spa_head_e_headers() {
    let env = env_with_static();

    let root = get(&env.router, "/", None).await;
    assert_eq!(root.status, StatusCode::OK);
    assert!(root.text().contains("painel sintetico"));
    assert_eq!(
        root.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        root.header("cache-control"),
        Some("no-cache, must-revalidate")
    );
    assert!(root.header("etag").is_some());
    assert_security_headers(&root);
    assert!(root
        .header("content-length")
        .is_some_and(|value| value.parse::<u64>().is_ok_and(|len| len > 0)));

    for panel_route in [
        "/app",
        "/login",
        "/trabalho/processos",
        "/trabalho/publicacoes",
        "/sistema/configuracoes",
        "/login/",
    ] {
        let response = get(&env.router, panel_route, None).await;
        assert_eq!(response.status, StatusCode::OK, "rota {panel_route}");
        assert!(response.text().contains("painel sintetico"));
        assert_eq!(
            response.header("content-type"),
            Some("text/html; charset=utf-8")
        );
        assert_security_headers(&response);
    }

    for (path, mime, expected, expected_cache) in [
        (
            "/index.html",
            "text/html; charset=utf-8",
            "painel sintetico",
            "no-cache, must-revalidate",
        ),
        (
            "/robots.txt",
            "text/plain; charset=utf-8",
            "User-agent",
            "public, max-age=0, must-revalidate",
        ),
        (
            "/assets/app.css",
            "text/css; charset=utf-8",
            "color",
            "public, max-age=0, must-revalidate",
        ),
        (
            "/assets/fonts/inter-400.ttf",
            "font/ttf",
            "fonte-sintetica",
            "public, max-age=604800",
        ),
        (
            "/css/site.css",
            "text/css; charset=utf-8",
            "margin",
            "public, max-age=0, must-revalidate",
        ),
        (
            "/js/app.js",
            "text/javascript; charset=utf-8",
            "export const pronto",
            "public, max-age=0, must-revalidate",
        ),
        ("/favicon.ico", "image/x-icon", "", "public, max-age=604800"),
    ] {
        let response = get(&env.router, path, None).await;
        assert_eq!(response.status, StatusCode::OK, "caminho {path}");
        assert_eq!(response.header("content-type"), Some(mime), "mime {path}");
        assert!(response.text().contains(expected), "conteúdo {path}");
        assert_security_headers(&response);
        assert_eq!(response.header("cache-control"), Some(expected_cache));
        assert!(response.header("etag").is_some(), "etag ausente em {path}");
    }

    let with_query = get(&env.router, "/index.html?cache=1", None).await;
    assert_eq!(with_query.status, StatusCode::OK);

    let head = send(&env.router, "HEAD", "/index.html", &[], Vec::new()).await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_eq!(
        head.header("content-type"),
        Some("text/html; charset=utf-8")
    );
    assert!(head
        .header("content-length")
        .is_some_and(|value| value.parse::<u64>().is_ok_and(|len| len > 0)));
    assert_security_headers(&head);

    let post_static = send(&env.router, "POST", "/index.html", &[], Vec::new()).await;
    assert_eq!(post_static.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(post_static.is_json());
    assert_eq!(
        post_static.json()["message"],
        "Método não permitido para este endereço."
    );
    assert_security_headers(&post_static);

    let post_health = send(&env.router, "POST", "/api/health", &[], Vec::new()).await;
    assert_eq!(post_health.status, StatusCode::METHOD_NOT_ALLOWED);
    assert!(post_health.is_json());
    assert_eq!(
        post_health.header("x-atrium-api-version"),
        Some(atrium_server::API_CONTRACT_VERSION)
    );
    assert_security_headers(&post_health);

    let unknown_panel = get(&env.router, "/rota-inexistente", None).await;
    assert_not_found_json(&unknown_panel);
    assert!(!unknown_panel.text().contains("painel sintetico"));

    let unknown_panel_json = get(&env.router, "/api.json", None).await;
    assert_not_found_json(&unknown_panel_json);
}

#[tokio::test]
async fn estaticos_bloqueiam_privados_travessia_e_codificacao_excessiva() {
    let env = env_with_static();

    let denied = [
        "/.env",
        "/data/security.json",
        "/.git/config",
        "/lib/security.mjs",
        "/tests/x.mjs",
        "/package.json",
        "/Cargo.toml",
        "/js/app.exe",
        "/extras/pagina.html",
        "/../Cargo.toml",
        "/%2e%2e/Cargo.toml",
        "/%2e%2e/%2e%2e/etc/passwd",
        "/%252e%252e/Cargo.toml",
        "/assets/..%2f.env",
        "/assets/%2e%2e/%2e%2e/.env",
        "/assets/%2e%2e/data/security.json",
        "/data/../.env",
    ];
    for path in denied {
        let response = get(&env.router, path, None).await;
        assert_not_found_json(&response);
        let text = response.text();
        assert!(
            !text.contains("SEGREDO_NAO_SERVE"),
            "vazou segredo em {path}"
        );
        assert!(
            !text.contains("nao-pode-vazar"),
            "vazou conteúdo privado em {path}"
        );
        assert!(
            !text.contains("binario-negado"),
            "serviu extensão negada em {path}"
        );
        assert!(!text.contains("bare = false"), "vazou .git em {path}");
    }

    let excessive = get(&env.router, "/%2525252525252e", None).await;
    assert_eq!(excessive.status, StatusCode::BAD_REQUEST);
    assert!(excessive.is_json());
    assert_eq!(excessive.json()["message"], "Caminho inválido.");
    assert_security_headers(&excessive);

    #[cfg(unix)]
    {
        use std::fs;
        use std::os::unix::fs::symlink;

        let outside = env.root.join("fora.txt");
        fs::write(&outside, b"fora-nao-pode-vazar").expect("arquivo externo");
        symlink(&outside, env.static_dir.join("assets/escape.txt")).expect("symlink externo");
        let escape = get(&env.router, "/assets/escape.txt", None).await;
        assert_not_found_json(&escape);
        assert!(!escape.text().contains("fora-nao-pode-vazar"));

        symlink(
            env.static_dir.join("data/security.json"),
            env.static_dir.join("assets/private-link.json"),
        )
        .expect("symlink privado");
        let private_link = get(&env.router, "/assets/private-link.json", None).await;
        assert_not_found_json(&private_link);
        assert!(!private_link.text().contains("nao-pode-vazar"));
    }
}

#[tokio::test]
async fn diretorio_de_estaticos_ausente_responde_404_json() {
    let env = env_without_static();
    let root = get(&env.router, "/", None).await;
    assert_not_found_json(&root);
    let asset = get(&env.router, "/assets/app.css", None).await;
    assert_not_found_json(&asset);

    let health = get(&env.router, "/api/health", None).await;
    assert_eq!(health.status, StatusCode::OK);
    assert_eq!(health.json()["schemaVersion"], SCHEMA_VERSION);

    let state_without_session = get(&env.router, "/api/state", None).await;
    assert_eq!(state_without_session.status, StatusCode::UNAUTHORIZED);
    assert_eq!(state_without_session.json()["code"], "NOT_AUTHENTICATED");

    let api_error = get(&env.router, "/api/state", None).await;
    assert_eq!(api_error.status, StatusCode::UNAUTHORIZED);
    assert!(api_error.is_json());
    assert_security_headers(&api_error);
}
