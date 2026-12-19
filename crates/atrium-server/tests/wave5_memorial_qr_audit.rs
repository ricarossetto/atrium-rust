//! Testes de integração sintéticos da Wave 5 do `atrium-server`:
//! - `POST /api/calculations/memorial` (previdenciário, LC 142 válido e bloqueado,
//!   cível com conferência de índices, trabalhista, XSS, CSP, SHA-256 e limites);
//! - `POST /api/judicial/credentials/inspect-qr` (`otpauth-migration://` multi-conta,
//!   `otpauth://` simples, HOTP recusado, sigilo absoluto, RBAC, CSRF e 413);
//! - `POST /api/judicial/credentials` com `qrAccountIndex` (seleção válida,
//!   compatibilidade retroativa sem índice e rejeições fail-closed);
//! - `GET /api/judicial/credentials/audit` (vazio, ordenação mais recente primeiro,
//!   filtros, validação de query params, linhas corrompidas, redação de segredos,
//!   RBAC e bloqueio anti-symlink).

mod support;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use atrium_calculos::lc142::calculate_case as calculate_lc142_case;
use atrium_security::{base32_encode, base64_encode, generate_totp, sha256_hex, totp_counter_at};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router, build_router_with_ports_and_judicial, vault_audit_path, CollectorRuntime,
    CoreStateValidator, JudicialVaultService, SecurityAuthService, ServerConfig,
    StorageStateRepository,
};
use axum::http::{header, StatusCode};
use axum::Router;
use serde_json::{json, Value};

use support::{
    get, post_json, send, setup_admin, test_config, Session, PASSWORD, TEST_ENCRYPTION_KEY,
    USERNAME,
};

const COLLAB_PASSWORD: &str = "Senha-Colab-2026!";

const SYNTH_SECRET_0: &[u8] = b"12345678901234567890";
const SYNTH_SECRET_1: &[u8] = b"atrium-synth-key-002";
const SYNTH_SECRET_0_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SYNTH_SECRET_1_B32: &str = "MF2HE2LVNUWXG6LOORUC223FPEXDAMBS";
const SYNTH_ACCOUNT_0: &str = "advogado.teste@tjrs.jus.br";
const SYNTH_ACCOUNT_1: &str = "segunda.conta@trf4.jus.br";

const FIXED_UNIX_SECS: i64 = 1_797_660_000; // 2026-12-19T06:00:00Z aprox.

#[derive(Debug)]
struct FixedClock {
    now_ms: AtomicI64,
}

impl FixedClock {
    fn new(unix_secs: i64) -> Self {
        Self {
            now_ms: AtomicI64::new(unix_secs.saturating_mul(1000)),
        }
    }

    fn advance_secs(&self, delta: i64) {
        self.now_ms
            .fetch_add(delta.saturating_mul(1000), Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst).max(0) as u64
    }
}

fn build_real_env() -> (tempfile::TempDir, PathBuf, Router) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let config = test_config(&data_dir, &static_dir);
    let router = build_router(config).expect("build_router");
    (temp, data_dir, router)
}

fn build_clock_env() -> (tempfile::TempDir, PathBuf, Arc<FixedClock>, Router) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let config: ServerConfig = test_config(&data_dir, &static_dir);
    let clock = Arc::new(FixedClock::new(FIXED_UNIX_SECS));
    let repository = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("chave storage"),
        config.version.clone(),
        Default::default(),
    )
    .expect("storage");
    repository.init().expect("init");
    let auth = SecurityAuthService::new(
        &config.data_dir,
        config.encryption_key().expect("chave auth"),
        config
            .session_secret_bytes()
            .map(Vec::from)
            .unwrap_or_else(|| atrium_security::random_bytes(48)),
        clock.clone(),
    )
    .expect("auth");
    let vault = JudicialVaultService::new(
        &config.data_dir,
        config.encryption_key().expect("chave vault"),
        clock.clone(),
    );
    let router = build_router_with_ports_and_judicial(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock.clone(),
        Some(Arc::new(vault)),
        Arc::new(CollectorRuntime::default()),
    );
    (temp, data_dir, clock, router)
}

async fn invite_and_login_user(
    router: &Router,
    admin: &Session,
    email: &str,
    username: &str,
    role: &str,
    office_role_id: Option<&str>,
) -> Session {
    let mut payload = json!({
        "email": email,
        "role": role,
    });
    if let Some(office) = office_role_id {
        payload["officeRoleId"] = json!(office);
    }
    let invite_resp = post_json(
        router,
        "/api/admin/invites",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &payload,
    )
    .await;
    assert_eq!(
        invite_resp.status,
        StatusCode::CREATED,
        "{}",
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
        "{}",
        accept_resp.text()
    );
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
    assert_eq!(login_resp.status, StatusCode::OK, "{}", login_resp.text());
    let csrf = login_resp.json()["csrfToken"]
        .as_str()
        .expect("csrfToken")
        .to_string();
    Session {
        cookie: login_resp.session_cookie(),
        csrf,
    }
}

async fn delete_with_csrf(router: &Router, path: &str, session: &Session) -> support::TestResponse {
    send(
        router,
        "DELETE",
        path,
        &[
            (header::COOKIE.as_str().to_string(), session.cookie.clone()),
            ("x-csrf-token".to_string(), session.csrf.clone()),
        ],
        Vec::new(),
    )
    .await
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_len_delim(buf: &mut Vec<u8>, field_number: u64, bytes: &[u8]) {
    push_varint(buf, (field_number << 3) | 2);
    push_varint(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn push_varint_field(buf: &mut Vec<u8>, field_number: u64, value: u64) {
    push_varint(buf, field_number << 3);
    push_varint(buf, value);
}

fn build_otp_entry(
    secret: &[u8],
    name: &str,
    issuer: &str,
    algorithm: u64,
    digits: u64,
    otp_type: u64,
) -> Vec<u8> {
    let mut entry = Vec::new();
    push_len_delim(&mut entry, 1, secret);
    push_len_delim(&mut entry, 2, name.as_bytes());
    push_len_delim(&mut entry, 3, issuer.as_bytes());
    push_varint_field(&mut entry, 4, algorithm);
    push_varint_field(&mut entry, 5, digits);
    push_varint_field(&mut entry, 6, otp_type);
    entry
}

fn encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn build_migration_uri(
    entries: &[Vec<u8>],
    version: u64,
    batch_size: u64,
    batch_index: u64,
) -> String {
    let mut payload = Vec::new();
    for entry in entries {
        push_len_delim(&mut payload, 1, entry);
    }
    push_varint_field(&mut payload, 2, version);
    push_varint_field(&mut payload, 3, batch_size);
    push_varint_field(&mut payload, 4, batch_index);
    let b64 = base64_encode(&payload);
    format!(
        "otpauth-migration://offline?data={}",
        encode_query_component(&b64)
    )
}

fn assert_html_memorial_safe(html: &str) {
    assert!(html.contains("<!DOCTYPE html>"), "<!DOCTYPE html> ausente");
    assert!(
        html.contains("script-src 'none'"),
        "CSP script-src 'none' ausente"
    );
    let lower = html.to_ascii_lowercase();
    for forbidden in [
        "<script",
        "<img",
        "<iframe",
        "<object",
        "<embed",
        "<svg",
        "<link",
        "javascript:",
    ] {
        assert!(
            !lower.contains(forbidden),
            "tag/esquema proibido não escapado no HTML: {forbidden}"
        );
    }
}

fn assert_ascii_safe_filename(name: &str) {
    assert!(!name.is_empty());
    assert!(!name.contains('/'));
    assert!(!name.contains('\\'));
    assert!(!name.contains(".."));
    assert!(name.ends_with(".html"));
    assert!(name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')));
}

fn find_lc142_case(want_eligible: bool) -> Value {
    let raw = fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../atrium-calculos/tests/fixtures/lc142-rust-oracle.json"
    ))
    .expect("read lc142 fixture");
    let parsed: Value = serde_json::from_str(&raw).expect("parse lc142 fixture");
    for entry in parsed["cases"].as_array().expect("cases") {
        if entry["expected"]["kind"] != "outcome" {
            continue;
        }
        let calc = entry["calculation"].clone();
        let Ok(res) = calculate_lc142_case(&calc) else {
            continue;
        };
        if res["status"] != "experimental" {
            continue;
        }
        let eligible = res["data"]["native_result"]["pcd"]["tempo_atingido_no_cenario"]
            .as_bool()
            .unwrap_or(false);
        if eligible == want_eligible {
            return calc;
        }
    }
    panic!("caso lc142 não encontrado para elegivel={want_eligible}");
}

#[tokio::test]
async fn memorial_previdenciario_lc142_civel_trabalhista_xss_sha256_e_seguranca() {
    let (temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let _ = invite_and_login_user(
        &router,
        &admin,
        "sec@example.test",
        "secretaria",
        "collaborator",
        Some("paralegal"),
    )
    .await;
    let sec_path = data_dir.join("security.json");
    let mut sec_json: Value =
        serde_json::from_slice(&fs::read(&sec_path).expect("read security.json")).expect("json");
    if let Some(users) = sec_json["users"].as_array_mut() {
        for user in users {
            if user["username"] == "secretaria" {
                user["role"] = json!("secretary");
            }
        }
    }
    fs::write(
        &sec_path,
        serde_json::to_vec_pretty(&sec_json).expect("serialize"),
    )
    .expect("write security.json");
    let static_dir = temp.path().join("ui");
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
        &json!({ "username": "secretaria", "password": COLLAB_PASSWORD }),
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

    // Auth / CSRF / RBAC.
    let unauth = post_json(
        &router,
        "/api/calculations/memorial",
        None,
        None,
        &json!({ "kind": "trabalhista", "payload": {} }),
    )
    .await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    let no_csrf = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        None,
        &json!({ "kind": "trabalhista", "payload": {} }),
    )
    .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);

    let sec_forbidden = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&secretary.cookie),
        Some(&secretary.csrf),
        &json!({ "kind": "trabalhista", "payload": {} }),
    )
    .await;
    assert_eq!(sec_forbidden.status, StatusCode::FORBIDDEN);

    // kind inválido e payload inválido.
    let bad_kind = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "kind": "invalido", "payload": {} }),
    )
    .await;
    assert_eq!(bad_kind.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_kind.json()["code"], "INVALID_CALCULATION_KIND");

    let bad_payload = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "kind": "previdenciario", "payload": "nao-objeto" }),
    )
    .await;
    assert_eq!(bad_payload.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_payload.json()["code"], "INVALID_CALCULATION_PAYLOAD");

    let too_long_title = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "trabalhista",
            "titulo": "x".repeat(161),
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
    assert_eq!(too_long_title.status, StatusCode::BAD_REQUEST);
    assert_eq!(too_long_title.json()["code"], "INVALID_CALCULATION_PAYLOAD");

    // S-2: caractere de controle na extremidade de titulo -> 400.
    let ctrl_title = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "trabalhista",
            "titulo": "Titulo\n",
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
    assert_eq!(ctrl_title.status, StatusCode::BAD_REQUEST);
    assert_eq!(ctrl_title.json()["code"], "INVALID_CALCULATION_PAYLOAD");

    // S-3: previdenciario com lc142: null segue fluxo previdenciário normal.
    let prev_null_lc142 = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "lc142": null,
                "sexo": "masculino",
                "competencias": [
                    { "competencia": "2024-01", "salario": "3000.00" }
                ]
            }
        }),
    )
    .await;
    assert_eq!(
        prev_null_lc142.status,
        StatusCode::OK,
        "{}",
        prev_null_lc142.text()
    );
    assert_eq!(prev_null_lc142.json()["kind"], "previdenciario");

    // Previdenciário masculino (alfa 0,31) e feminino (alfa 0,26, sem +5 anos).
    let prev_h = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "titulo": "Memorial Previdenciário Homem",
            "numero_processo": "5000001-79.2026.8.21.0016",
            "interessado": "Segurado Sintético",
            "payload": {
                "sexo": "masculino",
                "competencias": [
                    { "competencia": "2024-01", "salario": "3000.00" },
                    { "competencia": "2024-02", "salario": "3200.00" }
                ],
                "fatorPrevidenciario": {
                    "idadeAnos": 60,
                    "tempoContribuicaoMeses": 420,
                    "expectativaSobrevidaAnos": "22"
                }
            }
        }),
    )
    .await;
    assert_eq!(prev_h.status, StatusCode::OK, "{}", prev_h.text());
    assert_eq!(prev_h.header("cache-control"), Some("no-store"));
    let body_h = prev_h.json();
    assert_eq!(body_h["ok"], true);
    assert_eq!(body_h["kind"], "previdenciario");
    assert_eq!(body_h["contentType"], "text/html; charset=utf-8");
    assert_ascii_safe_filename(body_h["filename"].as_str().expect("filename"));
    assert_eq!(body_h["memorial"]["fatorPrevidenciario"]["alfa"], "0,31");
    assert_eq!(
        body_h["memorial"]["fatorPrevidenciario"]["acrescimoMulherAnos"],
        "0,00"
    );
    let html_h = body_h["html"].as_str().expect("html");
    assert_html_memorial_safe(html_h);
    assert_eq!(body_h["sha256"], sha256_hex(html_h.as_bytes()));

    let prev_m = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "previdenciario",
            "payload": {
                "sexo": "feminino",
                "competencias": [
                    { "competencia": "2024-01", "salario": "3000.00" },
                    { "competencia": "2024-02", "salario": "3200.00" }
                ],
                "fatorPrevidenciario": {
                    "idadeAnos": 60,
                    "tempoContribuicaoMeses": 360,
                    "expectativaSobrevidaAnos": "24"
                }
            }
        }),
    )
    .await;
    assert_eq!(prev_m.status, StatusCode::OK, "{}", prev_m.text());
    let body_m = prev_m.json();
    assert_eq!(body_m["memorial"]["fatorPrevidenciario"]["alfa"], "0,26");
    assert_eq!(
        body_m["memorial"]["fatorPrevidenciario"]["acrescimoMulherAnos"],
        "0,00"
    );
    assert_eq!(
        body_m["memorial"]["fatorPrevidenciario"]["tempoContribuicaoEfetivoAnos"],
        body_m["memorial"]["fatorPrevidenciario"]["tempoContribuicaoAnos"]
    );
    assert_eq!(body_m["memorial"]["fatorPrevidenciario"]["fator"], "0,5454");

    // LC 142 elegível e inelegível (rmi null -> "Não apurada").
    let lc_ok_case = find_lc142_case(true);
    let lc_ok = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "lc142",
            "payload": lc_ok_case,
        }),
    )
    .await;
    assert_eq!(lc_ok.status, StatusCode::OK, "{}", lc_ok.text());
    let lc_ok_json = lc_ok.json();
    assert_eq!(lc_ok_json["kind"], "lc142");
    assert_ascii_safe_filename(lc_ok_json["filename"].as_str().expect("filename"));
    let lc_ok_html = lc_ok_json["html"].as_str().expect("html");
    assert_html_memorial_safe(lc_ok_html);
    assert!(lc_ok_html.contains("actual_entitlement_verified"));
    assert!(lc_ok_html.contains("false"));
    assert_eq!(lc_ok_json["sha256"], sha256_hex(lc_ok_html.as_bytes()));

    let lc_inel_case = find_lc142_case(false);
    let lc_inel = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "lc142",
            "payload": lc_inel_case,
        }),
    )
    .await;
    assert_eq!(lc_inel.status, StatusCode::OK, "{}", lc_inel.text());
    assert_eq!(
        lc_inel.json()["memorial"]["destaque"]["valorPrincipal"],
        "Não apurada"
    );

    // LC 142 bloqueado -> HTTP 422 fail-closed.
    let mut lc_blocked_case = lc_ok_case.clone();
    lc_blocked_case["cnis"] = Value::Null;
    let lc_blocked = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "lc142",
            "payload": lc_blocked_case,
        }),
    )
    .await;
    assert_eq!(
        lc_blocked.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        lc_blocked.text()
    );
    assert_eq!(lc_blocked.json()["code"], "LC142_BLOCKED");

    // Cível com XSS escapado + tabelaOficial para conferência de índices.
    let xss = r#"<script>alert(1)</script><img src=x onerror=alert(2)> "quoted" 'single' & Co."#;
    let civel_resp = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "civel",
            "titulo": format!("Cível {xss}"),
            "numeroProcesso": "0000001-00.2026.8.21.0001",
            "interessado": xss,
            "payload": {
                "atualizacaoAte": "2024-03-01",
                "itens": [
                    {
                        "id": "d1",
                        "especie": "debito",
                        "descricao": format!("Parcela {xss}"),
                        "data": "2024-01-01",
                        "valor": "1000.00"
                    }
                ],
                "correcao": { "tipo": "sem" },
                "juros": { "tipo": "sem" },
                "tabelaOficial": {
                    "2024-01": { "ipca": "0.0042" },
                    "2024-02": { "ipca": "0.0083" }
                }
            }
        }),
    )
    .await;
    assert_eq!(civel_resp.status, StatusCode::OK, "{}", civel_resp.text());
    let civel_json = civel_resp.json();
    assert_eq!(civel_json["kind"], "civel");
    assert_ascii_safe_filename(civel_json["filename"].as_str().expect("filename"));
    let civel_html = civel_json["html"].as_str().expect("html");
    assert_html_memorial_safe(civel_html);
    assert!(civel_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(civel_html.contains("&lt;img src=x onerror=alert(2)&gt;"));
    assert!(civel_html.contains("&quot;quoted&quot;"));
    assert!(civel_html.contains("&#39;single&#39;"));
    assert!(civel_html.contains("&amp; Co."));
    assert_eq!(civel_json["sha256"], sha256_hex(civel_html.as_bytes()));

    // Cível com conferencia inválida -> 400.
    let bad_conf = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "civel",
            "payload": {
                "atualizacaoAte": "2024-03-01",
                "itens": [
                    {
                        "id": "d1",
                        "especie": "debito",
                        "data": "2024-01-01",
                        "valor": "1000.00"
                    }
                ],
                "correcao": { "tipo": "sem" },
                "juros": { "tipo": "sem" },
                "conferencia": { "invalido": true }
            }
        }),
    )
    .await;
    assert_eq!(bad_conf.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_conf.json()["code"], "INVALID_CALCULATION_PAYLOAD");

    // Trabalhista com XSS escapado.
    let trab_resp = post_json(
        &router,
        "/api/calculations/memorial",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "kind": "trabalhista",
            "titulo": format!("Trabalhista {xss}"),
            "payload": {
                "salario": "3500.00",
                "admissao": "2024-01-01",
                "desligamento": "2025-01-01",
                "tipoDesligamento": "sem_justa_causa",
                "saldoFgts": "4000.00"
            }
        }),
    )
    .await;
    assert_eq!(trab_resp.status, StatusCode::OK, "{}", trab_resp.text());
    let trab_json = trab_resp.json();
    assert_eq!(trab_json["kind"], "trabalhista");
    assert_ascii_safe_filename(trab_json["filename"].as_str().expect("filename"));
    let trab_html = trab_json["html"].as_str().expect("html");
    assert_html_memorial_safe(trab_html);
    assert!(trab_html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert_eq!(trab_json["sha256"], sha256_hex(trab_html.as_bytes()));

    // Corpo > 2 MiB -> 413.
    let oversized_body = serde_json::to_vec(&json!({
        "kind": "trabalhista",
        "payload": {
            "padding": "a".repeat(2 * 1024 * 1024 + 128),
        }
    }))
    .expect("serialize oversized");
    let oversized_resp = send(
        &router,
        "POST",
        "/api/calculations/memorial",
        &[
            (
                header::CONTENT_TYPE.as_str().to_string(),
                "application/json".to_string(),
            ),
            (header::COOKIE.as_str().to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        oversized_body,
    )
    .await;
    assert_eq!(oversized_resp.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn inspect_qr_multi_conta_simples_sigilo_rbac_e_limites() {
    let (_temp, _data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let collab = invite_and_login_user(
        &router,
        &admin,
        "colab@example.test",
        "colab",
        "collaborator",
        None,
    )
    .await;

    // 0: TOTP SHA1 6 dígitos (compatível); 1: TOTP SHA256 8 dígitos (incompatível).
    let entry_ok = build_otp_entry(SYNTH_SECRET_0, SYNTH_ACCOUNT_0, "Eproc TJRS", 1, 1, 2);
    let entry_incompat = build_otp_entry(SYNTH_SECRET_1, SYNTH_ACCOUNT_1, "TRF4", 2, 2, 2);
    let migration_uri = build_migration_uri(&[entry_ok, entry_incompat], 1, 1, 0);

    // 401 sem sessão, 403 sem CSRF, 403 para não-admin.
    assert_eq!(
        post_json(
            &router,
            "/api/judicial/credentials/inspect-qr",
            None,
            None,
            &json!({ "qrPayload": &migration_uri }),
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_json(
            &router,
            "/api/judicial/credentials/inspect-qr",
            Some(&admin.cookie),
            None,
            &json!({ "qrPayload": &migration_uri }),
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post_json(
            &router,
            "/api/judicial/credentials/inspect-qr",
            Some(&collab.cookie),
            Some(&collab.csrf),
            &json!({ "qrPayload": &migration_uri }),
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Multi-conta válida (com mistura compatível + incompatível).
    let resp = post_json(
        &router,
        "/api/judicial/credentials/inspect-qr",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "qrPayload": &migration_uri }),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    let text = resp.text();
    for forbidden in [
        SYNTH_SECRET_0_B32,
        SYNTH_SECRET_1_B32,
        SYNTH_ACCOUNT_0,
        SYNTH_ACCOUNT_1,
        "otpauth://",
        "otpauth-migration://",
        "data=",
    ] {
        assert!(!text.contains(forbidden), "vazou {forbidden} em: {text}");
    }
    let body = resp.json();
    assert_eq!(body["ok"], true);
    assert_eq!(body["format"], "otpauth-migration");
    assert_eq!(body["count"], 2);
    assert_eq!(body["version"], 1);
    assert_eq!(body["batchSize"], 1);
    assert_eq!(body["batchIndex"], 0);
    let accounts = body["accounts"].as_array().expect("accounts");
    assert_eq!(accounts.len(), 2);
    assert_eq!(accounts[0]["index"], 0);
    assert_eq!(accounts[0]["issuer"], "Eproc TJRS");
    assert_eq!(accounts[0]["algorithm"], "SHA1");
    assert_eq!(accounts[0]["digits"], 6);
    assert_eq!(accounts[0]["otpType"], "TOTP");
    assert_eq!(accounts[0]["totpCompatible"], true);
    assert_eq!(accounts[1]["index"], 1);
    assert_eq!(accounts[1]["issuer"], "TRF4");
    assert_eq!(accounts[1]["algorithm"], "SHA256");
    assert_eq!(accounts[1]["digits"], 8);
    assert_eq!(accounts[1]["totpCompatible"], false);

    // Alias qr_payload com URI otpauth:// simples.
    let single_uri = format!(
        "otpauth://totp/Eproc%20TJRS:{SYNTH_ACCOUNT_0}?secret={SYNTH_SECRET_0_B32}&issuer=Eproc%20TJRS&algorithm=SHA1&digits=6&period=30"
    );
    let single_resp = post_json(
        &router,
        "/api/judicial/credentials/inspect-qr",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "qr_payload": &single_uri }),
    )
    .await;
    assert_eq!(single_resp.status, StatusCode::OK, "{}", single_resp.text());
    assert_eq!(single_resp.header("cache-control"), Some("no-store"));
    let single_text = single_resp.text();
    assert!(!single_text.contains(SYNTH_SECRET_0_B32));
    assert!(!single_text.contains(SYNTH_ACCOUNT_0));
    assert!(!single_text.contains("otpauth://"));
    let single_json = single_resp.json();
    assert_eq!(single_json["format"], "otpauth");
    assert_eq!(single_json["count"], 1);
    assert_eq!(single_json["accounts"][0]["index"], 0);
    assert_eq!(single_json["accounts"][0]["totpCompatible"], true);

    // HOTP em migration -> 400 INVALID_QR_PAYLOAD sem ecoar segredo nem conta.
    let hotp_entry = build_otp_entry(SYNTH_SECRET_0, SYNTH_ACCOUNT_0, "Eproc", 1, 1, 1);
    let hotp_uri = build_migration_uri(&[hotp_entry], 1, 1, 0);
    let hotp_resp = post_json(
        &router,
        "/api/judicial/credentials/inspect-qr",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "qrPayload": &hotp_uri }),
    )
    .await;
    assert_eq!(hotp_resp.status, StatusCode::BAD_REQUEST);
    let hotp_text = hotp_resp.text();
    assert_eq!(hotp_resp.json()["code"], "INVALID_QR_PAYLOAD");
    for forbidden in [SYNTH_SECRET_0_B32, SYNTH_ACCOUNT_0, "data=", &hotp_uri] {
        assert!(!hotp_text.contains(forbidden), "vazou em erro: {hotp_text}");
    }

    // Segredo Base32 puro (não é URI) -> 400 INVALID_QR_PAYLOAD sem ecoar segredo.
    let bare_resp = post_json(
        &router,
        "/api/judicial/credentials/inspect-qr",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "qrPayload": SYNTH_SECRET_0_B32 }),
    )
    .await;
    assert_eq!(bare_resp.status, StatusCode::BAD_REQUEST);
    assert_eq!(bare_resp.json()["code"], "INVALID_QR_PAYLOAD");
    assert!(!bare_resp.text().contains(SYNTH_SECRET_0_B32));

    // > 16 KiB -> 413.
    let oversized_qr = serde_json::to_vec(&json!({
        "qrPayload": format!("otpauth-migration://offline?data={}", "A".repeat(16 * 1024 + 64))
    }))
    .expect("serialize");
    assert_eq!(
        send(
            &router,
            "POST",
            "/api/judicial/credentials/inspect-qr",
            &[
                (
                    header::CONTENT_TYPE.as_str().to_string(),
                    "application/json".to_string(),
                ),
                (header::COOKIE.as_str().to_string(), admin.cookie.clone()),
                ("x-csrf-token".to_string(), admin.csrf.clone()),
            ],
            oversized_qr,
        )
        .await
        .status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[tokio::test]
async fn credentials_qr_account_index_selecao_e_fail_closed() {
    let (_temp, data_dir, clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;

    let entry_ok = build_otp_entry(SYNTH_SECRET_0, SYNTH_ACCOUNT_0, "Eproc TJRS", 1, 1, 2);
    let entry_sha256 = build_otp_entry(SYNTH_SECRET_1, SYNTH_ACCOUNT_1, "TRF4", 2, 2, 2);
    let migration_uri = build_migration_uri(&[entry_ok, entry_sha256], 1, 1, 0);

    // 1. Multi-conta sem qrAccountIndex -> 400 fail-closed (comportamento existente preservado).
    let no_idx = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Multi sem índice",
            "portal": "tjrs",
            "qrPayload": &migration_uri
        }),
    )
    .await;
    assert_eq!(no_idx.status, StatusCode::BAD_REQUEST, "{}", no_idx.text());
    assert!(!no_idx.text().contains(SYNTH_SECRET_0_B32));

    // 2. qrAccountIndex sem qrPayload -> 400 INVALID_QR_ACCOUNT_INDEX (nunca ignorar).
    let idx_no_qr = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Índice sem QR",
            "portal": "tjrs",
            "totpSecret": SYNTH_SECRET_0_B32,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(idx_no_qr.status, StatusCode::BAD_REQUEST);
    assert_eq!(idx_no_qr.json()["code"], "INVALID_QR_ACCOUNT_INDEX");

    // 3. Índice fora de faixa -> 400 INVALID_QR_ACCOUNT_INDEX.
    let out_of_range = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Fora de faixa",
            "portal": "tjrs",
            "qrPayload": &migration_uri,
            "qrAccountIndex": 5
        }),
    )
    .await;
    assert_eq!(out_of_range.status, StatusCode::BAD_REQUEST);
    assert_eq!(out_of_range.json()["code"], "INVALID_QR_ACCOUNT_INDEX");

    // 4. Índice apontando para conta incompatível (SHA256/8) -> 400 INVALID_QR_ACCOUNT_INDEX.
    let incompat = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Conta incompatível",
            "portal": "tjrs",
            "qrPayload": &migration_uri,
            "qrAccountIndex": 1
        }),
    )
    .await;
    assert_eq!(incompat.status, StatusCode::BAD_REQUEST);
    assert_eq!(incompat.json()["code"], "INVALID_QR_ACCOUNT_INDEX");
    assert!(!incompat.text().contains(SYNTH_SECRET_1_B32));

    // 5. Seleção válida (índice 0) -> 201 e TOTP verifica contra o segredo da conta 0.
    let created = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Eproc Selecionada",
            "portal": "tjrs",
            "qrPayload": &migration_uri,
            "qr_account_index": 0
        }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_eq!(created.header("cache-control"), Some("no-store"));
    assert!(!created.text().contains(SYNTH_SECRET_0_B32));
    assert!(!created.text().contains(SYNTH_ACCOUNT_0));
    let cred_id = created.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    let code = generate_totp(
        &base32_encode(SYNTH_SECRET_0),
        totp_counter_at(clock.now_unix_ms()),
    )
    .expect("totp");
    let verify = post_json(
        &router,
        &format!("/api/judicial/credentials/{cred_id}/totp/verify"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "code": code }),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    assert_eq!(verify.json()["valid"], true);

    // 6. URI otpauth:// simples com índice 0 -> 201; índice 1 -> 400 INVALID_QR_ACCOUNT_INDEX.
    let single_uri = format!(
        "otpauth://totp/Eproc:{SYNTH_ACCOUNT_0}?secret={SYNTH_SECRET_0_B32}&issuer=Eproc&algorithm=SHA1&digits=6&period=30"
    );
    let single_bad_idx = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Simples idx 1",
            "portal": "tjrs",
            "qrPayload": &single_uri,
            "qrAccountIndex": 1
        }),
    )
    .await;
    assert_eq!(single_bad_idx.status, StatusCode::BAD_REQUEST);
    assert_eq!(single_bad_idx.json()["code"], "INVALID_QR_ACCOUNT_INDEX");

    let single_ok = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Simples idx 0",
            "portal": "tjrs",
            "qrPayload": &single_uri,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(
        single_ok.status,
        StatusCode::CREATED,
        "{}",
        single_ok.text()
    );

    // Zero segredo na trilha de auditoria gravada em disco.
    let audit_disk =
        fs::read_to_string(vault_audit_path(&data_dir, "ws-default").expect("audit path"))
            .expect("read audit");
    for forbidden in [
        SYNTH_SECRET_0_B32,
        SYNTH_SECRET_1_B32,
        SYNTH_ACCOUNT_0,
        SYNTH_ACCOUNT_1,
        "otpauth://",
        "otpauth-migration://",
        TEST_ENCRYPTION_KEY,
    ] {
        assert!(
            !audit_disk.contains(forbidden),
            "vazou em auditoria: {forbidden}"
        );
    }
}

#[tokio::test]
async fn credentials_audit_vazio_ordenacao_filtros_rbac_anti_symlink_e_sigilo() {
    let (_temp, data_dir, clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;
    let collab = invite_and_login_user(
        &router,
        &admin,
        "colab2@example.test",
        "colab2",
        "collaborator",
        None,
    )
    .await;

    // 401 sem sessão, 403 não-admin.
    assert_eq!(
        get(&router, "/api/judicial/credentials/audit", None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        get(
            &router,
            "/api/judicial/credentials/audit",
            Some(&collab.cookie)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // Workspace vazio -> total 0, truncated false, entries [].
    let empty = get(
        &router,
        "/api/judicial/credentials/audit",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.text());
    assert_eq!(empty.header("cache-control"), Some("no-store"));
    assert_eq!(
        empty.json(),
        json!({
            "ok": true,
            "workspaceId": "ws-default",
            "total": 0,
            "truncated": false,
            "entries": []
        })
    );

    // Validação estrita de query params (inclui S-2: controles nas extremidades e duplicatas vazias).
    for bad_query in [
        "limit=0",
        "limit=201",
        "limit=-1",
        "limit=abc",
        "limit=10&limit=20",
        "limit=&limit=10",
        "limit=10%0A",
        "credentialId=../escape",
        "credentialId=%09abc",
        "credentialId=&credentialId=abc",
        "action=a%0Ab",
        "action=credential.created%0A",
        "action=&action=credential.created",
    ] {
        let resp = get(
            &router,
            &format!("/api/judicial/credentials/audit?{bad_query}"),
            Some(&admin.cookie),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::BAD_REQUEST,
            "query {bad_query} deveria falhar: {}",
            resp.text()
        );
        assert_eq!(resp.json()["code"], "INVALID_AUDIT_QUERY");
    }

    // Cria cred1, cred2, verifica TOTP em cred1, lista, remove cred2.
    let c1 = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Credencial Um",
            "portal": "tjrs",
            "totpSecret": SYNTH_SECRET_0_B32
        }),
    )
    .await;
    assert_eq!(c1.status, StatusCode::CREATED);
    let c1_id = c1.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    clock.advance_secs(5);
    let c2 = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Credencial Dois",
            "portal": "eproc",
            "totpSecret": SYNTH_SECRET_1_B32
        }),
    )
    .await;
    assert_eq!(c2.status, StatusCode::CREATED);
    let c2_id = c2.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    clock.advance_secs(5);
    let code =
        generate_totp(SYNTH_SECRET_0_B32, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let v = post_json(
        &router,
        &format!("/api/judicial/credentials/{c1_id}/totp/verify"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "code": code }),
    )
    .await;
    assert_eq!(v.status, StatusCode::OK);
    assert_eq!(v.json()["valid"], true);

    assert_eq!(
        get(&router, "/api/judicial/credentials", Some(&admin.cookie))
            .await
            .status,
        StatusCode::OK
    );

    clock.advance_secs(5);
    assert_eq!(
        delete_with_csrf(
            &router,
            &format!("/api/judicial/credentials/{c2_id}"),
            &admin
        )
        .await
        .status,
        StatusCode::OK
    );

    // Ordem: mais recente primeiro (deleted c2, totp_verified c1, created c2, created c1).
    let all = get(
        &router,
        "/api/judicial/credentials/audit",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(all.status, StatusCode::OK);
    let all_json = all.json();
    assert_eq!(all_json["total"], 4);
    assert_eq!(all_json["truncated"], false);
    let entries = all_json["entries"].as_array().expect("entries");
    assert_eq!(entries[0]["action"], "credential.deleted");
    assert_eq!(entries[0]["credentialId"], c2_id);
    assert_eq!(entries[1]["action"], "credential.totp_verified");
    assert_eq!(entries[1]["credentialId"], c1_id);
    assert_eq!(entries[2]["action"], "credential.created");
    assert_eq!(entries[2]["credentialId"], c2_id);
    assert_eq!(entries[3]["action"], "credential.created");
    assert_eq!(entries[3]["credentialId"], c1_id);
    assert!(!all.text().contains(SYNTH_SECRET_0_B32));
    assert!(!all.text().contains(SYNTH_SECRET_1_B32));

    // limit=2 -> total 4, truncated true, 2 itens.
    let limited = get(
        &router,
        "/api/judicial/credentials/audit?limit=2",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(limited.status, StatusCode::OK);
    let lim_json = limited.json();
    assert_eq!(lim_json["total"], 4);
    assert_eq!(lim_json["truncated"], true);
    assert_eq!(lim_json["entries"].as_array().expect("entries").len(), 2);

    // Filtros credentialId e action.
    let by_cred = get(
        &router,
        &format!("/api/judicial/credentials/audit?credentialId={c1_id}"),
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(by_cred.status, StatusCode::OK);
    assert_eq!(by_cred.json()["total"], 2);

    let by_action = get(
        &router,
        "/api/judicial/credentials/audit?action=credential.deleted",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(by_action.status, StatusCode::OK);
    assert_eq!(by_action.json()["total"], 1);
    assert_eq!(by_action.json()["entries"][0]["credentialId"], c2_id);

    // Injeta linha corrompida e linha com segredo no JSONL -> ignora corrompida e redige segredo.
    let audit_path = vault_audit_path(&data_dir, "ws-default").expect("audit path");
    let mut disk = fs::read_to_string(&audit_path).expect("read audit");
    disk.push_str("{linha-corrompida\n");
    disk.push_str(
        "{\"action\":\"credential.created\",\"actor\":\"secret=MINHA_SENHA_SECRETA\",\"credentialId\":\"cred-s\",\"portal\":\"tjrs\",\"label\":\"otpauth-migration://offline?data=SEGREDO_VAZADO\",\"outcome\":\"ok\",\"timestamp\":\"2099-01-01T00:00:00Z\"}\n",
    );
    disk.push_str(
        "{\"action\":\"secret=ACAO_SECRETA\",\"actor\":\"admin\",\"credentialId\":\"secret=CRED_SECRETA\",\"portal\":\"tjrs\",\"outcome\":\"ok\",\"timestamp\":\"2098-01-01T00:00:00Z\"}\n",
    );
    fs::write(&audit_path, disk).expect("rewrite audit");

    let sanitized = get(
        &router,
        "/api/judicial/credentials/audit",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(sanitized.status, StatusCode::OK);
    let san_text = sanitized.text();
    assert!(!san_text.contains("MINHA_SENHA_SECRETA"));
    assert!(!san_text.contains("SEGREDO_VAZADO"));
    assert!(!san_text.contains("ACAO_SECRETA"));
    assert!(!san_text.contains("CRED_SECRETA"));
    assert!(!san_text.contains("otpauth-migration://"));
    let san_entries = sanitized.json()["entries"]
        .as_array()
        .expect("entries")
        .clone();
    assert_eq!(san_entries.len(), 6);
    assert_eq!(san_entries[0]["actor"], "[redigido]");
    assert_eq!(san_entries[0]["detail"], "[redigido]");
    assert_eq!(san_entries[1]["action"], "[redigido]");
    assert_eq!(san_entries[1]["credentialId"], "[redigido]");

    // S-1: filtros não permitem oráculo sobre valores brutos antes da redação.
    let oracle_action = get(
        &router,
        "/api/judicial/credentials/audit?action=secret%3DACAO_SECRETA",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(oracle_action.status, StatusCode::OK);
    assert_eq!(oracle_action.json()["total"], 0);

    let oracle_cred = get(
        &router,
        "/api/judicial/credentials/audit?credentialId=secret%3DCRED_SECRETA",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(oracle_cred.status, StatusCode::OK);
    assert_eq!(oracle_cred.json()["total"], 0);

    // Bloqueio anti-symlink no arquivo de auditoria (Unix).
    #[cfg(unix)]
    {
        let decoy = _temp.path().join("decoy-secret.jsonl");
        fs::write(
            &decoy,
            "{\"action\":\"credential.created\",\"actor\":\"ALVO_SYMLINK_SECRETO\",\"portal\":\"tjrs\",\"timestamp\":\"2099-01-01T00:00:00Z\"}\n",
        )
        .expect("write decoy");
        fs::remove_file(&audit_path).expect("remove audit");
        std::os::unix::fs::symlink(&decoy, &audit_path).expect("symlink decoy");
        let symlink_resp = get(
            &router,
            "/api/judicial/credentials/audit",
            Some(&admin.cookie),
        )
        .await;
        assert_eq!(symlink_resp.status, StatusCode::FORBIDDEN);
        assert_eq!(symlink_resp.json()["code"], "VAULT_UNSAFE_PATH");
        assert!(!symlink_resp.text().contains("ALVO_SYMLINK_SECRETO"));

        // Symlink pendente (dangling).
        fs::remove_file(&audit_path).expect("remove symlink");
        std::os::unix::fs::symlink(_temp.path().join("inexistente.jsonl"), &audit_path)
            .expect("dangling symlink");
        let dangling_resp = get(
            &router,
            "/api/judicial/credentials/audit",
            Some(&admin.cookie),
        )
        .await;
        assert_eq!(dangling_resp.status, StatusCode::FORBIDDEN);
        assert_eq!(dangling_resp.json()["code"], "VAULT_UNSAFE_PATH");
    }
}

#[tokio::test]
async fn b1_contrato_ui_otpauth_uri_com_qr_account_index_e_migracao_direta() {
    let (_temp, data_dir, clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;

    let entry_ok = build_otp_entry(SYNTH_SECRET_0, SYNTH_ACCOUNT_0, "Eproc TJRS", 1, 1, 2);
    let entry_sha256 = build_otp_entry(SYNTH_SECRET_1, SYNTH_ACCOUNT_1, "TRF4", 2, 2, 2);
    let multi_uri = build_migration_uri(&[entry_ok.clone(), entry_sha256], 1, 1, 0);
    let multi_upper = format!(
        "OTPAUTH-MIGRATION://{}",
        multi_uri
            .strip_prefix("otpauth-migration://")
            .expect("prefixo migration")
    );
    let single_migration_uri = build_migration_uri(&[entry_ok], 1, 1, 0);
    let single_otpauth_uri = format!(
        "otpauth://totp/Eproc:{SYNTH_ACCOUNT_0}?secret={SYNTH_SECRET_0_B32}&issuer=Eproc&algorithm=SHA1&digits=6&period=30"
    );

    // 1. Contrato exato atrium-ui (cf35c2c): otpauthUri + qrAccountIndex (multi-conta).
    let ui_multi_ok = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "UI Multi TJRS",
            "portal": "tjrs",
            "otpauthUri": &multi_uri,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(
        ui_multi_ok.status,
        StatusCode::CREATED,
        "{}",
        ui_multi_ok.text()
    );
    assert!(!ui_multi_ok.text().contains(SYNTH_SECRET_0_B32));
    assert!(!ui_multi_ok.text().contains(SYNTH_ACCOUNT_0));
    let cred_id = ui_multi_ok.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    let code = generate_totp(
        &base32_encode(SYNTH_SECRET_0),
        totp_counter_at(clock.now_unix_ms()),
    )
    .expect("totp");
    let verify = post_json(
        &router,
        &format!("/api/judicial/credentials/{cred_id}/totp/verify"),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "code": code }),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "{}", verify.text());
    assert_eq!(verify.json()["valid"], true);

    // 2. OTPAUTH-MIGRATION:// (caixa alta) + conta incompatível -> 400 INVALID_QR_ACCOUNT_INDEX.
    let ui_upper_incompat = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "UI Upper Incompatível",
            "portal": "tjrs",
            "otpauthUri": &multi_upper,
            "qrAccountIndex": 1
        }),
    )
    .await;
    assert_eq!(ui_upper_incompat.status, StatusCode::BAD_REQUEST);
    assert_eq!(ui_upper_incompat.json()["code"], "INVALID_QR_ACCOUNT_INDEX");
    assert!(!ui_upper_incompat.text().contains(SYNTH_SECRET_1_B32));

    // 3. otpauth:// simples em otpauthUri com qrAccountIndex: 0 (201) e 1 (400).
    let ui_single_bad = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "UI Simples idx 1",
            "portal": "tjrs",
            "otpauthUri": &single_otpauth_uri,
            "qrAccountIndex": 1
        }),
    )
    .await;
    assert_eq!(ui_single_bad.status, StatusCode::BAD_REQUEST);
    assert_eq!(ui_single_bad.json()["code"], "INVALID_QR_ACCOUNT_INDEX");

    let ui_single_ok = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "UI Simples idx 0",
            "portal": "tjrs",
            "otpauthUri": &single_otpauth_uri,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(
        ui_single_ok.status,
        StatusCode::CREATED,
        "{}",
        ui_single_ok.text()
    );

    // 4. otpauth-migration:// direta de conta única sem qrAccountIndex -> 201; multi-conta -> 400.
    let direct_single = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Migração única direta",
            "portal": "tjrs",
            "otpauthUri": &single_migration_uri
        }),
    )
    .await;
    assert_eq!(
        direct_single.status,
        StatusCode::CREATED,
        "{}",
        direct_single.text()
    );

    let direct_multi = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Migração multi direta",
            "portal": "tjrs",
            "otpauthUri": &multi_uri
        }),
    )
    .await;
    assert_eq!(direct_multi.status, StatusCode::BAD_REQUEST);
    assert_eq!(direct_multi.json()["code"], "INVALID_CREDENTIAL");

    // 5. Base32 puro em otpauthUri (sem índice) continua rejeitado.
    let bare_in_uri = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Base32 em otpauthUri",
            "portal": "tjrs",
            "otpauthUri": SYNTH_SECRET_0_B32
        }),
    )
    .await;
    assert_eq!(bare_in_uri.status, StatusCode::BAD_REQUEST);
    assert_eq!(bare_in_uri.json()["code"], "INVALID_CREDENTIAL");

    // 6. qrPayload + otpauthUri divergentes com qrAccountIndex -> 400; iguais -> 201; alias totpQrPayload -> 201.
    let divergent = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Divergente",
            "portal": "tjrs",
            "qrPayload": &multi_uri,
            "otpauthUri": &single_otpauth_uri,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(divergent.status, StatusCode::BAD_REQUEST);
    assert_eq!(divergent.json()["code"], "INVALID_QR_ACCOUNT_INDEX");

    let matching_both = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Ambos iguais",
            "portal": "tjrs",
            "qrPayload": &multi_uri,
            "otpauthUri": &multi_uri,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(
        matching_both.status,
        StatusCode::CREATED,
        "{}",
        matching_both.text()
    );

    let alias_totp_qr = post_json(
        &router,
        "/api/judicial/credentials",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "label": "Alias totpQrPayload",
            "portal": "tjrs",
            "totpQrPayload": &multi_uri,
            "qrAccountIndex": 0
        }),
    )
    .await;
    assert_eq!(
        alias_totp_qr.status,
        StatusCode::CREATED,
        "{}",
        alias_totp_qr.text()
    );

    // Zero segredo na auditoria em disco.
    let audit_disk =
        fs::read_to_string(vault_audit_path(&data_dir, "ws-default").expect("audit path"))
            .expect("read audit");
    assert!(!audit_disk.contains(SYNTH_SECRET_0_B32));
    assert!(!audit_disk.contains(SYNTH_ACCOUNT_0));
    assert!(!audit_disk.contains("otpauth-migration://"));
}

#[tokio::test]
async fn i1_inspect_qr_nao_ecoa_segredo_em_issuer_ou_dominio() {
    let (_temp, _data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;

    // 1. otpauth:// com segredo Base32 em issuer e domínio da conta.
    let embedded_uri = format!(
        "otpauth://totp/{SYNTH_SECRET_0_B32}:adv@{SYNTH_SECRET_0_B32}?secret={SYNTH_SECRET_0_B32}&issuer={SYNTH_SECRET_0_B32}&algorithm=SHA1&digits=6&period=30"
    );
    let resp = post_json(
        &router,
        "/api/judicial/credentials/inspect-qr",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "qrPayload": &embedded_uri }),
    )
    .await;
    assert_eq!(resp.status, StatusCode::OK, "{}", resp.text());
    let text = resp.text();
    assert!(!text.contains(SYNTH_SECRET_0_B32), "vazou segredo: {text}");
    let body = resp.json();
    assert!(body["accounts"][0].get("issuer").is_none());
    assert_eq!(body["accounts"][0]["accountMasked"], "***");
    assert_eq!(body["accounts"][0]["labelMasked"], "***");

    // 2. otpauth-migration:// com segredo em caixa baixa/hífens no domínio e segredo puro no issuer.
    let disguised_secret = "gezd-gnbv-gy3t-qojq-gezd-gnbv-gy3t-qojq";
    let mig_entry = build_otp_entry(
        SYNTH_SECRET_0,
        &format!("adv@{disguised_secret}"),
        SYNTH_SECRET_0_B32,
        1,
        1,
        2,
    );
    let mig_uri = build_migration_uri(&[mig_entry], 1, 1, 0);
    let mig_resp = post_json(
        &router,
        "/api/judicial/credentials/inspect-qr",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "qrPayload": &mig_uri }),
    )
    .await;
    assert_eq!(mig_resp.status, StatusCode::OK, "{}", mig_resp.text());
    let mig_text = mig_resp.text();
    assert!(!mig_text.contains(SYNTH_SECRET_0_B32));
    assert!(!mig_text.contains(disguised_secret));
    let mig_body = mig_resp.json();
    assert!(mig_body["accounts"][0].get("issuer").is_none());
    assert_eq!(mig_body["accounts"][0]["accountMasked"], "***");
    assert_eq!(mig_body["accounts"][0]["labelMasked"], "***");
}

#[cfg(unix)]
#[tokio::test]
async fn b2_audit_anti_symlink_data_dir_trailing_slash_workspaces_e_nao_regular() {
    use atrium_security::EncryptionKey;
    use atrium_server::VaultError;

    let temp = tempfile::tempdir().expect("tempdir");
    let real_data = temp.path().join("real-data");
    let real_ws = real_data.join("workspaces").join("ws-default");
    fs::create_dir_all(&real_ws).expect("real_ws");
    let real_audit = real_ws.join("judicial-credentials-audit.jsonl");
    fs::write(
        &real_audit,
        "{\"action\":\"credential.created\",\"actor\":\"SEGREDO_ALVO_SYMLINK\",\"portal\":\"tjrs\",\"timestamp\":\"2099-01-01T00:00:00Z\"}\n",
    )
    .expect("write audit");

    let link_data = temp.path().join("link-data");
    std::os::unix::fs::symlink(&real_data, &link_data).expect("symlink data_dir");

    let clock = Arc::new(FixedClock::new(FIXED_UNIX_SECS));

    // 1. data_dir symlink em todas as formas: <link>, <link>/, <link>/., <link>//./
    for candidate in [
        link_data.clone(),
        PathBuf::from(format!("{}/", link_data.display())),
        PathBuf::from(format!("{}/.", link_data.display())),
        PathBuf::from(format!("{}//./", link_data.display())),
    ] {
        let key = EncryptionKey::from_base64(TEST_ENCRYPTION_KEY).expect("chave");
        let svc = JudicialVaultService::new(&candidate, key, clock.clone());
        let res = svc.read_audit_filtered("ws-default", 50, None, None);
        assert!(
            matches!(res, Err(VaultError::UnsafePath(_))),
            "esperado UnsafePath para data_dir={}, obteve {res:?}",
            candidate.display()
        );
    }

    // 2. Via HTTP com data_dir terminado em "/." -> 403 VAULT_UNSAFE_PATH sem vazar alvo.
    let (_env_temp, env_data, _clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;
    let env_ws_root = env_data.join("workspaces");
    let decoy_ws_root = _env_temp.path().join("decoy-workspaces");
    let decoy_ws = decoy_ws_root.join("ws-default");
    fs::create_dir_all(&decoy_ws).expect("decoy_ws");
    fs::write(
        decoy_ws.join("judicial-credentials-audit.jsonl"),
        "{\"action\":\"credential.created\",\"actor\":\"SEGREDO_WS_SYMLINK\",\"portal\":\"tjrs\",\"timestamp\":\"2099-01-01T00:00:00Z\"}\n",
    )
    .expect("write decoy ws");
    std::os::unix::fs::symlink(&decoy_ws_root, &env_ws_root).expect("symlink workspaces");
    let ws_link_resp = get(
        &router,
        "/api/judicial/credentials/audit",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(ws_link_resp.status, StatusCode::FORBIDDEN);
    assert_eq!(ws_link_resp.json()["code"], "VAULT_UNSAFE_PATH");
    assert!(!ws_link_resp.text().contains("SEGREDO_WS_SYMLINK"));

    // 3. Symlink em workspaces/ws-default/ -> 403 VAULT_UNSAFE_PATH.
    fs::remove_file(&env_ws_root).expect("remove workspaces symlink");
    fs::create_dir_all(&env_ws_root).expect("create real workspaces");
    std::os::unix::fs::symlink(&decoy_ws, env_ws_root.join("ws-default"))
        .expect("symlink ws-default");
    let ws_dir_resp = get(
        &router,
        "/api/judicial/credentials/audit",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(ws_dir_resp.status, StatusCode::FORBIDDEN);
    assert_eq!(ws_dir_resp.json()["code"], "VAULT_UNSAFE_PATH");
    assert!(!ws_dir_resp.text().contains("SEGREDO_WS_SYMLINK"));

    // 4. Diretório no lugar de judicial-credentials-audit.jsonl -> 403 VAULT_UNSAFE_PATH.
    fs::remove_file(env_ws_root.join("ws-default")).expect("remove ws symlink");
    let audit_as_dir = env_ws_root
        .join("ws-default")
        .join("judicial-credentials-audit.jsonl");
    fs::create_dir_all(&audit_as_dir).expect("create audit dir");
    let dir_resp = get(
        &router,
        "/api/judicial/credentials/audit",
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(dir_resp.status, StatusCode::FORBIDDEN);
    assert_eq!(dir_resp.json()["code"], "VAULT_UNSAFE_PATH");

    // 5. FIFO no lugar de judicial-credentials-audit.jsonl -> 403 VAULT_UNSAFE_PATH (sem bloquear).
    fs::remove_dir(&audit_as_dir).expect("remove audit dir");
    let fifo_status = std::process::Command::new("mkfifo")
        .arg(&audit_as_dir)
        .status();
    if fifo_status.is_ok_and(|s| s.success()) {
        let fifo_resp = get(
            &router,
            "/api/judicial/credentials/audit",
            Some(&admin.cookie),
        )
        .await;
        assert_eq!(fifo_resp.status, StatusCode::FORBIDDEN);
        assert_eq!(fifo_resp.json()["code"], "VAULT_UNSAFE_PATH");
    }

    // 6. Confirma HTTP real com ServerConfig data_dir = "<link>/" e "<link>/." -> 403 VAULT_UNSAFE_PATH.
    let link_static = temp.path().join("ui");
    for suffix in ["/", "/."] {
        let mut cfg = test_config(
            std::path::Path::new(&format!("{}{suffix}", link_data.display())),
            &link_static,
        );
        cfg.bind_addr = "127.0.0.1:0".parse().expect("addr");
        let auth = SecurityAuthService::new(
            &real_data,
            cfg.encryption_key().expect("k"),
            cfg.session_secret_bytes()
                .map(Vec::from)
                .unwrap_or_else(|| atrium_security::random_bytes(48)),
            clock.clone(),
        )
        .expect("auth");
        let repo = StorageStateRepository::new(
            &real_data,
            cfg.encryption_key().expect("k"),
            cfg.version.clone(),
            Default::default(),
        )
        .expect("repo");
        repo.init().expect("init");
        let vault = JudicialVaultService::new(
            &cfg.data_dir,
            cfg.encryption_key().expect("k"),
            clock.clone(),
        );
        let http_router = build_router_with_ports_and_judicial(
            cfg,
            Arc::new(repo),
            Arc::new(auth),
            Arc::new(CoreStateValidator),
            clock.clone(),
            Some(Arc::new(vault)),
            Arc::new(CollectorRuntime::default()),
        );
        let http_admin = setup_admin(&http_router).await;
        let resp = get(
            &http_router,
            "/api/judicial/credentials/audit",
            Some(&http_admin.cookie),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::FORBIDDEN,
            "suffix {suffix} deveria bloquear: {}",
            resp.text()
        );
        assert_eq!(resp.json()["code"], "VAULT_UNSAFE_PATH");
        assert!(!resp.text().contains("SEGREDO_ALVO_SYMLINK"));
        let _ = fs::remove_file(real_data.join("security.json"));
        let _ = fs::remove_file(real_data.join("sessions.enc.json"));
    }
}
