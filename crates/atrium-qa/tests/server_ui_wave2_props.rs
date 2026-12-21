//! Testes de contrato e propriedades para `atrium-server` (cofre judicial e
//! diagnóstico read-only) e `atrium-ui` (trusted device, mutações ETag/409,
//! `CredentialMetadata`, `PublicationDto`, `sanitize_qr_data_url`,
//! `parse_totp_verify_response` e `CollectorDiagnoseResponse`).
//!
//! Todos os testes usam exclusivamente dados sintéticos e zero rede externa
//! (diagnósticos em `dry_run: true`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

use atrium_qa::wave2_fixtures::{synthetic_diagnose_json, SYNTHETIC_NOW_MS};
use atrium_security::{base64_encode, generate_totp, totp_counter_at};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router_with_ports_and_judicial, vault_file_path, CollectorRuntime, CoreStateValidator,
    DiagnoseRequest as ServerDiagnoseRequest, JudicialVaultService, SecurityAuthService,
    ServerConfig, StorageStateRepository, UpsertCredentialInput, DEFAULT_WORKSPACE_ID,
};
use atrium_ui::api::{
    build_credential_payload, error_current_revision, if_match_header_value,
    map_state_mutation_error, parse_collector_diagnose_response, parse_credentials,
    parse_revoke_trusted_device, parse_state_save_response, parse_totp_verify_response,
    sanitize_qr_data_url, CredentialDraft, CredentialMetadata, CredentialSecrets, DiagnoseRequest,
    DiagnoseSecrets, PublicationDto,
};
use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use proptest::prelude::*;
use serde_json::{json, Map, Value};
use tower::ServiceExt;

const TEST_ENC_KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const TEST_SESSION_SECRET: &str =
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[derive(Debug)]
struct FixedClock(AtomicI64);

impl FixedClock {
    fn new(ms: u64) -> Self {
        Self(AtomicI64::new(ms as i64))
    }

    fn advance_ms(&self, delta: i64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst).max(0) as u64
    }
}

async fn send(
    router: &Router,
    method: &str,
    uri: &str,
    headers: &[(String, String)],
    body: Vec<u8>,
) -> (StatusCode, Vec<String>, String) {
    let parsed_method = Method::from_bytes(method.as_bytes()).expect("método HTTP");
    let mut builder = Request::builder().method(parsed_method).uri(uri);
    let mut has_ct = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    if !body.is_empty() && !has_ct {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
    }
    let req = builder.body(Body::from(body)).expect("request");
    let resp = router.clone().oneshot(req).await.expect("response");
    let status = resp.status();
    let cookies = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(str::to_string))
        .collect();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .expect("bytes");
    (
        status,
        cookies,
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

fn build_test_server(data_dir: &std::path::Path) -> (Router, Arc<FixedClock>) {
    let mut config = ServerConfig::new(data_dir.to_path_buf(), data_dir.join("ui"));
    config.bind_addr = "127.0.0.1:0".parse().expect("bind addr");
    config = config
        .with_encryption_key(TEST_ENC_KEY)
        .expect("chave sintética");
    config = config
        .with_session_secret(TEST_SESSION_SECRET)
        .expect("segredo sintético");
    let clock = Arc::new(FixedClock::new(SYNTHETIC_NOW_MS as u64));
    let repo = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("enc key repo"),
        config.version.clone(),
        Default::default(),
    )
    .expect("repo");
    repo.init().expect("repo init");
    let auth = SecurityAuthService::new(
        &config.data_dir,
        config.encryption_key().expect("enc key auth"),
        config
            .session_secret_bytes()
            .expect("session secret")
            .to_vec(),
        clock.clone(),
    )
    .expect("auth");
    let vault = JudicialVaultService::new(
        &config.data_dir,
        config.encryption_key().expect("enc key vault"),
        clock.clone(),
    );
    let runtime = Arc::new(CollectorRuntime::default());
    let router = build_router_with_ports_and_judicial(
        config,
        Arc::new(repo),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock.clone(),
        Some(Arc::new(vault)),
        runtime,
    );
    (router, clock)
}

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=80).prop_map(|chars| chars.into_iter().collect())
}

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|v| json!(v)),
        arb_text().prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            proptest::collection::vec((arb_text(), inner), 0..5)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect::<Map<String, Value>>())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn ui_parsers_de_contrato_nunca_panicam(
        raw in arb_text(),
        value in arb_json(),
        status in 200u16..=599,
    ) {
        let json_str = value.to_string();

        // CredentialMetadata e lista de credenciais.
        let _ = serde_json::from_value::<CredentialMetadata>(value.clone());
        let _ = parse_credentials(&json_str);
        let _ = parse_credentials(&raw);

        // PublicationDto legado/mutado.
        if let Ok(dto) = serde_json::from_value::<PublicationDto>(value.clone()) {
            let _ = dto.to_view(0);
        }

        // Respostas de TOTP, diagnóstico, revogação e gravação de estado.
        let _ = parse_totp_verify_response(&json_str);
        let _ = parse_totp_verify_response(&raw);
        let _ = parse_collector_diagnose_response(&json_str);
        let _ = parse_collector_diagnose_response(&raw);
        let _ = parse_revoke_trusted_device(&json_str);
        let _ = parse_revoke_trusted_device(&raw);
        let _ = parse_state_save_response(&json_str);
        let _ = parse_state_save_response(&raw);
        let _ = error_current_revision(&json_str);
        let _ = if_match_header_value(Some(&raw), Some(&raw));
        let _ = map_state_mutation_error(status, &json_str, Some(&raw));

        // Data URL de QR nunca aceita HTML/SVG/javascript nem base64url.
        if let Some(accepted) = sanitize_qr_data_url(&raw) {
            let lower = accepted.to_ascii_lowercase();
            prop_assert!(
                lower.starts_with("data:image/png;base64,")
                    || lower.starts_with("data:image/jpeg;base64,")
                    || lower.starts_with("data:image/gif;base64,")
                    || lower.starts_with("data:image/webp;base64,")
            );
            prop_assert!(!lower.contains("<script"));
            prop_assert!(!lower.contains("svg"));
        }
    }

    #[test]
    fn debug_de_segredos_ui_e_server_redige_valores(
        secret_a in "[A-Za-z0-9]{16,28}",
        secret_b in "[A-Za-z0-9]{16,28}",
        totp_code in "[0-9]{6}",
    ) {
        let ui_secrets = CredentialSecrets {
            pfx_base64: base64_encode(secret_a.as_bytes()),
            password: secret_b.clone(),
            totp_secret: format!("TOTP-{secret_a}"),
            otpauth_uri: format!("otpauth://totp/QA?secret={secret_b}"),
        };
        let ui_debug = format!("{ui_secrets:?}");
        prop_assert!(!ui_debug.contains(&secret_a));
        prop_assert!(!ui_debug.contains(&secret_b));

        let draft = CredentialDraft {
            label: "Credencial QA".to_string(),
            portal: "eproc".to_string(),
            ..CredentialDraft::default()
        };
        let payload = build_credential_payload(&draft, &ui_secrets)
            .map_err(|msg| TestCaseError::fail(format!("build_credential_payload (totp_secret) falhou: {msg}")))?;
        let p_dbg = format!("{payload:?}");
        prop_assert!(!p_dbg.contains(&secret_a));
        prop_assert!(!p_dbg.contains(&secret_b));
        prop_assert!(!p_dbg.contains(&ui_secrets.pfx_base64));

        // REV-QA-WAVE2 I-2: exercita explicitamente `otpauth_uri` preenchido em `CredentialPayload`.
        let ui_secrets_uri = CredentialSecrets {
            pfx_base64: base64_encode(secret_a.as_bytes()),
            password: secret_b.clone(),
            totp_secret: String::new(),
            otpauth_uri: format!("otpauth://totp/QA?secret={secret_b}&issuer=ATRIUM"),
        };
        let payload_uri = build_credential_payload(&draft, &ui_secrets_uri)
            .map_err(|msg| TestCaseError::fail(format!("build_credential_payload (otpauth_uri) falhou: {msg}")))?;
        prop_assert!(payload_uri.otpauth_uri.is_some());
        let pu_dbg = format!("{payload_uri:?}");
        prop_assert!(!pu_dbg.contains(&secret_a));
        prop_assert!(!pu_dbg.contains(&secret_b));
        prop_assert!(!pu_dbg.contains(&ui_secrets_uri.pfx_base64));

        let diag_secrets = DiagnoseSecrets {
            access_key: secret_a.clone(),
            totp_code: totp_code.clone(),
        };
        let d_dbg = format!("{diag_secrets:?}");
        prop_assert!(!d_dbg.contains(&secret_a));
        prop_assert!(!d_dbg.contains(&totp_code));

        let diag_req = DiagnoseRequest {
            portal: "eproc".to_string(),
            credential_id: None,
            oab_number: None,
            oab_uf: None,
            cnj: None,
            access_key: Some(secret_a.clone()),
            totp_code: Some(totp_code.clone()),
            dry_run: true,
        };
        let dr_dbg = format!("{diag_req:?}");
        prop_assert!(!dr_dbg.contains(&secret_a));
        prop_assert!(!dr_dbg.contains(&totp_code));

        let mut srv_upsert = UpsertCredentialInput::default();
        srv_upsert.label = "QA".to_string();
        srv_upsert.portal = "pje".to_string();
        srv_upsert.pfx_base64 = Some(secret_a.clone());
        srv_upsert.certificate_password = Some(secret_b.clone());
        srv_upsert.totp_secret = Some(format!("TOTP-{secret_a}"));
        srv_upsert.totp_uri = Some(format!("otpauth://totp/QA?secret={secret_b}&issuer=ATRIUM"));
        srv_upsert.qr_payload = Some(format!("QR-PAYLOAD-{secret_b}"));
        srv_upsert.totp_code = Some(totp_code.clone());
        let su_dbg = format!("{srv_upsert:?}");
        prop_assert!(!su_dbg.contains(&secret_a));
        prop_assert!(!su_dbg.contains(&secret_b));
        prop_assert!(!su_dbg.contains(&totp_code));

        let mut srv_diag = ServerDiagnoseRequest::default();
        srv_diag.portal = "eproc".to_string();
        srv_diag.access_key = Some(secret_a.clone());
        srv_diag.totp_code = Some(totp_code.clone());
        srv_diag.dry_run = true;
        let sd_dbg = format!("{srv_diag:?}");
        prop_assert!(!sd_dbg.contains(&secret_a));
        prop_assert!(!sd_dbg.contains(&totp_code));
    }
}

#[test]
fn sanitize_qr_data_url_e_totp_verify_falham_fechados() {
    assert!(sanitize_qr_data_url("data:image/png;base64,iVBORw0KGgo=").is_some());
    assert!(sanitize_qr_data_url("data:image/svg+xml;base64,PHN2Zy8+").is_none());
    assert!(sanitize_qr_data_url("data:text/html;base64,PHNjcmlwdD4=").is_none());
    assert!(sanitize_qr_data_url("javascript:alert(1)").is_none());
    assert!(sanitize_qr_data_url("data:image/png;charset=utf-8;base64,AAAA").is_none());
    assert!(sanitize_qr_data_url("data:image/png;base64,ab-_").is_none());
    assert!(sanitize_qr_data_url("data:image/png;base64,").is_none());

    // parse_totp_verify_response exige boolean explícito valid/matched (ou ok: false).
    assert!(parse_totp_verify_response("{}").is_err());
    assert!(parse_totp_verify_response(r#"{"ok":true}"#).is_err());
    assert!(parse_totp_verify_response(r#"{"ok":true,"valid":"true"}"#).is_err());
    assert!(parse_totp_verify_response("<html>erro</html>").is_err());
    let denied = parse_totp_verify_response(r#"{"ok":false,"message":"inválido"}"#)
        .expect("recusa explícita ok=false");
    assert!(!denied.ok && !denied.valid);

    let accepted = parse_totp_verify_response(r#"{"ok":true,"matched":true}"#).expect("matched");
    assert!(accepted.ok && accepted.valid);

    // HTML bruto nunca é aceito como diagnóstico.
    assert!(parse_collector_diagnose_response("<html><body>erro</body></html>").is_err());
    let diag = parse_collector_diagnose_response(&synthetic_diagnose_json()).expect("diagnóstico");
    assert!(diag.ok);
    assert_eq!(diag.read_only, Some(true));
    assert_eq!(diag.diagnostics.len(), 2);

    // CredentialMetadata aceita aliases de PublicCredentialMetadata sem erro de duplicidade.
    let meta: CredentialMetadata = serde_json::from_value(json!({
        "id": "cred-1",
        "label": "TJRS Teste",
        "portal": "tjrs",
        "oabNumber": "123456",
        "oabUf": "RS",
        "hasCertificate": true,
        "hasTotp": true,
        "createdAt": "2026-01-01T00:00:00.000Z",
        "updatedAt": "2026-01-01T00:00:00.000Z"
    }))
    .expect("aliases de CredentialMetadata");
    assert_eq!(meta.oab, "123456");
    assert!(meta.has_pfx);
}

fn run_openssl(args: &[&str], envs: &[(&str, &str)], context: &str) {
    let mut cmd = Command::new("openssl");
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .unwrap_or_else(|err| panic!("falha ao executar openssl ({context}): {err}"));
    assert!(
        output.status.success(),
        "openssl falhou ({context}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn generate_synthetic_valid_pfx(password: &str) -> Vec<u8> {
    let temp = tempfile::tempdir().expect("tempdir pfx");
    let dir = temp.path();
    fn p(path: &Path) -> &str {
        path.to_str().expect("caminho UTF-8")
    }
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    let ca_db = dir.join("index.txt");
    let ca_serial = dir.join("serial");
    let ca_newcerts = dir.join("newcerts");
    let ca_cnf = dir.join("ca.cnf");
    fs::create_dir_all(&ca_newcerts).expect("newcerts");
    fs::write(&ca_db, b"").expect("index");
    fs::write(&ca_serial, b"1000\n").expect("serial");
    fs::write(
        &ca_cnf,
        format!(
            "[ ca ]\n\
             default_ca = CA_default\n\
             [ CA_default ]\n\
             dir = {}\n\
             database = $dir/index.txt\n\
             new_certs_dir = $dir/newcerts\n\
             serial = $dir/serial\n\
             certificate = $dir/ca.crt\n\
             private_key = $dir/ca.key\n\
             default_md = sha256\n\
             policy = policy_any\n\
             copy_extensions = copy\n\
             unique_subject = no\n\
             [ policy_any ]\n\
             countryName = optional\n\
             organizationName = optional\n\
             commonName = supplied\n",
            p(dir)
        ),
    )
    .expect("ca.cnf");
    run_openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            p(&ca_key),
        ],
        &[],
        "gen ca key",
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-key",
            p(&ca_key),
            "-sha256",
            "-days",
            "30",
            "-subj",
            "/CN=AC Raiz Sintetica QA/O=ATRIUM Testes/C=BR",
            "-out",
            p(&ca_cert),
        ],
        &[],
        "self-sign ca",
    );
    let client_key = dir.join("client.key");
    let client_csr = dir.join("client.csr");
    let client_cert = dir.join("client.crt");
    let client_ext = dir.join("client.ext");
    let client_pfx = dir.join("client.pfx");
    fs::write(
        &client_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .expect("client.ext");
    run_openssl(
        &[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-out",
            p(&client_key),
        ],
        &[],
        "gen client key",
    );
    run_openssl(
        &[
            "req",
            "-new",
            "-key",
            p(&client_key),
            "-subj",
            "/CN=ADVOGADA QA SINTETICA:12345678901/O=ICP-Sintetico/C=BR",
            "-out",
            p(&client_csr),
        ],
        &[],
        "client csr",
    );
    run_openssl(
        &[
            "ca",
            "-batch",
            "-config",
            p(&ca_cnf),
            "-startdate",
            "20240101000000Z",
            "-enddate",
            "20350101000000Z",
            "-extfile",
            p(&client_ext),
            "-in",
            p(&client_csr),
            "-out",
            p(&client_cert),
        ],
        &[],
        "sign client cert",
    );
    run_openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            p(&client_key),
            "-in",
            p(&client_cert),
            "-certfile",
            p(&ca_cert),
            "-out",
            p(&client_pfx),
            "-passout",
            "env:PFX_PASS",
        ],
        &[("PFX_PASS", password)],
        "export client pfx",
    );
    fs::read(&client_pfx).expect("ler client pfx")
}

#[tokio::test]
async fn contrato_http_cofre_judicial_diagnostico_e_ui() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (router, clock) = build_test_server(dir.path());

    // 1. Sem sessão -> 401 nas rotas do cofre e diagnóstico (POST exige Content-Type: application/json antes da auth -> 415 sem header).
    let (status_ct, _, _) = send(
        &router,
        "POST",
        "/api/judicial/credentials",
        &[],
        Vec::new(),
    )
    .await;
    assert_eq!(status_ct, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    for (method, path, body) in [
        ("GET", "/api/judicial/credentials", Vec::new()),
        ("POST", "/api/judicial/credentials", b"{}".to_vec()),
        ("DELETE", "/api/judicial/credentials/cred-1", Vec::new()),
        (
            "POST",
            "/api/judicial/credentials/cred-1/totp/verify",
            b"{}".to_vec(),
        ),
        ("POST", "/api/judicial/collectors/diagnose", b"{}".to_vec()),
    ] {
        let (status, _, _) = send(&router, method, path, &[], body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
    }

    // 2. Setup inicial (2 etapas sem MFA via skipMfa em modo QA sintético).
    let setup_body = serde_json::to_vec(&json!({
        "username": "admin",
        "displayName": "Admin QA",
        "email": "admin@example.test",
        "password": "Senha-Forte-QA-2026!",
        "confirmPassword": "Senha-Forte-QA-2026!"
    }))
    .expect("setup json");
    let (status, cookies, body) = send(&router, "POST", "/api/auth/setup", &[], setup_body).await;
    assert_eq!(status, StatusCode::OK, "setup falhou: {body}");
    let setup_val: Value = serde_json::from_str(&body).expect("setup val");
    let (cookie, csrf) = if let Some(token) = setup_val["csrfToken"].as_str() {
        let c = cookies
            .iter()
            .find_map(|s| {
                let first = s.split(';').next()?.trim();
                first
                    .starts_with("atrium_session=")
                    .then(|| first.to_string())
            })
            .expect("cookie");
        (c, token.to_string())
    } else {
        let setup_token = setup_val["setupToken"].as_str().expect("setupToken");
        let verify_body = serde_json::to_vec(&json!({
            "setupToken": setup_token,
            "skipMfa": true
        }))
        .expect("verify json");
        let (st, cs, vb) = send(&router, "POST", "/api/auth/setup/verify", &[], verify_body).await;
        assert_eq!(st, StatusCode::OK, "setup/verify falhou: {vb}");
        let v: Value = serde_json::from_str(&vb).expect("verify val");
        let c = cs
            .iter()
            .find_map(|s| {
                let first = s.split(';').next()?.trim();
                first
                    .starts_with("atrium_session=")
                    .then(|| first.to_string())
            })
            .expect("cookie");
        (c, v["csrfToken"].as_str().expect("csrfToken").to_string())
    };

    // 3. Sem CSRF -> 403 em POST/DELETE.
    let (status, _, _) = send(
        &router,
        "POST",
        "/api/judicial/credentials",
        &[("cookie".to_string(), cookie.clone())],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let auth_headers = vec![
        ("cookie".to_string(), cookie.clone()),
        ("x-csrf-token".to_string(), csrf.clone()),
    ];

    let issue_vault_step_up = || async {
        let su_body = serde_json::to_vec(&json!({
            "scope": "vault:write",
            "password": "Senha-Forte-QA-2026!"
        }))
        .expect("step-up json");
        let (st, _, sb) = send(&router, "POST", "/api/auth/step-up", &auth_headers, su_body).await;
        assert_eq!(st, StatusCode::OK, "step-up falhou: {sb}");
        let v: Value = serde_json::from_str(&sb).expect("step-up val");
        let tok = v["stepUpToken"].as_str().expect("stepUpToken").to_string();
        vec![
            ("cookie".to_string(), cookie.clone()),
            ("x-csrf-token".to_string(), csrf.clone()),
            ("x-step-up-token".to_string(), tok),
        ]
    };

    // 4. PFX não-DER é recusado com 400 INVALID_CREDENTIAL sem vazar segredos.
    let pfx_password = "Senha-A1-Contract-QA-7788!";
    let totp_secret = "JBSWY3DPEHPK3PXP";
    let dummy_pfx = b"PFX-SINTETICO-CONTRACT-QA";
    let bad_upsert_body = serde_json::to_vec(&json!({
        "id": "cred-qa-http-bad",
        "label": "TJRS Inválido",
        "portal": "tjrs",
        "oab": "123456",
        "oabUf": "RS",
        "pfxBase64": base64_encode(dummy_pfx),
        "password": pfx_password,
        "totpSecret": totp_secret
    }))
    .expect("bad upsert json");
    let bad_su_headers = issue_vault_step_up().await;
    let (bad_status, _, bad_body) = send(
        &router,
        "POST",
        "/api/judicial/credentials",
        &bad_su_headers,
        bad_upsert_body,
    )
    .await;
    assert_eq!(
        bad_status,
        StatusCode::BAD_REQUEST,
        "bad upsert: {bad_body}"
    );
    let bad_json: Value = serde_json::from_str(&bad_body).expect("bad json");
    assert_eq!(bad_json["code"], "INVALID_CREDENTIAL");
    assert!(!bad_body.contains(pfx_password));
    assert!(!bad_body.contains(totp_secret));
    assert!(!bad_body.contains(&base64_encode(dummy_pfx)));

    // 4b. Cadastro de credencial com PFX PKCS#12 sintético válido gerado em runtime;
    // cofre em disco nunca guarda texto claro e extrai metadados mascarados reais.
    let pfx_raw = generate_synthetic_valid_pfx(pfx_password);
    let upsert_body = serde_json::to_vec(&json!({
        "id": "cred-qa-http",
        "label": "TJRS Sintético",
        "portal": "tjrs",
        "oab": "123456",
        "oabUf": "RS",
        "pfxBase64": base64_encode(&pfx_raw),
        "password": pfx_password,
        "totpSecret": totp_secret
    }))
    .expect("upsert json");
    let upsert_su_headers = issue_vault_step_up().await;
    let (status, _, save_body) = send(
        &router,
        "POST",
        "/api/judicial/credentials",
        &upsert_su_headers,
        upsert_body,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "upsert falhou: {save_body}");
    assert!(!save_body.contains(pfx_password));
    assert!(!save_body.contains(totp_secret));
    assert!(!save_body.contains("12345678901"));
    let saved_json: Value = serde_json::from_str(&save_body).expect("save json");
    assert_eq!(
        saved_json["credential"]["certificate"]["hasPrivateKey"],
        true
    );

    let vault_path = vault_file_path(dir.path(), DEFAULT_WORKSPACE_ID).expect("vault path");
    let disk_text = fs::read_to_string(&vault_path).expect("ler cofre em disco");
    assert!(!disk_text.contains(pfx_password));
    assert!(!disk_text.contains(totp_secret));
    assert!(!disk_text.contains(&base64_encode(&pfx_raw)));

    // 5. GET lista credenciais compatíveis com atrium_ui::api::parse_credentials.
    let (status, _, list_body) = send(
        &router,
        "GET",
        "/api/judicial/credentials",
        &[("cookie".to_string(), cookie.clone())],
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "list falhou: {list_body}");
    let parsed_list = parse_credentials(&list_body).expect("UI parse_credentials");
    assert_eq!(parsed_list.len(), 1);
    assert_eq!(parsed_list[0].id, "cred-qa-http");
    assert!(parsed_list[0].has_pfx && parsed_list[0].has_totp);

    // 6. Verificação TOTP compatível com UI + proteção anti-replay.
    let code = generate_totp(totp_secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let verify_body = serde_json::to_vec(&json!({ "code": code })).expect("totp body");
    let (status, _, verify_resp) = send(
        &router,
        "POST",
        "/api/judicial/credentials/cred-qa-http/totp/verify",
        &auth_headers,
        verify_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "totp verify falhou: {verify_resp}");
    let ui_totp = parse_totp_verify_response(&verify_resp).expect("UI parse_totp_verify_response");
    assert!(ui_totp.ok && ui_totp.valid);

    let (status, _, replay_resp) = send(
        &router,
        "POST",
        "/api/judicial/credentials/cred-qa-http/totp/verify",
        &auth_headers,
        verify_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "replay resp: {replay_resp}");
    let ui_replay =
        parse_totp_verify_response(&replay_resp).expect("UI parse_totp_verify_response replay");
    assert!(!ui_replay.valid, "replay TOTP não deve ser aceito");

    // 7. Diagnóstico dry_run (zero rede) compatível com UI.
    clock.advance_ms(30_000);
    let diag_body = serde_json::to_vec(&json!({
        "portal": "djen",
        "credentialId": "cred-qa-http",
        "dryRun": true
    }))
    .expect("diag body");
    let (status, _, diag_resp) = send(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &auth_headers,
        diag_body,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "diagnose falhou: {diag_resp}");
    let ui_diag =
        parse_collector_diagnose_response(&diag_resp).expect("UI parse_collector_diagnose");
    assert_eq!(ui_diag.read_only, Some(true));
    assert!(!diag_resp.contains(pfx_password));
    assert!(!diag_resp.contains(totp_secret));

    // 8. Revogação de trusted device compatível com UI.
    let (status, _, revoke_resp) = send(
        &router,
        "POST",
        "/api/auth/trusted-device/revoke",
        &auth_headers,
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "revoke falhou: {revoke_resp}");
    let ui_revoke = parse_revoke_trusted_device(&revoke_resp).expect("UI parse_revoke");
    assert!(ui_revoke.ok);

    // 9. DELETE remove a credencial.
    let del_su_headers = issue_vault_step_up().await;
    let (status, _, _) = send(
        &router,
        "DELETE",
        "/api/judicial/credentials/cred-qa-http",
        &del_su_headers,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}
