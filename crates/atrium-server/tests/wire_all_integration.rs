//! Testes de integração ponta a ponta da ligação final (Item 43):
//! 1. Validação real A1/PFX pure-Rust em `POST /api/judicial/credentials`
//!    (metadados mascarados reais, rejeição sanitizada de senha errada, PFX
//!    corrompido, sem chave privada e expirado);
//! 2. Diagnóstico ao vivo mTLS + TOTP somente leitura no eproc/TJRS contra
//!    servidor TLS/mTLS local em `127.0.0.1` (handshake mTLS real, TOTP
//!    explícito e gerado em memória, zero vazamento e bloqueio de
//!    `acao=registrar_ciencia` por `ReadOnlyViolation`);
//! 3. Diagnóstico DJEN multi-página com deduplicação (janela 60d) e DataJud
//!    multi-lote com refresh único de chave em 401;
//! 4. Projeção por principal e guarda de escrita em `GET /api/state` e
//!    `POST /api/state` com múltiplos papéis (`master_admin`, `associate`,
//!    `secretary`, desconhecido fail-closed), `ETag` distinto por principal e
//!    erros `403`/`409` sem oráculo.
//!
//! Zero rede externa e zero segredos/certificados versionados.

mod support;

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use atrium_security::{
    base64_encode, generate_salt_base64, generate_totp, hash_password, totp_counter_at,
};
use atrium_server::ports::Clock;
use atrium_server::{
    build_router_with_ports_and_judicial, vault_audit_path, CollectorRuntime, CoreStateValidator,
    JudicialVaultService, SecurityAuthService, ServerConfig, StorageStateRepository,
    SCHEMA_VERSION,
};
use axum::body::Body;
use axum::extract::Query;
use axum::http::{header, Request, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get as axum_get, post as axum_post};
use axum::Router;
use serde_json::{json, Value};

use support::pki::{
    generate_synthetic_pki, SYNTHETIC_HOLDER_CPF, SYNTHETIC_PFX_PASSWORD, SYNTHETIC_WRONG_PASSWORD,
};
use support::{get, get_with_headers, post_json, send, setup_admin, test_config, Session};

const SYNTHETIC_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const SYNTHETIC_TOTP_URI: &str =
    "otpauth://totp/TJRS:mtls-teste?secret=JBSWY3DPEHPK3PXP&issuer=TJRS&algorithm=SHA1&digits=6&period=30";
const SYNTHETIC_CNJ: &str = "5000001-79.2026.8.21.0016";
const SYNTHETIC_PRIVATE_CNJ: &str = "5000002-64.2026.8.21.0016";
const SYNTHETIC_DATAJUD_STALE_KEY: &str = "DATAJUD_STALE_KEY_SINTETICA_0001";
const SYNTHETIC_DATAJUD_FRESH_KEY: &str = "DATAJUD_FRESH_KEY_SINTETICA_0002";

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicI64,
}

impl ManualClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(now_ms as i64),
        }
    }

    fn set_ms(&self, now_ms: u64) {
        self.now_ms.store(now_ms as i64, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst).max(0) as u64
    }
}

fn current_epoch_aligned_ms() -> u64 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_765_000_000);
    // Mantém folga segura longe da virada de janela de 30 s para TOTP estável.
    let aligned = secs - (secs % 30) + 10;
    aligned * 1000
}

fn build_real_router(
    config: ServerConfig,
    clock: Arc<ManualClock>,
    runtime: Arc<CollectorRuntime>,
) -> Router {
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
    build_router_with_ports_and_judicial(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
        Some(Arc::new(vault)),
        runtime,
    )
}

async fn send_json_with_session(
    router: &Router,
    method: &str,
    uri: &str,
    session: &Session,
    extra: &[(&str, &str)],
    payload: Option<Value>,
) -> support::TestResponse {
    let mut headers = vec![
        ("cookie".to_string(), session.cookie.clone()),
        ("x-csrf-token".to_string(), session.csrf.clone()),
    ];
    for (k, v) in extra {
        headers.push(((*k).to_string(), (*v).to_string()));
    }
    let body = payload
        .map(|value| serde_json::to_vec(&value).expect("json"))
        .unwrap_or_default();
    send(router, method, uri, &headers, body).await
}

fn assert_no_secrets(haystack: &str, context: &str, pfx_bytes: &[u8], extra: &[&str]) {
    let pfx_b64 = base64_encode(pfx_bytes);
    let mut secrets = vec![
        pfx_b64.as_str(),
        SYNTHETIC_PFX_PASSWORD,
        SYNTHETIC_WRONG_PASSWORD,
        SYNTHETIC_HOLDER_CPF,
        SYNTHETIC_TOTP_SECRET,
        SYNTHETIC_TOTP_URI,
        "otpauth://totp/",
        SYNTHETIC_DATAJUD_STALE_KEY,
        SYNTHETIC_DATAJUD_FRESH_KEY,
    ];
    secrets.extend_from_slice(extra);
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        assert!(
            !haystack.contains(secret),
            "segredo vazou em {context}: trecho proibido detectado"
        );
    }
}

#[tokio::test]
async fn a1_pfx_real_valida_metadados_mascarados_e_rejeita_invalidos() {
    let pki = generate_synthetic_pki();
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(current_epoch_aligned_ms()));
    let router = build_real_router(config, clock.clone(), Arc::new(CollectorRuntime::default()));
    let admin = setup_admin(&router).await;

    // 1. PFX válido com metadados falsificados pelo cliente -> servidor ignora
    // metadados falsos e preenche automaticamente os metadados reais mascarados.
    let ok_resp = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "TJRS A1 Real",
            "portal": "tjrs",
            "oab": "123456",
            "oabUf": "RS",
            "pfxBase64": base64_encode(&pki.client_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
            "metadata": {
                "hasPrivateKey": false,
                "issuer": "CA Falsificada",
                "algorithm": "FAKE-ALG"
            }
        })),
    )
    .await;
    assert_eq!(ok_resp.status, StatusCode::CREATED, "{}", ok_resp.text());
    assert_no_secrets(&ok_resp.text(), "upsert válido", &pki.client_pfx, &[]);
    let body = ok_resp.json();
    let cred_id = body["credential"]["id"].as_str().expect("id").to_string();
    let cert = &body["credential"]["certificate"];
    assert_eq!(cert["hasPrivateKey"], true);
    assert_ne!(cert["algorithm"], "FAKE-ALG");
    assert!(cert["issuer"]
        .as_str()
        .is_some_and(|issuer| issuer.contains("AC Raiz Sintetica ATRIUM")));
    assert!(cert["holderMasked"]
        .as_str()
        .is_some_and(|holder| !holder.is_empty() && !holder.contains(SYNTHETIC_HOLDER_CPF)));
    assert!(cert["notBefore"]
        .as_str()
        .is_some_and(|s| s.contains("2024")));
    assert!(cert["notAfter"]
        .as_str()
        .is_some_and(|s| s.contains("2035")));
    assert!(cert["fingerprintSha256Masked"]
        .as_str()
        .is_some_and(|fp| fp.contains("...")));

    // 2. Senha errada -> 400 sanitizado sem vazar senha nem PFX.
    let bad_pass = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Senha Errada",
            "portal": "tjrs",
            "pfxBase64": base64_encode(&pki.client_pfx),
            "certificatePassword": SYNTHETIC_WRONG_PASSWORD,
        })),
    )
    .await;
    assert_eq!(bad_pass.status, StatusCode::BAD_REQUEST);
    assert_eq!(bad_pass.json()["code"], "INVALID_CREDENTIAL");
    assert_no_secrets(&bad_pass.text(), "senha errada", &pki.client_pfx, &[]);

    // 3. PFX corrompido -> 400 sanitizado.
    let corrupt_bytes = b"NAO-E-UM-PFX-PKCS12-VALIDO-00001111";
    let corrupt = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Corrompido",
            "portal": "tjrs",
            "pfxBase64": base64_encode(corrupt_bytes),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(corrupt.status, StatusCode::BAD_REQUEST);
    assert_eq!(corrupt.json()["code"], "INVALID_CREDENTIAL");
    assert_no_secrets(
        &corrupt.text(),
        "pfx corrompido",
        corrupt_bytes,
        &["NAO-E-UM-PFX"],
    );

    // 4. PFX sem chave privada -> 400 sanitizado.
    let nokeys = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Sem Chave Privada",
            "portal": "tjrs",
            "pfxBase64": base64_encode(&pki.client_pfx_nokeys),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(nokeys.status, StatusCode::BAD_REQUEST);
    assert_eq!(nokeys.json()["code"], "INVALID_CREDENTIAL");
    assert_no_secrets(&nokeys.text(), "pfx sem chave", &pki.client_pfx_nokeys, &[]);

    // 5. Certificado expirado -> 400 sanitizado com aviso claro de expiração.
    let expired = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Expirado",
            "portal": "tjrs",
            "pfxBase64": base64_encode(&pki.expired_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(expired.status, StatusCode::BAD_REQUEST);
    assert_eq!(expired.json()["code"], "INVALID_CREDENTIAL");
    assert!(
        expired.json()["message"]
            .as_str()
            .is_some_and(|m| m.to_lowercase().contains("expirado")),
        "mensagem inesperada: {}",
        expired.text()
    );
    assert_no_secrets(&expired.text(), "pfx expirado", &pki.expired_pfx, &[]);

    // 6. Se o relógio avançar após o cadastro além de `notAfter` (2035), o
    // diagnóstico recusa sem abrir mTLS e devolve `auth_required`.
    clock.set_ms(2_100_000_000_000); // ~jul/2036
    let admin_future = setup_session_after_login(&router).await;
    let diag_expired = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin_future,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(diag_expired.status, StatusCode::OK);
    assert_eq!(diag_expired.json()["status"], "auth_required");
    assert_eq!(diag_expired.json()["ok"], false);
    assert_eq!(diag_expired.json()["readOnly"], true);
    assert_no_secrets(&diag_expired.text(), "diag expirado", &pki.client_pfx, &[]);
}

struct MtlsServerGuard {
    child: Child,
    port: u16,
    trap_counter: PathBuf,
}

impl Drop for MtlsServerGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_python_mtls_eproc_server(
    ca_cert_pem: &std::path::Path,
    server_cert_pem: &std::path::Path,
    server_key_pem: &std::path::Path,
    expected_totp: &str,
    trap_counter: PathBuf,
) -> MtlsServerGuard {
    let script = r#"
import os, ssl, sys, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

ca_pem = os.environ["MTLS_CA_PEM"]
cert_pem = os.environ["MTLS_CERT_PEM"]
key_pem = os.environ["MTLS_KEY_PEM"]
expected_totp = os.environ["EXPECTED_TOTP"]
trap_file = os.environ["TRAP_COUNTER_FILE"]

def bump_trap():
    try:
        with open(trap_file, "r") as f:
            n = int(f.read().strip() or "0")
    except FileNotFoundError:
        n = 0
    with open(trap_file, "w") as f:
        f.write(str(n + 1))

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _require_mtls(self):
        peercert = self.connection.getpeercert()
        if not peercert:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"missing client cert")
            return False
        return True

    def do_GET(self):
        if not self._require_mtls():
            return
        if "registrar_ciencia" in self.path:
            bump_trap()
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"should never be reached")
            return
        if self.path == "/eproc/readonly_trap":
            self.send_response(302)
            self.send_header("Location", "/eproc/controlador.php?acao=registrar_ciencia")
            self.end_headers()
            return
        if self.path == "/eproc/form_trap":
            body = (
                "<html><body><form method=\"post\" action=\"controlador.php?acao=registrar_ciencia\">"
                "<input type=\"text\" name=\"txtCodigoTotp\" />"
                "</form></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/eproc/login":
            body = (
                "<html><body><h1>Verificacao segundo fator TOTP</h1>"
                "<form method=\"post\" action=\"/eproc/totp_verify\">"
                "<input type=\"hidden\" name=\"hdnInfraTipo\" value=\"1\" />"
                "<input type=\"text\" name=\"txtCodigoTotp\" />"
                "</form></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", "PHPSESSID=sessmtls9988; Path=/; HttpOnly")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        if not self._require_mtls():
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        if "registrar_ciencia" in self.path or "registrar_ciencia" in raw:
            bump_trap()
            self.send_response(500)
            self.end_headers()
            self.wfile.write(b"should never be reached")
            return
        if self.path == "/eproc/totp_verify":
            params = urllib.parse.parse_qs(raw)
            submitted = (params.get("txtCodigoTotp") or [""])[0].strip()
            if submitted == expected_totp:
                body = (
                    "<html><head><title>Painel do Advogado - TJRS</title></head>"
                    "<body><h1>Painel do Advogado</h1>"
                    "<table id=\"tblProcessos\"><tr><td>5000001-79.2026.8.21.0016</td></tr></table>"
                    "<a href=\"controlador.php?acao=sair\">Sair do sistema</a></body></html>"
                ).encode("utf-8")
                self.send_response(200)
            else:
                body = b"<html><body><form method=\"post\" action=\"/eproc/totp_verify\"><input type=\"text\" name=\"txtCodigoTotp\" /></form></body></html>"
                self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
ctx.load_verify_locations(cafile=ca_pem)
ctx.verify_mode = ssl.CERT_REQUIRED

server = HTTPServer(("127.0.0.1", 0), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True)
port = server.server_address[1]
print(f"PORT={port}", flush=True)
server.serve_forever()
"#;
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .env("MTLS_CA_PEM", ca_cert_pem)
        .env("MTLS_CERT_PEM", server_cert_pem)
        .env("MTLS_KEY_PEM", server_key_pem)
        .env("EXPECTED_TOTP", expected_totp)
        .env("TRAP_COUNTER_FILE", &trap_counter)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar servidor mTLS python3");
    let stdout = child.stdout.take().expect("stdout servidor mTLS");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("ler porta do servidor mTLS");
    let port: u16 = line
        .trim()
        .strip_prefix("PORT=")
        .unwrap_or_else(|| panic!("saída inesperada do servidor mTLS: {line:?}"))
        .parse()
        .expect("porta válida");
    MtlsServerGuard {
        child,
        port,
        trap_counter,
    }
}

#[tokio::test]
async fn diagnose_tjrs_mtls_totp_ao_vivo_e_bloqueio_read_only_em_loopback() {
    let pki = generate_synthetic_pki();
    let clock = Arc::new(ManualClock::new(current_epoch_aligned_ms()));
    let expected_totp =
        generate_totp(SYNTHETIC_TOTP_SECRET, totp_counter_at(clock.now_unix_ms())).expect("totp");

    let temp = tempfile::tempdir().expect("tempdir");
    let trap_counter = temp.path().join("trap_count.txt");
    let server = spawn_python_mtls_eproc_server(
        &pki.ca_cert_pem,
        &pki.server_cert_pem,
        &pki.server_key_pem,
        &expected_totp,
        trap_counter.clone(),
    );
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));

    let mk_router = |start_url: String| {
        let runtime = Arc::new(
            CollectorRuntime::default()
                .with_allow_loopback_http_test(true)
                .with_custom_root_certs_for_tests(vec![pki.ca_cert_der.clone()])
                .with_eproc_diag_start_url_override(start_url),
        );
        build_real_router(config.clone(), clock.clone(), runtime)
    };

    let router = mk_router(format!("https://127.0.0.1:{}/eproc/login", server.port));
    let admin = setup_admin(&router).await;

    let created = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "TJRS mTLS Real",
            "portal": "tjrs",
            "oab": "654321",
            "oabUf": "RS",
            "pfxBase64": base64_encode(&pki.client_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
            "totpUri": SYNTHETIC_TOTP_URI,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cred_id = created.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    // 1. Diagnóstico ao vivo mTLS + TOTP explícito -> ok, readOnly: true, zero vazamento.
    let explicit = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "totpCode": expected_totp,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(explicit.status, StatusCode::OK, "{}", explicit.text());
    assert_no_secrets(
        &explicit.text(),
        "tjrs mTLS explícito",
        &pki.client_pfx,
        &[&expected_totp, "sessmtls9988"],
    );
    let exp_json = explicit.json();
    assert_eq!(exp_json["ok"], true, "{}", explicit.text());
    assert_eq!(exp_json["readOnly"], true);
    assert_eq!(exp_json["status"], "ok");
    assert_eq!(exp_json["itemsFound"], 1);
    assert_eq!(exp_json["credentialSummary"]["oabMasked"], "OAB/RS ***321");
    assert_eq!(
        exp_json["credentialSummary"]["certificate"]["hasPrivateKey"],
        true
    );

    // 2. Diagnóstico ao vivo mTLS com geração TOTP em memória (sem enviar totpCode) -> ok.
    let auto_totp = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(auto_totp.status, StatusCode::OK);
    assert_no_secrets(
        &auto_totp.text(),
        "tjrs mTLS auto-totp",
        &pki.client_pfx,
        &[&expected_totp, "sessmtls9988"],
    );
    assert_eq!(auto_totp.json()["ok"], true, "{}", auto_totp.text());
    assert_eq!(auto_totp.json()["readOnly"], true);
    assert_eq!(auto_totp.json()["status"], "ok");
    assert_eq!(auto_totp.json()["itemsFound"], 1);

    // 3. Bloqueio de redirecionamento 302 para `acao=registrar_ciencia` (ReadOnlyViolation).
    let trap_redirect_router = mk_router(format!(
        "https://127.0.0.1:{}/eproc/readonly_trap",
        server.port
    ));
    let admin_trap = setup_session_after_login(&trap_redirect_router).await;
    let trap_resp = send_json_with_session(
        &trap_redirect_router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin_trap,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(trap_resp.status, StatusCode::OK);
    assert_eq!(trap_resp.json()["ok"], false);
    assert_eq!(trap_resp.json()["readOnly"], true);
    assert_eq!(trap_resp.json()["status"], "unavailable");
    assert!(trap_resp.json()["diagnostics"]
        .as_array()
        .is_some_and(|steps| steps
            .iter()
            .any(|s| s["step"] == "read_only_guard" && s["status"] == "error")));
    assert_no_secrets(
        &trap_resp.text(),
        "tjrs trap redirect",
        &pki.client_pfx,
        &[&expected_totp],
    );

    // 4. Bloqueio de formulário TOTP com action=`acao=registrar_ciencia` (ReadOnlyViolation).
    let trap_form_router = mk_router(format!("https://127.0.0.1:{}/eproc/form_trap", server.port));
    let admin_form = setup_session_after_login(&trap_form_router).await;
    let form_resp = send_json_with_session(
        &trap_form_router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin_form,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(form_resp.status, StatusCode::OK);
    assert_eq!(form_resp.json()["ok"], false);
    assert_eq!(form_resp.json()["readOnly"], true);
    assert!(form_resp.json()["diagnostics"]
        .as_array()
        .is_some_and(|steps| steps
            .iter()
            .any(|s| s["step"] == "read_only_guard" && s["status"] == "error")));

    assert!(
        !server.trap_counter.exists(),
        "endpoint mutante registrar_ciencia nunca pode ser chamado"
    );

    let audit = fs::read_to_string(vault_audit_path(&data_dir, "ws-default").expect("audit"))
        .expect("ler auditoria");
    assert_no_secrets(
        &audit,
        "auditoria mtls",
        &pki.client_pfx,
        &[&expected_totp, "sessmtls9988"],
    );
}

async fn setup_session_after_login(router: &Router) -> Session {
    let login = post_json(
        router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": support::USERNAME, "password": support::PASSWORD }),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.text());
    Session {
        cookie: login.session_cookie(),
        csrf: login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    }
}

#[derive(serde::Deserialize)]
struct DjenPageParams {
    pagina: Option<usize>,
}

#[tokio::test]
async fn diagnose_djen_multi_pagina_e_datajud_refresh_de_chave_em_401() {
    let app = Router::new()
        .route(
            "/api/v1/comunicacao",
            axum_get(|Query(params): Query<DjenPageParams>| async move {
                let page = params.pagina.unwrap_or(1);
                let make_item = |id: u64, text: &str| {
                    json!({
                        "id": id,
                        "numeroprocessocommascara": SYNTHETIC_CNJ,
                        "siglaTribunal": "TJRS",
                        "nomeOrgao": "1ª Vara",
                        "tipoComunicacao": "Intimação",
                        "data_disponibilizacao": "2026-12-10",
                        "texto": text
                    })
                };
                if page == 1 {
                    let items: Vec<Value> = (1..=20)
                        .map(|i| make_item(i, &format!("Item página 1 #{i}")))
                        .collect();
                    axum::Json(json!({
                        "count": 22,
                        "items": items
                    }))
                } else {
                    axum::Json(json!({
                        "count": 22,
                        "items": [
                            make_item(20, "Item duplicado entre páginas"),
                            make_item(21, "Item novo página 2")
                        ]
                    }))
                }
            }),
        )
        .route(
            "/wiki",
            axum_get(|| async move {
                format!(
                    "<html><body><pre>Authorization: APIKey {SYNTHETIC_DATAJUD_FRESH_KEY}</pre></body></html>"
                )
            }),
        )
        .route(
            "/api_publica_tjrs/_search",
            axum_post(|req: Request<Body>| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth == format!("APIKey {SYNTHETIC_DATAJUD_STALE_KEY}") {
                    return (StatusCode::UNAUTHORIZED, "stale key").into_response();
                }
                if auth == format!("APIKey {SYNTHETIC_DATAJUD_FRESH_KEY}") {
                    return axum::Json(json!({
                        "_shards": { "total": 1, "successful": 1, "failed": 0 },
                        "timed_out": false,
                        "hits": {
                            "total": { "value": 2 },
                            "hits": [
                                { "_source": { "numeroProcesso": "50000017920268210016", "tribunal": "TJRS", "nivelSigilo": 0, "dataHoraUltimaAtualizacao": "2026-12-10T10:00:00Z" } },
                                { "_source": { "numeroProcesso": "50000026420268210016", "tribunal": "TJRS", "nivelSigilo": 1, "dataHoraUltimaAtualizacao": "2026-12-10T10:00:00Z" } }
                            ]
                        }
                    }))
                    .into_response();
                }
                (StatusCode::FORBIDDEN, "forbidden").into_response()
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let base_url = format!("http://{addr}");

    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(current_epoch_aligned_ms()));
    let runtime = Arc::new(
        CollectorRuntime::default()
            .with_allow_loopback_http_test(true)
            .with_djen_endpoint_override(format!("{base_url}/api/v1/comunicacao"))
            .with_datajud_api_base_override(base_url.clone())
            .with_datajud_key_page_override(format!("{base_url}/wiki"))
            .with_datajud_api_key(SYNTHETIC_DATAJUD_STALE_KEY),
    );
    let router = build_real_router(config, clock, runtime);
    let admin = setup_admin(&router).await;

    // 1. DJEN multi-página com deduplicação -> 21 itens únicos (id 1..=21) em 2 páginas.
    let djen = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "djen",
            "oabNumber": "123456",
            "oabUf": "RS",
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(djen.status, StatusCode::OK, "{}", djen.text());
    let djen_json = djen.json();
    assert_eq!(djen_json["ok"], true);
    assert_eq!(djen_json["status"], "ok");
    assert_eq!(djen_json["itemsFound"], 21);
    assert!(djen_json["diagnostics"]
        .as_array()
        .is_some_and(|steps| steps.iter().any(|s| s["step"] == "djen_collect"
            && s["detail"]
                .as_str()
                .is_some_and(|d| d.contains("2 página(s)")
                    && d.contains("60d")
                    && d.contains("1 duplicata(s)")))));

    // 2. DataJud multi-lote: 401 na chave antiga -> refresh único em /wiki -> 200 sem vazar chaves.
    let datajud = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "datajud",
            "cnj": SYNTHETIC_CNJ,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(datajud.status, StatusCode::OK, "{}", datajud.text());
    assert_no_secrets(&datajud.text(), "datajud refresh", &[], &[]);
    let dj_json = datajud.json();
    assert_eq!(dj_json["ok"], true, "{}", datajud.text());
    assert_eq!(dj_json["status"], "ok");
    assert_eq!(dj_json["itemsFound"], 1);
    assert!(dj_json["diagnostics"]
        .as_array()
        .is_some_and(|steps| steps.iter().any(|s| s["step"] == "datajud_batch"
            && s["detail"]
                .as_str()
                .is_some_and(|d| d.contains("250") && d.contains("chave atualizada")))));
}

#[tokio::test]
async fn projecao_multi_principal_get_e_post_state_com_etag_e_sem_oraculo() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(current_epoch_aligned_ms()));
    let pass = "Senha-Forte-Projecao-2026!";
    let salt = generate_salt_base64();
    let hash = hash_password(pass, &salt).expect("hash");

    let security = json!({
        "configured": true,
        "defaultWorkspaceId": "ws-default",
        "workspaces": [{
            "id": "ws-default",
            "name": "Escritório Projeção",
            "status": "active",
            "accessMode": "enforced"
        }],
        "users": [
            {
                "id": "usr-admin",
                "username": "admin",
                "displayName": "Titular",
                "email": "admin@example.test",
                "role": "master_admin",
                "officeRoleId": "office_principal",
                "isPrincipal": true,
                "status": "active",
                "mfaEnabled": false,
                "workspaceId": "ws-default",
                "salt": salt,
                "passwordHash": hash
            },
            {
                "id": "usr-assoc",
                "username": "associado",
                "displayName": "Associado",
                "email": "associado@example.test",
                "role": "associate",
                "officeRoleId": "associate",
                "isPrincipal": false,
                "status": "active",
                "mfaEnabled": false,
                "workspaceId": "ws-default",
                "salt": salt,
                "passwordHash": hash
            },
            {
                "id": "usr-sec",
                "username": "secretaria",
                "displayName": "Secretaria",
                "email": "secretaria@example.test",
                "role": "secretary",
                "officeRoleId": "",
                "isPrincipal": false,
                "status": "active",
                "mfaEnabled": false,
                "workspaceId": "ws-default",
                "salt": salt,
                "passwordHash": hash
            },
            {
                "id": "usr-alien",
                "username": "estranho",
                "displayName": "Desconhecido",
                "email": "estranho@example.test",
                "role": "visitante_desconhecido",
                "officeRoleId": "",
                "isPrincipal": false,
                "status": "active",
                "mfaEnabled": false,
                "workspaceId": "ws-default",
                "salt": salt,
                "passwordHash": hash
            }
        ]
    });
    fs::write(
        data_dir.join("security.json"),
        serde_json::to_vec_pretty(&security).expect("json security"),
    )
    .expect("grava security.json");

    let router = build_real_router(config, clock, Arc::new(CollectorRuntime::default()));

    let login = |username: &'static str| {
        let r = router.clone();
        async move {
            let resp = post_json(
                &r,
                "/api/auth/login",
                None,
                None,
                &json!({ "username": username, "password": pass }),
            )
            .await;
            assert_eq!(
                resp.status,
                StatusCode::OK,
                "login {username}: {}",
                resp.text()
            );
            Session {
                cookie: resp.session_cookie(),
                csrf: resp.json()["csrfToken"].as_str().expect("csrf").to_string(),
            }
        }
    };
    let admin = login("admin").await;
    let assoc = login("associado").await;
    let sec = login("secretaria").await;
    let alien = login("estranho").await;

    let initial_state = json!({
        "schemaVersion": SCHEMA_VERSION,
        "dataVersion": SCHEMA_VERSION,
        "settings": {
            "officeName": "Escritório Teste",
            "guidedTourSeen": false,
            "internalAdminFlag": "somente-admin"
        },
        "configuration": {
            "secretCatalog": ["interno"]
        },
        "processes": [
            {
                "id": "proc-pub-1",
                "number": SYNTHETIC_CNJ,
                "title": "Ação Pública",
                "scope": "office",
                "workspaceId": "ws-default",
                "responsibleUserIds": ["usr-assoc"],
                "feeAmount": 50000,
                "feeStatus": "paid"
            },
            {
                "id": "proc-priv-1",
                "number": SYNTHETIC_PRIVATE_CNJ,
                "title": "Ação Privada Titular",
                "scope": "private",
                "privateOwnerUserId": "usr-admin",
                "workspaceId": "ws-default",
                "feeAmount": 99999
            }
        ],
        "tasks": [
            {
                "id": "task-pub-1",
                "title": "Tarefa Inicial",
                "scope": "office",
                "processId": "proc-pub-1",
                "workspaceId": "ws-default"
            },
            {
                "id": "task-priv-1",
                "title": "Tarefa Privada",
                "scope": "private",
                "privateOwnerUserId": "usr-admin",
                "workspaceId": "ws-default"
            }
        ],
        "intimations": [
            { "id": "int-1", "process": SYNTHETIC_CNJ, "scope": "office" }
        ],
        "officeExpenses": [
            { "id": "exp-1", "description": "Aluguel", "amount": 4200, "status": "pendente", "workspaceId": "ws-default" }
        ],
        "financialEntries": [
            { "id": "fin-1", "description": "Honorário", "amount": 15000, "workspaceId": "ws-default" }
        ],
        "audit": [
            {
                "id": "aud-priv-1",
                "action": "private.update",
                "processId": "proc-priv-1",
                "workspaceId": "ws-default"
            }
        ]
    });

    // master_admin grava estado inicial completo.
    let saved = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &admin,
        &[],
        Some(json!({ "state": initial_state, "expectedRevision": null })),
    )
    .await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
    let admin_etag = saved.header("etag").expect("admin etag").to_string();

    // Associado lê GET /api/state: ETag distinto, sem privado, sem financeiro, sem auditoria, sem config.
    let assoc_get = get(&router, "/api/state", Some(&assoc.cookie)).await;
    assert_eq!(assoc_get.status, StatusCode::OK);
    let assoc_etag = assoc_get.header("etag").expect("assoc etag").to_string();
    assert_ne!(assoc_etag, admin_etag);
    assert!(assoc_get
        .header("vary")
        .is_some_and(|v| v.to_lowercase().contains("cookie")));
    assert_eq!(assoc_get.header("cache-control"), Some("no-cache, private"));
    let assoc_body = assoc_get.text();
    assert!(!assoc_body.contains("proc-priv-1"));
    assert!(!assoc_body.contains(SYNTHETIC_PRIVATE_CNJ));
    assert!(!assoc_body.contains("task-priv-1"));
    assert!(!assoc_body.contains("feeAmount"));
    assert!(!assoc_body.contains("exp-1"));
    assert!(!assoc_body.contains("fin-1"));
    assert!(!assoc_body.contains("aud-priv-1"));
    assert!(!assoc_body.contains("internalAdminFlag"));
    assert!(!assoc_body.contains("secretCatalog"));
    let assoc_state = assoc_get.json()["state"].clone();
    assert_eq!(assoc_state["processes"].as_array().map(Vec::len), Some(1));
    assert_eq!(assoc_state["processes"][0]["id"], "proc-pub-1");
    assert_eq!(assoc_state["tasks"].as_array().map(Vec::len), Some(1));
    assert_eq!(assoc_state["officeExpenses"], json!([]));
    assert_eq!(assoc_state["financialEntries"], json!([]));
    assert_eq!(assoc_state["configuration"], json!({}));

    // ETag do admin NÃO produz 304 para o associado; o do próprio associado produz 304.
    let cross_inm = get_with_headers(
        &router,
        "/api/state",
        &[("cookie", &assoc.cookie), ("if-none-match", &admin_etag)],
    )
    .await;
    assert_eq!(cross_inm.status, StatusCode::OK);
    let own_inm = get_with_headers(
        &router,
        "/api/state",
        &[("cookie", &assoc.cookie), ("if-none-match", &assoc_etag)],
    )
    .await;
    assert_eq!(own_inm.status, StatusCode::NOT_MODIFIED);

    // Associado usando ETag do admin em If-Match recebe 409 REVISION_CONFLICT.
    let cross_if_match = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &assoc,
        &[("if-match", &admin_etag)],
        Some(json!({ "state": assoc_state })),
    )
    .await;
    assert_eq!(cross_if_match.status, StatusCode::CONFLICT);
    assert_eq!(cross_if_match.json()["code"], "REVISION_CONFLICT");

    // Associado edita item público e salva com seu próprio If-Match -> 200 OK.
    let mut edited = assoc_state.clone();
    edited["tasks"][0]["title"] = json!("Atualizada pelo Associado");
    let assoc_save = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &assoc,
        &[("if-match", &assoc_etag)],
        Some(json!({ "state": edited })),
    )
    .await;
    assert_eq!(assoc_save.status, StatusCode::OK, "{}", assoc_save.text());
    let assoc_etag_2 = assoc_save.header("etag").expect("assoc etag 2").to_string();

    // master_admin confirma: edição pública persistiu e 100% dos ocultos sobreviveram.
    let admin_check = get(&router, "/api/state", Some(&admin.cookie)).await;
    assert_eq!(admin_check.status, StatusCode::OK);
    let persisted = &admin_check.json()["state"];
    let tasks = persisted["tasks"].as_array().expect("tasks");
    assert_eq!(tasks.len(), 2);
    assert!(tasks
        .iter()
        .any(|t| t["id"] == "task-pub-1" && t["title"] == "Atualizada pelo Associado"));
    assert!(tasks.iter().any(|t| t["id"] == "task-priv-1"));
    let procs = persisted["processes"].as_array().expect("processes");
    assert_eq!(procs.len(), 2);
    assert!(procs
        .iter()
        .any(|p| p["id"] == "proc-pub-1" && p["feeAmount"] == 50000 && p["feeStatus"] == "paid"));
    assert!(procs
        .iter()
        .any(|p| p["id"] == "proc-priv-1" && p["feeAmount"] == 99999));
    assert_eq!(
        persisted["officeExpenses"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        persisted["financialEntries"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(persisted["audit"].as_array().map(Vec::len), Some(1));
    assert_eq!(persisted["settings"]["internalAdminFlag"], "somente-admin");
    assert_eq!(
        persisted["configuration"]["secretCatalog"],
        json!(["interno"])
    );

    // Associado tenta injetar registro financeiro -> 403 FORBIDDEN sem oráculo.
    let mut inject_fin = edited.clone();
    inject_fin["officeExpenses"] =
        json!([{ "id": "exp-inj", "amount": 1, "description": "hack", "status": "pendente" }]);
    let fin_resp = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &assoc,
        &[("if-match", &assoc_etag_2)],
        Some(json!({ "state": inject_fin })),
    )
    .await;
    assert_eq!(
        fin_resp.status,
        StatusCode::FORBIDDEN,
        "{}",
        fin_resp.text()
    );
    assert!(!fin_resp.text().contains("officeExpenses"));
    assert!(!fin_resp.text().contains("exp-1"));

    // Associado tenta colidir com ID oculto -> 409 RECORD_CONFLICT sem oráculo.
    let mut collide_id = edited.clone();
    collide_id["processes"]
        .as_array_mut()
        .expect("arr")
        .push(json!({ "id": "proc-priv-1", "title": "Colisão ID", "scope": "office" }));
    let col_id_resp = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &assoc,
        &[("if-match", &assoc_etag_2)],
        Some(json!({ "state": collide_id })),
    )
    .await;
    assert_eq!(
        col_id_resp.status,
        StatusCode::CONFLICT,
        "{}",
        col_id_resp.text()
    );
    assert_eq!(col_id_resp.json()["code"], "RECORD_CONFLICT");
    assert!(!col_id_resp.text().contains("proc-priv-1"));
    assert!(!col_id_resp.text().to_lowercase().contains("ocult"));

    // Associado tenta colidir com CNJ oculto -> 409 RECORD_CONFLICT sem oráculo.
    let mut collide_cnj = edited;
    collide_cnj["processes"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "proc-novo-99",
            "number": SYNTHETIC_PRIVATE_CNJ,
            "title": "Colisão CNJ",
            "scope": "office"
        }));
    let col_cnj_resp = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &assoc,
        &[("if-match", &assoc_etag_2)],
        Some(json!({ "state": collide_cnj })),
    )
    .await;
    assert_eq!(
        col_cnj_resp.status,
        StatusCode::CONFLICT,
        "{}",
        col_cnj_resp.text()
    );
    assert_eq!(col_cnj_resp.json()["code"], "RECORD_CONFLICT");
    assert!(!col_cnj_resp.text().contains(SYNTHETIC_PRIVATE_CNJ));
    assert!(!col_cnj_resp.text().to_lowercase().contains("ocult"));

    // Associado tenta forjar registro privado em nome do titular -> 403 FORBIDDEN sem oráculo.
    let mut impersonate_priv = collide_cnj.clone();
    impersonate_priv["processes"]
        .as_array_mut()
        .expect("arr")
        .pop();
    impersonate_priv["processes"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "proc-impersonated-1",
            "title": "Privado Forjado",
            "scope": "private",
            "privateOwnerUserId": "usr-admin"
        }));
    let imp_resp = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &assoc,
        &[("if-match", &assoc_etag_2)],
        Some(json!({ "state": impersonate_priv })),
    )
    .await;
    assert_eq!(
        imp_resp.status,
        StatusCode::FORBIDDEN,
        "{}",
        imp_resp.text()
    );
    assert!(!imp_resp.text().contains("usr-admin"));

    // Secretaria (role legado "secretary", officeRoleId vazio) recebe restrição estrita.
    let sec_get = get(&router, "/api/state", Some(&sec.cookie)).await;
    assert_eq!(sec_get.status, StatusCode::OK);
    let sec_state = &sec_get.json()["state"];
    assert_eq!(sec_state["intimations"], json!([]));
    assert_eq!(sec_state["audit"], json!([]));
    assert_eq!(sec_state["officeExpenses"], json!([]));
    assert!(!sec_get.text().contains("feeAmount"));
    assert!(!sec_get.text().contains("proc-priv-1"));

    // Papel desconhecido falha fechado na leitura e na escrita.
    let alien_get = get(&router, "/api/state", Some(&alien.cookie)).await;
    assert_eq!(alien_get.status, StatusCode::OK);
    let alien_etag = alien_get.header("etag").expect("alien etag").to_string();
    let alien_state = &alien_get.json()["state"];
    assert_eq!(alien_state["processes"], json!([]));
    assert_eq!(alien_state["tasks"], json!([]));
    assert_eq!(alien_state["settings"], json!({}));
    assert_eq!(alien_state["configuration"], json!({}));
    assert!(!alien_get.text().contains("proc-pub-1"));
    let alien_write = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &alien,
        &[("if-match", &alien_etag)],
        Some(json!({ "state": { "schemaVersion": SCHEMA_VERSION, "tasks": [{ "id": "t-x" }] } })),
    )
    .await;
    assert_eq!(alien_write.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn new_install_admin_rejeita_segredos_e_campos_proibidos_sem_persistir() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(current_epoch_aligned_ms()));
    let router = build_real_router(config, clock, Arc::new(CollectorRuntime::default()));
    let admin = setup_admin(&router).await;

    let cases = [
        (
            "geminiApiKey",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "settings": { "geminiApiKey": "AIza-SEGREDINHO-SINTETICO" }
            }),
            "AIza-SEGREDINHO-SINTETICO",
        ),
        (
            "headers.Authorization",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "sources": [{
                    "id": "src-1",
                    "name": "Fonte Teste",
                    "headers": { "Authorization": "Bearer TOKEN-SINTETICO-999" }
                }]
            }),
            "TOKEN-SINTETICO-999",
        ),
        (
            "contactMergeHistory",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "contactMergeHistory": [{ "from": "c-1", "to": "c-2" }]
            }),
            "contactMergeHistory",
        ),
        (
            "workspaceId divergente",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "processes": [{
                    "id": "proc-ws-estranho",
                    "title": "Outro WS",
                    "scope": "office",
                    "workspaceId": "ws-outro"
                }]
            }),
            "ws-outro",
        ),
        (
            "privateOwnerUserId alheio",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "processes": [{
                    "id": "proc-priv-alheio",
                    "title": "Privado Alheio",
                    "scope": "private",
                    "privateOwnerUserId": "usr-terceiro"
                }]
            }),
            "usr-terceiro",
        ),
        (
            "captureSuppressed",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "processes": [{
                    "id": "proc-sup-1",
                    "title": "Suprimido",
                    "scope": "office",
                    "captureSuppressed": true
                }]
            }),
            "captureSuppressed",
        ),
    ];

    for (label, payload, forbidden_fragment) in cases {
        let resp = send_json_with_session(
            &router,
            "POST",
            "/api/state",
            &admin,
            &[],
            Some(json!({ "state": payload })),
        )
        .await;
        assert_eq!(
            resp.status,
            StatusCode::FORBIDDEN,
            "caso {label}: {}",
            resp.text()
        );
        assert_eq!(resp.json()["code"], "FORBIDDEN", "caso {label}");
        assert!(
            !resp.text().contains(forbidden_fragment),
            "caso {label} vazou fragmento: {}",
            resp.text()
        );

        let check = get(&router, "/api/state", Some(&admin.cookie)).await;
        assert_eq!(check.status, StatusCode::OK, "caso {label}");
        assert_eq!(
            check.json()["stateStatus"],
            "NEW_INSTALL",
            "caso {label} não deve persistir estado"
        );
    }

    // Payload limpo continua sendo aceito atomicamente na primeira gravação.
    let ok_save = send_json_with_session(
        &router,
        "POST",
        "/api/state",
        &admin,
        &[],
        Some(json!({
            "state": {
                "schemaVersion": SCHEMA_VERSION,
                "dataVersion": SCHEMA_VERSION,
                "settings": { "officeName": "Escritório Limpo" },
                "processes": [{ "id": "proc-ok-1", "title": "Válido", "scope": "office" }]
            }
        })),
    )
    .await;
    assert_eq!(ok_save.status, StatusCode::OK, "{}", ok_save.text());
}

struct SsoServersGuard {
    child: Child,
    port_a: u16,
    port_b: u16,
    evil_marker: PathBuf,
}

impl Drop for SsoServersGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_python_tjrs_sso_servers(
    ca_cert_pem: &std::path::Path,
    server_cert_pem: &std::path::Path,
    server_key_pem: &std::path::Path,
    expected_totp: &str,
    evil_marker: PathBuf,
) -> SsoServersGuard {
    let script = r#"
import os, ssl, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

ca_pem = os.environ["MTLS_CA_PEM"]
cert_pem = os.environ["MTLS_CERT_PEM"]
key_pem = os.environ["MTLS_KEY_PEM"]
expected_totp = os.environ["EXPECTED_TOTP"]
evil_marker = os.environ["EVIL_MARKER_FILE"]

PORTAL_COOKIE = "PORTAL_COOKIE_SRV_111"
PORTAL_AUTH = "PORTAL_AUTH_SRV_333"
SSO_COOKIE = "SSO_COOKIE_SRV_222"
OIDC_CODE = "SECRET_OIDC_SRV_9988"
OIDC_STATE = "SECRET_STATE_SRV_7766"
OIDC_SESS_STATE = "SECRET_SESS_STATE_SRV_5544"
KC_SESS = "SEC_KC_SESS_3322"
KC_EXEC = "SEC_KC_EXEC_1100"
KC_TAB = "SEC_KC_TAB_8899"

ports = {}

def mark_evil(reason):
    with open(evil_marker, "a", encoding="utf-8") as f:
        f.write(reason + "\n")

class PortalHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        cookie = self.headers.get("Cookie", "")
        if SSO_COOKIE in cookie:
            mark_evil("sso_cookie_leaked_to_portal")
            self.send_response(500)
            self.end_headers()
            return
        if self.path == "/eproc/redir_evil_loopback":
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{ports['c']}/steal")
            self.end_headers()
            return
        if self.path == "/eproc/redir_evil_host":
            self.send_response(302)
            self.send_header("Location", "https://evil.example/steal")
            self.end_headers()
            return
        if self.path.startswith("/eproc/externo_controlador.php?acao=processo_consulta_publica_chave/consultar"):
            self.send_response(302)
            self.send_header("Location", "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth")
            self.end_headers()
            return
        if self.path == "/eproc/externo_controlador.php?acao=SSO/login":
            redirect_uri = urllib.parse.quote(
                f"https://127.0.0.1:{ports['a']}/eproc/externo_controlador.php?acao=SSO/callback",
                safe="",
            )
            loc = (
                f"https://127.0.0.1:{ports['b']}/auth/realms/pje/protocol/openid-connect/auth"
                f"?kc_idp_hint=tjrs&client_id=eproc-tjrs-1g&redirect_uri={redirect_uri}"
                f"&response_type=code&scope=openid&state={OIDC_STATE}"
            )
            self.send_response(302)
            self.send_header("Set-Cookie", f"PHPSESSID={PORTAL_COOKIE}; Domain=.tjrs.jus.br; Path=/; HttpOnly")
            self.send_header("Location", loc)
            self.end_headers()
            return
        if "acao=SSO/callback" in self.path:
            if f"PHPSESSID={PORTAL_COOKIE}" not in cookie or f"code={OIDC_CODE}" not in self.path:
                self.send_response(403)
                self.end_headers()
                return
            self.send_response(302)
            self.send_header("Set-Cookie", f"EPROC_AUTH={PORTAL_AUTH}; Path=/; HttpOnly; Secure")
            self.send_header("Location", "/eproc/controlador.php?acao=painel_adv_listar")
            self.end_headers()
            return
        if self.path == "/eproc/controlador.php?acao=painel_adv_listar":
            if f"PHPSESSID={PORTAL_COOKIE}" not in cookie or f"EPROC_AUTH={PORTAL_AUTH}" not in cookie:
                self.send_response(403)
                self.end_headers()
                return
            body = (
                f"<html><head><title>Painel do Advogado {OIDC_CODE} {OIDC_STATE} {expected_totp} {SSO_COOKIE}</title></head>"
                "<body><a href='controlador.php?acao=sair'>Sair do sistema</a>"
                "<table id='tblProcessos'>"
                "<tr><td>5000001-79.2026.8.21.0016</td></tr>"
                "<tr><td>5000002-64.2026.8.21.0016</td></tr>"
                f"</table><p>{OIDC_SESS_STATE} {KC_SESS} {KC_EXEC} {KC_TAB} {PORTAL_COOKIE} {PORTAL_AUTH}</p></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

class IdpHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def _check_isolation_and_mtls(self):
        cert = self.connection.getpeercert()
        if not cert:
            self.send_response(403)
            self.end_headers()
            return False
        cookie = self.headers.get("Cookie", "")
        if PORTAL_COOKIE in cookie or "Authorization" in self.headers:
            mark_evil("portal_cookie_or_auth_leaked_to_idp")
            self.send_response(500)
            self.end_headers()
            return False
        return True
    def do_GET(self):
        if not self._check_isolation_and_mtls():
            return
        if self.path.startswith("/auth/realms/pje/protocol/openid-connect/auth"):
            body = (
                "<html><body>"
                "<button id='kc-pje-office'>PJeOffice</button>"
                f"<a id='kc-pje-certificado' href='/auth/realms/pje/login-actions/authenticate?session_code={KC_SESS}&amp;execution={KC_EXEC}&amp;tab_id={KC_TAB}&amp;x509=1'>Entrar com Certificado Digital</a>"
                "</body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Set-Cookie", f"AUTH_SESSION_ID={SSO_COOKIE}; Path=/; HttpOnly; Secure")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if "x509=1" in self.path:
            if f"AUTH_SESSION_ID={SSO_COOKIE}" not in self.headers.get("Cookie", ""):
                self.send_response(403)
                self.end_headers()
                return
            body = (
                "<html><body>"
                f"<form id='kc-otp-login-form' method='post' action='/auth/realms/pje/login-actions/authenticate?session_code={KC_SESS}&amp;execution={KC_EXEC}&amp;tab_id={KC_TAB}'>"
                f"<input type='hidden' name='session_code' value='{KC_SESS}'/>"
                f"<input type='hidden' name='execution' value='{KC_EXEC}'/>"
                f"<input type='hidden' name='tab_id' value='{KC_TAB}'/>"
                "<input type='hidden' name='client_id' value='eproc-tjrs-1g'/>"
                "<input id='otp' name='otp' type='text'/>"
                "</form></body></html>"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()
    def do_POST(self):
        if not self._check_isolation_and_mtls():
            return
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        params = urllib.parse.parse_qs(raw)
        if (
            self.path.startswith("/auth/realms/pje/login-actions/authenticate")
            and f"AUTH_SESSION_ID={SSO_COOKIE}" in self.headers.get("Cookie", "")
            and (params.get("otp") or [""])[0] == expected_totp
            and (params.get("session_code") or [""])[0] == KC_SESS
            and (params.get("execution") or [""])[0] == KC_EXEC
            and (params.get("tab_id") or [""])[0] == KC_TAB
        ):
            loc = (
                f"https://127.0.0.1:{ports['a']}/eproc/externo_controlador.php"
                f"?acao=SSO/callback&code={OIDC_CODE}&state={OIDC_STATE}&session_state={OIDC_SESS_STATE}"
            )
            self.send_response(302)
            self.send_header("Location", loc)
            self.end_headers()
            return
        self.send_response(403)
        self.end_headers()

class EvilHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass
    def do_GET(self):
        mark_evil("evil_server_hit:" + self.path)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ROUBADO")

portal_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
portal_ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)

mtls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
mtls_ctx.load_cert_chain(certfile=cert_pem, keyfile=key_pem)
mtls_ctx.load_verify_locations(cafile=ca_pem)
mtls_ctx.verify_mode = ssl.CERT_REQUIRED

srv_a = HTTPServer(("127.0.0.1", 0), PortalHandler)
srv_a.socket = portal_ctx.wrap_socket(srv_a.socket, server_side=True)
srv_b = HTTPServer(("127.0.0.1", 0), IdpHandler)
srv_b.socket = mtls_ctx.wrap_socket(srv_b.socket, server_side=True)
srv_c = HTTPServer(("127.0.0.1", 0), EvilHandler)
srv_c.socket = mtls_ctx.wrap_socket(srv_c.socket, server_side=True)

ports["a"] = srv_a.server_address[1]
ports["b"] = srv_b.server_address[1]
ports["c"] = srv_c.server_address[1]

for srv in (srv_a, srv_b, srv_c):
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

print(f"PORTS={ports['a']},{ports['b']},{ports['c']}", flush=True)
threading.Event().wait()
"#;
    let mut child = Command::new("python3")
        .arg("-c")
        .arg(script)
        .env("MTLS_CA_PEM", ca_cert_pem)
        .env("MTLS_CERT_PEM", server_cert_pem)
        .env("MTLS_KEY_PEM", server_key_pem)
        .env("EXPECTED_TOTP", expected_totp)
        .env("EVIL_MARKER_FILE", &evil_marker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("iniciar servidores SSO TJRS python3");
    let stdout = child.stdout.take().expect("stdout servidores SSO");
    let mut line = String::new();
    BufReader::new(stdout)
        .read_line(&mut line)
        .expect("ler portas SSO");
    let raw_ports = line
        .trim()
        .strip_prefix("PORTS=")
        .unwrap_or_else(|| panic!("saída inesperada SSO: {line:?}"));
    let parsed: Vec<u16> = raw_ports
        .split(',')
        .map(|s| s.parse::<u16>().expect("porta válida"))
        .collect();
    assert_eq!(parsed.len(), 3);
    SsoServersGuard {
        child,
        port_a: parsed[0],
        port_b: parsed[1],
        evil_marker,
    }
}

#[tokio::test]
async fn diagnose_tjrs_sso_pdpj_mtls_escopado_e_bloqueio_fora_da_allowlist() {
    let pki = generate_synthetic_pki();
    let clock = Arc::new(ManualClock::new(current_epoch_aligned_ms()));
    let expected_totp =
        generate_totp(SYNTHETIC_TOTP_SECRET, totp_counter_at(clock.now_unix_ms())).expect("totp");

    let temp = tempfile::tempdir().expect("tempdir");
    let evil_marker = temp.path().join("evil_hits.txt");
    let servers = spawn_python_tjrs_sso_servers(
        &pki.ca_cert_pem,
        &pki.server_cert_pem,
        &pki.server_key_pem,
        &expected_totp,
        evil_marker.clone(),
    );
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let idp_origin = format!("https://127.0.0.1:{}", servers.port_b);

    let mk_router = |start_url: String| {
        let runtime = Arc::new(
            CollectorRuntime::default()
                .with_allow_loopback_http_test(true)
                .with_custom_root_certs_for_tests(vec![pki.ca_cert_der.clone()])
                .with_eproc_diag_start_url_override(start_url)
                .with_eproc_diag_sso_origins_override([idp_origin.clone()]),
        );
        build_real_router(config.clone(), clock.clone(), runtime)
    };

    let router = mk_router(format!(
        "https://127.0.0.1:{}/eproc/externo_controlador.php?acao=SSO/login",
        servers.port_a
    ));
    let admin = setup_admin(&router).await;

    let created = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "TJRS SSO PDPJ",
            "portal": "tjrs",
            "oab": "654321",
            "oabUf": "RS",
            "pfxBase64": base64_encode(&pki.client_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
            "totpUri": SYNTHETIC_TOTP_URI,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    let cred_id = created.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    // 1. Fluxo completo A -> 302 B (mTLS + cert link + TOTP) -> 302 callback A -> painel
    let ok_resp = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(ok_resp.status, StatusCode::OK, "{}", ok_resp.text());
    let ok_json = ok_resp.json();
    assert_eq!(ok_json["ok"], true, "{}", ok_resp.text());
    assert_eq!(ok_json["readOnly"], true);
    assert_eq!(ok_json["status"], "ok");
    assert_eq!(ok_json["itemsFound"], 2);
    assert_no_secrets(
        &ok_resp.text(),
        "tjrs sso pdpj servidor",
        &pki.client_pfx,
        &[
            &expected_totp,
            "PORTAL_COOKIE_SRV_111",
            "PORTAL_AUTH_SRV_333",
            "SSO_COOKIE_SRV_222",
            "SECRET_OIDC_SRV_9988",
            "SECRET_STATE_SRV_7766",
            "SECRET_SESS_STATE_SRV_5544",
            "SEC_KC_SESS_3322",
            "SEC_KC_EXEC_1100",
            "SEC_KC_TAB_8899",
        ],
    );

    // 2. Redirect para origem loopback C não autorizada -> bloqueado sem tocar C.
    let evil_loop_router = mk_router(format!(
        "https://127.0.0.1:{}/eproc/redir_evil_loopback",
        servers.port_a
    ));
    let admin_evil_loop = setup_session_after_login(&evil_loop_router).await;
    let evil_loop_resp = send_json_with_session(
        &evil_loop_router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin_evil_loop,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(evil_loop_resp.status, StatusCode::OK);
    assert_eq!(evil_loop_resp.json()["ok"], false);
    assert_eq!(evil_loop_resp.json()["status"], "unavailable");

    // 3. Redirect para host terceiro https://evil.example/steal -> bloqueado.
    let evil_host_router = mk_router(format!(
        "https://127.0.0.1:{}/eproc/redir_evil_host",
        servers.port_a
    ));
    let admin_evil_host = setup_session_after_login(&evil_host_router).await;
    let evil_host_resp = send_json_with_session(
        &evil_host_router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin_evil_host,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(evil_host_resp.status, StatusCode::OK);
    assert_eq!(evil_host_resp.json()["ok"], false);
    assert_eq!(evil_host_resp.json()["status"], "unavailable");

    // 4. Consulta pública por chave não aceita redirect para sso.cloud.pje.jus.br
    // mesmo com origem SSO configurada para o diagnóstico autenticado.
    let pub_runtime = Arc::new(
        CollectorRuntime::default()
            .with_allow_loopback_http_test(true)
            .with_custom_root_certs_for_tests(vec![pki.ca_cert_der.clone()])
            .with_eproc_target_override(atrium_judicial::eproc::EprocSearchTarget {
                id: "tjrs-eproc-1g".to_string(),
                court: "TJRS".to_string(),
                level: 1,
                base_url: format!("https://127.0.0.1:{}/eproc/", servers.port_a),
                public_search_path:
                    "externo_controlador.php?acao=processo_consulta_publica_chave/consultar"
                        .to_string(),
                allow_insecure_loopback_http: true,
            })
            .with_eproc_diag_sso_origins_override([idp_origin]),
    );
    let pub_router = build_real_router(config.clone(), clock.clone(), pub_runtime);
    let admin_pub = setup_session_after_login(&pub_router).await;
    let pub_resp = send_json_with_session(
        &pub_router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin_pub,
        &[],
        Some(json!({
            "portal": "eproc",
            "portalId": "tjrs-eproc-1g",
            "cnj": SYNTHETIC_CNJ,
            "accessKey": "CHAVE-PUBLICA-SSO-NEGADA",
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(pub_resp.status, StatusCode::OK);
    assert_eq!(pub_resp.json()["ok"], false);
    assert_eq!(pub_resp.json()["status"], "unavailable");
    assert_no_secrets(
        &pub_resp.text(),
        "consulta pública bloqueia SSO",
        &pki.client_pfx,
        &["CHAVE-PUBLICA-SSO-NEGADA"],
    );

    assert!(
        !servers.evil_marker.exists(),
        "servidor não autorizado ou vazamento cross-origin detectado: {:?}",
        fs::read_to_string(&servers.evil_marker)
    );
    let audit = fs::read_to_string(vault_audit_path(&data_dir, "ws-default").expect("audit"))
        .expect("ler auditoria");
    assert_no_secrets(
        &audit,
        "auditoria sso",
        &pki.client_pfx,
        &[
            &expected_totp,
            "PORTAL_COOKIE_SRV_111",
            "SSO_COOKIE_SRV_222",
            "SECRET_OIDC_SRV_9988",
        ],
    );
}
