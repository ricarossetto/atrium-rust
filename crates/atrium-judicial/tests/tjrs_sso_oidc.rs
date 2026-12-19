//! Testes sintéticos em loopback para o fluxo SSO PDPJ/OIDC do TJRS e demais
//! portais eproc com mTLS escopado, isolamento de cookies por origem exata,
//! submissão TOTP somente leitura e redação de segredos OIDC.
//!
//! Zero rede externa e zero credenciais reais: todos os certificados, chaves,
//! cookies, tokens OIDC e servidores TLS são gerados em memória em `127.0.0.1`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atrium_judicial::a1::load_a1_identity;
use atrium_judicial::cnj::compute_check_digits;
use atrium_judicial::eproc::{
    diagnose_eproc_portal_read_only, diagnose_eproc_tjrs_read_only, get_eproc_portal, CaptchaType,
    EprocDiagnosticStatus, EprocPortalDiagnosticOptions, EprocTjrsDiagnosticOptions, EPROC_PORTALS,
};
use atrium_judicial::http::{
    ConcreteHttpClient, ConcreteHttpConfig, CookieJar, HttpClient, HttpRequest, HttpResponse,
    TransportError, TransportErrorCode,
};
use der::asn1::OctetString;
use der::{Decode, Encode};
use p12_keystore::{
    Certificate as P12Certificate, EncryptionAlgorithm, KeyStore, KeyStoreEntry, MacAlgorithm,
    PrivateKey as P12PrivateKey, PrivateKeyChain,
};
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------
// Helpers de PKI sintética e servidores TLS/mTLS em loopback
// ---------------------------------------------------------------------

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_765_000_000)
}

fn generate_p256_key() -> P256SigningKey {
    let mut scalar = [0u8; 32];
    loop {
        getrandom::fill(&mut scalar).expect("entropia");
        if let Ok(key) = P256SigningKey::from_bytes((&scalar).into()) {
            return key;
        }
    }
}

fn key_to_spki(key: &P256SigningKey) -> SubjectPublicKeyInfoOwned {
    let pub_der = key.verifying_key().to_public_key_der().expect("SPKI DER");
    SubjectPublicKeyInfoOwned::from_der(pub_der.as_bytes()).expect("SPKI")
}

struct SyntheticPki {
    ca_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_key_pkcs8_der: Zeroizing<Vec<u8>>,
    client_cert_der: Vec<u8>,
    client_pfx: Vec<u8>,
    password: String,
}

fn generate_pki() -> SyntheticPki {
    let password = "Senha-Sintetica-SSO-A1!".to_string();
    let now = SystemTime::now();
    let ca_key = generate_p256_key();
    let ca_name = Name::from_str("CN=AC Raiz SSO Teste,O=ATRIUM Testes,C=BR").unwrap();
    let ca_validity = Validity::new(
        (now - Duration::from_secs(3600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 30)).try_into().unwrap(),
    );
    let ca_cert = CertificateBuilder::new(
        profile::cabf::Root::new(false, ca_name.clone()).unwrap(),
        SerialNumber::from(0x1122u32),
        ca_validity,
        key_to_spki(&ca_key),
    )
    .unwrap()
    .build::<_, DerSignature>(&ca_key)
    .unwrap();
    let ca_der = ca_cert.to_der().unwrap();

    let server_key = generate_p256_key();
    let server_key_pkcs8_der =
        Zeroizing::new(server_key.to_pkcs8_der().unwrap().as_bytes().to_vec());
    let server_profile = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            Name::from_str("CN=localhost,O=ATRIUM Testes,C=BR").unwrap(),
            vec![GeneralName::IpAddress(
                OctetString::new(vec![127, 0, 0, 1]).unwrap(),
            )],
        )
        .unwrap(),
        issuer: ca_name.clone(),
        client_auth: false,
    };
    let mut server_builder = CertificateBuilder::new(
        server_profile,
        SerialNumber::from(0x2233u32),
        Validity::new(
            (now - Duration::from_secs(600)).try_into().unwrap(),
            (now + Duration::from_secs(86_400)).try_into().unwrap(),
        ),
        key_to_spki(&server_key),
    )
    .unwrap();
    server_builder
        .add_extension(&SubjectAltName(vec![GeneralName::IpAddress(
            OctetString::new(vec![127, 0, 0, 1]).unwrap(),
        )]))
        .unwrap();
    let server_cert_der = server_builder
        .build::<_, DerSignature>(&ca_key)
        .unwrap()
        .to_der()
        .unwrap();

    let client_key = generate_p256_key();
    let client_key_der = Zeroizing::new(client_key.to_pkcs8_der().unwrap().as_bytes().to_vec());
    let client_profile = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            Name::from_str("CN=ADVOGADA SSO SINTETICA:11122233344,C=BR").unwrap(),
            vec![GeneralName::DnsName(
                der::asn1::Ia5String::new(b"cliente-sso.test").unwrap(),
            )],
        )
        .unwrap(),
        issuer: ca_name,
        client_auth: true,
    };
    let mut client_builder = CertificateBuilder::new(
        client_profile,
        SerialNumber::from(0x3344u32),
        Validity::new(
            (now - Duration::from_secs(600)).try_into().unwrap(),
            (now + Duration::from_secs(86_400)).try_into().unwrap(),
        ),
        key_to_spki(&client_key),
    )
    .unwrap();
    client_builder
        .add_extension(&SubjectAltName(vec![GeneralName::DnsName(
            der::asn1::Ia5String::new(b"cliente-sso.test").unwrap(),
        )]))
        .unwrap();
    let client_cert_der = client_builder
        .build::<_, DerSignature>(&ca_key)
        .unwrap()
        .to_der()
        .unwrap();

    let mut ks = KeyStore::new();
    let chain = PrivateKeyChain::new(
        "sso-key",
        P12PrivateKey::from_der(&client_key_der).unwrap(),
        vec![
            P12Certificate::from_der(&client_cert_der).unwrap(),
            P12Certificate::from_der(&ca_der).unwrap(),
        ],
    );
    ks.add_entry("sso-key", KeyStoreEntry::PrivateKeyChain(chain));
    let client_pfx = ks
        .writer(&password)
        .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
        .encryption_iterations(1_000)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .mac_iterations(1_000)
        .write()
        .unwrap();

    SyntheticPki {
        ca_der,
        server_cert_der,
        server_key_pkcs8_der,
        client_cert_der,
        client_pfx,
        password,
    }
}

#[derive(Clone, Debug)]
struct RecordedReq {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
    peer_cert_der: Option<Vec<u8>>,
}

#[derive(Clone)]
struct LocalResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl LocalResp {
    fn html(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )],
            body: body.into(),
        }
    }

    fn redirect(location: impl Into<String>) -> Self {
        Self {
            status: 302,
            headers: vec![("Location".to_string(), location.into())],
            body: String::new(),
        }
    }

    fn header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }
}

struct LocalTlsServer {
    port: u16,
    origin: String,
    recorded: Arc<Mutex<Vec<RecordedReq>>>,
    connections: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalTlsServer {
    fn start<F>(pki: &SyntheticPki, require_client_cert: bool, handler: F) -> Self
    where
        F: Fn(&RecordedReq) -> LocalResp + Send + Sync + 'static,
    {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let config = if require_client_cert {
            let mut root_store = RootCertStore::empty();
            root_store
                .add(CertificateDer::from(pki.ca_der.clone()))
                .unwrap();
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
                    .build()
                    .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let config = Arc::new(
            config
                .with_single_cert(
                    vec![
                        CertificateDer::from(pki.server_cert_der.clone()),
                        CertificateDer::from(pki.ca_der.clone()),
                    ],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                        pki.server_key_pkcs8_der.to_vec(),
                    )),
                )
                .unwrap(),
        );
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("https://127.0.0.1:{port}");
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let rec_bg = recorded.clone();
        let connections = Arc::new(AtomicUsize::new(0));
        let conn_bg = connections.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                let Ok((tcp, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                conn_bg.fetch_add(1, Ordering::SeqCst);
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = ServerConnection::new(config.clone()) else {
                    continue;
                };
                let mut stream = StreamOwned::new(conn, tcp);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let header_end = loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break None,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos + 4);
                            }
                        }
                        Err(_) => break None,
                    }
                };
                let Some(head_len) = header_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..head_len]).to_string();
                let mut lines = head.split("\r\n");
                let first = lines.next().unwrap_or("");
                let mut start_parts = first.split_whitespace();
                let method = start_parts.next().unwrap_or("").to_string();
                let target = start_parts.next().unwrap_or("").to_string();
                let mut headers = HashMap::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().to_string();
                        if key == "content-length" {
                            content_len = val.parse::<usize>().unwrap_or(0);
                        }
                        headers.insert(key, val);
                    }
                }
                let mut body_bytes = buf[head_len..].to_vec();
                while body_bytes.len() < content_len {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => body_bytes.extend_from_slice(&chunk[..n]),
                        Err(_) => break,
                    }
                }
                body_bytes.truncate(content_len);
                let peer_cert_der = stream
                    .conn
                    .peer_certificates()
                    .and_then(|certs| certs.first())
                    .map(|c| c.as_ref().to_vec());
                let req = RecordedReq {
                    method,
                    target,
                    headers,
                    body: String::from_utf8_lossy(&body_bytes).to_string(),
                    peer_cert_der,
                };
                rec_bg.lock().unwrap().push(req.clone());
                let resp = handler(&req);
                let mut raw = format!(
                    "HTTP/1.1 {} Status\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.body.len()
                );
                for (k, v) in &resp.headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str("\r\n");
                raw.push_str(&resp.body);
                let _ = stream.write_all(raw.as_bytes());
                let _ = stream.flush();
            }
        });

        Self {
            port,
            origin,
            recorded,
            connections,
            stop,
            handle: Some(handle),
        }
    }

    fn recorded(&self) -> Vec<RecordedReq> {
        self.recorded.lock().unwrap().clone()
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for LocalTlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = TcpStream::connect(("127.0.0.1", self.port));
            let _ = handle.join();
        }
    }
}

struct MockMtlsClient {
    responses: Mutex<std::collections::VecDeque<HttpResponse>>,
    requests: Mutex<Vec<HttpRequest>>,
    has_identity: bool,
}

impl MockMtlsClient {
    fn new(responses: Vec<HttpResponse>, has_identity: bool) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
            has_identity,
        }
    }

    fn recorded(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpClient for MockMtlsClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests.lock().unwrap().push(request.clone());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| TransportError::new(TransportErrorCode::NetworkError, "sem resposta"))
    }

    fn has_client_identity(&self) -> bool {
        self.has_identity
    }

    fn transport_id(&self) -> &str {
        if self.has_identity {
            "mock-mtls"
        } else {
            "mock-plain"
        }
    }
}

fn make_cnj(seq: u32, court: &str, unit: &str) -> String {
    let n = format!("{seq:07}");
    let dv = compute_check_digits(&format!("{n}2026{court}{unit}"));
    format!("{n}-{dv}.2026.{}.{}.{unit}", &court[..1], &court[1..])
}

fn build_mtls_client(pki: &SyntheticPki, allowed_origins: &[&str]) -> ConcreteHttpClient {
    let identity =
        Arc::new(load_a1_identity(&pki.client_pfx, &pki.password, now_unix_secs()).unwrap());
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_mtls_allowed_origins(allowed_origins.iter().copied())
        .with_a1_identity(identity)
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    cfg.max_retries = 0;
    cfg.total_timeout = Duration::from_secs(5);
    ConcreteHttpClient::try_new(cfg).unwrap()
}

// ---------------------------------------------------------------------
// 1. Política explícita de allowlist SSO/IdP e mTLS (sem curingas)
// ---------------------------------------------------------------------

#[test]
fn tjrs_sso_policy_allowlists_exatas_sem_wildcards() {
    assert_eq!(EPROC_PORTALS.len(), 21);

    let tjrs1 = get_eproc_portal("tjrs-eproc-1g").unwrap();
    let tjrs2 = get_eproc_portal("tjrs-eproc-2g").unwrap();
    assert_eq!(tjrs1.allowlist().len(), 1);
    assert!(tjrs1.allowlist().contains("eproc1g.tjrs.jus.br"));
    assert!(!tjrs1.allowlist().contains("sso.cloud.pje.jus.br"));

    for portal in [tjrs1, tjrs2] {
        for expected in [
            "sso.cloud.pje.jus.br",
            "certificado.sso.cloud.pje.jus.br",
            "keycloak-httpd-mtls.tjrs.jus.br",
            "keycloak-eks.tjrs.jus.br",
        ] {
            assert!(
                portal.is_sso_host_allowed(expected),
                "{} -> {expected}",
                portal.id
            );
            assert!(
                portal.is_mtls_host_allowed(expected),
                "{} -> {expected}",
                portal.id
            );
            assert!(portal.diagnostic_allowlist().contains(expected));
        }
        assert!(portal.is_mtls_host_allowed(
            atrium_judicial::http::parse_url(portal.base_url)
                .unwrap()
                .host
                .as_str()
        ));
        // Sem curingas nem correspondência por subdomínio
        for forbidden in [
            "*.jus.br",
            "tjrs.jus.br",
            "evil.sso.cloud.pje.jus.br",
            "sub.eproc1g.tjrs.jus.br",
            "evil.keycloak-httpd-mtls.tjrs.jus.br",
            "eproc-sso-certificado.trf4.jus.br",
            "evil.example",
            "10.0.0.1",
            "127.0.0.1",
        ] {
            assert!(
                !portal.is_sso_host_allowed(forbidden),
                "sso deveria negar {forbidden}"
            );
            assert!(
                !portal.is_mtls_host_allowed(forbidden),
                "mtls deveria negar {forbidden}"
            );
        }
    }
    assert!(!tjrs1.is_mtls_host_allowed("eproc2g.tjrs.jus.br"));
    assert!(!tjrs2.is_mtls_host_allowed("eproc1g.tjrs.jus.br"));

    for trf4_id in [
        "trf4-eproc-2g",
        "jfrs-eproc-1g",
        "jfsc-eproc-1g",
        "jfpr-eproc-1g",
    ] {
        let portal = get_eproc_portal(trf4_id).unwrap();
        for expected in [
            "sso.cloud.pje.jus.br",
            "certificado.sso.cloud.pje.jus.br",
            "eproc-sso.trf4.jus.br",
            "eproc-sso-certificado.trf4.jus.br",
        ] {
            assert!(portal.is_sso_host_allowed(expected));
            assert!(portal.is_mtls_host_allowed(expected));
        }
        assert!(!portal.is_sso_host_allowed("keycloak-httpd-mtls.tjrs.jus.br"));
    }

    for pdpj_id in ["tjsp-eproc-1g", "tjsp-eproc-2g", "tjrj-eproc-1g"] {
        let portal = get_eproc_portal(pdpj_id).unwrap();
        assert!(portal.is_sso_host_allowed("sso.cloud.pje.jus.br"));
        assert!(portal.is_sso_host_allowed("certificado.sso.cloud.pje.jus.br"));
        assert!(!portal.is_sso_host_allowed("keycloak-httpd-mtls.tjrs.jus.br"));
    }

    // Portais sem SSO mantêm lista externa vazia
    for direct_id in [
        "tjsc-eproc-1g",
        "trf2-eproc-2g",
        "tjmg-eproc-1g",
        "tjmrs-eproc-1g",
    ] {
        let portal = get_eproc_portal(direct_id).unwrap();
        assert!(portal.sso_allowlist().is_empty(), "{direct_id}");
        assert_eq!(portal.mtls_allowlist().len(), 1, "{direct_id}");
    }
}

// ---------------------------------------------------------------------
// 2. Fluxo completo TJRS SSO OIDC + mTLS + TOTP em loopback (2 servidores TLS)
// ---------------------------------------------------------------------

#[test]
fn tjrs_sso_oidc_mtls_totp_loopback_fluxo_completo_e_isolamento_de_cookies() {
    let pki = generate_pki();
    let expected_client_cert = pki.client_cert_der.clone();
    let totp = "482913";
    let portal_cookie = "PORTAL-COOKIE-SECRET-111";
    let portal_auth_cookie = "PORTAL-AUTH-COOKIE-333";
    let sso_cookie = "SSO-COOKIE-SECRET-222";
    let oidc_code = "SECRET_OIDC_CODE_9988";
    let oidc_state = "SECRET_STATE_7766";
    let oidc_session_state = "SECRET_SESS_STATE_5544";
    let kc_session_code = "SEC_SESSION_CODE_3322";
    let kc_execution = "SEC_EXECUTION_1100";
    let kc_tab_id = "SEC_TAB_ID_8899";
    let cnj1 = make_cnj(100, "821", "0001");
    let cnj2 = make_cnj(101, "821", "0001");

    let portal_origin_slot: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let portal_origin_for_idp = portal_origin_slot.clone();
    let client_cert_for_idp = expected_client_cert.clone();

    let idp_server = LocalTlsServer::start(&pki, true, move |req| {
        assert_eq!(
            req.peer_cert_der.as_deref(),
            Some(client_cert_for_idp.as_slice()),
            "IdP exige certificado cliente A1 real no handshake mTLS"
        );
        assert!(
            !req.headers
                .get("cookie")
                .unwrap_or(&String::new())
                .contains(portal_cookie),
            "Cookie do portal jamais pode vazar para o IdP"
        );
        assert!(
            !req.headers.contains_key("authorization"),
            "Authorization jamais pode vazar para o IdP"
        );
        if req
            .target
            .starts_with("/auth/realms/pje/protocol/openid-connect/auth")
        {
            assert!(req.target.contains("kc_idp_hint=tjrs"));
            assert!(req.target.contains("client_id=eproc-tjrs-1g"));
            let html = format!(
                r#"<html><head><title>Login PDPJ</title></head><body>
                <button id="kc-pje-office" onclick="autenticarPJeOffice()">PJeOffice</button>
                <a id="kc-pje-certificado" href="/auth/realms/pje/login-actions/authenticate?session_code={kc_session_code}&amp;execution={kc_execution}&amp;tab_id={kc_tab_id}&amp;x509=1">Entrar com Certificado Digital</a>
                </body></html>"#
            );
            return LocalResp::html(200, html).header(
                "Set-Cookie",
                format!("AUTH_SESSION_ID={sso_cookie}; Path=/; HttpOnly; Secure"),
            );
        }
        if req.method == "GET" && req.target.contains("x509=1") {
            assert!(req
                .headers
                .get("cookie")
                .unwrap_or(&String::new())
                .contains(&format!("AUTH_SESSION_ID={sso_cookie}")));
            let html = format!(
                r#"<html><head><title>Verificação OTP</title></head><body>
                <form id="kc-otp-login-form" method="post" action="/auth/realms/pje/login-actions/authenticate?session_code={kc_session_code}&amp;execution={kc_execution}&amp;tab_id={kc_tab_id}">
                    <input type="hidden" name="session_code" value="{kc_session_code}"/>
                    <input type="hidden" name="execution" value="{kc_execution}"/>
                    <input type="hidden" name="tab_id" value="{kc_tab_id}"/>
                    <input type="hidden" name="client_id" value="eproc-tjrs-1g"/>
                    <input id="otp" name="otp" type="text" autocomplete="off"/>
                    <input id="kc-login" type="submit" value="Entrar"/>
                </form></body></html>"#
            );
            return LocalResp::html(200, html);
        }
        if req.method == "POST"
            && req
                .target
                .starts_with("/auth/realms/pje/login-actions/authenticate")
        {
            assert!(req
                .headers
                .get("cookie")
                .unwrap_or(&String::new())
                .contains(&format!("AUTH_SESSION_ID={sso_cookie}")));
            assert!(req.body.contains(&format!("otp={totp}")));
            assert!(req
                .body
                .contains(&format!("session_code={kc_session_code}")));
            assert!(req.body.contains(&format!("execution={kc_execution}")));
            assert!(req.body.contains(&format!("tab_id={kc_tab_id}")));
            assert!(req.body.contains("client_id=eproc-tjrs-1g"));
            let portal_origin = portal_origin_for_idp.lock().unwrap().clone();
            return LocalResp::redirect(format!(
                "{portal_origin}/eproc/externo_controlador.php?acao=SSO/callback&code={oidc_code}&state={oidc_state}&session_state={oidc_session_state}"
            ));
        }
        LocalResp::html(404, "rota inesperada no IdP")
    });

    let idp_origin = idp_server.origin.clone();
    let portal_origin_copy = portal_origin_slot.clone();
    let portal_server = LocalTlsServer::start(&pki, false, move |req| {
        assert!(
            !req.headers
                .get("cookie")
                .unwrap_or(&String::new())
                .contains(sso_cookie),
            "Cookie do SSO jamais pode vazar para o portal"
        );
        if req.target == "/eproc/externo_controlador.php?acao=SSO/login" {
            let portal_origin = portal_origin_copy.lock().unwrap().clone();
            let redirect_uri = atrium_judicial::http::percent_encode_component(&format!(
                "{portal_origin}/eproc/externo_controlador.php?acao=SSO/callback"
            ));
            return LocalResp::redirect(format!(
                "{idp_origin}/auth/realms/pje/protocol/openid-connect/auth?kc_idp_hint=tjrs&client_id=eproc-tjrs-1g&redirect_uri={redirect_uri}&response_type=code&scope=openid&state={oidc_state}"
            ))
            .header(
                "Set-Cookie",
                format!("PHPSESSID={portal_cookie}; Domain=.tjrs.jus.br; Path=/; HttpOnly"),
            );
        }
        if req.target.contains("acao=SSO/callback") {
            assert!(req.target.contains(&format!("code={oidc_code}")));
            assert!(req.target.contains(&format!("state={oidc_state}")));
            assert!(req
                .headers
                .get("cookie")
                .unwrap_or(&String::new())
                .contains(&format!("PHPSESSID={portal_cookie}")));
            return LocalResp::redirect("/eproc/controlador.php?acao=painel_adv_listar").header(
                "Set-Cookie",
                format!("EPROC_AUTH={portal_auth_cookie}; Path=/; HttpOnly; Secure"),
            );
        }
        if req.target == "/eproc/controlador.php?acao=painel_adv_listar" {
            let cookie = req.headers.get("cookie").unwrap_or(&String::new()).clone();
            assert!(cookie.contains(&format!("PHPSESSID={portal_cookie}")));
            assert!(cookie.contains(&format!("EPROC_AUTH={portal_auth_cookie}")));
            let html = format!(
                r#"<html><head><title>Painel do Advogado {oidc_code} {oidc_state} {totp} {sso_cookie}</title></head><body>
                <a href="controlador.php?acao=sair">Sair do sistema</a>
                <h2>Meus processos</h2>
                <table id="tblProcessos">
                    <tr><td>{cnj1}</td><td>Em tramitação</td></tr>
                    <tr><td>{cnj2}</td><td>Aguardando despacho</td></tr>
                </table>
                <p>Eco {oidc_session_state} {kc_session_code} {kc_execution} {kc_tab_id} {portal_cookie} {portal_auth_cookie}</p>
                </body></html>"#
            );
            return LocalResp::html(200, html);
        }
        LocalResp::html(404, "rota inesperada no portal")
    });
    *portal_origin_slot.lock().unwrap() = portal_server.origin.clone();

    let client = build_mtls_client(&pki, &[&portal_server.origin, &idp_server.origin]);
    let options = EprocTjrsDiagnosticOptions {
        portal_id: "tjrs-eproc-1g".to_string(),
        start_url: Some(format!(
            "{}/eproc/externo_controlador.php?acao=SSO/login",
            portal_server.origin
        )),
        totp_code: Some(Zeroizing::new(totp.to_string())),
        totp_field_name: None,
        max_steps: 3,
        allow_loopback_http_test: true,
        client_cert_metadata: None,
    };

    let mut jar = CookieJar::new();
    let outcome = diagnose_eproc_tjrs_read_only(&client, &mut jar, &options).unwrap();
    assert_eq!(
        outcome.status,
        EprocDiagnosticStatus::SessionValid,
        "outcome={outcome:?}"
    );
    assert!(outcome.totp_submitted);
    assert!(outcome.read_only_enforced);
    assert_eq!(outcome.steps_executed, 3);
    assert_eq!(outcome.transport, "concrete-http-rustls-mtls");
    let summary = outcome.panel_summary.as_ref().unwrap();
    assert_eq!(summary.recognized_processes, 2);
    assert!(summary.has_logout_marker);

    // Nenhum segredo OIDC, Keycloak, TOTP ou cookie pode vazar em Debug ou JSON.
    let dumped = format!("{outcome:?} {}", serde_json::to_string(&outcome).unwrap());
    for secret in [
        oidc_code,
        oidc_state,
        oidc_session_state,
        kc_session_code,
        kc_execution,
        kc_tab_id,
        totp,
        portal_cookie,
        portal_auth_cookie,
        sso_cookie,
    ] {
        assert!(!dumped.contains(secret), "relatório vazou segredo");
    }
    assert_eq!(idp_server.recorded().len(), 3);
    assert_eq!(portal_server.recorded().len(), 3);
}

// ---------------------------------------------------------------------
// 3. Fluxo SSO mTLS direto sem TOTP + variante de 3 origens isoladas
// ---------------------------------------------------------------------

#[test]
fn tjrs_sso_oidc_mtls_direto_sem_totp_e_tres_origens_isoladas() {
    let pki = generate_pki();
    let expected_client_cert = pki.client_cert_der.clone();
    let cookie_a = "COOKIE-PORTAL-A-9001";
    let cookie_b = "COOKIE-SSO-B-9002";
    let cookie_c = "COOKIE-CERT-C-9003";
    let oidc_code = "DIRECT_OIDC_CODE_7711";
    let oidc_state = "DIRECT_OIDC_STATE_7722";
    let cnj1 = make_cnj(200, "821", "0002");

    // Fluxo simples 2 servidores (A -> 302 B mTLS -> 302 callback A -> painel)
    let a_origin_slot = Arc::new(Mutex::new(String::new()));
    let a_origin_for_b = a_origin_slot.clone();
    let cert_for_b = expected_client_cert.clone();
    let idp_direct = LocalTlsServer::start(&pki, true, move |req| {
        assert_eq!(req.peer_cert_der.as_deref(), Some(cert_for_b.as_slice()));
        assert!(!req
            .headers
            .get("cookie")
            .unwrap_or(&String::new())
            .contains(cookie_a));
        let a_origin = a_origin_for_b.lock().unwrap().clone();
        LocalResp::redirect(format!(
            "{a_origin}/eproc/externo_controlador.php?acao=SSO/callback&code={oidc_code}&state={oidc_state}"
        ))
        .header("Set-Cookie", format!("KC_RESTART={cookie_b}; Path=/; HttpOnly"))
    });
    let b_origin = idp_direct.origin.clone();
    let cnj_direct = cnj1.clone();
    let portal_direct = LocalTlsServer::start(&pki, false, move |req| {
        assert!(!req
            .headers
            .get("cookie")
            .unwrap_or(&String::new())
            .contains(cookie_b));
        if req.target.contains("acao=SSO/login") {
            return LocalResp::redirect(format!(
                "{b_origin}/auth/realms/pje/protocol/openid-connect/auth?kc_idp_hint=tjrs&client_id=eproc-tjrs-1g"
            ))
            .header("Set-Cookie", format!("PHPSESSID={cookie_a}; Path=/; HttpOnly"));
        }
        if req.target.contains("acao=SSO/callback") {
            assert!(req
                .headers
                .get("cookie")
                .unwrap_or(&String::new())
                .contains(cookie_a));
            return LocalResp::redirect("/eproc/controlador.php?acao=painel_adv_listar");
        }
        LocalResp::html(
            200,
            format!(
                r#"<html><head><title>Painel do Advogado</title></head><body><a href="?acao=sair">Sair</a><table><tr><td>{cnj_direct}</td></tr></table></body></html>"#
            ),
        )
    });
    *a_origin_slot.lock().unwrap() = portal_direct.origin.clone();

    let client = build_mtls_client(&pki, &[&portal_direct.origin, &idp_direct.origin]);
    let mut jar = CookieJar::new();
    let out = diagnose_eproc_tjrs_read_only(
        &client,
        &mut jar,
        &EprocTjrsDiagnosticOptions {
            start_url: Some(format!(
                "{}/eproc/externo_controlador.php?acao=SSO/login",
                portal_direct.origin
            )),
            allow_loopback_http_test: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out.status, EprocDiagnosticStatus::SessionValid);
    assert!(!out.totp_submitted);
    let dumped = format!("{out:?} {}", serde_json::to_string(&out).unwrap());
    for secret in [oidc_code, oidc_state, cookie_a, cookie_b] {
        assert!(!dumped.contains(secret));
    }

    // Variante de 3 origens: A (portal) -> B (SSO) -> C (host mTLS dedicado) -> B -> A
    let origin_a3 = Arc::new(Mutex::new(String::new()));
    let origin_b3 = Arc::new(Mutex::new(String::new()));
    let b3_for_c = origin_b3.clone();
    let cert_for_c = expected_client_cert;
    let cert_server = LocalTlsServer::start(&pki, true, move |req| {
        assert_eq!(req.peer_cert_der.as_deref(), Some(cert_for_c.as_slice()));
        let ck = req.headers.get("cookie").unwrap_or(&String::new()).clone();
        assert!(!ck.contains(cookie_a));
        assert!(!ck.contains(cookie_b));
        let b3 = b3_for_c.lock().unwrap().clone();
        LocalResp::redirect(format!(
            "{b3}/auth/realms/pje/login-actions/authenticate?code=CERT_TICKET_999"
        ))
        .header(
            "Set-Cookie",
            format!("MTLS_TICKET={cookie_c}; Path=/; HttpOnly"),
        )
    });
    let c3_origin = cert_server.origin.clone();
    let a3_for_b = origin_a3.clone();
    let sso_server = LocalTlsServer::start(&pki, false, move |req| {
        let ck = req.headers.get("cookie").unwrap_or(&String::new()).clone();
        assert!(!ck.contains(cookie_a));
        assert!(!ck.contains(cookie_c));
        if req.target.contains("openid-connect/auth") {
            return LocalResp::html(
                200,
                format!(
                    r#"<html><body><a href="{c3_origin}/realms/tjrs/certificado">Certificado Digital</a></body></html>"#
                ),
            )
            .header("Set-Cookie", format!("AUTH_SESSION_ID={cookie_b}; Path=/"));
        }
        assert!(ck.contains(cookie_b));
        let a3 = a3_for_b.lock().unwrap().clone();
        LocalResp::redirect(format!(
            "{a3}/eproc/externo_controlador.php?acao=SSO/callback&code={oidc_code}&state={oidc_state}"
        ))
    });
    *origin_b3.lock().unwrap() = sso_server.origin.clone();
    let b3_origin = sso_server.origin.clone();
    let portal_3 = LocalTlsServer::start(&pki, false, move |req| {
        let ck = req.headers.get("cookie").unwrap_or(&String::new()).clone();
        assert!(!ck.contains(cookie_b));
        assert!(!ck.contains(cookie_c));
        if req.target.contains("acao=SSO/login") {
            return LocalResp::redirect(format!(
                "{b3_origin}/auth/realms/pje/protocol/openid-connect/auth?kc_idp_hint=tjrs"
            ))
            .header("Set-Cookie", format!("PHPSESSID={cookie_a}; Path=/"));
        }
        if req.target.contains("acao=SSO/callback") {
            assert!(ck.contains(cookie_a));
            return LocalResp::redirect("/eproc/controlador.php?acao=painel_adv_listar");
        }
        LocalResp::html(
            200,
            format!(
                r#"<html><head><title>Painel do Advogado</title></head><body><a href="?acao=sair">Sair</a><table><tr><td>{cnj1}</td></tr></table></body></html>"#
            ),
        )
    });
    *origin_a3.lock().unwrap() = portal_3.origin.clone();

    let client3 = build_mtls_client(
        &pki,
        &[&portal_3.origin, &sso_server.origin, &cert_server.origin],
    );
    let mut jar3 = CookieJar::new();
    let out3 = diagnose_eproc_tjrs_read_only(
        &client3,
        &mut jar3,
        &EprocTjrsDiagnosticOptions {
            start_url: Some(format!(
                "{}/eproc/externo_controlador.php?acao=SSO/login",
                portal_3.origin
            )),
            max_steps: 4,
            allow_loopback_http_test: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        out3.status,
        EprocDiagnosticStatus::SessionValid,
        "out3={out3:?}"
    );
    let dumped3 = format!("{out3:?} {}", serde_json::to_string(&out3).unwrap());
    for secret in [
        oidc_code,
        oidc_state,
        "CERT_TICKET_999",
        cookie_a,
        cookie_b,
        cookie_c,
    ] {
        assert!(!dumped3.contains(secret));
    }
    assert_eq!(cert_server.recorded().len(), 1);
}

// ---------------------------------------------------------------------
// 4. Fluxo com hosts reais (mock sem rede) + redação de query params OIDC
// ---------------------------------------------------------------------

#[test]
fn tjrs_sso_oidc_hosts_reais_mock_e_redacao_de_params_sensiveis() {
    let cnj = make_cnj(301, "821", "0001");
    let totp = "918273";
    let mut r1 = HttpResponse::new(302, "");
    r1.headers.push((
        "Location".to_string(),
        "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth?kc_idp_hint=tjrs&client_id=eproc-tjrs-1g&redirect_uri=https%3A%2F%2Feproc1g.tjrs.jus.br%2Feproc%2Fexterno_controlador.php%3Facao%3DSSO%2Fcallback%26state%3DNESTED_STATE_111&id_token=IDTOK_222&access_token=ACCTOK_333".to_string(),
    ));
    r1.headers.push((
        "Set-Cookie".to_string(),
        "PHPSESSID=TJRS_PORTAL_COOKIE_1; Domain=.tjrs.jus.br; Path=/".to_string(),
    ));

    let mut r2 = HttpResponse::new(
        200,
        r#"<html><body><a id="kc-pje-certificado" href="https://keycloak-httpd-mtls.tjrs.jus.br/realms/tjrs/login-actions/authenticate?session_code=SC_444&amp;execution=EX_555&amp;tab_id=TB_666">Certificado Digital</a></body></html>"#,
    );
    r2.headers.push((
        "Set-Cookie".to_string(),
        "AUTH_SESSION_ID=PDPJ_COOKIE_2; Path=/".to_string(),
    ));

    let mut r3 = HttpResponse::new(302, "");
    r3.headers.push((
        "Location".to_string(),
        "https://certificado.sso.cloud.pje.jus.br/auth/realms/pje/login-actions/authenticate?session_code=SC_444&totp=918273&otp=918273&password=SENHA_777&senha=SENHA_888".to_string(),
    ));

    let mut r4 = HttpResponse::new(302, "");
    r4.headers.push((
        "Location".to_string(),
        "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=SSO/callback&code=OIDC_CODE_999&state=OIDC_STATE_000&session_state=SS_123".to_string(),
    ));

    let r5 = HttpResponse::new(
        200,
        format!(
            r#"<html><head><title>Painel do Advogado</title></head><body><a href="?acao=sair">Sair</a><table><tr><td>{cnj}</td></tr></table></body></html>"#
        ),
    );

    let mock = MockMtlsClient::new(vec![r1, r2, r3, r4, r5], true);
    let mut jar = CookieJar::new();
    let out = diagnose_eproc_portal_read_only(
        "tjrs-eproc-1g",
        &mock,
        &mut jar,
        &EprocPortalDiagnosticOptions {
            totp_code: Some(Zeroizing::new(totp.to_string())),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        out.status,
        EprocDiagnosticStatus::SessionValid,
        "out={out:?}"
    );

    let reqs = mock.recorded();
    assert_eq!(reqs.len(), 5);
    assert!(reqs[1].url.starts_with("https://sso.cloud.pje.jus.br/"));
    assert!(reqs[1].header("cookie").is_none());
    assert!(reqs[2]
        .url
        .starts_with("https://keycloak-httpd-mtls.tjrs.jus.br/"));
    assert!(reqs[2].header("cookie").is_none());
    assert!(reqs[3]
        .url
        .starts_with("https://certificado.sso.cloud.pje.jus.br/"));
    assert!(reqs[3].header("cookie").is_none());
    assert!(reqs[4].url.starts_with("https://eproc1g.tjrs.jus.br/"));
    assert_eq!(
        reqs[4].header("cookie"),
        Some("PHPSESSID=TJRS_PORTAL_COOKIE_1")
    );

    // Valida também redação direta de final_url quando para no meio do fluxo OIDC
    let mut mid_r1 = HttpResponse::new(302, "");
    mid_r1.headers.push((
        "Location".to_string(),
        "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth?code=CODE_X1&state=STATE_X2&session_state=SS_X3&session_code=SC_X4&execution=EX_X5&tab_id=TB_X6&id_token=ID_X7&access_token=AT_X8&totp=111222&otp=333444&password=PW_X9&senha=SN_X0".to_string(),
    ));
    let mid_r2 = HttpResponse::new(503, "indisponivel");
    let mock_mid = MockMtlsClient::new(vec![mid_r1, mid_r2], true);
    let mut jar_mid = CookieJar::new();
    let out_mid = diagnose_eproc_tjrs_read_only(
        &mock_mid,
        &mut jar_mid,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_eq!(out_mid.status, EprocDiagnosticStatus::PortalUnavailable);
    let dumped_mid = format!("{out_mid:?} {}", serde_json::to_string(&out_mid).unwrap());
    for secret in [
        "CODE_X1", "STATE_X2", "SS_X3", "SC_X4", "EX_X5", "TB_X6", "ID_X7", "AT_X8", "111222",
        "333444", "PW_X9", "SN_X0",
    ] {
        assert!(
            !dumped_mid.contains(secret),
            "vazou {secret} em {dumped_mid}"
        );
    }
}

// ---------------------------------------------------------------------
// 5. Bloqueio adversarial: fora da allowlist, downgrade HTTP, mutação, loops
// ---------------------------------------------------------------------

#[test]
fn tjrs_sso_bloqueio_host_fora_da_allowlist_downgrade_http_mutacao_e_loop() {
    let pki = generate_pki();

    // Servidor C não autorizado (exige mTLS): JAMAIS pode receber conexão
    let evil_loopback = LocalTlsServer::start(&pki, true, |_req| {
        LocalResp::html(200, "<html><body>ROUBADO</body></html>")
    });
    let evil_origin = evil_loopback.origin.clone();

    // Servidor A redireciona para servidor C não autorizado
    let portal_a = LocalTlsServer::start(&pki, false, move |_req| {
        LocalResp::redirect(format!("{evil_origin}/steal"))
            .header("Set-Cookie", "PHPSESSID=SEGREDO-A; Path=/")
    });

    let client = build_mtls_client(&pki, &[&portal_a.origin]);
    let mut jar = CookieJar::new();
    let out = diagnose_eproc_tjrs_read_only(
        &client,
        &mut jar,
        &EprocTjrsDiagnosticOptions {
            start_url: Some(format!(
                "{}/eproc/externo_controlador.php?acao=SSO/login",
                portal_a.origin
            )),
            allow_loopback_http_test: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out.status, EprocDiagnosticStatus::PortalUnavailable);
    assert_eq!(evil_loopback.connection_count(), 0);
    assert!(evil_loopback.recorded().is_empty());

    // Redirect de IdP para servidor C não autorizado e link de certificado para C
    let evil_origin2 = evil_loopback.origin.clone();
    let idp_evil_link = LocalTlsServer::start(&pki, true, move |_req| {
        LocalResp::html(
            200,
            format!(
                r#"<html><body><a href="{evil_origin2}/cert-steal">Entrar com Certificado Digital</a></body></html>"#
            ),
        )
    });
    let client_b = build_mtls_client(&pki, &[&idp_evil_link.origin]);
    let mut jar_b = CookieJar::new();
    let out_b = diagnose_eproc_tjrs_read_only(
        &client_b,
        &mut jar_b,
        &EprocTjrsDiagnosticOptions {
            start_url: Some(format!(
                "{}/auth/realms/pje/protocol/openid-connect/auth",
                idp_evil_link.origin
            )),
            allow_loopback_http_test: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(out_b.status, EprocDiagnosticStatus::PortalUnavailable);
    assert_eq!(evil_loopback.connection_count(), 0);

    // Hosts proibidos e downgrade HTTP em modo real (mock confirma 0 hits ao destino)
    for bad_location in [
        "https://evil.example/steal",
        "https://evil.sso.cloud.pje.jus.br/auth",
        "https://sub.eproc1g.tjrs.jus.br/auth",
        "https://10.0.0.1/steal",
        "https://192.168.1.5/",
        "https://169.254.169.254/latest/meta-data",
        "https://sso.cloud.pje.jus.br:8443/auth/realms/pje/protocol/openid-connect/auth",
        "http://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth",
        "http://eproc1g.tjrs.jus.br/eproc/",
    ] {
        let mut redir = HttpResponse::new(302, "");
        redir
            .headers
            .push(("Location".to_string(), bad_location.to_string()));
        let mock = MockMtlsClient::new(vec![redir], true);
        let mut jar_bad = CookieJar::new();
        let res = diagnose_eproc_tjrs_read_only(
            &mock,
            &mut jar_bad,
            &EprocTjrsDiagnosticOptions::default(),
        )
        .unwrap();
        assert_eq!(
            res.status,
            EprocDiagnosticStatus::PortalUnavailable,
            "{bad_location}"
        );
        assert_eq!(
            mock.recorded().len(),
            1,
            "não deveria seguir {bad_location}"
        );
    }

    // Downgrade HTTPS -> HTTP bloqueado mesmo com allow_loopback_http_test = true
    let downgrade_server = LocalTlsServer::start(&pki, false, move |_req| {
        LocalResp::redirect("http://127.0.0.1:9/downgrade")
    });
    let client_dg = build_mtls_client(&pki, &[&downgrade_server.origin]);
    let mut jar_dg = CookieJar::new();
    let res_dg = diagnose_eproc_tjrs_read_only(
        &client_dg,
        &mut jar_dg,
        &EprocTjrsDiagnosticOptions {
            start_url: Some(format!(
                "{}/eproc/externo_controlador.php?acao=SSO/login",
                downgrade_server.origin
            )),
            allow_loopback_http_test: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(res_dg.status, EprocDiagnosticStatus::PortalUnavailable);
    assert!(res_dg.detail.to_ascii_lowercase().contains("downgrade"));

    // Form actions TOTP com verbos de mutação judicial -> ReadOnlyViolation com 0 POSTs
    for verb in [
        "peticionar",
        "ciencia",
        "assinar",
        "protocolar",
        "intimar",
        "movimentar",
    ] {
        let html = format!(
            r#"<html><body><form id="kc-otp-login-form" method="post" action="https://sso.cloud.pje.jus.br/auth/realms/pje/login-actions/authenticate?acao={verb}">
               <input name="otp" type="text"/></form></body></html>"#
        );
        let mock = MockMtlsClient::new(vec![HttpResponse::new(200, html)], true);
        let mut jar_m = CookieJar::new();
        let err = diagnose_eproc_tjrs_read_only(
            &mock,
            &mut jar_m,
            &EprocTjrsDiagnosticOptions {
                totp_code: Some(Zeroizing::new("123456".to_string())),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(!err.to_string().contains("123456"));
        assert_eq!(
            mock.recorded().len(),
            1,
            "POST mutante {verb} jamais pode sair"
        );
    }

    // Link de certificado com mutação judicial -> ReadOnlyViolation com 0 hits
    let mut_cert = HttpResponse::new(
        200,
        r#"<html><body><a href="https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=assinar_documento">Entrar com Certificado Digital</a></body></html>"#,
    );
    let mock_cert = MockMtlsClient::new(vec![mut_cert], true);
    let mut jar_c = CookieJar::new();
    let _ = diagnose_eproc_tjrs_read_only(
        &mock_cert,
        &mut jar_c,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap_err();
    assert_eq!(mock_cert.recorded().len(), 1);

    // Loop de redirecionamento A -> B -> A
    let mut lr1 = HttpResponse::new(302, "");
    lr1.headers.push((
        "Location".to_string(),
        "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth".to_string(),
    ));
    let mut lr2 = HttpResponse::new(302, "");
    lr2.headers.push((
        "Location".to_string(),
        "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=SSO/login".to_string(),
    ));
    let mock_loop = MockMtlsClient::new(vec![lr1, lr2], true);
    let mut jar_l = CookieJar::new();
    let out_l = diagnose_eproc_tjrs_read_only(
        &mock_loop,
        &mut jar_l,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_eq!(out_l.status, EprocDiagnosticStatus::PortalUnavailable);
    assert!(out_l.detail.to_ascii_lowercase().contains("loop"));

    // Excesso de redirecionamentos (> 12)
    let many: Vec<HttpResponse> = (1..=14)
        .map(|i| {
            let mut r = HttpResponse::new(302, "");
            r.headers.push((
                "Location".to_string(),
                format!("https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth?step={i}"),
            ));
            r
        })
        .collect();
    let mock_many = MockMtlsClient::new(many, true);
    let mut jar_many = CookieJar::new();
    let out_many = diagnose_eproc_tjrs_read_only(
        &mock_many,
        &mut jar_many,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_eq!(out_many.status, EprocDiagnosticStatus::PortalUnavailable);
    // 1 requisição inicial + 12 redirecionamentos permitidos; o 13º 302 é rejeitado.
    assert_eq!(mock_many.recorded().len(), 13);
}

// ---------------------------------------------------------------------
// 6. Classificação honesta: CAPTCHA, WAF, PJeOffice-only, TOTP e painel falso no IdP
// ---------------------------------------------------------------------

#[test]
fn tjrs_sso_classificacao_honesta_captcha_waf_pjeoffice_totp_e_painel_falso_no_idp() {
    // Turnstile no SSO
    let mut r_sso = HttpResponse::new(302, "");
    r_sso.headers.push((
        "Location".to_string(),
        "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth".to_string(),
    ));
    let mock_cap = MockMtlsClient::new(
        vec![
            r_sso.clone(),
            HttpResponse::new(
                200,
                r#"<div class="cf-turnstile" data-sitekey="abc"></div>"#,
            ),
        ],
        true,
    );
    let mut jar = CookieJar::new();
    let cap_out =
        diagnose_eproc_tjrs_read_only(&mock_cap, &mut jar, &EprocTjrsDiagnosticOptions::default())
            .unwrap();
    assert_eq!(cap_out.status, EprocDiagnosticStatus::CaptchaRequired);
    assert_eq!(cap_out.captcha_type, Some(CaptchaType::Turnstile));

    // WAF Cloudflare sem captcha_type inventado
    let mock_waf = MockMtlsClient::new(
        vec![
            r_sso.clone(),
            HttpResponse::new(
                200,
                "<html><title>Just a moment...</title><body>Checking your browser before accessing</body></html>",
            ),
        ],
        true,
    );
    let mut jar_w = CookieJar::new();
    let waf_out = diagnose_eproc_tjrs_read_only(
        &mock_waf,
        &mut jar_w,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_eq!(waf_out.status, EprocDiagnosticStatus::CaptchaRequired);
    assert_eq!(waf_out.captcha_type, None);

    // PJeOffice-only no SSO -> AUTH_REQUIRED com marcador pjeoffice_required
    let mock_pje = MockMtlsClient::new(
        vec![
            r_sso.clone(),
            HttpResponse::new(
                200,
                r#"<html><body><button id="kc-pje-office" onclick="autenticar('http://127.0.0.1:8800/pjeOffice')">Entrar com PJeOffice</button><input type="hidden" id="pjeoffice-code" value="x"/></body></html>"#,
            ),
        ],
        true,
    );
    let mut jar_p = CookieJar::new();
    let pje_out = diagnose_eproc_tjrs_read_only(
        &mock_pje,
        &mut jar_p,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_eq!(pje_out.status, EprocDiagnosticStatus::AuthRequired);
    assert!(pje_out.detail.contains("pjeoffice_required"));

    // OTP sem código -> TOTP_REQUIRED sem POST
    let otp_html = r#"<html><body><form id="kc-otp-login-form" method="post" action="/auth/realms/pje/login-actions/authenticate"><input name="otp" type="text"/></form></body></html>"#;
    let mock_no_totp =
        MockMtlsClient::new(vec![r_sso.clone(), HttpResponse::new(200, otp_html)], true);
    let mut jar_t1 = CookieJar::new();
    let t1 = diagnose_eproc_tjrs_read_only(
        &mock_no_totp,
        &mut jar_t1,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_eq!(t1.status, EprocDiagnosticStatus::TotpRequired);
    assert!(!t1.totp_submitted);
    assert_eq!(mock_no_totp.recorded().len(), 2);

    // OTP recusado após envio -> TOTP_REQUIRED com totp_submitted = true
    let mock_bad_totp = MockMtlsClient::new(
        vec![
            r_sso.clone(),
            HttpResponse::new(200, otp_html),
            HttpResponse::new(200, otp_html),
        ],
        true,
    );
    let mut jar_t2 = CookieJar::new();
    let t2 = diagnose_eproc_tjrs_read_only(
        &mock_bad_totp,
        &mut jar_t2,
        &EprocTjrsDiagnosticOptions {
            totp_code: Some(Zeroizing::new("654321".to_string())),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(t2.status, EprocDiagnosticStatus::TotpRequired);
    assert!(t2.totp_submitted);

    // Painel falso servido na origem do IdP jamais vira SESSION_VALID
    let cnj = make_cnj(500, "821", "0001");
    let mock_spoof = MockMtlsClient::new(
        vec![
            r_sso,
            HttpResponse::new(
                200,
                format!(
                    r#"<html><head><title>Painel do Advogado</title></head><body><a href="?acao=sair">Sair</a><table><tr><td>{cnj}</td></tr></table></body></html>"#
                ),
            ),
        ],
        true,
    );
    let mut jar_s = CookieJar::new();
    let spoof_out = diagnose_eproc_tjrs_read_only(
        &mock_spoof,
        &mut jar_s,
        &EprocTjrsDiagnosticOptions::default(),
    )
    .unwrap();
    assert_ne!(spoof_out.status, EprocDiagnosticStatus::SessionValid);
    assert_eq!(spoof_out.status, EprocDiagnosticStatus::PortalUnavailable);
}

// ---------------------------------------------------------------------
// 7. Validação e escopo de `mtls_allowed_origins` no ConcreteHttpClient
// ---------------------------------------------------------------------

#[test]
fn concrete_http_mtls_allowed_origins_escopo_e_validacao() {
    for invalid in [
        "",
        "https://*.jus.br",
        "http://sso.cloud.pje.jus.br",
        "https://user:pass@sso.cloud.pje.jus.br",
        "https://sso.cloud.pje.jus.br/auth",
        "not-a-url",
    ] {
        let cfg = ConcreteHttpConfig::default()
            .with_allowlist(["sso.cloud.pje.jus.br"])
            .with_mtls_allowed_origins([invalid]);
        assert!(
            ConcreteHttpClient::try_new(cfg).is_err(),
            "deveria rejeitar {invalid:?}"
        );
    }

    let pki = generate_pki();
    let cookie_a = "HTTP-PORTAL-A-111";
    let target_ok = LocalTlsServer::start(&pki, true, move |req| {
        assert!(!req.headers.contains_key("authorization"));
        assert!(!req
            .headers
            .get("cookie")
            .unwrap_or(&String::new())
            .contains(cookie_a));
        LocalResp::html(200, "<html><body>OK-DESTINO</body></html>")
    });
    let target_denied = LocalTlsServer::start(&pki, true, |_req| {
        LocalResp::html(200, "<html><body>NEGADO</body></html>")
    });
    let ok_origin = target_ok.origin.clone();
    let denied_origin = target_denied.origin.clone();
    let src_ok = LocalTlsServer::start(&pki, true, move |_req| {
        LocalResp::redirect(format!("{ok_origin}/step2"))
            .header("Set-Cookie", format!("SID={cookie_a}; Path=/"))
    });
    let src_denied = LocalTlsServer::start(&pki, true, move |_req| {
        LocalResp::redirect(format!("{denied_origin}/steal"))
    });

    let client = build_mtls_client(
        &pki,
        &[&src_ok.origin, &target_ok.origin, &src_denied.origin],
    );
    let resp = client
        .execute(
            &HttpRequest::get(format!("{}/start", src_ok.origin))
                .with_header("Authorization", "Bearer SECRET-BEARER-999"),
        )
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("OK-DESTINO"));

    let err = client
        .execute(&HttpRequest::get(format!("{}/start", src_denied.origin)))
        .unwrap_err();
    assert_eq!(err.codigo, TransportErrorCode::RedirectBlocked);
    assert_eq!(target_denied.connection_count(), 0);
}

// ---------------------------------------------------------------------
// 8. Regressões R2: B-1, I-1, I-3 (loopback TLS/mTLS e guarda somente leitura)
// ---------------------------------------------------------------------

#[test]
fn b1_post_processo_e_acesso_falham_fechado_com_zero_requisicoes() {
    for action in [
        "controlador.php?acao=processo_distribuir",
        "controlador.php?acao=processo_baixar",
        "controlador.php?acao=acesso_conceder",
    ] {
        // 1. TOTP form apontando para ação processual/acesso -> ReadOnlyViolation com 0 POSTs.
        let mock_totp = MockMtlsClient::new(
            vec![HttpResponse::new(
                200,
                format!(
                    r#"<html><body><form id="kc-otp-login-form" method="post" action="https://eproc1g.tjrs.jus.br/eproc/{action}"><input name="otp" type="text"></form></body></html>"#
                ),
            )],
            true,
        );
        let mut jar = CookieJar::new();
        let err = diagnose_eproc_tjrs_read_only(
            &mock_totp,
            &mut jar,
            &EprocTjrsDiagnosticOptions {
                totp_code: Some(Zeroizing::new("123456".to_string())),
                ..EprocTjrsDiagnosticOptions::default()
            },
        )
        .expect_err("POST TOTP para ação processo/acesso deve falhar fechado");
        assert!(
            err.reason.contains("fora da allowlist"),
            "motivo inesperado para {action}: {err:?}"
        );
        assert_eq!(
            mock_totp.recorded().len(),
            1,
            "nenhum POST deve ser disparado para {action}"
        );

        // 2. Cert auth form POST apontando para ação processual/acesso -> ReadOnlyViolation com 0 POSTs.
        let mock_cert = MockMtlsClient::new(
            vec![HttpResponse::new(
                200,
                format!(
                    r#"<html><body><form method="post" action="https://eproc1g.tjrs.jus.br/eproc/{action}"><button type="submit">Entrar com Certificado Digital</button></form></body></html>"#
                ),
            )],
            true,
        );
        let mut jar_cert = CookieJar::new();
        let err_cert = diagnose_eproc_tjrs_read_only(
            &mock_cert,
            &mut jar_cert,
            &EprocTjrsDiagnosticOptions::default(),
        )
        .expect_err("POST cert para ação processo/acesso deve falhar fechado");
        assert!(
            err_cert.reason.contains("fora da allowlist"),
            "motivo inesperado para cert {action}: {err_cert:?}"
        );
        assert_eq!(
            mock_cert.recorded().len(),
            1,
            "nenhum POST cert deve ser disparado para {action}"
        );
    }
}

#[test]
fn i1_i3_cadeia_longa_federada_tjrs_pdpj_keycloak_mtls_totp_painel_em_loopback() {
    let pki = generate_pki();
    let totp_secret = "741852";
    let oidc_code = "OIDC-CODE-LONG-9988";
    let oidc_state = "OIDC-STATE-LONG-7766";

    // Servidor C: host mTLS dedicado (simula keycloak-httpd-mtls.tjrs.jus.br).
    // Recebe 4 redirects internos pós-mTLS -> 200 tela TOTP; POST TOTP -> 3 redirects para B.
    let portal_a_origin_slot = Arc::new(Mutex::new(String::new()));
    let idp_b_origin_slot = Arc::new(Mutex::new(String::new()));
    let idp_b_for_c = Arc::clone(&idp_b_origin_slot);
    let mtls_c = LocalTlsServer::start(&pki, true, move |req| {
        let idp_b = idp_b_for_c.lock().unwrap().clone();
        match (req.method.as_str(), req.target.as_str()) {
            ("GET", p) if p.starts_with("/kc/auth") => LocalResp::redirect("/kc/mtls-hop-1"),
            ("GET", "/kc/mtls-hop-1") => LocalResp::redirect("/kc/mtls-hop-2"),
            ("GET", "/kc/mtls-hop-2") => LocalResp::redirect("/kc/mtls-hop-3"),
            ("GET", "/kc/mtls-hop-3") => LocalResp::redirect("/kc/login-actions/otp"),
            ("GET", "/kc/login-actions/otp") => LocalResp::html(
                200,
                r#"<html><body><form id="kc-otp-login-form" method="post" action="/kc/login-actions/authenticate"><input type="hidden" name="execution" value="EXEC-LONG-11"><input name="otp" type="text"></form></body></html>"#,
            ),
            ("POST", "/kc/login-actions/authenticate") => {
                assert!(req.body.contains(&format!("otp={totp_secret}")));
                LocalResp::redirect(format!(
                    "{idp_b}/broker/tjrs/endpoint?code={oidc_code}&state={oidc_state}"
                ))
            }
            _ => LocalResp::html(404, "not found C"),
        }
    });
    let mtls_c_host_port = mtls_c.origin.strip_prefix("https://").unwrap().to_string();

    // Servidor B: IdP PDPJ/Keycloak (simula sso.cloud.pje.jus.br / keycloak-eks.tjrs.jus.br).
    let portal_a_for_b = Arc::clone(&portal_a_origin_slot);
    let mtls_c_hp_for_b = mtls_c_host_port.clone();
    let idp_b = LocalTlsServer::start(&pki, false, move |req| {
        let portal_a = portal_a_for_b.lock().unwrap().clone();
        match req.target.as_str() {
            p if p.starts_with("/pdpj/auth") => LocalResp::redirect("/pdpj/broker/tjrs/login"),
            "/pdpj/broker/tjrs/login" => LocalResp::redirect("/kc/pre-auth"),
            "/kc/pre-auth" => LocalResp::redirect("/kc/auth?client_id=pdpj"),
            p if p.starts_with("/kc/auth") => LocalResp::html(
                200,
                format!(
                    r#"<html><body>
                        <a href="https://www.tjrs.jus.br/ajuda/certificado-digital">Dúvidas sobre Certificado Digital</a>
                        <form id="kc-form-login" method="post" action="/kc/login-actions/authenticate">
                            <input name="username" type="text">
                            <input name="password" type="password">
                            <button id="kc-login-certificate" type="button" onclick="document.location.host = '{mtls_c_hp_for_b}'">Certificado Digital</button>
                        </form>
                    </body></html>"#
                ),
            ),
            p if p.starts_with("/broker/tjrs/endpoint") => {
                LocalResp::redirect("/login-actions/post-broker-login")
            }
            "/login-actions/post-broker-login" => {
                LocalResp::redirect("/broker/after-post-broker-login")
            }
            "/broker/after-post-broker-login" => LocalResp::redirect(format!(
                "{portal_a}/eproc/externo_controlador.php?acao=SSO/callback&code={oidc_code}&state={oidc_state}"
            )),
            _ => LocalResp::html(404, "not found B"),
        }
    });
    *idp_b_origin_slot.lock().unwrap() = idp_b.origin.clone();

    // Servidor A: Portal eproc TJRS (inicia com 2 redirects -> B, e finaliza com 3 redirects pós-callback -> painel).
    // Total de redirects: 5 (etapa 1) + 4 (etapa 2) + 6 (etapa 3) = 15 redirects (> 12 cumulativo!).
    let idp_b_for_a = idp_b.origin.clone();
    let portal_a = LocalTlsServer::start(&pki, false, move |req| match req.target.as_str() {
        "/eproc/" => LocalResp::redirect("/eproc/externo_controlador.php?acao=SSO/login"),
        "/eproc/externo_controlador.php?acao=SSO/login" => {
            LocalResp::redirect(format!("{idp_b_for_a}/pdpj/auth?kc_idp_hint=tjrs"))
        }
        p if p.starts_with("/eproc/externo_controlador.php?acao=SSO/callback") => {
            LocalResp::redirect("/eproc/controlador.php?acao=principal")
        }
        "/eproc/controlador.php?acao=principal" => {
            LocalResp::redirect("/eproc/controlador.php?acao=painel_adv_listar")
        }
        "/eproc/controlador.php?acao=painel_adv_listar" => LocalResp::html(
            200,
            r#"<html><head><title>Painel do Advogado - eproc TJRS</title></head><body>
                <h1>Painel do Advogado</h1>
                <a href="/eproc/controlador.php?acao=certificado_configurar">Configurar Certificado Digital</a>
                <a href="/eproc/controlador.php?acao=sair">Sair do sistema</a>
                <table id="tblProcessos"><tr><td>5000001-79.2026.8.21.0016</td></tr></table>
            </body></html>"#,
        ),
        _ => LocalResp::html(404, "not found A"),
    });
    *portal_a_origin_slot.lock().unwrap() = portal_a.origin.clone();

    let client = build_mtls_client(&pki, &[&portal_a.origin, &idp_b.origin, &mtls_c.origin]);
    let mut jar = CookieJar::new();
    let outcome = diagnose_eproc_tjrs_read_only(
        &client,
        &mut jar,
        &EprocTjrsDiagnosticOptions {
            start_url: Some(format!("{}/eproc/", portal_a.origin)),
            totp_code: Some(Zeroizing::new(totp_secret.to_string())),
            allow_loopback_http_test: true,
            ..EprocTjrsDiagnosticOptions::default()
        },
    )
    .expect("cadeia federada longa deve concluir com sucesso");

    assert_eq!(outcome.status, EprocDiagnosticStatus::SessionValid);
    assert!(outcome.totp_submitted);
    assert!(outcome.read_only_enforced);
    let summary = outcome.panel_summary.as_ref().expect("panel_summary");
    assert_eq!(summary.recognized_processes, 1);

    let serialized = serde_json::to_string(&outcome).unwrap();
    assert!(!serialized.contains(totp_secret));
    assert!(!serialized.contains(oidc_code));
    assert!(!serialized.contains(oidc_state));
    assert!(!serialized.contains("EXEC-LONG-11"));
}

#[test]
fn i3_painel_autenticado_com_link_e_form_certificado_retorna_session_valid_sem_desvio() {
    let mock = MockMtlsClient::new(
        vec![HttpResponse::new(
            200,
            r#"<html><head><title>Painel do Advogado</title></head><body>
                <h1>Painel do Advogado</h1>
                <a href="https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=certificado_gerenciar">Certificado Digital</a>
                <form method="post" action="https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=processo_distribuir">
                    <button type="submit">Certificado</button>
                </form>
                <a href="/eproc/controlador.php?acao=sair">Sair do sistema</a>
                <table id="tblProcessos"><tr><td>5000001-79.2026.8.21.0016</td></tr></table>
            </body></html>"#,
        )],
        true,
    );
    let mut jar = CookieJar::new();
    let outcome =
        diagnose_eproc_tjrs_read_only(&mock, &mut jar, &EprocTjrsDiagnosticOptions::default())
            .expect("painel autenticado não deve ser desviado por controles de certificado");
    assert_eq!(outcome.status, EprocDiagnosticStatus::SessionValid);
    assert_eq!(
        mock.recorded().len(),
        1,
        "não deve enviar requisições adicionais após reconhecer o painel autenticado"
    );
}
