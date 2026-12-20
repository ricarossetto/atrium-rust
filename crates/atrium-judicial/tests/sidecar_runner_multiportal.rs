//! Testes de integração 100% locais e sintéticos para:
//! 1. eproc multi-portal autenticado/mTLS (`diagnose_eproc_portal_read_only`),
//!    retrocompatibilidade de `diagnose_eproc_tjrs_read_only`, rejeição de
//!    portais fora do registry e `ReadOnlyViolation` com 0 hits;
//! 2. Sidecar loopback estrito (`127.0.0.1` / `[::1]` apenas), bloqueio de
//!    hosts/esquemas/redirects, `X-Sidecar-Token` em `Zeroizing`, PJeOffice
//!    health/fetch confirmado e encadeamento Domicílio sidecar → Central;
//! 3. Orquestrador unificado `run_read_only_collection_round` com rodada mista
//!    (DJEN OK + DataJud 429 `Retry-After` + eproc CAPTCHA + PJe sidecar +
//!    Domicílio sidecar OK), deduplicação, orçamentos e zero vazamento de segredos.
//!
//! Nenhuma rede externa é acessada e nenhum arquivo `.pfx`/`.pem`/`.key` é versionado.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use atrium_judicial::a1::load_a1_identity;
use atrium_judicial::cnj::compute_check_digits;
use atrium_judicial::collector_runner::{
    run_read_only_collection_round, CollectionRoundClients, CollectionRoundPlan,
    CollectorSourceConfig, CollectorSourceKind, CollectorSourceStatus, DataJudRoundSource,
    DjenRoundSource, DomicilioSidecarRoundSource, EprocRoundSource, PjeSidecarRoundSource,
};
use atrium_judicial::datajud::{DataJudBatchOptions, DataJudSearchOptions};
use atrium_judicial::dates::DateOnly;
use atrium_judicial::djen::{
    DjenFetchOptions, DjenMarker, DjenWorkspaceCollectionOptions, DjenWorkspaceTerm,
};
use atrium_judicial::eproc::{
    diagnose_eproc_portal_read_only, diagnose_eproc_tjrs_read_only, ensure_eproc_read_only_url,
    get_eproc_portal, CaptchaType, EprocDiagnosticStatus, EprocPortalDiagnosticOptions,
    EprocTjrsDiagnosticOptions, EPROC_LEGACY_PORTAL_ALIASES, EPROC_PORTALS,
};
use atrium_judicial::http::{ConcreteHttpClient, ConcreteHttpConfig, CookieJar};
use atrium_judicial::sidecar::{
    acquire_domicilio_sidecar_session, check_pjeoffice_read_only_health,
    collect_domicilio_via_sidecar_read_only, fetch_pje_via_sidecar_read_only,
    validate_pje_sidecar_read_only_request, DomicilioSidecarCollectOptions, LoopbackSidecarClient,
    PjeSidecarFetchRequest, SidecarConfig, SidecarErrorCode, SIDECAR_TOKEN_HEADER,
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
use serde_json::json;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

fn make_cnj(seq: u32, year: u32, justice: &str, court: &str, unit: &str) -> String {
    let n = format!("{seq:07}");
    let body = format!("{n}{year:04}{justice}{court}{unit}");
    let dd = compute_check_digits(&body);
    format!("{n}-{dd}.{year:04}.{justice}.{court}.{unit}")
}

#[derive(Clone, Debug)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: String,
}

#[derive(Clone)]
struct SyntheticResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: String,
}

impl SyntheticResponse {
    fn ok_html(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )],
            body: body.into(),
        }
    }

    fn ok_json(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: body.into(),
        }
    }

    fn redirect(location: impl Into<String>) -> Self {
        Self {
            status: 302,
            reason: "Found",
            headers: vec![("Location".to_string(), location.into())],
            body: String::new(),
        }
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut head = format!(
            "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.status,
            self.reason,
            self.body.len()
        );
        for (name, value) in &self.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(self.body.as_bytes());
        bytes
    }
}

fn read_http_request<S: Read>(stream: &mut S) -> Option<RecordedHttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
                if buf.len() > 256 * 1024 {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut headers = HashMap::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().unwrap_or(0);
            }
            headers.insert(key, val);
        }
    }
    let mut body_bytes = buf[header_end..].to_vec();
    while body_bytes.len() < content_length {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body_bytes.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    body_bytes.truncate(content_length);
    Some(RecordedHttpRequest {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

struct LocalHttpServer {
    addr: String,
    origin: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    thread: Option<JoinHandle<()>>,
}

impl LocalHttpServer {
    fn start<F>(bind_addr: &str, handler: F) -> Self
    where
        F: Fn(&RecordedHttpRequest) -> SyntheticResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind(bind_addr).expect("bind loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let sock = listener.local_addr().expect("local_addr");
        let addr = sock.to_string();
        let origin = format!("http://{addr}");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = requests.clone();
        let handler = Arc::new(handler);

        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        if let Some(req) = read_http_request(&mut stream) {
                            let resp = handler(&req);
                            reqs_bg.lock().unwrap().push(req);
                            let _ = stream.write_all(&resp.to_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            origin,
            stop,
            requests,
            thread: Some(thread),
        }
    }

    fn start_v4<F>(handler: F) -> Self
    where
        F: Fn(&RecordedHttpRequest) -> SyntheticResponse + Send + Sync + 'static,
    {
        Self::start("127.0.0.1:0", handler)
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LocalHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(&self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

struct SyntheticPki {
    ca_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_key_pkcs8_der: Zeroizing<Vec<u8>>,
    client_pfx_pbes2: Vec<u8>,
    password: String,
}

fn generate_p256_key() -> P256SigningKey {
    let mut scalar = [0u8; 32];
    loop {
        getrandom::fill(&mut scalar).expect("entropia do sistema");
        if let Ok(key) = P256SigningKey::from_bytes((&scalar).into()) {
            return key;
        }
    }
}

fn key_to_pkcs8_der(key: &P256SigningKey) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(key.to_pkcs8_der().expect("PKCS#8 DER").as_bytes().to_vec())
}

fn key_to_spki(key: &P256SigningKey) -> SubjectPublicKeyInfoOwned {
    let pub_der = key.verifying_key().to_public_key_der().expect("SPKI DER");
    SubjectPublicKeyInfoOwned::from_der(pub_der.as_bytes()).expect("SPKI parsed")
}

fn generate_synthetic_pki() -> SyntheticPki {
    let password = "Senha-A1-MultiPortal-Test!".to_string();
    let now = std::time::SystemTime::now();
    let ca_key = generate_p256_key();
    let ca_name = Name::from_str("CN=AC Raiz Sintetica Wave3,O=ATRIUM Testes,C=BR").unwrap();
    let ca_validity = Validity::new(
        (now - Duration::from_secs(3600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 30)).try_into().unwrap(),
    );
    let ca_profile = profile::cabf::Root::new(false, ca_name.clone()).unwrap();
    let ca_cert = CertificateBuilder::new(
        ca_profile,
        SerialNumber::from(0x3001u32),
        ca_validity,
        key_to_spki(&ca_key),
    )
    .unwrap()
    .build::<_, DerSignature>(&ca_key)
    .unwrap();
    let ca_der = ca_cert.to_der().unwrap();

    let server_key = generate_p256_key();
    let server_key_pkcs8_der = key_to_pkcs8_der(&server_key);
    let server_subject = Name::from_str("CN=localhost,O=ATRIUM Testes,C=BR").unwrap();
    let ip_san = GeneralName::IpAddress(OctetString::new(vec![127, 0, 0, 1]).unwrap());
    let server_profile = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            server_subject,
            vec![ip_san.clone()],
        )
        .unwrap(),
        issuer: ca_name.clone(),
        client_auth: false,
    };
    let server_validity = Validity::new(
        (now - Duration::from_secs(600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400)).try_into().unwrap(),
    );
    let mut server_builder = CertificateBuilder::new(
        server_profile,
        SerialNumber::from(0x3002u32),
        server_validity,
        key_to_spki(&server_key),
    )
    .unwrap();
    server_builder
        .add_extension(&SubjectAltName(vec![ip_san]))
        .unwrap();
    let server_cert_der = server_builder
        .build::<_, DerSignature>(&ca_key)
        .unwrap()
        .to_der()
        .unwrap();

    let client_key = generate_p256_key();
    let client_key_pkcs8_der = key_to_pkcs8_der(&client_key);
    let client_subject =
        Name::from_str("CN=ADVOGADA MULTIPORTAL:12345678901,O=ICP-Sintetico,C=BR").unwrap();
    let client_profile = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            client_subject,
            vec![GeneralName::DnsName(
                der::asn1::Ia5String::new(b"cliente.test").unwrap(),
            )],
        )
        .unwrap(),
        issuer: ca_name,
        client_auth: true,
    };
    let client_validity = Validity::new(
        (now - Duration::from_secs(600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 30)).try_into().unwrap(),
    );
    let mut client_builder = CertificateBuilder::new(
        client_profile,
        SerialNumber::from(0x00C1D2E3F4u64),
        client_validity,
        key_to_spki(&client_key),
    )
    .unwrap();
    client_builder
        .add_extension(&SubjectAltName(vec![GeneralName::DnsName(
            der::asn1::Ia5String::new(b"cliente.test").unwrap(),
        )]))
        .unwrap();
    let client_cert_der = client_builder
        .build::<_, DerSignature>(&ca_key)
        .unwrap()
        .to_der()
        .unwrap();

    let mut ks = KeyStore::new();
    let chain = PrivateKeyChain::new(
        "atrium-wave3-key",
        P12PrivateKey::from_der(&client_key_pkcs8_der).unwrap(),
        vec![
            P12Certificate::from_der(&client_cert_der).unwrap(),
            P12Certificate::from_der(&ca_der).unwrap(),
        ],
    );
    ks.add_entry("atrium-wave3", KeyStoreEntry::PrivateKeyChain(chain));
    let client_pfx_pbes2 = ks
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
        client_pfx_pbes2,
        password,
    }
}

struct LocalMtlsServer {
    addr: String,
    origin: String,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<RecordedHttpRequest>>>,
    client_cert_seen: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl LocalMtlsServer {
    fn start<F>(pki: &SyntheticPki, require_client_cert: bool, handler: F) -> Self
    where
        F: Fn(&RecordedHttpRequest) -> SyntheticResponse + Send + Sync + 'static,
    {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if require_client_cert {
            let mut roots = RootCertStore::empty();
            roots.add_parsable_certificates([CertificateDer::from(pki.ca_der.clone())]);
            let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap();
            builder.with_client_cert_verifier(verifier)
        } else {
            builder.with_no_client_auth()
        };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key_pkcs8_der.to_vec()));
        let server_cfg = Arc::new(
            builder
                .with_single_cert(vec![CertificateDer::from(pki.server_cert_der.clone())], key)
                .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls loopback");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().unwrap().to_string();
        let origin = format!("https://{addr}");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = requests.clone();
        let cert_seen = Arc::new(AtomicBool::new(false));
        let cert_bg = cert_seen.clone();
        let handler = Arc::new(handler);

        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                        if let Ok(conn) = ServerConnection::new(server_cfg.clone()) {
                            let mut tls = StreamOwned::new(conn, stream);
                            if let Some(req) = read_http_request(&mut tls) {
                                if tls.conn.peer_certificates().is_some_and(|c| !c.is_empty()) {
                                    cert_bg.store(true, Ordering::Relaxed);
                                }
                                let resp = handler(&req);
                                reqs_bg.lock().unwrap().push(req);
                                let _ = tls.write_all(&resp.to_bytes());
                                let _ = tls.flush();
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            origin,
            stop,
            requests,
            client_cert_seen: cert_seen,
            thread: Some(thread),
        }
    }

    fn requests(&self) -> Vec<RecordedHttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LocalMtlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(&self.addr);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_765_000_000)
}

#[test]
fn eproc_multi_portal_mtls_totp_readonly_e_rejeicao_fora_do_registry() {
    let pki = generate_synthetic_pki();
    let identity =
        Arc::new(load_a1_identity(&pki.client_pfx_pbes2, &pki.password, now_unix_secs()).unwrap());
    let totp_secret = "739142";
    let cookie_secret = "SESS-MULTI-99887766";
    let cnj_trf4 = make_cnj(100, 2026, "4", "04", "0000");
    let cnj_tjsc = make_cnj(200, 2026, "8", "24", "0001");
    let cnj_tjrs = make_cnj(300, 2026, "8", "21", "0001");
    let mutating_hits = Arc::new(AtomicUsize::new(0));
    let mutating_bg = mutating_hits.clone();

    let server = LocalMtlsServer::start(&pki, true, move |req| {
        if req.target.contains("registrar")
            || req.target.contains("ciencia")
            || req.target.contains("ci%C3%AAncia")
            || req.target.contains("CC%82")
        {
            mutating_bg.fetch_add(1, Ordering::SeqCst);
            return SyntheticResponse::ok_html("<html><body>MUTACAO-INDEVIDA</body></html>");
        }
        if req.target.contains("redirect-mutante-percent") {
            return SyntheticResponse::redirect(
                "/eproc/controlador.php?acao=registrar_ci%C3%AAncia",
            );
        }
        if req.target.contains("redirect-mutante-nfd") {
            return SyntheticResponse::redirect(
                "/eproc/controlador.php?acao=registrar%20ci%65%CC%82ncia",
            );
        }
        if req.target.contains("redirect-mutante-plus") {
            return SyntheticResponse::redirect("/eproc/controlador.php?acao=registrar+ciencia");
        }
        if req.target.contains("redirect-mutante-plain") {
            return SyntheticResponse::redirect("/eproc/controlador.php?acao=registrar_ciencia");
        }
        if req.target.contains("acao=SSO/login") || req.target.contains("acao=login") {
            return SyntheticResponse::ok_html(
                r#"<html><body><form method="post" action="controlador.php?acao=validar_codigo_totp"><input type="hidden" name="hdnToken" value="abc" /><input type="text" name="txtCodigoTotp" /></form></body></html>"#,
            )
            .with_header("Set-Cookie", format!("PHPSESSID={cookie_secret}; Path=/; HttpOnly"));
        }
        if req.method == "POST" && req.target.contains("validar_codigo_totp") {
            assert!(req.body.contains("txtCodigoTotp=739142"));
            let body = format!(
                r#"<html><head><title>Painel do Advogado — {cookie_secret}</title></head><body><h1>Meus Processos</h1><a href="controlador.php?acao=sair">Sair do sistema</a><table id="tblProcessos"><tr><td>{cnj_trf4}</td><td>{cnj_tjsc}</td><td>{cnj_tjrs}</td></tr></table></body></html>"#
            );
            return SyntheticResponse::ok_html(body);
        }
        SyntheticResponse::ok_html("<html><body>ok</body></html>")
    });

    let secondary_hits = Arc::new(AtomicUsize::new(0));
    let sec_bg = secondary_hits.clone();
    let other_server = LocalMtlsServer::start(&pki, true, move |_req| {
        sec_bg.fetch_add(1, Ordering::SeqCst);
        SyntheticResponse::ok_html("<html><body>CROSS-ORIGIN</body></html>")
    });
    let other_origin = other_server.origin.clone();
    let redirect_cross = LocalMtlsServer::start(&pki, true, move |_req| {
        SyntheticResponse::redirect(format!("{other_origin}/eproc/controlador.php?acao=login"))
    });

    let client = ConcreteHttpClient::try_new(
        ConcreteHttpConfig::default()
            .with_allowlist(["127.0.0.1"])
            .with_a1_identity(identity.clone())
            .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]),
    )
    .unwrap();

    // 1. Fluxo mTLS + TOTP para múltiplos portais confirmados do registry (e aliases existentes).
    for (portal_arg, expected_id) in [
        ("trf4-eproc-2g", "trf4-eproc-2g"),
        ("eproc-trf4-2g", "trf4-eproc-2g"),
        ("tjsc-eproc-1g", "tjsc-eproc-1g"),
        ("tjsc-eproc-2g", "tjsc-eproc-2g"),
        ("tjrs-eproc-1g", "tjrs-eproc-1g"),
        ("jfrs-eproc-1g", "jfrs-eproc-1g"),
        ("jfsc-eproc-1g", "jfsc-eproc-1g"),
        ("jfpr-eproc-1g", "jfpr-eproc-1g"),
    ] {
        let portal = get_eproc_portal(portal_arg).expect("portal registrado");
        assert_eq!(portal.id, expected_id);
        let mut jar = CookieJar::new();
        let opts = EprocPortalDiagnosticOptions {
            portal_id: "ignorado-quando-arg-explicito".to_string(),
            start_url: Some(format!("{}/eproc/{}", server.origin, portal.login_path)),
            totp_code: Some(Zeroizing::new(totp_secret.to_string())),
            totp_field_name: Some("txtCodigoTotp".to_string()),
            max_steps: 3,
            allow_loopback_http_test: true,
            client_cert_metadata: Some(identity.metadata().clone()),
        };
        let dbg_opts = format!("{opts:?}");
        assert!(!dbg_opts.contains(totp_secret));

        let out = diagnose_eproc_portal_read_only(portal_arg, &client, &mut jar, &opts).unwrap();
        assert_eq!(out.portal_id, expected_id);
        assert_eq!(out.status, EprocDiagnosticStatus::SessionValid);
        assert!(out.totp_submitted);
        assert!(out.read_only_enforced);
        assert_eq!(out.transport, "concrete-http-rustls-mtls");
        assert!(out.panel_summary.as_ref().unwrap().recognized_processes >= 3);

        let json_out = serde_json::to_string(&out).unwrap();
        assert!(!json_out.contains(totp_secret));
        assert!(!json_out.contains(cookie_secret));
    }
    assert!(server.client_cert_seen.load(Ordering::Relaxed));

    // 2. Wrapper retrocompatível `diagnose_eproc_tjrs_read_only` aceita TJRS e recusa TRF4.
    let mut jar_compat = CookieJar::new();
    let opts_tjrs = EprocTjrsDiagnosticOptions {
        portal_id: "tjrs-eproc-1g".to_string(),
        start_url: Some(format!(
            "{}/eproc/externo_controlador.php?acao=SSO/login",
            server.origin
        )),
        totp_code: Some(Zeroizing::new(totp_secret.to_string())),
        totp_field_name: Some("txtCodigoTotp".to_string()),
        max_steps: 3,
        allow_loopback_http_test: true,
        client_cert_metadata: None,
    };
    assert_eq!(
        diagnose_eproc_tjrs_read_only(&client, &mut jar_compat, &opts_tjrs)
            .unwrap()
            .status,
        EprocDiagnosticStatus::SessionValid
    );
    let opts_non_tjrs = EprocTjrsDiagnosticOptions {
        portal_id: "trf4-eproc-2g".to_string(),
        ..opts_tjrs
    };
    let req_before = server.requests().len();
    let refused = diagnose_eproc_tjrs_read_only(&client, &mut jar_compat, &opts_non_tjrs).unwrap();
    assert_eq!(refused.status, EprocDiagnosticStatus::PortalUnavailable);
    assert_eq!(server.requests().len(), req_before);

    // 3. Rejeição fail-closed de portais fora do registry oficial (zero hits, zero URL inventada).
    for unknown in [
        "trf4-eproc-1g",
        "tjpr-eproc-1g",
        "tjpr-eproc-2g",
        "portal-inexistente",
    ] {
        let mut jar = CookieJar::new();
        let before = server.requests().len();
        let opts = EprocPortalDiagnosticOptions {
            start_url: Some(format!(
                "{}/eproc/externo_controlador.php?acao=SSO/login",
                server.origin
            )),
            totp_code: Some(Zeroizing::new(totp_secret.to_string())),
            allow_loopback_http_test: true,
            ..Default::default()
        };
        let out = diagnose_eproc_portal_read_only(unknown, &client, &mut jar, &opts).unwrap();
        assert_eq!(out.status, EprocDiagnosticStatus::PortalUnavailable);
        assert!(out.read_only_enforced);
        assert_eq!(server.requests().len(), before);
    }

    // 4. ReadOnlyViolation com 0 hits em acao=registrar_ciencia (302, percent-encoding, NFD, +, espaço).
    for path in [
        "/eproc/redirect-mutante-plain",
        "/eproc/redirect-mutante-percent",
        "/eproc/redirect-mutante-nfd",
        "/eproc/redirect-mutante-plus",
        "/eproc/controlador.php?acao=registrar_ciencia",
        "/eproc/controlador.php?acao=registrar%20ci%65%CC%82ncia",
        "/eproc/controlador.php?acao=registrar+ciencia",
        "/eproc/controlador.php?acao=registrar_ci%25C3%25AAncia",
    ] {
        let mut jar = CookieJar::new();
        let opts = EprocPortalDiagnosticOptions {
            start_url: Some(format!("{}{path}", server.origin)),
            totp_code: Some(Zeroizing::new(totp_secret.to_string())),
            allow_loopback_http_test: true,
            ..Default::default()
        };
        let violation =
            diagnose_eproc_portal_read_only("trf4-eproc-2g", &client, &mut jar, &opts).unwrap_err();
        let err_txt = format!("{violation:?}");
        assert!(!err_txt.contains(totp_secret));
    }
    assert_eq!(mutating_hits.load(Ordering::SeqCst), 0);

    // 5. Redirect cross-origin com mTLS ativo é bloqueado com 0 hits no segundo servidor.
    let mut jar_cross = CookieJar::new();
    let cross_opts = EprocPortalDiagnosticOptions {
        start_url: Some(format!("{}/start", redirect_cross.origin)),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let cross_out =
        diagnose_eproc_portal_read_only("tjsc-eproc-1g", &client, &mut jar_cross, &cross_opts)
            .unwrap();
    assert_eq!(cross_out.status, EprocDiagnosticStatus::PortalUnavailable);
    assert!(cross_out.detail.contains("cross-origin"));
    assert_eq!(secondary_hits.load(Ordering::SeqCst), 0);

    // Garante que todo portal/alias no registry tem login_path seguro.
    assert_eq!(EPROC_PORTALS.len(), 21);
    assert_eq!(EPROC_LEGACY_PORTAL_ALIASES.len(), 15);
    for portal in EPROC_PORTALS {
        assert!(
            ensure_eproc_read_only_url(portal.login_path).is_ok(),
            "login_path inesperado para {}",
            portal.id
        );
    }
}

#[test]
fn sidecar_loopback_seguranca_pjeoffice_e_domicilio_encadeado() {
    let sidecar_token = "tok-sidecar-wave3-secret-8800";
    let bearer_secret = "bearer-domicilio-efemero-999111";
    let tenant_secret = "tenant-escritorio-sigiloso-777";
    let cnj_dom = make_cnj(401, 2026, "8", "21", "0001");

    // Servidor externo simulado para provar 0 hits em redirect cross-origin.
    let external_hits = Arc::new(AtomicUsize::new(0));
    let ext_bg = external_hits.clone();
    let other_loopback = LocalHttpServer::start_v4(move |_req| {
        ext_bg.fetch_add(1, Ordering::SeqCst);
        SyntheticResponse::ok_json(r#"{"stolen":true}"#)
    });
    let other_origin = other_loopback.origin.clone();

    let sidecar_hits_before_guard = Arc::new(AtomicUsize::new(0));
    let sidecar_pje_hits = sidecar_hits_before_guard.clone();
    let expected_tok = sidecar_token.to_string();
    let sidecar = LocalHttpServer::start_v4(move |req| {
        if req
            .headers
            .get(&SIDECAR_TOKEN_HEADER.to_ascii_lowercase())
            .map(String::as_str)
            != Some(expected_tok.as_str())
        {
            return SyntheticResponse {
                status: 401,
                reason: "Unauthorized",
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: r#"{"error":"unauthorized"}"#.to_string(),
            };
        }
        match req.target.as_str() {
            "/pjeoffice/status" => SyntheticResponse::ok_json(
                json!({ "available": true, "version": "2.5.12-sintetico", "status": "ok" })
                    .to_string(),
            ),
            "/pjeoffice/read-only/fetch" => {
                sidecar_pje_hits.fetch_add(1, Ordering::SeqCst);
                SyntheticResponse::ok_html(
                    "<html><body>Painel PJe TRT4 Sintetico — somente leitura</body></html>",
                )
            }
            "/pjeoffice/redirect-externo" => {
                SyntheticResponse::redirect("http://example.com/roubar-token")
            }
            "/pjeoffice/redirect-outro-servico" => {
                SyntheticResponse::redirect(format!("{other_origin}/roubar-token"))
            }
            "/pjeoffice/grande" => SyntheticResponse::ok_json("x".repeat(4096)),
            "/domicilio/session" => SyntheticResponse::ok_json(
                json!({
                    "accessToken": bearer_secret,
                    "tenantId": tenant_secret,
                    "expiresIn": 300
                })
                .to_string(),
            ),
            "/domicilio/session-expirada" => SyntheticResponse::ok_json(
                json!({
                    "accessToken": bearer_secret,
                    "tenantId": tenant_secret,
                    "expiresAtUnix": 1_000
                })
                .to_string(),
            ),
            _ => SyntheticResponse {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: String::new(),
            },
        }
    });

    // 1. Rejeições fail-closed de host/esquema não-loopback.
    for bad_origin in [
        "http://example.com:8800",
        "http://10.0.0.1:8800",
        "http://0.0.0.0:8800",
        "http://localhost:8800",
        "ws://127.0.0.1:8800",
        "ftp://127.0.0.1:8800",
    ] {
        assert!(
            SidecarConfig::new(bad_origin, sidecar_token).is_err(),
            "deveria rejeitar {bad_origin}"
        );
    }

    let cfg = SidecarConfig::new(&sidecar.origin, sidecar_token)
        .unwrap()
        .with_timeouts(Duration::from_secs(2), Duration::from_secs(3))
        .unwrap()
        .with_max_body_bytes(1024)
        .unwrap();
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains(sidecar_token));
    assert!(cfg_dbg.contains("<redacted>"));

    let sidecar_client = LoopbackSidecarClient::new(cfg).unwrap();
    let client_dbg = format!("{sidecar_client:?}");
    assert!(!client_dbg.contains(sidecar_token));

    // 2. Redirect para fora do loopback e para outra porta loopback são bloqueados (0 hits).
    let ext_redir = sidecar_client
        .execute_sidecar(&atrium_judicial::http::HttpRequest::get(format!(
            "{}/pjeoffice/redirect-externo",
            sidecar.origin
        )))
        .unwrap_err();
    assert_eq!(ext_redir.code, SidecarErrorCode::RedirectBlocked);
    assert!(!format!("{ext_redir:?}").contains(sidecar_token));

    let cross_redir = sidecar_client
        .execute_sidecar(&atrium_judicial::http::HttpRequest::get(format!(
            "{}/pjeoffice/redirect-outro-servico",
            sidecar.origin
        )))
        .unwrap_err();
    assert_eq!(cross_redir.code, SidecarErrorCode::RedirectBlocked);
    assert_eq!(external_hits.load(Ordering::SeqCst), 0);

    // 3. Limite de corpo aplicado.
    let too_big = sidecar_client
        .execute_sidecar(&atrium_judicial::http::HttpRequest::get(format!(
            "{}/pjeoffice/grande",
            sidecar.origin
        )))
        .unwrap_err();
    assert_eq!(too_big.code, SidecarErrorCode::ResponseTooLarge);

    // 4. Health check PJeOffice OK e bloqueio de rota mutante sem contatar o sidecar.
    let health = check_pjeoffice_read_only_health(&sidecar_client, None).unwrap();
    assert!(health.available);
    assert!(health.read_only);
    assert_eq!(health.version.as_deref(), Some("2.5.12-sintetico"));
    let reqs_before_bad_health = sidecar.requests().len();
    let bad_health = check_pjeoffice_read_only_health(
        &sidecar_client,
        Some("/pjeoffice/requisicao?assinar=true"),
    )
    .unwrap_err();
    assert_eq!(bad_health.code, SidecarErrorCode::ReadOnlyViolation);
    assert_eq!(sidecar.requests().len(), reqs_before_bad_health);

    // 5. PJe fetch: rotas confirmadas OK (`expedientes` inclui `pendentes-manifestacao`),
    //    mutações e rotas não confirmadas bloqueadas com 0 hits no sidecar.
    let ok_pje = fetch_pje_via_sidecar_read_only(
        &sidecar_client,
        &PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "expedientes".to_string(),
            query_suffix: Some("pagina=1".to_string()),
            sidecar_path: None,
        },
    )
    .unwrap();
    assert!(ok_pje.read_only);
    assert!(ok_pje.body.contains("somente leitura"));
    let hits_after_ok = sidecar_hits_before_guard.load(Ordering::SeqCst);
    assert_eq!(hits_after_ok, 1);

    for bad_req in [
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "dar_ciencia".to_string(),
            query_suffix: None,
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=registrar%20ci%65%CC%82ncia".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=assinar".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: None,
            sidecar_path: Some("/pjeoffice/sign_doc".to_string()),
        },
    ] {
        let err = fetch_pje_via_sidecar_read_only(&sidecar_client, &bad_req).unwrap_err();
        assert_eq!(err.code, SidecarErrorCode::ReadOnlyViolation);
    }
    assert_eq!(
        sidecar_hits_before_guard.load(Ordering::SeqCst),
        hits_after_ok,
        "nenhuma ação mutante PJe pode alcançar o sidecar"
    );

    // 6. Confirma que o sidecar sempre recebeu X-Sidecar-Token e nunca sofreu spoofing.
    let spoof_resp = sidecar_client
        .execute_sidecar(
            &atrium_judicial::http::HttpRequest::get(format!(
                "{}/pjeoffice/status",
                sidecar.origin
            ))
            .with_header(SIDECAR_TOKEN_HEADER, "token-forjado"),
        )
        .unwrap();
    assert_eq!(spoof_resp.status, 200);
    for recorded in sidecar.requests() {
        assert_eq!(
            recorded
                .headers
                .get(&SIDECAR_TOKEN_HEADER.to_ascii_lowercase())
                .map(String::as_str),
            Some(sidecar_token)
        );
    }

    // 7. Domicílio sidecar: sessão expirada rejeitada antes da API; sessão válida encadeada com Central.
    let dom_api = LocalHttpServer::start_v4(move |req| {
        assert_eq!(req.method, "GET");
        assert!(req
            .headers
            .get("authorization")
            .is_some_and(|v| v == &format!("Bearer {bearer_secret}")));
        assert_eq!(
            req.headers.get("tenantid").map(String::as_str),
            Some(tenant_secret)
        );
        // Garante que X-Sidecar-Token NUNCA vaza para a API do Domicílio.
        assert!(!req.headers.contains_key("x-sidecar-token"));
        SyntheticResponse::ok_json(
            json!({
                "dadosResposta": {
                    "items": [
                        {
                            "numeroComunicacao": "dom-101",
                            "numeroprocessocommascara": cnj_dom,
                            "siglaTribunal": "TJRS",
                            "tipoDocumento": "Intimação",
                            "texto": "Texto sintético sem segredos",
                            "dataDisponibilizacao": "2026-12-18",
                            "dataFinalCiencia": "2026-12-28",
                            "prazo": "2026-12-30"
                        }
                    ],
                    "count": 1,
                    "hasNext": false
                }
            })
            .to_string(),
        )
    });

    let api_client = ConcreteHttpClient::new(
        ConcreteHttpConfig::default()
            .with_allowlist(["127.0.0.1"])
            .allow_loopback_http_for_tests(),
    );

    let full_sidecar_client =
        LoopbackSidecarClient::new(SidecarConfig::new(&sidecar.origin, sidecar_token).unwrap())
            .unwrap();

    let sess =
        acquire_domicilio_sidecar_session(&full_sidecar_client, None, 1_765_000_000, Some(600))
            .unwrap();
    let sess_dbg = format!("{sess:?}");
    assert!(!sess_dbg.contains(bearer_secret));
    assert!(!sess_dbg.contains(tenant_secret));
    assert!(!sess_dbg.contains(sidecar_token));
    assert!(sess.expires_at_unix() <= 1_765_000_600);

    let expired_sidecar = LocalHttpServer::start_v4(move |req| {
        if req.target == "/domicilio/session" {
            SyntheticResponse::ok_json(
                json!({
                    "accessToken": bearer_secret,
                    "tenantId": tenant_secret,
                    "expiresAtUnix": 1_000
                })
                .to_string(),
            )
        } else {
            SyntheticResponse {
                status: 404,
                reason: "Not Found",
                headers: vec![],
                body: String::new(),
            }
        }
    });
    let expired_sidecar_client = LoopbackSidecarClient::new(
        SidecarConfig::new(&expired_sidecar.origin, sidecar_token).unwrap(),
    )
    .unwrap();
    let expired_err =
        acquire_domicilio_sidecar_session(&expired_sidecar_client, None, 1_765_000_000, None)
            .unwrap_err();
    assert_eq!(expired_err.code, SidecarErrorCode::SessionExpired);
    assert!(dom_api.requests().is_empty());

    let allowed_origins = vec![dom_api.origin.clone()];
    let collection = collect_domicilio_via_sidecar_read_only(
        &full_sidecar_client,
        &api_client,
        &DomicilioSidecarCollectOptions {
            session_path: None,
            api_base_url: &format!("{}/api/v1/comunicacao", dom_api.origin),
            allowed_origins: &allowed_origins,
            allow_loopback_http_for_tests: true,
            uf_oab: "RS",
            numero_oab: "12345",
            data_inicio: "2026-12-17",
            data_fim: "2026-12-18",
            max_pages: 2,
            collected_at: "2026-12-19T01:00:00Z",
            now_unix: 1_765_000_000,
            max_session_ttl_secs: Some(600),
        },
    )
    .unwrap();
    assert_eq!(collection.normalized.intimations.len(), 1);
    let item = &collection.normalized.intimations[0];
    assert_eq!(item.notice_deadline_at.as_deref(), Some("2026-12-28"));
    let col_json = serde_json::to_string(&collection).unwrap();
    assert!(!col_json.contains(bearer_secret));
    assert!(!col_json.contains(tenant_secret));
    assert!(!col_json.contains(sidecar_token));

    // 8. IPv6 loopback literal [::1] (se disponível no host local) aceita X-Sidecar-Token.
    if TcpListener::bind("[::1]:0").is_ok() {
        let ipv6_srv = LocalHttpServer::start("[::1]:0", |req| {
            if req
                .headers
                .get(&SIDECAR_TOKEN_HEADER.to_ascii_lowercase())
                .map(String::as_str)
                != Some("tok-ipv6-loopback")
            {
                return SyntheticResponse {
                    status: 401,
                    reason: "Unauthorized",
                    headers: vec![],
                    body: String::new(),
                };
            }
            SyntheticResponse::ok_json(r#"{"available":true,"version":"2.5.12-v6"}"#)
        });
        let v6_client = LoopbackSidecarClient::new(
            SidecarConfig::new(&ipv6_srv.origin, "tok-ipv6-loopback").unwrap(),
        )
        .unwrap();
        let v6_health = check_pjeoffice_read_only_health(&v6_client, None).unwrap();
        assert!(v6_health.available);
        assert_eq!(v6_health.version.as_deref(), Some("2.5.12-v6"));
    }
}

#[test]
fn orquestrador_rodada_mista_deduplica_isola_falhas_e_redige_segredos() {
    let datajud_key = "datajud-api-key-secreta-abc";
    let totp_secret = "482910";
    let sidecar_token = "tok-runner-sidecar-secret-xyz";
    let bearer_secret = "bearer-runner-domicilio-456";
    let tenant_secret = "tenant-runner-office-789";

    let cnj_djen = make_cnj(501, 2026, "8", "21", "0001");
    let cnj_dj = make_cnj(502, 2026, "8", "21", "0001");
    let cnj_dom = make_cnj(503, 2026, "8", "21", "0001");

    // DJEN OK com duplicata intencional entre dois termos.
    let djen_cnj = cnj_djen.clone();
    let djen_srv = LocalHttpServer::start_v4(move |_req| {
        SyntheticResponse::ok_json(
            json!({
                "status": "success",
                "count": 1,
                "items": [{
                    "id": 9001,
                    "numero_processo": djen_cnj.replace(['-', '.'], ""),
                    "siglaTribunal": "TJRS",
                    "tipoComunicacao": "Intimação",
                    "texto": "Publicação sintética DJEN",
                    "data_disponibilizacao": "2026-12-18"
                }]
            })
            .to_string(),
        )
    });

    // DataJud 429 com Retry-After: 30.
    let datajud_srv = LocalHttpServer::start_v4(move |_req| SyntheticResponse {
        status: 429,
        reason: "Too Many Requests",
        headers: vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Retry-After".to_string(), "30".to_string()),
        ],
        body: json!({ "error": format!("rate limited key={datajud_key}") }).to_string(),
    });

    // eproc TRF4 devolve desafio Turnstile CAPTCHA.
    let eproc_srv = LocalHttpServer::start_v4(|_req| {
        SyntheticResponse::ok_html(
            r#"<html><body><div class="cf-turnstile" data-sitekey="x"></div><form></form></body></html>"#,
        )
    });

    // Sidecar loopback serve PJeOffice health/fetch e sessão Domicílio.
    let sidecar_srv = LocalHttpServer::start_v4(move |req| match req.target.as_str() {
        "/pjeoffice/status" => SyntheticResponse::ok_json(
            json!({ "available": true, "version": "2.5.12", "status": "ok" }).to_string(),
        ),
        "/pjeoffice/read-only/fetch" => {
            SyntheticResponse::ok_html("<html><body>Painel PJe OK</body></html>")
        }
        "/domicilio/session" => SyntheticResponse::ok_json(
            json!({
                "accessToken": bearer_secret,
                "tenantId": tenant_secret,
                "expiresIn": 300
            })
            .to_string(),
        ),
        _ => SyntheticResponse {
            status: 404,
            reason: "Not Found",
            headers: vec![],
            body: String::new(),
        },
    });

    // Domicílio API OK com duplicata na mesma página.
    let dom_srv = LocalHttpServer::start_v4(move |_req| {
        SyntheticResponse::ok_json(
            json!({
                "dadosResposta": {
                    "items": [
                        {
                            "numeroComunicacao": "dom-dup-1",
                            "numeroprocessocommascara": cnj_dom,
                            "siglaTribunal": "TJRS",
                            "tipoDocumento": "Intimação",
                            "texto": "Conteúdo sintético",
                            "dataDisponibilizacao": "2026-12-18"
                        },
                        {
                            "numeroComunicacao": "dom-dup-1",
                            "numeroprocessocommascara": cnj_dom,
                            "siglaTribunal": "TJRS",
                            "tipoDocumento": "Intimação",
                            "texto": "Conteúdo sintético",
                            "dataDisponibilizacao": "2026-12-18"
                        }
                    ],
                    "count": 2,
                    "hasNext": false
                }
            })
            .to_string(),
        )
    });

    let http_client = ConcreteHttpClient::new(
        ConcreteHttpConfig::default()
            .with_allowlist(["127.0.0.1"])
            .allow_loopback_http_for_tests()
            .with_max_retries_zero(),
    );
    let sidecar_client =
        LoopbackSidecarClient::new(SidecarConfig::new(&sidecar_srv.origin, sidecar_token).unwrap())
            .unwrap();
    let mut eproc_jar = CookieJar::new();

    let end_date = DateOnly::parse_iso("2026-12-18").unwrap();
    let mut plan = CollectionRoundPlan::new(
        "ws-escritorio-a",
        "round-001",
        "2026-12-19T01:20:00Z",
        end_date,
        1_765_000_000,
    );
    plan.sources = vec![
        CollectorSourceConfig::Djen(DjenRoundSource {
            endpoint: Some(format!("{}/api/v1/comunicacao", djen_srv.origin)),
            terms: vec![
                DjenWorkspaceTerm::oab("t1", "11111", "RS"),
                DjenWorkspaceTerm::oab("t2", "22222", "RS"),
            ],
            marker: Some(DjenMarker {
                initial_capture_completed_at: Some("2026-12-18T00:00:00Z".to_string()),
                last_successful_sync_at: Some("2026-12-18T00:00:00Z".to_string()),
                term_cursor: Some(0),
            }),
            options: DjenWorkspaceCollectionOptions {
                page_size: 10,
                max_pages: 1,
                fetch_options: DjenFetchOptions {
                    max_attempts: 1,
                    allow_loopback_http_test: true,
                    ..DjenFetchOptions::default()
                },
                ..DjenWorkspaceCollectionOptions::new(end_date, "2026-12-19T01:20:00Z")
            },
        }),
        CollectorSourceConfig::Datajud(DataJudRoundSource {
            api_base: Some(datajud_srv.origin.clone()),
            key_page_url: None,
            allow_loopback_http_for_tests: true,
            numbers: vec![cnj_dj],
            api_key: Zeroizing::new(datajud_key.to_string()),
            options: DataJudBatchOptions {
                search_options: DataJudSearchOptions {
                    max_attempts: 1,
                    ..DataJudSearchOptions::default()
                },
                ..DataJudBatchOptions::default()
            },
        }),
        CollectorSourceConfig::Eproc(EprocRoundSource {
            portal_id: "trf4-eproc-2g".to_string(),
            options: EprocPortalDiagnosticOptions {
                start_url: Some(format!(
                    "{}/eproc/externo_controlador.php?acao=SSO/login",
                    eproc_srv.origin
                )),
                totp_code: Some(Zeroizing::new(totp_secret.to_string())),
                allow_loopback_http_test: true,
                ..Default::default()
            },
        }),
        CollectorSourceConfig::PjeSidecar(PjeSidecarRoundSource {
            portal_id: "pje-trt4-1g".to_string(),
            routes: vec![
                PjeSidecarFetchRequest {
                    portal_id: "pje-trt4-1g".to_string(),
                    route_key: "panel".to_string(),
                    query_suffix: None,
                    sidecar_path: None,
                },
                PjeSidecarFetchRequest {
                    portal_id: "pje-trt4-1g".to_string(),
                    route_key: "panel".to_string(),
                    query_suffix: None,
                    sidecar_path: None,
                },
                PjeSidecarFetchRequest {
                    portal_id: "pje-trt4-1g".to_string(),
                    route_key: "dar_ciencia".to_string(),
                    query_suffix: None,
                    sidecar_path: None,
                },
            ],
            check_health_first: true,
            health_path: None,
        }),
        CollectorSourceConfig::DomicilioSidecar(DomicilioSidecarRoundSource {
            session_path: None,
            api_base_url: format!("{}/api/v1/comunicacao", dom_srv.origin),
            allowed_origins: vec![dom_srv.origin.clone()],
            allow_loopback_http_for_tests: true,
            uf_oab: "RS".to_string(),
            numero_oab: "11111".to_string(),
            data_inicio: "2026-12-17".to_string(),
            data_fim: "2026-12-18".to_string(),
            max_pages: 1,
            max_session_ttl_secs: Some(300),
        }),
    ];

    let plan_dbg = format!("{plan:?}");
    assert!(!plan_dbg.contains(datajud_key));
    assert!(!plan_dbg.contains(totp_secret));

    let mut clients = CollectionRoundClients {
        djen: Some(&http_client),
        datajud: Some(&http_client),
        eproc: Some((&http_client, &mut eproc_jar)),
        pje_sidecar: Some(&sidecar_client),
        domicilio_sidecar: Some((&sidecar_client, &http_client)),
    };

    let report = run_read_only_collection_round(&plan, &mut clients);

    assert!(report.read_only);
    assert!(report.partial);
    assert!(!report.budget_exhausted);
    assert_eq!(report.workspace_id, "ws-escritorio-a");
    assert_eq!(report.djen_communications.len(), 1);
    assert!(report.datajud_hits.is_empty());
    assert_eq!(report.pje_routes.len(), 1);
    assert_eq!(report.domicilio_intimations.len(), 1);
    assert_eq!(report.total_items_collected, 3);
    assert!(report.total_duplicates_skipped >= 2);
    assert_eq!(report.retry_after_seconds, Some(30));

    let dj_fail = report
        .failed_sources
        .iter()
        .find(|f| f.source == CollectorSourceKind::Datajud)
        .expect("DataJud 429 registrado");
    assert_eq!(dj_fail.status, CollectorSourceStatus::RateLimited);
    assert_eq!(dj_fail.status_code, Some(429));
    assert_eq!(dj_fail.retry_after_seconds, Some(30));
    assert!(dj_fail.retryable);

    let eproc_fail = report
        .failed_sources
        .iter()
        .find(|f| f.source == CollectorSourceKind::Eproc)
        .expect("eproc CAPTCHA registrado");
    assert_eq!(eproc_fail.status, CollectorSourceStatus::CaptchaRequired);
    assert!(!eproc_fail.retryable);
    assert_eq!(
        report.eproc_outcomes[0].captcha_type,
        Some(CaptchaType::Turnstile)
    );

    let pje_fail = report
        .failed_sources
        .iter()
        .find(|f| f.source == CollectorSourceKind::PjeSidecar)
        .expect("PJe mutante bloqueado");
    assert_eq!(pje_fail.status, CollectorSourceStatus::ReadOnlyBlocked);
    assert!(!pje_fail.retryable);

    let report_json = serde_json::to_string(&report).unwrap();
    for secret in [
        datajud_key,
        totp_secret,
        sidecar_token,
        bearer_secret,
        tenant_secret,
    ] {
        assert!(!report_json.contains(secret), "relatório vazou segredo");
    }

    // Orçamento de tempo zerado interrompe imediatamente com BudgetExhausted.
    let mut zero_plan = CollectionRoundPlan::new(
        "ws-escritorio-b",
        "round-002",
        "2026-12-19T01:25:00Z",
        end_date,
        1_765_000_000,
    );
    zero_plan.max_duration = Duration::ZERO;
    zero_plan
        .sources
        .push(CollectorSourceConfig::Djen(DjenRoundSource {
            endpoint: Some(format!("{}/api/v1/comunicacao", djen_srv.origin)),
            terms: vec![DjenWorkspaceTerm::oab("t1", "11111", "RS")],
            marker: None,
            options: DjenWorkspaceCollectionOptions::new(end_date, "2026-12-19T01:25:00Z"),
        }));
    let mut empty_clients = CollectionRoundClients::default();
    let zero_report = run_read_only_collection_round(&zero_plan, &mut empty_clients);
    assert!(zero_report.budget_exhausted);
    assert_eq!(
        zero_report.source_results[0].status,
        CollectorSourceStatus::BudgetExhausted
    );

    // Orçamento global de itens trunca sem falhar e mantém read_only = true.
    let mut cap_plan = CollectionRoundPlan::new(
        "ws-escritorio-c",
        "round-003",
        "2026-12-19T01:26:00Z",
        end_date,
        1_765_000_000,
    );
    cap_plan.max_total_items = 1;
    cap_plan.sources = vec![
        CollectorSourceConfig::Djen(DjenRoundSource {
            endpoint: Some(format!("{}/api/v1/comunicacao", djen_srv.origin)),
            terms: vec![DjenWorkspaceTerm::oab("t1", "11111", "RS")],
            marker: Some(DjenMarker {
                initial_capture_completed_at: Some("2026-12-18T00:00:00Z".to_string()),
                last_successful_sync_at: Some("2026-12-18T00:00:00Z".to_string()),
                term_cursor: Some(0),
            }),
            options: DjenWorkspaceCollectionOptions {
                page_size: 10,
                max_pages: 1,
                fetch_options: DjenFetchOptions {
                    max_attempts: 1,
                    allow_loopback_http_test: true,
                    ..DjenFetchOptions::default()
                },
                ..DjenWorkspaceCollectionOptions::new(end_date, "2026-12-19T01:26:00Z")
            },
        }),
        CollectorSourceConfig::DomicilioSidecar(DomicilioSidecarRoundSource {
            session_path: None,
            api_base_url: format!("{}/api/v1/comunicacao", dom_srv.origin),
            allowed_origins: vec![dom_srv.origin.clone()],
            allow_loopback_http_for_tests: true,
            uf_oab: "RS".to_string(),
            numero_oab: "11111".to_string(),
            data_inicio: "2026-12-17".to_string(),
            data_fim: "2026-12-18".to_string(),
            max_pages: 1,
            max_session_ttl_secs: Some(300),
        }),
    ];
    let mut cap_clients = CollectionRoundClients {
        djen: Some(&http_client),
        domicilio_sidecar: Some((&sidecar_client, &http_client)),
        ..CollectionRoundClients::default()
    };
    let cap_report = run_read_only_collection_round(&cap_plan, &mut cap_clients);
    assert!(cap_report.read_only);
    assert!(cap_report.truncated_by_item_limit);
    assert_eq!(cap_report.total_items_collected, 1);
    assert_eq!(
        cap_report.source_results[1].status,
        CollectorSourceStatus::Skipped
    );
}

trait ConfigExt {
    fn with_max_retries_zero(self) -> Self;
}

impl ConfigExt for ConcreteHttpConfig {
    fn with_max_retries_zero(mut self) -> Self {
        self.max_retries = 0;
        self
    }
}

#[test]
#[ignore = "executado em subprocesso isolado por b1_sidecar_ignora_proxy_de_ambiente_sem_vazar_token"]
fn b1_proxy_helper_subprocess() {
    let sidecar_origin = std::env::var("ATRIUM_TEST_SIDECAR_ORIGIN").unwrap();
    let token = std::env::var("ATRIUM_TEST_SIDECAR_TOKEN").unwrap();
    let client =
        LoopbackSidecarClient::new(SidecarConfig::new(&sidecar_origin, &token).unwrap()).unwrap();
    let health = check_pjeoffice_read_only_health(&client, None).unwrap();
    assert!(health.available);
    assert!(health.read_only);
}

#[test]
fn b1_sidecar_ignora_proxy_de_ambiente_sem_vazar_token() {
    let token = "tok-b1-no-proxy-leak-987654";
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_bg = proxy_hits.clone();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy falso");
    proxy_listener.set_nonblocking(true).unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let stop_proxy = Arc::new(AtomicBool::new(false));
    let stop_bg = stop_proxy.clone();
    let proxy_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match proxy_listener.accept() {
                Ok((mut stream, _)) => {
                    proxy_bg.fetch_add(1, Ordering::SeqCst);
                    let _ =
                        stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let sidecar_hits = Arc::new(AtomicUsize::new(0));
    let sidecar_bg = sidecar_hits.clone();
    let expected_tok = token.to_string();
    let sidecar = LocalHttpServer::start_v4(move |req| {
        if req
            .headers
            .get(&SIDECAR_TOKEN_HEADER.to_ascii_lowercase())
            .map(String::as_str)
            != Some(expected_tok.as_str())
        {
            return SyntheticResponse {
                status: 401,
                reason: "Unauthorized",
                headers: vec![],
                body: String::new(),
            };
        }
        sidecar_bg.fetch_add(1, Ordering::SeqCst);
        SyntheticResponse::ok_json(r#"{"available":true,"version":"2.5.12-direct"}"#)
    });

    let exe = std::env::current_exe().unwrap();
    let proxy_url = format!("http://{proxy_addr}");
    let status = std::process::Command::new(exe)
        .args(["--ignored", "--exact", "b1_proxy_helper_subprocess"])
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("ATRIUM_TEST_SIDECAR_ORIGIN", &sidecar.origin)
        .env("ATRIUM_TEST_SIDECAR_TOKEN", token)
        .status()
        .expect("executar subprocesso proxy");

    stop_proxy.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(proxy_addr);
    let _ = proxy_thread.join();

    assert!(
        status.success(),
        "subprocesso deveria conectar direto ao sidecar"
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "proxy externo jamais pode receber tráfego loopback"
    );
    assert_eq!(sidecar_hits.load(Ordering::SeqCst), 1);
}

#[test]
#[ignore = "executado em subprocesso isolado por i1_concrete_http_client_ignora_proxy_de_ambiente"]
fn i1_concrete_http_proxy_helper_subprocess() {
    use atrium_judicial::http::{ConcreteHttpClient, ConcreteHttpConfig, HttpClient, HttpRequest};

    let target_origin = std::env::var("ATRIUM_TEST_TARGET_ORIGIN").unwrap();
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_max_retries_zero();
    cfg.allow_insecure_loopback = true;
    let client = ConcreteHttpClient::try_new(cfg).unwrap();
    let req = HttpRequest::get(format!("{target_origin}/ok"))
        .with_header("Authorization", "Bearer tok-i1-never-leak-to-proxy");
    let resp = client.execute(&req).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, "direct-ok");
}

#[test]
fn i1_concrete_http_client_ignora_proxy_de_ambiente() {
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_bg = proxy_hits.clone();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy armadilha");
    proxy_listener.set_nonblocking(true).unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let stop_proxy = Arc::new(AtomicBool::new(false));
    let stop_bg = stop_proxy.clone();
    let proxy_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match proxy_listener.accept() {
                Ok((mut stream, _)) => {
                    proxy_bg.fetch_add(1, Ordering::SeqCst);
                    let _ =
                        stream.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let target_hits = Arc::new(AtomicUsize::new(0));
    let target_bg = target_hits.clone();
    let target = LocalHttpServer::start_v4(move |_req| {
        target_bg.fetch_add(1, Ordering::SeqCst);
        SyntheticResponse {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".to_string(), "text/plain".to_string())],
            body: "direct-ok".to_string(),
        }
    });

    let exe = std::env::current_exe().unwrap();
    let proxy_url = format!("http://{proxy_addr}");
    let status = std::process::Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "i1_concrete_http_proxy_helper_subprocess",
        ])
        .env("HTTP_PROXY", &proxy_url)
        .env("HTTPS_PROXY", &proxy_url)
        .env("ALL_PROXY", &proxy_url)
        .env("http_proxy", &proxy_url)
        .env("https_proxy", &proxy_url)
        .env("all_proxy", &proxy_url)
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .env("ATRIUM_TEST_TARGET_ORIGIN", &target.origin)
        .status()
        .expect("executar subprocesso proxy ConcreteHttpClient");

    stop_proxy.store(true, Ordering::Relaxed);
    let _ = TcpStream::connect(proxy_addr);
    let _ = proxy_thread.join();

    assert!(
        status.success(),
        "ConcreteHttpClient deveria ignorar proxy de ambiente e conectar direto ao destino"
    );
    assert_eq!(
        proxy_hits.load(Ordering::SeqCst),
        0,
        "proxy de ambiente jamais pode interceptar ConcreteHttpClient"
    );
    assert_eq!(target_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn b2_sidecar_bloqueia_bypasses_mutacao_encoding_nfd_nulo_e_caminho_arbitrario() {
    let token = "tok-b2-guard-secret";
    let sidecar_hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = sidecar_hits.clone();
    let sidecar = LocalHttpServer::start_v4(move |_req| {
        hits_bg.fetch_add(1, Ordering::SeqCst);
        SyntheticResponse::ok_json(r#"{"should":"never-hit"}"#)
    });
    let client =
        LoopbackSidecarClient::new(SidecarConfig::new(&sidecar.origin, token).unwrap()).unwrap();

    // Health-check: caminhos mutantes, traversal, %00, query e fora da allowlist.
    for bad_health in [
        "/pjeoffice/sign_pdf",
        "/pjeoffice/executar_tarefa",
        "/pjeoffice/pje_requisicao",
        "/pjeoffice/signHash",
        "/pjeoffice/status?x=1",
        "/pjeoffice/outro",
        "/pjeoffice/../secret",
        "/pjeoffice/%2e%2e/status",
        "/pjeoffice/status%00",
    ] {
        let err = check_pjeoffice_read_only_health(&client, Some(bad_health)).unwrap_err();
        assert_eq!(
            err.code,
            SidecarErrorCode::ReadOnlyViolation,
            "health deveria bloquear {bad_health}"
        );
    }

    // Fetch PJe via sidecar: snake_case, camelCase, %5F, NFD+_, duplo encoding, %00 e paths arbitrários.
    for bad_req in [
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=sign%5Fhash".to_string()),
            sidecar_path: Some("/pjeoffice/executar_tarefa".to_string()),
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=sign%5Fhash".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=requisic%61%CC%83o_pje".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=submitForm".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=manifesta%25C3%25A7%25C3%25B5es".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: Some("acao=ci%00encia".to_string()),
            sidecar_path: None,
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: None,
            sidecar_path: Some("/pjeoffice/custom/arbitrary".to_string()),
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: None,
            sidecar_path: Some("/pjeoffice/read-only/fetch?extra=1".to_string()),
        },
        PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: None,
            sidecar_path: Some("/pjeoffice/read-only/../status".to_string()),
        },
    ] {
        let err = fetch_pje_via_sidecar_read_only(&client, &bad_req).unwrap_err();
        assert!(err.is_read_only_violation(), "deveria bloquear {bad_req:?}");
        assert_eq!(err.code, SidecarErrorCode::ReadOnlyViolation);
    }

    // I-4: rota não confirmada também é classificada como violação read-only.
    let unconfirmed = fetch_pje_via_sidecar_read_only(
        &client,
        &PjeSidecarFetchRequest {
            portal_id: "pje-tjmt-1g".to_string(),
            route_key: "acervo".to_string(),
            query_suffix: None,
            sidecar_path: None,
        },
    )
    .unwrap_err();
    assert_eq!(unconfirmed.code, SidecarErrorCode::RouteNotConfirmed);
    assert!(unconfirmed.is_read_only_violation());

    // Sessão Domicílio fora da allowlist também falha com 0 hits.
    for bad_session in [
        "/domicilio/session-expirada",
        "/domicilio/outro",
        "/domicilio/../session",
    ] {
        let err =
            acquire_domicilio_sidecar_session(&client, Some(bad_session), 1_765_000_000, None)
                .unwrap_err();
        assert_eq!(err.code, SidecarErrorCode::ReadOnlyViolation);
    }

    // Validador puro também bloqueia os vetores diretos.
    for q in [
        "acao=requisic%61%CC%83o_pje",
        "acao=submitForm",
        "acao=manifesta%25C3%25A7%25C3%25B5es",
        "acao=ci%00encia",
    ] {
        let err =
            validate_pje_sidecar_read_only_request("pje-trt4-1g", "panel", "GET", Some(q), "")
                .unwrap_err();
        assert_eq!(err.code, SidecarErrorCode::ReadOnlyViolation, "query {q}");
    }

    assert_eq!(
        sidecar_hits.load(Ordering::SeqCst),
        0,
        "nenhum payload proibido pode atingir o sidecar"
    );
}

#[test]
fn b3_redige_segredos_em_items_brutos_domicilio_e_todos_campos_relatorio() {
    let sidecar_token = "tok-b3-sidecar-echo-112233";
    let bearer_secret = "bearer-b3-echo/token+445566";
    let bearer_encoded = atrium_judicial::http::percent_encode_component(bearer_secret);
    let tenant_secret = "tenant-b3-echo-778899";
    let datajud_key = "datajud-b3-key-secret-0011";
    let cnj_dom = make_cnj(701, 2026, "8", "21", "0001");
    let cnj_djen = make_cnj(702, 2026, "8", "21", "0001");
    let cnj_eproc = make_cnj(703, 2026, "4", "04", "0000");

    let sidecar = LocalHttpServer::start_v4(move |req| match req.target.as_str() {
        "/domicilio/session" => SyntheticResponse::ok_json(
            json!({
                "accessToken": bearer_secret,
                "tenantId": tenant_secret,
                "expiresIn": 300
            })
            .to_string(),
        ),
        _ => SyntheticResponse {
            status: 404,
            reason: "Not Found",
            headers: vec![],
            body: String::new(),
        },
    });

    let bearer_encoded_srv = bearer_encoded.clone();
    let dom_api = LocalHttpServer::start_v4(move |_req| {
        let mut item = serde_json::Map::new();
        item.insert(
            "numeroComunicacao".to_string(),
            json!(format!("ext-{tenant_secret}")),
        );
        item.insert("numeroprocessocommascara".to_string(), json!(cnj_dom));
        item.insert(
            "siglaTribunal".to_string(),
            json!(format!("TJRS-{sidecar_token}")),
        );
        item.insert(
            "tipoDocumento".to_string(),
            json!(format!("Intimação {bearer_secret}")),
        );
        item.insert(
            "texto".to_string(),
            json!(format!("Corpo {bearer_encoded_srv} {tenant_secret}")),
        );
        item.insert("dataDisponibilizacao".to_string(), json!("2026-12-18"));
        item.insert(
            "link".to_string(),
            json!(format!("https://portal.test/doc?k={bearer_encoded_srv}")),
        );
        item.insert(
            "meio".to_string(),
            json!(format!("eletronico-{sidecar_token}")),
        );
        item.insert(
            "status".to_string(),
            json!(format!("pendente-{tenant_secret}")),
        );
        item.insert(
            format!("chave-{bearer_secret}"),
            json!({ "nested": format!("eco-{sidecar_token}-{tenant_secret}") }),
        );
        item.insert(
            "destinatarioadvogados".to_string(),
            json!([{
                "advogado": {
                    "nome": format!("Adv {bearer_secret}"),
                    "numero_oab": format!("OAB-{tenant_secret}"),
                    "uf_oab": "RS"
                }
            }]),
        );
        SyntheticResponse::ok_json(
            json!({
                "dadosResposta": {
                    "items": [item],
                    "count": 1,
                    "hasNext": false
                }
            })
            .to_string(),
        )
    });

    let djen_srv = LocalHttpServer::start_v4(move |_req| {
        SyntheticResponse::ok_json(
            json!({
                "status": "success",
                "count": 1,
                "items": [{
                    "id": 9100,
                    "numero_processo": cnj_djen.replace(['-', '.'], ""),
                    "siglaTribunal": "TJRS",
                    "tipoComunicacao": "Intimação",
                    "texto": format!("Eco DJEN {datajud_key} {sidecar_token}"),
                    "data_disponibilizacao": "2026-12-18"
                }]
            })
            .to_string(),
        )
    });

    let eproc_srv = LocalHttpServer::start_v4(move |_req| {
        SyntheticResponse::ok_html(format!(
            r#"<html><head><title>Painel do Advogado {datajud_key} {sidecar_token}</title></head><body><a href="controlador.php?acao=sair">Sair do sistema</a><table id="tblProcessos"><tr><td>{cnj_eproc}</td></tr></table></body></html>"#
        ))
    });

    let sidecar_client =
        LoopbackSidecarClient::new(SidecarConfig::new(&sidecar.origin, sidecar_token).unwrap())
            .unwrap();
    let http_client = ConcreteHttpClient::new(
        ConcreteHttpConfig::default()
            .with_allowlist(["127.0.0.1"])
            .allow_loopback_http_for_tests()
            .with_max_retries_zero(),
    );
    let allowed = vec![dom_api.origin.clone()];

    // 1. Verifica DomicilioCentralCollection diretamente (items brutos + normalized.intimations).
    let collection = collect_domicilio_via_sidecar_read_only(
        &sidecar_client,
        &http_client,
        &DomicilioSidecarCollectOptions {
            session_path: None,
            api_base_url: &format!("{}/api/v1/comunicacao", dom_api.origin),
            allowed_origins: &allowed,
            allow_loopback_http_for_tests: true,
            uf_oab: "RS",
            numero_oab: "11111",
            data_inicio: "2026-12-17",
            data_fim: "2026-12-18",
            max_pages: 1,
            collected_at: "2026-12-19T02:00:00Z",
            now_unix: 1_765_000_000,
            max_session_ttl_secs: Some(300),
        },
    )
    .unwrap();
    let col_json = serde_json::to_string(&collection).unwrap();
    for secret in [
        sidecar_token,
        bearer_secret,
        bearer_encoded.as_str(),
        tenant_secret,
    ] {
        assert!(
            !col_json.contains(secret),
            "DomicilioCentralCollection vazou {secret}"
        );
    }

    // 2. Verifica CollectionRoundReport (S-4: panel_title, DJEN texto, Domicílio completo).
    let end_date = DateOnly::parse_iso("2026-12-18").unwrap();
    let mut plan = CollectionRoundPlan::new(
        "ws-b3",
        "round-b3",
        "2026-12-19T02:00:00Z",
        end_date,
        1_765_000_000,
    );
    plan.sources = vec![
        CollectorSourceConfig::Djen(DjenRoundSource {
            endpoint: Some(format!("{}/api/v1/comunicacao", djen_srv.origin)),
            terms: vec![DjenWorkspaceTerm::oab("t1", "11111", "RS")],
            marker: None,
            options: DjenWorkspaceCollectionOptions {
                page_size: 10,
                max_pages: 1,
                fetch_options: DjenFetchOptions {
                    max_attempts: 1,
                    allow_loopback_http_test: true,
                    ..DjenFetchOptions::default()
                },
                ..DjenWorkspaceCollectionOptions::new(end_date, "2026-12-19T02:00:00Z")
            },
        }),
        CollectorSourceConfig::Datajud(DataJudRoundSource {
            api_base: Some("http://127.0.0.1:1".to_string()),
            key_page_url: None,
            allow_loopback_http_for_tests: true,
            numbers: vec![],
            api_key: Zeroizing::new(datajud_key.to_string()),
            options: DataJudBatchOptions::default(),
        }),
        CollectorSourceConfig::Eproc(EprocRoundSource {
            portal_id: "trf4-eproc-2g".to_string(),
            options: EprocPortalDiagnosticOptions {
                start_url: Some(format!(
                    "{}/eproc/externo_controlador.php?acao=SSO/login",
                    eproc_srv.origin
                )),
                allow_loopback_http_test: true,
                ..Default::default()
            },
        }),
        CollectorSourceConfig::DomicilioSidecar(DomicilioSidecarRoundSource {
            session_path: None,
            api_base_url: format!("{}/api/v1/comunicacao", dom_api.origin),
            allowed_origins: allowed,
            allow_loopback_http_for_tests: true,
            uf_oab: "RS".to_string(),
            numero_oab: "11111".to_string(),
            data_inicio: "2026-12-17".to_string(),
            data_fim: "2026-12-18".to_string(),
            max_pages: 1,
            max_session_ttl_secs: Some(300),
        }),
    ];
    let mut eproc_jar = CookieJar::new();
    let mut clients = CollectionRoundClients {
        djen: Some(&http_client),
        datajud: Some(&http_client),
        eproc: Some((&http_client, &mut eproc_jar)),
        pje_sidecar: None,
        domicilio_sidecar: Some((&sidecar_client, &http_client)),
    };
    let report = run_read_only_collection_round(&plan, &mut clients);
    let report_json = serde_json::to_string(&report).unwrap();
    for secret in [
        sidecar_token,
        bearer_secret,
        bearer_encoded.as_str(),
        tenant_secret,
        datajud_key,
    ] {
        assert!(
            !report_json.contains(secret),
            "CollectionRoundReport vazou {secret}"
        );
    }
}

#[test]
fn b4_e_i1_i5_marcador_djen_status_honesto_retryable_e_end_date() {
    let end_date = DateOnly::parse_iso("2026-12-18").unwrap();
    let cnj_a = make_cnj(801, 2026, "8", "21", "0001");
    let cnj_b = make_cnj(802, 2026, "8", "21", "0001");
    let cnj_c = make_cnj(803, 2026, "8", "21", "0001");

    // B-4: DJEN retorna 2 itens; max_total_items = 1 não pode avançar next_djen_marker.
    let djen_two = LocalHttpServer::start_v4(move |_req| {
        SyntheticResponse::ok_json(
            json!({
                "status": "success",
                "count": 2,
                "items": [
                    {
                        "id": 9201,
                        "numero_processo": cnj_a.replace(['-', '.'], ""),
                        "siglaTribunal": "TJRS",
                        "tipoComunicacao": "Intimação",
                        "texto": "Item 1",
                        "data_disponibilizacao": "2026-12-18"
                    },
                    {
                        "id": 9202,
                        "numero_processo": cnj_b.replace(['-', '.'], ""),
                        "siglaTribunal": "TJRS",
                        "tipoComunicacao": "Intimação",
                        "texto": "Item 2",
                        "data_disponibilizacao": "2026-12-18"
                    }
                ]
            })
            .to_string(),
        )
    });

    let http_client = ConcreteHttpClient::new(
        ConcreteHttpConfig::default()
            .with_allowlist(["127.0.0.1"])
            .allow_loopback_http_for_tests()
            .with_max_retries_zero(),
    );

    let mut trunc_plan = CollectionRoundPlan::new(
        "ws-b4",
        "round-b4",
        "2026-12-19T02:10:00Z",
        end_date,
        1_765_000_000,
    );
    trunc_plan.max_total_items = 1;
    trunc_plan.sources = vec![CollectorSourceConfig::Djen(DjenRoundSource {
        endpoint: Some(format!("{}/api/v1/comunicacao", djen_two.origin)),
        terms: vec![DjenWorkspaceTerm::oab("t1", "11111", "RS")],
        marker: None,
        options: DjenWorkspaceCollectionOptions {
            page_size: 10,
            max_pages: 1,
            fetch_options: DjenFetchOptions {
                max_attempts: 1,
                allow_loopback_http_test: true,
                ..DjenFetchOptions::default()
            },
            ..DjenWorkspaceCollectionOptions::new(end_date, "2026-12-19T02:10:00Z")
        },
    })];
    let mut clients = CollectionRoundClients {
        djen: Some(&http_client),
        ..CollectionRoundClients::default()
    };
    let trunc_report = run_read_only_collection_round(&trunc_plan, &mut clients);
    assert!(trunc_report.truncated_by_item_limit);
    assert_eq!(trunc_report.djen_communications.len(), 1);
    assert_eq!(
        trunc_report.source_results[0].status,
        CollectorSourceStatus::Partial
    );
    assert!(
        trunc_report.source_results[0].next_djen_marker.is_none(),
        "captura inicial truncada jamais pode concluir o marcador DJEN"
    );

    // B-4 (com marcador prévio) + I-5 (end_date divergente preserva marcador).
    let prev_marker = DjenMarker {
        initial_capture_completed_at: None,
        last_successful_sync_at: Some("2026-12-17T00:00:00Z".to_string()),
        term_cursor: Some(1),
    };
    let mut mismatch_plan = CollectionRoundPlan::new(
        "ws-i5",
        "round-i5",
        "2026-12-19T02:12:00Z",
        end_date,
        1_765_000_000,
    );
    mismatch_plan.sources = vec![CollectorSourceConfig::Djen(DjenRoundSource {
        endpoint: Some(format!("{}/api/v1/comunicacao", djen_two.origin)),
        terms: vec![DjenWorkspaceTerm::oab("t1", "11111", "RS")],
        marker: Some(prev_marker.clone()),
        options: DjenWorkspaceCollectionOptions::new(
            DateOnly::parse_iso("2026-12-17").unwrap(),
            "2026-12-19T02:12:00Z",
        ),
    })];
    let mismatch_report = run_read_only_collection_round(&mismatch_plan, &mut clients);
    assert_eq!(
        mismatch_report.failed_sources[0].code,
        "DJEN_END_DATE_MISMATCH"
    );
    assert_eq!(
        mismatch_report.source_results[0].next_djen_marker,
        Some(prev_marker)
    );

    // I-1: DJEN com resposta acima do limite de tamanho ("limite") não vira 429 RateLimited.
    let mut small_cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests()
        .with_max_retries_zero();
    small_cfg.max_body_bytes = 32;
    let small_client = ConcreteHttpClient::new(small_cfg);
    let mut i1_plan = CollectionRoundPlan::new(
        "ws-i1",
        "round-i1",
        "2026-12-19T02:13:00Z",
        end_date,
        1_765_000_000,
    );
    i1_plan.sources = vec![CollectorSourceConfig::Djen(DjenRoundSource {
        endpoint: Some(format!("{}/api/v1/comunicacao", djen_two.origin)),
        terms: vec![DjenWorkspaceTerm::oab("t1", "11111", "RS")],
        marker: None,
        options: DjenWorkspaceCollectionOptions {
            page_size: 10,
            max_pages: 1,
            fetch_options: DjenFetchOptions {
                max_attempts: 1,
                allow_loopback_http_test: true,
                ..DjenFetchOptions::default()
            },
            ..DjenWorkspaceCollectionOptions::new(end_date, "2026-12-19T02:13:00Z")
        },
    })];
    let mut i1_clients = CollectionRoundClients {
        djen: Some(&small_client),
        ..CollectionRoundClients::default()
    };
    let i1_report = run_read_only_collection_round(&i1_plan, &mut i1_clients);
    assert_eq!(
        i1_report.source_results[0].status,
        CollectorSourceStatus::Unavailable
    );
    assert_ne!(i1_report.source_results[0].status_code, Some(429));

    // I-2 (portal_id divergente + orçamento vencido após health-check) & I-3 (503 retryable + DOMICILIO_NETWORK).
    let sidecar_token = "tok-i2-i3-secret";
    let pje_hits = Arc::new(AtomicUsize::new(0));
    let pje_bg = pje_hits.clone();
    let sidecar_503 = LocalHttpServer::start_v4(move |req| match req.target.as_str() {
        "/pjeoffice/status" => {
            thread::sleep(Duration::from_millis(80));
            SyntheticResponse::ok_json(r#"{"available":true,"version":"2.5.12"}"#)
        }
        "/pjeoffice/read-only/fetch" => {
            pje_bg.fetch_add(1, Ordering::SeqCst);
            SyntheticResponse {
                status: 503,
                reason: "Service Unavailable",
                headers: vec![],
                body: String::new(),
            }
        }
        "/domicilio/session" => SyntheticResponse::ok_json(
            json!({
                "accessToken": "bearer-i3-net",
                "tenantId": "tenant-i3-net",
                "expiresIn": 300
            })
            .to_string(),
        ),
        _ => SyntheticResponse {
            status: 404,
            reason: "Not Found",
            headers: vec![],
            body: String::new(),
        },
    });
    let sc_503 =
        LoopbackSidecarClient::new(SidecarConfig::new(&sidecar_503.origin, sidecar_token).unwrap())
            .unwrap();

    let mut i2_budget_plan = CollectionRoundPlan::new(
        "ws-i2",
        "round-i2-budget",
        "2026-12-19T02:14:00Z",
        end_date,
        1_765_000_000,
    );
    i2_budget_plan.max_duration = Duration::from_millis(50);
    i2_budget_plan.sources = vec![CollectorSourceConfig::PjeSidecar(PjeSidecarRoundSource {
        portal_id: "pje-trt4-1g".to_string(),
        routes: vec![PjeSidecarFetchRequest {
            portal_id: "pje-trt4-1g".to_string(),
            route_key: "panel".to_string(),
            query_suffix: None,
            sidecar_path: None,
        }],
        check_health_first: true,
        health_path: None,
    })];
    let mut i2_clients = CollectionRoundClients {
        pje_sidecar: Some(&sc_503),
        ..CollectionRoundClients::default()
    };
    let i2_budget_report = run_read_only_collection_round(&i2_budget_plan, &mut i2_clients);
    assert!(i2_budget_report.budget_exhausted);
    assert_eq!(
        i2_budget_report.source_results[0].status,
        CollectorSourceStatus::BudgetExhausted
    );
    assert_eq!(i2_budget_report.source_results[0].status_code, None);

    // I-2 portal_id divergente + I-3 503 retryable + I-3 Domicílio rede (porta fechada).
    let dead_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut i3_plan = CollectionRoundPlan::new(
        "ws-i3",
        "round-i3",
        "2026-12-19T02:15:00Z",
        end_date,
        1_765_000_000,
    );
    i3_plan.sources = vec![
        CollectorSourceConfig::PjeSidecar(PjeSidecarRoundSource {
            portal_id: "pje-trt4-1g".to_string(),
            routes: vec![
                PjeSidecarFetchRequest {
                    portal_id: "pje-tjmt-1g".to_string(),
                    route_key: "panel".to_string(),
                    query_suffix: None,
                    sidecar_path: None,
                },
                PjeSidecarFetchRequest {
                    portal_id: "pje-trt4-1g".to_string(),
                    route_key: "panel".to_string(),
                    query_suffix: None,
                    sidecar_path: None,
                },
            ],
            check_health_first: false,
            health_path: None,
        }),
        CollectorSourceConfig::DomicilioSidecar(DomicilioSidecarRoundSource {
            session_path: None,
            api_base_url: format!("http://127.0.0.1:{dead_port}/api/v1/comunicacao"),
            allowed_origins: vec![format!("http://127.0.0.1:{dead_port}")],
            allow_loopback_http_for_tests: true,
            uf_oab: "RS".to_string(),
            numero_oab: "11111".to_string(),
            data_inicio: "2026-12-17".to_string(),
            data_fim: "2026-12-18".to_string(),
            max_pages: 1,
            max_session_ttl_secs: Some(300),
        }),
    ];
    let mut i3_clients = CollectionRoundClients {
        pje_sidecar: Some(&sc_503),
        domicilio_sidecar: Some((&sc_503, &http_client)),
        ..CollectionRoundClients::default()
    };
    let i3_report = run_read_only_collection_round(&i3_plan, &mut i3_clients);
    assert_eq!(
        pje_hits.load(Ordering::SeqCst),
        1,
        "rota com portal_id divergente não pode bater no sidecar"
    );
    let mismatch_route_fail = i3_report
        .failed_sources
        .iter()
        .find(|f| {
            f.source == CollectorSourceKind::PjeSidecar
                && f.status == CollectorSourceStatus::ReadOnlyBlocked
        })
        .expect("portal_id divergente bloqueado");
    assert_eq!(
        mismatch_route_fail.portal_id.as_deref(),
        Some("pje-tjmt-1g")
    );
    let pje_503_fail = i3_report
        .failed_sources
        .iter()
        .find(|f| f.status_code == Some(503))
        .expect("HTTP 503 registrado");
    assert!(pje_503_fail.retryable, "HTTP 503 deve ser retryable");
    let dom_net_fail = i3_report
        .failed_sources
        .iter()
        .find(|f| f.source == CollectorSourceKind::DomicilioSidecar)
        .expect("DOMICILIO_NETWORK registrado");
    assert!(
        dom_net_fail.retryable,
        "DOMICILIO_NETWORK deve ser retryable"
    );
    assert_eq!(dom_net_fail.code, "DOMICILIO_SIDECAR_NETWORK_ERROR");

    // S-2: origem não permitida do Domicílio devolve OriginBlocked (não NonLoopbackBlocked).
    let origin_err = collect_domicilio_via_sidecar_read_only(
        &sc_503,
        &http_client,
        &DomicilioSidecarCollectOptions {
            session_path: None,
            api_base_url: "https://untrusted.example.com/api/v1/comunicacao",
            allowed_origins: &[],
            allow_loopback_http_for_tests: false,
            uf_oab: "RS",
            numero_oab: "11111",
            data_inicio: "2026-12-17",
            data_fim: "2026-12-18",
            max_pages: 1,
            collected_at: "2026-12-19T02:15:00Z",
            now_unix: 1_765_000_000,
            max_session_ttl_secs: Some(300),
        },
    )
    .unwrap_err();
    assert_eq!(origin_err.code, SidecarErrorCode::OriginBlocked);

    // I-2: Domicílio truncado por max_total_items emite Partial (não Ok).
    let dom_two = LocalHttpServer::start_v4(move |_req| {
        SyntheticResponse::ok_json(
            json!({
                "dadosResposta": {
                    "items": [
                        {
                            "numeroComunicacao": "d1",
                            "numeroprocessocommascara": cnj_c,
                            "siglaTribunal": "TJRS",
                            "tipoDocumento": "Intimação",
                            "texto": "Um",
                            "dataDisponibilizacao": "2026-12-18"
                        },
                        {
                            "numeroComunicacao": "d2",
                            "numeroprocessocommascara": cnj_c,
                            "siglaTribunal": "TJRS",
                            "tipoDocumento": "Intimação",
                            "texto": "Dois",
                            "dataDisponibilizacao": "2026-12-18"
                        }
                    ],
                    "count": 2,
                    "hasNext": false
                }
            })
            .to_string(),
        )
    });
    let mut dom_trunc_plan = CollectionRoundPlan::new(
        "ws-i2-dom",
        "round-i2-dom",
        "2026-12-19T02:16:00Z",
        end_date,
        1_765_000_000,
    );
    dom_trunc_plan.max_total_items = 1;
    dom_trunc_plan.sources = vec![CollectorSourceConfig::DomicilioSidecar(
        DomicilioSidecarRoundSource {
            session_path: None,
            api_base_url: format!("{}/api/v1/comunicacao", dom_two.origin),
            allowed_origins: vec![dom_two.origin.clone()],
            allow_loopback_http_for_tests: true,
            uf_oab: "RS".to_string(),
            numero_oab: "11111".to_string(),
            data_inicio: "2026-12-17".to_string(),
            data_fim: "2026-12-18".to_string(),
            max_pages: 1,
            max_session_ttl_secs: Some(300),
        },
    )];
    let mut dom_trunc_clients = CollectionRoundClients {
        domicilio_sidecar: Some((&sc_503, &http_client)),
        ..CollectionRoundClients::default()
    };
    let dom_trunc_report = run_read_only_collection_round(&dom_trunc_plan, &mut dom_trunc_clients);
    assert!(dom_trunc_report.truncated_by_item_limit);
    assert_eq!(
        dom_trunc_report.source_results[0].status,
        CollectorSourceStatus::Partial
    );
}
