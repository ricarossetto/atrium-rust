//! Testes de integração 100% locais e sintéticos para:
//! - Inspeção/validação de certificado A1 (PFX/PKCS#12) em pure Rust;
//! - Handshake mTLS real em `127.0.0.1` com `ConcreteHttpClient`;
//! - Orquestração multi-lote DataJud (teto 250, múltiplos aliases, falha parcial, refresh 401);
//! - Coleta multi-página DJEN (janela 60d/2d, deduplicação, orçamento, falha parcial);
//! - Diagnóstico eproc TJRS estritamente somente leitura (mTLS + TOTP + CAPTCHA + ReadOnlyViolation).
//!
//! Nenhum arquivo `.pfx`/`.pem`/`.key` é versionado e nenhuma rede externa é acessada.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atrium_judicial::a1::{
    inspect_a1_pfx, load_a1_identity, A1ErrorKind, A1ValidityStatus, A1_MAX_PFX_BYTES,
};
use atrium_judicial::cnj::{compute_check_digits, is_valid_cnj};
use atrium_judicial::datajud::{
    run_datajud_batch_collection_at, DataJudBatchOptions, DataJudSearchOptions,
    DATAJUD_MAX_PROCESSES_PER_RUN,
};
use atrium_judicial::dates::DateOnly;
use atrium_judicial::djen::{
    collect_djen_workspace_terms, DjenFetchOptions, DjenMarker, DjenWorkspaceCollectionOptions,
    DjenWorkspaceTerm, DJEN_INITIAL_LOOKBACK_DAYS, DJEN_ROUTINE_LOOKBACK_DAYS,
};
use atrium_judicial::eproc::{
    diagnose_eproc_tjrs_read_only, ensure_eproc_read_only_form, ensure_eproc_read_only_url,
    CaptchaType, EprocDiagnosticStatus, EprocTjrsDiagnosticOptions,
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
use serde_json::{json, Value};
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_765_000_000)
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

struct SyntheticPki {
    ca_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_key_pkcs8_der: Zeroizing<Vec<u8>>,
    client_cert_der: Vec<u8>,
    client_key_pkcs8_der: Zeroizing<Vec<u8>>,
    client_pfx_pbes2: Vec<u8>,
    client_pfx_pbes1: Vec<u8>,
    password: String,
    unmasked_name: String,
    unmasked_cpf: String,
}

fn build_pfx(
    leaf_der: &[u8],
    ca_der: Option<&[u8]>,
    key_pkcs8_der: &[u8],
    password: &str,
    enc: EncryptionAlgorithm,
    mac: MacAlgorithm,
) -> Vec<u8> {
    let mut ks = KeyStore::new();
    let mut certs = vec![P12Certificate::from_der(leaf_der).expect("cert folha DER")];
    if let Some(ca) = ca_der {
        certs.push(P12Certificate::from_der(ca).expect("cert CA DER"));
    }
    let pk = P12PrivateKey::from_der(key_pkcs8_der).expect("chave privada PKCS#8");
    let chain = PrivateKeyChain::new("atrium-a1-test-key", pk, certs);
    ks.add_entry("atrium-a1-test", KeyStoreEntry::PrivateKeyChain(chain));
    ks.writer(password)
        .encryption_algorithm(enc)
        .encryption_iterations(1_000)
        .mac_algorithm(mac)
        .mac_iterations(1_000)
        .write()
        .expect("serializar PKCS#12 sintético")
}

fn generate_synthetic_pki(not_before_offset_secs: i64, not_after_offset_secs: i64) -> SyntheticPki {
    let password = "Senha-A1-Sintetica-9876!".to_string();
    let unmasked_name = "ADVOGADA SINTETICA TESTE".to_string();
    let unmasked_cpf = "12345678901".to_string();

    let now = SystemTime::now();
    let ca_key = generate_p256_key();
    let ca_name = Name::from_str("CN=AC Raiz Sintetica Teste,O=ATRIUM Testes,C=BR").unwrap();
    let ca_validity = Validity::new(
        (now - Duration::from_secs(3600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 30)).try_into().unwrap(),
    );
    let ca_profile = profile::cabf::Root::new(false, ca_name.clone()).unwrap();
    let ca_cert = CertificateBuilder::new(
        ca_profile,
        SerialNumber::from(0x1001u32),
        ca_validity,
        key_to_spki(&ca_key),
    )
    .unwrap()
    .build::<_, DerSignature>(&ca_key)
    .unwrap();
    let ca_der = ca_cert.to_der().unwrap();

    // Certificado servidor TLS para IP 127.0.0.1
    let server_key = generate_p256_key();
    let server_key_pkcs8_der = key_to_pkcs8_der(&server_key);
    let server_subject = Name::from_str("CN=localhost,O=ATRIUM Testes,C=BR").unwrap();
    let ip_san = GeneralName::IpAddress(OctetString::new(vec![127, 0, 0, 1]).unwrap());
    let server_profile = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            server_subject,
            vec![ip_san],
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
        SerialNumber::from(0x2002u32),
        server_validity,
        key_to_spki(&server_key),
    )
    .unwrap();
    server_builder
        .add_extension(&SubjectAltName(vec![GeneralName::IpAddress(
            OctetString::new(vec![127, 0, 0, 1]).unwrap(),
        )]))
        .unwrap();
    let server_cert = server_builder.build::<_, DerSignature>(&ca_key).unwrap();
    let server_cert_der = server_cert.to_der().unwrap();

    // Certificado cliente A1 sintético com vigência controlada
    let client_key = generate_p256_key();
    let client_key_pkcs8_der = key_to_pkcs8_der(&client_key);
    let client_subject = Name::from_str(&format!(
        "CN={unmasked_name}:{unmasked_cpf},O=ICP-Sintetico,C=BR"
    ))
    .unwrap();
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
    let nb = if not_before_offset_secs >= 0 {
        now + Duration::from_secs(not_before_offset_secs as u64)
    } else {
        now - Duration::from_secs((-not_before_offset_secs) as u64)
    };
    let na = if not_after_offset_secs >= 0 {
        now + Duration::from_secs(not_after_offset_secs as u64)
    } else {
        now - Duration::from_secs((-not_after_offset_secs) as u64)
    };
    let client_validity = Validity::new(nb.try_into().unwrap(), na.try_into().unwrap());
    let mut client_builder = CertificateBuilder::new(
        client_profile,
        SerialNumber::from(0x00A1B2C3D4u64),
        client_validity,
        key_to_spki(&client_key),
    )
    .unwrap();
    client_builder
        .add_extension(&SubjectAltName(vec![GeneralName::DnsName(
            der::asn1::Ia5String::new(b"cliente.test").unwrap(),
        )]))
        .unwrap();
    let client_cert = client_builder.build::<_, DerSignature>(&ca_key).unwrap();
    let client_cert_der = client_cert.to_der().unwrap();

    let client_pfx_pbes2 = build_pfx(
        &client_cert_der,
        Some(&ca_der),
        &client_key_pkcs8_der,
        &password,
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
        MacAlgorithm::HmacSha256,
    );
    let client_pfx_pbes1 = build_pfx(
        &client_cert_der,
        Some(&ca_der),
        &client_key_pkcs8_der,
        &password,
        EncryptionAlgorithm::PbeWithShaAnd3KeyTripleDesCbc,
        MacAlgorithm::HmacSha1,
    );

    SyntheticPki {
        ca_der,
        server_cert_der,
        server_key_pkcs8_der,
        client_cert_der,
        client_key_pkcs8_der,
        client_pfx_pbes2,
        client_pfx_pbes1,
        password,
        unmasked_name,
        unmasked_cpf,
    }
}

fn to_hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn make_cnj(seq: u32, year: u32, justice: &str, court: &str, unit: &str) -> String {
    let n = format!("{seq:07}");
    let y = format!("{year:04}");
    let base = format!("{n}{y}{justice}{court}{unit}");
    let dv = compute_check_digits(&base);
    let formatted = format!("{n}-{dv}.{y}.{justice}.{court}.{unit}");
    assert!(
        is_valid_cnj(&formatted),
        "CNJ sintético deveria ser válido: {formatted}"
    );
    formatted
}

#[derive(Clone)]
struct LocalHttpsResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: String,
}

impl LocalHttpsResponse {
    fn html(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )],
            body: body.into(),
        }
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        401 => "Unauthorized",
        403 => "Forbidden",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

#[derive(Debug, Clone)]
struct RecordedTlsRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: String,
    peer_cert_der: Option<Vec<u8>>,
}

impl RecordedTlsRequest {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct LocalMtlsServer {
    port: u16,
    requests: Arc<Mutex<Vec<RecordedTlsRequest>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalMtlsServer {
    fn start(
        pki: &SyntheticPki,
        require_client_auth: bool,
        responses: Vec<LocalHttpsResponse>,
    ) -> Self {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if require_client_auth {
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

        let server_config = Arc::new(
            builder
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
        listener.set_nonblocking(false).unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();

        let handle = thread::spawn(move || {
            let mut idx = 0usize;
            while idx < responses.len() && !stop_flag.load(Ordering::SeqCst) {
                let Ok((tcp, _)) = listener.accept() else {
                    break;
                };
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let conn = match ServerConnection::new(server_config.clone()) {
                    Ok(c) => c,
                    Err(_) => continue,
                };
                let mut stream = StreamOwned::new(conn, tcp);
                match read_http_request(&mut stream) {
                    Ok(mut req) => {
                        req.peer_cert_der = stream
                            .conn
                            .peer_certificates()
                            .and_then(|chain| chain.first())
                            .map(|c| c.as_ref().to_vec());
                        recorded.lock().unwrap().push(req);
                    }
                    Err(_) => {
                        // Falha de handshake (ex.: cliente sem cert mTLS rejeitado)
                        continue;
                    }
                }
                let resp = &responses[idx];
                idx += 1;
                let mut raw = format!(
                    "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.reason,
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
            requests,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}/eproc/", self.port)
    }

    fn recorded(&self) -> Vec<RecordedTlsRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for LocalMtlsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = std::net::TcpStream::connect(("127.0.0.1", self.port));
            let _ = handle.join();
        }
    }
}

fn read_http_request<R: Read>(stream: &mut R) -> std::io::Result<RecordedTlsRequest> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF antes dos cabeçalhos",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                content_length = val.parse().unwrap_or(0);
            }
            headers.push((key, val));
        }
    }
    let mut body_bytes = buf[header_end + 4..].to_vec();
    while body_bytes.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&chunk[..n]);
    }
    body_bytes.truncate(content_length);
    Ok(RecordedTlsRequest {
        method,
        target,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
        peer_cert_der: None,
    })
}

#[derive(Default)]
struct MockHttpClient {
    responses: Mutex<std::collections::VecDeque<Result<HttpResponse, TransportError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockHttpClient {
    fn new(responses: Vec<Result<HttpResponse, TransportError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }

    fn requests(&self) -> Vec<HttpRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl HttpClient for MockHttpClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests.lock().unwrap().push(request.clone());
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| {
                Err(TransportError::new(
                    TransportErrorCode::NetworkError,
                    "sem resposta",
                ))
            })
    }

    fn transport_id(&self) -> &str {
        "mock-http"
    }
}

// ---------------------------------------------------------------------
// 1. Inspeção A1 (PFX/PKCS#12) + redação + vigência
// ---------------------------------------------------------------------

#[test]
fn a1_pfx_valida_pbes2_pbes1_mascaramento_e_redacao() {
    let pki = generate_synthetic_pki(-3600, 86_400);
    let now = now_unix_secs();

    for (label, pfx) in [
        ("PBES2", &pki.client_pfx_pbes2),
        ("PBES1", &pki.client_pfx_pbes1),
    ] {
        let meta = inspect_a1_pfx(pfx, &pki.password, now)
            .unwrap_or_else(|err| panic!("{label} deveria validar: {err}"));
        assert_eq!(meta.validity_status, A1ValidityStatus::Valid, "{label}");
        assert!(meta.is_valid_at(now), "{label}");
        assert!(meta.has_private_key, "{label}");
        assert_eq!(meta.key_algorithm, "ECDSA-P256", "{label}");
        assert_eq!(meta.chain_len, 2, "{label}");
        assert!(
            meta.subject_masked.contains("A*** S*** T***:***8901"),
            "{label}: {}",
            meta.subject_masked
        );
        assert!(!meta.subject_masked.contains(&pki.unmasked_name), "{label}");
        assert!(!meta.subject_masked.contains(&pki.unmasked_cpf), "{label}");
        assert_eq!(meta.serial_masked, "***C3D4", "{label}");
        assert!(meta.sha256_fingerprint_masked.contains("..."), "{label}");
        assert!(meta.issuer.contains("AC Raiz Sintetica Teste"), "{label}");

        let identity = load_a1_identity(pfx, &pki.password, now).unwrap();
        let debug = format!("{identity:?}");
        let meta_json = serde_json::to_string(&meta).unwrap();
        let key_hex = to_hex_upper(&pki.client_key_pkcs8_der);
        for leaked in [
            pki.password.as_str(),
            pki.unmasked_name.as_str(),
            pki.unmasked_cpf.as_str(),
            &key_hex[..24],
        ] {
            assert!(!debug.contains(leaked), "{label} Debug vazou segredo");
            assert!(!meta_json.contains(leaked), "{label} JSON vazou segredo");
        }
        assert!(debug.contains("<redacted>"));

        let wrong_pw = "SenhaErrada-SuperSecreta-777";
        let err = load_a1_identity(pfx, wrong_pw, now).unwrap_err();
        assert_eq!(err.kind, A1ErrorKind::WrongPassword, "{label}");
        let err_debug = format!("{err:?} {err}");
        assert!(!err_debug.contains(wrong_pw), "{label}");
        assert!(!err_debug.contains(&pki.password), "{label}");
    }
}

#[test]
fn a1_pfx_rejeita_vencido_futuro_tamanho_corrompido_sem_chave_e_incompativel() {
    let now = now_unix_secs();

    // Vencido
    let expired = generate_synthetic_pki(-7200, -3600);
    let meta = inspect_a1_pfx(&expired.client_pfx_pbes2, &expired.password, now).unwrap();
    assert_eq!(meta.validity_status, A1ValidityStatus::Expired);
    assert!(!meta.is_valid_at(now));
    let err = load_a1_identity(&expired.client_pfx_pbes2, &expired.password, now).unwrap_err();
    assert_eq!(err.kind, A1ErrorKind::CertificateExpired);
    assert_eq!(err.validity_status, Some(A1ValidityStatus::Expired));

    // Ainda não vigente
    let future = generate_synthetic_pki(3600, 7200);
    let meta_future = inspect_a1_pfx(&future.client_pfx_pbes2, &future.password, now).unwrap();
    assert_eq!(meta_future.validity_status, A1ValidityStatus::NotYetValid);
    assert!(!meta_future.is_valid_at(now));
    let err_future = load_a1_identity(&future.client_pfx_pbes2, &future.password, now).unwrap_err();
    assert_eq!(err_future.kind, A1ErrorKind::CertificateNotYetValid);

    // Tamanho > 1 MiB
    let huge = vec![0u8; A1_MAX_PFX_BYTES + 1];
    assert_eq!(
        load_a1_identity(&huge, "x", now).unwrap_err().kind,
        A1ErrorKind::PfxTooLarge
    );

    // Vazio / corrompido
    assert_eq!(
        load_a1_identity(&[], "x", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );
    assert_eq!(
        load_a1_identity(b"nao-eh-um-pfx", "x", now)
            .unwrap_err()
            .kind,
        A1ErrorKind::CorruptedPfx
    );

    // Sem chave privada (somente certificado)
    let mut cert_only_ks = KeyStore::new();
    cert_only_ks.add_entry(
        "ca-only",
        KeyStoreEntry::Certificate(P12Certificate::from_der(&future.ca_der).unwrap()),
    );
    let cert_only_pfx = cert_only_ks
        .writer("pw123")
        .encryption_algorithm(EncryptionAlgorithm::PbeWithHmacSha256AndAes256)
        .encryption_iterations(1_000)
        .mac_algorithm(MacAlgorithm::HmacSha256)
        .mac_iterations(1_000)
        .write()
        .unwrap();
    assert_eq!(
        load_a1_identity(&cert_only_pfx, "pw123", now)
            .unwrap_err()
            .kind,
        A1ErrorKind::MissingPrivateKey
    );

    // Chave privada incompatível com o certificado folha
    let valid = generate_synthetic_pki(-3600, 86_400);
    let other_key = key_to_pkcs8_der(&generate_p256_key());
    let mismatch_pfx = build_pfx(
        &valid.client_cert_der,
        Some(&valid.ca_der),
        &other_key,
        &valid.password,
        EncryptionAlgorithm::PbeWithHmacSha256AndAes256,
        MacAlgorithm::HmacSha256,
    );
    assert_eq!(
        load_a1_identity(&mismatch_pfx, &valid.password, now)
            .unwrap_err()
            .kind,
        A1ErrorKind::KeyCertificateMismatch
    );
}

// ---------------------------------------------------------------------
// 2. Handshake mTLS real em 127.0.0.1
// ---------------------------------------------------------------------

#[test]
fn mtls_real_local_exige_certificado_cliente_e_verifica_servidor() {
    let pki = generate_synthetic_pki(-3600, 86_400);
    let identity =
        Arc::new(load_a1_identity(&pki.client_pfx_pbes2, &pki.password, now_unix_secs()).unwrap());

    let server = LocalMtlsServer::start(
        &pki,
        true,
        vec![LocalHttpsResponse::html(
            200,
            "<html><body>mTLS OK</body></html>",
        )],
    );
    let url = format!("{}teste", server.base_url());

    // 1) Cliente sem âncora CA do servidor falha na verificação estrita (WebPKI)
    let untrusted = ConcreteHttpClient::try_new(
        ConcreteHttpConfig::default()
            .with_allowlist(["127.0.0.1"])
            .with_a1_identity(identity.clone()),
    )
    .unwrap();
    let mut cfg_untrusted = untrusted.config().clone();
    cfg_untrusted.max_retries = 0;
    cfg_untrusted.total_timeout = Duration::from_secs(5);
    let untrusted = ConcreteHttpClient::try_new(cfg_untrusted).unwrap();
    let err_ca = untrusted.execute(&HttpRequest::get(&url)).unwrap_err();
    assert_eq!(
        err_ca.codigo,
        TransportErrorCode::TlsError,
        "err_ca={err_ca:?}"
    );

    // 2) Cliente com âncora CA correta, mas SEM certificado cliente, é rejeitado pelo servidor mTLS
    let mut no_cert_cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    no_cert_cfg.max_retries = 0;
    no_cert_cfg.total_timeout = Duration::from_secs(5);
    let no_cert_client = ConcreteHttpClient::try_new(no_cert_cfg).unwrap();
    assert_eq!(no_cert_client.transport_id(), "concrete-http-rustls");
    assert!(no_cert_client.execute(&HttpRequest::get(&url)).is_err());

    // 3) Cliente COM certificado cliente A1 + âncora CA explícita conclui mTLS real
    let mut mtls_cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_a1_identity(identity.clone())
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    mtls_cfg.max_retries = 0;
    mtls_cfg.total_timeout = Duration::from_secs(5);
    let mtls_client = ConcreteHttpClient::try_new(mtls_cfg).unwrap();
    assert!(mtls_client.has_client_identity());
    assert_eq!(mtls_client.transport_id(), "concrete-http-rustls-mtls");
    let debug_client = format!("{mtls_client:?}");
    let key_hex = to_hex_upper(&pki.client_key_pkcs8_der);
    assert!(!debug_client.contains(&key_hex[..24]));
    assert!(!debug_client.contains(&pki.password));

    let resp = mtls_client.execute(&HttpRequest::get(&url)).unwrap();
    assert_eq!(resp.status, 200);
    assert!(resp.body.contains("mTLS OK"));

    let recorded = server.recorded();
    let authed = recorded
        .iter()
        .find(|r| r.peer_cert_der.as_deref() == Some(pki.client_cert_der.as_slice()));
    assert!(
        authed.is_some(),
        "servidor local deveria ter exigido e recebido exatamente o certificado folha A1"
    );
}

// ---------------------------------------------------------------------
// 3. Orquestração multi-lote DataJud
// ---------------------------------------------------------------------

fn datajud_hit_json(cnj: &str, tribunal: &str) -> Value {
    json!({
        "_source": {
            "numeroProcesso": cnj.chars().filter(|c| c.is_ascii_digit()).collect::<String>(),
            "tribunal": tribunal,
            "classe": { "codigo": 7, "nome": "Procedimento Comum Cível" },
            "nivelSigilo": 0,
            "dataHoraUltimaAtualizacao": "2026-12-01T10:00:00.000Z"
        }
    })
}

fn datajud_ok_response(hits: Vec<Value>) -> HttpResponse {
    HttpResponse::new(
        200,
        json!({
            "timed_out": false,
            "_shards": { "total": 1, "successful": 1, "skipped": 0, "failed": 0 },
            "hits": { "total": { "value": hits.len() }, "hits": hits }
        })
        .to_string(),
    )
}

#[test]
fn datajud_multi_lote_aplica_teto_250_multiplos_aliases_e_preserva_parcial() {
    let mut numbers = Vec::new();
    // 240 processos TJRS + 20 processos TRF4 = 260 válidos (10 devem virar truncated)
    for seq in 1..=240 {
        numbers.push(make_cnj(seq, 2025, "8", "21", "0001"));
    }
    for seq in 1..=20 {
        numbers.push(make_cnj(seq, 2025, "4", "04", "7100"));
    }
    numbers.push("invalido".to_string());

    // BTreeMap ordena aliases: tjrs (12 lotes de 20) + trf4 (1 lote de 10 após corte em 250)
    let mut responses = Vec::new();
    for lote in 0..12 {
        if lote == 2 {
            responses.push(Ok(HttpResponse::new(500, "erro interno")));
        } else {
            let cnj = &numbers[lote * 20];
            responses.push(Ok(datajud_ok_response(vec![datajud_hit_json(cnj, "TJRS")])));
        }
    }
    // Último lote (trf4, 10 processos)
    let cnj_trf4 = &numbers[240];
    responses.push(Ok(datajud_ok_response(vec![datajud_hit_json(
        cnj_trf4, "TRF4",
    )])));

    let client = MockHttpClient::new(responses);
    let options = DataJudBatchOptions {
        batch_size: 20,
        max_processes: 500, // deve ser limitado a DATAJUD_MAX_PROCESSES_PER_RUN = 250
        search_options: DataJudSearchOptions {
            max_attempts: 1,
            retry_base_delay_ms: 0,
            retry_max_delay_ms: 0,
            min_retry_after_ms: 0,
            size: Some(20),
            from: None,
        },
        max_run_duration: Duration::from_secs(30),
        inter_batch_delay: Duration::ZERO,
        refresh_key_on_auth_error: false,
    };

    let outcome = run_datajud_batch_collection_at(
        &client,
        "http://127.0.0.1:9999",
        None,
        true,
        &numbers,
        "chave-sintetica-inicial-0001",
        &options,
    );

    assert_eq!(outcome.accepted_count, DATAJUD_MAX_PROCESSES_PER_RUN);
    assert_eq!(outcome.truncated_count, 10);
    assert_eq!(outcome.truncated.len(), 10);
    assert_eq!(outcome.unmapped, vec!["invalido"]);
    assert_eq!(outcome.batches_planned, 13);
    assert_eq!(outcome.batches_executed, 13);
    assert_eq!(outcome.batches_succeeded, 12);
    assert_eq!(outcome.batches_failed, 1);
    assert!(outcome.partial);
    assert_eq!(outcome.hits.len(), 12);
    assert_eq!(outcome.failed_batches[0].alias, "tjrs");
    assert_eq!(outcome.failed_batches[0].batch_index, 2);

    let reqs = client.requests();
    assert_eq!(reqs.len(), 13);
    assert!(
        reqs.iter()
            .filter(|r| r.url.contains("api_publica_tjrs"))
            .count()
            == 12
    );
    assert!(
        reqs.iter()
            .filter(|r| r.url.contains("api_publica_trf4"))
            .count()
            == 1
    );
    for req in reqs {
        let body: Value = serde_json::from_str(req.body.as_deref().unwrap()).unwrap();
        let should_len = body["query"]["bool"]["should"]
            .as_array()
            .map(Vec::len)
            .unwrap_or(1);
        assert!(should_len <= 20);
    }
}

#[test]
fn datajud_refresh_chave_em_401_ocorre_no_maximo_uma_vez_sem_vazamento() {
    let old_key = "chaveAntigaSintetica11111111";
    let new_key = "chaveNovaSintetica2222222222";
    let cnj1 = make_cnj(1, 2025, "8", "21", "0001");
    let cnj2 = make_cnj(2, 2025, "4", "04", "7100");
    let wiki_html = format!("<html><body>APIKey {new_key}</body></html>");

    // Cenário A: 401 -> refresh -> retry ok -> próximo lote usa nova chave
    let client_ok = MockHttpClient::new(vec![
        Ok(HttpResponse::new(401, format!("rejeitou {old_key}"))),
        Ok(HttpResponse::new(200, wiki_html.clone())),
        Ok(datajud_ok_response(vec![datajud_hit_json(&cnj1, "TJRS")])),
        Ok(datajud_ok_response(vec![datajud_hit_json(&cnj2, "TRF4")])),
    ]);
    let options = DataJudBatchOptions {
        batch_size: 20,
        max_processes: 250,
        search_options: DataJudSearchOptions {
            max_attempts: 1,
            retry_base_delay_ms: 0,
            retry_max_delay_ms: 0,
            min_retry_after_ms: 0,
            size: Some(20),
            from: None,
        },
        max_run_duration: Duration::from_secs(30),
        inter_batch_delay: Duration::ZERO,
        refresh_key_on_auth_error: true,
    };

    let outcome_ok = run_datajud_batch_collection_at(
        &client_ok,
        "http://127.0.0.1:9999",
        Some("http://127.0.0.1:9999/wiki"),
        true,
        &[cnj1.clone(), cnj2.clone()],
        old_key,
        &options,
    );
    assert!(outcome_ok.key_refresh_attempted);
    assert!(outcome_ok.key_refreshed);
    assert_eq!(outcome_ok.batches_succeeded, 2);
    assert_eq!(outcome_ok.batches_failed, 0);
    let dumped_ok = format!(
        "{outcome_ok:?} {}",
        serde_json::to_string(&outcome_ok).unwrap()
    );
    assert!(!dumped_ok.contains(old_key));
    assert!(!dumped_ok.contains(new_key));
    let reqs_ok = client_ok.requests();
    assert_eq!(
        reqs_ok.iter().filter(|r| r.url.ends_with("/wiki")).count(),
        1
    );
    assert_eq!(
        reqs_ok[2].header("Authorization"),
        Some(format!("APIKey {new_key}").as_str())
    );
    assert_eq!(
        reqs_ok[3].header("Authorization"),
        Some(format!("APIKey {new_key}").as_str())
    );

    // Cenário B: 401 persistente em 2 lotes -> refresh só 1 vez
    let client_fail = MockHttpClient::new(vec![
        Ok(HttpResponse::new(401, old_key)),
        Ok(HttpResponse::new(200, wiki_html)),
        Ok(HttpResponse::new(401, new_key)),
        Ok(HttpResponse::new(403, new_key)),
    ]);
    let outcome_fail = run_datajud_batch_collection_at(
        &client_fail,
        "http://127.0.0.1:9999",
        Some("http://127.0.0.1:9999/wiki"),
        true,
        &[cnj1, cnj2],
        old_key,
        &options,
    );
    assert!(outcome_fail.key_refresh_attempted);
    assert!(outcome_fail.key_refreshed);
    assert_eq!(outcome_fail.batches_failed, 2);
    let reqs_fail = client_fail.requests();
    assert_eq!(
        reqs_fail
            .iter()
            .filter(|r| r.url.ends_with("/wiki"))
            .count(),
        1,
        "refresh de chave deve ocorrer no máximo 1 vez por execução"
    );
    let dumped_fail = format!(
        "{outcome_fail:?} {}",
        serde_json::to_string(&outcome_fail).unwrap()
    );
    assert!(!dumped_fail.contains(old_key));
    assert!(!dumped_fail.contains(new_key));
}

// ---------------------------------------------------------------------
// 4. Coletor multi-página DJEN
// ---------------------------------------------------------------------

fn djen_item(id: &str, cnj: &str, text: &str) -> Value {
    json!({
        "id": id,
        "numero_processo": cnj,
        "siglaTribunal": "TJRS",
        "tipoComunicacao": "Intimação",
        "texto": text,
        "data_disponibilizacao": "2026-12-10",
        "destinatarios": [{ "nome": "Parte Sintética Teste", "polo": "A" }],
        "destinatarioadvogados": [{
            "advogado": { "nome": "Advogada Teste", "numero_oab": "000001", "uf_oab": "RS" }
        }]
    })
}

fn djen_page_response(count: usize, items: Vec<Value>) -> HttpResponse {
    HttpResponse::new(
        200,
        json!({ "status": "success", "count": count, "items": items }).to_string(),
    )
}

#[test]
fn djen_multi_pagina_deduplica_respeita_orcamento_e_preserva_em_falha() {
    let cnj_a = make_cnj(10, 2025, "8", "21", "0001");
    let cnj_b = make_cnj(11, 2025, "8", "21", "0001");
    let cnj_c = make_cnj(12, 2025, "8", "21", "0001");

    let terms = vec![
        DjenWorkspaceTerm::oab("t1", "000001", "RS"),
        DjenWorkspaceTerm::process("t2", &cnj_b),
        DjenWorkspaceTerm::process("t3", &cnj_c),
    ];

    // Primeira captura (60 dias), orçamento de 2 termos -> t3 fica para a próxima rodada
    let client = MockHttpClient::new(vec![
        // t1 página 1 (2 itens)
        Ok(djen_page_response(
            3,
            vec![
                djen_item("com-1", &cnj_a, "Intimação página 1 A"),
                djen_item("com-2", &cnj_a, "Intimação página 1 B"),
            ],
        )),
        // t1 página 2 (1 duplicado + 1 novo -> total raw 4 >= announced 3)
        Ok(djen_page_response(
            3,
            vec![
                djen_item("com-2", &cnj_a, "Duplicada entre páginas"),
                djen_item("com-3", &cnj_a, "Intimação página 2 C"),
            ],
        )),
        // t2 página 1 (1 duplicado com t1 + 1 novo)
        Ok(djen_page_response(
            4,
            vec![
                djen_item("com-3", &cnj_b, "Duplicada entre termos"),
                djen_item("com-4", &cnj_b, "Intimação termo 2"),
            ],
        )),
        // t2 página 2 falha -> deve preservar com-1..com-4 e registrar t2 em failed_terms
        Ok(HttpResponse::new(500, "falha transitoria")),
    ]);

    let mut opts = DjenWorkspaceCollectionOptions::new(
        DateOnly::new(2026, 12, 18).unwrap(),
        "2026-12-18T12:00:00Z",
    );
    opts.term_budget = Some(2);
    opts.page_size = 2;
    opts.max_pages = 5;
    opts.fetch_options = DjenFetchOptions {
        max_attempts: 1,
        retry_base_delay_ms: 0,
        retry_max_delay_ms: 0,
        min_retry_after_ms: 0,
        allow_loopback_http_test: true,
    };

    let outcome = collect_djen_workspace_terms(
        &client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &terms,
        None,
        &opts,
    );

    assert!(outcome.window.initial_capture);
    assert_eq!(outcome.window.lookback_days, DJEN_INITIAL_LOOKBACK_DAYS);
    assert_eq!(outcome.selected_term_count, 2);
    assert_eq!(outcome.total_terms_available, 3);
    assert_eq!(outcome.next_cursor, 2);
    assert!(!outcome.full_cycle_completed);
    assert!(outcome.next_marker.initial_capture_completed_at.is_none());
    assert_eq!(outcome.communications.len(), 4);
    assert_eq!(outcome.duplicates_skipped, 2);
    assert_eq!(outcome.total_pages_fetched, 3);
    assert_eq!(outcome.failed_terms.len(), 1);
    assert_eq!(outcome.failed_terms[0].term_id, "t2");
    assert!(outcome.partial);

    // Rotina com marker já concluído -> janela de 2 dias e rotação continua do cursor 2
    let marker = DjenMarker {
        initial_capture_completed_at: Some("2026-12-01T00:00:00Z".to_string()),
        last_successful_sync_at: Some("2026-12-17T00:00:00Z".to_string()),
        term_cursor: Some(2),
    };
    let routine_client = MockHttpClient::new(vec![Ok(djen_page_response(
        1,
        vec![djen_item("com-5", &cnj_c, "Rotina 2 dias")],
    ))]);
    opts.term_budget = Some(1);
    let routine = collect_djen_workspace_terms(
        &routine_client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &terms,
        Some(&marker),
        &opts,
    );
    assert!(!routine.window.initial_capture);
    assert_eq!(routine.window.lookback_days, DJEN_ROUTINE_LOOKBACK_DAYS);
    assert_eq!(routine.next_cursor, 0);
    assert!(routine.full_cycle_completed);
    assert_eq!(routine.communications.len(), 1);
    assert_eq!(routine.failed_terms.len(), 0);

    // Corte por limite de páginas e por limite de itens por termo
    let limit_client = MockHttpClient::new(vec![
        Ok(djen_page_response(
            10,
            vec![
                djen_item("lim-1", &cnj_a, "Item 1"),
                djen_item("lim-2", &cnj_a, "Item 2"),
            ],
        )),
        Ok(djen_page_response(
            10,
            vec![
                djen_item("lim-3", &cnj_a, "Item 3"),
                djen_item("lim-4", &cnj_a, "Item 4"),
            ],
        )),
    ]);
    opts.term_budget = Some(1);
    opts.page_size = 2;
    opts.max_pages = 2;
    opts.max_items_per_term = 3;
    let capped = collect_djen_workspace_terms(
        &limit_client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &terms[..1],
        None,
        &opts,
    );
    assert_eq!(capped.communications.len(), 3);
    assert!(capped.term_results[0].truncated_by_item_limit);
    assert!(capped.partial);

    let page_cap_client = MockHttpClient::new(vec![Ok(djen_page_response(
        10,
        vec![
            djen_item("pcap-1", &cnj_a, "P1"),
            djen_item("pcap-2", &cnj_a, "P2"),
        ],
    ))]);
    opts.max_pages = 1;
    opts.max_items_per_term = 10;
    let page_capped = collect_djen_workspace_terms(
        &page_cap_client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &terms[..1],
        None,
        &opts,
    );
    assert_eq!(page_capped.communications.len(), 2);
    assert!(page_capped.term_results[0].truncated_by_page_limit);
    assert!(page_capped.partial);
}

// ---------------------------------------------------------------------
// 5. Diagnóstico eproc TJRS somente leitura (mTLS + TOTP + CAPTCHA + bloqueio mutante)
// ---------------------------------------------------------------------

#[test]
fn eproc_tjrs_diagnostico_mtls_totp_painel_sem_vazamento() {
    let pki = generate_synthetic_pki(-3600, 86_400);
    let identity =
        Arc::new(load_a1_identity(&pki.client_pfx_pbes2, &pki.password, now_unix_secs()).unwrap());
    let cnj1 = make_cnj(100, 2026, "8", "21", "0001");
    let cnj2 = make_cnj(101, 2026, "8", "21", "0001");
    let totp = "482913";
    let session_cookie = "SESSAO-SUPER-SECRETA-EPROC-9988";

    let totp_html = r#"<html><head><title>Verificação 2FA</title></head><body>
        <p>Informe o código do autenticador (TOTP):</p>
        <form action="controlador.php?acao=autenticacao_totp" method="post">
            <input type="hidden" name="hdnCsrf" value="csrf-sintetico-123"/>
            <input type="text" name="txtCodigoTotp" value=""/>
        </form>
    </body></html>"#;

    let panel_html = format!(
        r#"<html><head><title>Painel do Advogado - TJRS</title></head><body>
            <div id="infraBarraSistema"><a href="controlador.php?acao=sair">Sair do sistema</a></div>
            <h2>Meus processos</h2>
            <table id="tblProcessos">
                <tr><td>{cnj1}</td><td>Em tramitação</td></tr>
                <tr><td>{cnj2}</td><td>Aguardando despacho</td></tr>
                <tr><td>{cnj1}</td><td>Duplicado</td></tr>
            </table>
            <p>Debug acidental ecoando {totp} e {session_cookie}</p>
        </body></html>"#
    );

    let server = LocalMtlsServer::start(
        &pki,
        true,
        vec![
            LocalHttpsResponse::html(200, totp_html).with_header(
                "Set-Cookie",
                &format!("JSESSIONID={session_cookie}; Path=/; HttpOnly"),
            ),
            LocalHttpsResponse::html(200, panel_html),
        ],
    );

    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_a1_identity(identity.clone())
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    cfg.max_retries = 0;
    cfg.total_timeout = Duration::from_secs(5);
    let client = ConcreteHttpClient::try_new(cfg).unwrap();

    let options = EprocTjrsDiagnosticOptions {
        portal_id: "tjrs-eproc-1g".to_string(),
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            server.base_url()
        )),
        totp_code: Some(Zeroizing::new(totp.to_string())),
        totp_field_name: None,
        max_steps: 3,
        allow_loopback_http_test: true,
        client_cert_metadata: Some(identity.metadata().clone()),
    };
    let opts_debug = format!("{options:?}");
    assert!(!opts_debug.contains(totp));
    assert!(opts_debug.contains("<redacted>"));

    let mut jar = CookieJar::new();
    let outcome = diagnose_eproc_tjrs_read_only(&client, &mut jar, &options).unwrap();
    assert_eq!(
        outcome.status,
        EprocDiagnosticStatus::SessionValid,
        "outcome={outcome:?}"
    );
    assert!(outcome.totp_submitted);
    assert!(outcome.read_only_enforced);
    assert_eq!(outcome.steps_executed, 2);
    assert_eq!(outcome.transport, "concrete-http-rustls-mtls");
    let summary = outcome.panel_summary.as_ref().unwrap();
    assert_eq!(summary.recognized_processes, 2);
    assert!(summary.has_logout_marker);
    assert!(outcome.client_cert.is_some());

    // Zero vazamento de TOTP, cookie, senha ou chave privada
    let dumped = format!("{outcome:?} {}", serde_json::to_string(&outcome).unwrap());
    let key_hex = to_hex_upper(&pki.client_key_pkcs8_der);
    for secret in [
        totp,
        session_cookie,
        pki.password.as_str(),
        pki.unmasked_name.as_str(),
        pki.unmasked_cpf.as_str(),
        &key_hex[..24],
    ] {
        assert!(
            !dumped.contains(secret),
            "saída do diagnóstico vazou segredo"
        );
    }

    let recorded = server.recorded();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].method, "GET");
    assert_eq!(recorded[1].method, "POST");
    assert!(recorded[1].target.contains("autenticacao_totp"));
    assert_eq!(
        recorded[0].peer_cert_der.as_deref(),
        Some(pki.client_cert_der.as_slice())
    );
    assert_eq!(
        recorded[1].peer_cert_der.as_deref(),
        Some(pki.client_cert_der.as_slice())
    );
    assert!(recorded[1]
        .header("cookie")
        .unwrap_or("")
        .contains(&format!("JSESSIONID={session_cookie}")));
    assert!(recorded[1].body.contains("hdnCsrf=csrf-sintetico-123"));
    assert!(recorded[1].body.contains(&format!("txtCodigoTotp={totp}")));
}

#[test]
fn eproc_tjrs_captcha_sem_contorno_rate_limit_e_bloqueio_mutante() {
    let pki = generate_synthetic_pki(-3600, 86_400);
    let identity =
        Arc::new(load_a1_identity(&pki.client_pfx_pbes2, &pki.password, now_unix_secs()).unwrap());

    // CAPTCHA Turnstile -> encerra na primeira etapa sem tentar contorno
    let captcha_server = LocalMtlsServer::start(
        &pki,
        true,
        vec![LocalHttpsResponse::html(
            200,
            r#"<html><body><div class="cf-turnstile" data-sitekey="x"></div></body></html>"#,
        )],
    );
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_a1_identity(identity.clone())
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    cfg.max_retries = 0;
    cfg.total_timeout = Duration::from_secs(5);
    let client = ConcreteHttpClient::try_new(cfg.clone()).unwrap();

    let mut jar = CookieJar::new();
    let opts = EprocTjrsDiagnosticOptions {
        portal_id: "tjrs-eproc-1g".to_string(),
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            captcha_server.base_url()
        )),
        totp_code: Some(Zeroizing::new("123456".to_string())),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let captcha_outcome = diagnose_eproc_tjrs_read_only(&client, &mut jar, &opts).unwrap();
    assert_eq!(
        captcha_outcome.status,
        EprocDiagnosticStatus::CaptchaRequired,
        "captcha_outcome={captcha_outcome:?}"
    );
    assert_eq!(captcha_outcome.captcha_type, Some(CaptchaType::Turnstile));
    assert!(!captcha_outcome.totp_submitted);
    assert_eq!(captcha_server.recorded().len(), 1);

    // Rate limit 429 com Retry-After
    let rl_server = LocalMtlsServer::start(
        &pki,
        true,
        vec![LocalHttpsResponse::html(429, "aguarde").with_header("Retry-After", "17")],
    );
    let mut jar2 = CookieJar::new();
    let rl_opts = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            rl_server.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let rl_outcome = diagnose_eproc_tjrs_read_only(&client, &mut jar2, &rl_opts).unwrap();
    assert_eq!(rl_outcome.status, EprocDiagnosticStatus::RateLimited);
    assert_eq!(rl_outcome.retry_after_seconds, Some(17));

    // Ações mutantes bloqueadas antes de qualquer tráfego
    for mutating_url in [
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=registrar_ciencia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=confirmar_intimacao",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=peticionamento_enviar",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=movimentacao_incluir",
    ] {
        assert!(
            ensure_eproc_read_only_url(mutating_url).is_err(),
            "{mutating_url}"
        );
        let bad_opts = EprocTjrsDiagnosticOptions {
            start_url: Some(mutating_url.to_string()),
            ..Default::default()
        };
        let violation = diagnose_eproc_tjrs_read_only(&client, &mut jar2, &bad_opts).unwrap_err();
        assert!(!violation.reason.is_empty());
    }
    assert!(ensure_eproc_read_only_form(
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php",
        &[("hdnAcao".to_string(), "dar_ciencia".to_string())],
    )
    .is_err());

    // Servidor tenta redirecionar formulário TOTP para endpoint mutante -> bloqueado com ReadOnlyViolation
    let evil_server = LocalMtlsServer::start(
        &pki,
        true,
        vec![LocalHttpsResponse::html(
            200,
            r#"<html><body><form action="controlador.php?acao=registrar_ciencia" method="post">
               <input type="text" name="txtCodigoTotp"/></form></body></html>"#,
        )],
    );
    let mut jar3 = CookieJar::new();
    let evil_opts = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            evil_server.base_url()
        )),
        totp_code: Some(Zeroizing::new("654321".to_string())),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let violation = diagnose_eproc_tjrs_read_only(&client, &mut jar3, &evil_opts).unwrap_err();
    assert!(!violation.to_string().contains("654321"));
    assert_eq!(evil_server.recorded().len(), 1);

    // Sem código TOTP -> classifica TOTP_REQUIRED sem enviar POST
    let totp_only_server = LocalMtlsServer::start(
        &pki,
        true,
        vec![LocalHttpsResponse::html(
            200,
            r#"<html><body><form action="controlador.php?acao=autenticacao_totp" method="post">
               <input type="text" name="txtCodigoTotp"/></form></body></html>"#,
        )],
    );
    let mut jar4 = CookieJar::new();
    let no_totp_opts = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            totp_only_server.base_url()
        )),
        totp_code: None,
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let totp_needed = diagnose_eproc_tjrs_read_only(&client, &mut jar4, &no_totp_opts).unwrap();
    assert_eq!(totp_needed.status, EprocDiagnosticStatus::TotpRequired);
    assert!(!totp_needed.totp_submitted);
    assert_eq!(totp_only_server.recorded().len(), 1);

    // 401 -> AUTH_REQUIRED; 503 -> PORTAL_UNAVAILABLE
    let auth_server =
        LocalMtlsServer::start(&pki, true, vec![LocalHttpsResponse::html(401, "login")]);
    let mut jar5 = CookieJar::new();
    let auth_opts = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            auth_server.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    assert_eq!(
        diagnose_eproc_tjrs_read_only(&client, &mut jar5, &auth_opts)
            .unwrap()
            .status,
        EprocDiagnosticStatus::AuthRequired
    );

    let down_server = LocalMtlsServer::start(
        &pki,
        true,
        vec![LocalHttpsResponse::html(503, "manutencao")],
    );
    let mut jar6 = CookieJar::new();
    let down_opts = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            down_server.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    assert_eq!(
        diagnose_eproc_tjrs_read_only(&client, &mut jar6, &down_opts)
            .unwrap()
            .status,
        EprocDiagnosticStatus::PortalUnavailable
    );
}
