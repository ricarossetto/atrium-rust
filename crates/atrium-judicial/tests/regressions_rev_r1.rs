//! Testes de regressão para todos os achados de `REV-JUDICIAL-A1.md`:
//! - B-1: bypass de `ReadOnlyViolation` via redirect `302` em mTLS real (`127.0.0.1`);
//! - B-2: percent-encoding UTF-8/Latin-1/duplo, denylist ampliada, campos hidden e
//!   default-deny no `POST` TOTP;
//! - B-3: pré-validação DER contra OOM `scrypt` (512 MiB / 1 GiB sob `ulimit -v 400000`)
//!   e CPU DoS multi-bag PBKDF2 / explosão de bags / BER indefinido;
//! - I-1: preservação e redação de `Set-Cookie` em saltos `302` e cookies pré-existentes;
//! - I-2: `totp_submitted: false` com `max_steps = 1`, `HTTP 404` e `infraBarraSistema` sozinho;
//! - I-3: `with_custom_root_certs_for_tests` restrito a `127.0.0.1` e bloqueio de redirect
//!   cross-origin com mTLS A1 ativo;
//! - I-4: `next_marker` do DJEN em lista vazia, falha total e truncamento inicial, e limpeza
//!   de `private_owner_user_id` em escopo `office`;
//! - I-5: propagação de `max_run_duration` para retries internos do DataJud;
//! - S-4: detecção de reCAPTCHA.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atrium_judicial::a1::{inspect_a1_pfx, load_a1_identity, A1ErrorKind};
use atrium_judicial::cnj::compute_check_digits;
use atrium_judicial::datajud::{
    run_datajud_batch_collection_at, DataJudBatchOptions, DataJudFlowErrorKind,
    DataJudSearchOptions,
};
use atrium_judicial::dates::DateOnly;
use atrium_judicial::djen::{
    collect_djen_workspace_terms, DjenFetchOptions, DjenMarker, DjenWorkspaceCollectionOptions,
    DjenWorkspaceTerm,
};
use atrium_judicial::eproc::{
    detect_eproc_captcha, diagnose_eproc_tjrs_read_only, ensure_eproc_read_only_form,
    ensure_eproc_read_only_url, CaptchaType, EprocDiagnosticStatus, EprocTjrsDiagnosticOptions,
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
use serde_json::json;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------
// Helpers DER para construir reprodutores B-3 (scrypt / multi-bag PBKDF2)
// ---------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    der_tlv(0x30, &body)
}

fn der_ctx0(inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0, inner)
}

fn der_octet(data: &[u8]) -> Vec<u8> {
    der_tlv(0x04, data)
}

fn der_int(val: u64) -> Vec<u8> {
    let bytes = val.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut body = bytes[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    der_tlv(0x02, &body)
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &arc in &arcs[2..] {
        let mut tmp = vec![(arc & 0x7f) as u8];
        let mut v = arc >> 7;
        while v > 0 {
            tmp.push(((v & 0x7f) | 0x80) as u8);
            v >>= 7;
        }
        tmp.reverse();
        body.extend_from_slice(&tmp);
    }
    der_tlv(0x06, &body)
}

fn build_scrypt_pfx(cost_n: u64, block_r: u64, parallelism_p: u64) -> Vec<u8> {
    let oid_data = der_oid(&[1, 2, 840, 113549, 1, 7, 1]);
    let oid_enc_data = der_oid(&[1, 2, 840, 113549, 1, 7, 6]);
    let oid_pbes2 = der_oid(&[1, 2, 840, 113549, 1, 5, 13]);
    let oid_scrypt = der_oid(&[1, 3, 6, 1, 4, 1, 11591, 4, 11]);
    let oid_aes256_cbc = der_oid(&[2, 16, 840, 1, 101, 3, 4, 1, 42]);

    let scrypt_params = der_seq(&[
        der_octet(&[1, 2, 3, 4, 5, 6, 7, 8]),
        der_int(cost_n),
        der_int(block_r),
        der_int(parallelism_p),
    ]);
    let kdf_alg = der_seq(&[oid_scrypt, scrypt_params]);
    let enc_alg = der_seq(&[oid_aes256_cbc, der_octet(&[0u8; 16])]);
    let pbes2_params = der_seq(&[kdf_alg, enc_alg]);
    let content_enc_alg = der_seq(&[oid_pbes2, pbes2_params]);
    let eci = der_seq(&[oid_data.clone(), content_enc_alg, der_tlv(0x80, &[0u8; 16])]);
    let enc_data = der_seq(&[der_int(0), eci]);
    let safe = der_seq(&[oid_enc_data, der_ctx0(&enc_data)]);
    let auth_safe_content = der_octet(&der_seq(&[safe]));
    let auth_safe = der_seq(&[oid_data, der_ctx0(&auth_safe_content)]);
    der_seq(&[der_int(3), auth_safe])
}

fn build_scrypt_enc_alg(cost_n: u64, block_r: u64, parallelism_p: u64) -> Vec<u8> {
    let oid_pbes2 = der_oid(&[1, 2, 840, 113549, 1, 5, 13]);
    let oid_scrypt = der_oid(&[1, 3, 6, 1, 4, 1, 11591, 4, 11]);
    let oid_aes256_cbc = der_oid(&[2, 16, 840, 1, 101, 3, 4, 1, 42]);
    let scrypt_params = der_seq(&[
        der_octet(&[1, 2, 3, 4, 5, 6, 7, 8]),
        der_int(cost_n),
        der_int(block_r),
        der_int(parallelism_p),
    ]);
    let kdf_alg = der_seq(&[oid_scrypt, scrypt_params]);
    let enc_alg = der_seq(&[oid_aes256_cbc, der_octet(&[0u8; 16])]);
    let pbes2_params = der_seq(&[kdf_alg, enc_alg]);
    der_seq(&[oid_pbes2, pbes2_params])
}

fn build_pbkdf2_enc_alg(iterations: u64) -> Vec<u8> {
    let oid_pbes2 = der_oid(&[1, 2, 840, 113549, 1, 5, 13]);
    let oid_pbkdf2 = der_oid(&[1, 2, 840, 113549, 1, 5, 12]);
    let oid_hmac_sha256 = der_oid(&[1, 2, 840, 113549, 2, 9]);
    let oid_aes256_cbc = der_oid(&[2, 16, 840, 1, 101, 3, 4, 1, 42]);
    let prf = der_seq(&[oid_hmac_sha256, der_tlv(0x05, &[])]);
    let pbkdf2_params = der_seq(&[
        der_octet(&[1, 2, 3, 4, 5, 6, 7, 8]),
        der_int(iterations),
        prf,
    ]);
    let kdf_alg = der_seq(&[oid_pbkdf2, pbkdf2_params]);
    let enc_alg = der_seq(&[oid_aes256_cbc, der_octet(&[0u8; 16])]);
    let pbes2_params = der_seq(&[kdf_alg, enc_alg]);
    der_seq(&[oid_pbes2, pbes2_params])
}

fn wrap_in_encrypted_data_pfx(safe_contents_der: &[u8], password: &str) -> Vec<u8> {
    let oid_data = der_oid(&[1, 2, 840, 113549, 1, 7, 1]);
    let oid_enc_data = der_oid(&[1, 2, 840, 113549, 1, 7, 6]);
    let oid_pbes2 = der_oid(&[1, 2, 840, 113549, 1, 5, 13]);
    let params = pkcs5::pbes2::Parameters::generate_pbkdf2_sha256_aes256cbc(
        1,
        &[1, 2, 3, 4, 5, 6, 7, 8],
        [0u8; 16],
    )
    .expect("pbes2 params");
    let ciphertext = params
        .encrypt(password.as_bytes(), safe_contents_der)
        .expect("encrypt safe contents");
    let content_enc_alg = der_seq(&[oid_pbes2, params.to_der().expect("params der")]);
    let eci = der_seq(&[
        oid_data.clone(),
        content_enc_alg,
        der_tlv(0x80, &ciphertext),
    ]);
    let enc_data = der_seq(&[der_int(0), eci]);
    let safe = der_seq(&[oid_enc_data, der_ctx0(&enc_data)]);
    let auth_safe_content = der_octet(&der_seq(&[safe]));
    let auth_safe = der_seq(&[oid_data, der_ctx0(&auth_safe_content)]);
    der_seq(&[der_int(3), auth_safe])
}

fn build_nested_scrypt_shrouded_key_pfx(
    cost_n: u64,
    block_r: u64,
    parallelism_p: u64,
    password: &str,
) -> Vec<u8> {
    let oid_shrouded = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 2]);
    let epki = der_seq(&[
        build_scrypt_enc_alg(cost_n, block_r, parallelism_p),
        der_octet(&[0u8; 16]),
    ]);
    let bag = der_seq(&[oid_shrouded, der_ctx0(&epki)]);
    let safe_contents = der_seq(&[bag]);
    wrap_in_encrypted_data_pfx(&safe_contents, password)
}

fn build_nested_safe_contents_scrypt_pfx(
    cost_n: u64,
    block_r: u64,
    parallelism_p: u64,
    password: &str,
) -> Vec<u8> {
    let oid_shrouded = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 2]);
    let oid_safe_contents_bag = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 6]);
    let epki = der_seq(&[
        build_scrypt_enc_alg(cost_n, block_r, parallelism_p),
        der_octet(&[0u8; 16]),
    ]);
    let inner_bag = der_seq(&[oid_shrouded, der_ctx0(&epki)]);
    let inner_sc = der_seq(&[inner_bag]);
    let outer_bag = der_seq(&[oid_safe_contents_bag, der_ctx0(&inner_sc)]);
    let outer_sc = der_seq(&[outer_bag]);
    wrap_in_encrypted_data_pfx(&outer_sc, password)
}

fn build_nested_secret_bags_pbkdf2_pfx(
    bag_count: usize,
    iterations: u64,
    password: &str,
) -> Vec<u8> {
    let oid_secret_bag = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 5]);
    let oid_shrouded = der_oid(&[1, 2, 840, 113549, 1, 12, 10, 1, 2]);
    let epki = der_seq(&[build_pbkdf2_enc_alg(iterations), der_octet(&[0u8; 16])]);
    let secret_bag_val = der_seq(&[oid_shrouded, der_ctx0(&der_octet(&epki))]);
    let bag = der_seq(&[oid_secret_bag, der_ctx0(&secret_bag_val)]);
    let safe_contents = der_seq(&vec![bag; bag_count]);
    wrap_in_encrypted_data_pfx(&safe_contents, password)
}

fn build_empty_password_zero_len_pfx_excess_iters(iterations: u64) -> Vec<u8> {
    let oid_data = der_oid(&[1, 2, 840, 113549, 1, 7, 1]);
    let oid_enc_data = der_oid(&[1, 2, 840, 113549, 1, 7, 6]);
    let eci = der_seq(&[
        oid_data.clone(),
        build_pbkdf2_enc_alg(iterations),
        der_tlv(0x80, &[0u8; 16]),
    ]);
    let enc_data = der_seq(&[der_int(0), eci]);
    let safe = der_seq(&[oid_enc_data, der_ctx0(&enc_data)]);
    let auth_safe_content = der_octet(&der_seq(&[safe]));
    let auth_safe = der_seq(&[oid_data, der_ctx0(&auth_safe_content)]);
    der_seq(&[der_int(3), auth_safe])
}

fn build_multibag_pbkdf2_pfx(bag_count: usize, iterations_per_bag: u64) -> Vec<u8> {
    let oid_data = der_oid(&[1, 2, 840, 113549, 1, 7, 1]);
    let oid_enc_data = der_oid(&[1, 2, 840, 113549, 1, 7, 6]);
    let oid_pbes2 = der_oid(&[1, 2, 840, 113549, 1, 5, 13]);
    let oid_pbkdf2 = der_oid(&[1, 2, 840, 113549, 1, 5, 12]);
    let oid_hmac_sha256 = der_oid(&[1, 2, 840, 113549, 2, 9]);
    let oid_aes256_cbc = der_oid(&[2, 16, 840, 1, 101, 3, 4, 1, 42]);

    let prf = der_seq(&[oid_hmac_sha256, der_tlv(0x05, &[])]);
    let pbkdf2_params = der_seq(&[
        der_octet(&[1, 2, 3, 4, 5, 6, 7, 8]),
        der_int(iterations_per_bag),
        prf,
    ]);
    let kdf_alg = der_seq(&[oid_pbkdf2, pbkdf2_params]);
    let enc_alg = der_seq(&[oid_aes256_cbc, der_octet(&[0u8; 16])]);
    let pbes2_params = der_seq(&[kdf_alg, enc_alg]);
    let content_enc_alg = der_seq(&[oid_pbes2, pbes2_params]);
    let eci = der_seq(&[oid_data.clone(), content_enc_alg, der_tlv(0x80, &[0u8; 16])]);
    let enc_data = der_seq(&[der_int(0), eci]);
    let safe = der_seq(&[oid_enc_data, der_ctx0(&enc_data)]);

    let safes = vec![safe; bag_count];
    let auth_safe_content = der_octet(&der_seq(&safes));
    let auth_safe = der_seq(&[oid_data, der_ctx0(&auth_safe_content)]);
    der_seq(&[der_int(3), auth_safe])
}

// ---------------------------------------------------------------------
// Helpers PKI sintética e servidor mTLS local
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
    client_pfx: Vec<u8>,
    password: String,
}

fn generate_pki() -> SyntheticPki {
    let password = "Senha-Regressao-A1!".to_string();
    let now = SystemTime::now();
    let ca_key = generate_p256_key();
    let ca_name = Name::from_str("CN=AC Raiz Regressao,O=ATRIUM Testes,C=BR").unwrap();
    let ca_validity = Validity::new(
        (now - Duration::from_secs(3600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 30)).try_into().unwrap(),
    );
    let ca_cert = CertificateBuilder::new(
        profile::cabf::Root::new(false, ca_name.clone()).unwrap(),
        SerialNumber::from(0x1111u32),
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
        SerialNumber::from(0x2222u32),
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
            Name::from_str("CN=ADVOGADA REGRESSAO:99988877766,C=BR").unwrap(),
            vec![GeneralName::DnsName(
                der::asn1::Ia5String::new(b"cliente.test").unwrap(),
            )],
        )
        .unwrap(),
        issuer: ca_name,
        client_auth: true,
    };
    let mut client_builder = CertificateBuilder::new(
        client_profile,
        SerialNumber::from(0x3333u32),
        Validity::new(
            (now - Duration::from_secs(600)).try_into().unwrap(),
            (now + Duration::from_secs(86_400)).try_into().unwrap(),
        ),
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
        "reg-key",
        P12PrivateKey::from_der(&client_key_der).unwrap(),
        vec![
            P12Certificate::from_der(&client_cert_der).unwrap(),
            P12Certificate::from_der(&ca_der).unwrap(),
        ],
    );
    ks.add_entry("reg-key", KeyStoreEntry::PrivateKeyChain(chain));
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
        client_pfx,
        password,
    }
}

#[derive(Clone)]
struct LocalResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl LocalResp {
    fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![(
                "Content-Type".to_string(),
                "text/html; charset=utf-8".to_string(),
            )],
            body: body.into(),
        }
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }
}

struct LocalMtlsServer {
    port: u16,
    targets: Arc<Mutex<Vec<(String, String)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl LocalMtlsServer {
    fn start(pki: &SyntheticPki, responses: Vec<LocalResp>) -> Self {
        let provider = Arc::new(rustls_rustcrypto::provider());
        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(pki.ca_der.clone()))
            .unwrap();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
                .build()
                .unwrap();
        let config = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_client_cert_verifier(verifier)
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
        let targets = Arc::new(Mutex::new(Vec::new()));
        let rec = targets.clone();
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
                let Ok(conn) = ServerConnection::new(config.clone()) else {
                    continue;
                };
                let mut stream = StreamOwned::new(conn, tcp);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let ok = loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break false,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break true;
                            }
                        }
                        Err(_) => break false,
                    }
                };
                if !ok {
                    continue;
                }
                let head = String::from_utf8_lossy(&buf);
                let first = head.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let target = parts.next().unwrap_or("").to_string();
                rec.lock().unwrap().push((method, target));

                let resp = &responses[idx];
                idx += 1;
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
            targets,
            stop,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}/eproc/", self.port)
    }

    fn targets(&self) -> Vec<(String, String)> {
        self.targets.lock().unwrap().clone()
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

struct MockClient {
    responses: Mutex<std::collections::VecDeque<Result<HttpResponse, TransportError>>>,
    requests: Mutex<Vec<HttpRequest>>,
}

impl MockClient {
    fn new(responses: Vec<Result<HttpResponse, TransportError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
        }
    }
}

impl HttpClient for MockClient {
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
}

fn make_cnj(seq: u32) -> String {
    let n = format!("{seq:07}");
    let dv = compute_check_digits(&format!("{n}20258210001"));
    format!("{n}-{dv}.2025.8.21.0001")
}

// ---------------------------------------------------------------------
// B-1 + I-1: Redirects 302 nunca executam rota mutante; cookies de 302 são capturados e redigidos
// ---------------------------------------------------------------------

#[test]
fn b1_redirect_302_para_rota_mutante_jamais_e_executado_com_mtls() {
    let pki = generate_pki();
    let id = Arc::new(load_a1_identity(&pki.client_pfx, &pki.password, now_unix_secs()).unwrap());
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_a1_identity(id)
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    // Mantém max_redirects = 5 (default!) para provar que diagnose_eproc_tjrs_read_only
    // nunca depende do chamador lembrar de zerar max_redirects.
    cfg.max_redirects = 5;
    cfg.max_retries = 0;
    cfg.total_timeout = Duration::from_secs(5);
    let client = ConcreteHttpClient::try_new(cfg).unwrap();

    // C1: 302 -> registrar_ciencia -> 200
    let s1 = LocalMtlsServer::start(
        &pki,
        vec![
            LocalResp::new(302, "").header("Location", "controlador.php?acao=registrar_ciencia"),
            LocalResp::new(200, "<html><body>CIENCIA CONSUMADA</body></html>"),
        ],
    );
    let mut jar1 = CookieJar::new();
    let opts1 = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            s1.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    assert!(diagnose_eproc_tjrs_read_only(&client, &mut jar1, &opts1).is_err());
    assert_eq!(
        s1.targets().len(),
        1,
        "rota mutante não pode receber hit: {:?}",
        s1.targets()
    );

    // C2: 302 -> registrar_ciencia -> 302 -> painel_advogado
    let s2 = LocalMtlsServer::start(
        &pki,
        vec![
            LocalResp::new(302, "").header("Location", "controlador.php?acao=registrar_ciencia"),
            LocalResp::new(302, "").header("Location", "controlador.php?acao=painel_advogado"),
            LocalResp::new(
                200,
                "<html><title>Painel do Advogado</title><body>Sair do sistema</body></html>",
            ),
        ],
    );
    let mut jar2 = CookieJar::new();
    let opts2 = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            s2.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    assert!(diagnose_eproc_tjrs_read_only(&client, &mut jar2, &opts2).is_err());
    assert_eq!(
        s2.targets().len(),
        1,
        "cadeia PRG mutante não pode receber hit: {:?}",
        s2.targets()
    );

    // I-1: 302 seguro com Set-Cookie -> painel ecoando cookie e cookie pré-existente
    let hop_cookie = "HOP0-COOKIE-SECRETO-999999";
    let pre_cookie = "PRE-COOKIE-ANTIGO-888888";
    let s3 = LocalMtlsServer::start(
        &pki,
        vec![
            LocalResp::new(302, "")
                .header("Set-Cookie", &format!("JSESSIONID={hop_cookie}; Path=/"))
                .header("Location", "controlador.php?acao=painel_advogado"),
            LocalResp::new(
                200,
                format!(
                    "<html><title>Painel {hop_cookie} {pre_cookie}</title><body>Painel do Advogado - Sair do sistema</body></html>"
                ),
            ),
        ],
    );
    let mut jar3 = CookieJar::new();
    let origin = format!("https://127.0.0.1:{}", s3.port);
    jar3.store_from_set_cookie(&origin, &[format!("OLD={pre_cookie}; Path=/")]);
    let opts3 = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            s3.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let outcome = diagnose_eproc_tjrs_read_only(&client, &mut jar3, &opts3).unwrap();
    assert_eq!(outcome.status, EprocDiagnosticStatus::SessionValid);
    assert!(jar3
        .cookie_header(&origin)
        .unwrap_or_default()
        .contains(hop_cookie));
    let dumped = format!("{outcome:?} {}", serde_json::to_string(&outcome).unwrap());
    assert!(!dumped.contains(hop_cookie), "cookie do hop 302 vazou");
    assert!(!dumped.contains(pre_cookie), "cookie pré-existente vazou");
}

// ---------------------------------------------------------------------
// B-2: percent-decoding, tokens ampliados, campos hidden e default-deny POST TOTP
// ---------------------------------------------------------------------

#[test]
fn b2_bloqueia_percent_encoding_tokens_novos_hidden_e_post_totp_fora_allowlist() {
    for url in [
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=ci%C3%AAncia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=intima%C3%A7%C3%A3o",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=registrar_%63iencia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=abrir%5Fprazo",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=peti%E7%E3o",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=ci%25C3%25AAncia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=registrar+ciencia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=citacao_abrir",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=documento_incluir",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=manifestacao_enviar",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?x=%FF&acao=ci%C3%AAncia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=intima%C3%A7%C3%A3o&x=%FF",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?nome=Jos%E9&acao=ci%C3%AAncia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=cie%CC%82ncia",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=lancar+movimento",
        "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=lancar%20movimento",
    ] {
        assert!(
            ensure_eproc_read_only_url(url).is_err(),
            "URL mutante deveria ser bloqueada: {url}"
        );
    }

    for fields in [
        vec![
            ("hdnDestino".to_string(), "registrar_ciencia".to_string()),
            ("op".to_string(), "dar_ciencia".to_string()),
        ],
        vec![("x".to_string(), "citacao_abrir".to_string())],
        vec![("y".to_string(), "peti%E7%E3o".to_string())],
    ] {
        assert!(
            ensure_eproc_read_only_form(
                "https://eproc1g.tjrs.jus.br/eproc/controlador.php",
                &fields,
            )
            .is_err(),
            "formulário mutante deveria ser bloqueado: {fields:?}"
        );
    }

    // Default-deny no POST TOTP mesmo para ação desconhecida fora da denylist
    let client = MockClient::new(vec![Ok(HttpResponse::new(
        200,
        r#"<html><body><form action="controlador.php?acao=acao_arbitraria_qualquer" method="post">
           <input type="text" name="txtCodigoTotp"/></form></body></html>"#,
    ))]);
    let mut jar = CookieJar::new();
    let opts = EprocTjrsDiagnosticOptions {
        start_url: Some(
            "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=SSO/login".to_string(),
        ),
        totp_code: Some(Zeroizing::new("123456".to_string())),
        ..Default::default()
    };
    assert!(diagnose_eproc_tjrs_read_only(&client, &mut jar, &opts).is_err());
    assert_eq!(client.requests.lock().unwrap().len(), 1);
}

// ---------------------------------------------------------------------
// B-3: pré-validação DER contra OOM scrypt e CPU DoS multi-bag PBKDF2
// ---------------------------------------------------------------------

#[test]
fn b3_rejeita_scrypt_abusivo_multibag_pbkdf2_e_ber_indefinido() {
    let now = now_unix_secs();

    let scrypt_1gib = build_scrypt_pfx(1 << 20, 8, 1);
    let scrypt_512mib = build_scrypt_pfx(1 << 19, 8, 1);
    let scrypt_p5 = build_scrypt_pfx(1 << 14, 8, 5);
    let start = Instant::now();
    assert_eq!(
        inspect_a1_pfx(&scrypt_1gib, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        load_a1_identity(&scrypt_512mib, "pw", now)
            .unwrap_err()
            .kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        inspect_a1_pfx(&scrypt_p5, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert!(start.elapsed() < Duration::from_secs(2));

    // 5 bags × 1M PBKDF2-SHA256 (CPU DoS em ~794 bytes)
    let multibag = build_multibag_pbkdf2_pfx(5, 1_000_000);
    let start_mb = Instant::now();
    assert_eq!(
        inspect_a1_pfx(&multibag, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert!(start_mb.elapsed() < Duration::from_secs(2));

    // 1 bag > 1M iterações
    let single_over = build_multibag_pbkdf2_pfx(1, 1_000_001);
    assert_eq!(
        inspect_a1_pfx(&single_over, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );

    // 17 seções > limite 16
    let too_many_safes = build_multibag_pbkdf2_pfx(17, 1_000);
    assert_eq!(
        inspect_a1_pfx(&too_many_safes, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );

    // BER de comprimento indefinido
    let ber = vec![0x30, 0x80, 0x02, 0x01, 0x03, 0x00, 0x00];
    assert_eq!(
        inspect_a1_pfx(&ber, "pw", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );
}

#[test]
fn b3_subprocesso_ulimit_400m_nao_aborta_com_scrypt_1gib() {
    let exe = std::env::current_exe().expect("executável de teste");
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 400000 && exec \"$1\" b3_helper_ulimit --ignored --exact")
        .arg("sh")
        .arg(exe)
        .status()
        .expect("executar subprocesso com ulimit");
    assert!(
        status.success(),
        "subprocesso com ulimit -v 400000 falhou (exit={:?})",
        status.code()
    );
}

#[test]
#[ignore = "executado em subprocesso por b3_subprocesso_ulimit_400m_nao_aborta_com_scrypt_1gib"]
fn b3_helper_ulimit() {
    let now = now_unix_secs();
    let pfx_512 = build_scrypt_pfx(1 << 19, 8, 1);
    let pfx_1g = build_scrypt_pfx(1 << 20, 8, 1);
    let pfx_r_huge = build_scrypt_pfx(8, 65535, 4);
    let nested_512 = build_nested_scrypt_shrouded_key_pfx(1 << 19, 8, 1, "pw");
    let nested_1g = build_nested_scrypt_shrouded_key_pfx(1 << 20, 8, 1, "pw");
    let nested_sc_1g = build_nested_safe_contents_scrypt_pfx(1 << 20, 8, 1, "pw");
    let nested_secret_pbkdf2 = build_nested_secret_bags_pbkdf2_pfx(5, 1_000_000, "pw");
    assert_eq!(
        inspect_a1_pfx(&pfx_512, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        load_a1_identity(&pfx_1g, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        inspect_a1_pfx(&pfx_r_huge, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        inspect_a1_pfx(&nested_512, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        load_a1_identity(&nested_1g, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    assert_eq!(
        inspect_a1_pfx(&nested_sc_1g, "pw", now).unwrap_err().kind,
        A1ErrorKind::UnsupportedAlgorithm
    );
    // SecretBags são ignorados sem rodar KDF, logo retorna MissingPrivateKey imediatamente.
    let t_sb = Instant::now();
    assert_eq!(
        inspect_a1_pfx(&nested_secret_pbkdf2, "pw", now)
            .unwrap_err()
            .kind,
        A1ErrorKind::MissingPrivateKey
    );
    assert!(t_sb.elapsed() < Duration::from_secs(2));
}

#[test]
fn b_r2_1_subprocesso_ulimit_1000m_e_senha_vazia_2x_e_sr2_1_redirect() {
    let exe = std::env::current_exe().expect("executável de teste");
    let status = Command::new("sh")
        .arg("-c")
        .arg("ulimit -v 1000000 && exec \"$1\" b3_helper_ulimit --ignored --exact")
        .arg("sh")
        .arg(exe)
        .status()
        .expect("executar subprocesso com ulimit 1000m");
    assert!(
        status.success(),
        "subprocesso com ulimit -v 1000000 falhou (exit={:?})",
        status.code()
    );

    // S-R2-2: senha vazia cobra orçamento 2x antes do fallback ZeroLength
    let empty_pw_pfx = build_empty_password_zero_len_pfx_excess_iters(700_000);
    assert_eq!(
        inspect_a1_pfx(&empty_pw_pfx, "", now_unix_secs())
            .unwrap_err()
            .kind,
        A1ErrorKind::UnsupportedAlgorithm
    );

    // S-R2-1: Location relativo sem `?` não herda query anterior (RFC 3986 §5.2.2)
    let pki = generate_pki();
    let id = Arc::new(load_a1_identity(&pki.client_pfx, &pki.password, now_unix_secs()).unwrap());
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_a1_identity(id)
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    cfg.max_retries = 0;
    cfg.total_timeout = Duration::from_secs(5);
    let client = ConcreteHttpClient::try_new(cfg).unwrap();
    let server = LocalMtlsServer::start(
        &pki,
        vec![
            LocalResp::new(302, "").header("Location", "controlador.php"),
            LocalResp::new(
                200,
                "<html><body>Painel do Advogado - Sair do sistema</body></html>",
            ),
        ],
    );
    let mut jar = CookieJar::new();
    let opts = EprocTjrsDiagnosticOptions {
        start_url: Some(format!(
            "{}externo_controlador.php?acao=SSO/login",
            server.base_url()
        )),
        allow_loopback_http_test: true,
        ..Default::default()
    };
    let out = diagnose_eproc_tjrs_read_only(&client, &mut jar, &opts).unwrap();
    assert_eq!(out.status, EprocDiagnosticStatus::SessionValid);
    assert_eq!(
        server.targets(),
        vec![
            (
                "GET".to_string(),
                "/eproc/externo_controlador.php?acao=SSO/login".to_string()
            ),
            ("GET".to_string(), "/eproc/controlador.php".to_string()),
        ]
    );
}

// ---------------------------------------------------------------------
// I-2: max_steps = 1 não mente totp_submitted; HTTP 404 e infraBarraSistema não são SESSION_VALID
// ---------------------------------------------------------------------

#[test]
fn i2_max_steps_1_e_status_404_nao_produzem_falso_positivo() {
    let totp_html = r#"<html><body><form action="controlador.php?acao=autenticacao_totp" method="post">
        <input type="text" name="txtCodigoTotp"/></form></body></html>"#;
    let c1 = MockClient::new(vec![Ok(HttpResponse::new(200, totp_html))]);
    let mut jar1 = CookieJar::new();
    let opts1 = EprocTjrsDiagnosticOptions {
        start_url: Some(
            "https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=SSO/login".to_string(),
        ),
        totp_code: Some(Zeroizing::new("123456".to_string())),
        max_steps: 1,
        ..Default::default()
    };
    let o1 = diagnose_eproc_tjrs_read_only(&c1, &mut jar1, &opts1).unwrap();
    assert_eq!(o1.status, EprocDiagnosticStatus::TotpRequired);
    assert!(
        !o1.totp_submitted,
        "nenhum POST foi enviado com max_steps=1"
    );
    assert_eq!(o1.steps_executed, 1);
    assert_eq!(c1.requests.lock().unwrap().len(), 1);

    let c2 = MockClient::new(vec![Ok(HttpResponse::new(
        404,
        r#"<html><body><div id="infraBarraSistema">Página não encontrada</div></body></html>"#,
    ))]);
    let o2 = diagnose_eproc_tjrs_read_only(&c2, &mut jar1, &opts1).unwrap();
    assert_eq!(o2.status, EprocDiagnosticStatus::PortalUnavailable);
    assert_eq!(o2.status_code, Some(404));

    let c3 = MockClient::new(vec![Ok(HttpResponse::new(
        200,
        r#"<html><body><div id="infraBarraSistema">Portal público</div></body></html>"#,
    ))]);
    let o3 = diagnose_eproc_tjrs_read_only(&c3, &mut jar1, &opts1).unwrap();
    assert_eq!(o3.status, EprocDiagnosticStatus::PortalUnavailable);
}

// ---------------------------------------------------------------------
// I-3: custom roots restrito a 127.0.0.1 e bloqueio de redirect cross-origin com mTLS
// ---------------------------------------------------------------------

#[test]
fn i3_custom_roots_restrito_a_loopback_e_mtls_bloqueia_redirect_cross_origin() {
    let pki = generate_pki();
    let id = Arc::new(load_a1_identity(&pki.client_pfx, &pki.password, now_unix_secs()).unwrap());

    let mut cfg_ext = ConcreteHttpConfig::default()
        .with_allowlist(["eproc1g.tjrs.jus.br"])
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    cfg_ext.max_retries = 0;
    let client_ext = ConcreteHttpClient::try_new(cfg_ext).unwrap();
    let err = client_ext
        .execute(&HttpRequest::get("https://eproc1g.tjrs.jus.br/eproc/"))
        .unwrap_err();
    assert_eq!(err.codigo, TransportErrorCode::HostNotAllowed);

    // Dois servidores em portas distintas = origens distintas (mesmo host 127.0.0.1)
    let target = LocalMtlsServer::start(&pki, vec![LocalResp::new(200, "NAO DEVERIA RECEBER")]);
    let origin = LocalMtlsServer::start(
        &pki,
        vec![LocalResp::new(302, "").header("Location", &format!("{}destino", target.base_url()))],
    );
    let mut cfg_mtls = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .with_a1_identity(id)
        .with_custom_root_certs_for_tests(vec![pki.ca_der.clone()]);
    cfg_mtls.max_retries = 0;
    cfg_mtls.total_timeout = Duration::from_secs(5);
    let mtls = ConcreteHttpClient::try_new(cfg_mtls).unwrap();
    let redir_err = mtls
        .execute(&HttpRequest::get(format!("{}inicio", origin.base_url())))
        .unwrap_err();
    assert_eq!(redir_err.codigo, TransportErrorCode::RedirectBlocked);
    assert_eq!(
        target.targets().len(),
        0,
        "outra origem não deveria receber handshake mTLS"
    );
}

// ---------------------------------------------------------------------
// I-4: DJEN next_marker em lista vazia / falha total / truncamento e escopo office
// ---------------------------------------------------------------------

#[test]
fn i4_djen_next_marker_honesto_e_owner_limpo_em_office() {
    let mut opts = DjenWorkspaceCollectionOptions::new(
        DateOnly::new(2026, 12, 18).unwrap(),
        "2026-12-18T12:00:00Z",
    );
    opts.fetch_options = DjenFetchOptions {
        max_attempts: 1,
        retry_base_delay_ms: 0,
        retry_max_delay_ms: 0,
        min_retry_after_ms: 0,
        allow_loopback_http_test: true,
    };

    // Lista vazia não conclui captura inicial de 60 dias
    let empty_client = MockClient::new(vec![]);
    let empty = collect_djen_workspace_terms(
        &empty_client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &[],
        None,
        &opts,
    );
    assert!(empty.next_marker.initial_capture_completed_at.is_none());
    assert!(empty.next_marker.last_successful_sync_at.is_none());

    // 100% falha preserva marcador anterior e limpa private_owner_user_id em scope=office
    let prev = DjenMarker {
        initial_capture_completed_at: None,
        last_successful_sync_at: Some("2026-12-10T00:00:00Z".to_string()),
        term_cursor: Some(0),
    };
    let mut office_term = DjenWorkspaceTerm::oab("t-off", "000001", "RS");
    office_term.scope = "office".to_string();
    office_term.private_owner_user_id = Some("usuario-que-nao-deve-vazar".to_string());
    let fail_client = MockClient::new(vec![Ok(HttpResponse::new(500, "erro"))]);
    let failed = collect_djen_workspace_terms(
        &fail_client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &[office_term],
        Some(&prev),
        &opts,
    );
    assert_eq!(
        failed.next_marker.last_successful_sync_at.as_deref(),
        Some("2026-12-10T00:00:00Z")
    );
    assert!(failed.next_marker.initial_capture_completed_at.is_none());
    assert_eq!(failed.failed_terms[0].private_owner_user_id, None);

    // Captura inicial truncada por limite de páginas não marca initial_capture_completed_at
    let cnj = make_cnj(55);
    opts.page_size = 1;
    opts.max_pages = 1;
    let trunc_client = MockClient::new(vec![Ok(HttpResponse::new(
        200,
        json!({
            "status": "success",
            "count": 5,
            "items": [{
                "id": "trunc-1",
                "numero_processo": cnj,
                "siglaTribunal": "TJRS",
                "tipoComunicacao": "Intimação",
                "texto": "Item 1",
                "data_disponibilizacao": "2026-12-15"
            }]
        })
        .to_string(),
    ))]);
    let trunc = collect_djen_workspace_terms(
        &trunc_client,
        Some("http://127.0.0.1:9998/api/v1/comunicacao"),
        &[DjenWorkspaceTerm::oab("t-trunc", "000001", "RS")],
        None,
        &opts,
    );
    assert!(trunc.term_results[0].truncated_by_page_limit);
    assert!(trunc.next_marker.initial_capture_completed_at.is_none());
}

// ---------------------------------------------------------------------
// I-5 + S-4: deadline propagado em retries DataJud e detecção de reCAPTCHA
// ---------------------------------------------------------------------

#[test]
fn i5_datajud_respeita_max_run_duration_em_retry_interno_e_s4_recaptcha() {
    let client = MockClient::new(vec![
        Ok(HttpResponse::new(503, "indisponível")),
        Ok(HttpResponse::new(503, "indisponível")),
    ]);
    let options = DataJudBatchOptions {
        batch_size: 20,
        max_processes: 250,
        search_options: DataJudSearchOptions {
            max_attempts: 3,
            retry_base_delay_ms: 10_000,
            retry_max_delay_ms: 10_000,
            min_retry_after_ms: 0,
            size: Some(20),
            from: None,
        },
        max_run_duration: Duration::from_millis(80),
        inter_batch_delay: Duration::ZERO,
        refresh_key_on_auth_error: false,
    };
    let start = Instant::now();
    let outcome = run_datajud_batch_collection_at(
        &client,
        "http://127.0.0.1:9999",
        None,
        true,
        &[make_cnj(1)],
        "chave-sintetica-deadline",
        &options,
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(outcome.budget_exhausted);
    assert_eq!(outcome.failed_batches.len(), 1);
    assert_eq!(
        outcome.failed_batches[0].error.kind,
        DataJudFlowErrorKind::Timeout
    );

    assert_eq!(
        detect_eproc_captcha(r#"<div class="g-recaptcha" data-sitekey="abc"></div>"#),
        Some(CaptchaType::Recaptcha)
    );
}
