//! Inspeção e carregamento de certificado digital A1 (PFX/PKCS#12) em pure Rust.
//!
//! Valida senha, integridade do envelope PKCS#12, presença e compatibilidade
//! criptográfica entre chave privada e certificado folha, e vigência contra
//! relógio UTC injetado. Usa apenas crates pure-Rust (`p12-keystore`,
//! `x509-cert`, `sha2`, `zeroize`, `rustls-rustcrypto`), sem OpenSSL, C, `ring`
//! nem `aws-lc`.
//!
//! Nenhum segredo (senha, chave privada ou bytes brutos do PFX) é exposto em
//! `Debug`, `Display`, `Serialize` ou mensagens de erro.

use std::fmt;

use p12_keystore::{error::Error as P12Error, Pkcs12Archive};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::SigningKey;
use rustls::SignatureScheme;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::name::Name;
use x509_cert::time::Time;
use x509_cert::Certificate as X509Certificate;
use zeroize::Zeroizing;

use crate::dates::DateOnly;
use crate::error::sanitize_error_message;
use crate::secrecy::{mask_document_for_secrecy, mask_name_for_secrecy};
use crate::text::collapse_whitespace;

/// Limite máximo aceito para um arquivo PFX/PKCS#12 A1 em memória (1 MiB).
pub const A1_MAX_PFX_BYTES: usize = 1024 * 1024;

/// Profundidade máxima da cadeia de certificados montada a partir do PFX.
const A1_MAX_CHAIN_LEN: usize = 16;

/// Mensagem de domínio fixa usada para provar matematicamente que a chave
/// privada corresponde à chave pública do certificado folha.
const KEY_MATCH_PROBE: &[u8] = b"atrium-judicial-a1-key-cert-match-v1";

// OIDs de atributos RDN (RFC 4519 / RFC 5280 / PKCS#9).
const OID_CN: &str = "2.5.4.3";
const OID_SURNAME: &str = "2.5.4.4";
const OID_SERIAL_NUMBER: &str = "2.5.4.5";
const OID_COUNTRY: &str = "2.5.4.6";
const OID_LOCALITY: &str = "2.5.4.7";
const OID_STATE: &str = "2.5.4.8";
const OID_ORG: &str = "2.5.4.10";
const OID_ORG_UNIT: &str = "2.5.4.11";
const OID_GIVEN_NAME: &str = "2.5.4.42";
const OID_UID: &str = "0.9.2342.19200300.100.1.1";
const OID_EMAIL: &str = "1.2.840.113549.1.9.1";

// OIDs de algoritmos de chave pública.
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_ED25519: &str = "1.3.101.112";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";

/// Situação temporal de vigência de um certificado A1 em um instante UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A1ValidityStatus {
    Valid,
    Expired,
    NotYetValid,
}

impl A1ValidityStatus {
    /// Código textual estável.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
        }
    }
}

/// Categoria tipada de falha na inspeção ou carregamento de certificado A1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A1ErrorKind {
    PfxTooLarge,
    WrongPassword,
    CorruptedPfx,
    UnsupportedAlgorithm,
    MissingPrivateKey,
    MissingCertificate,
    KeyCertificateMismatch,
    CertificateExpired,
    CertificateNotYetValid,
}

impl A1ErrorKind {
    /// Código textual estável.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PfxTooLarge => "pfx_too_large",
            Self::WrongPassword => "wrong_password",
            Self::CorruptedPfx => "corrupted_pfx",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::MissingPrivateKey => "missing_private_key",
            Self::MissingCertificate => "missing_certificate",
            Self::KeyCertificateMismatch => "key_certificate_mismatch",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateNotYetValid => "certificate_not_yet_valid",
        }
    }
}

/// Erro sanitizado de inspeção/carregamento A1 (nunca contém senha, chave ou bytes do PFX).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{message}")]
pub struct A1Error {
    pub kind: A1ErrorKind,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validity_status: Option<A1ValidityStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

impl A1Error {
    fn new(kind: A1ErrorKind, message: impl Into<String>, secrets: &[&str]) -> Self {
        Self {
            kind,
            message: sanitize_error_message(&message.into(), secrets),
            validity_status: None,
            not_before: None,
            not_after: None,
        }
    }

    fn validity(
        kind: A1ErrorKind,
        status: A1ValidityStatus,
        message: impl Into<String>,
        not_before: String,
        not_after: String,
    ) -> Self {
        Self {
            kind,
            message: sanitize_error_message(&message.into(), &[]),
            validity_status: Some(status),
            not_before: Some(not_before),
            not_after: Some(not_after),
        }
    }
}

/// Metadados reais e mascarados de um certificado A1 inspecionado.
///
/// Nunca contém chave privada, senha, bytes do PFX, número de série completo,
/// fingerprint completo nem documento pessoal em claro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct A1CertificateMetadata {
    pub subject_masked: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub serial_masked: String,
    pub sha256_fingerprint_masked: String,
    pub key_algorithm: String,
    pub chain_len: usize,
    pub has_private_key: bool,
    pub validity_status: A1ValidityStatus,
}

impl A1CertificateMetadata {
    /// Informa se o certificado está vigente no instante Unix UTC informado.
    pub fn is_valid_at(&self, now_utc_unix: i64) -> bool {
        self.not_before_unix <= now_utc_unix && now_utc_unix <= self.not_after_unix
    }
}

/// Identidade A1 validada em memória para uso com mTLS no [`crate::http::ConcreteHttpClient`].
///
/// A chave privada fica em [`Zeroizing`] e é sobrescrita ao descartar. O tipo
/// não implementa `Serialize` nem `Deserialize` e seu `Debug` nunca expõe bytes
/// da chave ou do certificado bruto.
pub struct A1Identity {
    metadata: A1CertificateMetadata,
    cert_chain_der: Vec<Vec<u8>>,
    private_key_pkcs8_der: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for A1Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("A1Identity")
            .field("metadata", &self.metadata)
            .field("cert_chain_len", &self.cert_chain_der.len())
            .field("private_key", &"<redacted>")
            .finish()
    }
}

impl A1Identity {
    /// Metadados públicos mascarados do certificado folha.
    pub fn metadata(&self) -> &A1CertificateMetadata {
        &self.metadata
    }

    /// Verifica vigência contra o relógio Unix UTC injetado.
    pub fn is_valid_at(&self, now_utc_unix: i64) -> bool {
        self.metadata.is_valid_at(now_utc_unix)
    }

    pub(crate) fn rustls_cert_chain(&self) -> Vec<CertificateDer<'static>> {
        self.cert_chain_der
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect()
    }

    pub(crate) fn rustls_private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            self.private_key_pkcs8_der.to_vec(),
        ))
    }

    pub(crate) fn to_ureq_client_cert(&self) -> Result<ureq::tls::ClientCert, String> {
        let certs: Vec<ureq::tls::Certificate<'static>> = self
            .cert_chain_der
            .iter()
            .map(|der| ureq::tls::Certificate::from_der(der.as_slice()).to_owned())
            .collect();
        let pem = encode_pkcs8_pem_zeroizing(&self.private_key_pkcs8_der);
        let key = ureq::tls::PrivateKey::from_pem(pem.as_bytes()).map_err(|_| {
            "Falha ao converter chave privada A1 para o transporte TLS.".to_string()
        })?;
        Ok(ureq::tls::ClientCert::new_with_certs(&certs, key))
    }
}

fn encode_pkcs8_pem_zeroizing(der: &[u8]) -> Zeroizing<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let label = ["PRIVATE", "KEY"].join(" ");
    let mut b64 = Zeroizing::new(String::with_capacity((der.len() / 3 + 1) * 4));
    for chunk in der.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        b64.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        b64.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            b64.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
        if chunk.len() > 2 {
            b64.push(ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            b64.push('=');
        }
    }
    let mut out = Zeroizing::new(String::with_capacity(b64.len() + 96));
    out.push_str("-----");
    out.push_str("BEGIN ");
    out.push_str(&label);
    out.push_str("-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(s) = std::str::from_utf8(line) {
            out.push_str(s);
            out.push('\n');
        }
    }
    out.push_str("-----");
    out.push_str("END ");
    out.push_str(&label);
    out.push_str("-----\n");
    out
}

/// Inspeciona um PFX/PKCS#12 em memória validando tamanho, senha, presença de
/// chave privada + certificado folha e correspondência criptográfica entre eles.
///
/// Retorna os metadados mascarados incluindo `validity_status` (sem falhar
/// quando o certificado está vencido ou ainda não vigente, permitindo diagnóstico).
pub fn inspect_a1_pfx(
    pfx_bytes: &[u8],
    password: &str,
    now_utc_unix: i64,
) -> Result<A1CertificateMetadata, A1Error> {
    let identity = parse_and_match_a1_pfx(pfx_bytes, password, now_utc_unix)?;
    Ok(identity.metadata)
}

/// Carrega e valida um certificado A1 (PFX/PKCS#12) pronto para autenticação
/// mTLS. Rejeita certificados vencidos ou ainda não vigentes contra `now_utc_unix`.
pub fn load_a1_identity(
    pfx_bytes: &[u8],
    password: &str,
    now_utc_unix: i64,
) -> Result<A1Identity, A1Error> {
    let identity = parse_and_match_a1_pfx(pfx_bytes, password, now_utc_unix)?;
    match identity.metadata.validity_status {
        A1ValidityStatus::Valid => Ok(identity),
        A1ValidityStatus::Expired => Err(A1Error::validity(
            A1ErrorKind::CertificateExpired,
            A1ValidityStatus::Expired,
            format!(
                "Certificado A1 expirado em {}.",
                identity.metadata.not_after
            ),
            identity.metadata.not_before.clone(),
            identity.metadata.not_after.clone(),
        )),
        A1ValidityStatus::NotYetValid => Err(A1Error::validity(
            A1ErrorKind::CertificateNotYetValid,
            A1ValidityStatus::NotYetValid,
            format!(
                "Certificado A1 ainda não vigente; início em {}.",
                identity.metadata.not_before
            ),
            identity.metadata.not_before.clone(),
            identity.metadata.not_after.clone(),
        )),
    }
}

struct ParsedCertBag {
    der: Vec<u8>,
    local_key_id: Option<Vec<u8>>,
    cert: X509Certificate,
}

fn parse_and_match_a1_pfx(
    pfx_bytes: &[u8],
    password: &str,
    now_utc_unix: i64,
) -> Result<A1Identity, A1Error> {
    let password_guard = Zeroizing::new(password.to_string());
    let secrets = [password_guard.as_str()];

    if pfx_bytes.is_empty() {
        return Err(A1Error::new(
            A1ErrorKind::CorruptedPfx,
            "Arquivo PFX/PKCS#12 vazio.",
            &secrets,
        ));
    }
    if pfx_bytes.len() > A1_MAX_PFX_BYTES {
        return Err(A1Error::new(
            A1ErrorKind::PfxTooLarge,
            format!("Arquivo PFX/PKCS#12 excede o limite máximo de {A1_MAX_PFX_BYTES} bytes."),
            &secrets,
        ));
    }

    let archive = Pkcs12Archive::from_pkcs12(pfx_bytes, password_guard.as_str())
        .map_err(|err| map_p12_error(err, &secrets))?;

    if archive.keys.is_empty() {
        return Err(A1Error::new(
            A1ErrorKind::MissingPrivateKey,
            "Arquivo PFX/PKCS#12 não contém chave privada utilizável.",
            &secrets,
        ));
    }
    if archive.certs.is_empty() {
        return Err(A1Error::new(
            A1ErrorKind::MissingCertificate,
            "Arquivo PFX/PKCS#12 não contém certificado X.509.",
            &secrets,
        ));
    }

    let mut parsed_certs: Vec<ParsedCertBag> = Vec::with_capacity(archive.certs.len());
    for bag in &archive.certs {
        let der = bag.cert.as_der().to_vec();
        let cert = X509Certificate::from_der(&der).map_err(|_| {
            A1Error::new(
                A1ErrorKind::CorruptedPfx,
                "Certificado X.509 inválido dentro do arquivo PFX/PKCS#12.",
                &secrets,
            )
        })?;
        parsed_certs.push(ParsedCertBag {
            der,
            local_key_id: bag.local_key_id.clone(),
            cert,
        });
    }

    let provider = rustls_rustcrypto::provider();
    let mut matched: Option<(usize, Zeroizing<Vec<u8>>, &'static str)> = None;
    let mut saw_supported_key = false;

    for key_bag in &archive.keys {
        let key_der = Zeroizing::new(key_bag.key.as_der().to_vec());
        let pk_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
        let Ok(signing_key) = provider.key_provider.load_private_key(pk_der) else {
            continue;
        };
        saw_supported_key = true;

        let local_id = key_bag.local_key_id.as_ref().map(AsRef::as_ref);
        let ordered_indices = candidate_cert_indices(&parsed_certs, local_id);
        for idx in ordered_indices {
            let cert = &parsed_certs[idx].cert;
            if let Some(alg_label) = verify_key_matches_cert(&*signing_key, cert, &provider) {
                matched = Some((idx, key_der, alg_label));
                break;
            }
        }
        if matched.is_some() {
            break;
        }
    }

    drop(archive);

    let (leaf_idx, private_key_pkcs8_der, key_algorithm) = match matched {
        Some(pair) => pair,
        None if !saw_supported_key => {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                "Algoritmo da chave privada do PFX/PKCS#12 não é suportado.",
                &secrets,
            ));
        }
        None => {
            return Err(A1Error::new(
                A1ErrorKind::KeyCertificateMismatch,
                "A chave privada do PFX/PKCS#12 não corresponde a nenhum certificado folha presente.",
                &secrets,
            ));
        }
    };

    let cert_chain_der = build_certificate_chain(&parsed_certs, leaf_idx);
    let leaf_der = &parsed_certs[leaf_idx].der;
    let leaf = &parsed_certs[leaf_idx].cert;

    let (not_before, not_before_unix) =
        format_x509_time(&leaf.tbs_certificate().validity().not_before).ok_or_else(|| {
            A1Error::new(
                A1ErrorKind::CorruptedPfx,
                "Data de início de vigência inválida no certificado A1.",
                &secrets,
            )
        })?;
    let (not_after, not_after_unix) =
        format_x509_time(&leaf.tbs_certificate().validity().not_after).ok_or_else(|| {
            A1Error::new(
                A1ErrorKind::CorruptedPfx,
                "Data de término de vigência inválida no certificado A1.",
                &secrets,
            )
        })?;

    let validity_status = if now_utc_unix < not_before_unix {
        A1ValidityStatus::NotYetValid
    } else if now_utc_unix > not_after_unix {
        A1ValidityStatus::Expired
    } else {
        A1ValidityStatus::Valid
    };

    let subject_masked = format_masked_subject(leaf.tbs_certificate().subject());
    let issuer = format_sanitized_issuer(leaf.tbs_certificate().issuer());
    let serial_masked = mask_serial_hex(leaf.tbs_certificate().serial_number().as_bytes());
    let sha256_fingerprint_masked = mask_sha256_fingerprint(leaf_der);

    let metadata = A1CertificateMetadata {
        subject_masked,
        issuer,
        not_before,
        not_after,
        not_before_unix,
        not_after_unix,
        serial_masked,
        sha256_fingerprint_masked,
        key_algorithm: key_algorithm.to_string(),
        chain_len: cert_chain_der.len(),
        has_private_key: true,
        validity_status,
    };

    Ok(A1Identity {
        metadata,
        cert_chain_der,
        private_key_pkcs8_der,
    })
}

fn map_p12_error(err: P12Error, secrets: &[&str]) -> A1Error {
    match err {
        P12Error::MacError(_) | P12Error::UnpadError => A1Error::new(
            A1ErrorKind::WrongPassword,
            "Senha incorreta ou falha de integridade ao abrir o certificado PFX/PKCS#12.",
            secrets,
        ),
        P12Error::Pkcs5Error(msg) => {
            if msg.to_ascii_lowercase().contains("unsupported") {
                A1Error::new(
                    A1ErrorKind::UnsupportedAlgorithm,
                    "Esquema de criptografia PKCS#5 do PFX/PKCS#12 não é suportado.",
                    secrets,
                )
            } else {
                A1Error::new(
                    A1ErrorKind::WrongPassword,
                    "Senha incorreta ou falha ao descriptografar o certificado PFX/PKCS#12.",
                    secrets,
                )
            }
        }
        P12Error::UnsupportedEncryptionScheme | P12Error::UnsupportedMacAlgorithm => A1Error::new(
            A1ErrorKind::UnsupportedAlgorithm,
            "Esquema de criptografia ou MAC do PFX/PKCS#12 não é suportado.",
            secrets,
        ),
        P12Error::InvalidPrivateKey => A1Error::new(
            A1ErrorKind::CorruptedPfx,
            "Chave privada inválida ou corrompida no PFX/PKCS#12.",
            secrets,
        ),
        P12Error::IoError(_)
        | P12Error::DerError(_)
        | P12Error::InvalidVersion
        | P12Error::UnsupportedContentType
        | P12Error::UnsupportedCertificateType
        | P12Error::X509Error(_)
        | P12Error::InvalidLength
        | P12Error::InvalidParameters
        | P12Error::InvalidData => A1Error::new(
            A1ErrorKind::CorruptedPfx,
            "Arquivo PFX/PKCS#12 inválido ou corrompido.",
            secrets,
        ),
    }
}

fn candidate_cert_indices(certs: &[ParsedCertBag], local_key_id: Option<&[u8]>) -> Vec<usize> {
    let mut tier_local_non_ca = Vec::new();
    let mut tier_local_ca = Vec::new();
    let mut tier_non_ca = Vec::new();
    let mut tier_ca = Vec::new();

    for (idx, bag) in certs.iter().enumerate() {
        let is_ca = is_ca_certificate(&bag.cert);
        let id_match = local_key_id.is_some() && bag.local_key_id.as_deref() == local_key_id;
        match (id_match, is_ca) {
            (true, false) => tier_local_non_ca.push(idx),
            (true, true) => tier_local_ca.push(idx),
            (false, false) => tier_non_ca.push(idx),
            (false, true) => tier_ca.push(idx),
        }
    }

    tier_local_non_ca.extend(tier_local_ca);
    tier_local_non_ca.extend(tier_non_ca);
    tier_local_non_ca.extend(tier_ca);
    tier_local_non_ca
}

fn is_ca_certificate(cert: &X509Certificate) -> bool {
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return false;
    };
    let Ok(bc_oid) = ObjectIdentifier::new(OID_BASIC_CONSTRAINTS) else {
        return false;
    };
    for ext in extensions {
        if ext.extn_id == bc_oid {
            if let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes()) {
                return bc.ca;
            }
        }
    }
    false
}

fn key_algorithm_for_spki(cert: &X509Certificate) -> Option<&'static str> {
    let alg = &cert.tbs_certificate().subject_public_key_info().algorithm;
    let oid = alg.oid.to_string();
    match oid.as_str() {
        OID_RSA_ENCRYPTION => Some("RSA"),
        OID_ED25519 => Some("ED25519"),
        OID_EC_PUBLIC_KEY => {
            let param_oid = alg
                .parameters
                .as_ref()
                .and_then(|any| any.decode_as::<ObjectIdentifier>().ok())
                .map(|o| o.to_string());
            match param_oid.as_deref() {
                Some(OID_PRIME256V1) => Some("ECDSA-P256"),
                Some(OID_SECP384R1) => Some("ECDSA-P384"),
                _ => None,
            }
        }
        _ => None,
    }
}

fn candidate_schemes_for_algorithm(alg_label: &str) -> &'static [SignatureScheme] {
    match alg_label {
        "ECDSA-P256" => &[SignatureScheme::ECDSA_NISTP256_SHA256],
        "ECDSA-P384" => &[SignatureScheme::ECDSA_NISTP384_SHA384],
        "ED25519" => &[SignatureScheme::ED25519],
        "RSA" => &[
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA512,
        ],
        _ => &[],
    }
}

fn verify_key_matches_cert(
    signing_key: &dyn SigningKey,
    cert: &X509Certificate,
    provider: &rustls::crypto::CryptoProvider,
) -> Option<&'static str> {
    let alg_label = key_algorithm_for_spki(cert)?;
    let spki_key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()?;
    let schemes = candidate_schemes_for_algorithm(alg_label);
    let signer = signing_key.choose_scheme(schemes)?;
    let chosen_scheme = signer.scheme();
    let signature = signer.sign(KEY_MATCH_PROBE).ok()?;

    let verifiers = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == chosen_scheme)
        .map(|(_, algs)| *algs)?;

    for verifier in verifiers {
        if verifier
            .verify_signature(spki_key, KEY_MATCH_PROBE, &signature)
            .is_ok()
        {
            return Some(alg_label);
        }
    }
    None
}

fn build_certificate_chain(certs: &[ParsedCertBag], leaf_idx: usize) -> Vec<Vec<u8>> {
    let mut chain = vec![certs[leaf_idx].der.clone()];
    let mut current_idx = leaf_idx;

    while chain.len() < A1_MAX_CHAIN_LEN {
        let current = &certs[current_idx].cert;
        if current.tbs_certificate().issuer() == current.tbs_certificate().subject() {
            break;
        }
        let next = certs.iter().enumerate().find(|(_, candidate)| {
            candidate.cert.tbs_certificate().subject() == current.tbs_certificate().issuer()
                && !chain.iter().any(|existing| existing == &candidate.der)
        });
        let Some((next_idx, next_bag)) = next else {
            break;
        };
        chain.push(next_bag.der.clone());
        current_idx = next_idx;
    }

    chain
}

fn format_x509_time(time: &Time) -> Option<(String, i64)> {
    let dt = time.to_date_time();
    let date = DateOnly::new(
        i32::from(dt.year()),
        u32::from(dt.month()),
        u32::from(dt.day()),
    )?;
    let hour = i64::from(dt.hour());
    let minute = i64::from(dt.minutes());
    let second = i64::from(dt.seconds());
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=59).contains(&second) {
        return None;
    }
    let unix = date
        .to_days()
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)?;
    let formatted = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        date.year, date.month, date.day, hour, minute, second
    );
    Some((formatted, unix))
}

fn decode_rdn_value(value: &x509_cert::der::Any) -> String {
    if let Ok(bytes) = value.to_der() {
        if let Ok(s) = x509_cert::der::asn1::Utf8StringRef::from_der(&bytes) {
            return s.as_str().to_string();
        }
        if let Ok(s) = x509_cert::der::asn1::PrintableStringRef::from_der(&bytes) {
            return s.as_str().to_string();
        }
        if let Ok(s) = x509_cert::der::asn1::Ia5StringRef::from_der(&bytes) {
            return s.as_str().to_string();
        }
        if let Ok(s) = x509_cert::der::asn1::TeletexStringRef::from_der(&bytes) {
            return s.as_str().to_string();
        }
        if let Ok(s) = x509_cert::der::asn1::BmpString::from_der(&bytes) {
            return s.to_string();
        }
    }
    String::new()
}

fn mask_long_digit_runs(texto: &str) -> String {
    let mut out = String::with_capacity(texto.len());
    let mut chars = texto.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_digit() {
            let mut run = String::new();
            run.push(c);
            while let Some(&next) = chars.peek() {
                if next.is_ascii_digit() || matches!(next, '.' | '-' | '/') {
                    run.push(next);
                    chars.next();
                } else {
                    break;
                }
            }
            let digits_count = run.chars().filter(|ch| ch.is_ascii_digit()).count();
            if digits_count >= 8 {
                out.push_str(&mask_document_for_secrecy(&run));
            } else {
                out.push_str(&run);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn mask_common_name(cn: &str) -> String {
    let cleaned = collapse_whitespace(cn, 200);
    if cleaned.is_empty() {
        return String::new();
    }
    match cleaned.split_once(':') {
        Some((nome, doc)) => {
            let nome_mask = mask_name_for_secrecy(&mask_long_digit_runs(nome));
            let doc_mask = mask_document_for_secrecy(doc);
            if doc_mask.is_empty() {
                nome_mask
            } else if nome_mask.is_empty() {
                doc_mask
            } else {
                format!("{nome_mask}:{doc_mask}")
            }
        }
        None => mask_name_for_secrecy(&mask_long_digit_runs(&cleaned)),
    }
}

fn format_masked_subject(name: &Name) -> String {
    let mut parts = Vec::new();
    for atv in name.iter() {
        let oid = atv.oid.to_string();
        let raw = collapse_whitespace(&decode_rdn_value(&atv.value), 160);
        if raw.is_empty() {
            continue;
        }
        let piece = match oid.as_str() {
            OID_CN => format!("CN={}", mask_common_name(&raw)),
            OID_GIVEN_NAME | OID_SURNAME => {
                format!("N={}", mask_name_for_secrecy(&mask_long_digit_runs(&raw)))
            }
            OID_EMAIL => "email=***@***".to_string(),
            OID_UID | OID_SERIAL_NUMBER => {
                format!("ID={}", mask_document_for_secrecy(&raw))
            }
            OID_COUNTRY => format!("C={}", mask_long_digit_runs(&raw)),
            OID_STATE => format!("ST={}", mask_long_digit_runs(&raw)),
            OID_LOCALITY => format!("L={}", mask_long_digit_runs(&raw)),
            OID_ORG => format!("O={}", mask_long_digit_runs(&raw)),
            OID_ORG_UNIT => format!("OU={}", mask_long_digit_runs(&raw)),
            _ => continue,
        };
        parts.push(piece);
    }
    if parts.is_empty() {
        "CN=***".to_string()
    } else {
        collapse_whitespace(&parts.join(", "), 240)
    }
}

fn format_sanitized_issuer(name: &Name) -> String {
    let mut parts = Vec::new();
    for atv in name.iter() {
        let oid = atv.oid.to_string();
        let raw = collapse_whitespace(&decode_rdn_value(&atv.value), 160);
        if raw.is_empty() {
            continue;
        }
        let label = match oid.as_str() {
            OID_CN => "CN",
            OID_ORG => "O",
            OID_ORG_UNIT => "OU",
            OID_COUNTRY => "C",
            _ => continue,
        };
        let sanitized = mask_long_digit_runs(&raw);
        parts.push(format!("{label}={sanitized}"));
    }
    if parts.is_empty() {
        "Emissor não identificado".to_string()
    } else {
        collapse_whitespace(&parts.join(", "), 240)
    }
}

fn to_upper_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02X}"));
    }
    out
}

fn mask_serial_hex(bytes: &[u8]) -> String {
    let hex = to_upper_hex(bytes);
    if hex.is_empty() {
        return "***".to_string();
    }
    let tail: String = hex
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("***{tail}")
}

fn mask_sha256_fingerprint(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let hex = to_upper_hex(&digest);
    if hex.len() < 8 {
        return "***".to_string();
    }
    format!("{}...{}", &hex[..4], &hex[hex.len() - 4..])
}
