//! Inspeção e carregamento de certificado digital A1 (PFX/PKCS#12) em pure Rust.
//!
//! Valida senha, integridade do envelope PKCS#12, presença e compatibilidade
//! criptográfica entre chave privada e certificado folha, e vigência contra
//! relógio UTC injetado. Usa apenas crates pure-Rust (`x509-cert`, `der`,
//! `pkcs12`, `pkcs5`, `cbc`, `des`, `rc2`, `hmac`, `sha1`, `sha2`, `zeroize`,
//! `rustls-rustcrypto`), sem OpenSSL, C, `ring`, `aws-lc` nem `rayon`.
//!
//! O envelope PKCS#12 é decodificado diretamente sob um único orçamento
//! cumulativo (`PfxBudget`) aplicado recursivamente a `macData`, seções
//! `EncryptedData`, `ShroudedKeyBag` e `SafeContentsBag`, evitando qualquer
//! alocação `scrypt` abusiva ou amplificação de CPU via bags aninhados.
//!
//! Nenhum segredo (senha, chave privada ou bytes brutos do PFX) é exposto em
//! `Debug`, `Display`, `Serialize` ou mensagens de erro.

use std::fmt;
use std::ops::Deref;

use cbc::cipher::{block_padding::Pkcs7, BlockCipherDecrypt, BlockModeDecrypt, KeyInit, KeyIvInit};
use der::oid::ObjectIdentifier;
use der::{Decode, Encode};
use des::TdesEde3;
use hmac::Mac;
use pkcs12::kdf::{self, Pkcs12KeyType};
use pkcs5::pbes2;
use rc2::Rc2;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::SigningKey;
use rustls::SignatureScheme;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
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

/// Limites estruturais e de custo KDF/MAC aplicados recursivamente durante a
/// decodificação direta de envelopes PFX/PKCS#12.
const A1_MAX_PFX_SAFES: usize = 16;
const A1_MAX_PFX_BAGS: usize = 32;
const A1_MAX_PFX_KEYS: usize = 8;
const A1_MAX_PFX_CERTS: usize = 16;
const A1_MAX_PFX_SECRETS: usize = 8;
const A1_MAX_KDF_ITERATIONS_PER_ENTRY: u64 = 1_000_000;
const A1_MAX_TOTAL_KDF_ITERATIONS: u64 = 1_200_000;
const A1_MAX_SCRYPT_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
const A1_MAX_SCRYPT_BLOCK_SIZE: u64 = 64;
const A1_MAX_SCRYPT_PARALLELISM: u64 = 4;
const A1_MAX_SCRYPT_ENTRIES: usize = 4;
const A1_MAX_KEY_MATCH_ATTEMPTS: usize = 32;
const A1_MAX_DER_DEPTH: usize = 8;
const A1_MAX_BER_DEPTH: usize = 16;
const A1_MAX_BER_NODES: usize = 65_536;

/// Profundidade máxima da cadeia de certificados montada a partir do PFX.
const A1_MAX_CHAIN_LEN: usize = 16;

// OIDs PKCS#12 / PKCS#7 / PKCS#5 / PKCS#9 / digest usados no decodificador orçado.
const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_SCRYPT: &str = "1.3.6.1.4.1.11591.4.11";
const OID_PBE_SHA_3DES: &str = "1.2.840.113549.1.12.1.3";
const OID_PBE_SHA_40RC2: &str = "1.2.840.113549.1.12.1.6";
const OID_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const OID_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const OID_SECRET_BAG: &str = "1.2.840.113549.1.12.10.1.5";
const OID_SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
const OID_LOCAL_KEY_ID: &str = "1.2.840.113549.1.9.21";
const OID_CERT_TYPE_X509: &str = "1.2.840.113549.1.9.22.1";
const OID_SHA1: &str = "1.3.14.3.2.26";
const OID_SHA224: &str = "2.16.840.1.101.3.4.2.4";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_SHA512_224: &str = "2.16.840.1.101.3.4.2.5";
const OID_SHA512_256: &str = "2.16.840.1.101.3.4.2.6";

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
        // Limitação upstream: `rustls::pki_types::PrivatePkcs8KeyDer<'static>` não
        // implementa `ZeroizeOnDrop`/`Drop`. A cópia persistente em `A1Identity`
        // e todo o caminho de decodificação PKCS#12 usam `Zeroizing<Vec<u8>>`.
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

    // Decodificação PKCS#12 direta em memória sob orçamento cumulativo único (`PfxBudget`):
    // valida e cobra recursivamente `macData`, `EncryptedData`, `ShroudedKeyBag` e
    // `SafeContentsBag` antes de qualquer derivação KDF (`scrypt`/`PBKDF2`/`PBES1`),
    // mantendo chaves privadas sempre em `Zeroizing<Vec<u8>>`.
    let archive = decode_pkcs12_budgeted(pfx_bytes, password_guard.as_str(), &secrets)?;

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
    for cert_bag in archive.certs {
        let cert = X509Certificate::from_der(&cert_bag.der).map_err(|_| {
            A1Error::new(
                A1ErrorKind::CorruptedPfx,
                "Certificado X.509 inválido dentro do arquivo PFX/PKCS#12.",
                &secrets,
            )
        })?;
        parsed_certs.push(ParsedCertBag {
            der: cert_bag.der,
            local_key_id: cert_bag.local_key_id,
            cert,
        });
    }

    let provider = rustls_rustcrypto::provider();
    let mut matched: Option<(usize, Zeroizing<Vec<u8>>, &'static str)> = None;
    let mut saw_supported_key = false;
    let mut key_match_attempts = 0usize;

    for key_bag in archive.keys {
        if key_match_attempts >= A1_MAX_KEY_MATCH_ATTEMPTS {
            break;
        }
        let key_der = key_bag.key_der;
        // Limitação upstream: `PrivatePkcs8KeyDer<'static>` não implementa `ZeroizeOnDrop`.
        let pk_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
        let Ok(signing_key) = provider.key_provider.load_private_key(pk_der) else {
            continue;
        };
        saw_supported_key = true;

        let local_id = key_bag.local_key_id.as_deref();
        let ordered_indices = candidate_cert_indices(&parsed_certs, local_id);
        for idx in ordered_indices {
            if key_match_attempts >= A1_MAX_KEY_MATCH_ATTEMPTS {
                break;
            }
            key_match_attempts += 1;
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

// ---------------------------------------------------------------------
// Pré-validação DER/BER leve contra OOM/CPU DoS em envelopes PKCS#12/PFX
// ---------------------------------------------------------------------

#[derive(Default)]
struct PfxBudget {
    total_iterations: u64,
    scrypt_memory_total: u64,
    scrypt_entries: usize,
    safe_count: usize,
    bag_count: usize,
    key_count: usize,
    cert_count: usize,
    secret_count: usize,
}

impl PfxBudget {
    fn charge_iterations(
        &mut self,
        iterations: u64,
        context: &str,
        secrets: &[&str],
    ) -> Result<(), A1Error> {
        if iterations == 0 {
            return Err(A1Error::new(
                A1ErrorKind::CorruptedPfx,
                format!("Contagem de iterações inválida em {context} do PFX/PKCS#12."),
                secrets,
            ));
        }
        if iterations > A1_MAX_KDF_ITERATIONS_PER_ENTRY {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                format!(
                    "Custo KDF/MAC em {context} excede o limite de {A1_MAX_KDF_ITERATIONS_PER_ENTRY} iterações."
                ),
                secrets,
            ));
        }
        let next = self
            .total_iterations
            .checked_add(iterations)
            .ok_or_else(|| {
                A1Error::new(
                    A1ErrorKind::UnsupportedAlgorithm,
                    "Orçamento cumulativo de iterações KDF/MAC excedido no PFX/PKCS#12.",
                    secrets,
                )
            })?;
        if next > A1_MAX_TOTAL_KDF_ITERATIONS {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                format!(
                    "Soma global de iterações KDF/MAC excede o limite de {A1_MAX_TOTAL_KDF_ITERATIONS}."
                ),
                secrets,
            ));
        }
        self.total_iterations = next;
        Ok(())
    }

    fn charge_scrypt(
        &mut self,
        cost_n: u64,
        block_r: u64,
        parallelism_p: u64,
        secrets: &[&str],
    ) -> Result<(), A1Error> {
        if cost_n < 2 || !cost_n.is_power_of_two() || block_r == 0 || parallelism_p == 0 {
            return Err(A1Error::new(
                A1ErrorKind::CorruptedPfx,
                "Parâmetros scrypt inválidos no PFX/PKCS#12.",
                secrets,
            ));
        }
        if parallelism_p > A1_MAX_SCRYPT_PARALLELISM {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                format!("Paralelismo scrypt excede o limite máximo ({A1_MAX_SCRYPT_PARALLELISM})."),
                secrets,
            ));
        }
        if block_r > A1_MAX_SCRYPT_BLOCK_SIZE {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                format!("blockSize scrypt excede o limite máximo ({A1_MAX_SCRYPT_BLOCK_SIZE})."),
                secrets,
            ));
        }
        // Fórmula exata do `scrypt 0.12.0`: aloca b (128*r*p) + v (128*r*N) + t (128*r)
        // = 128 * r * (N + p + 1) bytes simultaneamente.
        let mem = 128u64
            .checked_mul(block_r)
            .and_then(|v| {
                cost_n
                    .checked_add(parallelism_p)
                    .and_then(|s| s.checked_add(1))
                    .and_then(|blocks| v.checked_mul(blocks))
            })
            .ok_or_else(|| {
                A1Error::new(
                    A1ErrorKind::UnsupportedAlgorithm,
                    "Custo de memória scrypt excede o limite seguro.",
                    secrets,
                )
            })?;
        if mem > A1_MAX_SCRYPT_MEMORY_BYTES {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                "Custo de memória scrypt excede o limite seguro de 64 MiB.",
                secrets,
            ));
        }
        let next_entries = self.scrypt_entries.saturating_add(1);
        let next_mem = self.scrypt_memory_total.checked_add(mem).ok_or_else(|| {
            A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                "Orçamento cumulativo de memória scrypt excedido.",
                secrets,
            )
        })?;
        if next_entries > A1_MAX_SCRYPT_ENTRIES || next_mem > A1_MAX_SCRYPT_MEMORY_BYTES {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                "Orçamento cumulativo scrypt excede o limite seguro de 64 MiB.",
                secrets,
            ));
        }
        self.scrypt_entries = next_entries;
        self.scrypt_memory_total = next_mem;
        Ok(())
    }
}

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
}

enum OctetBytes<'a> {
    Borrowed(&'a [u8]),
    Owned(Zeroizing<Vec<u8>>),
}

impl Deref for OctetBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(slice) => slice,
            Self::Owned(buf) => buf.as_slice(),
        }
    }
}

impl OctetBytes<'_> {
    /// Uso restrito a campos públicos não sensíveis (ex.: certificado X.509 e `localKeyId`).
    fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Borrowed(slice) => slice.to_vec(),
            Self::Owned(mut buf) => std::mem::take(&mut *buf),
        }
    }

    fn into_zeroizing_vec(self) -> Zeroizing<Vec<u8>> {
        match self {
            Self::Borrowed(slice) => Zeroizing::new(slice.to_vec()),
            Self::Owned(buf) => buf,
        }
    }
}

fn parse_definite_length(bytes: &[u8], pos: &mut usize, len_byte: u8) -> Option<usize> {
    if len_byte < 0x80 {
        return Some(usize::from(len_byte));
    }
    let num_octets = usize::from(len_byte & 0x7f);
    if num_octets == 0 || num_octets > std::mem::size_of::<usize>() {
        return None;
    }
    let end = pos.checked_add(num_octets)?;
    let slice = bytes.get(*pos..end)?;
    // Exige codificação mínima de comprimento.
    if slice.first() == Some(&0) {
        return None;
    }
    let mut acc = 0usize;
    for &b in slice {
        acc = acc.checked_shl(8)?.checked_add(usize::from(b))?;
    }
    if acc < 0x80 {
        return None;
    }
    *pos = end;
    Some(acc)
}

/// Localiza o terminador `EOC` (`0x00 0x00`) correspondente a uma tag construída
/// BER de comprimento indefinido (`0x80`), aplicando limites de profundidade e nós.
fn scan_ber_indefinite_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    let mut depth = 1usize;
    let mut nodes = 0usize;

    while pos < bytes.len() {
        let tag = *bytes.get(pos)?;
        if tag == 0x00 {
            let second = *bytes.get(pos.checked_add(1)?)?;
            if second != 0x00 {
                return None;
            }
            depth -= 1;
            if depth == 0 {
                return Some(pos);
            }
            pos = pos.checked_add(2)?;
            continue;
        }

        nodes = nodes.checked_add(1)?;
        if nodes > A1_MAX_BER_NODES {
            return None;
        }

        // Tags de múltiplos octetos não são esperadas em estruturas PKCS#12/PBES2/MAC.
        if (tag & 0x1f) == 0x1f {
            return None;
        }
        pos = pos.checked_add(1)?;
        let len_byte = *bytes.get(pos)?;
        pos = pos.checked_add(1)?;

        if len_byte == 0x80 {
            // X.690 §8.1.3.6: comprimento indefinido é válido apenas em tags construídas.
            if (tag & 0x20) == 0 {
                return None;
            }
            depth = depth.checked_add(1)?;
            if depth > A1_MAX_BER_DEPTH {
                return None;
            }
        } else {
            let len = parse_definite_length(bytes, &mut pos, len_byte)?;
            pos = pos.checked_add(len)?;
            if pos > bytes.len() {
                return None;
            }
        }
    }

    None
}

fn concat_constructed_octets(
    bytes: &[u8],
    depth: usize,
    nodes: &mut usize,
    out: &mut Zeroizing<Vec<u8>>,
) -> Option<()> {
    if depth > A1_MAX_BER_DEPTH {
        return None;
    }
    let mut cur = DerCursor::new(bytes);
    while !cur.is_empty() {
        *nodes = nodes.checked_add(1)?;
        if *nodes > A1_MAX_BER_NODES {
            return None;
        }
        let child = cur.read_tlv()?;
        match child.tag {
            0x04 => {
                if out.len().checked_add(child.value.len())? > A1_MAX_PFX_BYTES {
                    return None;
                }
                out.extend_from_slice(child.value);
            }
            0x24 => {
                concat_constructed_octets(child.value, depth + 1, nodes, out)?;
            }
            _ => return None,
        }
    }
    Some(())
}

struct DerCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DerCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn read_tlv(&mut self) -> Option<DerTlv<'a>> {
        let tag = *self.bytes.get(self.pos)?;
        // Tags de múltiplos octetos e EOC solto (0x00) não são esperados em PKCS#12/PBES2/MAC.
        if tag == 0x00 || (tag & 0x1f) == 0x1f {
            return None;
        }
        self.pos = self.pos.checked_add(1)?;
        let len_byte = *self.bytes.get(self.pos)?;
        self.pos = self.pos.checked_add(1)?;
        let (value, next_pos) = if len_byte == 0x80 {
            // X.690 §8.1.3.6: comprimento indefinido é válido apenas em tags construídas.
            if (tag & 0x20) == 0 {
                return None;
            }
            let eoc_start = scan_ber_indefinite_end(self.bytes, self.pos)?;
            let value = self.bytes.get(self.pos..eoc_start)?;
            (value, eoc_start.checked_add(2)?)
        } else {
            let len = parse_definite_length(self.bytes, &mut self.pos, len_byte)?;
            let end = self.pos.checked_add(len)?;
            let value = self.bytes.get(self.pos..end)?;
            (value, end)
        };
        self.pos = next_pos;
        Some(DerTlv { tag, value })
    }

    fn read_tlv_with_raw(&mut self) -> Option<(DerTlv<'a>, &'a [u8])> {
        let start = self.pos;
        let tlv = self.read_tlv()?;
        let raw = self.bytes.get(start..self.pos)?;
        Some((tlv, raw))
    }

    fn read_sequence(&mut self) -> Option<&'a [u8]> {
        let tlv = self.read_tlv()?;
        (tlv.tag == 0x30).then_some(tlv.value)
    }

    fn read_context_explicit(&mut self, tag_num: u8) -> Option<&'a [u8]> {
        let tlv = self.read_tlv()?;
        (tlv.tag == (0xa0 | tag_num)).then_some(tlv.value)
    }

    /// Lê um `OCTET STRING` primitivo (`0x04`, zero-copy) ou construído BER (`0x24`,
    /// definido ou indefinido), concatenando segmentos `0x04`/`0x24` em `Zeroizing<Vec<u8>>`.
    fn read_octet_string_zeroizing(&mut self) -> Option<OctetBytes<'a>> {
        let tlv = self.read_tlv()?;
        match tlv.tag {
            0x04 => Some(OctetBytes::Borrowed(tlv.value)),
            0x24 => {
                let mut out =
                    Zeroizing::new(Vec::with_capacity(tlv.value.len().min(A1_MAX_PFX_BYTES)));
                let mut nodes = 0usize;
                concat_constructed_octets(tlv.value, 1, &mut nodes, &mut out)?;
                Some(OctetBytes::Owned(out))
            }
            _ => None,
        }
    }

    /// Lê um `[tag_num] IMPLICIT OCTET STRING` primitivo (`0x80 | tag_num`, zero-copy)
    /// ou construído BER (`0xa0 | tag_num`, definido ou indefinido), concatenando
    /// segmentos `0x04`/`0x24` em `Zeroizing<Vec<u8>>`.
    fn read_implicit_octet_string_zeroizing(&mut self, tag_num: u8) -> Option<OctetBytes<'a>> {
        let tlv = self.read_tlv()?;
        if tlv.tag == (0x80 | tag_num) {
            Some(OctetBytes::Borrowed(tlv.value))
        } else if tlv.tag == (0xa0 | tag_num) {
            let mut out = Zeroizing::new(Vec::with_capacity(tlv.value.len().min(A1_MAX_PFX_BYTES)));
            let mut nodes = 0usize;
            concat_constructed_octets(tlv.value, 1, &mut nodes, &mut out)?;
            Some(OctetBytes::Owned(out))
        } else {
            None
        }
    }

    fn read_oid(&mut self) -> Option<String> {
        let tlv = self.read_tlv()?;
        (tlv.tag == 0x06).then_some(())?;
        decode_oid_value(tlv.value)
    }

    fn read_non_negative_u64(&mut self) -> Option<u64> {
        let tlv = self.read_tlv()?;
        (tlv.tag == 0x02).then_some(())?;
        decode_der_non_negative_u64(tlv.value)
    }
}

fn decode_der_non_negative_u64(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    // Inteiro negativo (bit de sinal = 1).
    if value[0] & 0x80 != 0 {
        return None;
    }
    // Rejeita padding não mínimo (dois bytes iniciais 0x00 com próximo MSB = 0).
    if value.len() >= 2 && value[0] == 0x00 && (value[1] & 0x80) == 0 {
        return None;
    }
    let trimmed = if value.len() > 1 && value[0] == 0x00 {
        &value[1..]
    } else {
        value
    };
    if trimmed.len() > 8 {
        return None;
    }
    let mut acc = 0u64;
    for &b in trimmed {
        acc = (acc << 8) | u64::from(b);
    }
    Some(acc)
}

fn decode_oid_value(value: &[u8]) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let first = u64::from(value[0]);
    let (arc0, arc1) = if first < 40 {
        (0u64, first)
    } else if first < 80 {
        (1u64, first - 40)
    } else {
        (2u64, first - 80)
    };
    let mut parts = vec![arc0.to_string(), arc1.to_string()];
    let mut idx = 1usize;
    while idx < value.len() {
        if value[idx] == 0x80 {
            // Rejeita codificação base-128 não mínima.
            return None;
        }
        let mut arc = 0u64;
        let mut done = false;
        while idx < value.len() {
            let b = value[idx];
            idx += 1;
            arc = arc.checked_shl(7)?.checked_add(u64::from(b & 0x7f))?;
            if (b & 0x80) == 0 {
                done = true;
                break;
            }
        }
        if !done {
            return None;
        }
        parts.push(arc.to_string());
    }
    Some(parts.join("."))
}

fn is_supported_mac_oid(oid: &str) -> bool {
    matches!(
        oid,
        OID_SHA1
            | OID_SHA224
            | OID_SHA256
            | OID_SHA384
            | OID_SHA512
            | OID_SHA512_224
            | OID_SHA512_256
    )
}

#[derive(Clone, Copy)]
enum PfxPassword<'a> {
    Text(&'a str),
    ZeroLength,
}

impl PfxPassword<'_> {
    fn as_utf8(&self) -> &[u8] {
        match self {
            Self::Text(s) => s.as_bytes(),
            Self::ZeroLength => &[],
        }
    }

    fn derive_pkcs12_key<D>(
        &self,
        salt: &[u8],
        id: Pkcs12KeyType,
        rounds: i32,
        key_len: usize,
    ) -> Result<Zeroizing<Vec<u8>>, ()>
    where
        D: hmac::digest::Digest
            + hmac::digest::FixedOutputReset
            + hmac::digest::block_api::BlockSizeUser,
    {
        let derived = match self {
            Self::Text(pass) => kdf::derive_key_utf8::<D>(pass, salt, id, rounds, key_len),
            Self::ZeroLength => kdf::derive_key::<D>(&[], salt, id, rounds, key_len),
        }
        .map_err(|_| ())?;
        Ok(Zeroizing::new(derived))
    }
}

struct DecodedKeyBag {
    local_key_id: Option<Vec<u8>>,
    key_der: Zeroizing<Vec<u8>>,
}

struct DecodedCertBag {
    local_key_id: Option<Vec<u8>>,
    der: Vec<u8>,
}

#[derive(Default)]
struct DecodedPkcs12Archive {
    keys: Vec<DecodedKeyBag>,
    certs: Vec<DecodedCertBag>,
}

enum PfxEncSpec {
    Pbes2 {
        params_raw: Vec<u8>,
        kdf: PfxKdfCost,
    },
    Pbes1 {
        oid: &'static str,
        salt: Zeroizing<Vec<u8>>,
        iterations: u64,
    },
}

enum PfxKdfCost {
    Pbkdf2 { iterations: u64 },
    Scrypt { n: u64, r: u64, p: u64 },
}

impl PfxEncSpec {
    fn charge(&self, budget: &mut PfxBudget, secrets: &[&str]) -> Result<(), A1Error> {
        match self {
            Self::Pbes2 { kdf, .. } => match kdf {
                PfxKdfCost::Pbkdf2 { iterations } => {
                    budget.charge_iterations(*iterations, "PBKDF2", secrets)
                }
                PfxKdfCost::Scrypt { n, r, p } => budget.charge_scrypt(*n, *r, *p, secrets),
            },
            Self::Pbes1 { iterations, .. } => {
                budget.charge_iterations(*iterations, "PBES1", secrets)
            }
        }
    }
}

fn decode_pkcs12_budgeted(
    pfx_bytes: &[u8],
    password: &str,
    secrets: &[&str],
) -> Result<DecodedPkcs12Archive, A1Error> {
    let corrupt = |msg: &str| A1Error::new(A1ErrorKind::CorruptedPfx, msg, secrets);
    let mut root = DerCursor::new(pfx_bytes);
    let pfx_seq = root
        .read_sequence()
        .ok_or_else(|| corrupt("Envelope DER/BER do PFX/PKCS#12 inválido."))?;
    if !root.is_empty() {
        return Err(corrupt(
            "Envelope DER/BER do PFX/PKCS#12 contém bytes excedentes.",
        ));
    }

    let mut pfx = DerCursor::new(pfx_seq);
    let version = pfx
        .read_non_negative_u64()
        .ok_or_else(|| corrupt("Versão do PFX/PKCS#12 inválida."))?;
    if version != 3 {
        return Err(corrupt("Versão do PFX/PKCS#12 não suportada."));
    }

    let auth_safe_seq = pfx
        .read_sequence()
        .ok_or_else(|| corrupt("authSafe do PFX/PKCS#12 inválido."))?;
    let mac_seq = if !pfx.is_empty() {
        let m = pfx
            .read_sequence()
            .ok_or_else(|| corrupt("macData do PFX/PKCS#12 inválido."))?;
        if !pfx.is_empty() {
            return Err(corrupt("Campos inesperados no PFX/PKCS#12."));
        }
        Some(m)
    } else {
        None
    };

    // authSafe deve ser ContentInfo(id-data, [0] EXPLICIT OCTET STRING).
    let mut auth_safe = DerCursor::new(auth_safe_seq);
    let ct = auth_safe
        .read_oid()
        .ok_or_else(|| corrupt("contentType de authSafe inválido."))?;
    if ct != OID_DATA {
        return Err(A1Error::new(
            A1ErrorKind::UnsupportedAlgorithm,
            "Tipo de conteúdo authSafe do PFX/PKCS#12 não é suportado.",
            secrets,
        ));
    }
    let content_ctx = auth_safe
        .read_context_explicit(0)
        .ok_or_else(|| corrupt("Conteúdo de authSafe ausente ou inválido."))?;
    if !auth_safe.is_empty() {
        return Err(corrupt("authSafe contém campos inesperados."));
    }
    let mut content_os_cursor = DerCursor::new(content_ctx);
    let safes_bytes = content_os_cursor
        .read_octet_string_zeroizing()
        .ok_or_else(|| corrupt("OctetString de authSafe inválido."))?;
    if !content_os_cursor.is_empty() {
        return Err(corrupt("OctetString de authSafe contém bytes excedentes."));
    }

    let mut budget = PfxBudget::default();
    let mut effective_password = PfxPassword::Text(password);

    // Fase 1 (custo zero de KDF): valida e contabiliza macData e todas as seções
    // e bags visíveis antes de executar qualquer derivação de chave.
    let mac_spec = match mac_seq {
        Some(mac_bytes) => {
            let spec = parse_mac_data(mac_bytes, secrets)?;
            budget.charge_iterations(spec.iterations, "MAC", secrets)?;
            Some(spec)
        }
        None => None,
    };

    let mut safes_root = DerCursor::new(&safes_bytes);
    let safes_seq = safes_root
        .read_sequence()
        .ok_or_else(|| corrupt("AuthenticatedSafe do PFX/PKCS#12 inválido."))?;
    if !safes_root.is_empty() {
        return Err(corrupt(
            "AuthenticatedSafe do PFX/PKCS#12 contém bytes excedentes.",
        ));
    }
    let parsed_safes = parse_auth_safe_items(safes_seq, &mut budget, secrets)?;

    // Fase 2: verifica MAC sobre o conteúdo concatenado de authSafe (RFC 7292 §4)
    // e descriptografa usando o mesmo `PfxBudget` cumulativo.
    if let Some(mac_spec) = mac_spec {
        if verify_mac_spec(&mac_spec, effective_password, &safes_bytes).is_err() {
            if password.is_empty() {
                budget.charge_iterations(mac_spec.iterations, "MAC", secrets)?;
                effective_password = PfxPassword::ZeroLength;
                verify_mac_spec(&mac_spec, effective_password, &safes_bytes).map_err(|_| {
                    A1Error::new(
                        A1ErrorKind::WrongPassword,
                        "Senha incorreta ou falha de integridade ao abrir o certificado PFX/PKCS#12.",
                        secrets,
                    )
                })?;
            } else {
                return Err(A1Error::new(
                    A1ErrorKind::WrongPassword,
                    "Senha incorreta ou falha de integridade ao abrir o certificado PFX/PKCS#12.",
                    secrets,
                ));
            }
        }
    }

    let mut archive = DecodedPkcs12Archive::default();
    for item in parsed_safes {
        match item {
            ParsedSafeItem::Data(bags) => {
                exec_safe_contents_bags(
                    bags,
                    effective_password,
                    &mut budget,
                    &mut archive,
                    secrets,
                )?;
            }
            ParsedSafeItem::EncryptedData {
                spec,
                ciphertext,
                depth,
            } => {
                if ciphertext.is_empty() {
                    continue;
                }
                let plaintext = decrypt_precharged(
                    &spec,
                    &ciphertext,
                    effective_password,
                    &mut budget,
                    secrets,
                )?;
                // Inspeciona e pré-contabiliza recursivamente todo o SafeContents interno
                // sob o mesmo `PfxBudget` antes de executar qualquer KDF de bag aninhado.
                let inner_bags =
                    parse_safe_contents_bags(&plaintext, &mut budget, secrets, depth + 1)?;
                exec_safe_contents_bags(
                    inner_bags,
                    effective_password,
                    &mut budget,
                    &mut archive,
                    secrets,
                )?;
            }
        }
    }

    Ok(archive)
}

struct MacSpec<'a> {
    oid: String,
    salt: OctetBytes<'a>,
    digest: OctetBytes<'a>,
    iterations: u64,
}

fn parse_mac_data<'a>(mac_seq: &'a [u8], secrets: &[&str]) -> Result<MacSpec<'a>, A1Error> {
    let corrupt = |msg: &str| A1Error::new(A1ErrorKind::CorruptedPfx, msg, secrets);
    let mut cur = DerCursor::new(mac_seq);
    let digest_info_seq = cur
        .read_sequence()
        .ok_or_else(|| corrupt("DigestInfo de macData inválido."))?;
    let mut di = DerCursor::new(digest_info_seq);
    let alg_seq = di
        .read_sequence()
        .ok_or_else(|| corrupt("Algoritmo de MAC inválido."))?;
    let mut alg = DerCursor::new(alg_seq);
    let mac_oid = alg
        .read_oid()
        .ok_or_else(|| corrupt("OID de MAC inválido."))?;
    if !is_supported_mac_oid(&mac_oid) {
        return Err(A1Error::new(
            A1ErrorKind::UnsupportedAlgorithm,
            "Algoritmo de MAC do PFX/PKCS#12 não é suportado.",
            secrets,
        ));
    }
    let digest = di
        .read_octet_string_zeroizing()
        .ok_or_else(|| corrupt("Resumo de MAC inválido."))?;
    let salt = cur
        .read_octet_string_zeroizing()
        .ok_or_else(|| corrupt("Salt de MAC inválido."))?;
    let iterations = if cur.is_empty() {
        1u64
    } else {
        let it = cur
            .read_non_negative_u64()
            .ok_or_else(|| corrupt("Iterações de MAC inválidas ou negativas."))?;
        if !cur.is_empty() {
            return Err(corrupt("Campos inesperados em macData."));
        }
        it
    };
    Ok(MacSpec {
        oid: mac_oid,
        salt,
        digest,
        iterations,
    })
}

fn verify_mac_with_digest<D>(spec: &MacSpec<'_>, password: PfxPassword<'_>, data: &[u8]) -> bool
where
    D: hmac::EagerHash + hmac::digest::Digest + hmac::digest::FixedOutputReset,
{
    let Ok(rounds) = i32::try_from(spec.iterations) else {
        return false;
    };
    let key_len = <D as hmac::digest::OutputSizeUser>::output_size();
    let Ok(key) = password.derive_pkcs12_key::<D>(&spec.salt, Pkcs12KeyType::Mac, rounds, key_len)
    else {
        return false;
    };
    let Ok(mut mac) = hmac::Hmac::<D>::new_from_slice(&key) else {
        return false;
    };
    mac.update(data);
    mac.verify_slice(&spec.digest).is_ok()
}

fn verify_mac_spec(spec: &MacSpec<'_>, password: PfxPassword<'_>, data: &[u8]) -> Result<(), ()> {
    let ok = match spec.oid.as_str() {
        OID_SHA1 => verify_mac_with_digest::<Sha1>(spec, password, data),
        OID_SHA224 => verify_mac_with_digest::<Sha224>(spec, password, data),
        OID_SHA256 => verify_mac_with_digest::<Sha256>(spec, password, data),
        OID_SHA384 => verify_mac_with_digest::<Sha384>(spec, password, data),
        OID_SHA512 => verify_mac_with_digest::<Sha512>(spec, password, data),
        OID_SHA512_224 => verify_mac_with_digest::<Sha512_224>(spec, password, data),
        OID_SHA512_256 => verify_mac_with_digest::<Sha512_256>(spec, password, data),
        _ => false,
    };
    ok.then_some(()).ok_or(())
}

enum ParsedSafeItem {
    Data(Vec<ParsedSafeBag>),
    EncryptedData {
        spec: PfxEncSpec,
        ciphertext: Zeroizing<Vec<u8>>,
        depth: usize,
    },
}

enum ParsedSafeBag {
    Key {
        local_key_id: Option<Vec<u8>>,
        key_der: Zeroizing<Vec<u8>>,
    },
    Cert {
        local_key_id: Option<Vec<u8>>,
        cert_der: Vec<u8>,
    },
    ShroudedKey {
        local_key_id: Option<Vec<u8>>,
        spec: PfxEncSpec,
        ciphertext: Zeroizing<Vec<u8>>,
    },
    NestedSafeContents(Vec<ParsedSafeBag>),
}

fn parse_auth_safe_items(
    safes_seq: &[u8],
    budget: &mut PfxBudget,
    secrets: &[&str],
) -> Result<Vec<ParsedSafeItem>, A1Error> {
    let corrupt = |msg: &str| A1Error::new(A1ErrorKind::CorruptedPfx, msg, secrets);
    let mut items = Vec::new();
    let mut safes = DerCursor::new(safes_seq);
    while !safes.is_empty() {
        budget.safe_count = budget.safe_count.saturating_add(1);
        if budget.safe_count > A1_MAX_PFX_SAFES {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                format!("PFX/PKCS#12 excede o limite de {A1_MAX_PFX_SAFES} seções."),
                secrets,
            ));
        }
        let safe_seq = safes
            .read_sequence()
            .ok_or_else(|| corrupt("Seção ContentInfo inválida no PFX/PKCS#12."))?;
        items.push(parse_auth_safe_item(safe_seq, budget, secrets, 1)?);
    }
    Ok(items)
}

fn parse_auth_safe_item(
    safe_seq: &[u8],
    budget: &mut PfxBudget,
    secrets: &[&str],
    depth: usize,
) -> Result<ParsedSafeItem, A1Error> {
    if depth > A1_MAX_DER_DEPTH {
        return Err(A1Error::new(
            A1ErrorKind::CorruptedPfx,
            "Profundidade ASN.1 excessiva no PFX/PKCS#12.",
            secrets,
        ));
    }
    let corrupt = |msg: &str| A1Error::new(A1ErrorKind::CorruptedPfx, msg, secrets);
    let mut cur = DerCursor::new(safe_seq);
    let ct = cur
        .read_oid()
        .ok_or_else(|| corrupt("contentType de seção do PFX/PKCS#12 inválido."))?;
    let content_ctx = cur
        .read_context_explicit(0)
        .ok_or_else(|| corrupt("Conteúdo de seção do PFX/PKCS#12 inválido."))?;
    if !cur.is_empty() {
        return Err(corrupt("Seção ContentInfo contém campos inesperados."));
    }

    match ct.as_str() {
        OID_DATA => {
            let mut os_cur = DerCursor::new(content_ctx);
            let data_bytes = os_cur
                .read_octet_string_zeroizing()
                .ok_or_else(|| corrupt("OctetString de seção de dados inválido."))?;
            if !os_cur.is_empty() {
                return Err(corrupt("Seção de dados contém bytes excedentes."));
            }
            let bags = parse_safe_contents_bags(&data_bytes, budget, secrets, depth + 1)?;
            Ok(ParsedSafeItem::Data(bags))
        }
        OID_ENCRYPTED_DATA => {
            let mut ed_root = DerCursor::new(content_ctx);
            let ed_seq = ed_root
                .read_sequence()
                .ok_or_else(|| corrupt("EncryptedData inválido no PFX/PKCS#12."))?;
            if !ed_root.is_empty() {
                return Err(corrupt("EncryptedData contém bytes excedentes."));
            }
            let mut ed = DerCursor::new(ed_seq);
            let version = ed
                .read_non_negative_u64()
                .ok_or_else(|| corrupt("Versão de EncryptedData inválida."))?;
            if version != 0 {
                return Err(corrupt("Versão de EncryptedData não suportada."));
            }
            let eci_seq = ed
                .read_sequence()
                .ok_or_else(|| corrupt("EncryptedContentInfo inválido."))?;
            let mut eci = DerCursor::new(eci_seq);
            let _inner_ct = eci
                .read_oid()
                .ok_or_else(|| corrupt("contentType interno de EncryptedData inválido."))?;
            let alg_seq = eci
                .read_sequence()
                .ok_or_else(|| corrupt("Algoritmo de EncryptedData inválido."))?;
            let spec = parse_encryption_algorithm(alg_seq, secrets)?;
            let ciphertext = if eci.is_empty() {
                Zeroizing::new(Vec::new())
            } else {
                let ct = eci
                    .read_implicit_octet_string_zeroizing(0)
                    .ok_or_else(|| corrupt("encryptedContent de EncryptedData inválido."))?;
                if !eci.is_empty() {
                    return Err(corrupt("encryptedContent de EncryptedData inválido."));
                }
                ct.into_zeroizing_vec()
            };
            if !ciphertext.is_empty() {
                spec.charge(budget, secrets)?;
            }
            Ok(ParsedSafeItem::EncryptedData {
                spec,
                ciphertext,
                depth,
            })
        }
        _ => Err(A1Error::new(
            A1ErrorKind::UnsupportedAlgorithm,
            "Tipo de seção do PFX/PKCS#12 não é suportado.",
            secrets,
        )),
    }
}

fn extract_local_key_id_attr(attrs_bytes: &[u8]) -> Option<Vec<u8>> {
    let mut cur = DerCursor::new(attrs_bytes);
    while !cur.is_empty() {
        let attr_seq = cur.read_sequence()?;
        let mut attr = DerCursor::new(attr_seq);
        let oid = attr.read_oid()?;
        if oid == OID_LOCAL_KEY_ID {
            let set_tlv = attr.read_tlv()?;
            if set_tlv.tag == 0x31 {
                return DerCursor::new(set_tlv.value)
                    .read_octet_string_zeroizing()
                    .map(OctetBytes::into_vec);
            }
        }
    }
    None
}

fn parse_safe_contents_bags(
    data_bytes: &[u8],
    budget: &mut PfxBudget,
    secrets: &[&str],
    depth: usize,
) -> Result<Vec<ParsedSafeBag>, A1Error> {
    if depth > A1_MAX_DER_DEPTH {
        return Err(A1Error::new(
            A1ErrorKind::CorruptedPfx,
            "Profundidade ASN.1 excessiva no SafeContents.",
            secrets,
        ));
    }
    let corrupt = |msg: &str| A1Error::new(A1ErrorKind::CorruptedPfx, msg, secrets);
    let mut root = DerCursor::new(data_bytes);
    let seq = root
        .read_sequence()
        .ok_or_else(|| corrupt("SafeContents inválido no PFX/PKCS#12."))?;
    if !root.is_empty() {
        return Err(corrupt("SafeContents contém bytes excedentes."));
    }
    let mut bags = Vec::new();
    let mut cur = DerCursor::new(seq);
    while !cur.is_empty() {
        budget.bag_count = budget.bag_count.saturating_add(1);
        if budget.bag_count > A1_MAX_PFX_BAGS {
            return Err(A1Error::new(
                A1ErrorKind::UnsupportedAlgorithm,
                format!("PFX/PKCS#12 excede o limite de {A1_MAX_PFX_BAGS} bags."),
                secrets,
            ));
        }
        let bag_seq = cur
            .read_sequence()
            .ok_or_else(|| corrupt("SafeBag inválido no PFX/PKCS#12."))?;
        let mut bag = DerCursor::new(bag_seq);
        let bag_oid = bag
            .read_oid()
            .ok_or_else(|| corrupt("OID de SafeBag inválido no PFX/PKCS#12."))?;
        let bag_val_ctx = bag
            .read_context_explicit(0)
            .ok_or_else(|| corrupt("Valor de SafeBag ausente ou inválido."))?;
        let local_key_id = if !bag.is_empty() {
            let attrs_tlv = bag
                .read_tlv()
                .ok_or_else(|| corrupt("Atributos de SafeBag inválidos."))?;
            if attrs_tlv.tag == 0x31 {
                extract_local_key_id_attr(attrs_tlv.value)
            } else {
                None
            }
        } else {
            None
        };

        match bag_oid.as_str() {
            OID_KEY_BAG => {
                budget.key_count = budget.key_count.saturating_add(1);
                if budget.key_count > A1_MAX_PFX_KEYS {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        format!("PFX/PKCS#12 excede o limite de {A1_MAX_PFX_KEYS} chaves."),
                        secrets,
                    ));
                }
                bags.push(ParsedSafeBag::Key {
                    local_key_id,
                    key_der: Zeroizing::new(bag_val_ctx.to_vec()),
                });
            }
            OID_CERT_BAG => {
                budget.cert_count = budget.cert_count.saturating_add(1);
                if budget.cert_count > A1_MAX_PFX_CERTS {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        format!("PFX/PKCS#12 excede o limite de {A1_MAX_PFX_CERTS} certificados."),
                        secrets,
                    ));
                }
                let mut cb_root = DerCursor::new(bag_val_ctx);
                let cb_seq = cb_root
                    .read_sequence()
                    .ok_or_else(|| corrupt("CertBag inválido no PFX/PKCS#12."))?;
                if !cb_root.is_empty() {
                    return Err(corrupt("CertBag contém bytes excedentes."));
                }
                let mut cb = DerCursor::new(cb_seq);
                let cert_type = cb
                    .read_oid()
                    .ok_or_else(|| corrupt("certId de CertBag inválido."))?;
                if cert_type != OID_CERT_TYPE_X509 {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        "Tipo de certificado dentro do PFX/PKCS#12 não é suportado.",
                        secrets,
                    ));
                }
                let cert_ctx = cb
                    .read_context_explicit(0)
                    .ok_or_else(|| corrupt("certValue de CertBag ausente ou inválido."))?;
                let mut cert_os_cur = DerCursor::new(cert_ctx);
                let cert_der = cert_os_cur
                    .read_octet_string_zeroizing()
                    .ok_or_else(|| corrupt("OctetString de certificado inválido."))?;
                if !cert_os_cur.is_empty() {
                    return Err(corrupt(
                        "OctetString de certificado contém bytes excedentes.",
                    ));
                }
                bags.push(ParsedSafeBag::Cert {
                    local_key_id,
                    cert_der: cert_der.into_vec(),
                });
            }
            OID_SHROUDED_KEY_BAG => {
                budget.key_count = budget.key_count.saturating_add(1);
                if budget.key_count > A1_MAX_PFX_KEYS {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        format!("PFX/PKCS#12 excede o limite de {A1_MAX_PFX_KEYS} chaves."),
                        secrets,
                    ));
                }
                let mut epki_root = DerCursor::new(bag_val_ctx);
                let epki_seq = epki_root
                    .read_sequence()
                    .ok_or_else(|| corrupt("ShroudedKeyBag inválido no PFX/PKCS#12."))?;
                if !epki_root.is_empty() {
                    return Err(corrupt("ShroudedKeyBag contém bytes excedentes."));
                }
                let mut epki = DerCursor::new(epki_seq);
                let alg_seq = epki
                    .read_sequence()
                    .ok_or_else(|| corrupt("Algoritmo de ShroudedKeyBag inválido."))?;
                let spec = parse_encryption_algorithm(alg_seq, secrets)?;
                let encrypted_data = epki
                    .read_octet_string_zeroizing()
                    .ok_or_else(|| corrupt("Dados cifrados de ShroudedKeyBag inválidos."))?;
                if !epki.is_empty() {
                    return Err(corrupt("ShroudedKeyBag contém campos inesperados."));
                }
                spec.charge(budget, secrets)?;
                bags.push(ParsedSafeBag::ShroudedKey {
                    local_key_id,
                    spec,
                    ciphertext: encrypted_data.into_zeroizing_vec(),
                });
            }
            OID_SECRET_BAG => {
                budget.secret_count = budget.secret_count.saturating_add(1);
                if budget.secret_count > A1_MAX_PFX_SECRETS {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        format!("PFX/PKCS#12 excede o limite de {A1_MAX_PFX_SECRETS} segredos."),
                        secrets,
                    ));
                }
                // SecretBags não são necessários para certificados A1 X.509; ignoramos
                // sem executar qualquer KDF (evita CPU DoS silencioso).
            }
            OID_SAFE_CONTENTS_BAG => {
                let nested = parse_safe_contents_bags(bag_val_ctx, budget, secrets, depth + 1)?;
                bags.push(ParsedSafeBag::NestedSafeContents(nested));
            }
            _ => {}
        }
    }
    Ok(bags)
}

fn exec_safe_contents_bags(
    bags: Vec<ParsedSafeBag>,
    password: PfxPassword<'_>,
    budget: &mut PfxBudget,
    archive: &mut DecodedPkcs12Archive,
    secrets: &[&str],
) -> Result<(), A1Error> {
    for bag in bags {
        match bag {
            ParsedSafeBag::Key {
                local_key_id,
                key_der,
            } => {
                archive.keys.push(DecodedKeyBag {
                    local_key_id,
                    key_der,
                });
            }
            ParsedSafeBag::Cert {
                local_key_id,
                cert_der,
            } => {
                archive.certs.push(DecodedCertBag {
                    local_key_id,
                    der: cert_der,
                });
            }
            ParsedSafeBag::ShroudedKey {
                local_key_id,
                spec,
                ciphertext,
            } => {
                let key_der = decrypt_precharged(&spec, &ciphertext, password, budget, secrets)?;
                archive.keys.push(DecodedKeyBag {
                    local_key_id,
                    key_der,
                });
            }
            ParsedSafeBag::NestedSafeContents(nested) => {
                exec_safe_contents_bags(nested, password, budget, archive, secrets)?;
            }
        }
    }
    Ok(())
}

fn parse_encryption_algorithm(alg_seq: &[u8], secrets: &[&str]) -> Result<PfxEncSpec, A1Error> {
    let corrupt = |msg: &str| A1Error::new(A1ErrorKind::CorruptedPfx, msg, secrets);
    let mut cur = DerCursor::new(alg_seq);
    let oid = cur
        .read_oid()
        .ok_or_else(|| corrupt("OID de algoritmo de criptografia inválido."))?;
    match oid.as_str() {
        OID_PBES2 => {
            let (pbes2_tlv, pbes2_raw) = cur
                .read_tlv_with_raw()
                .ok_or_else(|| corrupt("Parâmetros PBES2 ausentes ou inválidos."))?;
            if pbes2_tlv.tag != 0x30 {
                return Err(corrupt("Parâmetros PBES2 inválidos."));
            }
            let mut pbes2 = DerCursor::new(pbes2_tlv.value);
            let kdf_alg_seq = pbes2
                .read_sequence()
                .ok_or_else(|| corrupt("Algoritmo KDF PBES2 inválido."))?;
            let mut kdf_alg = DerCursor::new(kdf_alg_seq);
            let kdf_oid = kdf_alg
                .read_oid()
                .ok_or_else(|| corrupt("OID de KDF PBES2 inválido."))?;
            let kdf = match kdf_oid.as_str() {
                OID_PBKDF2 => {
                    let params_seq = kdf_alg
                        .read_sequence()
                        .ok_or_else(|| corrupt("Parâmetros PBKDF2 inválidos."))?;
                    let mut p = DerCursor::new(params_seq);
                    let salt_tag = p
                        .bytes
                        .get(p.pos)
                        .copied()
                        .ok_or_else(|| corrupt("Salt PBKDF2 inválido."))?;
                    if salt_tag == 0x04 || salt_tag == 0x24 {
                        let _salt = p
                            .read_octet_string_zeroizing()
                            .ok_or_else(|| corrupt("Salt PBKDF2 inválido."))?;
                    } else {
                        let salt_tlv = p
                            .read_tlv()
                            .ok_or_else(|| corrupt("Salt PBKDF2 inválido."))?;
                        if salt_tlv.tag != 0x30 {
                            return Err(corrupt("Salt PBKDF2 inválido."));
                        }
                    }
                    let iterations = p
                        .read_non_negative_u64()
                        .ok_or_else(|| corrupt("Iterações PBKDF2 inválidas ou negativas."))?;
                    if !p.is_empty() {
                        if let Some(next_tag) = p.bytes.get(p.pos).copied() {
                            if next_tag == 0x02 {
                                let key_len = p
                                    .read_non_negative_u64()
                                    .ok_or_else(|| corrupt("keyLength PBKDF2 inválido."))?;
                                if key_len == 0 || key_len > 128 {
                                    return Err(A1Error::new(
                                        A1ErrorKind::UnsupportedAlgorithm,
                                        "keyLength PBKDF2 fora do intervalo permitido.",
                                        secrets,
                                    ));
                                }
                            }
                        }
                    }
                    PfxKdfCost::Pbkdf2 { iterations }
                }
                OID_SCRYPT => {
                    let params_seq = kdf_alg
                        .read_sequence()
                        .ok_or_else(|| corrupt("Parâmetros scrypt inválidos."))?;
                    let mut p = DerCursor::new(params_seq);
                    let _salt = p
                        .read_octet_string_zeroizing()
                        .ok_or_else(|| corrupt("Salt scrypt inválido."))?;
                    let cost_n = p
                        .read_non_negative_u64()
                        .ok_or_else(|| corrupt("costParameter scrypt inválido."))?;
                    let block_r = p
                        .read_non_negative_u64()
                        .ok_or_else(|| corrupt("blockSize scrypt inválido."))?;
                    let parallelism_p = p
                        .read_non_negative_u64()
                        .ok_or_else(|| corrupt("parallelizationParameter scrypt inválido."))?;
                    if !p.is_empty() {
                        let key_len = p
                            .read_non_negative_u64()
                            .ok_or_else(|| corrupt("keyLength scrypt inválido."))?;
                        if key_len == 0 || key_len > 128 {
                            return Err(A1Error::new(
                                A1ErrorKind::UnsupportedAlgorithm,
                                "keyLength scrypt fora do intervalo permitido.",
                                secrets,
                            ));
                        }
                    }
                    PfxKdfCost::Scrypt {
                        n: cost_n,
                        r: block_r,
                        p: parallelism_p,
                    }
                }
                _ => {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        "Função KDF PBES2 do PFX/PKCS#12 não é suportada.",
                        secrets,
                    ));
                }
            };
            Ok(PfxEncSpec::Pbes2 {
                params_raw: pbes2_raw.to_vec(),
                kdf,
            })
        }
        OID_PBE_SHA_3DES | OID_PBE_SHA_40RC2 => {
            let static_oid = if oid == OID_PBE_SHA_3DES {
                OID_PBE_SHA_3DES
            } else {
                OID_PBE_SHA_40RC2
            };
            let params_seq = cur
                .read_sequence()
                .ok_or_else(|| corrupt("Parâmetros PBES1 inválidos."))?;
            let mut p = DerCursor::new(params_seq);
            let salt = p
                .read_octet_string_zeroizing()
                .ok_or_else(|| corrupt("Salt PBES1 inválido."))?
                .into_zeroizing_vec();
            let iterations = p
                .read_non_negative_u64()
                .ok_or_else(|| corrupt("Iterações PBES1 inválidas ou negativas."))?;
            Ok(PfxEncSpec::Pbes1 {
                oid: static_oid,
                salt,
                iterations,
            })
        }
        _ => Err(A1Error::new(
            A1ErrorKind::UnsupportedAlgorithm,
            "Esquema de criptografia do PFX/PKCS#12 não é suportado.",
            secrets,
        )),
    }
}

fn decrypt_pbes1_cbc<T>(
    salt: &[u8],
    iterations: i32,
    key_size: usize,
    ciphertext: &[u8],
    password: PfxPassword<'_>,
) -> Result<Zeroizing<Vec<u8>>, ()>
where
    T: KeyInit + BlockCipherDecrypt,
{
    let key = password.derive_pkcs12_key::<Sha1>(
        salt,
        Pkcs12KeyType::EncryptionKey,
        iterations,
        key_size,
    )?;
    let iv = password.derive_pkcs12_key::<Sha1>(salt, Pkcs12KeyType::Iv, iterations, 8)?;
    let cipher = cbc::Decryptor::<T>::new_from_slices(&key, &iv).map_err(|_| ())?;
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let pt_len = cipher
        .decrypt_padded::<Pkcs7>(&mut buf)
        .map_err(|_| ())?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

fn decrypt_budgeted_once(
    spec: &PfxEncSpec,
    ciphertext: &[u8],
    password: PfxPassword<'_>,
    secrets: &[&str],
) -> Result<Zeroizing<Vec<u8>>, A1Error> {
    match spec {
        PfxEncSpec::Pbes2 { params_raw, .. } => {
            let params = pbes2::Parameters::from_der(params_raw).map_err(|_| {
                A1Error::new(
                    A1ErrorKind::UnsupportedAlgorithm,
                    "Parâmetros PBES2 do PFX/PKCS#12 não são suportados.",
                    secrets,
                )
            })?;
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let pt_len = params
                .decrypt_in_place(password.as_utf8(), &mut buf)
                .map_err(|_| {
                    A1Error::new(
                        A1ErrorKind::WrongPassword,
                        "Senha incorreta ou falha ao descriptografar o certificado PFX/PKCS#12.",
                        secrets,
                    )
                })?
                .len();
            buf.truncate(pt_len);
            Ok(buf)
        }
        PfxEncSpec::Pbes1 {
            oid,
            salt,
            iterations,
        } => {
            let rounds = i32::try_from(*iterations).map_err(|_| {
                A1Error::new(
                    A1ErrorKind::UnsupportedAlgorithm,
                    "Contagem de iterações PBES1 inválida.",
                    secrets,
                )
            })?;
            let res = match *oid {
                OID_PBE_SHA_3DES => {
                    decrypt_pbes1_cbc::<TdesEde3>(salt, rounds, 24, ciphertext, password)
                }
                OID_PBE_SHA_40RC2 => {
                    decrypt_pbes1_cbc::<Rc2>(salt, rounds, 5, ciphertext, password)
                }
                _ => {
                    return Err(A1Error::new(
                        A1ErrorKind::UnsupportedAlgorithm,
                        "Esquema PBES1 do PFX/PKCS#12 não é suportado.",
                        secrets,
                    ));
                }
            };
            res.map_err(|_| {
                A1Error::new(
                    A1ErrorKind::WrongPassword,
                    "Senha incorreta ou falha ao descriptografar o certificado PFX/PKCS#12.",
                    secrets,
                )
            })
        }
    }
}

/// Descriptografa uma entrada cujo custo KDF já foi contabilizado em `budget`.
/// Se a senha for vazia e o primeiro intento falhar, cobra o custo novamente
/// antes de tentar `PfxPassword::ZeroLength`.
fn decrypt_precharged(
    spec: &PfxEncSpec,
    ciphertext: &[u8],
    password: PfxPassword<'_>,
    budget: &mut PfxBudget,
    secrets: &[&str],
) -> Result<Zeroizing<Vec<u8>>, A1Error> {
    match decrypt_budgeted_once(spec, ciphertext, password, secrets) {
        Ok(pt) => Ok(pt),
        Err(err)
            if matches!(password, PfxPassword::Text(""))
                && err.kind == A1ErrorKind::WrongPassword =>
        {
            spec.charge(budget, secrets)?;
            decrypt_budgeted_once(spec, ciphertext, PfxPassword::ZeroLength, secrets)
        }
        Err(err) => Err(err),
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
