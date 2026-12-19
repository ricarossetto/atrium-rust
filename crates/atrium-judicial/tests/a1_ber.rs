//! Testes sintéticos e adversariais para decodificação BER (RFC 7292 / X.690)
//! de envelopes PFX/PKCS#12 no padrão real A1 ICP-Brasil, preservando o orçamento
//! cumulativo `PfxBudget` e demais garantias da R3.
//!
//! Todos os certificados e chaves são gerados em memória de forma sintética.

use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use atrium_judicial::a1::{inspect_a1_pfx, load_a1_identity, A1ErrorKind, A1ValidityStatus};
use cbc::cipher::{block_padding::Pkcs7, BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use der::asn1::Ia5String;
use der::{Decode, Encode};
use des::TdesEde3;
use hmac::{Hmac, Mac};
use p256::ecdsa::{DerSignature, SigningKey as P256SigningKey};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use pkcs12::kdf::{self, Pkcs12KeyType};
use rc2::Rc2;
use sha1::Sha1;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::builder::{profile, Builder, CertificateBuilder};
use x509_cert::ext::pkix::{name::GeneralName, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use zeroize::Zeroizing;

const OID_DATA: &[u64] = &[1, 2, 840, 113_549, 1, 7, 1];
const OID_ENCRYPTED_DATA: &[u64] = &[1, 2, 840, 113_549, 1, 7, 6];
const OID_PBKDF2: &[u64] = &[1, 2, 840, 113_549, 1, 5, 12];
const OID_PBES2: &[u64] = &[1, 2, 840, 113_549, 1, 5, 13];
const OID_SCRYPT: &[u64] = &[1, 3, 6, 1, 4, 1, 11_591, 4, 11];
const OID_AES256_CBC: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
const OID_PBE_SHA_3DES: &[u64] = &[1, 2, 840, 113_549, 1, 12, 1, 3];
const OID_PBE_SHA_40RC2: &[u64] = &[1, 2, 840, 113_549, 1, 12, 1, 6];
const OID_KEY_BAG: &[u64] = &[1, 2, 840, 113_549, 1, 12, 10, 1, 1];
const OID_SHROUDED_KEY_BAG: &[u64] = &[1, 2, 840, 113_549, 1, 12, 10, 1, 2];
const OID_CERT_BAG: &[u64] = &[1, 2, 840, 113_549, 1, 12, 10, 1, 3];
const OID_LOCAL_KEY_ID: &[u64] = &[1, 2, 840, 113_549, 1, 9, 21];
const OID_FRIENDLY_NAME: &[u64] = &[1, 2, 840, 113_549, 1, 9, 20];
const OID_CERT_TYPE_X509: &[u64] = &[1, 2, 840, 113_549, 1, 9, 22, 1];
const OID_SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_765_000_000)
}

// ---------------------------------------------------------------------
// Helpers DER / BER mínimos
// ---------------------------------------------------------------------

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else if len <= 0xff_ffff {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    } else {
        vec![
            0x84,
            (len >> 24) as u8,
            (len >> 16) as u8,
            (len >> 8) as u8,
            len as u8,
        ]
    }
}

fn tlv_def(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    out.extend_from_slice(&der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn tlv_indef(tag: u8, body: &[u8]) -> Vec<u8> {
    assert_ne!(tag & 0x20, 0, "tag deve ser construída");
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    out.push(0x80);
    out.extend_from_slice(body);
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for p in parts {
        out.extend_from_slice(p);
    }
    out
}

fn seq_def(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv_def(0x30, &concat(parts))
}

fn seq_indef(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv_indef(0x30, &concat(parts))
}

fn set_indef(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv_indef(0x31, &concat(parts))
}

fn ctx0_indef(body: &[u8]) -> Vec<u8> {
    tlv_indef(0xa0, body)
}

fn der_int(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut body = bytes[start..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv_def(0x02, &body)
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
    tlv_def(0x06, &body)
}

fn der_octet(data: &[u8]) -> Vec<u8> {
    tlv_def(0x04, data)
}

fn der_null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn ber_chunked_octet_body(data: &[u8], chunk_size: usize) -> Vec<u8> {
    assert!(chunk_size > 0);
    let mut out = Vec::new();
    for chunk in data.chunks(chunk_size) {
        out.extend_from_slice(&der_octet(chunk));
    }
    out
}

fn ber_octet_indef(data: &[u8], chunk_size: usize) -> Vec<u8> {
    tlv_indef(0x24, &ber_chunked_octet_body(data, chunk_size))
}

fn ber_octet_def(data: &[u8], chunk_size: usize) -> Vec<u8> {
    tlv_def(0x24, &ber_chunked_octet_body(data, chunk_size))
}

fn ber_implicit_ctx0_indef(data: &[u8], chunk_size: usize) -> Vec<u8> {
    tlv_indef(0xa0, &ber_chunked_octet_body(data, chunk_size))
}

fn ber_implicit_ctx0_def(data: &[u8], chunk_size: usize) -> Vec<u8> {
    tlv_def(0xa0, &ber_chunked_octet_body(data, chunk_size))
}

// ---------------------------------------------------------------------
// PKCS#12 KDF + criptografia PBES1 (3DES-CBC e RC2-40-CBC) + MAC SHA-1
// ---------------------------------------------------------------------

fn encrypt_pbes1_cbc<T>(
    password: &str,
    salt: &[u8],
    iterations: i32,
    key_len: usize,
    plaintext: &[u8],
) -> Vec<u8>
where
    T: KeyInit + BlockCipherEncrypt,
{
    let key = kdf::derive_key_utf8::<Sha1>(
        password,
        salt,
        Pkcs12KeyType::EncryptionKey,
        iterations,
        key_len,
    )
    .expect("derivação chave PBES1");
    let iv = kdf::derive_key_utf8::<Sha1>(password, salt, Pkcs12KeyType::Iv, iterations, 8)
        .expect("derivação IV PBES1");
    let cipher = cbc::Encryptor::<T>::new_from_slices(&key, &iv).expect("cifra CBC");
    let block_size = 8usize;
    let padded_len = plaintext.len() + (block_size - (plaintext.len() % block_size));
    let mut buf = vec![0u8; padded_len];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct = cipher
        .encrypt_padded::<Pkcs7>(&mut buf, plaintext.len())
        .expect("criptografar PKCS#7");
    ct.to_vec()
}

fn build_mac_data_sha1(
    password: &str,
    salt: &[u8],
    iterations: u64,
    auth_safe_bytes: &[u8],
    indefinite: bool,
) -> Vec<u8> {
    let key = kdf::derive_key_utf8::<Sha1>(
        password,
        salt,
        Pkcs12KeyType::Mac,
        i32::try_from(iterations).expect("iter"),
        20,
    )
    .expect("derivação chave MAC");
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).expect("HMAC-SHA1");
    mac.update(auth_safe_bytes);
    let digest = mac.finalize().into_bytes();

    if indefinite {
        let alg = seq_indef(&[der_oid(OID_SHA1), der_null()]);
        let di = seq_indef(&[alg, ber_octet_indef(&digest, 8)]);
        seq_indef(&[di, ber_octet_indef(salt, 8), der_int(iterations)])
    } else {
        let alg = seq_def(&[der_oid(OID_SHA1), der_null()]);
        let di = seq_def(&[alg, der_octet(&digest)]);
        seq_def(&[di, der_octet(salt), der_int(iterations)])
    }
}

// ---------------------------------------------------------------------
// PKI sintética (folha > 1000 bytes para forçar chunks reais de 1000 B)
// ---------------------------------------------------------------------

struct SyntheticCertBundle {
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key_pkcs8_der: Zeroizing<Vec<u8>>,
    unmasked_name: String,
    unmasked_cpf: String,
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

fn key_to_spki(key: &P256SigningKey) -> SubjectPublicKeyInfoOwned {
    let pub_der = key.verifying_key().to_public_key_der().expect("SPKI DER");
    SubjectPublicKeyInfoOwned::from_der(pub_der.as_bytes()).expect("SPKI parsed")
}

fn generate_large_synthetic_bundle() -> SyntheticCertBundle {
    let unmasked_name = "TITULAR BER SINTETICO".to_string();
    let unmasked_cpf = "98765432100".to_string();
    let now = SystemTime::now();

    let ca_key = generate_p256_key();
    let ca_name = Name::from_str("CN=AC Sintetica BER Teste,O=ICP-Sintetico,C=BR").unwrap();
    let ca_validity = Validity::new(
        (now - Duration::from_secs(3600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 30)).try_into().unwrap(),
    );
    let ca_profile = profile::cabf::Root::new(false, ca_name.clone()).unwrap();
    let ca_cert = CertificateBuilder::new(
        ca_profile,
        SerialNumber::from(0x4101u32),
        ca_validity,
        key_to_spki(&ca_key),
    )
    .unwrap()
    .build::<_, DerSignature>(&ca_key)
    .unwrap();
    let ca_der = ca_cert.to_der().unwrap();

    let leaf_key = generate_p256_key();
    let leaf_key_pkcs8_der = Zeroizing::new(leaf_key.to_pkcs8_der().unwrap().as_bytes().to_vec());
    let leaf_subject = Name::from_str(&format!(
        "CN={unmasked_name}:{unmasked_cpf},O=ICP-Sintetico,OU=AC OAB Sintetica,C=BR"
    ))
    .unwrap();
    // Múltiplos SAN DNS sintéticos para ultrapassar 1000 bytes no DER do certificado folha,
    // reproduzindo exatamente o fatiamento em chunks de 1000 bytes do BER ICP-Brasil.
    let sans: Vec<GeneralName> = (0..32)
        .map(|i| {
            let host = format!("subdominio-sintetico-{i:02}.icp-brasil-teste.invalid");
            GeneralName::DnsName(Ia5String::new(host.as_bytes()).unwrap())
        })
        .collect();
    let leaf_profile = profile::cabf::tls::Subscriber {
        certificate_type: profile::cabf::tls::CertificateType::domain_validated(
            leaf_subject,
            sans.clone(),
        )
        .unwrap(),
        issuer: ca_name,
        client_auth: true,
    };
    let leaf_validity = Validity::new(
        (now - Duration::from_secs(600)).try_into().unwrap(),
        (now + Duration::from_secs(86_400 * 10)).try_into().unwrap(),
    );
    let mut leaf_builder = CertificateBuilder::new(
        leaf_profile,
        SerialNumber::from(0x00C0FFEE42u64),
        leaf_validity,
        key_to_spki(&leaf_key),
    )
    .unwrap();
    leaf_builder.add_extension(&SubjectAltName(sans)).unwrap();
    let leaf_cert = leaf_builder.build::<_, DerSignature>(&ca_key).unwrap();
    let leaf_der = leaf_cert.to_der().unwrap();
    assert!(
        leaf_der.len() > 1_000,
        "cert folha sintético deve passar de 1000 bytes (atual: {})",
        leaf_der.len()
    );

    SyntheticCertBundle {
        ca_der,
        leaf_der,
        leaf_key_pkcs8_der,
        unmasked_name,
        unmasked_cpf,
    }
}

fn build_local_key_id_attrs(local_key_id: &[u8], chunk_size: usize) -> Vec<u8> {
    let friendly_attr = seq_indef(&[
        der_oid(OID_FRIENDLY_NAME),
        set_indef(&[tlv_def(0x1e, &[0x00, b'A', 0x00, b'1'])]),
    ]);
    let lkid_attr = seq_indef(&[
        der_oid(OID_LOCAL_KEY_ID),
        set_indef(&[ber_octet_indef(local_key_id, chunk_size)]),
    ]);
    set_indef(&[friendly_attr, lkid_attr])
}

/// Constrói um PFX sintético no layout BER real observado em certificados A1 ICP-Brasil:
/// - `PFX` `0x30 0x80`
/// - `authSafe` `0x30 0x80` -> `0xa0 0x80` -> `0x24 0x80` (chunks `0x04` de `chunk_size`)
/// - `AuthenticatedSafe` `0x30 0x80`:
///   - Safe 1 (`Data`): `0x30 0x80` -> `0xa0 0x80` -> `0x24 0x80` com `ShroudedKeyBag` 3DES
///   - Safe 2 (`EncryptedData`): `0x30 0x80` -> `0xa0 0x80` -> `EncryptedData` `0x30 0x80`
///     -> `EncryptedContentInfo` `0x30 0x80` (RC2-40) -> `0xa0 0x80` chunked (`0x04`)
///   - `CertBag` folha e CA com `0x24 0x80` chunked (`0x04`)
/// - `macData`: SHA-1, salt 20 bytes, 1024 iterações sobre os bytes concatenados de `authSafe`.
fn build_icp_brasil_ber_pfx(
    bundle: &SyntheticCertBundle,
    password: &str,
    chunk_size: usize,
    definite_constructed_octets: bool,
) -> Vec<u8> {
    let key_salt = [0x11u8; 8];
    let cert_salt = [0x22u8; 8];
    let mac_salt = [0x33u8; 20];
    let local_key_id = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    let key_iters = 1_024u64;
    let cert_iters = 1_024u64;
    let mac_iters = 1_024u64;

    // Safe 1: Data contendo ShroudedKeyBag 3DES (1.2.840.113549.1.12.1.3)
    let enc_key_ct = encrypt_pbes1_cbc::<TdesEde3>(
        password,
        &key_salt,
        key_iters as i32,
        24,
        &bundle.leaf_key_pkcs8_der,
    );
    let key_params = seq_indef(&[ber_octet_indef(&key_salt, 4), der_int(key_iters)]);
    let key_alg = seq_indef(&[der_oid(OID_PBE_SHA_3DES), key_params]);
    let key_ct_tlv = if definite_constructed_octets {
        ber_octet_def(&enc_key_ct, chunk_size)
    } else {
        ber_octet_indef(&enc_key_ct, chunk_size)
    };
    let epki = seq_indef(&[key_alg, key_ct_tlv]);
    let key_bag = seq_indef(&[
        der_oid(OID_SHROUDED_KEY_BAG),
        ctx0_indef(&epki),
        build_local_key_id_attrs(&local_key_id, 4),
    ]);
    let key_safe_contents = seq_indef(&[key_bag]);
    let safe1_os = if definite_constructed_octets {
        ber_octet_def(&key_safe_contents, chunk_size)
    } else {
        ber_octet_indef(&key_safe_contents, chunk_size)
    };
    let safe1 = seq_indef(&[der_oid(OID_DATA), ctx0_indef(&safe1_os)]);

    // Safe 2: EncryptedData RC2-40 (1.2.840.113549.1.12.1.6) com CertBags fatiados em 0x24
    let make_cert_bag = |cert_der: &[u8], with_lkid: bool| {
        let cert_os = if definite_constructed_octets {
            ber_octet_def(cert_der, chunk_size)
        } else {
            ber_octet_indef(cert_der, chunk_size)
        };
        let cb = seq_indef(&[der_oid(OID_CERT_TYPE_X509), ctx0_indef(&cert_os)]);
        if with_lkid {
            seq_indef(&[
                der_oid(OID_CERT_BAG),
                ctx0_indef(&cb),
                build_local_key_id_attrs(&local_key_id, 4),
            ])
        } else {
            seq_indef(&[der_oid(OID_CERT_BAG), ctx0_indef(&cb)])
        }
    };
    let certs_safe_contents = seq_indef(&[
        make_cert_bag(&bundle.ca_der, false),
        make_cert_bag(&bundle.leaf_der, true),
    ]);
    let enc_certs_ct = encrypt_pbes1_cbc::<Rc2>(
        password,
        &cert_salt,
        cert_iters as i32,
        5,
        &certs_safe_contents,
    );
    let cert_params = seq_indef(&[ber_octet_indef(&cert_salt, 4), der_int(cert_iters)]);
    let cert_alg = seq_indef(&[der_oid(OID_PBE_SHA_40RC2), cert_params]);
    let encrypted_content_tlv = if definite_constructed_octets {
        ber_implicit_ctx0_def(&enc_certs_ct, chunk_size)
    } else {
        ber_implicit_ctx0_indef(&enc_certs_ct, chunk_size)
    };
    let eci = seq_indef(&[der_oid(OID_DATA), cert_alg, encrypted_content_tlv]);
    let enc_data = seq_indef(&[der_int(0), eci]);
    let safe2 = seq_indef(&[der_oid(OID_ENCRYPTED_DATA), ctx0_indef(&enc_data)]);

    let auth_safe_content = seq_indef(&[safe1, safe2]);
    let auth_safe_os = if definite_constructed_octets {
        ber_octet_def(&auth_safe_content, chunk_size)
    } else {
        ber_octet_indef(&auth_safe_content, chunk_size)
    };
    let auth_safe = seq_indef(&[der_oid(OID_DATA), ctx0_indef(&auth_safe_os)]);
    let mac_data = build_mac_data_sha1(password, &mac_salt, mac_iters, &auth_safe_content, true);

    seq_indef(&[der_int(3), auth_safe, mac_data])
}

fn build_ber_nested_scrypt_bomb(password: &str, use_encrypted_data: bool) -> Vec<u8> {
    let scrypt_params = seq_def(&[
        der_octet(&[0x44u8; 8]),
        der_int(1 << 20), // N = 1_048_576 (~1 GiB)
        der_int(8),
        der_int(1),
    ]);
    let scrypt_kdf = seq_def(&[der_oid(OID_SCRYPT), scrypt_params]);
    let enc_alg = seq_def(&[der_oid(OID_AES256_CBC), der_octet(&[0u8; 16])]);
    let pbes2_params = seq_def(&[scrypt_kdf, enc_alg]);
    let epki_alg = seq_def(&[der_oid(OID_PBES2), pbes2_params]);
    let epki = seq_indef(&[epki_alg, ber_octet_indef(&[0x55u8; 32], 8)]);
    let key_bag = seq_indef(&[der_oid(OID_SHROUDED_KEY_BAG), ctx0_indef(&epki)]);
    let inner_safe_contents = seq_indef(&[key_bag]);

    let safe = if use_encrypted_data {
        let salt = [0x77u8; 8];
        let ct = encrypt_pbes1_cbc::<Rc2>(password, &salt, 1, 5, &inner_safe_contents);
        let alg = seq_indef(&[
            der_oid(OID_PBE_SHA_40RC2),
            seq_indef(&[der_octet(&salt), der_int(1)]),
        ]);
        let eci = seq_indef(&[der_oid(OID_DATA), alg, ber_implicit_ctx0_indef(&ct, 8)]);
        let ed = seq_indef(&[der_int(0), eci]);
        seq_indef(&[der_oid(OID_ENCRYPTED_DATA), ctx0_indef(&ed)])
    } else {
        seq_indef(&[
            der_oid(OID_DATA),
            ctx0_indef(&ber_octet_indef(&inner_safe_contents, 8)),
        ])
    };

    let auth_safe_content = seq_indef(&[safe]);
    let auth_safe = seq_indef(&[
        der_oid(OID_DATA),
        ctx0_indef(&ber_octet_indef(&auth_safe_content, 16)),
    ]);
    let mac = build_mac_data_sha1(password, &[0x88u8; 20], 1, &auth_safe_content, true);
    seq_indef(&[der_int(3), auth_safe, mac])
}

fn build_ber_pbes2_indef_pfx(password: &str, scrypt_n: u64) -> Vec<u8> {
    let kdf = if scrypt_n > 0 {
        let params = seq_indef(&[
            der_octet(&[0x12u8; 8]),
            der_int(scrypt_n),
            der_int(8),
            der_int(1),
        ]);
        seq_indef(&[der_oid(OID_SCRYPT), params])
    } else {
        let params = seq_indef(&[ber_octet_indef(&[0x12u8; 8], 4), der_int(1)]);
        seq_indef(&[der_oid(OID_PBKDF2), params])
    };
    let enc_alg = seq_indef(&[der_oid(OID_AES256_CBC), der_octet(&[0u8; 16])]);
    let pbes2_params = seq_indef(&[kdf, enc_alg]);
    let alg = seq_indef(&[der_oid(OID_PBES2), pbes2_params]);
    let eci = seq_indef(&[
        der_oid(OID_DATA),
        alg,
        ber_implicit_ctx0_indef(&[0x33u8; 16], 8),
    ]);
    let ed = seq_indef(&[der_int(0), eci]);
    let safe = seq_indef(&[der_oid(OID_ENCRYPTED_DATA), ctx0_indef(&ed)]);
    let auth_safe_content = seq_indef(&[safe]);
    let auth_safe = seq_indef(&[
        der_oid(OID_DATA),
        ctx0_indef(&ber_octet_indef(&auth_safe_content, 16)),
    ]);
    let mac = build_mac_data_sha1(password, &[0x99u8; 20], 1, &auth_safe_content, true);
    seq_indef(&[der_int(3), auth_safe, mac])
}

fn build_minimal_ber_with_eci_tag(eci_content_tlv: Vec<u8>) -> Vec<u8> {
    let alg = seq_def(&[
        der_oid(OID_PBE_SHA_40RC2),
        seq_def(&[der_octet(&[1u8; 8]), der_int(1)]),
    ]);
    let eci = seq_indef(&[der_oid(OID_DATA), alg, eci_content_tlv]);
    let ed = seq_indef(&[der_int(0), eci]);
    let safe = seq_indef(&[der_oid(OID_ENCRYPTED_DATA), ctx0_indef(&ed)]);
    let auth_safe_content = seq_indef(&[safe]);
    let auth_safe = seq_indef(&[
        der_oid(OID_DATA),
        ctx0_indef(&ber_octet_indef(&auth_safe_content, 16)),
    ]);
    seq_indef(&[der_int(3), auth_safe])
}

fn build_minimal_ber_with_auth_safe_os(auth_safe_os: Vec<u8>) -> Vec<u8> {
    let auth_safe = seq_indef(&[der_oid(OID_DATA), ctx0_indef(&auth_safe_os)]);
    seq_indef(&[der_int(3), auth_safe])
}

// ---------------------------------------------------------------------
// Testes funcionais (formato real ICP-Brasil BER)
// ---------------------------------------------------------------------

#[test]
fn aceita_pfx_ber_icp_brasil_chunks_1000_e_64_e_rejeita_senha_errada() {
    let bundle = generate_large_synthetic_bundle();
    let password = "Senha-BER-ICP-Brasil-2026!";
    let now = now_unix_secs();

    for (label, chunk_size, def_constructed) in [
        ("indef-1000", 1_000usize, false),
        ("indef-64", 64usize, false),
        ("def-64", 64usize, true),
    ] {
        let pfx = build_icp_brasil_ber_pfx(&bundle, password, chunk_size, def_constructed);

        let meta = inspect_a1_pfx(&pfx, password, now)
            .unwrap_or_else(|e| panic!("inspect_a1_pfx falhou ({label}): {e:?}"));
        assert_eq!(meta.key_algorithm, "ECDSA-P256", "{label}");
        assert_eq!(meta.chain_len, 2, "{label}");
        assert!(meta.has_private_key, "{label}");
        assert_eq!(meta.validity_status, A1ValidityStatus::Valid, "{label}");
        assert!(meta.issuer.contains("AC Sintetica BER Teste"), "{label}");
        assert!(
            !meta.subject_masked.contains(&bundle.unmasked_name),
            "{label}"
        );
        assert!(
            !meta.subject_masked.contains(&bundle.unmasked_cpf),
            "{label}"
        );

        let identity = load_a1_identity(&pfx, password, now)
            .unwrap_or_else(|e| panic!("load_a1_identity falhou ({label}): {e:?}"));
        assert_eq!(identity.metadata(), &meta, "{label}");
        assert!(identity.is_valid_at(now), "{label}");
        let dbg = format!("{identity:?}");
        assert!(!dbg.contains(password), "{label}");
        assert!(dbg.contains("<redacted>"), "{label}");

        // Senha incorreta deve falhar com WrongPassword sem vazar a senha.
        let wrong_pw = "Senha-Errada-BER-999!";
        let err = inspect_a1_pfx(&pfx, wrong_pw, now).unwrap_err();
        assert_eq!(err.kind, A1ErrorKind::WrongPassword, "{label}");
        assert!(!err.message.contains(wrong_pw), "{label}");
        assert!(!err.message.contains(password), "{label}");
    }
}

#[test]
fn aceita_pfx_ber_icp_brasil_com_senha_vazia_e_octets_aninhados() {
    let bundle = generate_large_synthetic_bundle();
    let now = now_unix_secs();

    let pfx = build_icp_brasil_ber_pfx(&bundle, "", 64, false);
    let identity = load_a1_identity(&pfx, "", now).expect("BER com senha vazia deve abrir");
    assert_eq!(identity.metadata().chain_len, 2);
    assert_eq!(identity.metadata().key_algorithm, "ECDSA-P256");

    // 0x24 aninhado dentro de 0x24 em authSafe.
    let salt = [0x33u8; 20];
    let safe_key_bytes = {
        let epki_alg = seq_indef(&[
            der_oid(OID_PBE_SHA_3DES),
            seq_indef(&[der_octet(&[0x11u8; 8]), der_int(1_024)]),
        ]);
        let ct =
            encrypt_pbes1_cbc::<TdesEde3>("", &[0x11u8; 8], 1_024, 24, &bundle.leaf_key_pkcs8_der);
        let epki = seq_indef(&[epki_alg, ber_octet_indef(&ct, 16)]);
        let kb = seq_indef(&[der_oid(OID_SHROUDED_KEY_BAG), ctx0_indef(&epki)]);
        seq_indef(&[kb])
    };
    let safe_cert_bytes = {
        let cb = seq_indef(&[
            der_oid(OID_CERT_TYPE_X509),
            ctx0_indef(&ber_octet_indef(&bundle.leaf_der, 100)),
        ]);
        let bag = seq_indef(&[der_oid(OID_CERT_BAG), ctx0_indef(&cb)]);
        seq_indef(&[bag])
    };
    let safe1 = seq_indef(&[
        der_oid(OID_DATA),
        ctx0_indef(&ber_octet_indef(&safe_key_bytes, 32)),
    ]);
    let safe2 = seq_indef(&[
        der_oid(OID_DATA),
        ctx0_indef(&ber_octet_indef(&safe_cert_bytes, 64)),
    ]);
    let auth_safe_content = seq_indef(&[safe1, safe2]);
    let mid = auth_safe_content.len() / 2;
    let nested_os = tlv_indef(
        0x24,
        &concat(&[
            ber_octet_indef(&auth_safe_content[..mid], 32),
            ber_octet_def(&auth_safe_content[mid..], 32),
        ]),
    );
    let auth_safe = seq_indef(&[der_oid(OID_DATA), ctx0_indef(&nested_os)]);
    let mac = build_mac_data_sha1("", &salt, 1_024, &auth_safe_content, true);
    let nested_pfx = seq_indef(&[der_int(3), auth_safe, mac]);

    let meta = inspect_a1_pfx(&nested_pfx, "", now).expect("0x24 aninhado deve abrir");
    assert_eq!(meta.chain_len, 1);
    assert_eq!(meta.key_algorithm, "ECDSA-P256");

    // KeyBag em [0] indefinido dentro de Safe Data fatiado em 0x24.
    let raw_key_bag = seq_indef(&[der_oid(OID_KEY_BAG), ctx0_indef(&bundle.leaf_key_pkcs8_der)]);
    let raw_key_safe = seq_indef(&[
        der_oid(OID_DATA),
        ctx0_indef(&ber_octet_indef(&seq_indef(&[raw_key_bag]), 24)),
    ]);
    let raw_auth_safe = seq_indef(&[raw_key_safe, {
        let cb = seq_indef(&[
            der_oid(OID_CERT_TYPE_X509),
            ctx0_indef(&ber_octet_indef(&bundle.leaf_der, 100)),
        ]);
        let bag = seq_indef(&[der_oid(OID_CERT_BAG), ctx0_indef(&cb)]);
        seq_indef(&[
            der_oid(OID_DATA),
            ctx0_indef(&ber_octet_indef(&seq_indef(&[bag]), 64)),
        ])
    }]);
    let raw_pfx = seq_indef(&[
        der_int(3),
        seq_indef(&[
            der_oid(OID_DATA),
            ctx0_indef(&ber_octet_indef(&raw_auth_safe, 64)),
        ]),
    ]);
    assert_eq!(
        inspect_a1_pfx(&raw_pfx, "", now)
            .expect("KeyBag BER deve abrir")
            .chain_len,
        1
    );

    // 1 bit corrompido no resumo do MAC em macData (ou no ciphertext BER) deve falhar MAC/decriptação (WrongPassword).
    let mut tampered = pfx;
    let oid_sha1 = der_oid(OID_SHA1);
    let sha1_pos = tampered
        .windows(oid_sha1.len())
        .position(|w| w == oid_sha1.as_slice())
        .expect("OID SHA-1 em macData");
    // Pula OID_SHA1 + NULL + EOC + 0x24 0x80 + 0x04 0x08 e altera 1 bit no primeiro byte do digest.
    let digest_marker = [0x24, 0x80, 0x04, 0x08];
    let digest_pos = tampered[sha1_pos..]
        .windows(digest_marker.len())
        .position(|w| w == digest_marker)
        .expect("digest BER em macData")
        + sha1_pos
        + digest_marker.len();
    tampered[digest_pos] ^= 0x01;
    assert_eq!(
        inspect_a1_pfx(&tampered, "", now).unwrap_err().kind,
        A1ErrorKind::WrongPassword
    );
}

// ---------------------------------------------------------------------
// Testes adversariais / malformados / anti-OOM BER
// ---------------------------------------------------------------------

#[test]
fn rejeita_comprimento_indefinido_em_tags_primitivas_e_eoc_invalido() {
    let now = now_unix_secs();

    let bad_cases: &[(&str, Vec<u8>)] = &[
        // X.690 §8.1.3.6: 0x80 em tags primitivas.
        (
            "0x04 0x80",
            build_minimal_ber_with_auth_safe_os(vec![0x04, 0x80, 0x30, 0x00, 0x00, 0x00]),
        ),
        (
            "0x02 0x80",
            vec![0x30, 0x80, 0x02, 0x80, 0x03, 0x00, 0x00, 0x00, 0x00],
        ),
        (
            "0x06 0x80",
            vec![
                0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x80, 0x2a, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00,
            ],
        ),
        (
            "0x80 0x80",
            build_minimal_ber_with_eci_tag(vec![0x80, 0x80, 0x00, 0x00]),
        ),
        // Sem EOC final.
        ("pfx sem EOC", vec![0x30, 0x80, 0x02, 0x01, 0x03]),
        (
            "authSafe sem EOC",
            vec![0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x01, 0x2a],
        ),
        (
            "0x24 sem EOC",
            build_minimal_ber_with_auth_safe_os(vec![0x24, 0x80, 0x04, 0x02, 0x30, 0x00]),
        ),
        (
            "0xa0 sem EOC",
            build_minimal_ber_with_eci_tag(vec![0xa0, 0x80, 0x04, 0x02, 0x11, 0x22]),
        ),
        // EOC malformado (0x00 0x01 ou 0x00 solto).
        ("EOC 00 01", vec![0x30, 0x80, 0x02, 0x01, 0x03, 0x00, 0x01]),
        ("EOC solto", vec![0x30, 0x80, 0x02, 0x01, 0x03, 0x00]),
        // Lixo após EOC final.
        ("lixo apos EOC", {
            let mut v = build_minimal_ber_with_auth_safe_os(ber_octet_indef(&seq_indef(&[]), 8));
            v.push(0x00);
            v
        }),
        // Tag inesperada dentro de 0x24 e 0xa0.
        (
            "tag 0x02 em 0x24",
            build_minimal_ber_with_auth_safe_os(tlv_indef(0x24, &der_int(1))),
        ),
        (
            "tag 0x30 em 0x24",
            build_minimal_ber_with_auth_safe_os(tlv_indef(0x24, &seq_def(&[]))),
        ),
        (
            "tag 0x02 em 0xa0",
            build_minimal_ber_with_eci_tag(tlv_indef(0xa0, &der_int(1))),
        ),
        (
            "tag 0x30 em 0xa0",
            build_minimal_ber_with_eci_tag(tlv_indef(0xa0, &seq_def(&[]))),
        ),
        (
            "tag 0x80 em 0xa0",
            build_minimal_ber_with_eci_tag(tlv_indef(0xa0, &tlv_def(0x80, &[1, 2]))),
        ),
        (
            "tag 0xa0 em 0xa0",
            build_minimal_ber_with_eci_tag(tlv_indef(0xa0, &tlv_def(0xa0, &[0x04, 0x01, 0xaa]))),
        ),
        (
            "tag 0x02 em 0xa0 def",
            build_minimal_ber_with_eci_tag(tlv_def(0xa0, &der_int(1))),
        ),
        // Lixo após 0x24 dentro do [0] de authSafe.
        (
            "lixo apos 0x24",
            build_minimal_ber_with_auth_safe_os(concat(&[
                ber_octet_indef(&seq_indef(&[]), 8),
                vec![0x05, 0x00],
            ])),
        ),
    ];

    for (name, bytes) in bad_cases {
        let err = inspect_a1_pfx(bytes, "pw", now).unwrap_err();
        assert_eq!(
            err.kind,
            A1ErrorKind::CorruptedPfx,
            "caso {name} deveria retornar CorruptedPfx, obteve {err:?}"
        );
    }
}

#[test]
fn rejeita_profundidade_ber_excessiva_e_flood_de_nos() {
    let now = now_unix_secs();

    // 1) 17 níveis de SEQUENCE indefinida (excede A1_MAX_BER_DEPTH = 16).
    let mut deep_seq = Vec::new();
    for _ in 0..17 {
        deep_seq.extend_from_slice(&[0x30, 0x80]);
    }
    for _ in 0..17 {
        deep_seq.extend_from_slice(&[0x00, 0x00]);
    }
    assert_eq!(
        inspect_a1_pfx(&deep_seq, "pw", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );

    // 2) 17 níveis de 0x24 definido aninhado em authSafe.
    let mut deep_oct_def = der_octet(&[]);
    for _ in 0..17 {
        deep_oct_def = tlv_def(0x24, &deep_oct_def);
    }
    let pfx_deep_def = build_minimal_ber_with_auth_safe_os(deep_oct_def);
    assert_eq!(
        inspect_a1_pfx(&pfx_deep_def, "pw", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );

    // 3) 17 níveis de 0x24 indefinido aninhado em authSafe.
    let mut deep_oct_indef = der_octet(&[]);
    for _ in 0..17 {
        deep_oct_indef = tlv_indef(0x24, &deep_oct_indef);
    }
    let pfx_deep_indef = build_minimal_ber_with_auth_safe_os(deep_oct_indef);
    assert_eq!(
        inspect_a1_pfx(&pfx_deep_indef, "pw", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );

    // 4) Flood de 65_537 chunks vazios (0x04 0x00) dentro de 0x24 indefinido (131 KiB < 1 MiB).
    let mut flood_body = Vec::with_capacity(65_537 * 2);
    for _ in 0..65_537 {
        flood_body.extend_from_slice(&[0x04, 0x00]);
    }
    let flood_pfx = build_minimal_ber_with_auth_safe_os(tlv_indef(0x24, &flood_body));
    let start = Instant::now();
    assert_eq!(
        inspect_a1_pfx(&flood_pfx, "pw", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );
    assert!(start.elapsed() < Duration::from_secs(1));

    // 5) Flood de 65_537 chunks vazios dentro de 0x24 definido.
    let flood_def_pfx = build_minimal_ber_with_auth_safe_os(tlv_def(0x24, &flood_body));
    let start_def = Instant::now();
    assert_eq!(
        inspect_a1_pfx(&flood_def_pfx, "pw", now).unwrap_err().kind,
        A1ErrorKind::CorruptedPfx
    );
    assert!(start_def.elapsed() < Duration::from_secs(1));
}

#[test]
fn barra_bomba_scrypt_em_ber_encrypted_data_e_pbes2_indefinido_sem_oom_nem_panic() {
    let now = now_unix_secs();

    // Bomba scrypt 1 GiB dentro de EncryptedData BER 0xa0 0x80 fatiado.
    let bomb_ed = build_ber_nested_scrypt_bomb("pw", true);
    let t0 = Instant::now();
    let err_ed = inspect_a1_pfx(&bomb_ed, "pw", now).unwrap_err();
    assert_eq!(err_ed.kind, A1ErrorKind::UnsupportedAlgorithm);
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "bomba scrypt em EncryptedData BER levou {:?}",
        t0.elapsed()
    );

    // Bomba scrypt 1 GiB dentro de Data BER 0x24 0x80 fatiado.
    let bomb_data = build_ber_nested_scrypt_bomb("pw", false);
    let t1 = Instant::now();
    let err_data = inspect_a1_pfx(&bomb_data, "pw", now).unwrap_err();
    assert_eq!(err_data.kind, A1ErrorKind::UnsupportedAlgorithm);
    assert!(t1.elapsed() < Duration::from_secs(1));

    // PBES2 com parâmetros BER indefinidos: scrypt abusivo é barrado pelo PfxBudget.
    let pbes2_scrypt = build_ber_pbes2_indef_pfx("pw", 1 << 20);
    let t2 = Instant::now();
    let err_pbes2_scrypt = inspect_a1_pfx(&pbes2_scrypt, "pw", now).unwrap_err();
    assert_eq!(err_pbes2_scrypt.kind, A1ErrorKind::UnsupportedAlgorithm);
    assert!(err_pbes2_scrypt.message.contains("scrypt"));
    assert!(t2.elapsed() < Duration::from_secs(1));

    // PBES2 com parâmetros BER indefinidos benignos: falha segura sem panic.
    let pbes2_benign = build_ber_pbes2_indef_pfx("pw", 0);
    let err_pbes2_benign = inspect_a1_pfx(&pbes2_benign, "pw", now).unwrap_err();
    assert_eq!(err_pbes2_benign.kind, A1ErrorKind::UnsupportedAlgorithm);
}
