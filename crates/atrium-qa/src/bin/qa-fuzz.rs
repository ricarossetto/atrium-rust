//! Harness de fuzz determinístico (sem `libfuzzer`).
//!
//! Uso:
//! ```text
//! cargo run -p atrium-qa --bin qa-fuzz -- --iterations 1000 --seed 1
//! ```
//!
//! Cada iteração gera uma entrada sintética a partir de um RNG determinístico
//! e verifica invariantes de três seções:
//!
//! - `aes-gcm/json`: roundtrip AES-256-GCM, determinismo de nonce explícito,
//!   unicidade de nonce de produção, rejeição de payload adulterado/truncado e
//!   parsing/decrypt de envelopes JSON arbitrários sem pânico;
//! - `static-path`: resolução de estáticos do servidor com caminhos
//!   adversariais (`..`, `%2e`, `%2f`, backslash, NUL, segmentos ocultos,
//!   extensões sensíveis, caminhos longos) nunca sai da raiz/allowlist;
//! - `tokens-schema`: revisões/ETags/base64url e validação de schema
//!   (`schemaVersion` > 12 deve virar `FutureSchema`).
//!
//! Em falha o harness imprime seed, iteração, seção, entrada e motivo, e sai
//! com código diferente de zero.

use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitCode;

use atrium_qa::{corpus, DeterministicRng, StaticFixture};
use atrium_security::{
    base64_decode, base64_encode, base64url_decode, base64url_encode, decrypt_bytes, encrypt_bytes,
    encrypt_with_nonce, etag_matches, principal_tag, state_etag, AesGcmPayload, EncryptedBackup,
    EncryptionKey, LegacyTenantStateEnvelope, Revision, SecurityError, StateEnvelope,
    VersionedEnvelope,
};
use atrium_server::ports::{SchemaVersionValidator, StateValidationError, StateValidator};
use serde_json::Value;

/// Entrada sintética de uma iteração, com `Debug` para o relatório de falha.
#[derive(Debug, Clone)]
enum FuzzCase {
    AesGcm {
        key: [u8; 32],
        nonce: [u8; 12],
        plaintext: Vec<u8>,
        json_text: String,
    },
    StaticPath {
        raw: String,
    },
    TokensSchema {
        text: String,
        principal: String,
        schema: Value,
    },
}

impl FuzzCase {
    fn section_index(&self) -> usize {
        match self {
            Self::AesGcm { .. } => 0,
            Self::StaticPath { .. } => 1,
            Self::TokensSchema { .. } => 2,
        }
    }

    fn section_name(&self) -> &'static str {
        match self {
            Self::AesGcm { .. } => "aes-gcm/json",
            Self::StaticPath { .. } => "static-path",
            Self::TokensSchema { .. } => "tokens-schema",
        }
    }
}

struct Args {
    iterations: u64,
    seed: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        iterations: 1000,
        seed: 1,
    };
    let mut items = std::env::args().skip(1);
    while let Some(item) = items.next() {
        match item.as_str() {
            "--iterations" => args.iterations = parse_value(&mut items, "--iterations")?,
            "--seed" => args.seed = parse_value(&mut items, "--seed")?,
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }
    if args.iterations == 0 {
        return Err("--iterations deve ser maior que zero".into());
    }
    Ok(args)
}

fn parse_value(items: &mut impl Iterator<Item = String>, name: &str) -> Result<u64, String> {
    let raw = items
        .next()
        .ok_or_else(|| format!("{name} exige um valor"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("{name}: valor inválido {raw:?}"))
}

fn print_help() {
    println!(
        "qa-fuzz — fuzz determinístico do ATRIUM\n\n\
         Uso: qa-fuzz [--iterations N] [--seed S]\n\n\
         --iterations N  número de iterações (padrão 1000)\n\
         --seed S        seed do RNG determinístico (padrão 1)\n\
         -h, --help      mostra esta ajuda"
    );
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qa-fuzz: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let fixture = StaticFixture::new()
        .map_err(|error| format!("não foi possível criar a fixture de estáticos: {error}"))?;
    let mut rng = DeterministicRng::new(args.seed);
    let mut counts = [0u64; 3];
    for iteration in 0..args.iterations {
        let case = next_case(&mut rng);
        let section = case.section_index();
        let outcome = catch_unwind(AssertUnwindSafe(|| check_case(&case, &fixture)));
        match outcome {
            Ok(Ok(())) => counts[section] += 1,
            Ok(Err(reason)) => {
                return Err(format!(
                    "falha: seed={} iteracao={iteration} secao={} entrada={case:?} motivo={reason}",
                    args.seed,
                    case.section_name()
                ));
            }
            Err(_) => {
                return Err(format!(
                    "pânico: seed={} iteracao={iteration} secao={} entrada={case:?}",
                    args.seed,
                    case.section_name()
                ));
            }
        }
    }
    println!("qa-fuzz: concluído sem falhas");
    println!("  seed={} iterações={}", args.seed, args.iterations);
    println!("  aes-gcm/json: {}", counts[0]);
    println!("  static-path: {}", counts[1]);
    println!("  tokens-schema: {}", counts[2]);
    Ok(())
}

fn next_case(rng: &mut DeterministicRng) -> FuzzCase {
    match rng.below(100) {
        0..=43 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&rng.bytes(32));
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&rng.bytes(12));
            let plaintext = if rng.coin() {
                let len = rng.index(257);
                rng.bytes(len)
            } else {
                corpus::json_like_text(rng).into_bytes()
            };
            FuzzCase::AesGcm {
                key,
                nonce,
                plaintext,
                json_text: corpus::json_like_text(rng),
            }
        }
        44..=78 => FuzzCase::StaticPath {
            raw: if rng.coin() {
                corpus::adversarial_path(rng)
            } else {
                corpus::random_path_chars(rng, 120)
            },
        },
        _ => {
            let text = match rng.index(4) {
                0 => {
                    let len = rng.index(32);
                    base64url_encode(&rng.bytes(len))
                }
                1 => {
                    let len = rng.index(32);
                    format!("{}==", rng.alnum(len))
                }
                2 => {
                    let len = rng.index(64);
                    rng.alnum(len)
                }
                _ => "!!!".to_string(),
            };
            let principal_len = 1 + rng.index(12);
            FuzzCase::TokensSchema {
                text,
                principal: rng.alnum(principal_len),
                schema: corpus::random_schema_value(rng),
            }
        }
    }
}

fn check_case(case: &FuzzCase, fixture: &StaticFixture) -> Result<(), String> {
    match case {
        FuzzCase::AesGcm {
            key,
            nonce,
            plaintext,
            json_text,
        } => check_aes_gcm(key, nonce, plaintext, json_text),
        FuzzCase::StaticPath { raw } => fixture.check_resolution(raw),
        FuzzCase::TokensSchema {
            text,
            principal,
            schema,
        } => check_tokens_schema(text, principal, schema),
    }
}

fn check_aes_gcm(
    key_bytes: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    json_text: &str,
) -> Result<(), String> {
    let key = EncryptionKey::from_bytes(*key_bytes);
    let payload = encrypt_with_nonce(&key, nonce, plaintext)
        .map_err(|error| format!("encriptação com nonce explícito falhou: {error}"))?;
    let opened =
        decrypt_bytes(&key, &payload).map_err(|error| format!("roundtrip falhou: {error}"))?;
    if opened.as_slice() != plaintext {
        return Err("roundtrip devolveu texto diferente".into());
    }
    let payload_again = encrypt_with_nonce(&key, nonce, plaintext)
        .map_err(|error| format!("encriptação repetida falhou: {error}"))?;
    if payload_again != payload {
        return Err("nonce explícito não é determinístico".into());
    }
    match base64_decode(&payload.iv) {
        Ok(iv) if iv.len() == 12 => {}
        _ => return Err("iv não tem 12 bytes".into()),
    }
    match base64_decode(&payload.tag) {
        Ok(tag) if tag.len() == 16 => {}
        _ => return Err("tag não tem 16 bytes".into()),
    }

    // Nonces de produção precisam ser únicos dentro do lote.
    let mut nonces = HashSet::new();
    for _ in 0..8 {
        let fresh = encrypt_bytes(&key, plaintext)
            .map_err(|error| format!("encriptação de produção falhou: {error}"))?;
        if !nonces.insert(fresh.iv.clone()) {
            return Err("nonce repetido em encrypt_bytes".into());
        }
        let opened = decrypt_bytes(&key, &fresh).map_err(|error| format!("{error}"))?;
        if opened.as_slice() != plaintext {
            return Err("roundtrip de produção divergiu".into());
        }
    }

    // Chave errada nunca abre.
    let mut other_key = *key_bytes;
    other_key[0] ^= 0xFF;
    match decrypt_bytes(&EncryptionKey::from_bytes(other_key), &payload) {
        Err(SecurityError::DecryptionFailed) => {}
        Ok(_) => return Err("abriu com chave errada".into()),
        Err(other) => return Err(format!("erro inesperado com chave errada: {other}")),
    }

    // Mutações de um byte em iv/tag/ciphertext sempre falham na autenticação.
    let mut local = DeterministicRng::new(u64::from_le_bytes(
        key_bytes[..8]
            .try_into()
            .map_err(|_| "recorte de chave inválido".to_string())?,
    ));
    for _ in 0..6 {
        if let Some(tampered) = mutate_payload(&mut local, &payload)? {
            if tampered == payload {
                continue;
            }
            match decrypt_bytes(&key, &tampered) {
                Err(SecurityError::DecryptionFailed) => {}
                Ok(_) => return Err("abriu payload adulterado".into()),
                Err(other) => return Err(format!("erro inesperado em adulterado: {other}")),
            }
        }
    }

    // Campos vazios, comprimentos errados e base64 inválido também falham.
    let mut wrong_iv = payload.clone();
    wrong_iv.iv = base64_encode(&[0u8; 11]);
    let mut invalid_base64 = payload.clone();
    invalid_base64.tag = "%%%".to_string();
    for bad in [wrong_iv, invalid_base64] {
        match decrypt_bytes(&key, &bad) {
            Err(SecurityError::DecryptionFailed) => {}
            Ok(_) => return Err("abriu payload estruturalmente inválido".into()),
            Err(other) => return Err(format!("erro inesperado em inválido: {other}")),
        }
    }

    // Parsing/decrypt de JSON arbitrário: nunca pode entrar em pânico.
    if let Ok(parsed) = serde_json::from_str::<AesGcmPayload>(json_text) {
        let _ = decrypt_bytes(&key, &parsed);
    }
    if let Ok(envelope) = serde_json::from_str::<StateEnvelope>(json_text) {
        let _ = envelope.decrypt(&key);
        let _ = envelope.revision_value();
        let _ = envelope.revision_or_updated_at();
    }
    if let Ok(legacy) = serde_json::from_str::<LegacyTenantStateEnvelope>(json_text) {
        let _ = legacy.validate();
        let _ = legacy.decrypt(&key);
    }
    if let Ok(versioned) = serde_json::from_str::<VersionedEnvelope>(json_text) {
        let _ = versioned.validate(1);
        let _ = versioned.decrypt_bytes(&key, 1);
    }
    if let Ok(backup) = EncryptedBackup::parse_json(json_text) {
        let _ = backup.decrypt(&key, Some("ws-sintetico"));
    }
    Ok(())
}

fn mutate_payload(
    rng: &mut DeterministicRng,
    payload: &AesGcmPayload,
) -> Result<Option<AesGcmPayload>, String> {
    let mut iv = base64_decode(&payload.iv)
        .map_err(|error| format!("iv do payload não decodifica: {error}"))?;
    let mut tag = base64_decode(&payload.tag)
        .map_err(|error| format!("tag do payload não decodifica: {error}"))?;
    let mut ciphertext = base64_decode(&payload.ciphertext)
        .map_err(|error| format!("ciphertext do payload não decodifica: {error}"))?;
    let target = match rng.index(3) {
        0 => &mut iv,
        1 => &mut tag,
        _ => &mut ciphertext,
    };
    if target.is_empty() {
        return Ok(None);
    }
    let index = rng.index(target.len());
    let mask = 1u8 << rng.index(8);
    target[index] ^= mask;
    Ok(Some(AesGcmPayload {
        iv: base64_encode(&iv),
        tag: base64_encode(&tag),
        ciphertext: base64_encode(&ciphertext),
    }))
}

fn check_tokens_schema(text: &str, principal: &str, schema: &Value) -> Result<(), String> {
    // base64url: decodificação arbitrária nunca entra em pânico e a
    // re-codificação exata decodifica de volta aos mesmos bytes.
    if let Ok(bytes) = base64url_decode(text) {
        let encoded = base64url_encode(&bytes);
        let decoded_again = base64url_decode(&encoded)
            .map_err(|error| format!("re-decodificação falhou: {error}"))?;
        if decoded_again != bytes {
            return Err("base64url não é estável na re-codificação".into());
        }
    }

    // Revision: quando o parsing aceita, o formato do Senda é exato.
    if let Ok(revision) = Revision::parse(text) {
        if revision.as_str().len() != 24 || revision.as_bytes().len() != 18 {
            return Err("revisão aceita com tamanho fora do contrato".into());
        }
        if !matches!(Revision::parse(revision.as_str()), Ok(again) if again == revision) {
            return Err("revisão não é estável no re-parse".into());
        }
        let as_json =
            serde_json::to_string(&revision).map_err(|error| format!("serde falhou: {error}"))?;
        if !matches!(serde_json::from_str::<Revision>(&as_json), Ok(again) if again == revision) {
            return Err("revisão não sobrevive ao JSON".into());
        }
    }

    // ETag: sempre cotada, 32 hex, forte/fraca coerentes.
    let tag = principal_tag(
        "ws-qa",
        principal,
        "enforced",
        "associate",
        false,
        &["equipe-a".to_string()],
        &["state.read".to_string(), "state.write".to_string()],
    );
    let etag = state_etag(text, &tag);
    if !(etag.starts_with('"') && etag.ends_with('"') && etag.len() == 34) {
        return Err(format!("ETag fora do formato: {etag}"));
    }
    if !etag
        .trim_matches('"')
        .chars()
        .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        return Err("ETag não é hex minúsculo".into());
    }
    if !etag_matches(Some(&etag), &etag) || !etag_matches(Some(&format!("W/{etag}")), &etag) {
        return Err("ETag forte/fraca não casa consigo mesma".into());
    }
    if etag_matches(None, &etag) || etag_matches(Some("\"outro\""), &etag) {
        return Err("ETag casa com valor errado".into());
    }

    // Validador de schema: espelha exatamente o contrato público.
    let validator = SchemaVersionValidator;
    let found = schema
        .get("schemaVersion")
        .and_then(Value::as_u64)
        .or_else(|| schema.get("dataVersion").and_then(Value::as_u64));
    match validator.validate(schema) {
        Ok(()) => {
            if found.is_some_and(|version| version > 12) {
                return Err("aceitou schema futuro".into());
            }
        }
        Err(StateValidationError::FutureSchema { found_version }) => {
            if found != Some(found_version) || found_version <= 12 {
                return Err(format!(
                    "FutureSchema inconsistente: found={found:?} versão={found_version}"
                ));
            }
        }
        Err(StateValidationError::Invalid(message)) => {
            return Err(format!("validador de referência recusou: {message}"));
        }
    }
    Ok(())
}
