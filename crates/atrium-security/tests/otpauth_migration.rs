//! Testes sintéticos do decodificador `otpauth-migration://offline?data=...`
//! (protobuf `MigrationPayload` do Google Authenticator) e sua integração
//! com `TotpCredential::from_qr_payload` / `parse_totp_qr_payload`.
//!
//! Todos os segredos e identificadores são estritamente sintéticos.

use atrium_security::{
    base32_encode, base64_encode, base64url_encode, generate_totp, parse_otpauth_migration_payload,
    parse_otpauth_migration_uri, parse_otpauth_uri, parse_totp_qr_payload,
    select_migration_entry_by_index, select_migration_entry_by_issuer, totp_counter_at,
    EncryptionKey, JudicialCredential, JudicialCredentialVault, MigrationAlgorithm,
    MigrationDigitCount, MigrationOtpType, NewJudicialCredential, SecurityError, TotpCredential,
    TotpReplayGuard, MAX_LABEL_CHARS, MAX_MIGRATION_ENTRIES, MAX_MIGRATION_PAYLOAD_BYTES,
    MAX_MIGRATION_SECRET_BYTES, MAX_MIGRATION_UNKNOWN_FIELDS, MAX_MIGRATION_URI_BYTES,
    MAX_OTPAUTH_URI_BYTES, MIN_MIGRATION_SECRET_BYTES,
};
use proptest::prelude::*;

// Vetor público sintético da RFC 6238 ("12345678901234567890").
const SYNTH_SECRET_20: &[u8] = b"12345678901234567890";
const SYNTH_SECRET_B32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
// Segundo segredo sintético de 20 bytes com bytes >= 0xfb para forçar `+`, `/` e `=` em base64.
const SYNTH_SECRET_HIGH_BYTES: &[u8] = &[
    0xfb, 0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xef, 0xee, 0xed, 0xec, 0xeb, 0xea, 0xe9,
    0xe8, 0xdf, 0xde, 0xdd,
];
const SYNTH_SECRET_THIRD: &[u8] = b"atrium-sintetico-003";

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_tag(buf: &mut Vec<u8>, field_number: u64, wire_type: u8) {
    push_varint(buf, (field_number << 3) | u64::from(wire_type));
}

fn push_len_delim(buf: &mut Vec<u8>, field_number: u64, bytes: &[u8]) {
    push_tag(buf, field_number, 2);
    push_varint(buf, bytes.len() as u64);
    buf.extend_from_slice(bytes);
}

fn push_varint_field(buf: &mut Vec<u8>, field_number: u64, value: u64) {
    push_tag(buf, field_number, 0);
    push_varint(buf, value);
}

fn push_fixed32_field(buf: &mut Vec<u8>, field_number: u64, value: u32) {
    push_tag(buf, field_number, 5);
    buf.extend_from_slice(&value.to_le_bytes());
}

fn push_fixed64_field(buf: &mut Vec<u8>, field_number: u64, value: u64) {
    push_tag(buf, field_number, 1);
    buf.extend_from_slice(&value.to_le_bytes());
}

fn build_otp_params(
    secret: Option<&[u8]>,
    name: Option<&str>,
    issuer: Option<&str>,
    algorithm: Option<u64>,
    digits: Option<u64>,
    otp_type: Option<u64>,
    counter: Option<u64>,
) -> Vec<u8> {
    let mut msg = Vec::new();
    if let Some(secret) = secret {
        push_len_delim(&mut msg, 1, secret);
    }
    if let Some(name) = name {
        push_len_delim(&mut msg, 2, name.as_bytes());
    }
    if let Some(issuer) = issuer {
        push_len_delim(&mut msg, 3, issuer.as_bytes());
    }
    if let Some(algorithm) = algorithm {
        push_varint_field(&mut msg, 4, algorithm);
    }
    if let Some(digits) = digits {
        push_varint_field(&mut msg, 5, digits);
    }
    if let Some(otp_type) = otp_type {
        push_varint_field(&mut msg, 6, otp_type);
    }
    if let Some(counter) = counter {
        push_varint_field(&mut msg, 7, counter);
    }
    msg
}

fn build_migration_payload(
    entries: &[Vec<u8>],
    version: Option<u64>,
    batch_size: Option<u64>,
    batch_index: Option<u64>,
    batch_id: Option<u64>,
) -> Vec<u8> {
    let mut payload = Vec::new();
    for entry in entries {
        push_len_delim(&mut payload, 1, entry);
    }
    if let Some(version) = version {
        push_varint_field(&mut payload, 2, version);
    }
    if let Some(batch_size) = batch_size {
        push_varint_field(&mut payload, 3, batch_size);
    }
    if let Some(batch_index) = batch_index {
        push_varint_field(&mut payload, 4, batch_index);
    }
    if let Some(batch_id) = batch_id {
        push_varint_field(&mut payload, 5, batch_id);
    }
    payload
}

fn encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn migration_uri_percent_encoded(payload: &[u8]) -> String {
    let b64 = base64_encode(payload);
    format!(
        "otpauth-migration://offline?data={}",
        encode_query_component(&b64)
    )
}

#[test]
fn roundtrip_conta_unica_eproc_tjrs_gera_codigo_identico_ao_base32() {
    let entry_bytes = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("Eproc/TJRS:advogado.sintetico@escritorio.invalid"),
        Some("Eproc/TJRS"),
        Some(1), // SHA1
        Some(1), // Six
        Some(2), // TOTP
        None,
    );
    let payload = build_migration_payload(
        &[entry_bytes],
        Some(1),
        Some(1),
        Some(0),
        Some((-12345i32) as i64 as u64),
    );
    let uri = migration_uri_percent_encoded(&payload);

    // Payload completo e metadados do lote.
    let parsed_payload = parse_otpauth_migration_payload(&uri).unwrap();
    assert_eq!(parsed_payload.version(), 1);
    assert_eq!(parsed_payload.batch_size(), 1);
    assert_eq!(parsed_payload.batch_index(), 0);
    assert_eq!(parsed_payload.batch_id(), -12345);
    assert_eq!(parsed_payload.entries().len(), 1);

    let entry = &parsed_payload.entries()[0];
    assert_eq!(entry.index(), 0);
    assert_eq!(entry.issuer(), Some("Eproc/TJRS"));
    assert_eq!(entry.resolved_issuer(), Some("Eproc/TJRS"));
    assert_eq!(entry.account(), "advogado.sintetico@escritorio.invalid");
    assert_eq!(
        entry.label(),
        "Eproc/TJRS:advogado.sintetico@escritorio.invalid"
    );
    assert_eq!(entry.masked_name(), "ad***@escritorio.invalid");
    assert_eq!(entry.masked_label(), "Eproc/TJRS:ad***@escritorio.invalid");
    assert_eq!(entry.secret_base32(), SYNTH_SECRET_B32);
    assert_eq!(entry.algorithm(), MigrationAlgorithm::Sha1);
    assert_eq!(entry.digits(), MigrationDigitCount::Six);
    assert_eq!(entry.otp_type(), MigrationOtpType::Totp);
    assert!(entry.is_totp_compatible());

    // Conversão automática via from_qr_payload / parse_totp_qr_payload.
    let cred = parse_totp_qr_payload(&uri).unwrap();
    assert_eq!(cred.secret_base32(), SYNTH_SECRET_B32);
    let otpauth = cred.otpauth_uri().unwrap().expose_secret();
    let parsed_otpauth = parse_otpauth_uri(otpauth).unwrap();
    assert_eq!(parsed_otpauth.issuer(), Some("Eproc/TJRS"));
    assert_eq!(
        parsed_otpauth.account(),
        "advogado.sintetico@escritorio.invalid"
    );
    assert_eq!(parsed_otpauth.secret_base32(), SYNTH_SECRET_B32);

    // Código TOTP idêntico ao gerado a partir do segredo base32 direto.
    let direct = TotpCredential::from_secret(SYNTH_SECRET_B32).unwrap();
    for now_ms in [59_000u64, 1_111_111_109_000, 1_700_000_040_000] {
        let code_migration = cred.generate_code(now_ms).unwrap();
        let code_direct = direct.generate_code(now_ms).unwrap();
        let code_raw = generate_totp(SYNTH_SECRET_B32, totp_counter_at(now_ms)).unwrap();
        assert_eq!(code_migration, code_direct);
        assert_eq!(code_migration, code_raw);
    }
    assert_eq!(cred.generate_code(59_000).unwrap(), "287082");

    // Anti-replay funciona diretamente com a credencial extraída.
    let mut guard = TotpReplayGuard::default();
    assert_eq!(
        cred.verify_and_consume(&mut guard, "287082", 59_000)
            .unwrap(),
        1
    );
    assert!(cred
        .verify_and_consume(&mut guard, "287082", 59_000)
        .is_err());

    // Campos algorithm/digits omitidos (0=Unspecified) assumem SHA1/6 dígitos.
    let defaults_entry = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("Eproc:conta.sintetica"),
        None,
        None,
        None,
        Some(2),
        Some(0), // counter ignorado para TOTP
    );
    let defaults_uri = migration_uri_percent_encoded(&build_migration_payload(
        &[defaults_entry],
        None,
        None,
        None,
        None,
    ));
    let defaults_cred = TotpCredential::from_qr_payload(&defaults_uri).unwrap();
    assert_eq!(defaults_cred.secret_base32(), SYNTH_SECRET_B32);
    let defaults_entries = parse_otpauth_migration_uri(&defaults_uri).unwrap();
    assert_eq!(defaults_entries[0].resolved_issuer(), Some("Eproc"));
    assert_eq!(defaults_entries[0].account(), "conta.sintetica");
    assert_eq!(defaults_entries[0].algorithm(), MigrationAlgorithm::Sha1);
    assert_eq!(defaults_entries[0].digits(), MigrationDigitCount::Six);

    // Valores explícitos 0=Unspecified também assumem SHA1/6 dígitos.
    let explicit_zero_entry = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("conta.sem.emissor"),
        Some(""),
        Some(0),
        Some(0),
        Some(2),
        None,
    );
    let zero_uri = migration_uri_percent_encoded(&build_migration_payload(
        &[explicit_zero_entry],
        Some(2),
        Some(1),
        Some(0),
        Some(77),
    ));
    let zero_cred = TotpCredential::from_qr_payload(&zero_uri).unwrap();
    assert_eq!(zero_cred.secret_base32(), SYNTH_SECRET_B32);
    assert!(
        parse_otpauth_uri(zero_cred.otpauth_uri().unwrap().expose_secret())
            .unwrap()
            .issuer()
            .is_none()
    );
}

#[test]
fn suporta_base64_percent_encoded_sem_encoding_sem_padding_e_url_safe() {
    let entry_bytes = build_otp_params(
        Some(SYNTH_SECRET_HIGH_BYTES),
        Some("eproc.sintetico"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let payload = build_migration_payload(&[entry_bytes], Some(1), Some(1), Some(0), Some(99));
    let b64_std = base64_encode(&payload);
    let b64_url = base64url_encode(&payload);
    // Garante que este vetor realmente exercita `+`, `/`, `=`, `-` e `_`.
    assert!(b64_std.contains('+'), "b64={b64_std}");
    assert!(b64_std.contains('/'), "b64={b64_std}");
    assert!(b64_std.ends_with('='), "b64={b64_std}");
    assert!(
        b64_url.contains('-') && b64_url.contains('_'),
        "b64url={b64_url}"
    );

    let expected_secret = base32_encode(SYNTH_SECRET_HIGH_BYTES);
    let encoded_upper = encode_query_component(&b64_std);
    let encoded_lower = encoded_upper
        .replace("%2B", "%2b")
        .replace("%2F", "%2f")
        .replace("%3D", "%3d");
    let std_unpadded = b64_std.trim_end_matches('=');
    let url_pad = "%3D".repeat(b64_std.len() - std_unpadded.len());

    let variants = [
        format!("otpauth-migration://offline?data={encoded_upper}"),
        format!("OTPAUTH-MIGRATION://OFFLINE/?data={encoded_lower}"),
        format!("OtPaUtH-mIgRaTiOn://offline/?data={b64_std}"),
        format!("otpauth-migration://offline?data={std_unpadded}"),
        format!("otpauth-migration://offline?data={b64_url}"),
        format!("otpauth-migration://offline?data={b64_url}{url_pad}"),
    ];
    for variant in variants {
        let cred = TotpCredential::from_qr_payload(&variant).unwrap();
        assert_eq!(cred.secret_base32(), expected_secret, "uri={variant}");
    }

    // Padding base64url válido até 4 bytes (com `==` quando resto == 1 byte) também funciona.
    let short_entry = build_otp_params(
        Some(b"12345"),
        Some("curto"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let short_payload = build_migration_payload(&[short_entry], Some(1), Some(1), Some(0), Some(1));
    let short_url = base64url_encode(&short_payload);
    let pad_len = (4 - short_url.len() % 4) % 4;
    let short_url_padded = format!("{short_url}{}", "=".repeat(pad_len));
    let short_uri = format!(
        "otpauth-migration://offline?data={}",
        encode_query_component(&short_url_padded)
    );
    assert_eq!(
        TotpCredential::from_qr_payload(&short_uri)
            .unwrap()
            .secret_base32(),
        base32_encode(b"12345")
    );
}

#[test]
fn multiplas_contas_exige_selecao_explicita_e_suporta_indice_e_emissor() {
    let e1 = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("Eproc/TJRS:ana.sintetica"),
        Some("Eproc/TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let e2 = build_otp_params(
        Some(SYNTH_SECRET_HIGH_BYTES),
        Some("PJe:bruno.sintetico"),
        Some("PJe"),
        Some(2), // SHA256 (incompatível com TOTP atual)
        Some(1),
        Some(2),
        None,
    );
    let e3 = build_otp_params(
        Some(SYNTH_SECRET_THIRD),
        Some("Eproc/TJRS:carlos.sintetico"),
        None, // emissor derivado do prefixo do name
        Some(1),
        Some(2), // 8 dígitos (incompatível com TOTP atual)
        Some(2),
        None,
    );
    let payload = build_migration_payload(&[e1, e2, e3], Some(1), Some(1), Some(0), Some(42));
    let uri = migration_uri_percent_encoded(&payload);

    // Cadastro direto de 1 credencial falha fechado pedindo seleção explícita.
    let err = TotpCredential::from_qr_payload(&uri).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidCredential(_)));
    let err_msg = err.to_string();
    assert!(err_msg.contains("migração"), "msg={err_msg}");
    assert!(err_msg.contains('3'), "msg={err_msg}");
    assert!(!err_msg.contains(SYNTH_SECRET_B32));
    assert!(!err_msg.contains("data="));

    // API pública lista todas as entradas com metadados mascarados.
    let entries = parse_otpauth_migration_uri(&uri).unwrap();
    assert_eq!(entries.len(), 3);
    assert!(entries[0].is_totp_compatible());
    assert!(!entries[1].is_totp_compatible());
    assert!(!entries[2].is_totp_compatible());
    assert_eq!(entries[1].algorithm(), MigrationAlgorithm::Sha256);
    assert_eq!(entries[2].digits(), MigrationDigitCount::Eight);
    assert_eq!(entries[2].resolved_issuer(), Some("Eproc/TJRS"));

    // Seleção por índice.
    let selected0 = select_migration_entry_by_index(&entries, 0).unwrap();
    assert_eq!(
        selected0.to_totp_credential().unwrap().secret_base32(),
        SYNTH_SECRET_B32
    );
    assert!(select_migration_entry_by_index(&entries, 3).is_err());

    // Conversão de entradas incompatíveis falha fechado.
    assert!(entries[1].to_totp_credential().is_err());
    assert!(entries[2].to_totp_credential().is_err());

    // Seleção por emissor único (case-insensitive).
    let pje = select_migration_entry_by_issuer(&entries, "pje").unwrap();
    assert_eq!(pje.index(), 1);
    assert_eq!(pje.algorithm(), MigrationAlgorithm::Sha256);

    // Emissor ambíguo (2 contas Eproc/TJRS) ou inexistente falha fechado.
    let ambiguous_err = select_migration_entry_by_issuer(&entries, "eproc/tjrs").unwrap_err();
    assert!(matches!(ambiguous_err, SecurityError::InvalidCredential(_)));
    assert!(select_migration_entry_by_issuer(&entries, "STJ").is_err());
    assert!(select_migration_entry_by_issuer(&entries, "   ").is_err());
}

#[test]
fn redacao_total_em_debug_display_serialize_e_erros() {
    let secret_b32 = base32_encode(SYNTH_SECRET_HIGH_BYTES);
    let entry_bytes = build_otp_params(
        Some(SYNTH_SECRET_HIGH_BYTES),
        Some("12345678901"), // CPF sintético
        Some("Eproc/TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let payload_bytes = build_migration_payload(&[entry_bytes], Some(1), Some(1), Some(0), Some(7));
    let raw_data = base64_encode(&payload_bytes);
    let uri = migration_uri_percent_encoded(&payload_bytes);
    let payload = parse_otpauth_migration_payload(&uri).unwrap();
    let entry = &payload.entries()[0];

    let forbidden = [
        secret_b32.as_str(),
        raw_data.as_str(),
        "data=",
        "otpauth://",
        "12345678901",
    ];
    for rendered in [
        format!("{payload:?}"),
        format!("{entry:?}"),
        format!("{entry}"),
        serde_json::to_string(&payload).unwrap(),
        serde_json::to_string(entry).unwrap(),
    ] {
        for needle in forbidden {
            assert!(
                !rendered.contains(needle),
                "vazou `{needle}` em: {rendered}"
            );
        }
    }
    assert!(format!("{entry:?}").contains("<redigido>"));
    assert!(serde_json::to_string(entry).unwrap().contains("<redigido>"));

    // Mensagens de erro nunca ecoam segredo, base32 ou `data=`.
    let bad_hotp = build_otp_params(
        Some(SYNTH_SECRET_HIGH_BYTES),
        Some("12345678901"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(1), // HOTP
        Some(5),
    );
    let bad_uri = migration_uri_percent_encoded(&build_migration_payload(
        &[bad_hotp],
        None,
        None,
        None,
        None,
    ));
    let err_msg = TotpCredential::from_qr_payload(&bad_uri)
        .unwrap_err()
        .to_string();
    for needle in forbidden {
        assert!(
            !err_msg.contains(needle),
            "erro vazou `{needle}`: {err_msg}"
        );
    }
    assert!(err_msg.contains("HOTP"), "msg={err_msg}");
}

#[test]
fn campos_desconhecidos_validos_sao_pulados_ate_o_limite() {
    let mut payload = build_migration_payload(
        &[build_otp_params(
            Some(SYNTH_SECRET_20),
            Some("ana.sintetica"),
            Some("TJRS"),
            Some(1),
            Some(1),
            Some(2),
            None,
        )],
        Some(1),
        Some(1),
        Some(0),
        Some(1),
    );
    // Exercita todos os 4 wire types válidos (varint, fixed64, len-delim, fixed32).
    push_varint_field(&mut payload, 20, 42);
    push_fixed64_field(&mut payload, 21, 0x0102_0304_0506_0708);
    push_len_delim(&mut payload, 22, b"extensao-futura");
    push_fixed32_field(&mut payload, 23, 0x0a0b_0c0d);
    let uri = migration_uri_percent_encoded(&payload);
    let cred = TotpCredential::from_qr_payload(&uri).unwrap();
    assert_eq!(cred.secret_base32(), SYNTH_SECRET_B32);

    // Exceder o limite de campos desconhecidos falha fechado.
    let mut too_many = payload.clone();
    for field in 30..(30 + MAX_MIGRATION_UNKNOWN_FIELDS as u64) {
        push_varint_field(&mut too_many, field, 1);
    }
    let too_many_uri = migration_uri_percent_encoded(&too_many);
    assert!(matches!(
        parse_otpauth_migration_uri(&too_many_uri),
        Err(SecurityError::InvalidCredential(_))
    ));
}

#[test]
fn rejeicoes_fail_closed_de_schema_wire_format_e_limites() {
    let wrap = |bytes: &[u8]| migration_uri_percent_encoded(bytes);

    // HOTP, Unspecified e tipo desconhecido.
    for bad_type in [None, Some(0), Some(1), Some(3), Some(99)] {
        let e = build_otp_params(
            Some(SYNTH_SECRET_20),
            Some("a"),
            Some("TJRS"),
            Some(1),
            Some(1),
            bad_type,
            None,
        );
        let uri = wrap(&build_migration_payload(&[e], None, None, None, None));
        assert!(
            parse_otpauth_migration_uri(&uri).is_err(),
            "type={bad_type:?}"
        );
        assert!(
            TotpCredential::from_qr_payload(&uri).is_err(),
            "type={bad_type:?}"
        );
    }

    // MD5 e algoritmos desconhecidos rejeitados já no parse.
    for bad_alg in [4, 5, 99] {
        let e = build_otp_params(
            Some(SYNTH_SECRET_20),
            Some("a"),
            Some("TJRS"),
            Some(bad_alg),
            Some(1),
            Some(2),
            None,
        );
        let uri = wrap(&build_migration_payload(&[e], None, None, None, None));
        assert!(parse_otpauth_migration_uri(&uri).is_err(), "alg={bad_alg}");
    }

    // SHA256, SHA512 e 8 dígitos aceitos no parse, recusados na conversão TOTP / from_qr_payload.
    for (alg, digits) in [(2, 1), (3, 1), (1, 2)] {
        let e = build_otp_params(
            Some(SYNTH_SECRET_20),
            Some("conta"),
            Some("TJRS"),
            Some(alg),
            Some(digits),
            Some(2),
            None,
        );
        let uri = wrap(&build_migration_payload(&[e], None, None, None, None));
        let parsed = parse_otpauth_migration_uri(&uri).unwrap();
        assert!(!parsed[0].is_totp_compatible());
        assert!(parsed[0].to_totp_credential().is_err());
        assert!(TotpCredential::from_qr_payload(&uri).is_err());
    }

    // Dígitos desconhecidos rejeitados no parse.
    for bad_digits in [3, 4, 10] {
        let e = build_otp_params(
            Some(SYNTH_SECRET_20),
            Some("conta"),
            Some("TJRS"),
            Some(1),
            Some(bad_digits),
            Some(2),
            None,
        );
        let uri = wrap(&build_migration_payload(&[e], None, None, None, None));
        assert!(
            parse_otpauth_migration_uri(&uri).is_err(),
            "digits={bad_digits}"
        );
    }

    // Segredo ausente, curto (<5 bytes) ou longo (>80 bytes).
    let short_secret = vec![0x42u8; MIN_MIGRATION_SECRET_BYTES - 1];
    let long_secret = vec![0x42u8; MAX_MIGRATION_SECRET_BYTES + 1];
    for bad_secret in [
        None,
        Some(b"".as_slice()),
        Some(short_secret.as_slice()),
        Some(long_secret.as_slice()),
    ] {
        let e = build_otp_params(
            bad_secret,
            Some("conta"),
            Some("TJRS"),
            Some(1),
            Some(1),
            Some(2),
            None,
        );
        let uri = wrap(&build_migration_payload(&[e], None, None, None, None));
        assert!(parse_otpauth_migration_uri(&uri).is_err());
    }

    // Limites exatos de segredo (5 bytes e 80 bytes) são aceitos.
    for exact_len in [MIN_MIGRATION_SECRET_BYTES, MAX_MIGRATION_SECRET_BYTES] {
        let exact_secret = vec![0x55u8; exact_len];
        let e = build_otp_params(
            Some(&exact_secret),
            Some("conta"),
            Some("TJRS"),
            Some(1),
            Some(1),
            Some(2),
            None,
        );
        let uri = wrap(&build_migration_payload(&[e], None, None, None, None));
        assert_eq!(
            TotpCredential::from_qr_payload(&uri)
                .unwrap()
                .secret_base32(),
            base32_encode(&exact_secret)
        );
    }

    // Campos duplicados em OtpParameters (secret, algorithm, type) falham fechado.
    let mut dup_alg = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("conta"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    push_varint_field(&mut dup_alg, 4, 4);
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        &[dup_alg],
        None,
        None,
        None,
        None
    )))
    .is_err());

    let mut dup_secret = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("conta"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    push_len_delim(&mut dup_secret, 1, SYNTH_SECRET_THIRD);
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        &[dup_secret],
        None,
        None,
        None,
        None
    )))
    .is_err());

    // Wire types deprecated/inválidos (3, 4, 6, 7) e campo 0.
    for bad_wire in [3u8, 4, 6, 7] {
        let mut buf = Vec::new();
        push_tag(&mut buf, 1, bad_wire);
        buf.push(0x00);
        assert!(
            parse_otpauth_migration_uri(&wrap(&buf)).is_err(),
            "wire={bad_wire}"
        );
    }
    assert!(parse_otpauth_migration_uri("otpauth-migration://offline?data=AAAA").is_err());

    // Wire type incompatível para campo conhecido (field 1 varint, field 2 len-delim).
    let mut wrong_wt1 = Vec::new();
    push_varint_field(&mut wrong_wt1, 1, 1);
    assert!(parse_otpauth_migration_uri(&wrap(&wrong_wt1)).is_err());

    let mut wrong_wt2 = Vec::new();
    push_len_delim(&mut wrong_wt2, 2, b"1");
    assert!(parse_otpauth_migration_uri(&wrap(&wrong_wt2)).is_err());

    // Varint truncado e overlong (>10 bytes) / overflow (10º byte != 0x01).
    let truncated_varint = [0x10u8, 0x80];
    assert!(parse_otpauth_migration_uri(&wrap(&truncated_varint)).is_err());

    let mut overlong_varint = vec![0x10u8];
    overlong_varint.extend_from_slice(&[0x81; 11]);
    overlong_varint.push(0x01);
    assert!(parse_otpauth_migration_uri(&wrap(&overlong_varint)).is_err());

    let mut overflow_varint = vec![0x10u8];
    overflow_varint.extend_from_slice(&[0x80; 9]);
    overflow_varint.push(0x02);
    assert!(parse_otpauth_migration_uri(&wrap(&overflow_varint)).is_err());

    let mut wasted_tenth = vec![0x10u8];
    wasted_tenth.extend_from_slice(&[0x80; 9]);
    wasted_tenth.push(0x00);
    assert!(parse_otpauth_migration_uri(&wrap(&wasted_tenth)).is_err());

    // Length-delimited fora dos limites e overflow de comprimento (u64::MAX).
    let oob_len = [0x0au8, 0x7f, 0x01, 0x02];
    assert!(parse_otpauth_migration_uri(&wrap(&oob_len)).is_err());

    let mut overflow_len = Vec::new();
    push_tag(&mut overflow_len, 1, 2);
    push_varint(&mut overflow_len, u64::MAX);
    assert!(parse_otpauth_migration_uri(&wrap(&overflow_len)).is_err());

    // Campos fixed32 e fixed64 truncados.
    assert!(parse_otpauth_migration_uri(&wrap(&[(20 << 3) | 5, 0x01, 0x02])).is_err());
    assert!(parse_otpauth_migration_uri(&wrap(&[(20 << 3) | 1, 0x01, 0x02, 0x03, 0x04])).is_err());

    // Payload vazio, sem contas, com submensagem vazia ou metadados de lote inconsistentes.
    assert!(parse_otpauth_migration_uri(&wrap(&[])).is_err());
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        &[],
        Some(1),
        Some(1),
        Some(0),
        Some(1)
    )))
    .is_err());
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        &[Vec::new()],
        Some(1),
        Some(1),
        Some(0),
        Some(1)
    )))
    .is_err());
    let valid_entry = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("conta"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        std::slice::from_ref(&valid_entry),
        Some(1),
        Some(2),
        Some(2),
        Some(1)
    )))
    .is_err());
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        std::slice::from_ref(&valid_entry),
        Some(1),
        Some(0),
        Some(1),
        Some(1)
    )))
    .is_err());

    // Excesso de entradas (> MAX_MIGRATION_ENTRIES = 32).
    let too_many_entries: Vec<Vec<u8>> = (0..=MAX_MIGRATION_ENTRIES)
        .map(|i| {
            build_otp_params(
                Some(SYNTH_SECRET_20),
                Some(&format!("c{i}")),
                Some("TJRS"),
                Some(1),
                Some(1),
                Some(2),
                None,
            )
        })
        .collect();
    assert!(parse_otpauth_migration_uri(&wrap(&build_migration_payload(
        &too_many_entries,
        Some(1),
        Some(1),
        Some(0),
        Some(1)
    )))
    .is_err());

    // URIs malformadas, host errado, params extras/duplicados, base64 misto, padding ruim, tamanho > limite.
    let bad_uris = [
        "",
        "otpauth-migration://offline",
        "otpauth-migration://offline?",
        "otpauth-migration://online?data=AAAA",
        "otpauth-migration://offline/extra?data=AAAA",
        "otpauth-migration://offline//?data=AAAA",
        "otpauth-migration://offline?data=",
        "otpauth-migration://offline?data=AAAA&data=AAAA",
        "otpauth-migration://offline?data=AAAA&extra=1",
        "otpauth-migration://offline?data=AAAA#frag",
        "otpauth-migration://offline?data=%ZZ",
        "otpauth-migration://offline?data=ab+cd-ef",
        "otpauth-migration://offline?data=AAAA====",
        "otpauth-migration://offline?data=AA=A",
        "otpauth-migration://offline?data=AA%20AA",
        "otpauth-migration:offline?data=AAAA",
        "https://exemplo.invalid/?x=otpauth-migration://offline?data=AAAA",
    ];
    for bad_uri in bad_uris {
        assert!(
            parse_otpauth_migration_uri(bad_uri).is_err(),
            "uri={bad_uri}"
        );
        assert!(
            TotpCredential::from_qr_payload(bad_uri).is_err(),
            "uri={bad_uri}"
        );
    }

    let oversized_uri = format!(
        "otpauth-migration://offline?data={}",
        "A".repeat(MAX_MIGRATION_URI_BYTES)
    );
    assert!(oversized_uri.len() > MAX_MIGRATION_URI_BYTES);
    assert!(parse_otpauth_migration_uri(&oversized_uri).is_err());
    assert!(TotpCredential::from_qr_payload(&oversized_uri).is_err());

    // Garante que a constante de limite de payload continua coerente com o limite da URI.
    assert_eq!(MAX_MIGRATION_PAYLOAD_BYTES, 6144);
}

#[test]
fn regressao_b1_garante_validate_create_seal_open_e_rejeita_vetores_invalidos() {
    let key = EncryptionKey::from_bytes([7u8; 32]);
    let now = "2026-01-01T00:00:00.000Z";

    // Fluxo válido completo: from_qr_payload -> validate -> qr_svg -> JudicialCredential::create -> seal/open.
    let valid_entry = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("Eproc/TJRS:ana.sintetica"),
        Some("Eproc/TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let valid_uri = migration_uri_percent_encoded(&build_migration_payload(
        &[valid_entry],
        Some(1),
        Some(1),
        Some(0),
        Some(10),
    ));
    let parsed_entries = parse_otpauth_migration_uri(&valid_uri).unwrap();
    assert!(parsed_entries[0].is_totp_compatible());
    let cred = TotpCredential::from_qr_payload(&valid_uri).unwrap();
    cred.validate().unwrap();
    assert!(cred.qr_svg().unwrap().contains("<svg"));
    let judicial = JudicialCredential::create(NewJudicialCredential {
        id: "cred-migracao-1".to_owned(),
        label: "Migração sintética TJRS".to_owned(),
        portal: "tjrs".to_owned(),
        totp: Some(cred),
        created_at: now.to_owned(),
        updated_at: now.to_owned(),
        ..NewJudicialCredential::default()
    })
    .unwrap();
    let mut vault = JudicialCredentialVault::new("ws-migracao").unwrap();
    vault.save(judicial, now).unwrap();
    let envelope = vault.seal(&key, now).unwrap();
    let reopened = JudicialCredentialVault::open(&envelope, &key, "ws-migracao").unwrap();
    assert_eq!(
        reopened
            .get("cred-migracao-1")
            .unwrap()
            .totp
            .as_ref()
            .unwrap()
            .secret_base32(),
        SYNTH_SECRET_B32
    );

    // Os 3 vetores de B-1:
    // 1) issuer ausente + `:` na borda/isolado.
    // 2) issuer + name > MAX_LABEL_CHARS * 2 (240 chars).
    // 3) UTF-8 multibyte (4 bytes/char) gerando URI > MAX_OTPAUTH_URI_BYTES (4096 B).
    let long_name = "a".repeat(MAX_LABEL_CHARS * 2);
    let utf8_issuer = "😀".repeat(MAX_LABEL_CHARS);
    let utf8_name = "😀".repeat(MAX_LABEL_CHARS - 1);
    assert_eq!(utf8_issuer.chars().count(), MAX_LABEL_CHARS);
    assert_eq!(utf8_name.chars().count(), MAX_LABEL_CHARS - 1);

    let b1_cases: &[(&str, Option<&str>, &str)] = &[
        ("colon_leading", None, ":conta"),
        ("colon_trailing", None, "conta:"),
        ("colon_only", None, ":"),
        ("label_over_240", Some("TJRS"), &long_name),
        ("utf8_uri_over_4096", Some(&utf8_issuer), &utf8_name),
    ];
    for (case_name, issuer, name) in b1_cases {
        let entry = build_otp_params(
            Some(SYNTH_SECRET_20),
            Some(name),
            *issuer,
            Some(1),
            Some(1),
            Some(2),
            None,
        );
        let uri = migration_uri_percent_encoded(&build_migration_payload(
            &[entry],
            Some(1),
            Some(1),
            Some(0),
            Some(1),
        ));
        let entries = parse_otpauth_migration_uri(&uri).unwrap();
        assert!(
            !entries[0].is_totp_compatible(),
            "caso {case_name} não deveria ser compatível"
        );
        assert!(
            entries[0].to_totp_uri().is_err(),
            "caso {case_name}: to_totp_uri deveria falhar"
        );
        let err = TotpCredential::from_qr_payload(&uri).unwrap_err();
        assert!(
            matches!(err, SecurityError::InvalidCredential(_)),
            "caso {case_name}: erro inesperado {err:?}"
        );
        assert!(
            err.to_string().contains("migração"),
            "caso {case_name}: erro deveria mencionar migração: {err}"
        );
    }

    // Limite exato de URI otpauth também protege build_otpauth_uri_parts via TotpUri::to_uri.
    let oversized_totp =
        atrium_security::TotpUri::new(&utf8_issuer, &utf8_name, SYNTH_SECRET_B32).unwrap();
    let uri_err = oversized_totp.to_uri().unwrap_err();
    assert!(matches!(uri_err, SecurityError::InvalidCredential(_)));
    assert_eq!(MAX_OTPAUTH_URI_BYTES, 4096);
}

#[test]
fn regressao_i1_rejeita_whitespace_e_controle_em_data() {
    let entry = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("ana.sintetica"),
        Some("TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let b64 = encode_query_component(&base64_encode(&build_migration_payload(
        &[entry],
        Some(1),
        Some(1),
        Some(0),
        Some(1),
    )));
    let invalid_data_uris = [
        format!("otpauth-migration://offline?data=%0A{b64}%0D"),
        format!("otpauth-migration://offline?data=%0A{b64}%0D%0A"),
        format!("otpauth-migration://offline?data=%20{b64}%20"),
        format!("otpauth-migration://offline?data=%09{b64}"),
        format!("otpauth-migration://offline?data= {b64}"),
        format!("otpauth-migration://offline?data={b64}%20"),
    ];
    for bad_uri in invalid_data_uris {
        assert!(
            parse_otpauth_migration_uri(&bad_uri).is_err(),
            "parse deveria rejeitar {bad_uri}"
        );
        assert!(
            TotpCredential::from_qr_payload(&bad_uri).is_err(),
            "from_qr_payload deveria rejeitar {bad_uri}"
        );
    }
}

#[test]
fn regressao_s1_s3_s4_compatibilidade_varint_e_controle_em_utf8() {
    // S-1: name vazio e issuer com `:` não são compatíveis; label() não deixa `:` solto.
    let empty_name = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some(""),
        Some("Eproc/TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let empty_name_uri = migration_uri_percent_encoded(&build_migration_payload(
        &[empty_name],
        None,
        None,
        None,
        None,
    ));
    let entry = &parse_otpauth_migration_uri(&empty_name_uri).unwrap()[0];
    assert_eq!(entry.label(), "Eproc/TJRS");
    assert!(!entry.is_totp_compatible());
    assert!(entry.to_totp_credential().is_err());

    let colon_issuer = build_otp_params(
        Some(SYNTH_SECRET_20),
        Some("ana.sintetica"),
        Some("Eproc:TJRS"),
        Some(1),
        Some(1),
        Some(2),
        None,
    );
    let colon_issuer_uri = migration_uri_percent_encoded(&build_migration_payload(
        &[colon_issuer],
        None,
        None,
        None,
        None,
    ));
    let entry = &parse_otpauth_migration_uri(&colon_issuer_uri).unwrap()[0];
    assert!(!entry.is_totp_compatible());
    assert!(entry.to_totp_credential().is_err());

    // S-3: varint > 10 bytes vs overflow no 10º byte têm mensagens distintas e exatas.
    let mut over_10_bytes = vec![0x10u8];
    over_10_bytes.extend_from_slice(&[0x81; 10]);
    over_10_bytes.push(0x01);
    let err_over =
        parse_otpauth_migration_uri(&migration_uri_percent_encoded(&over_10_bytes)).unwrap_err();
    assert!(err_over.to_string().contains("10 bytes"), "msg={err_over}");

    let mut overflow_10th = vec![0x10u8];
    overflow_10th.extend_from_slice(&[0x80; 9]);
    overflow_10th.push(0x02);
    let err_overflow =
        parse_otpauth_migration_uri(&migration_uri_percent_encoded(&overflow_10th)).unwrap_err();
    assert!(
        !err_overflow.to_string().contains("10 bytes"),
        "msg={err_overflow}"
    );

    // S-4: controle nas bordas de name ou issuer é rejeitado antes de trim().
    for (bad_name, bad_issuer) in [
        ("\nana.sintetica", "TJRS"),
        ("ana.sintetica\r", "TJRS"),
        ("\tana.sintetica", "TJRS"),
        ("ana.sintetica", "\nTJRS"),
        ("ana.sintetica", "TJRS\r\n"),
    ] {
        let bad_entry = build_otp_params(
            Some(SYNTH_SECRET_20),
            Some(bad_name),
            Some(bad_issuer),
            Some(1),
            Some(1),
            Some(2),
            None,
        );
        let uri = migration_uri_percent_encoded(&build_migration_payload(
            &[bad_entry],
            None,
            None,
            None,
            None,
        ));
        assert!(
            parse_otpauth_migration_uri(&uri).is_err(),
            "deveria rejeitar name={bad_name:?} issuer={bad_issuer:?}"
        );
    }
}

proptest! {
    #[test]
    fn prop_payload_arbitrario_nunca_entra_em_panico_e_mantem_invariante(
        raw in proptest::collection::vec(any::<u8>(), 0..256),
        use_url_safe in any::<bool>(),
    ) {
        let encoded = if use_url_safe {
            base64url_encode(&raw)
        } else {
            encode_query_component(&base64_encode(&raw))
        };
        let uri = format!("otpauth-migration://offline?data={encoded}");
        if let Ok(entries) = parse_otpauth_migration_uri(&uri) {
            for entry in entries {
                let compat = entry.is_totp_compatible();
                let converted = entry.to_totp_credential();
                prop_assert_eq!(compat, converted.is_ok());
                if let Ok(cred) = converted {
                    prop_assert!(cred.validate().is_ok());
                    prop_assert!(cred.qr_svg().is_ok());
                }
            }
        }
    }

    #[test]
    fn prop_entradas_estruturadas_mantem_validate_qr_e_cofre(
        secret in proptest::collection::vec(any::<u8>(), MIN_MIGRATION_SECRET_BYTES..=MAX_MIGRATION_SECRET_BYTES),
        name in "[a-zA-Z0-9:@._ é😀\\-]{0,130}",
        issuer in proptest::option::of("[a-zA-Z0-9:/._ é😀\\-]{0,125}"),
        algorithm in 0u64..=4,
        digits in 0u64..=2,
        otp_type in 0u64..=2,
    ) {
        let entry_bytes = build_otp_params(
            Some(&secret),
            Some(&name),
            issuer.as_deref(),
            Some(algorithm),
            Some(digits),
            Some(otp_type),
            None,
        );
        let payload = build_migration_payload(&[entry_bytes], Some(1), Some(1), Some(0), Some(1));
        let uri = migration_uri_percent_encoded(&payload);
        if let Ok(entries) = parse_otpauth_migration_uri(&uri) {
            prop_assert_eq!(entries.len(), 1);
            let entry = &entries[0];
            let compat = entry.is_totp_compatible();
            let converted = entry.to_totp_credential();
            prop_assert_eq!(compat, converted.is_ok());
            if let Ok(cred) = converted {
                prop_assert!(cred.validate().is_ok());
                prop_assert!(cred.qr_svg().is_ok());
                let key = EncryptionKey::from_bytes([11u8; 32]);
                let now = "2026-01-01T00:00:00.000Z";
                let judicial = JudicialCredential::create(NewJudicialCredential {
                    id: "cred-prop-mig".to_owned(),
                    label: "Prop migração".to_owned(),
                    portal: "eproc".to_owned(),
                    totp: Some(cred.clone()),
                    created_at: now.to_owned(),
                    updated_at: now.to_owned(),
                    ..NewJudicialCredential::default()
                })
                .unwrap();
                let mut vault = JudicialCredentialVault::new("ws-prop").unwrap();
                vault.save(judicial, now).unwrap();
                let env = vault.seal(&key, now).unwrap();
                let opened = JudicialCredentialVault::open(&env, &key, "ws-prop").unwrap();
                prop_assert_eq!(
                    opened.get("cred-prop-mig").unwrap().totp.as_ref().unwrap().secret_base32(),
                    cred.secret_base32()
                );
            }
        }
    }
}
