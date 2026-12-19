//! Testes de propriedades e invariantes de `atrium-security::otpauth_migration`.
//!
//! Cobrem:
//! - round-trip protobuf sintético (`MigrationPayload` -> `otpauth-migration://offline?data=...`
//!   -> `parse_otpauth_migration_uri` -> `select_migration_entry_by_index` -> `to_totp_credential()`)
//!   com segredo igual e código TOTP idêntico ao gerado por `otpauth://`;
//! - invariante de sigilo absoluto em `Debug`/`Display`/`Serialize` e mensagens
//!   de erro de entradas corrompidas/truncadas/incompatíveis;
//! - fuzz estrutural via `proptest` de bytes protobuf arbitrários e casos
//!   adversariais (varints de 11+ bytes, wire types 3/4/6/7, campo 0, payloads
//!   acima de `MAX_MIGRATION_PAYLOAD_BYTES`, entradas acima de `MAX_MIGRATION_ENTRIES`,
//!   whitespace/controles em `data=`).
//!
//! Somente APIs públicas e dados 100% sintéticos.

use atrium_qa::wave4_fixtures::{
    encode_migration_payload, encode_migration_uri, encode_otp_parameters, pb_len_delim, pb_tag,
    pb_varint, pb_varint_field, MigrationEntrySpec,
};
use atrium_security::otpauth_migration::{
    parse_otpauth_migration_payload, parse_otpauth_migration_uri, select_migration_entry_by_index,
    select_migration_entry_by_issuer, MAX_MIGRATION_ENTRIES, MAX_MIGRATION_PAYLOAD_BYTES,
    MAX_MIGRATION_SECRET_BYTES, MIN_MIGRATION_SECRET_BYTES,
};
use atrium_security::{
    base32_encode, build_otpauth_uri, generate_totp, parse_otpauth_uri, totp_counter_at,
    TotpCredential,
};
use proptest::prelude::*;

fn arb_secret_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 10..=40)
}

fn arb_label_token(min_len: usize, max_len: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(
        prop_oneof![
            Just('a'),
            Just('b'),
            Just('c'),
            Just('d'),
            Just('e'),
            Just('f'),
            Just('g'),
            Just('k'),
            Just('m'),
            Just('p'),
            Just('r'),
            Just('s'),
            Just('t'),
            Just('x'),
            Just('z'),
            Just('0'),
            Just('1'),
            Just('7'),
            Just('9'),
            Just('.'),
            Just('-'),
            Just('_'),
        ],
        min_len..=max_len,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn assert_no_secret_leak(
    haystack: &str,
    context: &str,
    secret_b32: &str,
    raw_name: &str,
) -> Result<(), TestCaseError> {
    prop_assert!(
        !haystack.contains(secret_b32),
        "{context} vazou o segredo bruto em Base32"
    );
    prop_assert!(
        !haystack.contains(&secret_b32.to_ascii_lowercase()),
        "{context} vazou o segredo bruto em Base32 minúsculo"
    );
    prop_assert!(
        !haystack.contains("data="),
        "{context} vazou a substring data="
    );
    if raw_name.chars().count() >= 10 {
        prop_assert!(
            !haystack.contains(raw_name),
            "{context} vazou o nome bruto completo"
        );
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn migration_roundtrip_segredo_e_totp_identico_ao_otpauth(
        secrets in proptest::collection::vec(arb_secret_bytes(), 1..=4),
        issuer_base in arb_label_token(3, 12),
        account_base in arb_label_token(10, 18),
        selected_raw in any::<usize>(),
        url_safe in any::<bool>(),
        percent_encode in any::<bool>(),
        use_explicit_defaults in any::<bool>(),
        use_prefix_name in any::<bool>(),
        now_ms in 1_700_000_000_000u64..1_900_000_000_000u64,
    ) {
        let entries: Vec<MigrationEntrySpec> = secrets
            .iter()
            .enumerate()
            .map(|(idx, secret)| {
                let issuer = format!("ISS{idx}{issuer_base}");
                let account = format!("{account_base}.{idx}@exemplo.invalid");
                let (name, issuer_opt) = if use_prefix_name && idx % 2 == 1 {
                    (format!("{issuer}:{account}"), None)
                } else {
                    (account, Some(issuer))
                };
                MigrationEntrySpec {
                    secret: secret.clone(),
                    name,
                    issuer: issuer_opt,
                    algorithm: if use_explicit_defaults { 1 } else { 0 },
                    digits: if use_explicit_defaults { 1 } else { 0 },
                    otp_type: 2,
                    counter: None,
                }
            })
            .collect();

        let payload_bytes = encode_migration_payload(&entries, 1, 1, 0, 99);
        let uri = encode_migration_uri(&payload_bytes, url_safe, percent_encode);

        let parsed_payload = parse_otpauth_migration_payload(&uri)
            .map_err(|e| TestCaseError::fail(format!("parse payload falhou: {e}")))?;
        let parsed_entries = parse_otpauth_migration_uri(&uri)
            .map_err(|e| TestCaseError::fail(format!("parse entries falhou: {e}")))?;
        prop_assert_eq!(parsed_payload.entries().len(), secrets.len());
        prop_assert_eq!(parsed_entries.len(), secrets.len());
        prop_assert_eq!(parsed_payload.version(), 1);
        prop_assert_eq!(parsed_payload.batch_size(), 1);
        prop_assert_eq!(parsed_payload.batch_index(), 0);
        prop_assert_eq!(parsed_payload.batch_id(), 99);

        let idx = selected_raw % secrets.len();
        let entry = select_migration_entry_by_index(&parsed_entries, idx)
            .map_err(|e| TestCaseError::fail(format!("select_by_index falhou: {e}")))?;
        let expected_b32 = base32_encode(&secrets[idx]);
        prop_assert_eq!(entry.secret_base32(), expected_b32.as_str());
        prop_assert!(entry.is_totp_compatible());

        let expected_issuer = format!("ISS{idx}{issuer_base}");
        let by_issuer = select_migration_entry_by_issuer(&parsed_entries, &expected_issuer.to_ascii_lowercase())
            .map_err(|e| TestCaseError::fail(format!("select_by_issuer falhou: {e}")))?;
        prop_assert_eq!(by_issuer.index(), idx);

        let cred_from_migration = entry
            .to_totp_credential()
            .map_err(|e| TestCaseError::fail(format!("to_totp_credential falhou: {e}")))?;
        let account = format!("{account_base}.{idx}@exemplo.invalid");
        let otpauth_uri = build_otpauth_uri(&expected_issuer, &account, &expected_b32)
            .map_err(|e| TestCaseError::fail(format!("build_otpauth_uri falhou: {e}")))?;
        let cred_from_otpauth = TotpCredential::from_otpauth_uri(&otpauth_uri)
            .map_err(|e| TestCaseError::fail(format!("from_otpauth_uri falhou: {e}")))?;
        let parsed_otpauth = parse_otpauth_uri(&otpauth_uri)
            .map_err(|e| TestCaseError::fail(format!("parse_otpauth_uri falhou: {e}")))?;

        prop_assert_eq!(cred_from_migration.secret_base32(), cred_from_otpauth.secret_base32());
        prop_assert_eq!(cred_from_migration.secret_base32(), parsed_otpauth.secret_base32());

        let counter = totp_counter_at(now_ms);
        let code_mig = generate_totp(cred_from_migration.secret_base32(), counter)
            .map_err(|e| TestCaseError::fail(format!("totp mig falhou: {e}")))?;
        let code_otp = generate_totp(cred_from_otpauth.secret_base32(), counter)
            .map_err(|e| TestCaseError::fail(format!("totp otpauth falhou: {e}")))?;
        prop_assert_eq!(code_mig.len(), 6);
        prop_assert_eq!(code_mig, code_otp);
    }

    #[test]
    fn migration_sigilo_absoluto_debug_display_serialize_e_erros(
        secret in arb_secret_bytes(),
        local in arb_label_token(8, 16),
        issuer in arb_label_token(3, 10),
        bad_mode in 0u8..7,
    ) {
        let secret_b32 = base32_encode(&secret);
        let raw_name = format!("{local}@exemplo.invalid");
        let valid_spec = MigrationEntrySpec {
            secret: secret.clone(),
            name: raw_name.clone(),
            issuer: Some(issuer.clone()),
            algorithm: 1,
            digits: 1,
            otp_type: 2,
            counter: None,
        };
        let valid_bytes = encode_migration_payload(&[valid_spec], 1, 1, 0, 5);
        let valid_uri = encode_migration_uri(&valid_bytes, false, true);
        let payload = parse_otpauth_migration_payload(&valid_uri)
            .map_err(|e| TestCaseError::fail(format!("payload válido falhou: {e}")))?;
        let entry = payload
            .select_by_index(0)
            .map_err(|e| TestCaseError::fail(format!("select 0 falhou: {e}")))?;

        let payload_dbg = format!("{payload:?}");
        let payload_json = serde_json::to_string(&payload)
            .map_err(|e| TestCaseError::fail(format!("serialize payload: {e}")))?;
        let entry_dbg = format!("{entry:?}");
        let entry_disp = format!("{entry}");
        let entry_json = serde_json::to_string(entry)
            .map_err(|e| TestCaseError::fail(format!("serialize entry: {e}")))?;

        assert_no_secret_leak(&payload_dbg, "Debug(MigrationPayload)", &secret_b32, &raw_name)?;
        assert_no_secret_leak(&payload_json, "Serialize(MigrationPayload)", &secret_b32, &raw_name)?;
        assert_no_secret_leak(&entry_dbg, "Debug(MigrationOtpEntry)", &secret_b32, &raw_name)?;
        assert_no_secret_leak(&entry_disp, "Display(MigrationOtpEntry)", &secret_b32, &raw_name)?;
        assert_no_secret_leak(&entry_json, "Serialize(MigrationOtpEntry)", &secret_b32, &raw_name)?;

        // Mensagens de erro em caminhos rejeitados/incompatíveis também nunca vazam segredo/data=/nome.
        let err_msg = match bad_mode {
            0 => {
                // HOTP
                let raw = encode_migration_payload(
                    &[MigrationEntrySpec {
                        secret: secret.clone(),
                        name: raw_name.clone(),
                        issuer: Some(issuer.clone()),
                        algorithm: 1,
                        digits: 1,
                        otp_type: 1,
                        counter: Some(1),
                    }],
                    1,
                    1,
                    0,
                    1,
                );
                let uri = encode_migration_uri(&raw, false, true);
                parse_otpauth_migration_uri(&uri).expect_err("HOTP deve falhar").to_string()
            }
            1 => {
                // MD5
                let raw = encode_migration_payload(
                    &[MigrationEntrySpec {
                        secret: secret.clone(),
                        name: raw_name.clone(),
                        issuer: Some(issuer.clone()),
                        algorithm: 4,
                        digits: 1,
                        otp_type: 2,
                        counter: None,
                    }],
                    1,
                    1,
                    0,
                    1,
                );
                let uri = encode_migration_uri(&raw, false, true);
                parse_otpauth_migration_uri(&uri).expect_err("MD5 deve falhar").to_string()
            }
            2 => {
                // SHA256 (parse OK, conversão TOTP deve falhar)
                let raw = encode_migration_payload(
                    &[MigrationEntrySpec {
                        secret: secret.clone(),
                        name: raw_name.clone(),
                        issuer: Some(issuer.clone()),
                        algorithm: 2,
                        digits: 1,
                        otp_type: 2,
                        counter: None,
                    }],
                    1,
                    1,
                    0,
                    1,
                );
                let uri = encode_migration_uri(&raw, false, true);
                let entries = parse_otpauth_migration_uri(&uri)
                    .map_err(|e| TestCaseError::fail(format!("SHA256 parse deve passar: {e}")))?;
                entries[0]
                    .to_totp_credential()
                    .expect_err("SHA256 não deve virar TotpCredential")
                    .to_string()
            }
            3 => {
                // 8 dígitos (parse OK, conversão TOTP deve falhar)
                let raw = encode_migration_payload(
                    &[MigrationEntrySpec {
                        secret: secret.clone(),
                        name: raw_name.clone(),
                        issuer: Some(issuer.clone()),
                        algorithm: 1,
                        digits: 2,
                        otp_type: 2,
                        counter: None,
                    }],
                    1,
                    1,
                    0,
                    1,
                );
                let uri = encode_migration_uri(&raw, false, true);
                let entries = parse_otpauth_migration_uri(&uri)
                    .map_err(|e| TestCaseError::fail(format!("8 dígitos parse deve passar: {e}")))?;
                entries[0]
                    .to_totp_credential()
                    .expect_err("8 dígitos não deve virar TotpCredential")
                    .to_string()
            }
            4 => {
                // Índice fora do limite
                payload
                    .select_by_index(1)
                    .expect_err("índice OOB deve falhar")
                    .to_string()
            }
            5 => {
                // Payload truncado contendo bytes reais do segredo
                let mut truncated = valid_bytes.clone();
                truncated.truncate(valid_bytes.len() / 2);
                let uri = encode_migration_uri(&truncated, false, true);
                parse_otpauth_migration_uri(&uri)
                    .expect_err("payload truncado deve falhar")
                    .to_string()
            }
            _ => {
                // Whitespace/controle em `data=`
                let uri = format!("{valid_uri}%20");
                parse_otpauth_migration_uri(&uri)
                    .expect_err("whitespace em data= deve falhar")
                    .to_string()
            }
        };
        assert_no_secret_leak(&err_msg, "Erro(otpauth_migration)", &secret_b32, &raw_name)?;
    }

    #[test]
    fn migration_fuzz_estrutural_protobuf_zero_panic_e_fail_closed(
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=256),
        url_safe in any::<bool>(),
        percent_encode in any::<bool>(),
        invalid_wire in prop_oneof![Just(3u8), Just(4u8), Just(6u8), Just(7u8)],
        extra_varint_bytes in 11usize..=16,
        ws_token in prop_oneof![Just(" "), Just("\t"), Just("\n"), Just("%20"), Just("%00"), Just("%0A")],
    ) {
        // 1. Bytes arbitrários: zero pânicos, e erro (se houver) não vaza data=.
        let uri_raw = encode_migration_uri(&raw_bytes, url_safe, percent_encode);
        if let Err(err) = parse_otpauth_migration_payload(&uri_raw) {
            prop_assert!(!err.to_string().contains("data="));
        }

        // 2. Varint com 11+ bytes: sempre Err.
        let mut long_varint = vec![0x10];
        long_varint.extend(std::iter::repeat_n(0x81u8, extra_varint_bytes - 1));
        long_varint.push(0x01);
        let uri_varint = encode_migration_uri(&long_varint, false, true);
        let err_v = parse_otpauth_migration_payload(&uri_varint).expect_err("varint 11+ deve falhar");
        prop_assert!(!err_v.to_string().contains("data="));

        // 3. Wire type inválido/deprecated (3, 4, 6, 7): sempre Err.
        let mut bad_wire_buf = Vec::new();
        pb_tag(&mut bad_wire_buf, 1, invalid_wire);
        bad_wire_buf.extend_from_slice(&raw_bytes[..raw_bytes.len().min(8)]);
        let uri_wire = encode_migration_uri(&bad_wire_buf, false, true);
        let err_w = parse_otpauth_migration_payload(&uri_wire).expect_err("wire type inválido deve falhar");
        prop_assert!(!err_w.to_string().contains("data="));

        // 4. Whitespace/controle em `data=`: sempre Err.
        let uri_ws = format!("otpauth-migration://offline?data=AAAA{ws_token}BBBB");
        let err_ws = parse_otpauth_migration_payload(&uri_ws).expect_err("whitespace/controle em data= deve falhar");
        prop_assert!(!err_ws.to_string().contains("data="));
    }
}

#[test]
fn migration_limites_exatos_campo_zero_e_ambiguidade() {
    // Campo 0 rejeitado.
    let mut field_zero = Vec::new();
    pb_tag(&mut field_zero, 0, 0);
    pb_varint(&mut field_zero, 1);
    assert!(parse_otpauth_migration_uri(&encode_migration_uri(&field_zero, false, true)).is_err());

    // Payload acima de MAX_MIGRATION_PAYLOAD_BYTES rejeitado.
    let oversized_payload = vec![0x10u8; MAX_MIGRATION_PAYLOAD_BYTES + 1];
    assert!(
        parse_otpauth_migration_uri(&encode_migration_uri(&oversized_payload, false, false))
            .is_err()
    );

    // Exatamente MAX_MIGRATION_ENTRIES aceito; +1 rejeitado.
    let make_entries = |count: usize| -> Vec<MigrationEntrySpec> {
        (0..count)
            .map(|i| MigrationEntrySpec {
                secret: vec![0x22 + (i as u8); 10],
                name: format!("conta.{i}@exemplo.invalid"),
                issuer: Some("Portal".to_string()),
                algorithm: 1,
                digits: 1,
                otp_type: 2,
                counter: None,
            })
            .collect()
    };
    let max_ok = encode_migration_payload(&make_entries(MAX_MIGRATION_ENTRIES), 1, 1, 0, 1);
    let entries_ok = parse_otpauth_migration_uri(&encode_migration_uri(&max_ok, true, false))
        .expect("MAX_MIGRATION_ENTRIES deve ser aceito");
    assert_eq!(entries_ok.len(), MAX_MIGRATION_ENTRIES);
    // Dois ou mais itens com mesmo emissor => seleção por emissor falha por ambiguidade.
    assert!(select_migration_entry_by_issuer(&entries_ok, "Portal").is_err());

    let over_max = encode_migration_payload(&make_entries(MAX_MIGRATION_ENTRIES + 1), 1, 1, 0, 1);
    assert!(
        parse_otpauth_migration_uri(&encode_migration_uri(&over_max, true, false)).is_err(),
        "MAX_MIGRATION_ENTRIES + 1 deve falhar"
    );

    // Segredo abaixo de MIN_MIGRATION_SECRET_BYTES e acima de MAX_MIGRATION_SECRET_BYTES rejeitados.
    for len in [
        MIN_MIGRATION_SECRET_BYTES - 1,
        MAX_MIGRATION_SECRET_BYTES + 1,
    ] {
        let entry = MigrationEntrySpec {
            secret: vec![0x42u8; len],
            name: "usuario.teste@exemplo.invalid".to_string(),
            issuer: Some("Portal".to_string()),
            algorithm: 1,
            digits: 1,
            otp_type: 2,
            counter: None,
        };
        let raw = encode_migration_payload(&[entry], 1, 1, 0, 1);
        assert!(parse_otpauth_migration_uri(&encode_migration_uri(&raw, false, true)).is_err());
    }

    // `batch_index >= batch_size` rejeitado.
    let mut bad_batch = Vec::new();
    let single = encode_otp_parameters(&make_entries(1)[0]);
    pb_len_delim(&mut bad_batch, 1, &single);
    pb_varint_field(&mut bad_batch, 3, 2);
    pb_varint_field(&mut bad_batch, 4, 2);
    assert!(parse_otpauth_migration_uri(&encode_migration_uri(&bad_batch, false, true)).is_err());

    // `OTP_TYPE_UNSPECIFIED` (0) rejeitado.
    let unspec = MigrationEntrySpec {
        secret: vec![0x33u8; 10],
        name: "usuario.unspec@exemplo.invalid".to_string(),
        issuer: Some("Portal".to_string()),
        algorithm: 1,
        digits: 1,
        otp_type: 0,
        counter: None,
    };
    let raw_unspec = encode_migration_payload(&[unspec], 1, 1, 0, 1);
    assert!(parse_otpauth_migration_uri(&encode_migration_uri(&raw_unspec, false, true)).is_err());
}
