//! Testes de propriedades e invariantes de `atrium-security`.
//!
//! Cobrem AES-256-GCM (roundtrip, adulteração, chave errada, nonce único),
//! envelopes de estado, tokens base64url, revisão/ETag, TOTP (janela e
//! anti-replay), códigos de recuperação, throttle, scrypt e caminho do lock de
//! instância. Somente APIs públicas do crate.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use atrium_security::{
    base32_encode, base64_decode, base64_encode, base64url_decode, base64url_encode,
    check_expected_revision, check_expected_revision_str, consume_recovery_code, decrypt_bytes,
    decrypt_json, derive_key_scrypt, encrypt_bytes, encrypt_with_nonce, etag_matches,
    generate_recovery_codes, generate_salt_base64, generate_totp, generate_totp_secret,
    hash_password, hash_recovery_code, hotp, instance_lock_hash, instance_lock_path,
    instance_takeover_path, is_recovery_code_format, login_bucket_spec, match_totp_step,
    normalize_recovery_code, principal_tag, random_token_base64url, state_etag,
    validate_password_strength, validate_recovery_code_format, verify_password, verify_totp,
    AesGcmPayload, EncryptionKey, LoginAttempts, Revision, ScryptParams, SecurityError,
    StateEnvelope, TotpReplayGuard,
};
use proptest::prelude::*;

fn key_bytes() -> impl Strategy<Value = [u8; 32]> {
    proptest::array::uniform32(any::<u8>())
}

fn totp_secret() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<u8>(), 20..=20).prop_map(|bytes| base32_encode(&bytes))
}

fn revision_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<u8>(), 18..=18).prop_map(|bytes| base64url_encode(&bytes))
}

proptest! {
    #[test]
    fn aes_gcm_roundtrip_tamper_e_chave_errada(
        key_a in key_bytes(),
        key_b in key_bytes(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..512),
        position in any::<usize>(),
    ) {
        prop_assume!(key_a != key_b);
        let key = EncryptionKey::from_bytes(key_a);
        let payload = encrypt_bytes(&key, &plaintext)
            .map_err(|error| TestCaseError::fail(format!("encriptação falhou: {error}")))?;
        let opened = decrypt_bytes(&key, &payload)
            .map_err(|error| TestCaseError::fail(format!("decifração falhou: {error}")))?;
        prop_assert_eq!(opened, plaintext.clone());
        prop_assert_eq!(base64_decode(&payload.iv).ok().map(|iv| iv.len()), Some(12));
        prop_assert_eq!(base64_decode(&payload.tag).ok().map(|tag| tag.len()), Some(16));

        // Chave errada nunca abre.
        let other_key = EncryptionKey::from_bytes(key_b);
        prop_assert!(matches!(
            decrypt_bytes(&other_key, &payload),
            Err(SecurityError::DecryptionFailed)
        ));

        // Adulteração de ciphertext e de tag sempre falha.
        let mut ciphertext = base64_decode(&payload.ciphertext)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        if !ciphertext.is_empty() {
            let index = position % ciphertext.len();
            ciphertext[index] ^= 0x01;
            let mut tampered = payload.clone();
            tampered.ciphertext = base64_encode(&ciphertext);
            prop_assert!(matches!(
                decrypt_bytes(&key, &tampered),
                Err(SecurityError::DecryptionFailed)
            ));
        }
        let mut tag = base64_decode(&payload.tag)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        tag[0] ^= 0x80;
        let mut tampered_tag = payload.clone();
        tampered_tag.tag = base64_encode(&tag);
        prop_assert!(matches!(
            decrypt_bytes(&key, &tampered_tag),
            Err(SecurityError::DecryptionFailed)
        ));

        // Nonce nunca repete no lote e nonce explícito é determinístico.
        let mut nonces = HashSet::new();
        for _ in 0..32 {
            let fresh = encrypt_bytes(&key, &plaintext)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            prop_assert!(nonces.insert(fresh.iv), "nonce repetido");
        }
        let nonce = [7u8; 12];
        let first = encrypt_with_nonce(&key, &nonce, &plaintext)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let second = encrypt_with_nonce(&key, &nonce, &plaintext)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(first, second);
    }

    #[test]
    fn decrypt_json_recusa_texto_que_nao_e_json(
        key in key_bytes().prop_map(EncryptionKey::from_bytes),
        plaintext in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let payload = encrypt_bytes(&key, &plaintext)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let outcome = decrypt_json::<serde_json::Value>(&key, &payload);
        if serde_json::from_slice::<serde_json::Value>(&plaintext).is_ok() {
            prop_assert!(outcome.is_ok());
        } else if std::str::from_utf8(&plaintext).is_ok() {
            // Texto UTF-8 que não é JSON: erro tipado de conteúdo.
            prop_assert!(matches!(outcome, Err(SecurityError::InvalidInput(_))));
        } else {
            // Bytes não UTF-8: a fronteira é a mesma falha de decifração.
            prop_assert!(matches!(outcome, Err(SecurityError::DecryptionFailed)));
        }
    }

    #[test]
    fn envelope_de_estado_preserva_revisao_e_recusa_adulteracao(
        key in key_bytes().prop_map(EncryptionKey::from_bytes),
        revision_text in revision_text(),
        updated_at in "[0-9T:.Z-]{1,32}",
        schema in 0u32..=100,
        plaintext in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let revision = Revision::parse(&revision_text)
            .map_err(|error| TestCaseError::fail(format!("revisão gerada inválida: {error}")))?;
        let envelope = StateEnvelope::encrypt(
            &key,
            &plaintext,
            schema,
            "3.5.1",
            revision.clone(),
            &updated_at,
        )
        .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(
            envelope.decrypt(&key).map_err(|error| TestCaseError::fail(format!("{error}")))?,
            plaintext
        );
        prop_assert_eq!(
            envelope.revision_value().map_err(|error| TestCaseError::fail(format!("{error}")))?,
            revision
        );
        prop_assert_eq!(envelope.revision_or_updated_at(), revision_text.as_str());
        let as_json = serde_json::to_string(&envelope)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let parsed: StateEnvelope = serde_json::from_str(&as_json)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(parsed, envelope.clone());

        let mut wrong_version = envelope.clone();
        wrong_version.version = 2;
        prop_assert!(matches!(
            wrong_version.decrypt(&key),
            Err(SecurityError::UnsupportedEnvelopeVersion)
        ));
        let mut wrong_algorithm = envelope.clone();
        wrong_algorithm.algorithm = "outro".to_string();
        prop_assert!(matches!(
            wrong_algorithm.decrypt(&key),
            Err(SecurityError::UnsupportedAlgorithm)
        ));

        let mut tampered = envelope.clone();
        let mut ciphertext = base64_decode(&tampered.encrypted.ciphertext)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        if ciphertext.is_empty() {
            ciphertext.push(1);
        } else {
            ciphertext[0] ^= 1;
        }
        tampered.encrypted.ciphertext = base64_encode(&ciphertext);
        prop_assert!(tampered.decrypt(&key).is_err());

        // Envelope antigo sem revisão cai em updatedAt, como no Senda.
        let mut value = serde_json::to_value(&envelope)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        if let Some(object) = value.as_object_mut() {
            let _ = object.remove("revision");
        }
        let legacy: StateEnvelope = serde_json::from_value(value)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(legacy.revision.is_empty());
        prop_assert_eq!(legacy.revision_or_updated_at(), updated_at.as_str());
        prop_assert!(matches!(legacy.revision_value(), Err(SecurityError::InvalidRevision)));
    }

    #[test]
    fn payload_aes_serde_roundtrip(iv in any::<String>(), tag in any::<String>(), ciphertext in any::<String>()) {
        let payload = AesGcmPayload { iv, tag, ciphertext };
        let encoded = serde_json::to_string(&payload)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(
            serde_json::from_str::<AesGcmPayload>(&encoded)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?,
            payload
        );
    }

    #[test]
    fn tokens_base64url_tamanho_alfabeto_e_unicidade(bytes in 1usize..=64) {
        let token = random_token_base64url(bytes)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(token.len(), (bytes * 8).div_ceil(6));
        prop_assert!(token
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '-' || character == '_'));
        prop_assert_eq!(
            base64url_decode(&token)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?
                .len(),
            bytes
        );
        let mut seen = HashSet::new();
        for _ in 0..16 {
            let fresh = random_token_base64url(bytes)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?;
            if bytes >= 8 {
                // Colisão por aniversário é desprezível só com entropia suficiente.
                prop_assert!(seen.insert(fresh), "token repetido");
            }
        }
        prop_assert!(random_token_base64url(0).is_err());
    }

    #[test]
    fn base64url_roundtrip_e_padding_opcional(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let encoded = base64url_encode(&bytes);
        prop_assert_eq!(
            base64url_decode(&encoded).map_err(|error| TestCaseError::fail(format!("{error}")))?,
            bytes.clone()
        );
        // Padding é tolerado na leitura (sem alterar o conteúdo).
        let padded = format!("{encoded}==");
        prop_assert_eq!(
            base64url_decode(&padded).map_err(|error| TestCaseError::fail(format!("{error}")))?,
            bytes
        );
    }

    #[test]
    fn base64url_decodifica_sem_panico(text in any::<String>()) {
        if let Ok(bytes) = base64url_decode(&text) {
            prop_assert_eq!(base64url_decode(&base64url_encode(&bytes)).ok(), Some(bytes));
        }
    }

    #[test]
    fn revisao_e_etag_invariantes(
        revision_bytes in proptest::collection::vec(any::<u8>(), 18..=18),
        principal in "[a-z]{1,12}",
        other in "[a-z]{1,12}",
    ) {
        let text = base64url_encode(&revision_bytes);
        let revision = Revision::parse(&text)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(revision.as_str(), text.as_str());
        prop_assert_eq!(revision.as_bytes().len(), 18);
        prop_assert_eq!(
            Revision::from_str(&text).map_err(|error| TestCaseError::fail(format!("{error}")))?,
            revision.clone()
        );
        prop_assert!(Revision::parse(&text[..23]).is_err());
        let padded = format!("{text}=");
        prop_assert!(Revision::parse(&padded).is_err());
        let as_json = serde_json::to_string(&revision)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(
            serde_json::from_str::<Revision>(&as_json)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?,
            revision.clone()
        );

        let permissions = vec!["b".to_string(), "a".to_string()];
        let tag = principal_tag("ws", &principal, "enforced", "associate", false, &[], &permissions);
        let reversed: Vec<String> = permissions.iter().rev().cloned().collect();
        let tag_reordered = principal_tag("ws", &principal, "enforced", "associate", false, &[], &reversed);
        prop_assert_eq!(&tag, &tag_reordered);

        let etag = state_etag(&text, &tag);
        prop_assert_eq!(&etag, &state_etag(&text, &tag));
        prop_assert!(etag.starts_with('"') && etag.ends_with('"'));
        prop_assert_eq!(etag.len(), 34);
        prop_assert!(etag
            .trim_matches('"')
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase()));
        prop_assert!(etag_matches(Some(&etag), &etag));
        let weak = format!("W/{etag}");
        prop_assert!(etag_matches(Some(&weak), &etag));
        prop_assert!(!etag_matches(Some("\"outro\""), &etag));
        prop_assert!(!etag_matches(None, &etag));
        if principal != other {
            let other_tag = principal_tag("ws", &other, "enforced", "associate", false, &[], &[]);
            prop_assert_ne!(&etag, &state_etag(&text, &other_tag));
        }
        let mut other_revision = revision_bytes.clone();
        other_revision[0] ^= 0xFF;
        prop_assert_ne!(etag, state_etag(&base64url_encode(&other_revision), &tag));

        prop_assert!(check_expected_revision(None, None).is_ok());
        prop_assert!(check_expected_revision(None, Some(&revision)).is_ok());
        prop_assert!(check_expected_revision(Some(&revision), Some(&revision)).is_ok());
        prop_assert!(matches!(
            check_expected_revision(Some(&revision), None),
            Err(SecurityError::RevisionConflict)
        ));
        prop_assert!(check_expected_revision_str(Some(&revision), Some(revision.as_str())).is_ok());
        prop_assert!(matches!(
            check_expected_revision_str(Some(&revision), Some("")),
            Err(SecurityError::RevisionConflict)
        ));
    }

    #[test]
    fn totp_janela_e_anti_replay(counter in 2u64..1_000_000, secret in totp_secret()) {
        let now_ms = counter * 30_000 + 15_000;
        let code = generate_totp(&secret, counter)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(code.len(), 6);
        prop_assert!(code.bytes().all(|byte| byte.is_ascii_digit()));
        prop_assert!(verify_totp(&secret, &code, now_ms));
        prop_assert_eq!(match_totp_step(&secret, &code, now_ms), Some(counter));
        // Janela ±1 passo.
        prop_assert!(verify_totp(&secret, &code, now_ms + 30_000));
        prop_assert!(verify_totp(&secret, &code, now_ms - 30_000));
        let code_plus_1 = generate_totp(&secret, counter + 1)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let code_plus_2 = generate_totp(&secret, counter + 2)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let code_plus_3 = generate_totp(&secret, counter + 3)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        if code != code_plus_1 && code != code_plus_2 && code != code_plus_3 {
            prop_assert!(!verify_totp(&secret, &code, now_ms + 60_000));
        }
        prop_assert!(!verify_totp(&secret, "abcdef", now_ms));

        let mut guard = TotpReplayGuard::default();
        prop_assert_eq!(
            guard
                .verify_and_consume(&secret, &code, now_ms)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?,
            counter
        );
        prop_assert!(guard.verify_and_consume(&secret, &code, now_ms).is_err());
        prop_assert!(!guard.check(&secret, &code, now_ms));
        let previous = generate_totp(&secret, counter - 1)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert!(guard.verify_and_consume(&secret, &previous, now_ms).is_err());
        let next = generate_totp(&secret, counter + 1)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(
            guard
                .verify_and_consume(&secret, &next, now_ms + 30_000)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?,
            counter + 1
        );
        let value = serde_json::to_value(&guard)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(value["totpLastUsedStep"].as_u64(), Some(counter + 1));
    }

    #[test]
    fn recuperacao_hash_deterministico_e_consumo_unico(
        code in "[0-9]{5}-[0-9]{5}",
        salt_bytes in proptest::array::uniform16(any::<u8>()),
    ) {
        let salt = base64_encode(&salt_bytes);
        let hash = hash_recovery_code(&code, &salt)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(
            &hash,
            &hash_recovery_code(&code, &salt)
                .map_err(|error| TestCaseError::fail(format!("{error}")))?
        );
        prop_assert!(hash_recovery_code(&code, "").is_err());
        prop_assert!(hash_recovery_code(&code, "curto").is_err());
        let mut hashes = vec![hash];
        prop_assert!(consume_recovery_code(&code, &salt, &mut hashes));
        prop_assert!(hashes.is_empty());
        prop_assert!(!consume_recovery_code(&code, &salt, &mut hashes));
        // Espaços (inclusive internos) são removidos antes da checagem.
        let mut hashes = vec![hash_recovery_code(&code, &salt)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?];
        let spaced = format!("  {}  ", code.replace('-', " - "));
        prop_assert!(consume_recovery_code(&spaced, &salt, &mut hashes));
        prop_assert!(hashes.is_empty());
    }

    #[test]
    fn formato_de_codigo_de_recuperacao(text in any::<String>()) {
        let trimmed = text.trim();
        let expected = trimmed.len() == 11
            && trimmed.as_bytes().get(5) == Some(&b'-')
            && trimmed
                .bytes()
                .enumerate()
                .all(|(index, byte)| index == 5 || byte.is_ascii_digit());
        prop_assert_eq!(is_recovery_code_format(&text), expected);
        prop_assert_eq!(validate_recovery_code_format(&text).is_ok(), expected);
        prop_assert!(!normalize_recovery_code(&text).contains(char::is_whitespace));
    }

    #[test]
    fn throttle_nunca_bloqueia_antes_do_limite(prefix in "[a-zA-Z:]{1,16}") {
        let key = format!("{prefix}:198.51.100.10:ana");
        let spec = login_bucket_spec(&key);
        let now = 1_700_000_000_000u64;
        let mut attempts = LoginAttempts::new();
        for _ in 0..spec.max_failures - 1 {
            attempts.register_login_attempt(&key, now);
            prop_assert!(!attempts.is_blocked(&key, now));
            prop_assert!(attempts.assert_allowed(&key, now).is_ok());
        }
        attempts.register_login_attempt(&key, now);
        prop_assert!(attempts.is_blocked(&key, now));
        prop_assert_eq!(
            attempts.retry_after_secs(&key, now),
            Some(spec.base_block_ms.div_ceil(1000))
        );
        match attempts.assert_allowed(&key, now) {
            Err(SecurityError::Throttled { retry_after_secs }) => {
                prop_assert!(retry_after_secs > 0 && retry_after_secs <= 3600);
            }
            other => prop_assert!(false, "esperava Throttled, veio {:?}", other),
        }
        let record = attempts
            .get(&key)
            .copied()
            .ok_or_else(|| TestCaseError::fail("registro de throttle ausente"))?;
        prop_assert_eq!(record.blocked_until, now + spec.base_block_ms);
        // O bloqueio vale até o instante final e some exatamente nele.
        prop_assert!(attempts.assert_allowed(&key, record.blocked_until - 1).is_err());
        prop_assert!(attempts.assert_allowed(&key, record.blocked_until).is_ok());
    }

    #[test]
    fn throttle_persistencia_preserva_campos(
        entries in proptest::collection::vec(
            ("[a-zA-Z]{1,8}", 1u64..10, 1u64..u64::MAX / 2, 0u64..u64::MAX / 2, 0u64..8u64),
            0..8,
        ),
    ) {
        let mut map = serde_json::Map::new();
        for (name, count, reset_at, blocked_until, strikes) in entries {
            map.insert(
                format!("attempt:{name}"),
                serde_json::json!({
                    "count": count,
                    "resetAt": reset_at,
                    "blockedUntil": blocked_until,
                    "strikes": strikes,
                }),
            );
        }
        let raw = serde_json::Value::Object(map);
        let (attempts, _changed) = LoginAttempts::hydrate_map(&raw, 0);
        let mut state = serde_json::json!({
            "users": [{ "username": "ana" }],
            "mfaEnabled": true,
            "loginAttempts": { "antigo": { "count": 1, "resetAt": 1, "blockedUntil": 1, "strikes": 0 } },
        });
        attempts
            .write_to_security_state(&mut state)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(state["users"][0]["username"].as_str(), Some("ana"));
        prop_assert_eq!(state["mfaEnabled"].as_bool(), Some(true));
        let (restored, changed) = LoginAttempts::hydrate_from_security_state(&state, 0);
        prop_assert_eq!(&restored, &attempts);
        prop_assert!(!changed);
        // O mapa direto não é aceito pela hidratação do arquivo completo.
        let (empty, changed_direct) = LoginAttempts::hydrate_from_security_state(&raw, 0);
        prop_assert!(empty.is_empty());
        prop_assert!(!changed_direct);
        prop_assert!(attempts
            .write_to_security_state(&mut serde_json::json!([]))
            .is_err());
    }

    #[test]
    fn throttle_poda_entradas_vencidas(reset_at in 0u64..1000, blocked_until in 0u64..1000) {
        let now = 2000u64;
        let raw = serde_json::json!({
            "attempt:x": { "count": 3, "resetAt": reset_at, "blockedUntil": blocked_until, "strikes": 0 }
        });
        let (attempts, changed) = LoginAttempts::hydrate_map(&raw, now);
        if now >= reset_at && blocked_until <= now {
            prop_assert!(attempts.is_empty());
            prop_assert!(changed);
        } else {
            prop_assert_eq!(attempts.len(), 1);
            prop_assert!(!changed);
        }
    }


    #[test]
    fn politica_de_senha_espelha_regras(text in any::<String>()) {
        let outcome = validate_password_strength(&text);
        let utf16_len = text.encode_utf16().count();
        let groups = [
            text.chars().any(|character| character.is_ascii_lowercase()),
            text.chars().any(|character| character.is_ascii_uppercase()),
            text.chars().any(|character| character.is_ascii_digit()),
            text.chars().any(|character| !character.is_ascii_alphanumeric()),
        ]
        .into_iter()
        .filter(|present| *present)
        .count();
        if outcome.is_ok() {
            prop_assert!((10..=128).contains(&utf16_len));
            prop_assert!(groups >= 3);
        } else {
            prop_assert!(!(10..=128).contains(&utf16_len) || groups < 3);
        }
    }

    #[test]
    fn lock_path_e_deterministico(segments in proptest::collection::vec("[a-z0-9_-]{1,8}", 1..4)) {
        let path = segments
            .iter()
            .fold(std::env::temp_dir().join("atrium-qa-lock"), |accumulated, segment| {
                accumulated.join(segment.as_str())
            });
        let hash = instance_lock_hash(&path);
        prop_assert_eq!(hash.len(), 16);
        prop_assert!(hash
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase()));
        prop_assert_eq!(&hash, &instance_lock_hash(&path));
        // Normalização lexical: "." e "sub/.." não mudam o caminho efetivo.
        let decorated = path.join(".").join("sub").join("..");
        prop_assert_eq!(&hash, &instance_lock_hash(&decorated));
        let lock = instance_lock_path(&path);
        prop_assert!(lock.to_string_lossy().contains(&hash));
        prop_assert!(lock.to_string_lossy().ends_with(".lock"));
        let takeover = instance_takeover_path(&path);
        prop_assert_eq!(
            takeover.to_string_lossy(),
            format!("{}.takeover", lock.to_string_lossy())
        );
    }
}

// Custo do scrypt controlado: perfil reduzido e poucas amostras (a produção
// continua usando `ScryptParams::SENDA_PASSWORD`, exercitado uma vez abaixo).
proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn scrypt_perfil_reduzido_deterministico(
        password in proptest::collection::vec(any::<u8>(), 0..64),
        salt in proptest::collection::vec(any::<u8>(), 1..32),
        log_n in 1u8..=6,
        key_len in 10usize..=64,
    ) {
        // Perfil reduzido somente para o teste; a produção usa SENDA_PASSWORD.
        let params = ScryptParams::new(log_n, 1, 1, key_len)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let first = derive_key_scrypt(&password, &salt, &params)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        let second = derive_key_scrypt(&password, &salt, &params)
            .map_err(|error| TestCaseError::fail(format!("{error}")))?;
        prop_assert_eq!(&first[..], &second[..]);
        prop_assert_eq!(first.len(), key_len);
        prop_assert!(ScryptParams::new(0, 1, 1, key_len).is_err());
    }
}

#[test]
fn aes_gcm_vetor_de_nonce_explicito_abre_com_a_mesma_chave() {
    let key = EncryptionKey::from_bytes([0u8; 32]);
    let nonce = [1u8; 12];
    let Ok(payload) = encrypt_with_nonce(&key, &nonce, b"estado sintetico") else {
        panic!("encriptação determinística falhou");
    };
    assert_eq!(
        decrypt_bytes(&key, &payload).ok().as_deref(),
        Some(&b"estado sintetico"[..])
    );
    assert_eq!(
        base64_decode(&payload.iv).ok(),
        Some(nonce.to_vec()),
        "iv deve ser o nonce informado"
    );
}

#[test]
fn totp_vetores_rfc4226() {
    const SECRET: &[u8] = b"12345678901234567890";
    let expected = [
        "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871",
        "520489",
    ];
    for (counter, code) in expected.iter().enumerate() {
        assert_eq!(
            hotp(SECRET, counter as u64, 6).ok().as_deref(),
            Some(*code),
            "contador {counter}"
        );
    }
    assert_eq!(generate_totp_secret().len(), 32);
}

#[test]
fn recuperacao_gerada_e_consumida_uma_vez() {
    let Ok(generated) = generate_recovery_codes() else {
        panic!("geração de códigos falhou");
    };
    assert_eq!(generated.codes.len(), 8);
    assert_eq!(generated.hashes_base64url.len(), 8);
    assert_eq!(
        base64_decode(&generated.salt_base64)
            .ok()
            .map(|salt| salt.len()),
        Some(16)
    );
    assert!(generated
        .codes
        .iter()
        .all(|code| is_recovery_code_format(code)));
    let mut hashes = generated.hashes_base64url.clone();
    for code in &generated.codes {
        assert!(consume_recovery_code(
            code,
            &generated.salt_base64,
            &mut hashes
        ));
    }
    assert!(hashes.is_empty());
    let mut hashes = generated.hashes_base64url.clone();
    let before = hashes.len();
    assert!(!consume_recovery_code(
        "00000-00000",
        &generated.salt_base64,
        &mut hashes
    ));
    assert_eq!(hashes.len(), before);
}

#[test]
fn scrypt_do_senda_verifica_uma_amostra() {
    // Custo real do perfil de produção: uma amostra (hash + verify) apenas.
    // O perfil reduzido acima cobre determinismo e tamanho; os vetores Node
    // completos ficam nos testes unitários do próprio atrium-security.
    let salt = generate_salt_base64();
    let Ok(hash) = hash_password("Senha-QA-Sintetica-2026!", &salt) else {
        panic!("hash scrypt falhou");
    };
    assert!(verify_password("Senha-QA-Sintetica-2026!", &salt, &hash));
}

#[test]
fn throttle_backoff_dobra_e_respeita_teto() {
    let key = "attempt:203.0.113.9:bia";
    let spec = login_bucket_spec(key);
    let mut attempts = LoginAttempts::new();
    let start = 1_700_000_000_000u64;
    for _ in 0..spec.max_failures {
        attempts.register_login_attempt(key, start);
    }
    let Some(first) = attempts.get(key).copied() else {
        panic!("primeiro bloqueio ausente");
    };
    assert_eq!(first.blocked_until, start + spec.base_block_ms);
    let mut previous_block = spec.base_block_ms;
    let mut previous_blocked_until = first.blocked_until;
    for _ in 0..6 {
        let round_start = previous_blocked_until - 1;
        for _ in 0..spec.max_failures {
            attempts.register_login_attempt(key, round_start);
        }
        let Some(record) = attempts.get(key).copied() else {
            panic!("bloqueio ausente na rodada");
        };
        let block = record.blocked_until - round_start;
        assert!(block <= spec.max_block_ms, "bloqueio {block} acima do teto");
        assert!(block >= previous_block, "bloqueio não progressivo");
        previous_block = block;
        previous_blocked_until = record.blocked_until;
    }
}

#[test]
fn lock_paths_de_diretorios_distintos_diferem() {
    assert_ne!(
        instance_lock_hash(Path::new("/tmp/atrium-a")),
        instance_lock_hash(Path::new("/tmp/atrium-b"))
    );
    if let Ok(cwd) = std::env::current_dir() {
        let relative = PathBuf::from("dados-qa");
        assert_eq!(
            instance_lock_hash(&relative),
            instance_lock_hash(&cwd.join("dados-qa"))
        );
    }
}
