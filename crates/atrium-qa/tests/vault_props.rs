//! Testes de propriedades e invariantes de `atrium-security::judicial_credentials`.
//!
//! Cobrem selagem/abertura do cofre e de registro único, isolamento de
//! `workspaceId`, adulteração, rotação de chave (`reencrypt_credential_envelope`),
//! redação de `Debug`/`Display`/`Serialize` e parser/builder `otpauth://` e QR.
//! Somente APIs públicas e dados sintéticos.

use atrium_qa::wave2_fixtures::SYNTHETIC_NOW_ISO;
use atrium_security::judicial_credentials::{
    build_otpauth_uri, open_credential_record, open_credential_record_bytes,
    open_credential_record_for, parse_otpauth_uri, parse_totp_qr_payload,
    reencrypt_credential_envelope, seal_credential_record, seal_credential_record_bytes,
    CertificateCredential, CertificateMetadata, JudicialCredential, JudicialCredentialEnvelope,
    JudicialCredentialVault, NewJudicialCredential, SecretBytes, SecretString, TotpCredential,
    TotpUri, BRAZILIAN_UFS, SUPPORTED_PORTALS,
};
use atrium_security::{base32_encode, base64_decode, base64_encode, EncryptionKey, SecurityError};
use proptest::prelude::*;

fn arb_key() -> impl Strategy<Value = [u8; 32]> {
    proptest::array::uniform32(any::<u8>())
}

fn arb_workspace_id() -> impl Strategy<Value = String> {
    "ws-[a-z0-9_-]{3,16}"
}

fn arb_cred_id() -> impl Strategy<Value = String> {
    "cred-[a-z0-9_-]{3,16}"
}

fn arb_secret_b32() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<u8>(), 10..=20).prop_map(|bytes| base32_encode(&bytes))
}

fn arb_issuer() -> impl Strategy<Value = String> {
    "[A-Za-z][A-Za-z0-9_-]{1,14}"
}

fn arb_account() -> impl Strategy<Value = String> {
    "[A-Za-z0-9._@-]{2,20}"
}

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=96).prop_map(|chars| chars.into_iter().collect())
}

struct CredSpec<'a> {
    id: &'a str,
    portal_idx: usize,
    uf_idx: usize,
    pfx: &'a [u8],
    password: &'a str,
    totp_secret: &'a str,
    with_cert: bool,
    with_totp: bool,
}

fn make_credential(spec: CredSpec<'_>) -> Result<JudicialCredential, TestCaseError> {
    let cert = if spec.with_cert {
        Some(
            CertificateCredential::new(spec.pfx.to_vec(), spec.password.to_string())
                .map_err(|e| TestCaseError::fail(format!("cert: {e}")))?,
        )
    } else {
        None
    };
    let totp = if spec.with_totp {
        let uri = build_otpauth_uri("ATRIUM", &format!("conta-{}", spec.id), spec.totp_secret)
            .map_err(|e| TestCaseError::fail(format!("uri: {e}")))?;
        Some(
            TotpCredential::from_otpauth_uri(&uri)
                .map_err(|e| TestCaseError::fail(format!("totp: {e}")))?,
        )
    } else {
        None
    };
    JudicialCredential::create(NewJudicialCredential {
        id: spec.id.to_string(),
        label: format!("Rótulo {}", spec.id),
        portal: SUPPORTED_PORTALS[spec.portal_idx % SUPPORTED_PORTALS.len()].to_string(),
        oab_number: "123456".to_string(),
        oab_uf: BRAZILIAN_UFS[spec.uf_idx % BRAZILIAN_UFS.len()].to_string(),
        holder_name: Some("Titular Sintético".to_string()),
        certificate: cert,
        totp,
        metadata: CertificateMetadata {
            algorithm: Some("RSA-2048".to_string()),
            has_private_key: Some(spec.with_cert),
            ..CertificateMetadata::default()
        },
        created_at: SYNTHETIC_NOW_ISO.to_string(),
        updated_at: SYNTHETIC_NOW_ISO.to_string(),
    })
    .map_err(|e| TestCaseError::fail(format!("create: {e}")))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn cofre_selagem_abertura_isolamento_workspace_e_adulteracao(
        key_a in arb_key(),
        key_b in arb_key(),
        ws_a in arb_workspace_id(),
        ws_b in arb_workspace_id(),
        cred_id in arb_cred_id(),
        portal_idx in 0usize..16,
        uf_idx in 0usize..40,
        pfx in proptest::collection::vec(any::<u8>(), 16..=64),
        password in "[A-Za-z0-9!@#_-]{8,24}",
        totp_secret in arb_secret_b32(),
        factor_mode in 0u8..3,
        tamper_pos in any::<usize>(),
    ) {
        prop_assume!(key_a != key_b);
        prop_assume!(ws_a != ws_b);

        let with_cert = factor_mode != 1;
        let with_totp = factor_mode != 0;
        let cred = make_credential(CredSpec {
            id: &cred_id,
            portal_idx,
            uf_idx,
            pfx: &pfx,
            password: &password,
            totp_secret: &totp_secret,
            with_cert,
            with_totp,
        })?;
        let mut vault = JudicialCredentialVault::new(&ws_a)
            .map_err(|e| TestCaseError::fail(format!("vault: {e}")))?;
        vault
            .save(cred.clone(), SYNTHETIC_NOW_ISO)
            .map_err(|e| TestCaseError::fail(format!("save: {e}")))?;

        let key = EncryptionKey::from_bytes(key_a);
        let other_key = EncryptionKey::from_bytes(key_b);
        let sealed_bytes = vault
            .seal_bytes(&key, SYNTHETIC_NOW_ISO)
            .map_err(|e| TestCaseError::fail(format!("seal_bytes: {e}")))?;
        let sealed_text = String::from_utf8(sealed_bytes.clone())
            .map_err(|e| TestCaseError::fail(format!("utf8: {e}")))?;

        // Envelope em disco não contém nenhum segredo em claro.
        if with_cert {
            prop_assert!(!sealed_text.contains(&password));
            prop_assert!(!sealed_text.contains(&base64_encode(&pfx)));
        }
        if with_totp {
            prop_assert!(!sealed_text.contains(&totp_secret));
        }

        // Roundtrip fiel.
        let reopened = JudicialCredentialVault::open_bytes(&sealed_bytes, &key, &ws_a)
            .map_err(|e| TestCaseError::fail(format!("open_bytes: {e}")))?;
        prop_assert_eq!(reopened.workspace_id(), ws_a.as_str());
        prop_assert_eq!(reopened.len(), 1);
        prop_assert_eq!(reopened.get(&cred_id), Some(&cred));

        // Chave errada nunca abre.
        prop_assert!(matches!(
            JudicialCredentialVault::open_bytes(&sealed_bytes, &other_key, &ws_a),
            Err(SecurityError::DecryptionFailed)
        ));

        // Isolamento de workspaceId.
        prop_assert!(matches!(
            JudicialCredentialVault::open_bytes(&sealed_bytes, &key, &ws_b),
            Err(SecurityError::CredentialWorkspaceMismatch)
        ));

        // Adulteração de workspaceId no cabeçalho falha com mismatch.
        let mut envelope = JudicialCredentialEnvelope::from_json_bytes(&sealed_bytes)
            .map_err(|e| TestCaseError::fail(format!("env parse: {e}")))?;
        let mut bad_ws_env = envelope.clone();
        bad_ws_env.workspace_id = ws_b.clone();
        prop_assert!(matches!(
            JudicialCredentialVault::open(&bad_ws_env, &key, &ws_a),
            Err(SecurityError::CredentialWorkspaceMismatch)
        ));
        prop_assert!(matches!(
            JudicialCredentialVault::open(&bad_ws_env, &key, &ws_b),
            Err(SecurityError::CredentialWorkspaceMismatch)
        ));

        // Adulteração de um byte no ciphertext falha na autenticação.
        let mut ct = base64_decode(&envelope.encrypted.ciphertext)
            .map_err(|e| TestCaseError::fail(format!("b64: {e}")))?;
        let idx = tamper_pos % ct.len();
        ct[idx] ^= 0x01;
        envelope.encrypted.ciphertext = base64_encode(&ct);
        prop_assert!(matches!(
            JudicialCredentialVault::open(&envelope, &key, &ws_a),
            Err(SecurityError::DecryptionFailed)
        ));

        // Envelope de cofre não pode ser aberto como registro único.
        let valid_env = JudicialCredentialEnvelope::from_json_bytes(&sealed_bytes)
            .map_err(|e| TestCaseError::fail(format!("env: {e}")))?;
        prop_assert!(open_credential_record(&valid_env, &key, &ws_a).is_err());

        // Rotação de chave no cofre gera nonce novo e invalida chave antiga.
        let rotated = reencrypt_credential_envelope(
            &valid_env,
            &key,
            &other_key,
            &ws_a,
            "2026-02-01T12:00:00.000Z",
        )
        .map_err(|e| TestCaseError::fail(format!("reencrypt: {e}")))?;
        prop_assert_ne!(&rotated.encrypted.iv, &valid_env.encrypted.iv);
        prop_assert!(matches!(
            JudicialCredentialVault::open(&rotated, &key, &ws_a),
            Err(SecurityError::DecryptionFailed)
        ));
        let opened_rotated = JudicialCredentialVault::open(&rotated, &other_key, &ws_a)
            .map_err(|e| TestCaseError::fail(format!("open rotated: {e}")))?;
        prop_assert_eq!(opened_rotated.get(&cred_id), Some(&cred));
        prop_assert!(matches!(
            JudicialCredentialVault::open(&rotated, &other_key, &ws_b),
            Err(SecurityError::CredentialWorkspaceMismatch)
        ));
    }

    #[test]
    fn registro_unico_roundtrip_isolamento_e_rotacao(
        key_a in arb_key(),
        key_b in arb_key(),
        ws_a in arb_workspace_id(),
        ws_b in arb_workspace_id(),
        cred_id in arb_cred_id(),
        password in "[A-Za-z0-9!@#_-]{8,24}",
        totp_secret in arb_secret_b32(),
    ) {
        prop_assume!(key_a != key_b);
        prop_assume!(ws_a != ws_b);

        let key = EncryptionKey::from_bytes(key_a);
        let new_key = EncryptionKey::from_bytes(key_b);
        let cred = make_credential(CredSpec {
            id: &cred_id,
            portal_idx: 0,
            uf_idx: 20,
            pfx: b"PFX-SINTETICO-REGISTRO-UNICO",
            password: &password,
            totp_secret: &totp_secret,
            with_cert: true,
            with_totp: true,
        })?;

        let record_bytes = seal_credential_record_bytes(&key, &ws_a, &cred, SYNTHETIC_NOW_ISO)
            .map_err(|e| TestCaseError::fail(format!("seal record: {e}")))?;
        let opened = open_credential_record_bytes(&record_bytes, &key, &ws_a)
            .map_err(|e| TestCaseError::fail(format!("open record: {e}")))?;
        prop_assert_eq!(&opened, &cred);

        let env = seal_credential_record(&key, &ws_a, &cred, SYNTHETIC_NOW_ISO)
            .map_err(|e| TestCaseError::fail(format!("seal env: {e}")))?;
        prop_assert!(open_credential_record_for(&env, &key, &ws_a, &cred_id).is_ok());
        prop_assert!(open_credential_record_for(&env, &key, &ws_a, "cred-outro-id").is_err());
        prop_assert!(matches!(
            open_credential_record(&env, &key, &ws_b),
            Err(SecurityError::CredentialWorkspaceMismatch)
        ));
        prop_assert!(JudicialCredentialVault::open(&env, &key, &ws_a).is_err());

        let rotated = reencrypt_credential_envelope(
            &env,
            &key,
            &new_key,
            &ws_a,
            "2026-03-01T00:00:00.000Z",
        )
        .map_err(|e| TestCaseError::fail(format!("reencrypt record: {e}")))?;
        prop_assert!(matches!(
            open_credential_record(&rotated, &key, &ws_a),
            Err(SecurityError::DecryptionFailed)
        ));
        prop_assert_eq!(
            open_credential_record(&rotated, &new_key, &ws_a)
                .map_err(|e| TestCaseError::fail(format!("open rotated record: {e}")))?,
            cred
        );
    }

    #[test]
    fn redacao_debug_display_e_serialize_nunca_expoe_segredos(
        secret_text in "[A-Za-z0-9]{16,32}",
        secret_raw in "[A-Za-z0-9]{16,32}",
        totp_secret in arb_secret_b32(),
    ) {
        let ss = SecretString::new(secret_text.clone());
        let sb = SecretBytes::new(secret_raw.as_bytes().to_vec());
        let cert = CertificateCredential::new(secret_raw.as_bytes().to_vec(), secret_text.clone())
            .map_err(|e| TestCaseError::fail(format!("cert: {e}")))?;
        let uri = TotpUri::new("ATRIUM", "qa-conta", &totp_secret)
            .map_err(|e| TestCaseError::fail(format!("totp uri: {e}")))?;
        let totp = TotpCredential::from_otpauth_uri(
            &uri.to_uri().map_err(|e| TestCaseError::fail(format!("to_uri: {e}")))?,
        )
        .map_err(|e| TestCaseError::fail(format!("totp cred: {e}")))?;
        let cred = JudicialCredential::create(NewJudicialCredential {
            id: "cred-redact-1".to_string(),
            label: "Credencial Redação".to_string(),
            portal: "eproc".to_string(),
            oab_number: "654321".to_string(),
            oab_uf: "RS".to_string(),
            holder_name: Some("Titular QA".to_string()),
            certificate: Some(cert.clone()),
            totp: Some(totp.clone()),
            metadata: CertificateMetadata::default(),
            created_at: SYNTHETIC_NOW_ISO.to_string(),
            updated_at: SYNTHETIC_NOW_ISO.to_string(),
        })
        .map_err(|e| TestCaseError::fail(format!("cred: {e}")))?;
        let mut vault = JudicialCredentialVault::new("ws-redact")
            .map_err(|e| TestCaseError::fail(format!("vault: {e}")))?;
        vault
            .save(cred.clone(), SYNTHETIC_NOW_ISO)
            .map_err(|e| TestCaseError::fail(format!("save: {e}")))?;

        let raw_pfx_b64 = base64_encode(secret_raw.as_bytes());
        let forbidden = [
            secret_text.as_str(),
            secret_raw.as_str(),
            raw_pfx_b64.as_str(),
            totp_secret.as_str(),
        ];

        for rendered in [
            format!("{ss:?}"),
            format!("{ss}"),
            serde_json::to_string(&ss).map_err(|e| TestCaseError::fail(e.to_string()))?,
            format!("{sb:?}"),
            format!("{sb}"),
            serde_json::to_string(&sb).map_err(|e| TestCaseError::fail(e.to_string()))?,
            format!("{cert:?}"),
            serde_json::to_string(&cert).map_err(|e| TestCaseError::fail(e.to_string()))?,
            format!("{uri:?}"),
            serde_json::to_string(&uri).map_err(|e| TestCaseError::fail(e.to_string()))?,
            format!("{totp:?}"),
            serde_json::to_string(&totp).map_err(|e| TestCaseError::fail(e.to_string()))?,
            format!("{cred:?}"),
            format!("{cred}"),
            serde_json::to_string(&cred).map_err(|e| TestCaseError::fail(e.to_string()))?,
            format!("{vault:?}"),
            serde_json::to_string(&vault).map_err(|e| TestCaseError::fail(e.to_string()))?,
        ] {
            for needle in forbidden {
                prop_assert!(
                    !rendered.contains(needle),
                    "segredo vazou em representação pública: {rendered}"
                );
            }
        }
    }

    #[test]
    fn otpauth_roundtrip_e_parsers_sem_panico(
        issuer in arb_issuer(),
        account in arb_account(),
        secret in arb_secret_b32(),
        noise in arb_text(),
        raw_bytes in proptest::collection::vec(any::<u8>(), 0..=128),
    ) {
        let built = build_otpauth_uri(&issuer, &account, &secret)
            .map_err(|e| TestCaseError::fail(format!("build: {e}")))?;
        let parsed = parse_otpauth_uri(&built)
            .map_err(|e| TestCaseError::fail(format!("parse: {e}")))?;
        prop_assert_eq!(parsed.issuer(), Some(issuer.as_str()));
        prop_assert_eq!(parsed.account(), account.as_str());
        prop_assert_eq!(parsed.secret_base32(), secret.as_str());

        let from_qr = TotpCredential::from_qr_payload(&built)
            .map_err(|e| TestCaseError::fail(format!("from_qr: {e}")))?;
        prop_assert_eq!(from_qr.secret_base32(), secret.as_str());
        let from_secret = TotpCredential::from_qr_payload(&secret)
            .map_err(|e| TestCaseError::fail(format!("from_secret: {e}")))?;
        prop_assert_eq!(
            from_qr
                .generate_code(1_700_000_040_000)
                .map_err(|e| TestCaseError::fail(e.to_string()))?,
            from_secret
                .generate_code(1_700_000_040_000)
                .map_err(|e| TestCaseError::fail(e.to_string()))?
        );

        // Entradas arbitrárias nunca entram em pânico e erros não ecoam segredos.
        if let Err(err) = parse_otpauth_uri(&noise) {
            if noise.len() >= 12 {
                prop_assert!(!err.to_string().contains(&noise));
            }
        }
        let _ = parse_totp_qr_payload(&noise);
        let key = EncryptionKey::from_bytes([9u8; 32]);
        let _ = JudicialCredentialVault::open_bytes(&raw_bytes, &key, "ws-qa");
        let _ = open_credential_record_bytes(&raw_bytes, &key, "ws-qa");
    }
}

#[test]
fn otpauth_rejeita_migracao_parametros_invalidos_e_emissor_divergente() {
    let secret = "JBSWY3DPEHPK3PXP";
    for bad in [
        "otpauth-migration://offline?data=AAAA",
        &format!("otpauth://hotp/TJRS:conta?secret={secret}&counter=1"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}&algorithm=SHA256"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}&digits=8"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}&period=60"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}&secret={secret}"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}&unknown=1"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}&issuer=OUTRO"),
        &format!("otpauth://totp/TJRS:conta?secret={secret}#frag"),
    ] {
        assert!(
            parse_otpauth_uri(bad).is_err(),
            "URI inválida deveria ser recusada: {bad}"
        );
        assert!(
            TotpCredential::from_qr_payload(bad).is_err(),
            "payload inválido deveria ser recusado: {bad}"
        );
    }
}
