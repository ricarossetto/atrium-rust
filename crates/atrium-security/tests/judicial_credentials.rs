//! Testes sintéticos do cofre de credenciais judiciais: modelo, criptografia,
//! envelope vinculado ao workspace, TOTP/otpauth/QR e prova de não vazamento.
//! Nenhum certificado, senha ou segredo real é usado.

use atrium_security::{
    base64_decode, base64_encode, build_otpauth_uri, encrypt_bytes, generate_credential_id,
    load_credential_envelope_file, open_credential_record, open_credential_record_bytes,
    open_credential_record_for, parse_otpauth_uri, parse_totp_qr_payload,
    reencrypt_credential_envelope, render_qr_svg, render_totp_qr_svg, render_totp_secret_qr_svg,
    save_credential_envelope_file, seal_credential_record, seal_credential_record_bytes,
    CertificateCredential, CertificateMetadata, CredentialMetadata, EncryptionKey,
    JudicialCredential, JudicialCredentialEnvelope, JudicialCredentialVault, NewJudicialCredential,
    SecretBytes, SecretString, SecurityError, TotpCredential, TotpReplayGuard, TotpUri,
    CREDENTIAL_ENVELOPE_VERSION, CREDENTIAL_SCHEMA, MAX_CREDENTIALS_PER_VAULT, MAX_PFX_BYTES,
};
use tempfile::tempdir;

const KEY_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
const OTHER_KEY_B64: &str = "Hx4dHBsaGRgXFhUUExIREA8ODQwLCgkIBwYFBAMCAQA=";
const WORKSPACE: &str = "ws-sintetico";
const OTHER_WORKSPACE: &str = "ws-outro";
const NOW: &str = "2026-01-01T00:00:00.000Z";
const LATER: &str = "2026-01-02T03:04:05.000Z";
const PFX: &[u8] = b"PFX-SINTETICO-ATRIUM-ITEM43-NAO-E-REAL";
const PFX_PASSWORD: &str = "Senha-Sintetica-PFX-2026!";
// Segredo base32 público (RFC 6238: ASCII "12345678901234567890"), sintético.
const RFC_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const OTHER_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";

fn key() -> EncryptionKey {
    EncryptionKey::from_base64(KEY_B64).unwrap()
}

fn other_key() -> EncryptionKey {
    EncryptionKey::from_base64(OTHER_KEY_B64).unwrap()
}

fn synthetic_credential(id: &str) -> JudicialCredential {
    let certificate = CertificateCredential::new(PFX.to_vec(), PFX_PASSWORD).unwrap();
    let totp = TotpCredential::from_qr_payload(
        &build_otpauth_uri("ATRIUM", "ana.sintetica", RFC_SECRET_BASE32).unwrap(),
    )
    .unwrap();
    JudicialCredential::create(NewJudicialCredential {
        id: id.to_owned(),
        label: "Certificado sintético TJRS".to_owned(),
        portal: "TJRS".to_owned(),
        oab_number: "000.000".to_owned(),
        oab_uf: "rs".to_owned(),
        holder_name: Some("  Titular Sintético  ".to_owned()),
        certificate: Some(certificate),
        totp: Some(totp),
        metadata: CertificateMetadata {
            algorithm: Some("RSA-2048".to_owned()),
            not_before: Some(NOW.to_owned()),
            not_after: Some(LATER.to_owned()),
            holder_masked: Some("Titular Sintético".to_owned()),
            issuer: Some("AC Sintetico".to_owned()),
            fingerprint_sha256_masked: Some("ABCD1234...WXYZ9876".to_owned()),
            has_private_key: Some(true),
        },
        created_at: NOW.to_owned(),
        updated_at: NOW.to_owned(),
    })
    .unwrap()
}

fn assert_no_secret_text(rendered: &str, secrets: &[&str]) {
    assert!(
        rendered.contains("<redigido>") || !rendered.contains("secret"),
        "saída deveria estar redigida: {rendered}"
    );
    for secret in secrets {
        assert!(!rendered.contains(secret), "vazou segredo em: {rendered}");
    }
}

#[test]
fn segredos_redigidos_em_debug_display_e_serialize() {
    let pfx_b64 = base64_encode(PFX);
    let credential = synthetic_credential("cred-sintetico-1");
    let certificate = credential.certificate.as_ref().unwrap();
    let totp = credential.totp.as_ref().unwrap();
    let uri = totp.otpauth_uri().unwrap().expose_secret().to_owned();
    assert!(uri.contains(RFC_SECRET_BASE32));

    let secrets = [
        PFX_PASSWORD,
        RFC_SECRET_BASE32,
        OTHER_TOTP_SECRET,
        pfx_b64.as_str(),
        std::str::from_utf8(PFX).unwrap(),
        uri.as_str(),
    ];

    // Debug/Display de cada tipo com segredo.
    assert_no_secret_text(&format!("{credential:?}"), &secrets);
    assert_no_secret_text(&format!("{certificate:?}"), &secrets);
    assert_no_secret_text(&format!("{totp:?}"), &secrets);
    let parsed = parse_otpauth_uri(&uri).unwrap();
    assert_no_secret_text(&format!("{parsed:?}"), &secrets);
    assert_no_secret_text(&format!("{credential}"), &secrets);
    assert_eq!(
        format!("{credential}"),
        "Certificado sintético TJRS [cred-sintetico-1] (tjrs)"
    );

    // Serialize/JSON de cada tipo com segredo.
    assert_no_secret_text(&serde_json::to_string(&credential).unwrap(), &secrets);
    assert_no_secret_text(&serde_json::to_string(certificate).unwrap(), &secrets);
    assert_no_secret_text(&serde_json::to_string(totp).unwrap(), &secrets);
    assert_no_secret_text(&serde_json::to_string(&parsed).unwrap(), &secrets);

    // Wrappers secretos: Debug, Display e Serialize redigidos; exposição
    // explícita devolve o valor; comparação é por igualdade de conteúdo.
    let secret_text = SecretString::new("segredo-sintetico-texto");
    assert_eq!(secret_text.expose_secret(), "segredo-sintetico-texto");
    assert_eq!(secret_text.len(), 23);
    assert!(!secret_text.is_empty());
    assert_eq!(secret_text, SecretString::new("segredo-sintetico-texto"));
    assert_ne!(secret_text, SecretString::new("segredo-sintetico-outro"));
    for rendered in [
        format!("{secret_text:?}"),
        format!("{secret_text}"),
        serde_json::to_string(&secret_text).unwrap(),
    ] {
        assert!(!rendered.contains("segredo-sintetico-texto"));
        assert!(rendered.contains("<redigido>"));
    }
    let secret_bytes = SecretBytes::new(PFX.to_vec());
    assert_eq!(secret_bytes.expose_secret(), PFX);
    assert_eq!(secret_bytes.len(), PFX.len());
    assert_eq!(secret_bytes, SecretBytes::new(PFX.to_vec()));
    assert_ne!(secret_bytes, SecretBytes::new(b"outro".to_vec()));
    for rendered in [
        format!("{secret_bytes:?}"),
        format!("{secret_bytes}"),
        serde_json::to_string(&secret_bytes).unwrap(),
    ] {
        assert!(!rendered.contains(&pfx_b64));
        assert!(!rendered.contains("PFX-SINTETICO"));
        assert!(rendered.contains("<redigido>"));
    }

    // Metadados públicos e listagem do cofre não contêm segredos.
    let metadata = credential.metadata();
    assert!(metadata.has_certificate && metadata.has_totp);
    let metadata_json = serde_json::to_string(&metadata).unwrap();
    for secret in secrets {
        assert!(!metadata_json.contains(secret));
    }
    let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
    vault.save(credential, NOW).unwrap();
    let vault_json = serde_json::to_string(&vault).unwrap();
    let vault_debug = format!("{vault:?}");
    let list_json = serde_json::to_string(&vault.list_metadata()).unwrap();
    for rendered in [&vault_json, &vault_debug, &list_json] {
        for secret in secrets {
            assert!(!rendered.contains(secret), "vazou segredo em {rendered}");
        }
    }
    let listed: Vec<CredentialMetadata> = serde_json::from_str(&list_json).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, "cred-sintetico-1");
    assert_eq!(listed[0].portal, "tjrs");
    assert_eq!(listed[0].oab_number, "000000");
    assert_eq!(listed[0].oab_uf, "RS");
}

#[test]
fn validacao_de_campos_e_limites() {
    // Certificado vazio, acima do limite e base64 inválido.
    assert!(matches!(
        CertificateCredential::new(Vec::new(), "senha"),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert!(matches!(
        CertificateCredential::new(vec![0u8; MAX_PFX_BYTES + 1], "senha"),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert!(matches!(
        CertificateCredential::from_pfx_base64("nao-e-base64!!!", "senha"),
        Err(SecurityError::InvalidCredential(_))
    ));
    // S1: base64 excessivo é recusado pelo tamanho antes de decodificar.
    let oversized_base64 = "A".repeat(MAX_PFX_BYTES.div_ceil(3) * 4 + 8);
    assert!(matches!(
        CertificateCredential::from_pfx_base64(&oversized_base64, "senha"),
        Err(SecurityError::InvalidCredential(_))
    ));
    // Senha vazia é permitida (PFX sem senha); acima do limite é recusada.
    let passwordless = CertificateCredential::new(PFX.to_vec(), "").unwrap();
    assert!(passwordless.password().is_empty());
    assert!(CertificateCredential::new(PFX.to_vec(), "x".repeat(1025)).is_err());
    // PFX base64 válido com acento/símbolo na senha.
    let imported = CertificateCredential::from_pfx_base64(&base64_encode(PFX), "s3nh@-ç").unwrap();
    assert_eq!(imported.pfx(), PFX);
    assert!(imported.password_matches("s3nh@-ç"));
    assert!(!imported.password_matches("outra"));

    // Credencial sem certificado nem TOTP, campos inválidos e limites.
    let base = || NewJudicialCredential {
        label: "Rótulo".into(),
        portal: "tjrs".into(),
        certificate: Some(CertificateCredential::new(PFX.to_vec(), "").unwrap()),
        created_at: NOW.into(),
        updated_at: NOW.into(),
        ..NewJudicialCredential::default()
    };
    for portal in ["tjrs", "eproc", "pje", "domicilio", "TJRS"] {
        let mut input = base();
        input.id = "cred-valido".into();
        input.portal = portal.into();
        assert!(JudicialCredential::create(input).is_ok(), "portal={portal}");
    }

    let mut input = base();
    input.id = "cred-valido".into();
    input.portal = "sei".into();
    assert!(matches!(
        JudicialCredential::create(input),
        Err(SecurityError::InvalidCredential(_))
    ));

    let mut input = base();
    input.id = "cred-valido".into();
    input.label = "   ".into();
    assert!(JudicialCredential::create(input).is_err());

    for invalid_id in [
        "",
        "..",
        "com espaço",
        "a/b",
        "a\\b",
        "x".repeat(129).as_str(),
    ] {
        let mut input = base();
        input.id = invalid_id.into();
        assert!(
            JudicialCredential::create(input).is_err(),
            "id={invalid_id:?}"
        );
    }

    let mut input = base();
    input.id = "cred-valido".into();
    input.oab_number = "12".into();
    input.oab_uf = "RS".into();
    assert!(JudicialCredential::create(input).is_err());
    let mut input = base();
    input.id = "cred-valido".into();
    input.oab_number = "123456".into();
    input.oab_uf = "XX".into();
    assert!(JudicialCredential::create(input).is_err());
    let mut input = base();
    input.id = "cred-valido".into();
    input.oab_number = "123456".into();
    input.oab_uf = String::new();
    assert!(JudicialCredential::create(input).is_err());
    // OAB e UF vazias em conjunto são aceitas.
    let mut input = base();
    input.id = "cred-valido".into();
    assert!(JudicialCredential::create(input).is_ok());

    // S2: timestamps exigem estrutura ISO 8601 plausível, não só o alfabeto.
    for invalid_timestamp in [
        "ontem",
        "----------",
        "0000000000",
        "2026-13-01",
        "2026-01-32",
        "2026-01-01T24:00:00Z",
        "2026-01-01T00:60:00Z",
        "2026-01-01 00:00:00Z",
        "2026-01-01T00:00:00.Z",
        "2026-01-01T00:00:00+99:00",
        "2026-01-01T00:00:00Zx",
    ] {
        let mut input = base();
        input.id = "cred-valido".into();
        input.created_at = invalid_timestamp.into();
        assert!(
            JudicialCredential::create(input).is_err(),
            "timestamp inválido aceito: {invalid_timestamp}"
        );
    }
    for valid_timestamp in [
        "2026-01-01",
        "2026-01-01T00:00:00Z",
        "2026-01-01t00:00:00.123456789+03:30",
    ] {
        let mut input = base();
        input.id = "cred-valido".into();
        input.created_at = valid_timestamp.into();
        input.updated_at = valid_timestamp.into();
        assert!(
            JudicialCredential::create(input).is_ok(),
            "timestamp válido recusado: {valid_timestamp}"
        );
    }
    let mut input = base();
    input.id = "cred-valido".into();
    input.updated_at = String::new();
    assert!(JudicialCredential::create(input).is_err());

    let mut input = base();
    input.id = "cred-valido".into();
    input.certificate = None;
    assert!(JudicialCredential::create(input).is_err());

    let mut input = base();
    input.id = "cred-valido".into();
    input.metadata.algorithm = Some("RSA\nQUEDA".into());
    assert!(JudicialCredential::create(input).is_err());

    // TOTP: segredo inválido e URI inválida.
    assert!(TotpCredential::from_secret("!!!").is_err());
    assert!(TotpCredential::from_secret("abc").is_err());
    assert!(TotpCredential::from_secret("MZXW6YTBOI").is_ok());
    assert!(TotpCredential::from_otpauth_uri("https://exemplo.invalid/").is_err());
    assert!(TotpCredential::from_qr_payload("").is_err());
    assert!(TotpCredential::from_qr_payload(&"A".repeat(5000)).is_err());

    // Vault: workspace ausente/inválido e id inválido não entram.
    assert!(JudicialCredentialVault::new("").is_err());
    assert!(JudicialCredentialVault::new("ws com espaco").is_err());
    let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
    assert!(vault.get("nao existe").is_none());
    assert!(!vault.remove("nao existe"));
    let credential = synthetic_credential("cred-sintetico-1");
    vault.save(credential.clone(), NOW).unwrap();
    assert!(vault.get("cred-sintetico-1").is_some());
    assert_eq!(vault.count(), 1);
    assert_eq!(vault.len(), 1);
    assert!(!vault.is_empty());

    // Erros nunca carregam os segredos recebidos.
    let err = TotpCredential::from_secret("segredo-invalido-0189").unwrap_err();
    assert!(!err.to_string().contains("segredo-invalido-0189"));
    let err = TotpCredential::from_otpauth_uri(
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512",
    )
    .unwrap_err();
    assert!(!err.to_string().contains("JBSWY3DPEHPK3PXP"));
    assert!(!err.to_string().contains("SHA512"));
}

#[test]
fn cofre_selar_abrir_atualizar_remover_e_rotacionar() {
    let key = key();
    let credential = synthetic_credential("cred-sintetico-1");
    let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
    vault.save(credential.clone(), NOW).unwrap();

    // Salvar de novo atualiza updated_at e preserva created_at.
    let mut updated = credential.clone();
    updated.label = "Rótulo atualizado".into();
    vault.save(updated, LATER).unwrap();
    let stored = vault.get("cred-sintetico-1").unwrap();
    assert_eq!(stored.label, "Rótulo atualizado");
    assert_eq!(stored.created_at, NOW);
    assert_eq!(stored.updated_at, LATER);
    assert_eq!(vault.workspace_id(), WORKSPACE);

    let envelope = vault.seal(&key, LATER).unwrap();
    // Atalhos em bytes JSON (para o storage gravar atomicamente).
    let vault_bytes = vault.seal_bytes(&key, LATER).unwrap();
    let from_bytes = JudicialCredentialVault::open_bytes(&vault_bytes, &key, WORKSPACE).unwrap();
    assert_eq!(from_bytes.list_metadata(), vault.list_metadata());
    let record_bytes = seal_credential_record_bytes(&key, WORKSPACE, &credential, NOW).unwrap();
    let record_from_bytes = open_credential_record_bytes(&record_bytes, &key, WORKSPACE).unwrap();
    assert_eq!(record_from_bytes.id, credential.id);
    assert_eq!(
        JudicialCredentialEnvelope::from_json_str(&envelope.to_json_str().unwrap()).unwrap(),
        envelope
    );
    envelope.validate_header().unwrap();
    assert_eq!(envelope.version, 1);
    assert_eq!(envelope.schema, "atrium-judicial-credentials-v1");
    assert_eq!(envelope.algorithm, "aes-256-gcm");
    assert_eq!(envelope.workspace_id, WORKSPACE);
    assert_eq!(envelope.updated_at, LATER);
    assert!(envelope.record_id.is_none());
    assert_eq!(base64_decode(&envelope.encrypted.iv).unwrap().len(), 12);
    assert_eq!(base64_decode(&envelope.encrypted.tag).unwrap().len(), 16);

    // Cifra não contém segredos em claro e nonce novo por operação.
    let envelope_json = serde_json::to_string(&envelope).unwrap();
    for secret in [
        PFX_PASSWORD,
        RFC_SECRET_BASE32,
        base64_encode(PFX).as_str(),
        "PFX-SINTETICO",
    ] {
        assert!(!envelope_json.contains(secret));
    }
    let envelope_again = vault.seal(&key, LATER).unwrap();
    assert_ne!(envelope.encrypted.iv, envelope_again.encrypted.iv);
    assert_ne!(
        envelope.encrypted.ciphertext,
        envelope_again.encrypted.ciphertext
    );

    // Abre com a chave/workspace corretos e preserva os segredos.
    let opened = JudicialCredentialVault::open(&envelope, &key, WORKSPACE).unwrap();
    assert_eq!(opened.workspace_id(), WORKSPACE);
    assert_eq!(opened.list_metadata(), vault.list_metadata());
    let restored = opened.get("cred-sintetico-1").unwrap();
    assert_eq!(restored.label, "Rótulo atualizado");
    let cert = restored.certificate.as_ref().unwrap();
    assert_eq!(cert.pfx(), PFX);
    assert_eq!(cert.password(), PFX_PASSWORD);
    let totp = restored.totp.as_ref().unwrap();
    assert_eq!(totp.secret_base32(), RFC_SECRET_BASE32);

    // Chave errada e adulteração falham com o mesmo erro genérico.
    assert!(matches!(
        JudicialCredentialVault::open(&envelope, &other_key(), WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    let mut tampered = envelope.clone();
    let mut cipher = base64_decode(&tampered.encrypted.ciphertext).unwrap();
    cipher[0] ^= 0x01;
    tampered.encrypted.ciphertext = base64_encode(&cipher);
    assert!(matches!(
        JudicialCredentialVault::open(&tampered, &key, WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    let mut tampered_tag = envelope.clone();
    let mut tag = base64_decode(&tampered_tag.encrypted.tag).unwrap();
    tag[0] ^= 0x01;
    tampered_tag.encrypted.tag = base64_encode(&tag);
    assert!(matches!(
        JudicialCredentialVault::open(&tampered_tag, &key, WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    let mut bad_iv = envelope.clone();
    bad_iv.encrypted.iv = "curto".into();
    assert!(matches!(
        JudicialCredentialVault::open(&bad_iv, &key, WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));

    // Cofre de outro workspace é recusado com erro tipado, sem abrir.
    assert!(matches!(
        JudicialCredentialVault::open(&envelope, &key, OTHER_WORKSPACE),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ));
    assert_eq!(
        SecurityError::CredentialWorkspaceMismatch.status_code(),
        403
    );
    let mut changed_workspace = envelope.clone();
    changed_workspace.workspace_id = OTHER_WORKSPACE.into();
    assert!(matches!(
        JudicialCredentialVault::open(&changed_workspace, &key, OTHER_WORKSPACE),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ));

    // Cabeçalho adulterado/versão/schema/algoritmo são recusados.
    let mut changed_time = envelope.clone();
    changed_time.updated_at = "2027-01-01T00:00:00.000Z".into();
    assert!(matches!(
        JudicialCredentialVault::open(&changed_time, &key, WORKSPACE),
        Err(SecurityError::InvalidCredential(_))
    ));
    let mut wrong_version = envelope.clone();
    wrong_version.version = 2;
    assert!(matches!(
        JudicialCredentialVault::open(&wrong_version, &key, WORKSPACE),
        Err(SecurityError::UnsupportedEnvelopeVersion)
    ));
    let mut wrong_algorithm = envelope.clone();
    wrong_algorithm.algorithm = "aes-128-gcm".into();
    assert!(matches!(
        JudicialCredentialVault::open(&wrong_algorithm, &key, WORKSPACE),
        Err(SecurityError::UnsupportedAlgorithm)
    ));
    let mut wrong_schema = envelope.clone();
    wrong_schema.schema = "outro-schema".into();
    assert!(matches!(
        JudicialCredentialVault::open(&wrong_schema, &key, WORKSPACE),
        Err(SecurityError::InvalidCredential(_))
    ));

    // Remoção por id.
    let mut removable = opened;
    assert!(removable.remove("cred-sintetico-1"));
    assert!(!removable.remove("cred-sintetico-1"));
    assert!(removable.is_empty());

    // Rotação de chave: nova cifra, chave antiga não abre, nova abre.
    let rotated =
        reencrypt_credential_envelope(&envelope, &key, &other_key(), WORKSPACE, LATER).unwrap();
    assert_ne!(rotated.encrypted.iv, envelope.encrypted.iv);
    assert_ne!(rotated.encrypted.ciphertext, envelope.encrypted.ciphertext);
    assert_eq!(rotated.updated_at, LATER);
    assert!(matches!(
        JudicialCredentialVault::open(&rotated, &key, WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    let reopened = JudicialCredentialVault::open(&rotated, &other_key(), WORKSPACE).unwrap();
    assert_eq!(reopened.list_metadata(), vault.list_metadata());
    assert!(matches!(
        reencrypt_credential_envelope(&envelope, &key, &other_key(), OTHER_WORKSPACE, LATER),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ));
}

#[test]
fn registro_unico_e_envelope_json_e_arquivo_atomico() {
    let key = key();
    let credential = synthetic_credential("cred-sintetico-1");
    let envelope = seal_credential_record(&key, WORKSPACE, &credential, NOW).unwrap();
    assert_eq!(envelope.record_id.as_deref(), Some("cred-sintetico-1"));
    assert!(matches!(
        JudicialCredentialVault::open(&envelope, &key, WORKSPACE),
        Err(SecurityError::InvalidCredential(_))
    ));
    // S3: workspace errado tem precedência sobre o tipo cofre/registro.
    assert!(matches!(
        JudicialCredentialVault::open(&envelope, &key, OTHER_WORKSPACE),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ));
    let opened = open_credential_record(&envelope, &key, WORKSPACE).unwrap();
    assert_eq!(opened, credential);
    let opened_for =
        open_credential_record_for(&envelope, &key, WORKSPACE, "cred-sintetico-1").unwrap();
    assert_eq!(opened_for, credential);
    assert!(matches!(
        open_credential_record_for(&envelope, &key, WORKSPACE, "cred-outro"),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert!(matches!(
        open_credential_record(&envelope, &key, OTHER_WORKSPACE),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ));
    assert!(matches!(
        open_credential_record(&envelope, &other_key(), WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    // O envelope de cofre não abre como registro único.
    let vault_envelope = {
        let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
        vault.save(credential.clone(), NOW).unwrap();
        vault.seal(&key, NOW).unwrap()
    };
    assert!(matches!(
        open_credential_record(&vault_envelope, &key, WORKSPACE),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert!(matches!(
        open_credential_record(&vault_envelope, &key, OTHER_WORKSPACE),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ));

    // Rotação de chave de registro único.
    let rotated =
        reencrypt_credential_envelope(&envelope, &key, &other_key(), WORKSPACE, LATER).unwrap();
    assert_eq!(rotated.record_id.as_deref(), Some("cred-sintetico-1"));
    assert!(matches!(
        open_credential_record(&rotated, &key, WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    assert_eq!(
        open_credential_record(&rotated, &other_key(), WORKSPACE).unwrap(),
        credential
    );

    // JSON do envelope: ida e volta e recusas de workspace/campos ausentes.
    let json = String::from_utf8(envelope.to_json_bytes().unwrap()).unwrap();
    let parsed = JudicialCredentialEnvelope::from_json_str(&json).unwrap();
    assert_eq!(parsed, envelope);
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    value.as_object_mut().unwrap().remove("workspaceId");
    assert!(matches!(
        JudicialCredentialEnvelope::from_json_str(&value.to_string()),
        Err(SecurityError::InvalidCredential(_))
    ));
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    value["workspaceId"] = serde_json::json!("");
    assert!(matches!(
        JudicialCredentialEnvelope::from_json_str(&value.to_string()),
        Err(SecurityError::InvalidCredential(_))
    ));
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    value["encrypted"]["ciphertext"] = serde_json::json!("nao-e-base64!!!");
    let invalid_b64 = JudicialCredentialEnvelope::from_json_str(&value.to_string()).unwrap();
    assert!(matches!(
        open_credential_record(&invalid_b64, &key, WORKSPACE),
        Err(SecurityError::DecryptionFailed)
    ));
    assert!(JudicialCredentialEnvelope::from_json_str("{}").is_err());
    assert!(JudicialCredentialEnvelope::from_json_str("[]").is_err());

    // Escrita atômica 0600 + leitura do arquivo.
    let directory = tempdir().unwrap();
    let path = directory.path().join("judicial-credentials.json");
    save_credential_envelope_file(&path, &envelope).unwrap();
    let loaded = load_credential_envelope_file(&path).unwrap();
    assert_eq!(loaded, envelope);
    assert_eq!(
        open_credential_record(&loaded, &key, WORKSPACE).unwrap(),
        credential
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    let names: Vec<String> = std::fs::read_dir(directory.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(names, vec!["judicial-credentials.json".to_owned()]);
    // O arquivo não contém segredos em claro.
    let file_text = std::fs::read_to_string(&path).unwrap();
    for secret in [
        PFX_PASSWORD,
        RFC_SECRET_BASE32,
        base64_encode(PFX).as_str(),
        "PFX-SINTETICO",
    ] {
        assert!(!file_text.contains(secret));
    }
    // Arquivo inválido/ausente devolve erro tipado.
    let invalid_path = directory.path().join("invalido.json");
    std::fs::write(&invalid_path, "{nao-json").unwrap();
    assert!(matches!(
        load_credential_envelope_file(&invalid_path),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert!(matches!(
        load_credential_envelope_file(&directory.path().join("ausente.json")),
        Err(SecurityError::SecurityIo(_))
    ));

    // Id novo de credencial é válido e utilizável.
    let generated = generate_credential_id().unwrap();
    assert!(generated.starts_with("cred-"));
    assert!(generated.len() > 10);
    let mut input = NewJudicialCredential {
        id: generated.clone(),
        label: "Gerada".into(),
        portal: "eproc".into(),
        totp: Some(TotpCredential::from_secret(OTHER_TOTP_SECRET).unwrap()),
        created_at: NOW.into(),
        updated_at: NOW.into(),
        ..NewJudicialCredential::default()
    };
    let generated_credential = JudicialCredential::create(input.clone()).unwrap();
    assert_eq!(generated_credential.id, generated);
    input.id = "id/invalido".into();
    assert!(JudicialCredential::create(input).is_err());
}

#[test]
fn totp_uri_builder_parser_e_qr() {
    let uri = build_otpauth_uri("ATRIUM", "ana.sintetica", RFC_SECRET_BASE32).unwrap();
    assert_eq!(
        uri,
        format!(
            "otpauth://totp/ATRIUM%3Aana.sintetica?secret={RFC_SECRET_BASE32}&issuer=ATRIUM&algorithm=SHA1&digits=6&period=30"
        )
    );
    let parsed = parse_otpauth_uri(&uri).unwrap();
    assert_eq!(parsed.issuer(), Some("ATRIUM"));
    assert_eq!(parsed.account(), "ana.sintetica");
    assert_eq!(parsed.label(), "ATRIUM:ana.sintetica");
    assert_eq!(parsed.secret_base32(), RFC_SECRET_BASE32);
    assert_eq!(parsed.secret().expose_secret(), RFC_SECRET_BASE32);
    assert_eq!(parsed.to_uri().unwrap(), uri);

    // Normalização: esquema/tipo caixa alta, algorithm caixa baixa, segredo
    // com espaços/hífen/minúsculas e emissor derivado do rótulo.
    let loose = format!(
        "OTPAUTH://TOTP/ATRIUM:ana.sintetica?secret={}&issuer=ATRIUM&algorithm=sha1&digits=6&period=30",
        RFC_SECRET_BASE32.to_lowercase()
    );
    let normalized = parse_otpauth_uri(&loose).unwrap();
    assert_eq!(normalized.to_uri().unwrap(), uri);
    let derived = parse_otpauth_uri(&format!(
        "otpauth://totp/ATRIUM%3Aana?secret={}",
        RFC_SECRET_BASE32
    ))
    .unwrap();
    assert_eq!(derived.issuer(), Some("ATRIUM"));
    assert_eq!(derived.account(), "ana");
    let no_issuer = parse_otpauth_uri(&format!(
        "otpauth://totp/ana%20sintetica?secret={RFC_SECRET_BASE32}"
    ))
    .unwrap();
    assert_eq!(no_issuer.issuer(), None);
    assert_eq!(no_issuer.account(), "ana sintetica");
    assert!(no_issuer
        .to_uri()
        .unwrap()
        .starts_with("otpauth://totp/ana%20sintetica?secret="));
    let secret_spaced = format!(
        "  {}-{}  ",
        &RFC_SECRET_BASE32[..16],
        &RFC_SECRET_BASE32[16..]
    );
    assert_eq!(
        TotpCredential::from_secret(&secret_spaced)
            .unwrap()
            .secret_base32(),
        RFC_SECRET_BASE32
    );
    // Unicode na conta é codificado em percentual e volta igual.
    let unicode_uri = build_otpauth_uri("ATRIUM", "joão.sintético", RFC_SECRET_BASE32).unwrap();
    assert!(unicode_uri.contains("jo%C3%A3o.sint%C3%A9tico"));
    assert_eq!(
        parse_otpauth_uri(&unicode_uri).unwrap().account(),
        "joão.sintético"
    );

    // Recusas de parâmetros desconhecidos/inseguros e formatos inválidos.
    let invalid_uris = [
        "",
        "https://exemplo.invalid/otpauth",
        "otpauth://hotp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/ATRIUM:ana?algorithm=SHA1&digits=6&period=30",
        "otpauth://totp/ATRIUM:ana?secret=",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&issuer=ATRIUM&issuer=ATRIUM",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&algorithm=SHA256",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&digits=8",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&digits=abc",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&period=60",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&foo=bar",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&issuer=OUTRO",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ#frag",
        "otpauth://totp/ATRIUM:ana?secret=%ZZ",
        "otpauth://totp/?secret=GEZDGNBVGY3TQOJQ",
        "otpauth://totp/ATRIUM:ana?secret=!!!",
        "otpauth://totp/ATRIUM:ana?secret=GEZDGNBVGY3TQOJQ&issuer=",
    ];
    for invalid in invalid_uris {
        assert!(
            parse_otpauth_uri(invalid).is_err(),
            "deveria recusar URI {invalid}"
        );
    }
    assert!(parse_otpauth_uri(&format!(
        "otpauth://totp/ATRIUM:ana?secret={RFC_SECRET_BASE32}&pad={}",
        "x".repeat(5000)
    ))
    .is_err());
    assert!(build_otpauth_uri("", "ana", RFC_SECRET_BASE32).is_err());
    assert!(build_otpauth_uri("ATRIUM", "", RFC_SECRET_BASE32).is_err());
    assert!(build_otpauth_uri("AT:RIUM", "ana", RFC_SECRET_BASE32).is_err());
    assert!(build_otpauth_uri("ATRIUM", "ana", "!!!").is_err());

    // Integração com totp RFC 6238 (SHA-1, 6 dígitos) e anti-replay.
    let credential = TotpCredential::from_otpauth_uri(&uri).unwrap();
    let now_ms = 59_000; // passo 1 (1_111_111_109 / 30 etc.; 59 s => 287082)
    assert_eq!(credential.generate_code(now_ms).unwrap(), "287082");
    assert_eq!(
        parse_otpauth_uri(&uri).unwrap().secret_base32(),
        RFC_SECRET_BASE32
    );
    let mut guard = TotpReplayGuard::default();
    assert_eq!(
        credential
            .verify_and_consume(&mut guard, "287082", now_ms)
            .unwrap(),
        1
    );
    assert!(credential
        .verify_and_consume(&mut guard, "287082", now_ms)
        .is_err());
    assert!(!credential.check(&guard, "287082", now_ms));
    assert_eq!(
        TotpUri::new("ATRIUM", "ana", RFC_SECRET_BASE32)
            .unwrap()
            .secret_base32(),
        RFC_SECRET_BASE32
    );

    // Payload de QR colado: URI, base32 direto e migração inválida (campo protobuf 0).
    let from_uri = parse_totp_qr_payload(&uri).unwrap();
    assert_eq!(from_uri.secret_base32(), RFC_SECRET_BASE32);
    assert!(from_uri.otpauth_uri().is_some());
    let raw = parse_totp_qr_payload(OTHER_TOTP_SECRET).unwrap();
    assert_eq!(raw.secret_base32(), OTHER_TOTP_SECRET);
    assert!(raw.otpauth_uri().is_none());
    assert!(parse_totp_qr_payload("otpauth-migration://offline?data=AAAA").is_err());
    // S5: detecção de migração sem diferenciar maiúsculas/minúsculas.
    let migration_err = parse_totp_qr_payload("OTPAUTH-MIGRATION://offline?data=AAAA").unwrap_err();
    assert!(migration_err.to_string().contains("migração"));
    assert!(
        parse_totp_qr_payload("OtPaUtH-MiGrAtIoN://offline?data=AAAA")
            .unwrap_err()
            .to_string()
            .contains("migração")
    );

    // QR SVG puro em Rust: sem segredo em claro, XML/SVG válido e limites.
    let svg = render_totp_qr_svg(&uri).unwrap();
    assert!(svg.starts_with("<?xml"));
    assert!(svg.contains("<svg xmlns=\"http://www.w3.org/2000/svg\""));
    assert!(svg.ends_with("</svg>"));
    assert!(!svg.contains(RFC_SECRET_BASE32));
    assert!(!svg.contains("ATRIUM"));
    assert!(
        render_totp_secret_qr_svg("ATRIUM", "ana.sintetica", RFC_SECRET_BASE32)
            .unwrap()
            .starts_with("<?xml")
    );
    assert!(parsed.qr_svg().unwrap().contains("<svg"));
    assert!(credential.qr_svg().unwrap().contains("<svg"));
    assert!(raw.qr_svg().is_err());
    assert!(raw.qr_svg_for("ATRIUM", "outra").unwrap().contains("<svg"));
    assert!(render_qr_svg("payload sintetico").unwrap().contains("<svg"));
    assert!(render_qr_svg("").is_err());
    assert!(render_qr_svg("linha\nquebrada").is_err());
    assert!(render_qr_svg(&"x".repeat(5000)).is_err());
}

#[test]
fn limite_de_128_credenciais_recusa_insercao_e_permite_atualizacao() {
    let key = key();
    let mut vault = JudicialCredentialVault::new(WORKSPACE).unwrap();
    let base = synthetic_credential("cred-000");
    for index in 0..MAX_CREDENTIALS_PER_VAULT {
        let id = format!("cred-{index:03}");
        let mut credential = base.clone();
        credential.id = id.clone();
        credential.label = format!("Credencial {index}");
        credential.created_at = NOW.to_owned();
        credential.updated_at = NOW.to_owned();
        vault.save(credential, NOW).unwrap();
    }
    assert_eq!(vault.count(), MAX_CREDENTIALS_PER_VAULT);

    // 129ª com created_at vazio: o limite é conferido antes de preencher a data.
    let mut over_cap_empty = base.clone();
    over_cap_empty.id = "cred-129-empty".into();
    over_cap_empty.created_at.clear();
    over_cap_empty.updated_at.clear();
    let err = vault.save(over_cap_empty, LATER).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidCredential(_)));
    assert!(err.to_string().contains("limite"));
    assert_eq!(vault.count(), MAX_CREDENTIALS_PER_VAULT);

    // 129ª com created_at preenchido: também recusada.
    let mut over_cap_filled = base.clone();
    over_cap_filled.id = "cred-129-filled".into();
    over_cap_filled.created_at = NOW.into();
    assert!(matches!(
        vault.save(over_cap_filled, LATER),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert_eq!(vault.count(), MAX_CREDENTIALS_PER_VAULT);
    assert!(vault.get("cred-129-empty").is_none());
    assert!(vault.get("cred-129-filled").is_none());

    // Atualização de existente no teto continua permitida e preserva created_at.
    let mut update = base.clone();
    update.id = "cred-000".into();
    update.label = "Atualizada no teto".into();
    update.created_at = "2020-01-01T00:00:00.000Z".into();
    vault.save(update, LATER).unwrap();
    assert_eq!(vault.count(), MAX_CREDENTIALS_PER_VAULT);
    let updated = vault.get("cred-000").unwrap();
    assert_eq!(updated.label, "Atualizada no teto");
    assert_eq!(updated.created_at, NOW);
    assert_eq!(updated.updated_at, LATER);

    // O cofre no teto continua selável e reabrível (nada de estado inválido).
    let envelope = vault.seal(&key, LATER).unwrap();
    let reopened = JudicialCredentialVault::open(&envelope, &key, WORKSPACE).unwrap();
    assert_eq!(reopened.count(), MAX_CREDENTIALS_PER_VAULT);
    assert_eq!(
        reopened.get("cred-000").unwrap().label,
        "Atualizada no teto"
    );
}

#[test]
fn json_invalido_apos_decifragem_retorna_invalid_credential() {
    let key = key();
    // Cabeçalho válido + payload autenticado pela chave, mas texto não-JSON.
    let invalid_plaintext_envelope = JudicialCredentialEnvelope {
        version: CREDENTIAL_ENVELOPE_VERSION,
        schema: CREDENTIAL_SCHEMA.to_owned(),
        algorithm: "aes-256-gcm".to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        updated_at: NOW.to_owned(),
        record_id: None,
        encrypted: encrypt_bytes(&key, b"{nao-json-sintetico").unwrap(),
    };
    invalid_plaintext_envelope.validate_header().unwrap();
    let err =
        JudicialCredentialVault::open(&invalid_plaintext_envelope, &key, WORKSPACE).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidCredential(_)));
    assert!(!err.to_string().contains("nao-json-sintetico"));
    assert_eq!(err.status_code(), 400);

    // Mesmo caso no envelope de registro único.
    let invalid_record_envelope = JudicialCredentialEnvelope {
        record_id: Some("cred-1".into()),
        ..invalid_plaintext_envelope
    };
    let err = open_credential_record(&invalid_record_envelope, &key, WORKSPACE).unwrap_err();
    assert!(matches!(err, SecurityError::InvalidCredential(_)));

    // JSON válido porém estruturalmente incompatível também é InvalidCredential.
    let structurally_invalid = JudicialCredentialEnvelope {
        version: CREDENTIAL_ENVELOPE_VERSION,
        schema: CREDENTIAL_SCHEMA.to_owned(),
        algorithm: "aes-256-gcm".to_owned(),
        workspace_id: WORKSPACE.to_owned(),
        updated_at: NOW.to_owned(),
        record_id: None,
        encrypted: encrypt_bytes(&key, b"{\"outro\":true}").unwrap(),
    };
    assert!(matches!(
        JudicialCredentialVault::open(&structurally_invalid, &key, WORKSPACE),
        Err(SecurityError::InvalidCredential(_))
    ));

    // JSON inválido do próprio envelope (antes de decifrar) é InvalidCredential.
    assert!(matches!(
        JudicialCredentialEnvelope::from_json_str("{nao-json-sintetico"),
        Err(SecurityError::InvalidCredential(_))
    ));
    assert!(matches!(
        JudicialCredentialEnvelope::from_json_bytes(b"not-json"),
        Err(SecurityError::InvalidCredential(_))
    ));
}
