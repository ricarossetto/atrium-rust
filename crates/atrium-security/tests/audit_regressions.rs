//! Testes de regressão sintéticos para os achados de auditoria em `atrium-security`
//! (`B-1`, `B-2`, `B-3`, `B-4`, `I-1`, `I-5`, `I-6`, `I-8`, `S-2`, `S-3`, `S-7`, `S-8`).

use std::fs;

use atrium_security::{
    clear_cookie_header, create_encrypted_backup, decrypt_bytes_zeroizing,
    decrypt_encrypted_backup, decrypt_text_zeroizing, encrypt_bytes, encrypt_text,
    factory_reset_key, load_login_attempts_from_security_file, login_keys, mfa_key,
    open_credential_record_bytes, password_change_key, save_login_attempts_to_security_file,
    seal_credential_record_bytes, seal_sessions_snapshot, session_cookie_header, setup_key,
    sha256_base64url, sign_setup_token, trusted_device_cookie_header,
    validate_senda_compatible_json, verify_setup_token, BackupMetadata, CertificateCredential,
    CertificateMetadata, EncryptedBackup, EncryptionKey, JudicialCredential,
    JudicialCredentialVault, LoginAttempts, NewJudicialCredential, NewSession, ScryptParams,
    SecurityError, Session, SessionStore, SetupTokenPayload, TotpCredential,
    ENCRYPTED_BACKUP_FORMAT_V1, ENCRYPTED_BACKUP_FORMAT_V2, LOGIN_ATTEMPT_MAX_ENTRIES,
    LOGIN_BLOCK_MS, LOGIN_MAX_BLOCK_MS, LOGIN_WINDOW_MS, MAX_SECURITY_FILE_BYTES,
    MAX_SETUP_TOKEN_BYTES, MAX_SNAPSHOT_SESSIONS, SESSION_MAX_AGE_MS,
};
#[cfg(unix)]
use atrium_security::{
    instance_lock_path, instance_takeover_path, load_credential_envelope_file,
    save_credential_envelope_file, InstanceLock,
};
use tempfile::tempdir;

fn test_key() -> EncryptionKey {
    EncryptionKey::from_bytes([0x42; 32])
}

#[test]
fn b1_active_lockout_not_erased_and_progressive_strikes_persist() {
    let mut attempts = LoginAttempts::new();
    let key = "attempt:198.51.100.10:ana";
    let t0 = 1_700_000_000_000u64;

    // 5 falhas -> bloqueio inicial de 15 min (strike 1).
    for i in 0..5 {
        attempts.register_login_attempt(key, t0 + i * 100);
    }
    let first_block_until = attempts.get(key).unwrap().blocked_until;
    assert_eq!(first_block_until, t0 + 400 + LOGIN_BLOCK_MS);
    assert_eq!(attempts.get(key).unwrap().strikes, 1);

    // Nova falha durante o bloqueio NÃO pode zerar `blocked_until`.
    attempts.register_login_attempt(key, t0 + 5_000);
    assert!(attempts.is_blocked(key, t0 + 5_000));
    assert_eq!(attempts.get(key).unwrap().blocked_until, first_block_until);
    assert!(matches!(
        attempts.assert_allowed(key, t0 + 5_000),
        Err(SecurityError::Throttled { .. })
    ));

    // Fluxo limpo de escalonamento progressivo pós-desbloqueio (15m -> 30m -> 60m).
    let mut prog = LoginAttempts::new();
    let pkey = "attempt:198.51.100.11:bia";
    for i in 0..5 {
        prog.register_login_attempt(pkey, t0 + i * 100);
    }
    let first_until = prog.get(pkey).unwrap().blocked_until;
    assert_eq!(first_until, t0 + 400 + LOGIN_BLOCK_MS);
    // Ao vencer o bloqueio, o acesso libera mas strikes=1 sobrevive.
    assert!(prog.assert_allowed(pkey, first_until).is_ok());
    assert_eq!(prog.get(pkey).unwrap().strikes, 1);

    // Reincidência dentro da janela pós-desbloqueio dobra para 30 min (strike 2).
    let mut t1 = first_until + 1_000;
    for _ in 0..5 {
        prog.register_login_attempt(pkey, t1);
        t1 += 100;
    }
    let second_rec = prog.get(pkey).unwrap();
    assert_eq!(second_rec.strikes, 2);
    assert_eq!(second_rec.blocked_until, (t1 - 100) + LOGIN_BLOCK_MS * 2);

    // Nova reincidência após o 2º bloqueio dobra para 60 min (teto LOGIN_MAX_BLOCK_MS).
    let t2 = second_rec.blocked_until;
    assert!(prog.assert_allowed(pkey, t2).is_ok());
    for _ in 0..5 {
        prog.register_login_attempt(pkey, t2);
    }
    let third_rec = prog.get(pkey).unwrap();
    assert_eq!(third_rec.strikes, 3);
    assert_eq!(third_rec.blocked_until, t2 + LOGIN_MAX_BLOCK_MS);

    // Após blocked_until + LOGIN_WINDOW_MS sem reincidência, a entrada é podada.
    let after_all = third_rec.blocked_until + LOGIN_WINDOW_MS;
    assert!(prog.assert_allowed(pkey, after_all).is_ok());
    assert!(prog.is_empty());
}

#[test]
fn b2_prune_enforces_max_entries_without_evicting_active_blocks() {
    let mut attempts = LoginAttempts::new();
    let now = 1_700_000_000_000u64;

    // Cria 10 chaves com bloqueio ativo.
    let mut blocked_keys = Vec::new();
    for i in 0..10 {
        let key = format!("attempt:198.51.100.{i}:bloqueado{i}");
        for _ in 0..5 {
            attempts.register_login_attempt(&key, now);
        }
        assert!(attempts.is_blocked(&key, now));
        blocked_keys.push(key);
    }

    // Injeta chuva de chaves não bloqueadas acima de LOGIN_ATTEMPT_MAX_ENTRIES.
    for i in 0..(LOGIN_ATTEMPT_MAX_ENTRIES + 400) {
        let key = format!("attempt:203.0.113.1:spray{i}");
        attempts.register_login_attempt(&key, now + 10);
    }

    assert!(
        attempts.len() <= LOGIN_ATTEMPT_MAX_ENTRIES,
        "teto anti-DoS violado: len={}",
        attempts.len()
    );
    for key in &blocked_keys {
        assert!(
            attempts.is_blocked(key, now + 10),
            "chave bloqueada {key} foi evictada indevidamente"
        );
    }
}

#[test]
fn b2_security_json_enforces_4mib_read_write_limit() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("security.json");
    let limit = MAX_SECURITY_FILE_BYTES;
    assert_eq!(limit, 4 * 1024 * 1024);
    let now = 1_700_000_000_000u64;

    fs::write(&file, vec![b'a'; limit + 1]).unwrap();
    assert!(load_login_attempts_from_security_file(&file, now).is_err());
    assert!(save_login_attempts_to_security_file(&file, &LoginAttempts::new()).is_err());

    let mut exact = String::with_capacity(limit);
    exact.push_str("{\"pad\":\"");
    exact.push_str(&"a".repeat(limit - 10));
    exact.push_str("\"}");
    assert_eq!(exact.len(), limit);
    fs::write(&file, &exact).unwrap();
    let (attempts, changed) = load_login_attempts_from_security_file(&file, now).unwrap();
    assert!(attempts.is_empty());
    assert!(!changed);

    let mut attempts = LoginAttempts::new();
    attempts.record_failure("attempt:198.51.100.12:ana", now);
    assert!(matches!(
        save_login_attempts_to_security_file(&file, &attempts),
        Err(SecurityError::InvalidInput(_))
    ));
    assert_eq!(fs::read(&file).unwrap().len(), limit);
}

#[test]
fn b3_backup_v2_authenticates_workspace_id_against_tampering_and_downgrade() {
    let key = test_key();
    let plaintext = br#"{"schemaVersion":12,"settings":{"officeName":"Origem"}}"#;
    let backup = create_encrypted_backup(
        &key,
        plaintext,
        BackupMetadata {
            created_at: "2026-01-01T00:00:00.000Z".into(),
            created_by: "auditoria".into(),
            app_version: "3.5.1".into(),
            workspace_id: "ws-origem".into(),
            purpose: None,
            source_revision: None,
        },
    )
    .unwrap();
    assert_eq!(backup.format, ENCRYPTED_BACKUP_FORMAT_V2);
    assert_eq!(
        decrypt_encrypted_backup(&key, &backup, Some("ws-origem")).unwrap(),
        plaintext
    );

    // Ataque 1: reetiquetar workspaceId para ws-destino no JSON mantendo v2.
    let mut tampered = backup.clone();
    tampered.workspace_id = "ws-destino".into();
    let tampered_json = serde_json::to_string(&tampered).unwrap();
    let parsed = EncryptedBackup::parse_json(&tampered_json).unwrap();
    assert!(decrypt_encrypted_backup(&key, &parsed, Some("ws-destino")).is_err());

    // Ataque 2: downgrade de formato v2 -> v1 + troca de workspaceId.
    let mut downgraded = backup.clone();
    downgraded.format = ENCRYPTED_BACKUP_FORMAT_V1.into();
    downgraded.workspace_id = "ws-destino".into();
    let downgraded_json = serde_json::to_string(&downgraded).unwrap();
    let parsed_downgraded = EncryptedBackup::parse_json(&downgraded_json).unwrap();
    assert!(decrypt_encrypted_backup(&key, &parsed_downgraded, Some("ws-destino")).is_err());

    // Compatibilidade retroativa: backup legado v1 autêntico continua abrindo.
    let legacy_v1 = EncryptedBackup {
        format: ENCRYPTED_BACKUP_FORMAT_V1.into(),
        created_at: "2026-01-01T00:00:00.000Z".into(),
        created_by: "senda".into(),
        app_version: "3.5.1".into(),
        workspace_id: "ws-origem".into(),
        purpose: None,
        source_revision: None,
        encrypted_state: encrypt_bytes(&key, plaintext).unwrap(),
        checksum: None,
    };
    assert_eq!(
        decrypt_encrypted_backup(&key, &legacy_v1, Some("ws-origem")).unwrap(),
        plaintext
    );
}

#[test]
fn i5_throttle_keys_normalize_username_and_ipv6() {
    assert_eq!(
        mfa_key("  Maria ", Some("2001:DB8:0:0::1")),
        mfa_key("maria", Some("2001:db8::1"))
    );
    assert_eq!(
        factory_reset_key("  Maria ", Some("2001:DB8:0:0::1")),
        factory_reset_key("maria", Some("2001:db8::1"))
    );
    assert_eq!(
        password_change_key("  Maria ", Some("2001:DB8:0:0::1")),
        password_change_key("maria", Some("2001:db8::1"))
    );
    assert_eq!(
        login_keys(Some("2001:DB8:0:0::1"), "  Maria "),
        login_keys(Some("2001:db8::1"), "maria")
    );
    assert_eq!(
        setup_key(Some("2001:DB8:0:0::1")),
        setup_key(Some("2001:db8::1"))
    );
}

#[test]
fn i6_setup_token_enforces_secret_len_size_cap_and_strict_purpose() {
    let now = 1_700_000_000_000u64;
    let payload = SetupTokenPayload {
        nonce: "nonce-123".into(),
        expires_at_ms: now + 60_000,
        purpose: Some("register".into()),
    };
    // Chave vazia ou curta deve ser rejeitada.
    assert!(matches!(
        sign_setup_token(b"", &payload),
        Err(SecurityError::InvalidSessionSecret)
    ));
    assert!(matches!(
        sign_setup_token(b"curta-demais", &payload),
        Err(SecurityError::InvalidSessionSecret)
    ));
    assert!(!verify_setup_token(
        b"",
        "a.b",
        "nonce-123",
        now + 60_000,
        Some("register"),
        now
    ));

    let secret = [0x55u8; 32];
    // Purpose vazio ("") rejeitado na assinatura.
    let empty_purpose = SetupTokenPayload {
        nonce: "nonce-123".into(),
        expires_at_ms: now + 60_000,
        purpose: Some(String::new()),
    };
    assert!(sign_setup_token(&secret, &empty_purpose).is_err());

    let token = sign_setup_token(&secret, &payload).unwrap();
    // Aceita apenas purpose exato.
    assert!(verify_setup_token(
        &secret,
        &token,
        "nonce-123",
        now + 60_000,
        Some("register"),
        now
    ));
    // Rejeita quando expected_purpose é None ou Some("").
    assert!(!verify_setup_token(
        &secret,
        &token,
        "nonce-123",
        now + 60_000,
        None,
        now
    ));
    assert!(!verify_setup_token(
        &secret,
        &token,
        "nonce-123",
        now + 60_000,
        Some(""),
        now
    ));

    // Token acima de MAX_SETUP_TOKEN_BYTES rejeitado antes de decodificar.
    let huge = format!("{}.{}", "a".repeat(MAX_SETUP_TOKEN_BYTES), "b");
    assert!(!verify_setup_token(
        &secret,
        &huge,
        "nonce-123",
        now + 60_000,
        Some("register"),
        now
    ));
}

#[test]
fn i8_session_revocation_case_insensitive_and_snapshot_prunes_expired() {
    let mut store = SessionStore::new();
    let now = 1_700_000_000_000u64;
    let created = store
        .create(
            NewSession {
                user_id: "usr-1".into(),
                username: "  Maria ".into(),
                role: "admin".into(),
                office_role_id: "office_principal".into(),
                workspace_id: "ws-default".into(),
                ..NewSession::default()
            },
            now,
        )
        .unwrap();
    assert_eq!(created.session.username, "maria");
    assert_eq!(
        store.revoke_all_for_user_in_workspace("ws-default", "MARIA", None),
        1
    );
    assert!(store.is_empty());

    // Acúmulo de sessões expiradas acima de 4 * MAX_SNAPSHOT_SESSIONS não pode
    // impedir `seal_sessions_snapshot` de selar as sessões ativas restantes.
    // Injeta as sessões diretamente via `restore_snapshot` no instante antigo
    // (sem `SessionStore::create`/`cleanup`), de modo que o filtro pré-teto de
    // `seal_sessions_snapshot` seja o único responsável por descartá-las.
    let key = test_key();
    let mut large_store = SessionStore::new();
    let old_time = 1_600_000_000_000u64;
    let mut expired_entries = Vec::new();
    for i in 0..(MAX_SNAPSHOT_SESSIONS * 4 + 25) {
        let session = Session {
            user_id: format!("exp-{i}"),
            username: format!("user{i}"),
            role: "member".into(),
            office_role_id: "office_member".into(),
            workspace_id: "ws-default".into(),
            permissions: Vec::new(),
            is_principal: false,
            team_ids: Vec::new(),
            csrf_token: "csrf-token-sintetico".into(),
            created_at_ms: old_time,
            last_seen_at_ms: old_time,
            expires_at_ms: old_time + SESSION_MAX_AGE_MS,
            mfa_verified: false,
            trusted_device: false,
            step_up_at_ms: None,
        };
        expired_entries.push((
            sha256_base64url(format!("token-exp-{i}").as_bytes()),
            session,
        ));
    }
    assert_eq!(
        large_store.restore_snapshot(expired_entries, old_time),
        MAX_SNAPSHOT_SESSIONS * 4 + 25
    );
    let active_entries = (0..2)
        .map(|i| {
            let session = Session {
                user_id: format!("act-{i}"),
                username: format!("ativo{i}"),
                role: "member".into(),
                office_role_id: "office_member".into(),
                workspace_id: "ws-default".into(),
                permissions: Vec::new(),
                is_principal: false,
                team_ids: Vec::new(),
                csrf_token: "csrf-token-sintetico".into(),
                created_at_ms: now,
                last_seen_at_ms: now,
                expires_at_ms: now + SESSION_MAX_AGE_MS,
                mfa_verified: false,
                trusted_device: false,
                step_up_at_ms: None,
            };
            (
                sha256_base64url(format!("token-act-{i}").as_bytes()),
                session,
            )
        })
        .collect();
    assert_eq!(large_store.restore_snapshot(active_entries, now), 2);
    assert!(large_store.len() > MAX_SNAPSHOT_SESSIONS * 4);
    let env = seal_sessions_snapshot(&key, "ws-default", &large_store, &[], now).unwrap();
    assert_eq!(env.session_count, 2);
}

#[test]
fn s2_reject_negative_zero_and_zeroizing_decrypt() {
    assert!(validate_senda_compatible_json(br#"{"x":-0}"#).is_err());
    assert!(validate_senda_compatible_json(br#"{"x":0}"#).is_ok());

    let key = test_key();
    let payload = encrypt_text(&key, "segredo-sintetico").unwrap();
    let plain_bytes = decrypt_bytes_zeroizing(&key, &payload).unwrap();
    assert_eq!(plain_bytes.as_slice(), b"segredo-sintetico");
    let plain_text = decrypt_text_zeroizing(&key, &payload).unwrap();
    assert_eq!(plain_text.as_str(), "segredo-sintetico");
}

#[test]
fn s3_credential_vault_workspace_mismatch_precedes_header_validation() {
    let key = test_key();
    // PFX inválido descarta senha sem erro inesperado.
    assert!(CertificateCredential::new(Vec::<u8>::new(), "senha-secreta").is_err());

    let vault = JudicialCredentialVault::new("ws-origem").unwrap();
    let mut envelope = vault.seal(&key, "2026-01-01T00:00:00.000Z").unwrap();
    // Corrompe updated_at além de ter workspace diferente.
    envelope.updated_at = "data-invalida".into();
    let bytes = serde_json::to_vec(&envelope).unwrap();
    let err = JudicialCredentialVault::open_bytes(&bytes, &key, "ws-destino").unwrap_err();
    assert!(matches!(err, SecurityError::CredentialWorkspaceMismatch));

    // Precedência também em `open_credential_record_bytes`: workspace divergente
    // vence cabeçalho inválido (`updatedAt` corrompido).
    let credential = JudicialCredential::create(NewJudicialCredential {
        id: "cred-s3-sintetico".into(),
        label: "Credencial S3".into(),
        portal: "TJRS".into(),
        oab_number: String::new(),
        oab_uf: String::new(),
        holder_name: None,
        certificate: None,
        totp: Some(TotpCredential::from_secret("JBSWY3DPEHPK3PXP").unwrap()),
        metadata: CertificateMetadata {
            algorithm: None,
            not_before: None,
            not_after: None,
            holder_masked: None,
            issuer: None,
            fingerprint_sha256_masked: None,
            has_private_key: None,
        },
        created_at: "2026-01-01T00:00:00.000Z".into(),
        updated_at: "2026-01-01T00:00:00.000Z".into(),
    })
    .unwrap();
    let record_bytes =
        seal_credential_record_bytes(&key, "ws-origem", &credential, "2026-01-01T00:00:00.000Z")
            .unwrap();
    let mut record_value: serde_json::Value = serde_json::from_slice(&record_bytes).unwrap();
    record_value["updatedAt"] = serde_json::json!("data-invalida");
    let corrupt_record = serde_json::to_vec(&record_value).unwrap();
    let err = open_credential_record_bytes(&corrupt_record, &key, "ws-destino").unwrap_err();
    assert!(matches!(err, SecurityError::CredentialWorkspaceMismatch));
}

#[test]
fn s7_cookie_headers_strip_crlf_and_semicolon() {
    let h1 = session_cookie_header("tok\r\nSet-Cookie: evil=1;Domain=x", true);
    assert!(!h1.contains('\r') && !h1.contains('\n'));
    assert!(h1.contains("=tokSet-Cookie: evil=1Domain=x; HttpOnly;"));

    let h2 = clear_cookie_header("name;bad\r\n", false);
    assert!(!h2.contains('\r') && !h2.contains('\n'));
    assert!(h2.starts_with("namebad=; HttpOnly;"));

    let h3 = trusted_device_cookie_header("dev;\r\nX-Injected: 1", true);
    assert!(!h3.contains('\r') && !h3.contains('\n'));
    assert!(h3.contains("=devX-Injected: 1; HttpOnly;"));
}

#[test]
fn s8_scrypt_params_rejects_excessive_parallelism() {
    assert!(ScryptParams::new(15, 8, 1, 64).is_ok());
    assert!(ScryptParams::new(15, 8, 2, 64).is_ok());
    // 128 * 32768 * 8 * 3 = 96 MiB > 64 MiB -> rejeitado.
    assert!(ScryptParams::new(15, 8, 3, 64).is_err());
    // p > 16 -> rejeitado mesmo com N pequeno.
    assert!(ScryptParams::new(10, 8, 17, 64).is_err());
}

#[cfg(unix)]
#[test]
fn i1_security_files_reject_symlinks_and_set_private_permissions() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = tempdir().unwrap();
    let real_file = dir.path().join("real.json");
    std::fs::write(&real_file, "{}").unwrap();
    let link_file = dir.path().join("link-security.json");
    symlink(&real_file, &link_file).unwrap();

    // throttle.rs recusa symlink na leitura e gravação.
    assert!(load_login_attempts_from_security_file(&link_file, 1_700_000_000_000).is_err());
    assert!(save_login_attempts_to_security_file(&link_file, &LoginAttempts::new()).is_err());

    // Diretório pai criado recebe permissão 0700 e arquivo 0600.
    let nested_sec = dir.path().join("nested-sec").join("security.json");
    save_login_attempts_to_security_file(&nested_sec, &LoginAttempts::new()).unwrap();
    let dir_mode = std::fs::metadata(nested_sec.parent().unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let file_mode = std::fs::metadata(&nested_sec).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    // judicial_credentials.rs recusa symlink na leitura e gravação.
    let key = test_key();
    let vault = JudicialCredentialVault::new("ws-default").unwrap();
    let env = vault.seal(&key, "2026-01-01T00:00:00.000Z").unwrap();
    let link_cred = dir.path().join("link-cred.json");
    symlink(&real_file, &link_cred).unwrap();
    assert!(load_credential_envelope_file(&link_cred).is_err());
    assert!(save_credential_envelope_file(&link_cred, &env).is_err());

    // InstanceLock recusa symlink no arquivo de trava em /tmp mesmo quando o
    // alvo contém o PID vivo deste processo (baseline seguia o link e retornava
    // InstanceLocked); a recusa deve vir da checagem anti-symlink sem tocar no
    // link nem no alvo.
    let lock_data_dir = dir.path().join("lock-target");
    std::fs::create_dir_all(&lock_data_dir).unwrap();
    let lock_path = instance_lock_path(&lock_data_dir);
    let takeover_path = instance_takeover_path(&lock_data_dir);
    let _ = std::fs::remove_file(&lock_path);
    let _ = std::fs::remove_dir(&takeover_path);
    let pid_target = dir.path().join("real-lock-pid.txt");
    let pid_text = format!("{}\n", std::process::id());
    std::fs::write(&pid_target, &pid_text).unwrap();
    symlink(&pid_target, &lock_path).unwrap();
    let res = InstanceLock::acquire(&lock_data_dir);
    let metadata = std::fs::symlink_metadata(&lock_path).unwrap();
    assert!(metadata.file_type().is_symlink());
    assert_eq!(std::fs::read_link(&lock_path).unwrap(), pid_target);
    assert_eq!(std::fs::read_to_string(&pid_target).unwrap(), pid_text);
    assert!(!takeover_path.exists());
    assert!(
        matches!(&res, Err(SecurityError::InstanceLockUnverifiable)),
        "esperava recusa anti-symlink (InstanceLockUnverifiable), veio: {res:?}"
    );
    let _ = std::fs::remove_file(&lock_path);
}
