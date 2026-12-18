//! Fluxo integrado sintético: configuração assinada, sessão + CSRF + step-up,
//! TOTP com anti-replay, código de recuperação, RBAC, throttle persistente,
//! backup/revisão e lock de instância.

use atrium_security::{
    assert_csrf, check_expected_revision, consume_recovery_code, create_encrypted_backup,
    create_trusted_device, decrypt_encrypted_backup, etag_matches, find_trusted_device,
    generate_recovery_codes, generate_totp, generate_totp_secret, instance_lock_path,
    load_login_attempts_from_security_file, login_keys, principal_tag, public_role_catalog,
    save_login_attempts_to_security_file, sign_setup_token, state_etag, verify_setup_token,
    BackupMetadata, EncryptionKey, InstanceLock, LoginAttempts, NewSession, Revision, RoleCatalog,
    SecurityError, SessionStore, SetupTokenPayload, TotpReplayGuard,
};
use tempfile::tempdir;

#[test]
fn ciclo_completo_de_seguranca_sintetico() -> atrium_security::Result<()> {
    let directory = tempdir().unwrap();
    let now = 1_700_000_000_000u64;
    let key = EncryptionKey::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")?;
    let session_secret = vec![0x5a; 48];

    // 1. Token de setup assinado (cadastro pendente sintético).
    let payload = SetupTokenPayload {
        nonce: "nonce-sintetico-18b".into(),
        expires_at_ms: now + 600_000,
        purpose: Some("setup".into()),
    };
    let setup_token = sign_setup_token(&session_secret, &payload)?;
    assert!(verify_setup_token(
        &session_secret,
        &setup_token,
        &payload.nonce,
        payload.expires_at_ms,
        Some("setup"),
        now
    ));
    assert!(!verify_setup_token(
        &session_secret,
        &setup_token,
        &payload.nonce,
        payload.expires_at_ms,
        Some("register"),
        now
    ));

    // 2. RBAC resolve o papel do titular e impede escalonamento.
    let catalog = RoleCatalog::new();
    assert_eq!(public_role_catalog().len(), 9);
    let principal_permissions =
        catalog.resolve_permissions("office_principal", &[], "ws-sintetico");
    assert!(catalog.has_permission("office_principal", &[], "office.manage", "ws-sintetico"));
    let manager_permissions = catalog.resolve_permissions("office_manager", &[], "ws-sintetico");
    assert!(matches!(
        catalog.assert_can_grant_role(
            "office_manager",
            &manager_permissions,
            Some("office_manager"),
            &[],
            "ws-sintetico"
        ),
        Err(SecurityError::RoleEscalation)
    ));
    catalog.assert_can_grant_role(
        "office_principal",
        &principal_permissions,
        Some("office_manager"),
        &[],
        "ws-sintetico",
    )?;

    // 3. Sessão + CSRF + step-up + dispositivo confiável.
    let mut sessions = SessionStore::new();
    let created = sessions.create(
        NewSession {
            user_id: "usr-master-1".into(),
            username: "titular.sintetico".into(),
            role: "master_admin".into(),
            office_role_id: "office_principal".into(),
            workspace_id: "ws-sintetico".into(),
            permissions: principal_permissions.clone(),
            is_principal: true,
            mfa_verified: true,
            ..NewSession::default()
        },
        now,
    )?;
    // Mutação sem CSRF falha com 403; com CSRF passa.
    assert!(matches!(
        sessions.require_csrf(&created.token, None, now + 1),
        Err(SecurityError::CsrfInvalid)
    ));
    let session =
        sessions.require_csrf(&created.token, Some(&created.session.csrf_token), now + 2)?;
    assert_eq!(session.username, "titular.sintetico");
    assert!(assert_csrf(&session, Some(&created.session.csrf_token)).is_ok());
    assert!(sessions.mark_step_up(&created.token, now + 3).is_some());
    assert!(sessions.step_up_valid(&created.token, now + 3 + 60_000));
    let (trusted_token, trusted_device) = create_trusted_device(
        &session.username,
        &session.workspace_id,
        "Navegador Sintetico",
        now,
    )?;
    let devices = [trusted_device];
    assert!(find_trusted_device(&devices, &trusted_token, "Navegador Sintetico", now).is_some());
    assert!(find_trusted_device(&devices, &trusted_token, "Outro Agente", now).is_none());

    // 4. TOTP com anti-replay monotônico e código de recuperação de uso único.
    let secret = generate_totp_secret();
    let counter = now / 30_000;
    let code = generate_totp(&secret, counter)?;
    let mut replay = TotpReplayGuard::default();
    assert_eq!(replay.verify_and_consume(&secret, &code, now)?, counter);
    assert!(matches!(
        replay.verify_and_consume(&secret, &code, now + 1_000),
        Err(SecurityError::InvalidInput(_))
    ));
    let recovery = generate_recovery_codes()?;
    let mut hashes = recovery.hashes_base64url.clone();
    assert!(consume_recovery_code(
        &recovery.codes[0],
        &recovery.salt_base64,
        &mut hashes
    ));
    assert!(!consume_recovery_code(
        &recovery.codes[0],
        &recovery.salt_base64,
        &mut hashes
    ));

    // 5. Throttle persistido em security.json: bloqueia e sobrevive ao reinício.
    let security_file = directory.path().join("security.json");
    let keys = login_keys(Some("198.51.100.10"), "titular.sintetico");
    let login_refs = [
        keys.attempt.as_str(),
        keys.account.as_str(),
        keys.address.as_str(),
    ];
    let mut attempts = LoginAttempts::new();
    for _ in 0..5 {
        attempts.record_failures(&login_refs, now);
    }
    assert!(matches!(
        attempts.assert_allowed_keys(&login_refs, now),
        Err(SecurityError::Throttled {
            retry_after_secs: 900
        })
    ));
    save_login_attempts_to_security_file(&security_file, &attempts)?;
    let (mut reloaded, changed) =
        load_login_attempts_from_security_file(&security_file, now + 5_000)?;
    assert!(!changed);
    match reloaded.assert_allowed(&keys.attempt, now + 5_000) {
        Err(SecurityError::Throttled { retry_after_secs }) => assert_eq!(retry_after_secs, 895),
        other => panic!("esperado throttle, veio {other:?}"),
    }

    // 6. Estado revisionado, ETag por principal e backup cifrado com checksum.
    let revision = Revision::generate();
    let principal = principal_tag(
        &session.workspace_id,
        &session.username,
        "enforced",
        &session.office_role_id,
        session.is_principal,
        &session.team_ids,
        &session.permissions,
    );
    let etag = state_etag(revision.as_str(), &principal);
    assert!(etag_matches(Some(&etag), &etag));
    assert!(etag_matches(Some(&format!("W/{etag}")), &etag));
    assert!(check_expected_revision(Some(&revision), Some(&revision)).is_ok());
    assert!(matches!(
        check_expected_revision(Some(&revision), Some(&Revision::generate())),
        Err(SecurityError::RevisionConflict)
    ));
    let state_json = br#"{"appVersion":"3.5.1","schemaVersion":12,"tasks":[]}"#;
    let backup = create_encrypted_backup(
        &key,
        state_json,
        BackupMetadata {
            created_at: "2026-01-01T00:00:00.000Z".into(),
            created_by: "titular.sintetico".into(),
            app_version: "3.5.1".into(),
            workspace_id: "ws-sintetico".into(),
            purpose: Some("pre-restore-safety-snapshot".into()),
            source_revision: Some(revision.to_string()),
        },
    )?;
    let parsed =
        atrium_security::EncryptedBackup::parse_json(&serde_json::to_string(&backup).unwrap())?;
    assert_eq!(
        decrypt_encrypted_backup(&key, &parsed, Some("ws-sintetico"))?,
        state_json
    );

    // 7. Lock de instância no diretório temporário; exclusivo e liberado no drop.
    let data_directory = directory.path().join("dados");
    std::fs::create_dir_all(&data_directory).unwrap();
    let lock_path = instance_lock_path(&data_directory);
    let mut lock = InstanceLock::acquire(&data_directory)?;
    assert!(lock_path.exists());
    assert!(matches!(
        InstanceLock::acquire(&data_directory),
        Err(SecurityError::InstanceLocked { .. })
    ));
    assert!(lock.release()?);
    assert!(!lock_path.exists());
    drop(lock);
    Ok(())
}
