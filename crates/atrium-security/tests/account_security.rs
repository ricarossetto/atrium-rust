//! Testes de integração e segurança das primitivas de gestão de conta, MFA,
//! step-up, troca/reset de senha, convites/RBAC/titularidade e snapshot
//! cifrado de sessões/dispositivos.
//!
//! Todos os dados são estritamente sintéticos.

use atrium_security::{
    add_trusted_device, base64url_encode, begin_mfa_enroll, confirm_mfa_enroll,
    consume_step_up_proof, disable_mfa, generate_salt_base64, generate_totp, hash_password,
    issue_step_up_proof, open_sessions_snapshot, open_sessions_snapshot_bytes,
    regenerate_recovery_codes, rotate_mfa_totp, seal_sessions_snapshot,
    seal_sessions_snapshot_bytes, sha256_base64url, totp_counter_at, verify_mfa_second_factor,
    verify_step_up_proof, verify_step_up_proof_with_cache, AcceptInviteInput, AccountRecord,
    AccountStatus, CreateInviteInput, EncryptionKey, InviteStatus, MfaConfig, MfaEnrollPurpose,
    MfaSecondFactor, NewAccountInput, NewSession, OwnershipTransferInput, PasswordChangeInput,
    PendingMfaEnroll, PendingPasswordReset, RoleCatalog, RoleChangeInput, SecurityError,
    SessionStore, SessionsSnapshotEnvelope, StepUpContext, StepUpReplayCache, StepUpScope,
    TrustedDevice, WorkspaceAccounts, INVITE_DEFAULT_TTL_MS, INVITE_MAX_TTL_MS, MAX_ACTIVE_INVITES,
    MAX_SNAPSHOT_BYTES, MAX_SNAPSHOT_SESSIONS, MAX_SNAPSHOT_TRUSTED_DEVICES,
    MAX_STEP_UP_CONSUMED_ENTRIES, MFA_ENROLL_TTL_MS, MFA_MAX_VERIFY_ATTEMPTS,
    PASSWORD_RESET_DEFAULT_TTL_MS, PASSWORD_RESET_MAX_TTL_MS, PASSWORD_RESET_UNIFORM_MESSAGE,
    RECOVERY_CODE_COUNT, SESSIONS_SNAPSHOT_SCHEMA, SESSIONS_SNAPSHOT_VERSION, SESSION_IDLE_MS,
    SESSION_MAX_AGE_MS, STEP_UP_MAX_TTL_MS, STEP_UP_RECOMMENDED_TTL_MS,
    TRUSTED_DEVICES_MAX_PER_ACCOUNT, TRUSTED_DEVICE_MAX_AGE_MS,
};

const NOW_MS: u64 = 1_760_000_000_000;
const WS_A: &str = "ws-escritorio-a";
const WS_B: &str = "ws-escritorio-b";
const SESSION_SECRET: [u8; 32] = [0x5Au8; 32];
const OTHER_SECRET: [u8; 32] = [0xA5u8; 32];
const PRINCIPAL_PW: &str = "Titular-Sintetica-2026!";
const MANAGER_PW: &str = "Gestor-Sintetico-2026!";
const ASSOC_PW: &str = "Associado-Sintetico-2026!";
const NEW_PW: &str = "NovaSenha-Forte-2027!";

fn key_a() -> EncryptionKey {
    EncryptionKey::from_bytes([0x11u8; 32])
}

fn key_b() -> EncryptionKey {
    EncryptionKey::from_bytes([0x22u8; 32])
}

#[allow(clippy::too_many_arguments)]
fn make_account(
    catalog: &RoleCatalog,
    id: &str,
    username: &str,
    email: &str,
    role: &str,
    office_role_id: &str,
    is_principal: bool,
    status: AccountStatus,
    password: &str,
) -> AccountRecord {
    AccountRecord::new_with_password(
        catalog,
        NewAccountInput {
            id,
            username,
            display_name: "Pessoa Sintética Teste",
            email,
            workspace_id: WS_A,
            role,
            office_role_id,
            member_kind: None,
            is_principal,
            permission_overrides: &[],
            team_ids: &["equipe-1".into()],
            status,
            password,
        },
        NOW_MS,
    )
    .unwrap()
}

fn setup_workspace() -> (RoleCatalog, WorkspaceAccounts) {
    let catalog = RoleCatalog::new();
    let mut ws = WorkspaceAccounts::new(WS_A).unwrap();
    ws.insert_account(make_account(
        &catalog,
        "usr-principal",
        "titular.sintetico",
        "titular@exemplo.test",
        "master_admin",
        "office_principal",
        true,
        AccountStatus::Active,
        PRINCIPAL_PW,
    ))
    .unwrap();
    ws.insert_account(make_account(
        &catalog,
        "usr-manager",
        "gestor.sintetico",
        "gestor@exemplo.test",
        "admin",
        "office_manager",
        false,
        AccountStatus::Active,
        MANAGER_PW,
    ))
    .unwrap();
    ws.insert_account(make_account(
        &catalog,
        "usr-assoc",
        "associado.sintetico",
        "associado@exemplo.test",
        "collaborator",
        "associate",
        false,
        AccountStatus::Active,
        ASSOC_PW,
    ))
    .unwrap();
    (catalog, ws)
}

fn new_session_for(user_id: &str, username: &str, workspace_id: &str) -> NewSession {
    NewSession {
        user_id: user_id.into(),
        username: username.into(),
        role: "collaborator".into(),
        office_role_id: "associate".into(),
        workspace_id: workspace_id.into(),
        permissions: vec!["ai.use".into()],
        is_principal: false,
        team_ids: vec![],
        mfa_verified: true,
        trusted_device: false,
    }
}

#[test]
fn mfa_ciclo_completo_ativar_rotacionar_regenerar_desativar_e_redacao() {
    let key = key_a();
    let salt = generate_salt_base64();
    let pw_hash = hash_password(PRINCIPAL_PW, &salt).unwrap();
    let mut mfa = MfaConfig::disabled();

    // 1. Iniciar ativação e verificar redação + QR SVG.
    let challenge = begin_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-principal",
        WS_A,
        "titular@exemplo.test",
        "ATRIUM",
        NOW_MS,
    )
    .unwrap();
    assert_eq!(challenge.purpose(), MfaEnrollPurpose::Activate);
    let secret_1 = challenge.expose_manual_secret().to_owned();
    let enroll_token_1 = challenge.expose_enroll_token().to_owned();
    let uri_1 = challenge.expose_otpauth_uri().to_owned();
    let svg = challenge.qr_svg().unwrap();
    assert!(svg.expose_secret().contains("<svg"));
    assert!(format!("{svg:?}").contains("<redigido>"));
    assert!(!format!("{svg:?}").contains(&secret_1));

    for rendered in [
        format!("{challenge:?}"),
        format!("{challenge}"),
        serde_json::to_string(&challenge).unwrap(),
    ] {
        assert!(!rendered.contains(&secret_1));
        assert!(!rendered.contains(&enroll_token_1));
        assert!(!rendered.contains(&uri_1));
        assert!(rendered.contains("<redigido>"));
    }

    // Pending não vaza nonce_hash nem ciphertext.
    let pending = mfa.pending_enroll().unwrap();
    let pending_ct = pending.encrypted_totp().ciphertext.clone();
    let pending_nonce_hash = pending.nonce_hash().to_owned();
    for rendered in [
        format!("{pending:?}"),
        format!("{pending}"),
        serde_json::to_string(pending).unwrap(),
    ] {
        assert!(!rendered.contains(&pending_ct));
        assert!(!rendered.contains(&pending_nonce_hash));
        assert!(!rendered.contains(&secret_1));
    }

    // Não confirma em outro workspace, com outro usuário ou após expirar.
    let step_0 = totp_counter_at(NOW_MS);
    let code_0 = generate_totp(&secret_1, step_0).unwrap();
    assert!(confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "outro-usuario",
        WS_A,
        &enroll_token_1,
        &code_0,
        NOW_MS
    )
    .is_err());
    assert!(confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-principal",
        WS_B,
        &enroll_token_1,
        &code_0,
        NOW_MS
    )
    .is_err());

    // 2. Confirmar ativação com TOTP válido.
    let activation = confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-principal",
        WS_A,
        &enroll_token_1,
        &code_0,
        NOW_MS,
    )
    .unwrap();
    assert!(mfa.is_enabled());
    assert!(!activation.rotated());
    assert_eq!(activation.recovery_codes().len(), RECOVERY_CODE_COUNT);
    assert_eq!(activation.last_used_step(), step_0);
    let recovery_batch_1: Vec<String> = activation
        .recovery_codes()
        .iter()
        .map(|code| code.expose_secret().to_owned())
        .collect();

    // Redação do resultado de ativação e de MfaConfig.
    for rendered in [
        format!("{activation:?}"),
        format!("{activation}"),
        serde_json::to_string(&activation).unwrap(),
    ] {
        for code in &recovery_batch_1 {
            assert!(!rendered.contains(code));
        }
        assert!(rendered.contains("<redigido>"));
    }
    let mfa_salt = mfa.recovery_salt().unwrap().to_owned();
    let mfa_hash_0 = mfa.recovery_hashes()[0].clone();
    let mfa_ct = mfa.encrypted_totp().unwrap().ciphertext.clone();
    for rendered in [
        format!("{mfa:?}"),
        format!("{mfa}"),
        serde_json::to_string(&mfa).unwrap(),
    ] {
        assert!(!rendered.contains(&mfa_salt));
        assert!(!rendered.contains(&mfa_hash_0));
        assert!(!rendered.contains(&mfa_ct));
        assert!(!rendered.contains(&secret_1));
    }

    // Reapresentar token de ativação falha (uso único).
    let code_1 = generate_totp(&secret_1, step_0 + 1).unwrap();
    assert!(confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-principal",
        WS_A,
        &enroll_token_1,
        &code_1,
        NOW_MS + 30_000
    )
    .is_err());

    // Novo begin_mfa_enroll com MFA já ativo é recusado (exige rotação).
    assert!(matches!(
        begin_mfa_enroll(
            &mut mfa,
            &key,
            &SESSION_SECRET,
            "usr-principal",
            WS_A,
            "titular@exemplo.test",
            "ATRIUM",
            NOW_MS + 30_000,
        ),
        Err(SecurityError::AccountConflict(_))
    ));

    // Replay do mesmo passo TOTP falha.
    assert!(
        verify_mfa_second_factor(&mut mfa, &key, MfaSecondFactor::Totp(&code_0), NOW_MS).is_err()
    );
    // Código de recuperação funciona uma vez e não duas.
    assert!(verify_mfa_second_factor(
        &mut mfa,
        &key,
        MfaSecondFactor::RecoveryCode(&recovery_batch_1[0]),
        NOW_MS + 30_000
    )
    .is_ok());
    assert_eq!(mfa.recovery_codes_remaining(), RECOVERY_CODE_COUNT - 1);
    assert!(verify_mfa_second_factor(
        &mut mfa,
        &key,
        MfaSecondFactor::RecoveryCode(&recovery_batch_1[0]),
        NOW_MS + 30_000
    )
    .is_err());

    // 3. Regenerar códigos de recuperação invalida todos os anteriores.
    let code_step1 = generate_totp(&secret_1, step_0 + 1).unwrap();
    let regen = regenerate_recovery_codes(
        &mut mfa,
        &key,
        MfaSecondFactor::Totp(&code_step1),
        NOW_MS + 30_000,
    )
    .unwrap();
    assert_eq!(regen.len(), RECOVERY_CODE_COUNT);
    let recovery_batch_2: Vec<String> = regen
        .iter()
        .map(|code| code.expose_secret().to_owned())
        .collect();
    assert!(verify_mfa_second_factor(
        &mut mfa,
        &key,
        MfaSecondFactor::RecoveryCode(&recovery_batch_1[1]),
        NOW_MS + 30_000
    )
    .is_err());

    // 4. Rotacionar segredo TOTP (exige segundo fator atual; até confirmar, o antigo vale).
    let code_step2 = generate_totp(&secret_1, step_0 + 2).unwrap();
    let rot_challenge = rotate_mfa_totp(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-principal",
        WS_A,
        "titular@exemplo.test",
        "ATRIUM",
        MfaSecondFactor::Totp(&code_step2),
        NOW_MS + 60_000,
    )
    .unwrap();
    assert_eq!(rot_challenge.purpose(), MfaEnrollPurpose::Rotate);
    let secret_2 = rot_challenge.expose_manual_secret().to_owned();
    assert_ne!(secret_1, secret_2);

    // Antes da confirmação da rotação, os códigos do lote 2 ainda valem.
    let rot_token = rot_challenge.expose_enroll_token().to_owned();
    // Confirma no próximo passo monotônico (step_0 + 3).
    let new_code_step3 = generate_totp(&secret_2, step_0 + 3).unwrap();
    let rotated = confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-principal",
        WS_A,
        &rot_token,
        &new_code_step3,
        NOW_MS + 90_000,
    )
    .unwrap();
    assert!(rotated.rotated());
    assert_eq!(rotated.recovery_codes().len(), RECOVERY_CODE_COUNT);
    let recovery_batch_3: Vec<String> = rotated
        .recovery_codes()
        .iter()
        .map(|code| code.expose_secret().to_owned())
        .collect();

    // Segredo antigo e lote 2 de códigos foram invalidados.
    let old_code_step4 = generate_totp(&secret_1, step_0 + 4).unwrap();
    assert!(verify_mfa_second_factor(
        &mut mfa,
        &key,
        MfaSecondFactor::Totp(&old_code_step4),
        NOW_MS + 120_000
    )
    .is_err());
    assert!(verify_mfa_second_factor(
        &mut mfa,
        &key,
        MfaSecondFactor::RecoveryCode(&recovery_batch_2[0]),
        NOW_MS + 120_000
    )
    .is_err());

    // 5. Desativar MFA exige senha + segundo fator válido.
    let new_code_step4 = generate_totp(&secret_2, step_0 + 4).unwrap();
    assert!(disable_mfa(
        &mut mfa,
        &key,
        &salt,
        &pw_hash,
        "Senha-Errada-2026!",
        MfaSecondFactor::Totp(&new_code_step4),
        NOW_MS + 120_000,
    )
    .is_err());
    assert!(mfa.is_enabled());
    assert!(disable_mfa(
        &mut mfa,
        &key,
        &salt,
        &pw_hash,
        PRINCIPAL_PW,
        MfaSecondFactor::RecoveryCode("00000-00000"),
        NOW_MS + 120_000,
    )
    .is_err());
    assert!(mfa.is_enabled());

    disable_mfa(
        &mut mfa,
        &key,
        &salt,
        &pw_hash,
        PRINCIPAL_PW,
        MfaSecondFactor::RecoveryCode(&recovery_batch_3[0]),
        NOW_MS + 120_000,
    )
    .unwrap();
    assert!(!mfa.is_enabled());
    assert_eq!(mfa.recovery_codes_remaining(), 0);
    // Replay guard é preservado mesmo após desativar.
    assert_eq!(mfa.replay_guard().last_used_step, Some(step_0 + 3));
}

#[test]
fn mfa_expiracao_limite_de_tentativas_e_from_persisted() {
    let key = key_a();
    let mut mfa = MfaConfig::disabled();
    let challenge = begin_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-1",
        WS_A,
        "usr1@exemplo.test",
        "ATRIUM",
        NOW_MS,
    )
    .unwrap();
    let secret = challenge.expose_manual_secret().to_owned();
    let token = challenge.expose_enroll_token().to_owned();

    // Expirado no limite exato (fail-closed).
    let code = generate_totp(&secret, totp_counter_at(NOW_MS + MFA_ENROLL_TTL_MS)).unwrap();
    assert!(confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-1",
        WS_A,
        &token,
        &code,
        NOW_MS + MFA_ENROLL_TTL_MS,
    )
    .is_err());
    assert!(mfa.pending_enroll().is_none());

    // 5 erros consecutivos descartam o desafio.
    let challenge = begin_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-1",
        WS_A,
        "usr1@exemplo.test",
        "ATRIUM",
        NOW_MS,
    )
    .unwrap();
    let token = challenge.expose_enroll_token().to_owned();
    for _ in 0..MFA_MAX_VERIFY_ATTEMPTS {
        assert!(confirm_mfa_enroll(
            &mut mfa,
            &key,
            &SESSION_SECRET,
            "usr-1",
            WS_A,
            &token,
            "000000",
            NOW_MS,
        )
        .is_err());
    }
    assert!(mfa.pending_enroll().is_none());

    // PendingMfaEnroll::from_persisted valida hash, janela de validade e MfaConfig inconsistente.
    assert!(PendingMfaEnroll::from_persisted(
        MfaEnrollPurpose::Activate,
        "usr-1".into(),
        WS_A.into(),
        atrium_security::encrypt_text(&key, &secret).unwrap(),
        "hash-curto".into(),
        NOW_MS,
        NOW_MS + 60_000,
        0,
    )
    .is_err());
    assert!(PendingMfaEnroll::from_persisted(
        MfaEnrollPurpose::Activate,
        "usr-1".into(),
        WS_A.into(),
        atrium_security::encrypt_text(&key, &secret).unwrap(),
        sha256_base64url(b"nonce-sintetico-mfa"),
        NOW_MS,
        NOW_MS + MFA_ENROLL_TTL_MS + 1,
        0,
    )
    .is_err());
    assert!(MfaConfig::from_persisted(true, None, None, vec![], None, None).is_err());
}

#[test]
fn step_up_vinculo_escopo_expiracao_anti_replay_e_teto() {
    let ctx = StepUpContext {
        session_id: "sessao_hash_sintetica_0123456789abcdef01234",
        user_id: "usr-principal",
        workspace_id: WS_A,
        scope: StepUpScope::VaultWrite,
    };
    assert_eq!(
        StepUpScope::parse("vault:write").unwrap(),
        StepUpScope::VaultWrite
    );
    for (raw, expected) in [
        ("vault:write", StepUpScope::VaultWrite),
        ("account:mfa", StepUpScope::AccountMfa),
        ("account:password", StepUpScope::AccountPassword),
        ("office:ownership", StepUpScope::OfficeOwnership),
        ("backup:restore", StepUpScope::BackupRestore),
        ("admin:users", StepUpScope::AdminUsers),
        ("backup:create", StepUpScope::BackupCreate),
    ] {
        assert_eq!(StepUpScope::parse(raw).unwrap(), expected);
        assert_eq!(expected.as_str(), raw);
        assert_eq!(expected.to_string(), raw);
        let serialized = serde_json::to_string(&expected).unwrap();
        assert_eq!(serialized, format!("\"{raw}\""));
        assert_eq!(
            serde_json::from_str::<StepUpScope>(&serialized).unwrap(),
            expected
        );
    }
    assert!(StepUpScope::parse("vault:admin").is_err());
    // TTL fora do limite falha fechado.
    assert!(issue_step_up_proof(&SESSION_SECRET, ctx, 0, NOW_MS).is_err());
    assert!(issue_step_up_proof(&SESSION_SECRET, ctx, STEP_UP_MAX_TTL_MS + 1, NOW_MS).is_err());
    assert!(issue_step_up_proof(&[1u8; 16], ctx, STEP_UP_RECOMMENDED_TTL_MS, NOW_MS).is_err());

    let proof =
        issue_step_up_proof(&SESSION_SECRET, ctx, STEP_UP_RECOMMENDED_TTL_MS, NOW_MS).unwrap();
    let token = proof.expose_token().to_owned();
    assert!(token.starts_with("atrium-step-up-v1."));

    // Redação de Debug/Display/Serialize.
    for rendered in [
        format!("{ctx:?}"),
        format!("{proof:?}"),
        format!("{proof}"),
        serde_json::to_string(&proof).unwrap(),
    ] {
        assert!(!rendered.contains(&token));
        assert!(!rendered.contains(ctx.session_id));
        assert!(rendered.contains("<redigido>"));
    }

    // Verificação pura aceita antes da expiração e recusa no limite exato.
    assert!(verify_step_up_proof(&SESSION_SECRET, &token, ctx, NOW_MS).is_ok());
    assert!(verify_step_up_proof(
        &SESSION_SECRET,
        &token,
        ctx,
        NOW_MS + STEP_UP_RECOMMENDED_TTL_MS - 1
    )
    .is_ok());
    assert!(matches!(
        verify_step_up_proof(
            &SESSION_SECRET,
            &token,
            ctx,
            NOW_MS + STEP_UP_RECOMMENDED_TTL_MS
        ),
        Err(SecurityError::StepUpRequired)
    ));
    // Relógio anterior à emissão (clock skew futuro) falha fechado.
    assert!(verify_step_up_proof(&SESSION_SECRET, &token, ctx, NOW_MS - 1).is_err());
    // Segredo errado, sessão errada, usuário errado, workspace errado, escopo errado.
    assert!(verify_step_up_proof(&OTHER_SECRET, &token, ctx, NOW_MS).is_err());
    assert!(verify_step_up_proof(
        &SESSION_SECRET,
        &token,
        StepUpContext {
            session_id: "outra_sessao",
            ..ctx
        },
        NOW_MS
    )
    .is_err());
    assert!(verify_step_up_proof(
        &SESSION_SECRET,
        &token,
        StepUpContext {
            user_id: "outro-usuario",
            ..ctx
        },
        NOW_MS
    )
    .is_err());
    assert!(verify_step_up_proof(
        &SESSION_SECRET,
        &token,
        StepUpContext {
            workspace_id: WS_B,
            ..ctx
        },
        NOW_MS
    )
    .is_err());
    assert!(verify_step_up_proof(
        &SESSION_SECRET,
        &token,
        StepUpContext {
            scope: StepUpScope::BackupRestore,
            ..ctx
        },
        NOW_MS
    )
    .is_err());
    // Token adulterado ou com espaço/tamanho excessivo.
    let tampered = format!("{token}x");
    assert!(verify_step_up_proof(&SESSION_SECRET, &tampered, ctx, NOW_MS).is_err());
    assert!(verify_step_up_proof(&SESSION_SECRET, &format!(" {token}"), ctx, NOW_MS).is_err());

    // Consumo único e anti-replay.
    let mut cache = StepUpReplayCache::new();
    let verified =
        consume_step_up_proof(&mut cache, &SESSION_SECRET, &token, ctx, NOW_MS + 1000).unwrap();
    assert_eq!(verified.scope, StepUpScope::VaultWrite);
    assert_eq!(cache.len(), 1);
    assert!(format!("{cache:?}").contains("consumed_count: 1"));
    assert!(format!("{cache}").contains("consumed_count=1"));
    assert!(
        verify_step_up_proof_with_cache(&cache, &SESSION_SECRET, &token, ctx, NOW_MS + 1000)
            .is_err()
    );
    assert!(matches!(
        consume_step_up_proof(&mut cache, &SESSION_SECRET, &token, ctx, NOW_MS + 1000),
        Err(SecurityError::StepUpRequired)
    ));
    // Após expirar, a poda remove o registro antigo.
    assert_eq!(cache.prune(NOW_MS + STEP_UP_RECOMMENDED_TTL_MS), 1);
    assert!(cache.is_empty());

    // Hidratação rejeita cache acima do teto (fail-closed) e o consumo cheio recusa.
    let entries: Vec<(String, u64)> = (0..MAX_STEP_UP_CONSUMED_ENTRIES)
        .map(|i| {
            let hash = sha256_base64url(format!("nonce-sintetico-{i}").as_bytes());
            (hash, NOW_MS + 60_000)
        })
        .collect();
    let mut full_cache = StepUpReplayCache::hydrate(entries.clone(), NOW_MS).unwrap();
    let extra_proof =
        issue_step_up_proof(&SESSION_SECRET, ctx, STEP_UP_RECOMMENDED_TTL_MS, NOW_MS).unwrap();
    assert!(matches!(
        consume_step_up_proof(
            &mut full_cache,
            &SESSION_SECRET,
            extra_proof.expose_token(),
            ctx,
            NOW_MS + 1000
        ),
        Err(SecurityError::Throttled { .. })
    ));
    let mut overflow = entries;
    overflow.push((sha256_base64url(b"extra"), NOW_MS + 60_000));
    assert!(StepUpReplayCache::hydrate(overflow, NOW_MS).is_err());
}

#[test]
fn troca_e_redefinicao_de_senha_anti_enumeracao_e_revogacao() {
    let (catalog, mut ws) = setup_workspace();
    ws.insert_account(make_account(
        &catalog,
        "usr-susp",
        "suspenso.sintetico",
        "suspenso@exemplo.test",
        "collaborator",
        "associate",
        false,
        AccountStatus::Suspended,
        ASSOC_PW,
    ))
    .unwrap();

    let mut sessions = SessionStore::new();
    let mut devices: Vec<TrustedDevice> = Vec::new();
    let s1 = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let s2 = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let other_user_session = sessions
        .create(
            new_session_for("usr-manager", "gestor.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    add_trusted_device(&mut devices, "associado.sintetico", WS_A, "UA/1.0", NOW_MS).unwrap();
    add_trusted_device(&mut devices, "gestor.sintetico", WS_A, "UA/1.0", NOW_MS).unwrap();

    // Senha atual incorreta ou nova senha fraca ou igual à atual falham.
    let bad_input = PasswordChangeInput {
        user_id: "usr-assoc",
        current_password: "errada",
        new_password: NEW_PW,
        keep_session_token: Some(&s1.token),
    };
    assert!(!format!("{bad_input:?}").contains(NEW_PW));
    assert!(!format!("{bad_input:?}").contains(&s1.token));
    assert!(ws
        .change_password(&mut sessions, &mut devices, bad_input, NOW_MS + 1000)
        .is_err());
    assert!(ws
        .change_password(
            &mut sessions,
            &mut devices,
            PasswordChangeInput {
                user_id: "usr-assoc",
                current_password: ASSOC_PW,
                new_password: "fraca",
                keep_session_token: Some(&s1.token),
            },
            NOW_MS + 1000
        )
        .is_err());
    assert!(ws
        .change_password(
            &mut sessions,
            &mut devices,
            PasswordChangeInput {
                user_id: "usr-assoc",
                current_password: ASSOC_PW,
                new_password: ASSOC_PW,
                keep_session_token: Some(&s1.token),
            },
            NOW_MS + 1000
        )
        .is_err());

    // Troca válida mantém s1, derruba s2 e dispositivos do usuário, preserva outro usuário.
    let changed = ws
        .change_password(
            &mut sessions,
            &mut devices,
            PasswordChangeInput {
                user_id: "usr-assoc",
                current_password: ASSOC_PW,
                new_password: NEW_PW,
                keep_session_token: Some(&s1.token),
            },
            NOW_MS + 1000,
        )
        .unwrap();
    assert_eq!(changed.revoked_sessions, 1);
    assert_eq!(changed.revoked_trusted_devices, 1);
    assert!(sessions.authenticate(&s1.token, NOW_MS + 2000).is_some());
    assert!(sessions.authenticate(&s2.token, NOW_MS + 2000).is_none());
    assert!(sessions
        .authenticate(&other_user_session.token, NOW_MS + 2000)
        .is_some());
    assert!(ws.account("usr-assoc").unwrap().verify_password(NEW_PW));
    assert!(!ws.account("usr-assoc").unwrap().verify_password(ASSOC_PW));

    // Redefinição: anti-enumeração entre ativa, inexistente e suspensa.
    assert!(ws
        .request_password_reset(
            &SESSION_SECRET,
            "associado@exemplo.test",
            PASSWORD_RESET_MAX_TTL_MS + 1,
            NOW_MS
        )
        .is_err());
    let mut out_active = ws
        .request_password_reset(
            &SESSION_SECRET,
            "ASSOCIADO@EXEMPLO.TEST",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS,
        )
        .unwrap();
    let out_missing = ws
        .request_password_reset(
            &SESSION_SECRET,
            "naoexiste@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS,
        )
        .unwrap();
    let out_suspended = ws
        .request_password_reset(
            &SESSION_SECRET,
            "suspenso@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS,
        )
        .unwrap();
    assert_eq!(out_active.public_message(), PASSWORD_RESET_UNIFORM_MESSAGE);
    assert_eq!(format!("{out_active:?}"), format!("{out_missing:?}"));
    assert_eq!(format!("{out_missing:?}"), format!("{out_suspended:?}"));
    assert_eq!(format!("{out_active}"), format!("{out_suspended}"));
    assert_eq!(
        serde_json::to_string(&out_active).unwrap(),
        serde_json::to_string(&out_missing).unwrap()
    );
    assert!(out_missing.issued_for_delivery().is_none());
    assert!(out_suspended.issued_for_delivery().is_none());
    let issued_1 = out_active.take_issued_for_delivery().unwrap();
    let token_1 = issued_1.expose_token().to_owned();
    assert!(!format!("{issued_1:?}").contains(&token_1));
    assert!(!serde_json::to_string(&issued_1).unwrap().contains(&token_1));

    // Segundo pedido invalida imediatamente o primeiro token.
    let mut out_active_2 = ws
        .request_password_reset(
            &SESSION_SECRET,
            "associado@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS + 5000,
        )
        .unwrap();
    let issued_2 = out_active_2.take_issued_for_delivery().unwrap();
    let token_2 = issued_2.expose_token().to_owned();

    // Confusão de domínio: token de step-up não vale como reset.
    let step_up_token = issue_step_up_proof(
        &SESSION_SECRET,
        StepUpContext {
            session_id: "sessao_1",
            user_id: "usr-assoc",
            workspace_id: WS_A,
            scope: StepUpScope::AccountPassword,
        },
        STEP_UP_RECOMMENDED_TTL_MS,
        NOW_MS + 5000,
    )
    .unwrap();
    assert!(matches!(
        ws.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            step_up_token.expose_token(),
            "OutraSenha-2028!",
            NOW_MS + 6000
        ),
        Err(SecurityError::Unauthenticated)
    ));
    // Token 1 foi substituído pelo 2.
    assert!(matches!(
        ws.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            &token_1,
            "OutraSenha-2028!",
            NOW_MS + 6000
        ),
        Err(SecurityError::Unauthenticated)
    ));
    // Workspace errado falha fechado.
    let mut ws_other = WorkspaceAccounts::new(WS_B).unwrap();
    assert!(matches!(
        ws_other.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            &token_2,
            "OutraSenha-2028!",
            NOW_MS + 6000
        ),
        Err(SecurityError::Unauthenticated)
    ));

    // Reset válido troca senha, revoga TODAS as sessões e dispositivos da conta e é uso único.
    add_trusted_device(
        &mut devices,
        "associado.sintetico",
        WS_A,
        "UA/2.0",
        NOW_MS + 5000,
    )
    .unwrap();
    let reset_pw = "Redefinida-Forte-2028!";
    let reset_res = ws
        .confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            &token_2,
            reset_pw,
            NOW_MS + 6000,
        )
        .unwrap();
    assert_eq!(reset_res.revoked_sessions, 1);
    assert_eq!(reset_res.revoked_trusted_devices, 1);
    assert!(sessions.authenticate(&s1.token, NOW_MS + 7000).is_none());
    assert!(ws.account("usr-assoc").unwrap().verify_password(reset_pw));

    // Replay do mesmo token falha.
    assert!(matches!(
        ws.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            &token_2,
            "MaisUma-Senha-2029!",
            NOW_MS + 7000
        ),
        Err(SecurityError::Unauthenticated)
    ));

    // Redação de PendingPasswordReset e AccountRecord e WorkspaceAccounts.
    let salt_ref = ws.account("usr-assoc").unwrap().salt_base64().to_owned();
    let hash_ref = ws
        .account("usr-assoc")
        .unwrap()
        .password_hash_base64()
        .to_owned();
    for rendered in [
        format!("{:?}", ws.account("usr-assoc").unwrap()),
        serde_json::to_string(ws.account("usr-assoc").unwrap()).unwrap(),
        format!("{ws:?}"),
        serde_json::to_string(&ws).unwrap(),
    ] {
        assert!(!rendered.contains(&salt_ref));
        assert!(!rendered.contains(&hash_ref));
        assert!(!rendered.contains(reset_pw));
    }
    let bad_reset = PendingPasswordReset::from_persisted(
        "usr-assoc".into(),
        WS_A.into(),
        "curto".into(),
        "curto".into(),
        NOW_MS,
        NOW_MS + 60_000,
    );
    assert!(bad_reset.is_err());

    // Conta suspensa depois da emissão tem reset descartado e recebe Unauthenticated.
    let mut out_3 = ws
        .request_password_reset(
            &SESSION_SECRET,
            "associado@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS + 10_000,
        )
        .unwrap();
    let token_3 = out_3.take_issued_for_delivery().unwrap();
    ws.suspend_account(
        &catalog,
        &mut sessions,
        &mut devices,
        "usr-manager",
        "usr-assoc",
        NOW_MS + 11_000,
    )
    .unwrap();
    assert!(matches!(
        ws.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            token_3.expose_token(),
            "Tentativa-Suspensa-2029!",
            NOW_MS + 12_000
        ),
        Err(SecurityError::Unauthenticated)
    ));
}

#[test]
fn convites_aprovacao_suspensao_papeis_e_transferencia_com_step_up() {
    let (catalog, mut ws) = setup_workspace();
    let mut sessions = SessionStore::new();
    let mut devices: Vec<TrustedDevice> = Vec::new();
    let mut step_up_cache = StepUpReplayCache::new();

    // Associado não pode convidar.
    assert!(matches!(
        ws.create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-assoc",
                email: "novo@exemplo.test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: None,
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        ),
        Err(SecurityError::RoleEscalation)
    ));

    // Ninguém convida como master_admin/office_principal.
    assert!(matches!(
        ws.create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-principal",
                email: "novo@exemplo.test",
                role: "master_admin",
                office_role_id: "office_principal",
                member_kind: None,
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        ),
        Err(SecurityError::PrincipalTransferRequired)
    ));
    // TTL acima do máximo falha fechado.
    assert!(ws
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-manager",
                email: "novo@exemplo.test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: None,
                permission_overrides: &[],
                requires_approval: true,
                ttl_ms: INVITE_MAX_TTL_MS + 1,
            },
            NOW_MS,
        )
        .is_err());

    // Gestor convida associado exigindo aprovação.
    let issued = ws
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-manager",
                email: "Novo@Exemplo.Test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: Some("lawyer"),
                permission_overrides: &[],
                requires_approval: true,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        )
        .unwrap();
    let invite_token = issued.expose_token().to_owned();
    assert!(!format!("{issued:?}").contains(&invite_token));
    assert!(!format!("{issued}").contains(&invite_token));
    assert!(!serde_json::to_string(&issued)
        .unwrap()
        .contains(&invite_token));

    // E-mail divergente não aceita convite.
    assert!(ws
        .accept_invite(
            &catalog,
            &SESSION_SECRET,
            &invite_token,
            AcceptInviteInput {
                user_id: Some("usr-novo"),
                username: "novo.sintetico",
                display_name: "Novo Advogado Sintético",
                email: "outro@exemplo.test",
                password: NEW_PW,
            },
            NOW_MS + 1000,
        )
        .is_err());

    // Aceite válido cria conta PendingApproval e consome convite (uso único).
    let created = ws
        .accept_invite(
            &catalog,
            &SESSION_SECRET,
            &invite_token,
            AcceptInviteInput {
                user_id: Some("usr-novo"),
                username: "novo.sintetico",
                display_name: "Novo Advogado Sintético",
                email: "novo@exemplo.test",
                password: NEW_PW,
            },
            NOW_MS + 1000,
        )
        .unwrap();
    assert_eq!(created.status, AccountStatus::PendingApproval);
    assert!(ws
        .accept_invite(
            &catalog,
            &SESSION_SECRET,
            &invite_token,
            AcceptInviteInput {
                user_id: Some("usr-novo-2"),
                username: "novo2.sintetico",
                display_name: "Outro Sintético",
                email: "novo@exemplo.test",
                password: NEW_PW,
            },
            NOW_MS + 2000,
        )
        .is_err());

    // Revogação de convite pendente impede aceite posterior.
    let issued_rev = ws
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-manager",
                email: "revogado@exemplo.test",
                role: "collaborator",
                office_role_id: "paralegal",
                member_kind: Some("staff"),
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        )
        .unwrap();
    let revoked = ws
        .revoke_invite(&catalog, "usr-manager", &issued_rev.invite.id, NOW_MS + 500)
        .unwrap();
    assert_eq!(revoked.status, InviteStatus::Revoked);
    assert!(ws
        .accept_invite(
            &catalog,
            &SESSION_SECRET,
            issued_rev.expose_token(),
            AcceptInviteInput {
                user_id: None,
                username: "revogado.sintetico",
                display_name: "Revogado Sintético",
                email: "revogado@exemplo.test",
                password: NEW_PW,
            },
            NOW_MS + 1000,
        )
        .is_err());

    // Aprovação: não permite auto-aprovação nem aprovação por associado.
    assert!(matches!(
        ws.approve_account(&catalog, "usr-novo", "usr-novo", NOW_MS + 2000),
        Err(SecurityError::RoleEscalation)
    ));
    assert!(matches!(
        ws.approve_account(&catalog, "usr-assoc", "usr-novo", NOW_MS + 2000),
        Err(SecurityError::RoleEscalation)
    ));
    let approved = ws
        .approve_account(&catalog, "usr-manager", "usr-novo", NOW_MS + 2000)
        .unwrap();
    assert_eq!(approved.status, AccountStatus::Active);

    // Teto de convites ativos (fail-closed).
    let mut ws_cap = WorkspaceAccounts::new(WS_A).unwrap();
    ws_cap
        .insert_account(make_account(
            &catalog,
            "usr-principal",
            "titular.cap",
            "titular.cap@exemplo.test",
            "master_admin",
            "office_principal",
            true,
            AccountStatus::Active,
            PRINCIPAL_PW,
        ))
        .unwrap();
    for i in 0..MAX_ACTIVE_INVITES {
        ws_cap
            .create_invite(
                &catalog,
                &SESSION_SECRET,
                CreateInviteInput {
                    actor_user_id: "usr-principal",
                    email: &format!("cap{i}@exemplo.test"),
                    role: "collaborator",
                    office_role_id: "associate",
                    member_kind: None,
                    permission_overrides: &[],
                    requires_approval: false,
                    ttl_ms: INVITE_DEFAULT_TTL_MS,
                },
                NOW_MS,
            )
            .unwrap();
    }
    assert!(matches!(
        ws_cap.create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-principal",
                email: "cap.overflow@exemplo.test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: None,
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        ),
        Err(SecurityError::AccountConflict(_))
    ));

    // Alteração de papel: bloqueia auto-escalonamento, promoção a admin por gestor,
    // promoção a titular e rebaixamento do titular.
    let s_novo = sessions
        .create(new_session_for("usr-novo", "novo.sintetico", WS_A), NOW_MS)
        .unwrap();
    assert!(matches!(
        ws.change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-manager",
                target_user_id: "usr-manager",
                next_role: "admin",
                next_office_role_id: "office_manager",
                next_permission_overrides: &[],
                next_member_kind: None,
            },
            NOW_MS + 3000,
        ),
        Err(SecurityError::RoleEscalation)
    ));
    assert!(matches!(
        ws.change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-manager",
                target_user_id: "usr-novo",
                next_role: "admin",
                next_office_role_id: "office_manager",
                next_permission_overrides: &[],
                next_member_kind: None,
            },
            NOW_MS + 3000,
        ),
        Err(SecurityError::RoleEscalation)
    ));
    assert!(matches!(
        ws.change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-principal",
                target_user_id: "usr-novo",
                next_role: "master_admin",
                next_office_role_id: "office_principal",
                next_permission_overrides: &[],
                next_member_kind: None,
            },
            NOW_MS + 3000,
        ),
        Err(SecurityError::PrincipalTransferRequired)
    ));
    assert!(matches!(
        ws.change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-manager",
                target_user_id: "usr-principal",
                next_role: "collaborator",
                next_office_role_id: "associate",
                next_permission_overrides: &[],
                next_member_kind: None,
            },
            NOW_MS + 3000,
        ),
        Err(SecurityError::PrincipalProtected(_))
    ));
    let promoted = ws
        .change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-manager",
                target_user_id: "usr-novo",
                next_role: "collaborator",
                next_office_role_id: "partner",
                next_permission_overrides: &["finance.read".into()],
                next_member_kind: Some("lawyer"),
            },
            NOW_MS + 3000,
        )
        .unwrap();
    assert_eq!(promoted.account.office_role_id, "partner");
    assert_eq!(promoted.revoked_sessions, 1);
    assert!(sessions
        .authenticate(&s_novo.token, NOW_MS + 4000)
        .is_none());

    // Suspensão do titular é proibida; suspensão de associado revoga sessões/dispositivos e reativa.
    assert!(matches!(
        ws.suspend_account(
            &catalog,
            &mut sessions,
            &mut devices,
            "usr-manager",
            "usr-principal",
            NOW_MS + 4000,
        ),
        Err(SecurityError::PrincipalProtected(_))
    ));
    let s_assoc = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    add_trusted_device(&mut devices, "associado.sintetico", WS_A, "UA", NOW_MS).unwrap();
    let suspended = ws
        .suspend_account(
            &catalog,
            &mut sessions,
            &mut devices,
            "usr-manager",
            "usr-assoc",
            NOW_MS + 4000,
        )
        .unwrap();
    assert_eq!(suspended.account.status, AccountStatus::Suspended);
    assert_eq!(suspended.revoked_sessions, 1);
    assert_eq!(suspended.revoked_trusted_devices, 1);
    assert!(sessions
        .authenticate(&s_assoc.token, NOW_MS + 5000)
        .is_none());
    let reactivated = ws
        .reactivate_account(&catalog, "usr-manager", "usr-assoc", NOW_MS + 5000)
        .unwrap();
    assert_eq!(reactivated.status, AccountStatus::Active);

    // Transferência de titularidade exige step-up válido para office:ownership.
    let s_principal = sessions
        .create(
            new_session_for("usr-principal", "titular.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let s_manager = sessions
        .create(
            new_session_for("usr-manager", "gestor.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let principal_sid = SessionStore::key_for_token(&s_principal.token);
    let wrong_scope_proof = issue_step_up_proof(
        &SESSION_SECRET,
        StepUpContext {
            session_id: &principal_sid,
            user_id: "usr-principal",
            workspace_id: WS_A,
            scope: StepUpScope::VaultWrite,
        },
        STEP_UP_RECOMMENDED_TTL_MS,
        NOW_MS + 5000,
    )
    .unwrap();
    assert!(matches!(
        ws.transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-principal",
                actor_session_id: &principal_sid,
                target_user_id: "usr-manager",
                step_up_token: wrong_scope_proof.expose_token(),
            },
            NOW_MS + 6000,
        ),
        Err(SecurityError::StepUpRequired)
    ));

    let valid_proof = issue_step_up_proof(
        &SESSION_SECRET,
        StepUpContext {
            session_id: &principal_sid,
            user_id: "usr-principal",
            workspace_id: WS_A,
            scope: StepUpScope::OfficeOwnership,
        },
        STEP_UP_RECOMMENDED_TTL_MS,
        NOW_MS + 6000,
    )
    .unwrap();
    // Pré-condição inválida (alvo inexistente) NÃO queima o step-up.
    assert!(ws
        .transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-principal",
                actor_session_id: &principal_sid,
                target_user_id: "usr-inexistente",
                step_up_token: valid_proof.expose_token(),
            },
            NOW_MS + 6500,
        )
        .is_err());
    assert!(step_up_cache.is_empty());

    let transfer = ws
        .transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-principal",
                actor_session_id: &principal_sid,
                target_user_id: "usr-manager",
                step_up_token: valid_proof.expose_token(),
            },
            NOW_MS + 7000,
        )
        .unwrap();
    assert_eq!(transfer.previous_owner.office_role_id, "office_manager");
    assert_eq!(transfer.previous_owner.role, "admin");
    assert!(!transfer.previous_owner.is_principal);
    assert_eq!(transfer.new_owner.office_role_id, "office_principal");
    assert_eq!(transfer.new_owner.role, "master_admin");
    assert!(transfer.new_owner.is_principal);
    assert_eq!(transfer.revoked_sessions, 2);
    assert!(sessions
        .authenticate(&s_principal.token, NOW_MS + 8000)
        .is_none());
    assert!(sessions
        .authenticate(&s_manager.token, NOW_MS + 8000)
        .is_none());
    // Replay da prova de step-up após a troca falha.
    assert!(matches!(
        ws.transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-manager",
                actor_session_id: &principal_sid,
                target_user_id: "usr-principal",
                step_up_token: valid_proof.expose_token(),
            },
            NOW_MS + 8000,
        ),
        Err(SecurityError::StepUpRequired)
    ));
}

#[test]
fn snapshot_cifrado_sessoes_e_dispositivos_limites_e_isolamento() {
    let key = key_a();
    let other_key = key_b();
    let mut sessions = SessionStore::new();
    let mut devices: Vec<TrustedDevice> = Vec::new();

    let s_active = sessions
        .create(
            new_session_for("usr-1", "ana.sintetica", WS_A),
            NOW_MS - 60_000,
        )
        .unwrap();
    let s_idle_later = sessions
        .create(
            new_session_for("usr-2", "bia.sintetica", WS_A),
            NOW_MS - SESSION_IDLE_MS + 10_000,
        )
        .unwrap();
    let (dev_token, _) = add_trusted_device(
        &mut devices,
        "ana.sintetica",
        WS_A,
        "Browser/1.0",
        NOW_MS - 60_000,
    )
    .unwrap();

    let bytes = seal_sessions_snapshot_bytes(&key, WS_A, &sessions, &devices, NOW_MS).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    // Nenhum token de sessão, CSRF ou dispositivo em claro no envelope gravado.
    assert!(!text.contains(&s_active.token));
    assert!(!text.contains(&s_active.session.csrf_token));
    assert!(!text.contains(&dev_token));

    // Abertura logo após o "reinício" restaura ambas as sessões e o dispositivo.
    let mut opened = open_sessions_snapshot_bytes(&bytes, &key, WS_A, NOW_MS + 5_000).unwrap();
    assert_eq!(opened.workspace_id, WS_A);
    assert_eq!(opened.sessions.len(), 2);
    assert_eq!(opened.discarded_sessions, 0);
    assert_eq!(opened.trusted_devices.len(), 1);
    assert!(!format!("{opened:?}").contains(&s_active.session.csrf_token));
    assert!(opened
        .sessions
        .authenticate(&s_active.token, NOW_MS + 5_000)
        .is_some());
    assert!(opened
        .sessions
        .authenticate(&s_idle_later.token, NOW_MS + 5_000)
        .is_some());
    assert!(atrium_security::find_trusted_device(
        &opened.trusted_devices,
        &dev_token,
        "Browser/1.0",
        NOW_MS + 5_000
    )
    .is_some());

    // Abertura depois que s_idle_later fica ociosa (10_001 ms após NOW_MS) descarta só ela.
    let after_idle = open_sessions_snapshot_bytes(&bytes, &key, WS_A, NOW_MS + 10_001).unwrap();
    assert_eq!(after_idle.sessions.len(), 1);
    assert_eq!(after_idle.discarded_sessions, 1);

    // Abertura após expiração absoluta e vencimento do dispositivo descarta tudo.
    let after_all = open_sessions_snapshot_bytes(
        &bytes,
        &key,
        WS_A,
        NOW_MS + SESSION_MAX_AGE_MS + TRUSTED_DEVICE_MAX_AGE_MS,
    )
    .unwrap();
    assert!(after_all.sessions.is_empty());
    assert_eq!(after_all.discarded_sessions, 2);
    assert!(after_all.trusted_devices.is_empty());
    assert_eq!(after_all.discarded_trusted_devices, 1);

    // Chave errada e adulteração falham com DecryptionFailed.
    assert!(matches!(
        open_sessions_snapshot_bytes(&bytes, &other_key, WS_A, NOW_MS),
        Err(SecurityError::DecryptionFailed)
    ));
    let mut env: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    env.encrypted.ciphertext.push('A');
    assert!(matches!(
        open_sessions_snapshot(&env, &key, WS_A, NOW_MS),
        Err(SecurityError::DecryptionFailed)
    ));

    // Workspace errado no cabeçalho ou adulterado falha com WorkspaceMismatch.
    assert!(matches!(
        open_sessions_snapshot_bytes(&bytes, &key, WS_B, NOW_MS),
        Err(SecurityError::WorkspaceMismatch)
    ));
    let mut swapped_ws: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    swapped_ws.workspace_id = WS_B.into();
    assert!(matches!(
        open_sessions_snapshot(&swapped_ws, &key, WS_B, NOW_MS),
        Err(SecurityError::WorkspaceMismatch)
    ));

    // Cabeçalho com contagem acima do teto falha antes de decifrar (mesmo com chave errada).
    let mut over_count: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    over_count.session_count = MAX_SNAPSHOT_SESSIONS + 1;
    assert!(matches!(
        open_sessions_snapshot(&over_count, &other_key, WS_A, NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));
    // Teto de dispositivos no cabeçalho também falha antes de decifrar.
    let mut over_dev: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    over_dev.trusted_device_count = MAX_SNAPSHOT_TRUSTED_DEVICES + 1;
    assert!(matches!(
        open_sessions_snapshot(&over_dev, &other_key, WS_A, NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));
    // Divergência entre contagem do cabeçalho e payload decifrado falha.
    let mut lied_count: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    lied_count.session_count = 1;
    assert!(matches!(
        open_sessions_snapshot(&lied_count, &key, WS_A, NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));
    // Versão/schema/algoritmo inválidos.
    let mut bad_ver: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    bad_ver.version = SESSIONS_SNAPSHOT_VERSION + 1;
    assert!(matches!(
        open_sessions_snapshot(&bad_ver, &key, WS_A, NOW_MS),
        Err(SecurityError::UnsupportedEnvelopeVersion)
    ));
    let mut bad_schema: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    bad_schema.schema = format!("{SESSIONS_SNAPSHOT_SCHEMA}-outro");
    assert!(matches!(
        open_sessions_snapshot(&bad_schema, &key, WS_A, NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));
    let mut bad_alg: SessionsSnapshotEnvelope = serde_json::from_slice(&bytes).unwrap();
    bad_alg.algorithm = "chacha20".into();
    assert!(matches!(
        open_sessions_snapshot(&bad_alg, &key, WS_A, NOW_MS),
        Err(SecurityError::UnsupportedAlgorithm)
    ));

    // Teto de bytes verificado antes de parsear JSON / decifrar.
    let huge = vec![b' '; MAX_SNAPSHOT_BYTES + 1];
    assert!(matches!(
        open_sessions_snapshot_bytes(&huge, &key, WS_A, NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));

    // Sessão de outro workspace é recusada na selagem (fail-closed).
    let mut mixed_sessions = SessionStore::new();
    mixed_sessions
        .create(new_session_for("usr-x", "outro.ws", WS_B), NOW_MS)
        .unwrap();
    assert!(matches!(
        seal_sessions_snapshot(&key, WS_A, &mixed_sessions, &[], NOW_MS),
        Err(SecurityError::WorkspaceMismatch)
    ));

    // Acima do teto por conta: a selagem retém só os mais novos.
    let mut many_devices = Vec::new();
    for i in 0..12u64 {
        let (_, d) = atrium_security::create_trusted_device(
            "ana.sintetica",
            WS_A,
            &format!("UA/{i}"),
            NOW_MS + i,
        )
        .unwrap();
        many_devices.push(d);
    }
    let env_devices =
        seal_sessions_snapshot(&key, WS_A, &sessions, &many_devices, NOW_MS + 100).unwrap();
    assert_eq!(
        env_devices.trusted_device_count,
        TRUSTED_DEVICES_MAX_PER_ACCOUNT
    );

    // Payload adulterado internamente com > MAX_SNAPSHOT_SESSIONS (header mentindo 0)
    // é recusado durante a desserialização limitada.
    let fake_entries: Vec<serde_json::Value> = (0..=MAX_SNAPSHOT_SESSIONS)
        .map(|i| {
            serde_json::json!({
                "keyHash": base64url_encode(&[i as u8; 32]),
                "session": {
                    "id": "u",
                    "username": "u",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": "csrf-sintetico",
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + 60_000
                }
            })
        })
        .collect();
    let crafted_plain = serde_json::to_vec(&serde_json::json!({
        "schema": SESSIONS_SNAPSHOT_SCHEMA,
        "workspaceId": WS_A,
        "createdAtMs": NOW_MS,
        "sessions": fake_entries,
        "trustedDevices": []
    }))
    .unwrap();
    let crafted_env = SessionsSnapshotEnvelope {
        version: SESSIONS_SNAPSHOT_VERSION,
        schema: SESSIONS_SNAPSHOT_SCHEMA.into(),
        algorithm: "aes-256-gcm".into(),
        workspace_id: WS_A.into(),
        created_at_ms: NOW_MS,
        session_count: 0,
        trusted_device_count: 0,
        encrypted: atrium_security::encrypt_bytes(&key, &crafted_plain).unwrap(),
    };
    assert!(matches!(
        open_sessions_snapshot(&crafted_env, &key, WS_A, NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));
}

#[test]
fn b1_revogacao_de_sessoes_isolada_por_workspace() {
    let (catalog, mut ws_a) = setup_workspace();
    let mut sessions = SessionStore::new();
    let mut devices: Vec<TrustedDevice> = Vec::new();
    let mut step_up_cache = StepUpReplayCache::new();

    // Sessões homônimas em WS_B no mesmo SessionStore compartilhado.
    let b_principal = sessions
        .create(
            new_session_for("usr-b-p", "titular.sintetico", WS_B),
            NOW_MS,
        )
        .unwrap();
    let b_manager = sessions
        .create(new_session_for("usr-b-m", "gestor.sintetico", WS_B), NOW_MS)
        .unwrap();
    let b_assoc = sessions
        .create(
            new_session_for("usr-b-a", "associado.sintetico", WS_B),
            NOW_MS,
        )
        .unwrap();
    add_trusted_device(&mut devices, "associado.sintetico", WS_B, "UA/B", NOW_MS).unwrap();

    // 1. revoke_all_for_user_in_workspace direto (inclusive except_token de WS_B).
    let a_assoc_1 = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let a_assoc_2 = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let removed = sessions.revoke_all_for_user_in_workspace(
        WS_A,
        "associado.sintetico",
        Some(&b_assoc.token),
    );
    assert_eq!(removed, 2);
    assert!(sessions.authenticate(&a_assoc_1.token, NOW_MS).is_none());
    assert!(sessions.authenticate(&a_assoc_2.token, NOW_MS).is_none());
    assert!(sessions.authenticate(&b_assoc.token, NOW_MS).is_some());

    // 2. change_password em WS_A não derruba WS_B.
    let a_assoc_keep = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let a_assoc_drop = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS,
        )
        .unwrap();
    let changed = ws_a
        .change_password(
            &mut sessions,
            &mut devices,
            PasswordChangeInput {
                user_id: "usr-assoc",
                current_password: ASSOC_PW,
                new_password: NEW_PW,
                keep_session_token: Some(&a_assoc_keep.token),
            },
            NOW_MS + 1000,
        )
        .unwrap();
    assert_eq!(changed.revoked_sessions, 1);
    assert_eq!(changed.revoked_trusted_devices, 0);
    assert!(sessions
        .authenticate(&a_assoc_keep.token, NOW_MS + 1000)
        .is_some());
    assert!(sessions
        .authenticate(&a_assoc_drop.token, NOW_MS + 1000)
        .is_none());
    assert!(sessions
        .authenticate(&b_assoc.token, NOW_MS + 1000)
        .is_some());

    // 3. confirm_password_reset em WS_A não derruba WS_B.
    let mut forgot = ws_a
        .request_password_reset(
            &SESSION_SECRET,
            "associado@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS + 2000,
        )
        .unwrap();
    let reset_token = forgot.take_issued_for_delivery().unwrap();
    let reset = ws_a
        .confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            reset_token.expose_token(),
            "Resetada-Forte-2029!",
            NOW_MS + 3000,
        )
        .unwrap();
    assert_eq!(reset.revoked_sessions, 1);
    assert!(sessions
        .authenticate(&a_assoc_keep.token, NOW_MS + 3000)
        .is_none());
    assert!(sessions
        .authenticate(&b_assoc.token, NOW_MS + 3000)
        .is_some());

    // 4. change_account_role em WS_A não derruba WS_B.
    let a_assoc_role = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS + 3000,
        )
        .unwrap();
    let role_res = ws_a
        .change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-manager",
                target_user_id: "usr-assoc",
                next_role: "collaborator",
                next_office_role_id: "partner",
                next_permission_overrides: &[],
                next_member_kind: Some("lawyer"),
            },
            NOW_MS + 4000,
        )
        .unwrap();
    assert_eq!(role_res.revoked_sessions, 1);
    assert!(sessions
        .authenticate(&a_assoc_role.token, NOW_MS + 4000)
        .is_none());
    assert!(sessions
        .authenticate(&b_assoc.token, NOW_MS + 4000)
        .is_some());

    // 5. suspend_account em WS_A não derruba WS_B.
    let a_assoc_susp = sessions
        .create(
            new_session_for("usr-assoc", "associado.sintetico", WS_A),
            NOW_MS + 4000,
        )
        .unwrap();
    let susp_res = ws_a
        .suspend_account(
            &catalog,
            &mut sessions,
            &mut devices,
            "usr-manager",
            "usr-assoc",
            NOW_MS + 5000,
        )
        .unwrap();
    assert_eq!(susp_res.revoked_sessions, 1);
    assert!(sessions
        .authenticate(&a_assoc_susp.token, NOW_MS + 5000)
        .is_none());
    assert!(sessions
        .authenticate(&b_assoc.token, NOW_MS + 5000)
        .is_some());
    assert_eq!(devices.len(), 1);

    // 6. transfer_ownership em WS_A não derruba titular nem gestor homônimos de WS_B.
    let a_principal = sessions
        .create(
            new_session_for("usr-principal", "titular.sintetico", WS_A),
            NOW_MS + 5000,
        )
        .unwrap();
    let a_manager = sessions
        .create(
            new_session_for("usr-manager", "gestor.sintetico", WS_A),
            NOW_MS + 5000,
        )
        .unwrap();
    let principal_sid = SessionStore::key_for_token(&a_principal.token);
    let step_up = issue_step_up_proof(
        &SESSION_SECRET,
        StepUpContext {
            session_id: &principal_sid,
            user_id: "usr-principal",
            workspace_id: WS_A,
            scope: StepUpScope::OfficeOwnership,
        },
        STEP_UP_RECOMMENDED_TTL_MS,
        NOW_MS + 5000,
    )
    .unwrap();
    let xfer = ws_a
        .transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-principal",
                actor_session_id: &principal_sid,
                target_user_id: "usr-manager",
                step_up_token: step_up.expose_token(),
            },
            NOW_MS + 6000,
        )
        .unwrap();
    assert_eq!(xfer.revoked_sessions, 2);
    assert!(sessions
        .authenticate(&a_principal.token, NOW_MS + 6000)
        .is_none());
    assert!(sessions
        .authenticate(&a_manager.token, NOW_MS + 6000)
        .is_none());
    assert!(sessions
        .authenticate(&b_principal.token, NOW_MS + 6000)
        .is_some());
    assert!(sessions
        .authenticate(&b_manager.token, NOW_MS + 6000)
        .is_some());
}

#[test]
fn b2_b3_b4_i3_snapshot_step_up_ttl_precedencia_limites_e_descarte_seletivo() {
    use atrium_security::{encrypt_bytes, MAX_SAFE_JS_INTEGER, MAX_SNAPSHOT_PLAINTEXT_BYTES};

    let key = key_a();

    // B-2a: Session::step_up_valid_at falha fechado para step_up_at_ms futuro ou zero.
    let mut store = SessionStore::new();
    let created = store
        .create(new_session_for("usr-1", "ana.sintetica", WS_A), NOW_MS)
        .unwrap();
    let mut future_step_up = created.session.clone();
    future_step_up.step_up_at_ms = Some(u64::MAX);
    assert!(!future_step_up.step_up_valid_at(NOW_MS));
    future_step_up.step_up_at_ms = Some(NOW_MS + 1);
    assert!(!future_step_up.step_up_valid_at(NOW_MS));
    future_step_up.step_up_at_ms = Some(0);
    assert!(!future_step_up.step_up_valid_at(NOW_MS));
    future_step_up.step_up_at_ms = Some(NOW_MS);
    assert!(future_step_up.step_up_valid_at(NOW_MS));

    // B-2b: seal_sessions_snapshot recusa step_up_at_ms futuro (u64::MAX) e < created_at_ms.
    for bad_step_up in [u64::MAX, NOW_MS + 1, NOW_MS - 1] {
        let mut s = created.session.clone();
        s.step_up_at_ms = Some(bad_step_up);
        let mut bad_store = SessionStore::new();
        bad_store.restore_snapshot(
            vec![(SessionStore::key_for_token(&created.token), s)],
            NOW_MS,
        );
        assert!(matches!(
            seal_sessions_snapshot(&key, WS_A, &bad_store, &[], NOW_MS),
            Err(SecurityError::InvalidEnvelope)
        ));
    }

    // B-2c: seal_sessions_snapshot recusa TrustedDevice com TTL > 30 dias.
    let (_, mut long_dev) =
        atrium_security::create_trusted_device("ana.sintetica", WS_A, "UA/1", NOW_MS).unwrap();
    long_dev.expires_at_ms = MAX_SAFE_JS_INTEGER as u64;
    assert!(matches!(
        seal_sessions_snapshot(&key, WS_A, &store, &[long_dev.clone()], NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));
    long_dev.expires_at_ms = NOW_MS + TRUSTED_DEVICE_MAX_AGE_MS + 1;
    assert!(matches!(
        seal_sessions_snapshot(&key, WS_A, &store, &[long_dev.clone()], NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));

    // B-3a: WorkspaceMismatch tem precedência antes de erros de versão/schema/algoritmo/header.
    let valid_b_bytes =
        seal_sessions_snapshot_bytes(&key, WS_B, &SessionStore::new(), &[], NOW_MS).unwrap();
    for mutator in [
        (|e: &mut SessionsSnapshotEnvelope| e.version = 99) as fn(&mut SessionsSnapshotEnvelope),
        |e| e.schema = "schema-desconhecido".into(),
        |e| e.algorithm = "chacha20".into(),
        |e| e.created_at_ms = 0,
        |e| e.session_count = MAX_SNAPSHOT_SESSIONS + 1,
        |e| e.encrypted.ciphertext.clear(),
    ] {
        let mut bad_env: SessionsSnapshotEnvelope = serde_json::from_slice(&valid_b_bytes).unwrap();
        mutator(&mut bad_env);
        assert!(matches!(
            open_sessions_snapshot(&bad_env, &key, WS_A, NOW_MS),
            Err(SecurityError::WorkspaceMismatch)
        ));
        let bad_bytes = serde_json::to_vec(&bad_env).unwrap();
        assert!(matches!(
            open_sessions_snapshot_bytes(&bad_bytes, &key, WS_A, NOW_MS),
            Err(SecurityError::WorkspaceMismatch)
        ));
    }

    // B-3b: Pós-decifragem, payload de WS_B com schema inválido/contagem divergente -> WorkspaceMismatch.
    let bad_payload_ws = serde_json::to_vec(&serde_json::json!({
        "schema": "schema-errado",
        "workspaceId": WS_B,
        "createdAtMs": NOW_MS,
        "sessions": [],
        "trustedDevices": []
    }))
    .unwrap();
    let forged_hdr = SessionsSnapshotEnvelope {
        version: SESSIONS_SNAPSHOT_VERSION,
        schema: SESSIONS_SNAPSHOT_SCHEMA.into(),
        algorithm: "aes-256-gcm".into(),
        workspace_id: WS_A.into(),
        created_at_ms: NOW_MS,
        session_count: 5,
        trusted_device_count: 3,
        encrypted: encrypt_bytes(&key, &bad_payload_ws).unwrap(),
    };
    assert!(matches!(
        open_sessions_snapshot(&forged_hdr, &key, WS_A, NOW_MS),
        Err(SecurityError::WorkspaceMismatch)
    ));

    // B-3c: Sessão 0 corrompida + sessão 1 de WS_B -> WorkspaceMismatch (e idem em seal).
    let mixed_plain = serde_json::to_vec(&serde_json::json!({
        "schema": SESSIONS_SNAPSHOT_SCHEMA,
        "workspaceId": WS_A,
        "createdAtMs": NOW_MS,
        "sessions": [
            {
                "keyHash": "invalido",
                "session": {
                    "id": "u",
                    "username": "u",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": "",
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + 60_000
                }
            },
            {
                "keyHash": SessionStore::key_for_token("tok-b"),
                "session": {
                    "id": "ub",
                    "username": "ub",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_B,
                    "csrfToken": "csrf-b-valido",
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + 60_000
                }
            }
        ],
        "trustedDevices": []
    }))
    .unwrap();
    let mixed_env = SessionsSnapshotEnvelope {
        version: SESSIONS_SNAPSHOT_VERSION,
        schema: SESSIONS_SNAPSHOT_SCHEMA.into(),
        algorithm: "aes-256-gcm".into(),
        workspace_id: WS_A.into(),
        created_at_ms: NOW_MS,
        session_count: 2,
        trusted_device_count: 0,
        encrypted: encrypt_bytes(&key, &mixed_plain).unwrap(),
    };
    assert!(matches!(
        open_sessions_snapshot(&mixed_env, &key, WS_A, NOW_MS),
        Err(SecurityError::WorkspaceMismatch)
    ));
    let mut bad_corrupt_ws = SessionStore::new();
    let mut s_corrupt = created.session.clone();
    s_corrupt.csrf_token.clear();
    let mut s_other_ws = created.session.clone();
    s_other_ws.workspace_id = WS_B.into();
    bad_corrupt_ws.restore_snapshot(
        vec![
            (SessionStore::key_for_token("tok-1"), s_corrupt),
            (SessionStore::key_for_token("tok-2"), s_other_ws),
        ],
        NOW_MS,
    );
    assert!(matches!(
        seal_sessions_snapshot(&key, WS_A, &bad_corrupt_ws, &[], NOW_MS),
        Err(SecurityError::WorkspaceMismatch)
    ));

    // B-4a: seal_sessions_snapshot falha fechado acima de 4 * MAX_SNAPSHOT_SESSIONS.
    let mut huge_store = SessionStore::new();
    for i in 0..=(MAX_SNAPSHOT_SESSIONS * 4) {
        let mut inp = new_session_for("usr-1", "ana.sintetica", WS_A);
        inp.user_id = format!("u-{i}");
        huge_store.create(inp, NOW_MS).unwrap();
    }
    assert!(matches!(
        seal_sessions_snapshot(&key, WS_A, &huge_store, &[], NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));

    // B-4b: Plaintext entre MAX_SNAPSHOT_PLAINTEXT_BYTES (~3 MiB) e 4 MiB falha em seal
    //       (nunca emite Ok(envelope) ilegível em to_json_bytes/open_sessions_snapshot_bytes).
    let mut oversize_store = SessionStore::new();
    let big_perm = "p".repeat(330_000);
    for i in 0..10 {
        let mut inp = new_session_for("usr-big", "ana.sintetica", WS_A);
        inp.user_id = format!("big-{i}");
        inp.permissions = vec![big_perm.clone()];
        oversize_store.create(inp, NOW_MS).unwrap();
    }
    assert!(matches!(
        seal_sessions_snapshot(&key, WS_A, &oversize_store, &[], NOW_MS),
        Err(SecurityError::InvalidEnvelope)
    ));

    // Logo abaixo do teto de plaintext, seal -> to_json_bytes -> open passa integralmente.
    let mut fit_store = SessionStore::new();
    let fit_perm = "p".repeat(MAX_SNAPSHOT_PLAINTEXT_BYTES - 10_000);
    let mut fit_inp = new_session_for("usr-fit", "ana.sintetica", WS_A);
    fit_inp.permissions = vec![fit_perm];
    fit_store.create(fit_inp, NOW_MS).unwrap();
    let fit_env = seal_sessions_snapshot(&key, WS_A, &fit_store, &[], NOW_MS).unwrap();
    let fit_bytes = fit_env.to_json_bytes().unwrap();
    assert!(fit_bytes.len() <= MAX_SNAPSHOT_BYTES);
    let fit_opened = open_sessions_snapshot_bytes(&fit_bytes, &key, WS_A, NOW_MS).unwrap();
    assert_eq!(fit_opened.sessions.len(), 1);

    // I-3: Descarte seletivo de entradas individuais expiradas/corrompidas/duplicadas
    //      preservando as sessões e dispositivos válidos do mesmo workspace.
    let valid_key_hash = SessionStore::key_for_token(&created.token);
    let expired_key_hash = SessionStore::key_for_token("tok-expirado");
    let bad_step_key_hash = SessionStore::key_for_token("tok-step-futuro");
    let (valid_dev_token, valid_dev) =
        atrium_security::create_trusted_device("ana.sintetica", WS_A, "Browser/OK", NOW_MS)
            .unwrap();
    let (_, long_ok_dev) =
        atrium_security::create_trusted_device("ana.sintetica", WS_A, "Browser/Long", NOW_MS)
            .unwrap();
    let mixed_valid_plain = serde_json::to_vec(&serde_json::json!({
        "schema": SESSIONS_SNAPSHOT_SCHEMA,
        "workspaceId": WS_A,
        "createdAtMs": NOW_MS,
        "sessions": [
            {
                "keyHash": valid_key_hash,
                "session": {
                    "id": "usr-1",
                    "username": "ana.sintetica",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": created.session.csrf_token,
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + SESSION_MAX_AGE_MS
                }
            },
            {
                "keyHash": valid_key_hash,
                "session": {
                    "id": "usr-1",
                    "username": "ana.sintetica",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": created.session.csrf_token,
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + SESSION_MAX_AGE_MS
                }
            },
            {
                "keyHash": expired_key_hash,
                "session": {
                    "id": "usr-exp",
                    "username": "exp",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": "csrf-exp",
                    "createdAt": NOW_MS - SESSION_IDLE_MS - 5000,
                    "lastSeenAt": NOW_MS - SESSION_IDLE_MS - 1000,
                    "expiresAt": NOW_MS + 60_000
                }
            },
            {
                "keyHash": "nao-eh-hash-32b",
                "session": {
                    "id": "usr-bad",
                    "username": "bad",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": "",
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + 60_000
                }
            },
            {
                "keyHash": bad_step_key_hash,
                "session": {
                    "id": "usr-step",
                    "username": "step",
                    "role": "collaborator",
                    "officeRoleId": "associate",
                    "workspaceId": WS_A,
                    "csrfToken": "csrf-step",
                    "createdAt": NOW_MS,
                    "lastSeenAt": NOW_MS,
                    "expiresAt": NOW_MS + 60_000,
                    "stepUpAt": u64::MAX
                }
            }
        ],
        "trustedDevices": [
            {
                "id": valid_dev.id,
                "tokenHash": valid_dev.token_hash,
                "userAgentHash": valid_dev.user_agent_hash,
                "username": valid_dev.username,
                "workspaceId": WS_A,
                "createdAt": NOW_MS,
                "expiresAt": valid_dev.expires_at_ms
            },
            {
                "id": valid_dev.id,
                "tokenHash": valid_dev.token_hash,
                "userAgentHash": valid_dev.user_agent_hash,
                "username": valid_dev.username,
                "workspaceId": WS_A,
                "createdAt": NOW_MS,
                "expiresAt": valid_dev.expires_at_ms
            },
            {
                "id": "dev-corrupt",
                "tokenHash": "curto",
                "userAgentHash": valid_dev.user_agent_hash,
                "username": "ana.sintetica",
                "workspaceId": WS_A,
                "createdAt": NOW_MS,
                "expiresAt": NOW_MS + 60_000
            },
            {
                "id": long_ok_dev.id,
                "tokenHash": long_ok_dev.token_hash,
                "userAgentHash": long_ok_dev.user_agent_hash,
                "username": "ana.sintetica",
                "workspaceId": WS_A,
                "createdAt": NOW_MS,
                "expiresAt": NOW_MS + TRUSTED_DEVICE_MAX_AGE_MS + 1
            }
        ]
    }))
    .unwrap();
    let selective_env = SessionsSnapshotEnvelope {
        version: SESSIONS_SNAPSHOT_VERSION,
        schema: SESSIONS_SNAPSHOT_SCHEMA.into(),
        algorithm: "aes-256-gcm".into(),
        workspace_id: WS_A.into(),
        created_at_ms: NOW_MS,
        session_count: 5,
        trusted_device_count: 4,
        encrypted: encrypt_bytes(&key, &mixed_valid_plain).unwrap(),
    };
    let mut selective = open_sessions_snapshot(&selective_env, &key, WS_A, NOW_MS).unwrap();
    assert_eq!(selective.sessions.len(), 1);
    assert_eq!(selective.discarded_sessions, 4);
    assert!(selective
        .sessions
        .authenticate(&created.token, NOW_MS)
        .is_some());
    assert_eq!(selective.trusted_devices.len(), 1);
    assert_eq!(selective.discarded_trusted_devices, 3);
    assert!(atrium_security::find_trusted_device(
        &selective.trusted_devices,
        &valid_dev_token,
        "Browser/OK",
        NOW_MS
    )
    .is_some());
}

#[test]
fn i1_i2_i4_i5_s1_s2_rbac_hydrate_persistencia_invariantes_e_matriz_dominios() {
    use atrium_security::{
        sign_setup_token, CustomOfficeRole, InviteRecord, PersistedAccountInput,
        PersistedInviteInput, SetupTokenPayload, MAX_SAFE_JS_INTEGER, MAX_TOTAL_INVITES,
    };

    let (mut catalog, mut ws) = setup_workspace();
    let mut sessions = SessionStore::new();
    let mut devices: Vec<TrustedDevice> = Vec::new();
    let mut step_up_cache = StepUpReplayCache::new();

    // Papel próprio restrito com apenas members.invite.
    catalog.register_workspace_roles(
        WS_A,
        &[CustomOfficeRole::new(
            "recruiter",
            WS_A,
            "Recrutamento",
            vec!["members.invite".into()],
        )],
    );
    ws.insert_account(make_account(
        &catalog,
        "usr-recruiter",
        "recrutador.sintetico",
        "recrutador@exemplo.test",
        "collaborator",
        "recruiter",
        false,
        AccountStatus::Active,
        ASSOC_PW,
    ))
    .unwrap();

    // I-1a: revoke_invite exige hierarquia sobre papel legado admin e papel de escritório.
    let admin_partner_invite = ws
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-principal",
                email: "admin.partner@exemplo.test",
                role: "admin",
                office_role_id: "partner",
                member_kind: Some("lawyer"),
                permission_overrides: &[],
                requires_approval: true,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        )
        .unwrap();
    assert!(matches!(
        ws.revoke_invite(
            &catalog,
            "usr-manager",
            &admin_partner_invite.invite.id,
            NOW_MS + 100
        ),
        Err(SecurityError::RoleEscalation)
    ));
    assert!(matches!(
        ws.revoke_invite(
            &catalog,
            "usr-recruiter",
            &admin_partner_invite.invite.id,
            NOW_MS + 100
        ),
        Err(SecurityError::RoleEscalation)
    ));

    // I-1b: approve/suspend/reactivate/change_role recusam office_manager sobre admin legado.
    let pending_admin = ws
        .accept_invite(
            &catalog,
            &SESSION_SECRET,
            admin_partner_invite.expose_token(),
            AcceptInviteInput {
                user_id: Some("usr-admin-partner"),
                username: "admin.partner",
                display_name: "Admin Partner Sintético",
                email: "admin.partner@exemplo.test",
                password: NEW_PW,
            },
            NOW_MS + 200,
        )
        .unwrap();
    assert_eq!(pending_admin.status, AccountStatus::PendingApproval);
    assert!(matches!(
        ws.approve_account(&catalog, "usr-manager", "usr-admin-partner", NOW_MS + 300),
        Err(SecurityError::RoleEscalation)
    ));
    ws.approve_account(&catalog, "usr-principal", "usr-admin-partner", NOW_MS + 300)
        .unwrap();
    assert!(matches!(
        ws.suspend_account(
            &catalog,
            &mut sessions,
            &mut devices,
            "usr-manager",
            "usr-admin-partner",
            NOW_MS + 400
        ),
        Err(SecurityError::RoleEscalation)
    ));
    assert!(matches!(
        ws.change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-manager",
                target_user_id: "usr-admin-partner",
                next_role: "collaborator",
                next_office_role_id: "associate",
                next_permission_overrides: &[],
                next_member_kind: None,
            },
            NOW_MS + 400
        ),
        Err(SecurityError::RoleEscalation)
    ));
    ws.suspend_account(
        &catalog,
        &mut sessions,
        &mut devices,
        "usr-principal",
        "usr-admin-partner",
        NOW_MS + 400,
    )
    .unwrap();
    assert!(matches!(
        ws.reactivate_account(&catalog, "usr-manager", "usr-admin-partner", NOW_MS + 500),
        Err(SecurityError::RoleEscalation)
    ));
    ws.reactivate_account(&catalog, "usr-principal", "usr-admin-partner", NOW_MS + 500)
        .unwrap();

    // I-2: StepUpReplayCache::hydrate recusa expiração acima do TTL máximo e faz merge pelo máximo.
    let h = sha256_base64url(b"nonce-hidratacao");
    assert!(StepUpReplayCache::hydrate(vec![(h.clone(), u64::MAX)], NOW_MS).is_err());
    assert!(
        StepUpReplayCache::hydrate(vec![(h.clone(), MAX_SAFE_JS_INTEGER as u64)], NOW_MS).is_err()
    );
    assert!(
        StepUpReplayCache::hydrate(vec![(h.clone(), NOW_MS + STEP_UP_MAX_TTL_MS + 1)], NOW_MS)
            .is_err()
    );
    let merged = StepUpReplayCache::hydrate(
        vec![(h.clone(), NOW_MS + 300_000), (h.clone(), NOW_MS + 1000)],
        NOW_MS,
    )
    .unwrap();
    assert_eq!(merged.active_entries(NOW_MS + 200_000).len(), 1);

    // I-4: getters de persistência e roundtrip + teto total MAX_TOTAL_INVITES com poda.
    let mut forgot = ws
        .request_password_reset(
            &SESSION_SECRET,
            "associado@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS,
        )
        .unwrap();
    let _reset_issued = forgot.take_issued_for_delivery().unwrap();
    assert_eq!(ws.password_resets_for_persistence().count(), 1);
    let saved_reset = ws.password_resets_for_persistence().next().unwrap();
    assert!(PendingPasswordReset::from_persisted(
        saved_reset.user_id().into(),
        saved_reset.workspace_id().into(),
        saved_reset.nonce_hash().into(),
        saved_reset.token_hash().into(),
        saved_reset.issued_at_ms(),
        saved_reset.expires_at_ms(),
    )
    .is_ok());
    let saved_invite = ws
        .invites_for_persistence()
        .find(|i| i.id() == admin_partner_invite.invite.id)
        .unwrap();
    assert_eq!(
        saved_invite.accepted_by_user_id(),
        Some("usr-admin-partner")
    );
    assert_eq!(saved_invite.accepted_at_ms(), Some(NOW_MS + 200));
    assert!(InviteRecord::from_persisted(PersistedInviteInput {
        id: saved_invite.id().into(),
        workspace_id: saved_invite.workspace_id().into(),
        email: saved_invite.email().into(),
        role: saved_invite.role().into(),
        office_role_id: saved_invite.office_role_id().into(),
        member_kind: saved_invite.member_kind().into(),
        permission_overrides: saved_invite.permission_overrides().to_vec(),
        requires_approval: saved_invite.requires_approval(),
        status: saved_invite.status(),
        invited_by_user_id: saved_invite.invited_by_user_id().into(),
        accepted_by_user_id: saved_invite.accepted_by_user_id().map(str::to_owned),
        accepted_at_ms: saved_invite.accepted_at_ms(),
        revoked_by_user_id: saved_invite.revoked_by_user_id().map(str::to_owned),
        revoked_at_ms: saved_invite.revoked_at_ms(),
        nonce_hash: saved_invite.nonce_hash().into(),
        token_hash: saved_invite.token_hash().into(),
        created_at_ms: saved_invite.created_at_ms(),
        expires_at_ms: saved_invite.expires_at_ms(),
    })
    .is_ok());
    let saved_account = ws.accounts_for_persistence().next().unwrap();
    assert!(AccountRecord::from_persisted(PersistedAccountInput {
        id: saved_account.id().into(),
        username: saved_account.username().into(),
        display_name: saved_account.display_name().into(),
        email: saved_account.email().into(),
        workspace_id: saved_account.workspace_id().into(),
        role: saved_account.role().into(),
        office_role_id: saved_account.office_role_id().into(),
        member_kind: saved_account.member_kind().into(),
        is_principal: saved_account.is_principal(),
        permission_overrides: saved_account.permission_overrides().to_vec(),
        team_ids: saved_account.team_ids().to_vec(),
        status: saved_account.status(),
        salt_base64: saved_account.salt_base64().into(),
        password_hash_base64: saved_account.password_hash_base64().into(),
        mfa: saved_account.mfa().clone(),
        created_at_ms: saved_account.created_at_ms(),
        updated_at_ms: saved_account.updated_at_ms(),
    })
    .is_ok());

    // Poda de convites históricos acima de MAX_TOTAL_INVITES preserva pendente ativo.
    let mut ws_hist = WorkspaceAccounts::new(WS_A).unwrap();
    ws_hist
        .insert_account(make_account(
            &catalog,
            "usr-principal",
            "titular.hist",
            "titular.hist@exemplo.test",
            "master_admin",
            "office_principal",
            true,
            AccountStatus::Active,
            PRINCIPAL_PW,
        ))
        .unwrap();
    let active_inv = ws_hist
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-principal",
                email: "ativo@exemplo.test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: None,
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        )
        .unwrap();
    for i in 0..(MAX_TOTAL_INVITES + 10) {
        let inv = InviteRecord::from_persisted(PersistedInviteInput {
            id: format!("inv-hist-{i}"),
            workspace_id: WS_A.into(),
            email: format!("hist{i}@exemplo.test"),
            role: "collaborator".into(),
            office_role_id: "associate".into(),
            member_kind: "lawyer".into(),
            permission_overrides: vec![],
            requires_approval: false,
            status: InviteStatus::Revoked,
            invited_by_user_id: "usr-principal".into(),
            accepted_by_user_id: None,
            accepted_at_ms: None,
            revoked_by_user_id: Some("usr-principal".into()),
            revoked_at_ms: Some(NOW_MS + i as u64),
            nonce_hash: sha256_base64url(format!("n-{i}").as_bytes()),
            token_hash: sha256_base64url(format!("t-{i}").as_bytes()),
            created_at_ms: NOW_MS,
            expires_at_ms: NOW_MS + INVITE_DEFAULT_TTL_MS,
        })
        .unwrap();
        ws_hist.insert_invite(inv, NOW_MS + 1000).unwrap();
    }
    assert_eq!(ws_hist.invites_for_persistence().count(), MAX_TOTAL_INVITES);
    assert!(ws_hist
        .invites_for_persistence()
        .any(|inv| inv.id() == active_inv.invite.id));

    // I-5: member_kind inválido, segundo titular em insert_account e from_persisted endurecido.
    assert!(AccountRecord::new_with_password(
        &catalog,
        NewAccountInput {
            id: "usr-bad-kind",
            username: "bad.kind",
            display_name: "Bad Kind Sintético",
            email: "bad.kind@exemplo.test",
            workspace_id: WS_A,
            role: "collaborator",
            office_role_id: "associate",
            member_kind: Some("valor_invalido"),
            is_principal: false,
            permission_overrides: &[],
            team_ids: &[],
            status: AccountStatus::Active,
            password: NEW_PW,
        },
        NOW_MS,
    )
    .is_err());
    assert!(ws
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-principal",
                email: "bad.inv.kind@exemplo.test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: Some("valor_invalido"),
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        )
        .is_err());
    assert!(ws
        .change_account_role(
            &catalog,
            &mut sessions,
            RoleChangeInput {
                actor_user_id: "usr-principal",
                target_user_id: "usr-assoc",
                next_role: "collaborator",
                next_office_role_id: "associate",
                next_permission_overrides: &[],
                next_member_kind: Some("valor_invalido"),
            },
            NOW_MS + 1000,
        )
        .is_err());
    assert!(matches!(
        ws.insert_account(make_account(
            &catalog,
            "usr-principal-2",
            "titular2.sintetico",
            "titular2@exemplo.test",
            "master_admin",
            "office_principal",
            true,
            AccountStatus::Active,
            PRINCIPAL_PW,
        )),
        Err(SecurityError::PrincipalTransferRequired)
    ));
    let good_salt = generate_salt_base64();
    let good_hash = hash_password(NEW_PW, &good_salt).unwrap();
    let base_persisted = || PersistedAccountInput {
        id: "usr-p".into(),
        username: "usuario.p".into(),
        display_name: "Usuario Persistido".into(),
        email: "usuario.p@exemplo.test".into(),
        workspace_id: WS_A.into(),
        role: "collaborator".into(),
        office_role_id: "associate".into(),
        member_kind: "lawyer".into(),
        is_principal: false,
        permission_overrides: vec![],
        team_ids: vec![],
        status: AccountStatus::Active,
        salt_base64: good_salt.clone(),
        password_hash_base64: good_hash.clone(),
        mfa: MfaConfig::disabled(),
        created_at_ms: NOW_MS,
        updated_at_ms: NOW_MS,
    };
    let mut bad_p = base_persisted();
    bad_p.is_principal = true;
    assert!(AccountRecord::from_persisted(bad_p).is_err());
    let mut bad_p = base_persisted();
    bad_p.office_role_id = String::new();
    assert!(AccountRecord::from_persisted(bad_p).is_err());
    let mut bad_p = base_persisted();
    bad_p.permission_overrides = vec!["office.principal".into()];
    assert!(AccountRecord::from_persisted(bad_p).is_err());
    let mut bad_p = base_persisted();
    bad_p.salt_base64 = "AA==".into();
    assert!(AccountRecord::from_persisted(bad_p).is_err());
    let mut bad_p = base_persisted();
    bad_p.password_hash_base64 = "AA==".into();
    assert!(AccountRecord::from_persisted(bad_p).is_err());
    let mut bad_p = base_persisted();
    bad_p.updated_at_ms = NOW_MS - 1;
    assert!(AccountRecord::from_persisted(bad_p).is_err());

    // S-1 & S-2: MfaActivationResult serializa 4 campos exatos; skew futuro em enroll e
    // rotate_mfa_totp valida user_id/workspace_id antes de consumir segundo fator.
    let key = key_a();
    let mut mfa = MfaConfig::disabled();
    let ch = begin_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-1",
        WS_A,
        "usr1@exemplo.test",
        "ATRIUM",
        NOW_MS,
    )
    .unwrap();
    let s1 = ch.expose_manual_secret().to_owned();
    let t1 = ch.expose_enroll_token().to_owned();
    let code_now = generate_totp(&s1, totp_counter_at(NOW_MS)).unwrap();
    // Skew futuro (now_ms < issued_at_ms) falha fechado.
    assert!(confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-1",
        WS_A,
        &t1,
        &code_now,
        NOW_MS - 1
    )
    .is_err());
    let act = confirm_mfa_enroll(
        &mut mfa,
        &key,
        &SESSION_SECRET,
        "usr-1",
        WS_A,
        &t1,
        &code_now,
        NOW_MS,
    )
    .unwrap();
    let act_json: serde_json::Value = serde_json::to_value(&act).unwrap();
    assert_eq!(act_json.as_object().unwrap().len(), 4);
    let rec_code = act.recovery_codes()[0].expose_secret().to_owned();
    let before_remaining = mfa.recovery_codes_remaining();
    assert!(matches!(
        rotate_mfa_totp(
            &mut mfa,
            &key,
            &SESSION_SECRET,
            "..",
            WS_A,
            "usr1@exemplo.test",
            "ATRIUM",
            MfaSecondFactor::RecoveryCode(&rec_code),
            NOW_MS + 30_000,
        ),
        Err(SecurityError::InvalidInput(_))
    ));
    assert_eq!(mfa.recovery_codes_remaining(), before_remaining);

    // S-3: Matriz completa de confusão de domínio entre os 5 tipos de token.
    let step_up_tok = issue_step_up_proof(
        &SESSION_SECRET,
        StepUpContext {
            session_id: "sid-1",
            user_id: "usr-assoc",
            workspace_id: WS_A,
            scope: StepUpScope::OfficeOwnership,
        },
        STEP_UP_RECOMMENDED_TTL_MS,
        NOW_MS,
    )
    .unwrap()
    .expose_token()
    .to_owned();
    let mut forgot_m = ws
        .request_password_reset(
            &SESSION_SECRET,
            "associado@exemplo.test",
            PASSWORD_RESET_DEFAULT_TTL_MS,
            NOW_MS,
        )
        .unwrap();
    let reset_tok = forgot_m
        .take_issued_for_delivery()
        .unwrap()
        .expose_token()
        .to_owned();
    let invite_tok = ws
        .create_invite(
            &catalog,
            &SESSION_SECRET,
            CreateInviteInput {
                actor_user_id: "usr-principal",
                email: "matriz@exemplo.test",
                role: "collaborator",
                office_role_id: "associate",
                member_kind: None,
                permission_overrides: &[],
                requires_approval: false,
                ttl_ms: INVITE_DEFAULT_TTL_MS,
            },
            NOW_MS,
        )
        .unwrap()
        .expose_token()
        .to_owned();
    let mut mfa_m = MfaConfig::disabled();
    let mfa_tok = begin_mfa_enroll(
        &mut mfa_m,
        &key,
        &SESSION_SECRET,
        "usr-assoc",
        WS_A,
        "associado@exemplo.test",
        "ATRIUM",
        NOW_MS,
    )
    .unwrap()
    .expose_enroll_token()
    .to_owned();
    let legacy_tok = sign_setup_token(
        &SESSION_SECRET,
        &SetupTokenPayload {
            nonce: "nonce-legado".into(),
            expires_at_ms: NOW_MS + 600_000,
            purpose: Some("setup".into()),
        },
    )
    .unwrap();
    let all_tokens = [
        ("step_up", step_up_tok.as_str()),
        ("reset", reset_tok.as_str()),
        ("invite", invite_tok.as_str()),
        ("mfa", mfa_tok.as_str()),
        ("legacy", legacy_tok.as_str()),
    ];
    for (name, tok) in all_tokens {
        if name != "step_up" {
            assert!(verify_step_up_proof(
                &SESSION_SECRET,
                tok,
                StepUpContext {
                    session_id: "sid-1",
                    user_id: "usr-assoc",
                    workspace_id: WS_A,
                    scope: StepUpScope::OfficeOwnership,
                },
                NOW_MS,
            )
            .is_err());
        }
        if name != "reset" {
            assert!(ws
                .confirm_password_reset(
                    &mut sessions,
                    &mut devices,
                    &SESSION_SECRET,
                    tok,
                    NEW_PW,
                    NOW_MS
                )
                .is_err());
        }
        if name != "invite" {
            assert!(ws
                .accept_invite(
                    &catalog,
                    &SESSION_SECRET,
                    tok,
                    AcceptInviteInput {
                        user_id: None,
                        username: "matriz.sintetico",
                        display_name: "Matriz Sintética",
                        email: "matriz@exemplo.test",
                        password: NEW_PW,
                    },
                    NOW_MS
                )
                .is_err());
        }
        if name != "mfa" {
            assert!(confirm_mfa_enroll(
                &mut mfa_m,
                &key,
                &SESSION_SECRET,
                "usr-assoc",
                WS_A,
                tok,
                "123456",
                NOW_MS
            )
            .is_err());
        }
        if name != "legacy" {
            assert!(!atrium_security::verify_setup_token(
                &SESSION_SECRET,
                tok,
                "nonce-legado",
                NOW_MS + 600_000,
                Some("setup"),
                NOW_MS
            ));
        }
    }

    // S-3: Limites negativos adicionais em password_reset e transfer_ownership.
    assert!(matches!(
        ws.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            &reset_tok,
            NEW_PW,
            NOW_MS - 1
        ),
        Err(SecurityError::Unauthenticated)
    ));
    assert!(matches!(
        ws.confirm_password_reset(
            &mut sessions,
            &mut devices,
            &SESSION_SECRET,
            &reset_tok,
            NEW_PW,
            NOW_MS + PASSWORD_RESET_DEFAULT_TTL_MS
        ),
        Err(SecurityError::Unauthenticated)
    ));
    assert!(matches!(
        ws.transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-manager",
                actor_session_id: "sid-1",
                target_user_id: "usr-assoc",
                step_up_token: &step_up_tok,
            },
            NOW_MS
        ),
        Err(SecurityError::PrincipalTransferRequired)
    ));
    assert!(matches!(
        ws.transfer_ownership(
            &mut sessions,
            &mut step_up_cache,
            &SESSION_SECRET,
            OwnershipTransferInput {
                actor_user_id: "usr-principal",
                actor_session_id: "sid-1",
                target_user_id: "usr-principal",
                step_up_token: &step_up_tok,
            },
            NOW_MS
        ),
        Err(SecurityError::AccountConflict(_))
    ));
}
