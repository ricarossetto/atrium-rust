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
    SESSION_MAX_AGE_MS, STEP_UP_MAX_TTL_MS, STEP_UP_RECOMMENDED_TTL_MS, TRUSTED_DEVICES_MAX,
    TRUSTED_DEVICE_MAX_AGE_MS,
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

    // PendingMfaEnroll::from_persisted valida hash e MfaConfig inconsistente.
    assert!(PendingMfaEnroll::from_persisted(
        MfaEnrollPurpose::Activate,
        "usr-1".into(),
        WS_A.into(),
        atrium_security::encrypt_text(&key, &secret).unwrap(),
        "hash-curto".into(),
        NOW_MS + 60_000,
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

    // Acima de 10 dispositivos válidos: selagem aplica retenção para 10 mais novos.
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
    assert_eq!(env_devices.trusted_device_count, TRUSTED_DEVICES_MAX);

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
