//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classe 5 — RBAC `secretary`).

use atrium_security::{
    generate_salt_base64, hash_password, AccountRecord, AccountStatus, CreateInviteInput,
    MfaConfig, PersistedAccountInput, RoleCatalog, RoleChangeInput, SecurityError, SessionStore,
    WorkspaceAccounts, INVITE_DEFAULT_TTL_MS,
};

#[test]
fn classe5_secretary_imune_a_permission_overrides_no_catalogo_e_nas_mutacoes() {
    let catalog = RoleCatalog::new();
    let resolved = catalog.resolve_permissions(
        "secretary",
        &[
            "office.manage".into(),
            "integrations.manage".into(),
            "finance.read".into(),
            "members.manage".into(),
        ],
        "ws-default",
    );
    assert!(
        !resolved.iter().any(|p| matches!(
            p.as_str(),
            "office.manage" | "integrations.manage" | "finance.read" | "members.manage"
        )),
        "secretary não pode receber elevação via permission_overrides: {resolved:?}"
    );

    let salt = generate_salt_base64();
    let hash = hash_password("SenhaForte!123456", &salt).expect("hash");

    let mut accounts = WorkspaceAccounts::new("ws-default").expect("ws");
    let principal = AccountRecord::from_persisted(PersistedAccountInput {
        id: "usr-principal".into(),
        username: "titular".into(),
        display_name: "Titular".into(),
        email: "titular@example.test".into(),
        workspace_id: "ws-default".into(),
        role: "master_admin".into(),
        office_role_id: "office_principal".into(),
        member_kind: "lawyer".into(),
        is_principal: true,
        permission_overrides: Vec::new(),
        team_ids: Vec::new(),
        status: AccountStatus::Active,
        salt_base64: salt.clone(),
        password_hash_base64: hash.clone(),
        mfa: MfaConfig::default(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    })
    .expect("principal");
    accounts
        .insert_account(principal)
        .expect("insert principal");

    let secretary = AccountRecord::from_persisted(PersistedAccountInput {
        id: "usr-sec".into(),
        username: "sec".into(),
        display_name: "Secretaria".into(),
        email: "sec@example.test".into(),
        workspace_id: "ws-default".into(),
        role: "collaborator".into(),
        office_role_id: "secretary".into(),
        member_kind: "staff".into(),
        is_principal: false,
        permission_overrides: Vec::new(),
        team_ids: Vec::new(),
        status: AccountStatus::Active,
        salt_base64: salt,
        password_hash_base64: hash,
        mfa: MfaConfig::default(),
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    })
    .expect("secretary");
    accounts
        .insert_account(secretary)
        .expect("insert secretary");

    let secret = [0x42u8; 32];
    let invite_err = accounts.create_invite(
        &catalog,
        &secret,
        CreateInviteInput {
            actor_user_id: "usr-principal",
            email: "nova-sec@example.test",
            role: "collaborator",
            office_role_id: "secretary",
            member_kind: Some("staff"),
            permission_overrides: &["office.manage".into()],
            requires_approval: false,
            ttl_ms: INVITE_DEFAULT_TTL_MS,
        },
        2_000,
    );
    assert!(
        matches!(invite_err, Err(SecurityError::RoleEscalation)),
        "convite secretary com override deve falhar com RoleEscalation: {invite_err:?}"
    );

    let mut sessions = SessionStore::new();
    let role_err = accounts.change_account_role(
        &catalog,
        &mut sessions,
        RoleChangeInput {
            actor_user_id: "usr-principal",
            target_user_id: "usr-sec",
            next_role: "collaborator",
            next_office_role_id: "secretary",
            next_member_kind: Some("staff"),
            next_permission_overrides: &["integrations.manage".into()],
        },
        3_000,
    );
    assert!(
        matches!(role_err, Err(SecurityError::RoleEscalation)),
        "change_account_role para secretary com override deve falhar com RoleEscalation: {role_err:?}"
    );
}
