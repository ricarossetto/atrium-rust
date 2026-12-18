//! Testes de propriedades e invariantes de `atrium-core::projection`.
//!
//! Verificam isolamento multi-principal (`project_state_for_principal`),
//! validade sob `validate_state`, redação de campos financeiros/segredos,
//! roundtrip de escrita preservando 100% dos registros ocultos (inclusive
//! cálculos no teto e recusa fail-closed acima de `MAX_CALCULATIONS`), e
//! recusa fail-closed para colisões de ID/CNJ, injeção financeira e remoção
//! de entradas de `audit`. Somente APIs públicas e dados sintéticos.

use atrium_core::calculations::MAX_CALCULATIONS;
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, AccessMode, PrincipalContext,
    PrincipalRole, ProjectionError, WriteMergePolicy, FINANCE_COLLECTIONS,
    SECRETARY_REDACTED_PROCESS_FIELDS, SECRETARY_RESTRICTED_COLLECTIONS,
};
use atrium_core::roles::OFFICE_PERMISSIONS;
use atrium_core::state::{find_dangerous_key, validate_state, CURRENT_SCHEMA_VERSION};
use atrium_qa::wave2_fixtures::{build_projection_state, synthetic_cnj, SYNTHETIC_NOW_MS};
use proptest::prelude::*;
use serde_json::{json, Value};

fn arb_role() -> impl Strategy<Value = PrincipalRole> {
    prop_oneof![
        Just(PrincipalRole::MasterAdmin),
        Just(PrincipalRole::OfficePrincipal),
        Just(PrincipalRole::OfficeManager),
        Just(PrincipalRole::Partner),
        Just(PrincipalRole::Associate),
        Just(PrincipalRole::Contractor),
        Just(PrincipalRole::Paralegal),
        Just(PrincipalRole::Intern),
        Just(PrincipalRole::Secretary),
        Just(PrincipalRole::Finance),
        Just(PrincipalRole::Operations),
        Just(PrincipalRole::Unknown),
    ]
}

fn arb_access_mode() -> impl Strategy<Value = AccessMode> {
    prop_oneof![Just(AccessMode::Enforced), Just(AccessMode::Shadow)]
}

fn arb_user_id() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("u-alice".to_string()),
        Just("u-bob".to_string()),
        Just("u-carol".to_string()),
        Just("u-outsider".to_string()),
    ]
}

fn arb_team_subset() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(
        prop_oneof![
            Just("team-civel".to_string()),
            Just("team-trabalhista".to_string()),
            Just("team-tributario".to_string()),
        ],
        0..=3,
    )
}

fn arb_permission_subset() -> impl Strategy<Value = Vec<String>> {
    proptest::collection::vec(
        proptest::sample::select(&OFFICE_PERMISSIONS).prop_map(|s| s.to_string()),
        0..=6,
    )
}

fn arb_principal() -> impl Strategy<Value = PrincipalContext> {
    (
        arb_user_id(),
        arb_role(),
        arb_access_mode(),
        any::<bool>(),
        arb_team_subset(),
        arb_permission_subset(),
        prop_oneof![
            Just(Some("ws-alpha".to_string())),
            Just(Some("ws-beta".to_string())),
            Just(None),
        ],
        any::<bool>(),
    )
        .prop_map(
            |(uid, role, mode, use_default_perms, teams, perms, workspace, fin_blocked)| {
                let mut ctx = if use_default_perms {
                    PrincipalContext::from_role(uid.clone(), uid, role)
                } else {
                    PrincipalContext::with_permissions(uid.clone(), uid, role, perms)
                };
                if let Some(ws) = workspace {
                    ctx = ctx.with_workspace(ws);
                }
                ctx.with_teams(teams)
                    .with_access_mode(mode)
                    .with_now_ms(SYNTHETIC_NOW_MS)
                    .with_finance_blocked(fin_blocked)
            },
        )
}

fn items_of<'a>(state: &'a Value, collection: &str) -> &'a [Value] {
    state
        .get(collection)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[])
}

fn find_by_id<'a>(state: &'a Value, collection: &str, id: &str) -> Option<&'a Value> {
    items_of(state, collection)
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
}

fn is_suppressed(item: &Value) -> bool {
    item.get("captureSuppressed").and_then(Value::as_bool) == Some(true)
}

fn is_private_other(item: &Value, principal: &PrincipalContext) -> bool {
    let scope = item.get("scope").and_then(Value::as_str).unwrap_or("");
    if !scope.eq_ignore_ascii_case("private") {
        return false;
    }
    let owner = item
        .get("privateOwnerUserId")
        .or_else(|| item.get("ownerUserId"))
        .and_then(Value::as_str)
        .unwrap_or("");
    !principal.matches_identity(owner)
}

fn assert_no_residual_secrets(state: &Value) {
    let text = state.to_string();
    for secret in [
        "sintetico-api-key-processo",
        "sintetico-settings-secret",
        "sintetico-smtp-secret",
        "sintetico-bearer-token",
        "Bearer sintetico-header",
    ] {
        assert!(!text.contains(secret), "segredo residual vazou: {secret}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn projecao_isola_principals_e_gera_estado_valido(
        principal in arb_principal(),
        num_office in 4usize..=8,
        num_private in 2usize..=6,
        num_calcs in 2usize..=8,
    ) {
        let persisted = build_projection_state(num_office, num_private, num_calcs);
        let projected = project_state_for_principal(&persisted, &principal)
            .map_err(|err| TestCaseError::fail(format!("projeção falhou: {err}")))?;

        // Determinismo e tag coerente.
        let projected_again = project_state_for_principal(&persisted, &principal)
            .map_err(|err| TestCaseError::fail(format!("segunda projeção falhou: {err}")))?;
        prop_assert_eq!(&projected, &projected_again);
        prop_assert_eq!(&projected.principal_tag, &principal.principal_tag());

        // ETag válida (32 hex minúsculos entre aspas).
        let etag = principal.etag_for_revision("rev-qa-1");
        prop_assert_eq!(etag.len(), 34);
        prop_assert!(etag.starts_with('"') && etag.ends_with('"'));
        prop_assert!(
            etag.trim_matches('"')
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );

        // Sempre válido sob validate_state e sem chaves perigosas.
        prop_assert!(find_dangerous_key(&projected.state, "").is_none());
        let validation = validate_state(&projected.state, Some(CURRENT_SCHEMA_VERSION));
        prop_assert!(validation.is_ok(), "estado projetado inválido: {validation:?}");

        // Credenciais/segredos residuais nunca sobrevivem.
        assert_no_residual_secrets(&projected.state);

        // Isolamento de coleções de topo e sub-itens aninhados.
        for collection in [
            "processes",
            "intimations",
            "communications",
            "tasks",
            "agenda",
            "contacts",
            "documents",
            "calculations",
            "terms",
        ] {
            for item in items_of(&projected.state, collection) {
                prop_assert!(
                    !is_suppressed(item),
                    "registro suprimido vazou em {collection}: {item}"
                );
                prop_assert!(
                    !is_private_other(item, &principal),
                    "registro privado alheio vazou em {collection} para {principal:?}: {item}"
                );
                prop_assert!(
                    principal.workspace_allows(item),
                    "registro de outro workspace vazou em {collection} para {principal:?}: {item}"
                );
            }
        }

        // Em processos visíveis: sub-movimentos privados alheios/suprimidos nunca vazam.
        for proc in items_of(&projected.state, "processes") {
            for mov in items_of(proc, "movements") {
                prop_assert!(!is_suppressed(mov), "movimento suprimido vazou: {mov}");
                prop_assert!(
                    !is_private_other(mov, &principal),
                    "movimento privado vazou: {mov}"
                );
            }
            if !principal.can_read_finance() {
                for field in SECRETARY_REDACTED_PROCESS_FIELDS {
                    prop_assert!(
                        proc.get(field).is_none(),
                        "campo financeiro {field} vazou em processo para {principal:?}"
                    );
                }
                prop_assert!(proc.get("financialSummary").is_none());
            }
            // O papel legado `secretary` tem leitura operacional de processos do
            // escritório (sem campos financeiros e sem coleções restritas).
            if principal.access_mode == AccessMode::Enforced
                && !principal.is_manager()
                && !principal.is_secretary_restricted()
                && !principal.is_unknown()
                && proc.get("scope").and_then(Value::as_str) == Some("office")
            {
                let resp_match = proc
                    .get("responsibleUserIds")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .any(|u| principal.matches_identity(u))
                    });
                let team_match = proc
                    .get("assignedTeamIds")
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .any(|t| principal.team_ids.contains(t))
                    });
                prop_assert!(
                    resp_match || team_match,
                    "processo de outra equipe/usuário vazou em enforced para {principal:?}: {proc}"
                );
            }
        }

        // Segregação financeira.
        if !principal.can_read_finance() {
            for col in FINANCE_COLLECTIONS {
                prop_assert!(
                    items_of(&projected.state, col).is_empty(),
                    "coleção financeira {col} deveria estar vazia"
                );
            }
            prop_assert!(projected.state.get("financialSummary").is_none());
            for contact in items_of(&projected.state, "contacts") {
                prop_assert!(contact.get("feeTotal").is_none());
                prop_assert!(contact.get("pendingAmount").is_none());
            }
        }

        // Restrições de secretaria.
        if principal.is_secretary_restricted() {
            for col in SECRETARY_RESTRICTED_COLLECTIONS {
                prop_assert!(
                    items_of(&projected.state, col).is_empty(),
                    "coleção restrita {col} não está vazia para secretary"
                );
            }
        }

        // Unknown falha fechado em tudo.
        if principal.is_unknown() {
            prop_assert!(items_of(&projected.state, "processes").is_empty());
            prop_assert!(items_of(&projected.state, "intimations").is_empty());
            prop_assert!(items_of(&projected.state, "calculations").is_empty());
            prop_assert!(items_of(&projected.state, "audit").is_empty());
        }
    }

    #[test]
    fn roundtrip_de_edicao_legitima_preserva_cem_por_cento_dos_ocultos(
        principal in arb_principal(),
        num_office in 4usize..=7,
        num_private in 2usize..=6,
        num_calcs in 2usize..=6,
        client_suffix in "[a-zA-Z0-9 ]{1,12}",
    ) {
        let persisted = build_projection_state(num_office, num_private, num_calcs);
        let projected = project_state_for_principal(&persisted, &principal)
            .map_err(|err| TestCaseError::fail(format!("projeção falhou: {err}")))?;

        let mut incoming = projected.state.clone();
        // Edição legítima em um processo visível (campo não restrito).
        if let Some(first_proc) = incoming
            .get_mut("processes")
            .and_then(Value::as_array_mut)
            .and_then(|arr| arr.first_mut())
        {
            if let Some(obj) = first_proc.as_object_mut() {
                obj.insert("client".to_string(), json!(format!("Editado {client_suffix}")));
            }
        }

        let policy = WriteMergePolicy::default();
        let merged = merge_projected_write(&persisted, &incoming, &principal, &policy)
            .map_err(|err| TestCaseError::fail(format!("merge legítimo falhou: {err}")))?;

        prop_assert!(validate_state(&merged.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());

        // Todos os registros de topo ocultados da visão do principal devem permanecer idênticos.
        for collection in [
            "processes",
            "intimations",
            "communications",
            "tasks",
            "agenda",
            "documents",
            "calculations",
            "terms",
            "audit",
            "officeExpenses",
            "financialEntries",
            "officeRecurringExpenses",
            "officeImportRules",
        ] {
            for orig in items_of(&persisted, collection) {
                let Some(id) = orig.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if find_by_id(&projected.state, collection, id).is_none() {
                    let after = find_by_id(&merged.state, collection, id);
                    prop_assert_eq!(
                        after,
                        Some(orig),
                        "registro oculto {}/{} foi perdido ou alterado para {:?}",
                        collection,
                        id,
                        principal
                    );
                }
            }
        }

        // Campos financeiros em processo ocultados para quem não lê financeiro são preservados.
        if !principal.can_read_finance() {
            for orig in items_of(&persisted, "processes") {
                let Some(id) = orig.get("id").and_then(Value::as_str) else {
                    continue;
                };
                if let Some(after) = find_by_id(&merged.state, "processes", id) {
                    for field in ["feeAmount", "feeNotes", "feeInstallments", "receipts", "expenses"] {
                        prop_assert_eq!(
                            after.get(field),
                            orig.get(field),
                            "campo financeiro {} em {} alterado no merge",
                            field,
                            id
                        );
                    }
                }
            }
            prop_assert_eq!(
                merged.state.get("financialSummary"),
                persisted.get("financialSummary")
            );
        }
    }
}

#[test]
fn calculos_no_teto_preservam_ocultos_e_acima_do_teto_falham_fechados() {
    let bob = PrincipalContext::from_role("u-bob", "bob", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_teams(["team-civel"])
        .with_access_mode(AccessMode::Enforced)
        .with_now_ms(SYNTHETIC_NOW_MS);

    // Exatamente no teto MAX_CALCULATIONS (195 ocultos de Alice + 5 visíveis de Bob = 200).
    let mut at_cap = build_projection_state(4, 2, 0);
    let mut calcs = Vec::with_capacity(MAX_CALCULATIONS);
    for i in 0..195 {
        calcs.push(json!({
            "id": format!("calc-alice-{i}"),
            "externalId": format!("ext-alice-{i}"),
            "schemaVersion": 1,
            "tipo": "previdenciario",
            "titulo": format!("SEGREDO-CALC-{i}"),
            "scope": "private",
            "privateOwnerUserId": "u-alice",
            "workspaceId": "ws-alpha",
            "promotedFromPrivateAt": "2026-01-02T00:00:00.000Z",
            "entrada": {},
            "resultado": { "total": i }
        }));
    }
    for i in 0..5 {
        calcs.push(json!({
            "id": format!("calc-bob-{i}"),
            "schemaVersion": 1,
            "tipo": "civel",
            "titulo": format!("Cálculo Bob {i}"),
            "scope": "private",
            "privateOwnerUserId": "u-bob",
            "workspaceId": "ws-alpha",
            "entrada": {},
            "resultado": { "total": i }
        }));
    }
    at_cap["calculations"] = Value::Array(calcs);

    let projected = project_state_for_principal(&at_cap, &bob).expect("projeção no teto");
    assert_eq!(items_of(&projected.state, "calculations").len(), 5);

    let mut edited = projected.state.clone();
    edited["calculations"][0]["titulo"] = json!("Cálculo Bob 0 editado");
    let merged = merge_projected_write(&at_cap, &edited, &bob, &WriteMergePolicy::default())
        .expect("roundtrip no teto deve preservar todos os 195 ocultos");
    assert_eq!(
        items_of(&merged.state, "calculations").len(),
        MAX_CALCULATIONS
    );
    for i in 0..195 {
        let id = format!("calc-alice-{i}");
        let orig = find_by_id(&at_cap, "calculations", &id).expect("original");
        let after = find_by_id(&merged.state, "calculations", &id).expect("preservado");
        assert_eq!(after, orig);
    }

    // Acima do teto (195 ocultos + 6 visíveis enviados = 201 > MAX_CALCULATIONS):
    // falha fechado sem truncamento silencioso.
    let mut overflow = projected.state.clone();
    overflow["calculations"]
        .as_array_mut()
        .expect("array")
        .push(json!({
            "id": "calc-bob-extra",
            "tipo": "civel",
            "titulo": "Excedente",
            "scope": "office",
            "workspaceId": "ws-alpha",
            "entrada": {},
            "resultado": { "total": 1 }
        }));
    let err = merge_projected_write(&at_cap, &overflow, &bob, &WriteMergePolicy::default())
        .expect_err("excesso acima de MAX_CALCULATIONS precisa falhar fechado");
    assert!(matches!(err, ProjectionError::InvalidState(_)));
    assert_eq!(err.status_code(), 400);

    // Estado persistido já acima de MAX_CALCULATIONS (205 ocultos): cliente envia [] e
    // o merge falha fechado em vez de descartar silenciosamente registros ocultos.
    let mut persisted_over = build_projection_state(4, 2, 0);
    let over_calcs: Vec<Value> = (0..(MAX_CALCULATIONS + 5))
        .map(|i| {
            json!({
                "id": format!("calc-hidden-{i}"),
                "tipo": "trabalhista",
                "titulo": format!("SEGREDO-OVER-{i}"),
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha",
                "entrada": {},
                "resultado": { "total": i }
            })
        })
        .collect();
    persisted_over["calculations"] = Value::Array(over_calcs);
    let mut incoming_empty = projected.state.clone();
    incoming_empty["calculations"] = json!([]);
    let err_over = merge_projected_write(
        &persisted_over,
        &incoming_empty,
        &bob,
        &WriteMergePolicy::default(),
    )
    .expect_err("não pode truncar ocultos quando persistido excede o teto");
    assert!(matches!(err_over, ProjectionError::InvalidState(_)));
}

#[test]
fn tentativas_adversariais_de_escrita_falham_fechadas() {
    let persisted = build_projection_state(4, 2, 2);
    let bob = PrincipalContext::from_role("u-bob", "bob", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_teams(["team-civel"])
        .with_access_mode(AccessMode::Enforced)
        .with_now_ms(SYNTHETIC_NOW_MS);
    let projected = project_state_for_principal(&persisted, &bob).expect("projeção bob");
    let policy = WriteMergePolicy::default();

    // 1. Colisão de ID com processo privado de Alice.
    let mut id_attack = projected.state.clone();
    id_attack["processes"]
        .as_array_mut()
        .expect("array")
        .push(json!({
            "id": "proc-priv-0",
            "number": synthetic_cnj(88_881),
            "client": "Ataque ID",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    let err = merge_projected_write(&persisted, &id_attack, &bob, &policy)
        .expect_err("colisão de ID oculto deve falhar");
    assert!(matches!(err, ProjectionError::HiddenRecordCollision { .. }));
    assert_eq!(err.status_code(), 409);

    // 2. Colisão de CNJ com processo privado de Alice.
    let alice_cnj = find_by_id(&persisted, "processes", "proc-priv-0")
        .and_then(|v| v.get("number"))
        .and_then(Value::as_str)
        .expect("CNJ alice")
        .to_string();
    let mut cnj_attack = projected.state.clone();
    cnj_attack["processes"]
        .as_array_mut()
        .expect("array")
        .push(json!({
            "id": "proc-bob-new-cnj",
            "number": alice_cnj,
            "client": "Ataque CNJ",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    let err = merge_projected_write(&persisted, &cnj_attack, &bob, &policy)
        .expect_err("colisão de CNJ oculto deve falhar");
    assert!(matches!(err, ProjectionError::HiddenRecordCollision { .. }));
    assert_eq!(err.status_code(), 409);

    // 3. Injeção financeira em coleção financeira por principal sem permissão.
    let mut fin_attack = projected.state.clone();
    fin_attack["officeExpenses"] = json!([{
        "id": "exp-injected",
        "description": "Injetada",
        "amount": 999,
        "status": "pendente",
        "workspaceId": "ws-alpha"
    }]);
    let err = merge_projected_write(&persisted, &fin_attack, &bob, &policy)
        .expect_err("injeção financeira deve falhar");
    assert!(matches!(err, ProjectionError::UnauthorizedMutation { .. }));
    assert_eq!(err.status_code(), 403);

    // 4. Injeção de campo financeiro em processo visível.
    let mut fee_attack = projected.state.clone();
    fee_attack["processes"][0]["feeAmount"] = json!(1);
    let err = merge_projected_write(&persisted, &fee_attack, &bob, &policy)
        .expect_err("injeção de feeAmount deve falhar");
    assert!(matches!(err, ProjectionError::UnauthorizedMutation { .. }));
    assert_eq!(err.status_code(), 403);

    // 5. Remoção de entrada de auditoria por administrador deve falhar fechada.
    let admin = PrincipalContext::from_role("u-alice", "alice", PrincipalRole::OfficePrincipal)
        .with_workspace("ws-alpha")
        .with_now_ms(SYNTHETIC_NOW_MS);
    let admin_proj = project_state_for_principal(&persisted, &admin).expect("projeção admin");
    let mut audit_attack = admin_proj.state.clone();
    audit_attack["audit"] = json!([]);
    let err = merge_projected_write(&persisted, &audit_attack, &admin, &policy)
        .expect_err("remoção de audit deve falhar");
    assert!(matches!(err, ProjectionError::UnauthorizedMutation { .. }));
    assert_eq!(err.status_code(), 403);
}
