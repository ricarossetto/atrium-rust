use atrium_core::projection::{
    merge_projected_write, AccessMode, PrincipalContext, PrincipalRole, ProjectionError,
    WriteMergePolicy,
};
use serde_json::json;

fn base_state_with_intimation(assigned_user_id: &str) -> serde_json::Value {
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "processes": [{
            "id": "proc-1",
            "number": "0001234-56.2025.8.26.0100",
            "responsibleUserIds": [assigned_user_id]
        }],
        "intimations": [{
            "id": "int-1",
            "processId": "proc-1",
            "title": "Publicação DJE",
            "treatmentStatus": "untreated"
        }]
    })
}

fn state_with_treatment(assigned_user_id: &str, status: &str) -> serde_json::Value {
    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "processes": [{
            "id": "proc-1",
            "number": "0001234-56.2025.8.26.0100",
            "responsibleUserIds": [assigned_user_id]
        }],
        "intimations": [{
            "id": "int-1",
            "processId": "proc-1",
            "title": "Publicação DJE",
            "treatmentStatus": status,
            "treatedAt": "2026-04-01T12:00:00Z"
        }]
    })
}

#[test]
fn intern_e_paralegal_nao_podem_tratar_publicacoes_em_enforced_ou_shadow() {
    for role in [PrincipalRole::Intern, PrincipalRole::Paralegal] {
        for mode in [AccessMode::Enforced, AccessMode::Shadow] {
            let mut principal = PrincipalContext::from_role("user-1", "user1", role);
            principal.access_mode = mode;
            assert!(
                !principal.can_treat_publications(),
                "{role:?} não deve possuir can_treat_publications"
            );

            let persisted = base_state_with_intimation("user-1");
            for target_status in ["treated", "discarded"] {
                let incoming = state_with_treatment("user-1", target_status);
                let res = merge_projected_write(
                    &persisted,
                    &incoming,
                    &principal,
                    &WriteMergePolicy::default(),
                );
                assert!(
                    matches!(res, Err(ProjectionError::UnauthorizedMutation { .. })),
                    "{role:?} em {mode:?} não deveria poder alterar treatmentStatus para {target_status}"
                );
            }
        }
    }
}

#[test]
fn lawyer_e_admin_podem_tratar_publicacoes_normalmente() {
    for role in [PrincipalRole::Associate, PrincipalRole::Partner] {
        let principal = PrincipalContext::from_role("user-adv", "adv", role);
        assert!(
            principal.can_treat_publications(),
            "{role:?} deve possuir can_treat_publications"
        );
        let persisted = base_state_with_intimation("user-adv");
        let incoming = state_with_treatment("user-adv", "treated");
        let outcome = merge_projected_write(
            &persisted,
            &incoming,
            &principal,
            &WriteMergePolicy::default(),
        )
        .expect("lawyer/admin deve conseguir tratar publicação");
        assert_eq!(
            outcome.state["intimations"][0]["treatmentStatus"],
            "treated"
        );
    }
}
