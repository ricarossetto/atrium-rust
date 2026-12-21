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

#[test]
fn subcolecoes_aninhadas_de_processo_bloqueiam_tratamento_sem_permissao_e_permitem_com_permissao() {
    for sub_col in ["intimations", "publications"] {
        for role in [PrincipalRole::Intern, PrincipalRole::Paralegal] {
            for mode in [AccessMode::Enforced, AccessMode::Shadow] {
                let mut principal = PrincipalContext::from_role("user-1", "user1", role);
                principal.access_mode = mode;

                // 1. Criação de subitem já tratado/descartado deve falhar (403).
                let persisted_empty = json!({
                    "schemaVersion": 12,
                    "dataVersion": 12,
                    "processes": [{
                        "id": "proc-1",
                        "number": "0001234-56.2025.8.26.0100",
                        "responsibleUserIds": ["user-1"],
                        sub_col: []
                    }]
                });
                let incoming_create_treated = json!({
                    "schemaVersion": 12,
                    "dataVersion": 12,
                    "processes": [{
                        "id": "proc-1",
                        "number": "0001234-56.2025.8.26.0100",
                        "responsibleUserIds": ["user-1"],
                        sub_col: [{
                            "id": "sub-new",
                            "title": "Publicação DJE",
                            "treatmentStatus": "treated"
                        }]
                    }]
                });
                let res_create = merge_projected_write(
                    &persisted_empty,
                    &incoming_create_treated,
                    &principal,
                    &WriteMergePolicy::default(),
                );
                assert!(
                    matches!(res_create, Err(ProjectionError::UnauthorizedMutation { .. })),
                    "{role:?} em {mode:?} não deveria poder criar processes[0].{sub_col} com treatmentStatus=treated"
                );

                // 2. Atualização de subitem existente alterando treatmentStatus ou discarded deve falhar (403).
                let persisted_existing = json!({
                    "schemaVersion": 12,
                    "dataVersion": 12,
                    "processes": [{
                        "id": "proc-1",
                        "number": "0001234-56.2025.8.26.0100",
                        "responsibleUserIds": ["user-1"],
                        sub_col: [{
                            "id": "sub-1",
                            "title": "Publicação DJE",
                            "treatmentStatus": "untreated",
                            "discarded": false
                        }]
                    }]
                });
                let incoming_update_discarded = json!({
                    "schemaVersion": 12,
                    "dataVersion": 12,
                    "processes": [{
                        "id": "proc-1",
                        "number": "0001234-56.2025.8.26.0100",
                        "responsibleUserIds": ["user-1"],
                        sub_col: [{
                            "id": "sub-1",
                            "title": "Publicação DJE",
                            "treatmentStatus": "untreated",
                            "discarded": true
                        }]
                    }]
                });
                let res_update = merge_projected_write(
                    &persisted_existing,
                    &incoming_update_discarded,
                    &principal,
                    &WriteMergePolicy::default(),
                );
                assert!(
                    matches!(res_update, Err(ProjectionError::UnauthorizedMutation { .. })),
                    "{role:?} em {mode:?} não deveria poder atualizar processes[0].{sub_col} com discarded=true"
                );
            }
        }

        // 3. Associate e Partner (publications.treat / office.manage) conseguem criar e atualizar.
        for role in [PrincipalRole::Associate, PrincipalRole::Partner] {
            let principal = PrincipalContext::from_role("user-adv", "adv", role);
            let persisted = json!({
                "schemaVersion": 12,
                "dataVersion": 12,
                "processes": [{
                    "id": "proc-1",
                    "number": "0001234-56.2025.8.26.0100",
                    "responsibleUserIds": ["user-adv"],
                    sub_col: [{
                        "id": "sub-1",
                        "title": "Publicação DJE",
                        "treatmentStatus": "untreated"
                    }]
                }]
            });
            let incoming = json!({
                "schemaVersion": 12,
                "dataVersion": 12,
                "processes": [{
                    "id": "proc-1",
                    "number": "0001234-56.2025.8.26.0100",
                    "responsibleUserIds": ["user-adv"],
                    sub_col: [
                        {
                            "id": "sub-1",
                            "title": "Publicação DJE",
                            "treatmentStatus": "treated"
                        },
                        {
                            "id": "sub-2",
                            "title": "Nova Publicação",
                            "discarded": true
                        }
                    ]
                }]
            });
            let outcome = merge_projected_write(
                &persisted,
                &incoming,
                &principal,
                &WriteMergePolicy::default(),
            )
            .expect("lawyer/admin deve conseguir tratar sub-itens de processo");
            assert_eq!(
                outcome.state["processes"][0][sub_col][0]["treatmentStatus"],
                "treated"
            );
            assert_eq!(outcome.state["processes"][0][sub_col][1]["discarded"], true);
        }
    }
}
