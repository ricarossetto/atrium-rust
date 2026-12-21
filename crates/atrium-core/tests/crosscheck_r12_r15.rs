//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classes 3, 4 e 9).

use atrium_core::calendar::is_valid_date_only;
use atrium_core::deadline::{
    apply_resolved_deadline_to_publication, apply_resolved_deadline_to_task,
    publication_deadline_declaration, resolve_effective_deadline, source_deadline_reference,
    task_deadline_declaration, DeadlineMode, DeadlineOrigin, HumanConfirmation, ResolvedDeadline,
    SourceDeadlineDeclaration,
};
use atrium_core::entities::{
    CalculoSalvo, Compromisso, Contato, LancamentoFinanceiro, Processo, Publicacao, Tarefa,
};
use atrium_core::privacy::can_access_financial_entry;
use atrium_core::projection::{
    project_state_for_principal, AccessMode, PrincipalContext, PrincipalRole,
};
use atrium_core::roles::{TeamRef, UserAccess};
use atrium_core::search::{search_state, SearchEntityType, SearchOptions};
use atrium_core::state::AppState;
use serde_json::{json, Map};

#[test]
fn classe3_search_audit_e_prompt_filtram_privado_workspace_suprimido_e_vinculos() {
    let alice = UserAccess {
        user_id: "u-alice".into(),
        username: "alice".into(),
        display_name: None,
        workspace_id: Some("ws-1".into()),
        permissions: ["audit.read".to_string()].into_iter().collect(),
        finance_blocked_by_plan: false,
    };
    let mut state = AppState::default();
    state.processes.push(Processo {
        id: "proc-priv-bob".into(),
        number: "0001111-22.2025.8.21.0001".into(),
        client: "Cliente Bob".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-bob".into()),
        ..Processo::default()
    });
    state.tasks.push(Tarefa {
        id: "task-priv-bob".into(),
        title: "Tarefa secreta Bob".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-bob".into()),
        ..Tarefa::default()
    });
    state.agenda.push(Compromisso {
        id: "ag-priv-bob".into(),
        title: "Audiência privada Bob".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-bob".into()),
        ..Compromisso::default()
    });
    state.calculations.push(CalculoSalvo {
        id: "calc-priv-bob".into(),
        titulo: "Cálculo privado Bob".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-bob".into()),
        ..CalculoSalvo::default()
    });
    state.contacts.push(Contato {
        id: "ct-priv-bob".into(),
        name: "Contato privado Bob".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-bob".into()),
        ..Contato::default()
    });
    state.audit = vec![
        json!({
            "id": "aud-ok",
            "action": "evento_visivel_marcador",
            "actor": "sistema",
            "workspaceId": "ws-1",
            "detail": "marcador comum"
        }),
        json!({
            "id": "aud-priv-bob",
            "action": "evento_privado_marcador",
            "scope": "private",
            "privateOwnerUserId": "u-bob",
            "workspaceId": "ws-1",
            "detail": "marcador privado bob"
        }),
        json!({
            "id": "aud-other-ws",
            "action": "evento_outro_ws_marcador",
            "workspaceId": "ws-2",
            "detail": "marcador outro workspace"
        }),
        json!({
            "id": "aud-suppressed",
            "action": "evento_suprimido_marcador",
            "captureSuppressed": true,
            "workspaceId": "ws-1",
            "detail": "marcador suprimido"
        }),
        json!({
            "id": "aud-link-proc",
            "action": "evento_link_proc_marcador",
            "processId": "proc-priv-bob",
            "workspaceId": "ws-1",
            "detail": "marcador processo privado"
        }),
        json!({
            "id": "aud-link-task",
            "action": "evento_link_task_marcador",
            "taskId": "task-priv-bob",
            "workspaceId": "ws-1",
            "detail": "marcador tarefa privada"
        }),
        json!({
            "id": "aud-link-agenda",
            "action": "evento_link_agenda_marcador",
            "agendaId": "ag-priv-bob",
            "workspaceId": "ws-1",
            "detail": "marcador agenda privada"
        }),
        json!({
            "id": "aud-link-calc",
            "action": "evento_link_calc_marcador",
            "calculationId": "calc-priv-bob",
            "workspaceId": "ws-1",
            "detail": "marcador calculo privado"
        }),
        json!({
            "id": "aud-link-contact",
            "action": "evento_link_contact_marcador",
            "contactId": "ct-priv-bob",
            "workspaceId": "ws-1",
            "detail": "marcador contato privado"
        }),
    ];
    state.custom_prompts = vec![
        json!({
            "id": "prompt-ok",
            "title": "Prompt marcador visivel",
            "workspaceId": "ws-1"
        }),
        json!({
            "id": "prompt-priv-bob",
            "title": "Prompt marcador privado",
            "scope": "private",
            "privateOwnerUserId": "u-bob",
            "workspaceId": "ws-1"
        }),
        json!({
            "id": "prompt-other-ws",
            "title": "Prompt marcador outro ws",
            "workspaceId": "ws-2"
        }),
    ];

    let teams: Vec<TeamRef> = Vec::new();
    let opts = SearchOptions {
        user: Some(&alice),
        teams: &teams,
        entity_types: Some(&[SearchEntityType::Audit, SearchEntityType::Prompt]),
        ..SearchOptions::default()
    };
    let hits = search_state(&state, "marcador", &opts);
    let mut ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, vec!["aud-ok", "prompt-ok"]);
}

#[test]
fn classe3_projecao_oculta_audit_ligado_a_task_agenda_e_calculation_privados() {
    let persisted = json!({
        "tasks": [
            { "id": "t-priv", "title": "Privada", "scope": "private", "privateOwnerUserId": "u-bob", "workspaceId": "ws-1" }
        ],
        "agenda": [
            { "id": "ag-priv", "title": "Privada", "scope": "private", "privateOwnerUserId": "u-bob", "workspaceId": "ws-1" }
        ],
        "calculations": [
            { "id": "calc-priv", "tipo": "civel", "titulo": "Privado", "entrada": {}, "resultado": {}, "scope": "private", "privateOwnerUserId": "u-bob", "workspaceId": "ws-1" }
        ],
        "audit": [
            { "id": "aud-visivel", "action": "ok", "workspaceId": "ws-1" },
            { "id": "aud-task", "action": "update", "taskId": "t-priv", "workspaceId": "ws-1" },
            { "id": "aud-agenda", "action": "update", "agendaId": "ag-priv", "workspaceId": "ws-1" },
            { "id": "aud-calc", "action": "update", "calculationId": "calc-priv", "workspaceId": "ws-1" },
            { "id": "aud-entity-task", "action": "update", "entityType": "task", "entityId": "t-priv", "workspaceId": "ws-1" }
        ]
    });
    let principal = PrincipalContext {
        user_id: "u-alice".into(),
        username: "alice".into(),
        role: PrincipalRole::OfficePrincipal,
        is_principal: true,
        workspace_id: Some("ws-1".into()),
        access_mode: AccessMode::Enforced,
        permissions: ["audit.read".to_string(), "office.manage".to_string()]
            .into_iter()
            .collect(),
        ..PrincipalContext::default()
    };
    let projected = project_state_for_principal(&persisted, &principal).expect("projeção");
    let audit = projected.state["audit"].as_array().expect("array audit");
    let ids: Vec<&str> = audit
        .iter()
        .filter_map(|v| v.get("id").and_then(|id| id.as_str()))
        .collect();
    assert_eq!(ids, vec!["aud-visivel"]);
}

#[test]
fn classe4_busca_financeira_bloqueada_sem_finance_read_mesmo_com_acesso_ao_processo() {
    let associate = UserAccess::with_permissions("u-assoc", "assoc", ["processes.read_all"]);
    let finance = UserAccess::with_permissions(
        "u-fin",
        "financeiro",
        ["processes.read_all", "finance.read"],
    );
    let mut extra = Map::new();
    extra.insert("feeAmount".into(), json!("45000.00"));
    extra.insert(
        "expenses".into(),
        json!([{ "id": "exp-1", "description": "Custas confidenciais XYZZY", "amount": "1200" }]),
    );
    extra.insert(
        "feeInstallments".into(),
        json!([{ "id": "inst-1", "description": "Parcela confidenciais XYZZY", "amount": "5000" }]),
    );
    extra.insert(
        "receipts".into(),
        json!([{ "id": "rec-1", "description": "Recibo confidenciais XYZZY", "amount": "5000" }]),
    );
    let proc_item = Processo {
        id: "proc-1".into(),
        number: "0001234-56.2025.8.21.0001".into(),
        client: "Cliente Comum".into(),
        responsible_user_ids: vec![associate.user_id.clone()],
        extra,
        ..Processo::default()
    };
    let office_expense = LancamentoFinanceiro {
        id: "fin-1".into(),
        description: "Despesa escritorio confidenciais XYZZY".into(),
        amount: 999.0,
        process_id: Some("proc-1".into()),
        created_by_user_id: Some(associate.user_id.clone()),
        ..LancamentoFinanceiro::default()
    };

    assert!(
        !can_access_financial_entry(
            &associate,
            &office_expense,
            std::slice::from_ref(&proc_item),
            &[],
            0
        ),
        "associado sem finance.read não pode acessar entrada financeira"
    );
    assert!(can_access_financial_entry(
        &finance,
        &office_expense,
        std::slice::from_ref(&proc_item),
        &[],
        0
    ));

    let mut state = AppState::default();
    state.processes.push(proc_item);
    state.office_expenses.push(office_expense);

    let assoc_hits = search_state(
        &state,
        "XYZZY",
        &SearchOptions {
            user: Some(&associate),
            entity_types: Some(&[SearchEntityType::Financial]),
            ..SearchOptions::default()
        },
    );
    assert!(
        assoc_hits.is_empty(),
        "busca financeira não deve vazar itens sem finance.read/office.manage"
    );

    let fin_hits = search_state(
        &state,
        "XYZZY",
        &SearchOptions {
            user: Some(&finance),
            entity_types: Some(&[SearchEntityType::Financial]),
            ..SearchOptions::default()
        },
    );
    assert_eq!(fin_hits.len(), 4);
}

#[test]
fn classe9_calendar_e_deadline_rejeitam_datas_invalidas_e_ano_zero() {
    assert!(!is_valid_date_only("0000-01-01"));
    assert!(!is_valid_date_only("2025-02-29"));
    assert!(!is_valid_date_only("+010000-01-01"));
    assert!(!is_valid_date_only("99999-99-99"));
    assert!(is_valid_date_only("0001-01-01"));
    assert!(is_valid_date_only("2024-02-29"));

    for invalid in ["2025-02-29", "+010000-01-01", "99999-99-99", "0000-01-01"] {
        let decl = SourceDeadlineDeclaration {
            date: invalid.into(),
            source: "pje".into(),
        };
        let human = HumanConfirmation {
            date: invalid.into(),
            by: "alice".into(),
            at: "2026-04-10T00:00:00Z".into(),
        };
        assert_eq!(
            resolve_effective_deadline(DeadlineMode::Auto, Some(&decl), None, Some("pje")),
            None,
            "fonte inválida {invalid} deve ser rejeitada"
        );
        assert_eq!(
            resolve_effective_deadline(DeadlineMode::Manual, None, Some(&human), None),
            None,
            "confirmação humana inválida {invalid} deve ser rejeitada"
        );
        assert_eq!(source_deadline_reference(Some(&decl)), None);

        let mut pub_item = Publicacao {
            id: "pub-1".into(),
            source_reported_deadline_at: Some(invalid.into()),
            source_reported_deadline_source: Some("pje".into()),
            ..Publicacao::default()
        };
        assert_eq!(publication_deadline_declaration(&pub_item), None);

        let mut task = Tarefa {
            id: "t-1".into(),
            source_reported_deadline_at: Some(invalid.into()),
            deadline_source: Some("pje".into()),
            ..Tarefa::default()
        };
        assert_eq!(task_deadline_declaration(&task), None);

        let bad_resolved = ResolvedDeadline {
            date: invalid.into(),
            origin: DeadlineOrigin::Human,
            source_reference: None,
            declared_source: None,
        };
        assert!(!apply_resolved_deadline_to_publication(
            &mut pub_item,
            Some(&bad_resolved)
        ));
        assert!(!apply_resolved_deadline_to_task(
            &mut task,
            Some(&bad_resolved)
        ));
        assert!(pub_item.deadline.is_none());
        assert!(task.deadline.is_none());
    }
}
