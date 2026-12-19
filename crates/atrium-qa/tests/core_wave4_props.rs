//! Testes de propriedades e invariantes de `atrium-core` Wave 4:
//! - `task_context_brief.rs`: sigilo absoluto quando `segredoJustica: true` ou `nivelSigilo > 0`
//!   em qualquer uma das entradas (`B-1` regressão);
//! - `task_duplicate_review.rs`: isolamento estrito de escopo privado e workspace, recusa de
//!   fusão cruzada e coerência de `scope`/`workspaceId`/`privateOwnerUserId` em `audit_entries`
//!   (`B-2` regressão);
//! - `task_assignees.rs`: determinismo, normalização, deduplicação e não-pânico sob Unicode arbitrário;
//! - `projection`: chave legada `"publications"` (isolamento para `secretary`, outro usuário privado,
//!   outra equipe em `enforced`, cascata de processo/termo privado e formato malformado fail-closed).
//!
//! Somente APIs públicas e dados 100% sintéticos.

use atrium_core::privacy::SEGREDO_PLACEHOLDER;
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, AccessMode, PrincipalContext,
    PrincipalRole, WriteMergePolicy,
};
use atrium_core::state::{validate_state, AppState};
use atrium_core::task_assignees::{
    build_member_index, item_visible_to_member, match_member_by_name, normalize_member_key,
    resolve_member_id_list, resolve_task_assignees, resolve_task_assignees_for_task,
    split_member_names, MAX_TASK_FOLLOWERS,
};
use atrium_core::task_context_brief::{
    build_task_context_block, build_task_context_lines, format_date_br,
};
use atrium_core::task_duplicate_review::{
    apply_task_group_consolidation, plan_task_auto_absorptions,
    plan_task_duplicate_candidate_pairs, tasks_share_isolated_scope, undo_task_group_consolidation,
    TaskDuplicateVerdict,
};
use atrium_core::Tarefa;
use atrium_qa::wave2_fixtures::synthetic_cnj;
use atrium_qa::wave4_fixtures::{
    make_synthetic_publication, make_synthetic_task, synthetic_legacy_publications_state,
    synthetic_members,
};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn arb_marker(prefix: &'static str) -> impl Strategy<Value = String> {
    "[A-Za-z0-9]{6,14}".prop_map(move |s| format!("{prefix}-{s}"))
}

fn arb_unicode() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=48).prop_map(|chars| chars.into_iter().collect())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    #[test]
    fn task_context_brief_sigilo_mascara_sensivel_em_qualquer_entrada(
        marker in arb_marker("SIGILO"),
        flag_on in 0u8..3,
        use_nivel_sigilo in any::<bool>(),
        nivel in 1u8..=5,
        limit in 0usize..=8,
    ) {
        let mut pub_obj = json!({
            "title": format!("Título {marker}"),
            "event": format!("Evento {marker}"),
            "subject": format!("Assunto {marker}"),
            "source": "djen",
            "publishedAt": "2026-01-10"
        });
        let mut proc_obj = json!({
            "number": synthetic_cnj(301),
            "client": format!("Cliente {marker}"),
            "clientName": format!("ClienteAlt {marker}"),
            "courtUnit": format!("Vara {marker}"),
            "court": format!("Tribunal {marker}"),
            "lastMovement": format!("Andamento {marker}"),
            "lastMovementAt": "2026-01-11",
            "movements": [{ "text": format!("Mov {marker}"), "date": "2026-01-11" }]
        });
        let mut task_obj = json!({
            "process": synthetic_cnj(301),
            "client": format!("ClienteTask {marker}"),
            "history": [{ "action": format!("Ato {marker}"), "actor": format!("Ator {marker}") }]
        });

        // Controle positivo (S-2): antes de ligar o sigilo, o marcador aparece no bloco.
        let lines_plain =
            build_task_context_lines(Some(&pub_obj), Some(&proc_obj), Some(&task_obj), limit);
        let block_plain =
            build_task_context_block(Some(&pub_obj), Some(&proc_obj), Some(&task_obj));
        prop_assert!(!lines_plain.is_empty());
        prop_assert!(
            block_plain.contains(&marker),
            "controle positivo falhou: marcador ausente antes do sigilo: {block_plain}"
        );

        let target = match flag_on {
            0 => &mut pub_obj,
            1 => &mut proc_obj,
            _ => &mut task_obj,
        };
        if use_nivel_sigilo {
            target["nivelSigilo"] = json!(nivel);
        } else {
            target["segredoJustica"] = json!(true);
        }

        let lines = build_task_context_lines(Some(&pub_obj), Some(&proc_obj), Some(&task_obj), limit);
        let block = build_task_context_block(Some(&pub_obj), Some(&proc_obj), Some(&task_obj));

        prop_assert!(!lines.is_empty());
        prop_assert!(!block.is_empty());
        for line in &lines {
            prop_assert!(
                !line.contains(&marker),
                "B-1 regressão: marcador sensível {marker} vazou em linha: {line}"
            );
        }
        prop_assert!(
            !block.contains(&marker),
            "B-1 regressão: marcador sensível {marker} vazou no bloco: {block}"
        );
        prop_assert!(
            block.contains(SEGREDO_PLACEHOLDER),
            "bloco sob sigilo deve exibir SEGREDO_PLACEHOLDER"
        );
    }

    #[test]
    fn task_duplicate_review_isolamento_privado_workspace_e_audit(
        seq in 1u32..=999u32,
        owner_a_is_alice in any::<bool>(),
        ws_b_diff in any::<bool>(),
        include_ownerless in any::<bool>(),
        include_suppressed in any::<bool>(),
    ) {
        let cnj = synthetic_cnj(seq);
        let owner_a = if owner_a_is_alice { "u-alice" } else { "u-bob" };
        let owner_b = if owner_a_is_alice { "u-bob" } else { "u-alice" };
        let ws_b = if ws_b_diff { "ws-beta" } else { "ws-alpha" };

        let t_a1 = make_synthetic_task("ta-1", &cnj, "pa-1", "2026-03-01", "private", Some(owner_a), "ws-alpha", "2026-01-10T10:00:00.000Z");
        let t_a2 = make_synthetic_task("ta-2", &cnj, "pa-2", "2026-03-01", "private", Some(owner_a), "ws-alpha", "2026-01-11T10:00:00.000Z");
        let t_b1 = make_synthetic_task("tb-1", &cnj, "pb-1", "2026-03-01", "private", Some(owner_b), ws_b, "2026-01-10T10:00:00.000Z");
        // B-1: isolamento cross-workspace independente com MESMO dono e MESMO CNJ (private e office).
        let t_a_ws_beta = make_synthetic_task("ta-ws-beta", &cnj, "pa-ws-beta", "2026-03-01", "private", Some(owner_a), "ws-beta", "2026-01-10T10:00:00.000Z");
        let t_off = make_synthetic_task("toff-1", &cnj, "poff-1", "2026-03-01", "office", None, "ws-alpha", "2026-01-10T10:00:00.000Z");
        let t_off_ws_beta = make_synthetic_task("toff-ws-beta", &cnj, "poff-ws-beta", "2026-03-01", "office", None, "ws-beta", "2026-01-10T10:00:00.000Z");

        prop_assert!(tasks_share_isolated_scope(&t_a1, None, &t_a2, None));
        prop_assert!(!tasks_share_isolated_scope(&t_a1, None, &t_b1, None));
        prop_assert!(!tasks_share_isolated_scope(&t_a1, None, &t_a_ws_beta, None));
        prop_assert!(!tasks_share_isolated_scope(&t_a1, None, &t_off, None));
        prop_assert!(!tasks_share_isolated_scope(&t_off, None, &t_off_ws_beta, None));

        let mut tasks = vec![t_a1, t_a2, t_b1, t_a_ws_beta, t_off, t_off_ws_beta];
        if include_ownerless {
            tasks.push(make_synthetic_task("town-0", &cnj, "pown-0", "2026-03-01", "private", None, "ws-alpha", "2026-01-10T10:00:00.000Z"));
        }
        if include_suppressed {
            let mut sup = make_synthetic_task("tsup-1", &cnj, "psup-1", "2026-03-01", "private", Some(owner_a), "ws-alpha", "2026-01-10T10:00:00.000Z");
            sup.capture_suppressed = true;
            tasks.push(sup);
        }

        let plan = plan_task_duplicate_candidate_pairs(&tasks, None, None, 50);
        // O único par válido no mesmo escopo isolado é ta-1 | ta-2.
        prop_assert_eq!(plan.pairs.len(), 1);
        let pair_ids: BTreeSet<&str> = [plan.pairs[0].a_id.as_str(), plan.pairs[0].b_id.as_str()].into_iter().collect();
        prop_assert!(pair_ids.contains("ta-1") && pair_ids.contains("ta-2"));

        // Absorção autônoma deve recusar pares cruzados (dono distinto e workspace distinto) com "escopo-incompativel".
        let cross_verdicts = vec![
            TaskDuplicateVerdict {
                key: "ta-1|tb-1".to_string(),
                a_id: "ta-1".to_string(),
                b_id: "tb-1".to_string(),
                verdict: "mesma".to_string(),
                confidence: 0.99,
                reason: "teste cruzado dono".to_string(),
            },
            TaskDuplicateVerdict {
                key: "ta-1|ta-ws-beta".to_string(),
                a_id: "ta-1".to_string(),
                b_id: "ta-ws-beta".to_string(),
                verdict: "mesma".to_string(),
                confidence: 0.99,
                reason: "teste cruzado workspace private".to_string(),
            },
            TaskDuplicateVerdict {
                key: "toff-1|toff-ws-beta".to_string(),
                a_id: "toff-1".to_string(),
                b_id: "toff-ws-beta".to_string(),
                verdict: "mesma".to_string(),
                confidence: 0.99,
                reason: "teste cruzado workspace office".to_string(),
            },
        ];
        let auto_plan = plan_task_auto_absorptions(&tasks, &cross_verdicts, 0.9, 5, None);
        prop_assert!(auto_plan.absorptions.is_empty());
        prop_assert_eq!(auto_plan.kept.len(), 3);
        for kept in &auto_plan.kept {
            prop_assert_eq!(kept.motivo.as_str(), "escopo-incompativel");
        }

        // Consolidação deve absorver APENAS ta-1 (mesmo dono/workspace) e recusar tb-1/ta-ws-beta/toff-*/etc.
        let pubs = vec![
            make_synthetic_publication("pa-1", &cnj, "2026-03-01", "private", Some(owner_a), "ws-alpha", "ta-1"),
            make_synthetic_publication("pa-2", &cnj, "2026-03-01", "private", Some(owner_a), "ws-alpha", "ta-2"),
            make_synthetic_publication("pb-1", &cnj, "2026-03-01", "private", Some(owner_b), ws_b, "tb-1"),
            make_synthetic_publication("pa-ws-beta", &cnj, "2026-03-01", "private", Some(owner_a), "ws-beta", "ta-ws-beta"),
            make_synthetic_publication("poff-ws-beta", &cnj, "2026-03-01", "office", None, "ws-beta", "toff-ws-beta"),
        ];
        let mut state = AppState {
            schema_version: 12,
            data_version: Some(12),
            app_version: Some("3.5.1".to_string()),
            tasks,
            intimations: pubs,
            ..AppState::default()
        };
        let losers = vec![
            "ta-1".to_string(),
            "tb-1".to_string(),
            "ta-ws-beta".to_string(),
            "toff-1".to_string(),
            "toff-ws-beta".to_string(),
            "town-0".to_string(),
            "tsup-1".to_string(),
        ];
        let outcome = apply_task_group_consolidation(&mut state, "ta-2", &losers, "QA", "2026-01-15T12:00:00.000Z", "dup", "humana");
        prop_assert!(outcome.changed);
        prop_assert_eq!(&outcome.absorbed, &vec!["ta-1".to_string()]);
        prop_assert_eq!(outcome.audit_entries.len(), 1);
        let audit = &outcome.audit_entries[0];
        prop_assert_eq!(audit.get("scope").and_then(Value::as_str), Some("private"));
        prop_assert_eq!(audit.get("privateOwnerUserId").and_then(Value::as_str), Some(owner_a));
        prop_assert_eq!(audit.get("workspaceId").and_then(Value::as_str), Some("ws-alpha"));

        // S-2: vínculo da publicação no mesmo escopo foi reescrito; outros donos/workspaces intactos.
        let pa1 = state.intimations.iter().find(|p| p.id == "pa-1").expect("pa-1");
        let pb1 = state.intimations.iter().find(|p| p.id == "pb-1").expect("pb-1");
        let pa_beta = state.intimations.iter().find(|p| p.id == "pa-ws-beta").expect("pa-ws-beta");
        let poff_beta = state.intimations.iter().find(|p| p.id == "poff-ws-beta").expect("poff-ws-beta");
        prop_assert_eq!(&pa1.linked_task_ids, &vec!["ta-2".to_string()]);
        prop_assert_eq!(&pb1.linked_task_ids, &vec!["tb-1".to_string()]);
        prop_assert_eq!(&pa_beta.linked_task_ids, &vec!["ta-ws-beta".to_string()]);
        prop_assert_eq!(&poff_beta.linked_task_ids, &vec!["toff-ws-beta".to_string()]);

        // Desfazer restaura ta-1 ao fluxo ativo.
        let undo = undo_task_group_consolidation(&mut state, "ta-1", "QA", "2026-01-15T12:05:00.000Z");
        prop_assert!(undo.changed);
        prop_assert_eq!(undo.keeper_id.as_deref(), Some("ta-2"));
        let restored = state.tasks.iter().find(|t| t.id == "ta-1").expect("ta-1 presente");
        prop_assert!(restored.active);
    }

    #[test]
    fn task_assignees_determinismo_dedup_e_unicode(
        text_a in arb_unicode(),
        text_b in arb_unicode(),
        ids in proptest::collection::vec(prop_oneof![Just("u-alice"), Just("u-bob"), Just("u-inactive"), Just("missing"), Just("  u-alice  ")], 0..=30),
        extra_names in proptest::collection::vec(arb_unicode(), 0..=10),
    ) {
        let members = synthetic_members();
        let index = build_member_index(&members);
        prop_assert!(index.is_ambiguous("João Silva"));
        prop_assert!(index.get_by_name("João Silva").is_none());
        prop_assert!(match_member_by_name(&members, "João Silva").is_none());
        prop_assert!(match_member_by_name(&members, "Ex Colaborador").is_none());

        let norm1 = normalize_member_key(&text_a);
        let norm2 = normalize_member_key(&text_a);
        prop_assert_eq!(norm1, norm2);
        let _ = split_member_names(&format!("{text_a},{text_b};{text_a}"));
        let _ = format_date_br(&text_a);

        let mut responsibles: Vec<String> = extra_names;
        responsibles.push("Alice Martins".to_string());
        responsibles.push("João Silva".to_string());
        responsibles.push(text_a.clone());

        let task_json = json!({
            "assigneeUserId": text_b,
            "responsible": text_a,
            "followerUserIds": ids,
            "responsibles": responsibles,
        });
        let r1 = resolve_task_assignees(&task_json, &members);
        let r2 = resolve_task_assignees(&task_json, &members);
        prop_assert_eq!(&r1, &r2);
        prop_assert!(r1.follower_user_ids.len() <= MAX_TASK_FOLLOWERS);
        let uniq: BTreeSet<&String> = r1.follower_user_ids.iter().collect();
        prop_assert_eq!(uniq.len(), r1.follower_user_ids.len(), "follower_user_ids contém duplicatas");
        if let Some(ref primary) = r1.assignee_user_id {
            prop_assert!(!r1.follower_user_ids.contains(primary), "principal duplicado em followers");
            prop_assert!(primary != "u-inactive", "membro inativo não pode ser atribuído");
        }

        let tarefa = Tarefa {
            assignee_user_id: Some(text_b),
            responsible: Some(text_a),
            follower_user_ids: ids.into_iter().map(str::to_string).collect(),
            responsibles,
            ..Tarefa::default()
        };
        let rt = resolve_task_assignees_for_task(&tarefa, &members);
        prop_assert_eq!(rt, r1);

        let list = resolve_member_id_list(&json!(["Alice Martins", "alice", "João Silva", "Ex Colaborador"]), &members, 5);
        prop_assert_eq!(list, vec!["u-alice".to_string()]);
        let _ = item_visible_to_member(Some(&members[0]), &[], &[text_a_copy(&tarefa)]);

        // S-2: com > 20 membros ativos, `follower_user_ids` é cortado exatamente em MAX_TASK_FOLLOWERS (20).
        let many_members: Vec<Value> = (0..25)
            .map(|i| {
                json!({
                    "id": format!("u-m{i}"),
                    "username": format!("m{i}"),
                    "displayName": format!("Membro Sintético {i}"),
                    "status": "active"
                })
            })
            .collect();
        let many_ids: Vec<String> = (0..25).map(|i| format!("u-m{i}")).collect();
        let capped_task = json!({
            "assigneeUserId": "u-m0",
            "followerUserIds": many_ids,
        });
        let capped = resolve_task_assignees(&capped_task, &many_members);
        prop_assert_eq!(capped.assignee_user_id.as_deref(), Some("u-m0"));
        prop_assert_eq!(capped.follower_user_ids.len(), MAX_TASK_FOLLOWERS);
        prop_assert!(!capped.follower_user_ids.contains(&"u-m0".to_string()));
    }
}

fn text_a_copy(t: &Tarefa) -> String {
    t.responsible.clone().unwrap_or_default()
}

#[test]
fn projection_chave_legada_publications_isolamento_e_cascata() {
    let state = synthetic_legacy_publications_state(false);
    validate_state(&state, None).expect("estado legado válido");

    // 1. Secretária não recebe nada da chave legada "publications" e não pode escrever nela.
    let secretary = PrincipalContext::from_role("u-sec", "u-sec", PrincipalRole::Secretary)
        .with_workspace("ws-alpha")
        .with_access_mode(AccessMode::Enforced);
    let proj_sec =
        project_state_for_principal(&state, &secretary).expect("projeção secretária válida");
    let sec_pubs = proj_sec.state["publications"]
        .as_array()
        .expect("publications array");
    assert!(
        sec_pubs.is_empty(),
        "secretária não pode ver chave legada publications"
    );
    let mut sec_incoming = proj_sec.state.clone();
    sec_incoming["publications"] = json!([{ "id": "leg-inject", "summary": "x" }]);
    assert!(
        merge_projected_write(
            &state,
            &sec_incoming,
            &secretary,
            &WriteMergePolicy::default()
        )
        .is_err(),
        "secretária não pode escrever em publications"
    );

    // 2. Outro usuário (u-bob, team-civel, enforced) não vê privado de Alice nem cascata de processo/termo privado nem outro workspace.
    let bob = PrincipalContext::from_role("u-bob", "u-bob", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_teams(vec!["team-civel".to_string()])
        .with_access_mode(AccessMode::Enforced);
    let proj_bob = project_state_for_principal(&state, &bob).expect("projeção bob válida");
    let bob_serialized = proj_bob.state.to_string();
    for forbidden in [
        "SEGREDO-LEG-PRIV-ALICE",
        "SEGREDO-LEG-CASCADE-PROC",
        "SEGREDO-LEG-CASCADE-TERM",
        "SEGREDO-LEG-OTHER-WS",
    ] {
        assert!(
            !bob_serialized.contains(forbidden),
            "u-bob vazou {forbidden}"
        );
    }
    let bob_ids: BTreeSet<&str> = proj_bob.state["publications"]
        .as_array()
        .expect("publications array")
        .iter()
        .filter_map(|p| p.get("id").and_then(Value::as_str))
        .collect();
    assert!(bob_ids.contains("leg-pub-off"));
    assert!(bob_ids.contains("leg-pub-priv-bob"));
    assert!(!bob_ids.contains("leg-pub-priv-alice"));
    assert!(!bob_ids.contains("leg-pub-cascade-proc"));
    assert!(!bob_ids.contains("leg-pub-cascade-term"));
    assert!(!bob_ids.contains("leg-pub-other-ws"));

    // 3. Outra equipe (team-trabalhista, enforced) não vê itens de team-civel nem privados alheios.
    let other_team = PrincipalContext::from_role("u-carol", "u-carol", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_teams(vec!["team-trabalhista".to_string()])
        .with_access_mode(AccessMode::Enforced);
    let proj_team =
        project_state_for_principal(&state, &other_team).expect("projeção outra equipe válida");
    let team_serialized = proj_team.state.to_string();
    for forbidden in [
        "SEGREDO-LEG-TEAM-CIVEL",
        "SEGREDO-LEG-PRIV-ALICE",
        "SEGREDO-LEG-CASCADE-PROC",
        "SEGREDO-LEG-CASCADE-TERM",
        "SEGREDO-LEG-OTHER-WS",
    ] {
        assert!(
            !team_serialized.contains(forbidden),
            "outra equipe vazou {forbidden}"
        );
    }

    // 4. Chave legada "publications" malformada (objeto em vez de array) falha fechado.
    let malformed = synthetic_legacy_publications_state(true);
    let proj_mal = project_state_for_principal(&malformed, &bob).expect("projeção malformada");
    assert_eq!(proj_mal.state["publications"], json!([]));
    assert!(!proj_mal.state.to_string().contains("SEGREDO-MALFORMED-PUB"));
    assert!(proj_mal.stats.hidden_unauthorized >= 1);
}
