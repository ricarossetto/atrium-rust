//! Casos de borda e robustez das APIs públicas de paridade de domínio.
//!
//! Complementa os testes unitários dos módulos novos com uma varredura
//! proptest de entrada Unicode arbitrária (sem pânico) e regressões públicas.

use atrium_core::*;
use proptest::prelude::*;
use serde_json::{json, Value};

#[test]
fn semana_iso_unicode_arbitraria_nao_panica() {
    let raw = json!({
        "week": "2026-éa",
        "weekStart": "2026-éa",
        "weekEnd": "2026-éa",
        "received": "2",
        "treated": true,
        "discarded": 1.9,
        "pending": -5,
        "at": "2026-éa"
    });
    assert!(normalize_publication_funnel_snapshot(Some(&raw)).is_none());
    let history = normalize_publication_funnel_history(Some(&json!({"weeks": [raw]})));
    assert!(history.weeks.is_empty());
    let _ = upsert_publication_funnel_snapshot(Some(&json!({"weeks": [raw]})), &Default::default());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn apis_publicas_nao_panicam_com_unicode_arbitrario(texto in ".*") {
        let publicacao = Publicacao {
            id: texto.clone(),
            external_id: format!("eproc:{texto}"),
            title: texto.clone(),
            event: texto.clone(),
            text: texto.clone(),
            process: texto.clone(),
            source: texto.clone(),
            pub_type: texto.clone(),
            ..Default::default()
        };

        let _ = classify_act(&texto, &texto);
        let _ = detect_branch(&texto, &texto);
        let _ = build_act_remedies(&texto, &texto, &texto);
        let _ = map_act_to_playbook_actions(&texto, Some(-1));
        let _ = map_act_to_playbook_actions(&texto, Some(0));
        let _ = map_act_to_playbook_actions(&texto, Some(2));
        let _ = map_publication_action_to_task_definition(
            &texto,
            &[json!({"name": texto, "points": 1.5, "area": texto, "phase": texto})],
        );
        let _ = build_providencia_task(&texto, &texto, &publicacao, &texto, &texto);
        let _ = build_publication_playbook(
            &publicacao,
            &[json!({"name": texto, "points": 1.5, "area": texto})],
            Some(-2),
        );

        let snapshot = PublicationFunnelSnapshot {
            week: texto.clone(),
            week_start: texto.clone(),
            week_end: texto.clone(),
            received: 1,
            treated: 1,
            discarded: 1,
            pending: 1,
            at: Some(texto.clone()),
        };
        let _ = sao_paulo_date_only(&texto);
        let _ = iso_week_of(&texto);
        let _ = iso_week_range(&texto);
        let historico = json!({"updatedAt": texto, "weeks": [{"week": texto}]});
        let _ = normalize_publication_funnel_snapshot(Some(&json!({"week": texto})));
        let _ = normalize_publication_funnel_history(Some(&historico));
        let _ = upsert_publication_funnel_snapshot(Some(&historico), &snapshot);
        let _ = compute_publication_funnel_snapshot(std::slice::from_ref(&publicacao), &texto);

        let _ = normalize_term_scope(&json!({
            "scope": texto, "privateOwnerUserId": texto, "ownerId": texto, "active": texto
        }));
        let _ = normalize_monitoring_terms(&[json!({"id": texto, "scope": texto})]);
        let _ = format_monitored_process_number(&texto);
        let _ = process_index_for_state(&[json!({
            "id": texto, "number": texto, "processNumber": texto,
            "captureSuppressed": texto, "scope": texto
        })]);
        let _ = apply_monitoring_scopes(&json!({
            "terms": [{"id": texto, "scope": texto, "active": texto}],
            "processes": [{"id": texto, "number": texto, "scope": texto}],
            "intimations": [{
                "id": texto, "process": texto, "processNumber": texto,
                "scope": texto, "captureSuppressed": texto, "term": texto,
                "monitoredTermIds": [texto]
            }],
            "contacts": [{"id": texto, "relatedProcessNumbers": [texto]}],
            "tasks": [{"id": texto, "process": texto, "intimationId": texto}],
            "communications": [], "agenda": [], "documents": [], "leads": []
        }));

        let termo = json!({
            "id": texto, "scope": texto, "oabNumber": texto, "oabUf": texto,
            "processNumber": texto, "privateOwnerUserId": texto, "ownerUserId": texto
        });
        let termo_slice = std::slice::from_ref(&termo);
        let texto_slice = std::slice::from_ref(&texto);
        let _ = merge_scoped_terms(termo_slice, termo_slice, &texto, &texto, texto_slice);

        let _ = normalize_task_risk_store(Some(&json!({
            "generatedAt": texto,
            "entries": {"k": {"risk": texto, "riskConfidence": texto, "action": texto, "at": texto}}
        })));
        let _ = normalize_task_triage_store(Some(&json!({
            "entries": {"k": {"category": texto, "urgency": texto, "action": texto}}
        })));
        let _ = normalize_duplicate_review_store(Some(&json!({
            "entries": {"k": {"verdict": texto, "confidence": texto, "pairType": texto}}
        })));
        let _ = normalize_financial_triage_store(Some(&json!({
            "entries": {"k": {"bucket": texto, "bucketConfidence": texto, "action": texto}}
        })));
        let record = json!({
            "id": texto, "editKey": texto, "description": texto,
            "kind": texto, "type": texto, "process": texto, "processNumber": texto
        });
        let _ = financial_triage_key(&record);
        let _ = financial_triage_text(&record);
        let _ = is_financial_triage_eligible(&record);
        let _ = pair_key(&texto, &texto);
        let _ = duplicate_review_pairs(std::slice::from_ref(&publicacao), Some(-1));

        let tarefa = Tarefa {
            id: texto.clone(),
            title: texto.clone(),
            description: texto.clone(),
            process: texto.clone(),
            status: texto.clone(),
            priority: texto.clone(),
            deadline: Some(texto.clone()),
            fatal_deadline: Some(texto.clone()),
            responsible: Some(texto.clone()),
            active: true,
            extra: serde_json::Map::from_iter([
                ("actionType".to_string(), Value::String(texto.clone())),
                ("completedBy".to_string(), Value::String(texto.clone())),
                ("absorbedInto".to_string(), Value::String(texto.clone())),
                ("updatedAt".to_string(), Value::String(texto.clone())),
            ]),
            ..Default::default()
        };
        let _ = task_risk_text(&tarefa);
        let _ = is_task_risk_eligible(&tarefa);
        let _ = task_risk_targets(std::slice::from_ref(&tarefa), None, Some(-1), None, None);
        let _ = task_triage_text(&tarefa);
        let _ = is_task_triage_eligible(&tarefa);
        let _ = task_triage_targets(std::slice::from_ref(&tarefa), None, Some(0), None, None);
        let _ = plan_task_consistency(std::slice::from_ref(&tarefa), &[json!({"name": texto})], &texto);
        let _ = build_portfolio_brief(std::slice::from_ref(&tarefa), &texto);
        let _ = suggest_task_assignments(std::slice::from_ref(&tarefa), &[json!({"name": texto})], Some(-1));

        let _ = collapse_duplicate_process_rows(&[json!({
            "id": texto, "source": texto, "privateOwnerUserId": texto,
            "ownerUserId": texto, "responsibleUserIds": [texto],
            "updatedAt": texto, "createdAt": texto, "scope": texto
        })]);
        let _ = without_retired_sources(&[Fonte {
            id: texto.clone(),
            name: texto,
            ..Default::default()
        }]);
    }
}
