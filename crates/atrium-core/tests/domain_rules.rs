#![allow(clippy::field_reassign_with_default)]
//! Testes de entidades, CNJ, tratamento de publicação, prazos, calendário,
//! papéis e tarefas. Todos os dados são sintéticos.

use atrium_core::calendar::{
    derive_publication_date, describe_suspension, is_business_day, is_national_holiday,
    is_valid_date_only, is_weekend, next_business_day, normalize_suspension, normalize_suspensions,
    suspension_for_date,
};
use atrium_core::cnj::{
    clean_cnj, compute_check_digits, describe, format_cnj, is_valid_cnj, normalize_cnj,
    normalize_origin_numbers, resolve_court_from_cnj, suggest_correction, CnjDegree,
};
use atrium_core::deadline::{
    active_deadline_policy, apply_resolved_deadline_to_publication,
    apply_resolved_deadline_to_task, deadline_from_notice_date, effective_publication_deadline,
    effective_task_deadline, infer_deadline_from_text, resolve_effective_deadline,
    source_deadline_reference, DeadlineMode, DeadlineOrigin, HumanConfirmation, NoticeDate,
    SourceDeadlineDeclaration,
};
use atrium_core::entities::{Processo, Publicacao, Tarefa, TreatmentAction, TreatmentStatus};
use atrium_core::privacy::can_write_financial;
use atrium_core::roles::{
    factory_role, factory_roles, has_office_permission, legacy_role_to_office_role,
    resolve_office_permissions, TeamRef, UserAccess, OFFICE_PERMISSIONS,
};
use atrium_core::state::AppState;
use atrium_core::tasks::{
    apply_source_deadline_task_consolidation, apply_task_completion_treatment,
    has_source_owned_deadline as task_has_source_owned_deadline, is_source_deadline_task,
    is_untouched_source_task, plan_source_deadline_task_consolidation,
    plan_task_completion_treatment, source_act_label, task_source_freshness_ms,
    SOURCE_DEADLINE_CONSOLIDATION_REASON, TASK_COMPLETION_TREATMENT_SOURCE,
};
use atrium_core::CoreError;
use serde_json::json;

fn synthetic_cnj(
    sequential: &str,
    year: &str,
    justice: &str,
    tribunal: &str,
    origin: &str,
) -> String {
    let base = format!("{sequential}{year}{justice}{tribunal}{origin}");
    let check = compute_check_digits(&base).expect("base de 18 dígitos");
    let raw = format!("{sequential}{check}{year}{justice}{tribunal}{origin}");
    format_cnj(&raw)
}

#[test]
fn cnj_normaliza_formata_valida_e_sugere_correcao() {
    let cnj = synthetic_cnj("0000001", "2026", "8", "21", "0001");
    assert!(is_valid_cnj(&cnj));
    assert!(is_valid_cnj(&clean_cnj(&cnj)));
    assert_eq!(clean_cnj(&cnj).len(), 20);
    assert_eq!(normalize_cnj(&cnj), clean_cnj(&cnj));
    assert_eq!(format_cnj(&clean_cnj(&cnj)), cnj);
    assert_eq!(format_cnj("12345"), "12345");
    assert!(!is_valid_cnj("00000000000000000000"));
    assert!(!is_valid_cnj("123"));

    let wrong = format!(
        "{}-{}.{}.{}.{}.{}",
        &clean_cnj(&cnj)[0..7],
        if &clean_cnj(&cnj)[7..9] == "00" {
            "99"
        } else {
            "00"
        },
        &clean_cnj(&cnj)[9..13],
        &clean_cnj(&cnj)[13..14],
        &clean_cnj(&cnj)[14..16],
        &clean_cnj(&cnj)[16..20]
    );
    assert!(!is_valid_cnj(&wrong));
    assert_eq!(suggest_correction(&wrong).as_deref(), Some(cnj.as_str()));
    assert_eq!(suggest_correction(&cnj), None);

    let described = describe(&cnj).expect("20 dígitos");
    assert_eq!(described.court.as_deref(), Some("TJRS"));
    assert_eq!(described.degree, CnjDegree::PrimeiroGrau);
    assert!(described.valid);
    assert_eq!(resolve_court_from_cnj(&cnj).as_deref(), Some("TJRS"));
    assert!(describe("123").is_none());
}

#[test]
fn cnj_grau_e_numeros_anteriores() {
    for (origin, degree) in [
        ("0000", CnjDegree::Originaria),
        ("9999", CnjDegree::Delegada),
        ("9001", CnjDegree::TurmaRecursal),
        ("0001", CnjDegree::PrimeiroGrau),
    ] {
        let raw = format!("0000001002026821{origin}");
        let described = describe(&raw).expect("20 dígitos");
        assert_eq!(described.degree, degree);
    }
    let cnj = synthetic_cnj("0000002", "2026", "4", "04", "0001");
    let origin = normalize_origin_numbers(&[
        cnj.clone(),
        clean_cnj(&cnj),
        "".into(),
        "legado-123".into(),
        cnj.clone(),
    ]);
    assert_eq!(origin.len(), 2);
    assert_eq!(origin[0], cnj);
    assert_eq!(origin[1], "legado-123");
    let many: Vec<String> = (0..20)
        .map(|i| format!("{}-{}", "x".repeat(10), i))
        .collect();
    assert_eq!(normalize_origin_numbers(&many).len(), 10);
}

#[test]
fn tratamento_de_publicacao_e_separado_e_nao_cria_prazo_tarefa_ou_ciencia() {
    let mut publication = Publicacao {
        id: "pub-1".into(),
        title: "Intimação sintética".into(),
        text: "Texto sintético sem prazo.".into(),
        unread: true,
        deadline: Some("2026-09-30".into()),
        deadline_source: Some("manual".into()),
        fatal_deadline: None,
        data_final_ciencia: Some("2026-09-15".into()),
        notice_deadline_at: Some("2026-09-15".into()),
        ..Publicacao::default()
    };
    publication
        .apply_treatment_action(
            TreatmentAction::StartReview,
            "Advogada Teste",
            "2026-09-16T10:00:00.000Z",
            None,
        )
        .expect("untreated → in_review");
    assert_eq!(publication.treatment_status, TreatmentStatus::InReview);
    assert!(
        publication.unread,
        "tratamento não altera leitura ao iniciar análise"
    );
    assert_eq!(
        publication.treatment_started_by.as_deref(),
        Some("Advogada Teste")
    );
    assert_eq!(publication.deadline.as_deref(), Some("2026-09-30"));
    assert_eq!(
        publication.data_final_ciencia.as_deref(),
        Some("2026-09-15")
    );
    assert_eq!(
        publication.notice_deadline_at.as_deref(),
        Some("2026-09-15")
    );
    assert_eq!(publication.fatal_deadline, None);

    publication
        .apply_treatment_action(
            TreatmentAction::MarkTreated,
            "Advogada Teste",
            "2026-09-17T10:00:00.000Z",
            Some("Providência interna registrada"),
        )
        .expect("in_review → treated");
    assert_eq!(publication.treatment_status, TreatmentStatus::Treated);
    assert!(
        !publication.unread,
        "rota oficial de tratar também marca lida"
    );
    assert_eq!(publication.treated_by.as_deref(), Some("Advogada Teste"));
    assert_eq!(
        publication.treated_at.as_deref(),
        Some("2026-09-17T10:00:00.000Z")
    );
    assert_eq!(
        publication.treatment_note.as_deref(),
        Some("Providência interna registrada")
    );
    assert_eq!(publication.deadline.as_deref(), Some("2026-09-30"));
    assert_eq!(publication.fatal_deadline, None);
    assert_eq!(
        publication.data_final_ciencia.as_deref(),
        Some("2026-09-15")
    );
    assert_eq!(
        publication.notice_deadline_at.as_deref(),
        Some("2026-09-15")
    );

    // Transições inválidas retornam conflito tipado (409) e não alteram o registro.
    let before = publication.clone();
    let error = publication
        .apply_treatment_action(
            TreatmentAction::Discard,
            "Advogada Teste",
            "2026-09-18T10:00:00.000Z",
            None,
        )
        .expect_err("treated não descarta diretamente");
    assert!(matches!(error, CoreError::Treatment(_)));
    assert_eq!(error.status_code(), 409);
    assert_eq!(publication, before);

    publication
        .apply_treatment_action(
            TreatmentAction::Reopen,
            "Advogada Teste",
            "2026-09-19T10:00:00.000Z",
            None,
        )
        .expect("treated → in_review");
    assert_eq!(publication.treatment_status, TreatmentStatus::InReview);
    assert_eq!(publication.treated_by, None);
    assert_eq!(publication.treatment_note, None);

    publication
        .apply_treatment_action(
            TreatmentAction::Discard,
            "Advogada Teste",
            "2026-09-20T10:00:00.000Z",
            Some("Duplicada"),
        )
        .expect("in_review → discarded");
    assert_eq!(publication.treatment_status, TreatmentStatus::Discarded);
    assert_eq!(publication.discarded_by.as_deref(), Some("Advogada Teste"));
    assert_eq!(publication.treatment_note.as_deref(), Some("Duplicada"));

    publication
        .transition_treatment(
            TreatmentStatus::Untreated,
            "Advogada Teste",
            "2026-09-21T10:00:00.000Z",
        )
        .expect("discarded → untreated");
    assert_eq!(publication.treatment_status, TreatmentStatus::Untreated);
    assert_eq!(publication.discarded_at, None);
    assert_eq!(publication.deadline.as_deref(), Some("2026-09-30"));
    assert_eq!(
        publication.data_final_ciencia.as_deref(),
        Some("2026-09-15")
    );

    let mut unread_shortcut = Publicacao {
        id: "pub-atalho".into(),
        unread: true,
        ..Publicacao::default()
    };
    unread_shortcut
        .transition_treatment(
            TreatmentStatus::Treated,
            "Advogada Teste",
            "2026-09-16T10:00:00.000Z",
        )
        .expect("atalho para tratada");
    assert!(
        unread_shortcut.unread,
        "atalho de transição não altera a leitura; rota oficial aplica a ação"
    );

    let mut state = AppState::default();
    state.intimations.push(publication);
    state.tasks.push(Tarefa {
        id: "tarefa-existente".into(),
        title: "Tarefa existente".into(),
        ..Tarefa::default()
    });
    let tasks_before = state.tasks.len();
    let deadline_before = state.intimations[0].deadline.clone();
    let notice_before = state.intimations[0].data_final_ciencia.clone();
    state.intimations[0]
        .apply_treatment_action(
            TreatmentAction::StartReview,
            "Advogada Teste",
            "2026-09-22T10:00:00.000Z",
            None,
        )
        .expect("inicia análise");
    assert_eq!(
        state.tasks.len(),
        tasks_before,
        "tratamento não cria tarefa"
    );
    assert_eq!(state.intimations[0].deadline, deadline_before);
    assert_eq!(state.intimations[0].data_final_ciencia, notice_before);
}

#[test]
fn prazos_somente_fonte_oficial_ou_humano_e_ciencia_nunca_e_prazo() {
    let mut publication = Publicacao {
        id: "pub-prazo".into(),
        source: "eproc".into(),
        source_reported_deadline_at: Some("2026-09-20".into()),
        source_reported_deadline_source: Some("eproc".into()),
        data_final_ciencia: Some("2026-09-15".into()),
        text: "Prazo de 15 dias úteis para recurso.".into(),
        ..Publicacao::default()
    };
    assert_eq!(
        active_deadline_policy(&json!({"deadlineMode": "manual"})),
        DeadlineMode::Manual
    );
    assert_eq!(active_deadline_policy(&json!({})), DeadlineMode::Auto);

    let auto = effective_publication_deadline(DeadlineMode::Auto, &publication, None)
        .expect("modo auto aplica eproc");
    assert_eq!(auto.date, "2026-09-20");
    assert_eq!(auto.origin, DeadlineOrigin::SourceAuto);
    assert_eq!(auto.declared_source.as_deref(), Some("eproc"));
    assert!(apply_resolved_deadline_to_publication(
        &mut publication,
        Some(&auto)
    ));
    assert_eq!(publication.deadline.as_deref(), Some("2026-09-20"));
    assert_eq!(publication.deadline_source.as_deref(), Some("eproc"));
    assert_eq!(
        publication.data_final_ciencia.as_deref(),
        Some("2026-09-15")
    );
    assert_eq!(publication.fatal_deadline, None);

    let mut manual_publication = Publicacao {
        id: "pub-manual".into(),
        source: "eproc".into(),
        source_reported_deadline_at: Some("2026-09-20".into()),
        source_reported_deadline_source: Some("eproc".into()),
        ..Publicacao::default()
    };
    let manual = effective_publication_deadline(DeadlineMode::Manual, &manual_publication, None);
    assert!(
        manual.is_none(),
        "modo manual não aplica data da fonte sem humano"
    );
    assert!(!apply_resolved_deadline_to_publication(
        &mut manual_publication,
        manual.as_ref()
    ));
    assert_eq!(manual_publication.deadline, None);

    let declaration = SourceDeadlineDeclaration {
        date: "2026-09-20".into(),
        source: "eproc".into(),
    };
    assert_eq!(
        source_deadline_reference(Some(&declaration)).as_deref(),
        Some("2026-09-20")
    );

    let human = HumanConfirmation {
        date: "2026-09-25".into(),
        by: "Advogada Teste".into(),
        at: "2026-09-16T10:00:00.000Z".into(),
    };
    let resolved =
        effective_publication_deadline(DeadlineMode::Manual, &manual_publication, Some(&human))
            .expect("confirmação humana vale");
    assert_eq!(resolved.date, "2026-09-25");
    assert_eq!(resolved.origin, DeadlineOrigin::Human);
    assert_eq!(resolved.source_reference.as_deref(), Some("2026-09-20"));

    let mut task = Tarefa::default();
    task.deadline_source = Some("manual".into());
    assert!(apply_resolved_deadline_to_task(&mut task, Some(&resolved)));
    assert_eq!(task.deadline.as_deref(), Some("2026-09-25"));
    assert_eq!(task.deadline_source.as_deref(), Some("manual"));
    assert_eq!(task.fatal_deadline, None);

    // Domicílio Eletrônico é referência declarada e nunca prazo operativo sozinho.
    let mut domicilio = Publicacao {
        id: "pub-dom".into(),
        source_reported_deadline_at: Some("2026-09-25".into()),
        source_reported_deadline_source: Some("domicilio".into()),
        ..Publicacao::default()
    };
    let dom_resolved = effective_publication_deadline(DeadlineMode::Auto, &domicilio, None);
    assert!(dom_resolved.is_none());
    assert!(!apply_resolved_deadline_to_publication(
        &mut domicilio,
        dom_resolved.as_ref()
    ));
    assert_eq!(domicilio.deadline, None);

    // Ciência judicial e texto nunca viram prazo.
    let notice = NoticeDate {
        date: "2026-09-15".into(),
    };
    assert_eq!(deadline_from_notice_date(&notice), None);
    for text in [
        "Intime-se a parte para apresentar recurso no prazo de 15 dias.",
        "Embargos de declaração em 5 dias.",
        "Prazo legal de 10 dias úteis, contados da publicação.",
        "Audiência designada para 2026-10-01 às 14h.",
    ] {
        assert_eq!(
            infer_deadline_from_text(text),
            None,
            "nunca infere por texto: {text}"
        );
    }
    let science_only = Publicacao {
        id: "pub-ciencia".into(),
        data_final_ciencia: Some("2026-09-15".into()),
        text: "Prazo de 15 dias úteis.".into(),
        ..Publicacao::default()
    };
    assert!(effective_publication_deadline(DeadlineMode::Auto, &science_only, None).is_none());
    assert!(effective_task_deadline(DeadlineMode::Auto, &Tarefa::default(), None).is_none());

    // Prazo manual existente prevalece e a divergência fica visível como referência.
    let existing_manual = Publicacao {
        id: "pub-humano".into(),
        source_reported_deadline_at: Some("2026-09-20".into()),
        source_reported_deadline_source: Some("eproc".into()),
        deadline: Some("2026-09-30".into()),
        deadline_source: Some("manual".into()),
        ..Publicacao::default()
    };
    let preserved = effective_publication_deadline(DeadlineMode::Auto, &existing_manual, None)
        .expect("prazo manual preservado");
    assert_eq!(preserved.date, "2026-09-30");
    assert_eq!(preserved.origin, DeadlineOrigin::Human);
    assert_eq!(preserved.source_reference.as_deref(), Some("2026-09-20"));

    let direct = resolve_effective_deadline(
        DeadlineMode::Manual,
        Some(&SourceDeadlineDeclaration {
            date: "2026-09-20".into(),
            source: "domicilio".into(),
        }),
        None,
        Some("domicilio"),
    );
    assert!(direct.is_none());
}

#[test]
fn calendario_dias_uteis_e_derivacao_de_publicacao() {
    assert!(is_valid_date_only("2024-02-29"));
    assert!(!is_valid_date_only("2025-02-29"));
    assert!(!is_valid_date_only("2026-02-30"));
    assert!(!is_valid_date_only("21/09/2026"));
    assert!(is_weekend("2026-09-19"));
    assert!(!is_weekend("2026-09-18"));
    assert!(is_national_holiday("2026-04-21"));
    assert!(is_national_holiday("2026-04-03"), "Sexta-feira Santa");
    assert!(is_national_holiday("2026-12-25"));
    assert!(!is_business_day("2026-04-03"));
    assert_eq!(
        next_business_day("2026-04-02").as_deref(),
        Some("2026-04-06")
    );
    assert_eq!(next_business_day("2026-02-30"), None);

    let derived = derive_publication_date("2026-04-02").expect("data válida");
    assert_eq!(derived.available_at, "2026-04-02");
    assert_eq!(derived.published_at, "2026-04-06");
    assert!(derived.shifted);
    assert!(derived.note.contains("conferir antes de qualquer prazo"));
    assert!(derive_publication_date("invalida").is_none());
}

#[test]
fn suspensoes_normalizam_deduplicam_limitam_e_consultam_janela() {
    let valid = normalize_suspension(
        &json!({
            "id": "s1",
            "start": "2026-09-21",
            "end": "2026-09-22",
            "scope": "PJe",
            "note": "  queda  ",
            "sourceUrl": "https://www.cnj.jus.br/nota"
        }),
        0,
    )
    .expect("válida");
    assert_eq!(valid.id, "s1");
    assert_eq!(valid.note, "queda");
    assert_eq!(valid.source_url, "https://www.cnj.jus.br/nota");

    assert!(
        normalize_suspension(&json!({"start": "2026-09-22", "end": "2026-09-21"}), 0).is_none()
    );
    assert!(normalize_suspension(&json!({"start": "2026-02-30"}), 0).is_none());
    assert!(
        normalize_suspension(&json!({"start": "2026-09-21", "end": "2026-02-30"}), 0).is_none(),
        "validação do estado é mais estrita que a normalização do Senda para fim inválido"
    );
    assert!(normalize_suspension(&json!({"start": "21/09/2026"}), 0).is_none());
    assert!(normalize_suspension(&json!(null), 0).is_none());

    let fallback_scope = normalize_suspension(
        &json!({"start": "2026-09-21", "scope": "Inexistente", "sourceUrl": "javascript:alert(1)"}),
        0,
    )
    .expect("normaliza escopo/url");
    assert_eq!(fallback_scope.scope, "Outro");
    assert_eq!(fallback_scope.source_url, "");

    let list = normalize_suspensions(&json!([
        {"id": "b", "start": "2026-10-01", "end": "2026-10-02"},
        {"id": "a", "start": "2026-09-01", "end": "2026-09-02"},
        {"id": "a", "start": "2026-09-01", "end": "2026-09-02"}
    ]));
    assert_eq!(
        list.iter().map(|item| item.id.as_str()).collect::<Vec<_>>(),
        vec!["a", "b"]
    );

    let overflow = normalize_suspensions(&json!((0..110)
        .map(|i| json!({"id": format!("s{i}"), "start": "2026-01-01"}))
        .collect::<Vec<_>>()));
    assert_eq!(overflow.len(), 100);

    let suspension =
        json!({"id": "s", "start": "2026-09-21", "end": "2026-09-23", "scope": "PSPJ"});
    let list = json!([suspension]);
    assert!(suspension_for_date("2026-09-21", &list).is_some());
    assert!(suspension_for_date("2026-09-23", &list).is_some());
    assert!(suspension_for_date("2026-09-24", &list).is_none());
    assert!(suspension_for_date("invalida", &list).is_none());
    assert_eq!(
        describe_suspension(&suspension),
        "2026-09-21 a 2026-09-23 · PSPJ"
    );
    assert_eq!(
        describe_suspension(&json!({"start": "2026-09-21", "scope": "DJEN"})),
        "2026-09-21 · DJEN"
    );
}

#[test]
fn papeis_perfis_e_permissoes_do_escritorio() {
    assert_eq!(OFFICE_PERMISSIONS.len(), 26);
    assert_eq!(factory_roles().len(), 9);
    let principal = factory_role("office_principal").expect("papel principal");
    assert_eq!(principal.default_permissions.len(), 26);
    let manager = factory_role("office_manager").expect("gestor");
    assert!(!manager.default_permissions.contains(&"office.principal"));
    let associate = factory_role("associate").expect("associado");
    assert!(associate.default_permissions.contains(&"processes.create"));
    assert!(!associate.default_permissions.contains(&"finance.read"));
    assert_eq!(
        legacy_role_to_office_role("master_admin"),
        "office_principal"
    );
    assert_eq!(legacy_role_to_office_role("admin"), "office_manager");
    assert_eq!(legacy_role_to_office_role("collaborator"), "associate");

    let overrides = vec![
        "finance.read".to_string(),
        "office.principal".to_string(),
        "permissao.inexistente".to_string(),
    ];
    let resolved = resolve_office_permissions("associate", &overrides);
    assert!(resolved.iter().any(|p| p == "finance.read"));
    assert!(!resolved.iter().any(|p| p == "office.principal"));
    assert!(has_office_permission(
        "associate",
        &overrides,
        "finance.read"
    ));
    let principal_resolved = resolve_office_permissions("office_principal", &[]);
    assert!(principal_resolved.iter().any(|p| p == "office.principal"));

    let user = UserAccess::from_factory_role("u-1", "advogada.teste", "associate")
        .expect("usuário sintético");
    assert!(!user.is_manager());
    assert_eq!(user.identity(), "u-1");
    let manager_user =
        UserAccess::from_factory_role("u-2", "gestora.teste", "office_manager").expect("gestora");
    assert!(manager_user.is_manager());
    let team = TeamRef {
        id: "team-1".into(),
        member_ids: vec!["u-1".into(), "advogada.teste".into()],
    };
    assert!(team.contains(&user));
    assert!(!team.contains(&manager_user));
}

fn source_task(id: &str, deadline: &str, intimation_id: &str, title: &str) -> Tarefa {
    let description = "Registro coletado no Painel do Advogado.";
    let mut task = Tarefa {
        id: id.into(),
        title: title.into(),
        description: description.into(),
        status: "triagem".into(),
        priority: "normal".into(),
        deadline: Some(deadline.into()),
        deadline_source: Some("eproc".into()),
        source_reported_deadline_at: Some(deadline.into()),
        intimation_id: Some(intimation_id.into()),
        source_intimation_id: Some(intimation_id.into()),
        process: synthetic_cnj("0000003", "2026", "8", "21", "0001"),
        active: true,
        ..Tarefa::default()
    };
    task.extra.insert("source".into(), json!("eproc"));
    task.extra.insert(
        "sourceManagedSnapshot".into(),
        json!({
            "title": title,
            "description": description,
            "status": "triagem",
            "deadline": deadline
        }),
    );
    task
}

#[test]
fn conclusao_de_tarefa_trata_publicacao_aberta_sem_tocar_prazo_ou_ciencia() {
    let mut state = AppState::default();
    state.intimations = vec![
        Publicacao {
            id: "pub-aberta".into(),
            external_id: "djen:1".into(),
            process: "0000001-00.2026.8.21.0001".into(),
            treatment_status: TreatmentStatus::Untreated,
            deadline: Some("2026-10-10".into()),
            data_final_ciencia: Some("2026-09-15".into()),
            ..Publicacao::default()
        },
        Publicacao {
            id: "pub-revisao".into(),
            treatment_status: TreatmentStatus::InReview,
            ..Publicacao::default()
        },
        Publicacao {
            id: "pub-tratada".into(),
            treatment_status: TreatmentStatus::Treated,
            treated_at: Some("2026-09-10T12:00:00.000Z".into()),
            ..Publicacao::default()
        },
        Publicacao {
            id: "pub-descartada".into(),
            treatment_status: TreatmentStatus::Discarded,
            ..Publicacao::default()
        },
        Publicacao {
            id: "pub-alias".into(),
            external_id: "djen:5".into(),
            merged_into: Some("pub-aberta".into()),
            treatment_status: TreatmentStatus::Untreated,
            ..Publicacao::default()
        },
    ];
    let previous = vec![Tarefa {
        id: "t1".into(),
        status: "triagem".into(),
        title: "Conferir publicação".into(),
        intimation_id: Some("pub-aberta".into()),
        ..Tarefa::default()
    }];
    let mut next = vec![Tarefa {
        id: "t1".into(),
        status: "concluida".into(),
        title: "Conferir publicação".into(),
        intimation_id: Some("pub-aberta".into()),
        ..Tarefa::default()
    }];
    let plan = plan_task_completion_treatment(&previous, &next, &state.intimations);
    assert_eq!(plan.len(), 1);
    assert_eq!(plan[0].publication_id, "pub-aberta");

    let tasks_before = state.tasks.len();
    let deadline_before = state.intimations[0].deadline.clone();
    let science_before = state.intimations[0].data_final_ciencia.clone();
    let outcome = apply_task_completion_treatment(
        &mut state,
        &plan,
        "Advogada Teste",
        "2026-09-16T12:00:00.000Z",
    );
    assert!(outcome.changed);
    assert_eq!(outcome.treated, vec!["pub-aberta"]);
    let open = &state.intimations[0];
    assert_eq!(open.treatment_status, TreatmentStatus::Treated);
    assert_eq!(open.treated_by.as_deref(), Some("Advogada Teste"));
    assert_eq!(
        open.treatment_source.as_deref(),
        Some(TASK_COMPLETION_TREATMENT_SOURCE)
    );
    assert_eq!(open.treatment_task_id.as_deref(), Some("t1"));
    assert_eq!(open.deadline, deadline_before);
    assert_eq!(open.data_final_ciencia, science_before);
    assert_eq!(state.tasks.len(), tasks_before, "não cria tarefa");
    assert_eq!(state.audit.len(), 1);
    assert_eq!(
        state.audit[0]["action"],
        json!("Publicação tratada ao concluir tarefa")
    );

    // Reexecução com a tarefa já concluída não repete o tratamento.
    let plan_again = plan_task_completion_treatment(&next, &next, &state.intimations);
    assert!(plan_again.is_empty());

    // Descartada nunca é tratada; revisão é elegível; alias não.
    next.push(Tarefa {
        id: "t2".into(),
        status: "concluida".into(),
        intimation_id: Some("pub-descartada".into()),
        ..Tarefa::default()
    });
    next.push(Tarefa {
        id: "t3".into(),
        status: "concluida".into(),
        intimation_id: Some("pub-revisao".into()),
        ..Tarefa::default()
    });
    next.push(Tarefa {
        id: "t4".into(),
        status: "concluida".into(),
        intimation_id: Some("pub-tratada".into()),
        ..Tarefa::default()
    });
    next.push(Tarefa {
        id: "t5".into(),
        status: "concluida".into(),
        intimation_id: Some("pub-alias".into()),
        ..Tarefa::default()
    });
    let plan2 = plan_task_completion_treatment(&previous, &next, &state.intimations);
    assert_eq!(plan2.len(), 1);
    assert_eq!(plan2[0].publication_id, "pub-revisao");
    let outcome2 = apply_task_completion_treatment(
        &mut state,
        &plan2,
        "Advogada Teste",
        "2026-09-16T13:00:00.000Z",
    );
    assert!(outcome2.changed);
    assert_eq!(
        state.intimations[1].treatment_status,
        TreatmentStatus::Treated
    );
    assert_eq!(
        state.intimations[3].treatment_status,
        TreatmentStatus::Discarded
    );
    assert_eq!(
        state.intimations[2].treated_at.as_deref(),
        Some("2026-09-10T12:00:00.000Z"),
        "publicação já tratada permanece como estava"
    );
    assert_eq!(
        state.intimations[4].treatment_status,
        TreatmentStatus::Untreated,
        "alias não é tratado"
    );
}

#[test]
fn consolidacao_de_prazos_respeita_fonte_curadoria_e_atos_diferentes() {
    let cnj = synthetic_cnj("0000003", "2026", "8", "21", "0001");
    let intimation = |id: &str, deadline: &str, reported: &str, event: &str| {
        let mut publication = Publicacao {
            id: id.into(),
            external_id: id.into(),
            process: cnj.clone(),
            source: "eproc".into(),
            event: event.into(),
            source_reported_deadline_at: Some(deadline.into()),
            source_reported_at: Some(reported.into()),
            source_collected_at: Some(reported.into()),
            ..Publicacao::default()
        };
        publication
            .extra
            .insert("sourceDeadlineChangedAt".into(), json!(reported));
        publication
    };
    let intimations = vec![
        intimation(
            "eproc:row-1",
            "2026-09-29",
            "2026-09-20T10:00:00.000Z",
            "Prazo em aberto",
        ),
        intimation(
            "eproc:row-2",
            "2026-09-30",
            "2026-09-25T10:00:00.000Z",
            "Prazo em aberto",
        ),
        intimation(
            "eproc:row-3",
            "2026-10-01",
            "2026-09-28T10:00:00.000Z",
            "Prazo em aberto",
        ),
        intimation(
            "eproc:row-4",
            "2026-10-10",
            "2026-09-28T11:00:00.000Z",
            "Intimação para manifestação",
        ),
    ];
    let task1 = source_task(
        "task-1",
        "2026-09-29",
        "eproc:row-1",
        "Conferir prazo informado pelo eproc — Prazo em aberto",
    );
    let task2 = source_task(
        "task-2",
        "2026-09-30",
        "eproc:row-2",
        "Prazo eproc — Prazo em aberto",
    );
    let task3 = source_task(
        "task-3",
        "2026-10-01",
        "eproc:row-3",
        "Prazo eproc — Prazo em aberto",
    );
    let other_act = source_task(
        "task-4",
        "2026-10-10",
        "eproc:row-4",
        "Prazo eproc — Intimação para manifestação",
    );
    let mut human = source_task(
        "task-humano",
        "2026-09-29",
        "eproc:row-1",
        "Prazo eproc — Prazo em aberto",
    );
    human.deadline = Some("2026-09-27".into());
    human.deadline_source = Some("manual".into());

    assert!(is_source_deadline_task(&task1, Some(&intimations[0])));
    assert!(is_untouched_source_task(&task1));
    assert!(task_has_source_owned_deadline(&task1));
    assert!(!task_has_source_owned_deadline(&human));
    assert!(!is_untouched_source_task(&human));
    assert_eq!(
        source_act_label(
            None,
            Some(&Tarefa {
                title: "Conferir prazo informado pelo eproc — Ato X".into(),
                ..Tarefa::default()
            })
        ),
        source_act_label(
            None,
            Some(&Tarefa {
                title: "Prazo eproc — Ato X".into(),
                ..Tarefa::default()
            })
        )
    );

    let tasks = vec![
        task1.clone(),
        task2.clone(),
        task3.clone(),
        other_act.clone(),
        human.clone(),
    ];
    let plan = plan_source_deadline_task_consolidation(&tasks, &intimations);
    let family = plan
        .groups
        .iter()
        .find(|group| group.act_label == "prazo em aberto")
        .expect("família do ato");
    assert_eq!(family.keeper_id, "task-3");
    assert_eq!(family.absorbable.len(), 2);
    assert!(family.absorbable.contains(&"task-1".to_string()));
    assert!(family.absorbable.contains(&"task-2".to_string()));
    assert!(family.preserved.contains(&"task-humano".to_string()));
    assert!(
        !plan
            .groups
            .iter()
            .any(|group| group.members.contains(&"task-4".to_string())
                && group.act_label == "prazo em aberto"),
        "atos diferentes no mesmo processo não se misturam"
    );

    let mut state = AppState::default();
    state.tasks = tasks;
    state.intimations = intimations;
    let mut pub_linked = state.intimations[0].clone();
    pub_linked.linked_task_ids = vec!["task-1".into(), "task-2".into()];
    state.intimations.push(pub_linked);

    let outcome = apply_source_deadline_task_consolidation(
        &mut state,
        &plan,
        "Advogada Teste",
        "2026-09-29T12:00:00.000Z",
    );
    assert!(outcome.changed);
    assert!(outcome.absorbed.contains(&"task-1".to_string()));
    assert!(outcome.absorbed.contains(&"task-2".to_string()));
    assert_eq!(outcome.audit_entries.len(), 1);
    let audit_text = serde_json::to_string(&outcome.audit_entries).expect("json");
    assert!(!audit_text.contains("Registro coletado"));
    let keeper = state
        .tasks
        .iter()
        .find(|task| task.id == "task-3")
        .expect("keeper");
    assert_eq!(keeper.deadline.as_deref(), Some("2026-10-01"));
    assert!(keeper.active);
    for absorbed_id in ["task-1", "task-2"] {
        let loser = state
            .tasks
            .iter()
            .find(|task| task.id == absorbed_id)
            .expect("loser");
        assert!(!loser.active);
        assert_eq!(loser.extra["absorbedInto"], json!("task-3"));
        assert_eq!(
            loser.extra["absorbReason"],
            json!(SOURCE_DEADLINE_CONSOLIDATION_REASON)
        );
        assert_eq!(loser.deadline_source.as_deref(), Some("eproc"));
    }
    let human_after = state
        .tasks
        .iter()
        .find(|task| task.id == "task-humano")
        .expect("humana");
    assert!(human_after.active, "curadoria humana preservada");
    assert_eq!(human_after.deadline.as_deref(), Some("2026-09-27"));
    let linked = state
        .intimations
        .iter()
        .find(|item| !item.linked_task_ids.is_empty())
        .expect("publicação vinculada");
    assert_eq!(linked.linked_task_ids, vec!["task-3".to_string()]);

    let replan = plan_source_deadline_task_consolidation(&state.tasks, &state.intimations);
    let outcome2 = apply_source_deadline_task_consolidation(
        &mut state,
        &replan,
        "Advogada Teste",
        "2026-09-29T12:05:00.000Z",
    );
    assert!(!outcome2.changed, "consolidação é idempotente");
    assert_eq!(state.tasks.iter().filter(|task| task.active).count(), 3);
}

#[test]
fn entidades_serializam_campos_principais_e_preservam_extensoes() {
    let process = Processo {
        id: "proc-1".into(),
        number: synthetic_cnj("0000001", "2026", "8", "21", "0001"),
        client: "Cliente Teste".into(),
        extra: [("custom".to_string(), json!(1))].into_iter().collect(),
        ..Processo::default()
    };
    let value = serde_json::to_value(&process).expect("json");
    assert_eq!(value["id"], json!("proc-1"));
    assert_eq!(value["custom"], json!(1));
    let decoded: Processo = serde_json::from_value(value).expect("desserializar");
    assert_eq!(decoded.extra.get("custom"), Some(&json!(1)));

    let task = Tarefa {
        id: "task-1".into(),
        active: true,
        ..Tarefa::default()
    };
    assert!(task.is_active_flow());
    assert!(!task.is_terminal());
    let mut done = task.clone();
    done.status = "concluida".into();
    assert!(done.is_done());
    assert!(done.is_terminal());
}

#[test]
fn restore_preserva_inicio_e_mark_treated_idempotente() {
    let mut publication = Publicacao {
        id: "pub-4".into(),
        unread: true,
        ..Publicacao::default()
    };
    publication
        .apply_treatment_action(
            TreatmentAction::StartReview,
            "Advogada Teste",
            "2026-09-16T10:00:00.000Z",
            None,
        )
        .expect("inicia análise");
    publication
        .apply_treatment_action(
            TreatmentAction::Discard,
            "Advogada Teste",
            "2026-09-17T10:00:00.000Z",
            Some("Duplicada"),
        )
        .expect("descarta");
    publication
        .apply_treatment_action(
            TreatmentAction::Restore,
            "Advogada Teste",
            "2026-09-18T10:00:00.000Z",
            None,
        )
        .expect("restaura");
    assert_eq!(publication.treatment_status, TreatmentStatus::Untreated);
    assert_eq!(
        publication.treatment_started_at.as_deref(),
        Some("2026-09-16T10:00:00.000Z"),
        "Restore preserva quem/quando iniciou a análise, como no servidor do Senda"
    );
    assert_eq!(
        publication.treatment_started_by.as_deref(),
        Some("Advogada Teste")
    );
    assert_eq!(publication.discarded_at, None);
    assert_eq!(publication.discarded_by, None);

    // mark_treated em publicação já tratada, sem nota, é idempotente.
    let mut treated = Publicacao {
        id: "pub-5".into(),
        treatment_status: TreatmentStatus::Treated,
        treated_at: Some("2026-09-10T10:00:00.000Z".into()),
        treated_by: Some("Advogada Teste".into()),
        unread: true,
        ..Publicacao::default()
    };
    treated
        .apply_treatment_action(
            TreatmentAction::MarkTreated,
            "Outra Pessoa",
            "2026-09-20T10:00:00.000Z",
            None,
        )
        .expect("idempotente sem nota");
    assert_eq!(treated.treatment_status, TreatmentStatus::Treated);
    assert!(!treated.unread, "idempotente ao menos garante leitura");
    assert_eq!(
        treated.treated_at.as_deref(),
        Some("2026-09-10T10:00:00.000Z"),
        "não reescreve autoria/data do tratamento existente"
    );
    assert_eq!(treated.treated_by.as_deref(), Some("Advogada Teste"));

    let before = treated.clone();
    let error = treated
        .apply_treatment_action(
            TreatmentAction::MarkTreated,
            "Outra Pessoa",
            "2026-09-21T10:00:00.000Z",
            Some("nota nova"),
        )
        .expect_err("nota em já tratada continua transição inválida");
    assert!(matches!(error, CoreError::Treatment(_)));
    assert_eq!(error.status_code(), 409);
    assert_eq!(treated, before);

    treated
        .transition_treatment(
            TreatmentStatus::Treated,
            "Outra Pessoa",
            "2026-09-22T10:00:00.000Z",
        )
        .expect("atalho tratada → tratada idempotente");
    assert_eq!(treated.treatment_status, TreatmentStatus::Treated);
}

#[test]
fn bloqueio_financeiro_por_plano_nega_escrita() {
    let mut blocked = UserAccess::with_permissions(
        "u-fin",
        "financeiro.teste",
        ["finance.write", "office.manage"],
    );
    assert!(can_write_financial(&blocked));
    blocked.finance_blocked_by_plan = true;
    assert!(
        !can_write_financial(&blocked),
        "financeBlockedByPlan nega escrita mesmo com finance.write/office.manage"
    );
    let factory = UserAccess::from_factory_role("u-fin2", "financeiro2.teste", "finance")
        .expect("papel financeiro");
    assert!(!factory.finance_blocked_by_plan);
    assert!(can_write_financial(&factory));
}

#[test]
fn tarefas_frescor_priorizado_e_apontamento_qualquer_bloqueiam_absorcao() {
    let cnj = synthetic_cnj("0000003", "2026", "8", "21", "0001");
    let mut publication = Publicacao {
        id: "eproc:fresh".into(),
        process: cnj,
        source: "eproc".into(),
        event: "Prazo em aberto".into(),
        source_reported_at: Some("2026-09-28T10:00:00.000Z".into()),
        source_collected_at: Some("2026-09-29T10:00:00.000Z".into()),
        extra: [(
            "sourceDeadlineChangedAt".to_string(),
            json!("2026-09-20T10:00:00.000Z"),
        )]
        .into_iter()
        .collect(),
        ..Publicacao::default()
    };
    let task = source_task(
        "task-fresh",
        "2026-09-30",
        "eproc:fresh",
        "Prazo eproc — Prazo em aberto",
    );
    let freshness = task_source_freshness_ms(&task, Some(&publication));
    assert_eq!(
        freshness,
        atrium_core::calendar::parse_iso_timestamp_ms("2026-09-20T10:00:00.000Z")
            .expect("timestamp"),
        "sourceDeadlineChangedAt tem prioridade sobre report/coleta mesmo sendo mais antigo"
    );

    let mut zero_log = task.clone();
    zero_log
        .extra
        .insert("timeLogs".into(), json!([{"id": "log", "minutes": 0}]));
    assert!(
        !is_untouched_source_task(&zero_log),
        "qualquer apontamento humano (mesmo zero minutos) tira da absorção"
    );
    // Garante que a publicação de teste permanece sem prazo operativo inventado.
    assert_eq!(publication.deadline, None);
    publication.source_reported_deadline_at = Some("2026-09-30".into());
    let plan = plan_source_deadline_task_consolidation(&[task], &[publication]);
    assert!(plan.groups.is_empty(), "uma única tarefa não forma família");
}
