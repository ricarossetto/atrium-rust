#![allow(clippy::field_reassign_with_default)]
//! Testes de privacidade, segredo de justiça, fusão/deduplicação e busca
//! full-text. Fixtures sintéticas (Advogada Teste, Cliente Teste etc.).

use atrium_core::cnj::compute_check_digits;
use atrium_core::cnj::format_cnj;
use atrium_core::deadline::DeadlineMode;
use atrium_core::entities::{
    AccessGrant, CalculoSalvo, Compromisso, Contato, LancamentoFinanceiro, Processo, Publicacao,
    Tarefa, TreatmentStatus,
};
use atrium_core::merge::{
    absorbed_intimation_keys, compute_identity, dedupe_publications, dedupe_state,
    fallback_candidates, group_auto_merge, merge_pair, near_date_candidates,
    resolve_publication_alias, select_new_publication_events,
};
use atrium_core::privacy::{
    can_access_agenda, can_access_calculation, can_access_contact, can_access_financial_entry,
    can_access_process, can_access_publication, can_access_task, extra_is_secret, is_private_scope,
    mask_process_secret, mask_publication_secret, mask_secret_value, pending_publications_for,
    process_is_secret, publication_is_secret, SEGREDO_PLACEHOLDER,
};
use atrium_core::roles::{TeamRef, UserAccess};
use atrium_core::search::{
    build_search_entries, contains_secret_material, search_state, SearchEntityType, SearchOptions,
    SearchScopeFilter,
};
use atrium_core::state::AppState;
use atrium_core::CoreError;
use proptest::prelude::*;
use serde_json::json;

fn cnj(sequential: &str, year: &str, justice: &str, tribunal: &str, origin: &str) -> String {
    let base = format!("{sequential}{year}{justice}{tribunal}{origin}");
    let check = compute_check_digits(&base).expect("base");
    format_cnj(&format!(
        "{sequential}{check}{year}{justice}{tribunal}{origin}"
    ))
}

fn owner() -> UserAccess {
    UserAccess::with_permissions(
        "u-owner",
        "advogada.teste",
        ["processes.create", "publications.treat"],
    )
}

fn other() -> UserAccess {
    UserAccess::with_permissions("u-other", "outra.advogada", ["processes.create"])
}

fn manager() -> UserAccess {
    UserAccess::from_factory_role("u-manager", "gestora.teste", "office_manager")
        .expect("papel de gestor")
}

fn auditor() -> UserAccess {
    UserAccess::with_permissions("u-auditor", "auditor.teste", ["audit.read"])
}

fn options_for<'a>(user: &'a UserAccess, teams: &'a [TeamRef], now_ms: i64) -> SearchOptions<'a> {
    SearchOptions {
        user: Some(user),
        teams,
        now_ms,
        ..SearchOptions::default()
    }
}

fn djen(id: &str, process: &str, date: &str, event: &str, text: &str) -> Publicacao {
    let mut publication = Publicacao {
        id: format!("djen:{id}"),
        external_id: format!("djen:{id}"),
        pub_type: "djen".into(),
        source: "DJEN".into(),
        process: process.into(),
        event: event.into(),
        title: event.into(),
        text: text.into(),
        published_at: date.into(),
        created_at: Some(format!("{date}T07:00:00.000Z")),
        updated_at: Some(format!("{date}T07:00:00.000Z")),
        client: "Recipiente do DJEN".into(),
        ..Publicacao::default()
    };
    publication
        .extra
        .insert("rawHtml".into(), json!(format!("<p>{text}</p>")));
    publication
        .extra
        .insert("sourceStatus".into(), json!("not_present"));
    publication
}

fn eproc(id: &str, process: &str, date: &str, event: &str, text: &str) -> Publicacao {
    let mut publication = Publicacao {
        id: format!("eproc:{id}"),
        external_id: format!("eproc:tjrs-eproc-1g:{id}"),
        pub_type: "eproc".into(),
        source: "eproc".into(),
        process: process.into(),
        event: event.into(),
        title: "Intimação eproc".into(),
        text: text.into(),
        source_reported_at: Some(date.into()),
        created_at: Some(format!("{date}T08:00:00.000Z")),
        updated_at: Some(format!("{date}T10:00:00.000Z")),
        source_reported_deadline_at: Some("2026-09-20".into()),
        ..Publicacao::default()
    };
    publication
        .extra
        .insert("portalId".into(), json!("tjrs-eproc-1g"));
    publication
        .extra
        .insert("sourceStatus".into(), json!("active"));
    publication
}

fn legacy_eproc(id: &str, process: &str, date: &str, event: &str, text: &str) -> Publicacao {
    let mut publication = Publicacao {
        id: format!("intimation:eproc:{id}"),
        external_id: format!("intimation:eproc:{id}"),
        source: "eproc".into(),
        process: process.into(),
        event: event.into(),
        title: "Despacho legado".into(),
        text: text.into(),
        source_reported_at: Some(date.into()),
        created_at: Some(format!("{date}T12:00:00.000Z")),
        updated_at: Some(format!("{date}T10:00:00.000Z")),
        ..Publicacao::default()
    };
    publication
        .extra
        .insert("sourceAliases".into(), json!(["eproc:fingerprint-legado"]));
    publication
}

#[test]
fn identidade_estavel_e_candidaturas_de_revisao() {
    let process = cnj("0000001", "2026", "8", "21", "0001");
    let record = Publicacao {
        id: "djen:1001".into(),
        external_id: "djen:1001".into(),
        process: process.clone(),
        published_at: "2026-09-10".into(),
        title: "Intimação · Decisão".into(),
        text: "Fica a parte intimada a manifestar-se, querendo, no prazo legal.".into(),
        ..Publicacao::default()
    };
    let identity = compute_identity(&record);
    assert!(identity.eligible);
    assert!(identity.matchable);
    assert_eq!(identity.source, "djen");
    let process_digits: String = process.chars().filter(|c| c.is_ascii_digit()).collect();
    assert_eq!(identity.cnj, process_digits);
    assert_eq!(identity.data_iso, "2026-09-10");
    assert_eq!(identity.strong, compute_identity(&record).strong);
    assert!(identity.strong.is_some());
    assert!(identity.fallback.is_some());
    assert!(identity.full_text_key.is_some());

    let renamed = Publicacao {
        title: "Intimação · Sentença".into(),
        ..record.clone()
    };
    let renamed_identity = compute_identity(&renamed);
    assert_ne!(identity.strong, renamed_identity.strong);
    assert_eq!(identity.fallback, renamed_identity.fallback);

    let long_text = "a".repeat(200);
    let long = Publicacao {
        text: long_text,
        ..record.clone()
    };
    let shorter = Publicacao {
        text: format!("{}diferenca", "a".repeat(160)),
        ..record.clone()
    };
    assert_eq!(
        compute_identity(&long).fallback,
        compute_identity(&shorter).fallback,
        "fallback usa os 160 primeiros caracteres normalizados"
    );
    assert_ne!(
        compute_identity(&long).full_text_key,
        compute_identity(&shorter).full_text_key,
        "texto integral diverge"
    );

    let manual = Publicacao {
        id: "int-1".into(),
        external_id: String::new(),
        process: process.clone(),
        published_at: "2026-09-10".into(),
        title: "Ato".into(),
        text: "Texto.".into(),
        ..Publicacao::default()
    };
    let manual_identity = compute_identity(&manual);
    assert!(!manual_identity.eligible);
    assert!(!manual_identity.matchable);
    assert!(manual_identity.strong.is_none());

    // DJEN usa disponibilizadoEm antes de publishedAt.
    let djen_record = Publicacao {
        disponibilizado_em: Some("2026-09-09".into()),
        published_at: "2026-09-10".into(),
        ..record.clone()
    };
    assert_eq!(compute_identity(&djen_record).data_iso, "2026-09-09");
    let eproc_record = Publicacao {
        id: "eproc:tjrs:1".into(),
        external_id: "eproc:tjrs:1".into(),
        process: process.clone(),
        source_reported_at: Some("2026-09-11".into()),
        published_at: "2026-09-13".into(),
        event: "Ato".into(),
        text: "Texto.".into(),
        ..Publicacao::default()
    };
    assert_eq!(compute_identity(&eproc_record).data_iso, "2026-09-11");
    let invalid_date = Publicacao {
        published_at: "2026-02-31".into(),
        created_at: Some("2026-09-16T09:00:00.000Z".into()),
        ..record.clone()
    };
    assert_eq!(compute_identity(&invalid_date).data_iso, "2026-09-16");

    // Agrupamento por strong/fullTextKey.
    let a = djen(
        "1",
        &process,
        "2026-09-10",
        "Intimação · Decisão",
        "Texto A.",
    );
    let b = djen(
        "2",
        &process,
        "2026-09-10",
        "Intimação · Decisão",
        "Texto A.",
    );
    let c = eproc(
        "x1",
        &process,
        "2026-09-10",
        "Intimação · Decisão",
        "Texto A.",
    );
    let groups = group_auto_merge(&[a.clone(), b, c.clone()]);
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].member_indices, vec![0, 1, 2]);

    // Igualdade só de fallback nunca funde; vira candidatura humana.
    let d = djen(
        "10",
        &process,
        "2026-09-14",
        "Intimação · Decisão",
        "Mesmo corpo textual.",
    );
    let e = Publicacao {
        id: "eproc:tjrs:y1".into(),
        external_id: "eproc:tjrs:y1".into(),
        source: "eproc".into(),
        process: process.clone(),
        event: "Despacho".into(),
        source_reported_at: Some("2026-09-14".into()),
        text: "Mesmo corpo textual.".into(),
        ..Publicacao::default()
    };
    let groups = group_auto_merge(&[d.clone(), e.clone()]);
    assert_eq!(
        groups.len(),
        1,
        "texto integral idêntico é chave de auto-fusão"
    );
    let prefix_a = Publicacao {
        text: format!("{}desfecho A", "corpo ".repeat(30)),
        ..d.clone()
    };
    let prefix_b = Publicacao {
        text: format!("{}desfecho B", "corpo ".repeat(30)),
        event: "Despacho".into(),
        ..e.clone()
    };
    let groups = group_auto_merge(&[prefix_a.clone(), prefix_b.clone()]);
    assert!(groups.is_empty(), "prefixo de 160 chars não funde");
    let candidates = fallback_candidates(&[prefix_a.clone(), prefix_b.clone()]);
    assert_eq!(candidates.len(), 1);
    assert_eq!((candidates[0].a, candidates[0].b), (0, 1));

    // ±1 dia apenas para revisão humana.
    let next_day = djen(
        "11",
        &process,
        "2026-09-15",
        "Intimação · Decisão",
        "Outro texto.",
    );
    let near = near_date_candidates(&[d, next_day]);
    assert_eq!(near.len(), 1);
    assert!(!near[0].auto_safe);
    assert_eq!(near[0].day_gap, 1);
    assert_eq!(near[0].matched_by, "event");

    // Partição de escopo privado entra na chave.
    let private_a = Publicacao {
        scope: Some("private".into()),
        private_owner_user_id: Some("u-owner".into()),
        ..a.clone()
    };
    let private_b = Publicacao {
        scope: Some("private".into()),
        private_owner_user_id: Some("u-other".into()),
        ..a.clone()
    };
    let private_a_same_owner = Publicacao {
        id: "djen:duplicada-privada".into(),
        external_id: "djen:duplicada-privada".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-owner".into()),
        ..a.clone()
    };
    let groups = group_auto_merge(&[a, private_a, private_b, private_a_same_owner]);
    assert_eq!(groups.len(), 1);
    assert_eq!(
        groups[0].member_indices,
        vec![1, 3],
        "particular de donos diferentes nunca funde"
    );
}

#[test]
fn merge_detalhado_json() {
    let process = cnj("0000001", "2026", "8", "21", "0001");
    let event = "Intimação · Decisão";
    let mut keeper = eproc(
        "ref-1",
        &process,
        "2026-09-10",
        event,
        "Teor resumido do Painel.",
    );
    keeper.source_reported_deadline_source = Some("eproc".into());
    keeper.source_reported_deadline_at = Some("2026-09-20".into());
    keeper.deadline = Some("2026-09-20".into());
    keeper.deadline_source = Some("eproc".into());
    keeper.treatment_status = TreatmentStatus::Treated;
    keeper.treated_at = Some("2026-09-12T10:00:00.000Z".into());
    keeper.treated_by = Some("Advogada Teste".into());
    keeper.treatment_note = Some("Nota oficial".into());
    keeper.linked_task_ids = vec!["task-keeper".into()];
    keeper.extra.insert("taskId".into(), json!("task-keeper"));
    keeper.linked_work_actions = vec![json!({"id": "work-keeper", "type": "note"})];
    keeper.work_notes = vec![json!({"id": "note-keeper", "text": "nota oficial"})];
    keeper.extra.insert(
        "sourceEvidence".into(),
        json!([
            {"status": "active", "collectedAt": "2026-09-11T09:00:00.000Z", "sourceText": "primeira"},
            {"status": "active", "collectedAt": "2026-09-13T09:00:00.000Z", "sourceText": "terceira"}
        ]),
    );
    keeper.extra.insert(
        "sourceProvenance".into(),
        json!({"system": "eproc", "portalId": "tjrs"}),
    );

    let mut loser = legacy_eproc(
        "legado",
        &process,
        "2026-09-10",
        event,
        "Texto legado com menos detalhes.",
    );
    loser.treatment_status = TreatmentStatus::InReview;
    loser.treatment_started_at = Some("2026-09-14T09:00:00.000Z".into());
    loser.treatment_note = Some("Nota legada".into());
    loser.source_aliases = vec!["eproc:fingerprint-legado".into()];
    loser.linked_task_ids = vec!["task-legacy".into()];
    loser.linked_work_actions = vec![json!({"id": "work-legacy", "type": "deadline"})];
    loser.work_notes = vec![json!({"id": "note-legacy", "text": "nota legada"})];
    loser.extra.insert("sourceStatus".into(), json!("active"));
    loser.extra.insert(
        "sourceStatusChangedAt".into(),
        json!("2026-09-15T10:00:00.000Z"),
    );
    loser.source_reported_deadline_at = Some("2026-09-22".into());
    loser.source_reported_deadline_source = Some("eproc".into());
    loser.extra.insert(
        "sourceEvidence".into(),
        json!([
            {"status": "active", "collectedAt": "2026-09-11T09:00:00.000Z", "sourceText": "primeira"},
            {"status": "active", "collectedAt": "2026-09-12T09:00:00.000Z", "sourceText": "segunda"}
        ]),
    );

    let plan = merge_pair(&keeper, &loser, "2026-09-29T12:00:00.000Z").expect("fusão");
    let merged = &plan.merged;
    assert_eq!(
        merged.source_reported_deadline_at.as_deref(),
        Some("2026-09-20")
    );
    assert_eq!(
        merged.source_reported_deadline_source.as_deref(),
        Some("eproc")
    );
    assert_eq!(merged.extra["sourceStatus"], json!("active"));
    assert!(
        merged.extra.get("sourceStatusChangedAt").is_none()
            || merged.extra["sourceStatusChangedAt"] == json!("2026-09-15T10:00:00.000Z")
    );
    assert_eq!(
        merged.extra["sourceEvidence"]
            .as_array()
            .expect("evidência")
            .iter()
            .map(|entry| entry["sourceText"].as_str().unwrap_or(""))
            .collect::<Vec<_>>(),
        vec!["primeira", "segunda", "terceira"]
    );
    // Fonte eproc vence a referência de um registro DJEN no mesmo grupo.
    let mut djen_keeper = djen("djen-src", &process, "2026-09-10", event, "Texto DJEN.");
    djen_keeper.source_reported_deadline_at = Some("2026-09-25".into());
    djen_keeper.source_reported_deadline_source = Some("domicilio".into());
    let mut eproc_loser = legacy_eproc("eproc-src", &process, "2026-09-10", event, "Texto eproc.");
    eproc_loser.source_reported_deadline_at = Some("2026-09-20".into());
    eproc_loser.source_reported_deadline_source = Some("eproc".into());
    let src_plan =
        merge_pair(&djen_keeper, &eproc_loser, "2026-09-29T12:00:00.000Z").expect("fusão fonte");
    assert_eq!(
        src_plan.merged.source_reported_deadline_at.as_deref(),
        Some("2026-09-20")
    );
    assert_eq!(
        src_plan.merged.source_reported_deadline_source.as_deref(),
        Some("eproc")
    );
    assert_eq!(
        src_plan.merged.deadline.as_deref(),
        None,
        "eproc sem deadline aplicado não inventa prazo"
    );
    assert_eq!(merged.treatment_status, TreatmentStatus::InReview);
    assert_eq!(
        merged.treatment_started_at.as_deref(),
        Some("2026-09-14T09:00:00.000Z")
    );
    assert_eq!(merged.treated_at, None);
    assert_eq!(
        merged.treatment_note.as_deref(),
        Some("Nota oficial\nNota legada")
    );
    assert_eq!(merged.linked_task_ids, vec!["task-keeper", "task-legacy"]);
    assert_eq!(merged.work_notes.len(), 2);
    assert_eq!(merged.source_aliases.len(), 2);
    assert!(merged
        .source_aliases
        .iter()
        .any(|alias| alias == "eproc:fingerprint-legado"));
    assert_eq!(merged.deadline.as_deref(), Some("2026-09-20"));
    assert_eq!(merged.deadline_source.as_deref(), Some("eproc"));
    assert_eq!(merged.fatal_deadline, None);
    assert_eq!(plan.alias.loser_key, loser.id);
    assert_eq!(plan.alias.merged_into, keeper.id);
    assert_eq!(plan.alias.reason, "duplicate-identity");
    assert_eq!(plan.alias.merged_at, "2026-09-29T12:00:00.000Z");
    assert_eq!(
        plan.task_link_rewrites
            .iter()
            .map(|r| (r.task_id.as_str(), r.from.as_str(), r.to.as_str()))
            .collect::<Vec<_>>(),
        vec![("task-legacy", "intimation:eproc:legado", keeper.id.as_str())]
    );

    // Conteúdo DJEN vence; cliente eproc não é sobrescrito por recipient DJEN.
    let djen_record = djen("9001", &process, "2026-09-10", event, "Texto oficial DJEN.");
    let mut djen_record = djen_record;
    djen_record.published_at = "2026-09-10".into();
    let plan = merge_pair(
        &eproc("ref-2", &process, "2026-09-10", event, "Texto eproc."),
        &djen_record,
        "2026-09-29T12:00:00.000Z",
    )
    .expect("fusão");
    assert_eq!(plan.merged.text, "Texto oficial DJEN.");
    assert_eq!(
        plan.merged.extra["rawHtml"],
        json!("<p>Texto oficial DJEN.</p>")
    );
    assert_eq!(
        plan.merged.client, "",
        "recipient DJEN nunca é importado como cliente quando o keeper não tem cliente"
    );
    // Em uma fusão com cliente eproc preenchido, eproc vence.
    let mut eproc_client = eproc("ref-3", &process, "2026-09-10", event, "Texto eproc.");
    eproc_client.client = "Cliente Teste".into();
    let plan = merge_pair(&eproc_client, &djen_record, "2026-09-29T12:00:00.000Z").expect("fusão");
    assert_eq!(plan.merged.client, "Cliente Teste");

    // clientName segue a precedência de contato do Senda: eproc/curadoria vence
    // e DJEN pode preencher clientName (o bloqueio DJEN é só para `client`).
    let mut djen_with_name = djen_record.clone();
    djen_with_name
        .extra
        .insert("clientName".into(), json!("Cliente Nome DJEN"));
    let mut eproc_no_name = eproc("ref-name", &process, "2026-09-10", event, "Texto eproc.");
    eproc_no_name.client = "Cliente Teste".into();
    let plan =
        merge_pair(&eproc_no_name, &djen_with_name, "2026-09-29T12:00:00.000Z").expect("fusão");
    assert_eq!(
        plan.merged.extra.get("clientName").and_then(|v| v.as_str()),
        Some("Cliente Nome DJEN"),
        "clientName ausente no keeper eproc é preenchido pelo perdedor DJEN"
    );
    let mut eproc_with_name = eproc_no_name.clone();
    eproc_with_name
        .extra
        .insert("clientName".into(), json!("Cliente Nome eproc"));
    let mut djen_named = djen_record.clone();
    djen_named
        .extra
        .insert("clientName".into(), json!("Cliente Nome DJEN"));
    let plan =
        merge_pair(&djen_named, &eproc_with_name, "2026-09-29T12:00:00.000Z").expect("fusão");
    assert_eq!(
        plan.merged.extra.get("clientName").and_then(|v| v.as_str()),
        Some("Cliente Nome eproc"),
        "eproc vence DJEN no clientName"
    );

    // Texto integral: longer-wins sem sobrescrever text do DJEN.
    let mut djen_short = djen("9002", &process, "2026-09-10", event, "Texto curto DJEN.");
    djen_short.extra.insert("fullText".into(), json!("parcial"));
    let mut dom_long = legacy_eproc("dom", &process, "2026-09-10", event, "Resumo domicílio.");
    dom_long.external_id = "domicilio:9002".into();
    dom_long.id = "domicilio:9002".into();
    let long_text = "Teor integral sintético do Domicílio. ".repeat(80);
    dom_long
        .extra
        .insert("fullText".into(), json!(long_text.clone()));
    dom_long
        .extra
        .insert("fullTextSource".into(), json!("domicilio"));
    let plan = merge_pair(&djen_short, &dom_long, "2026-09-29T12:00:00.000Z").expect("fusão");
    assert_eq!(plan.merged.text, "Texto curto DJEN.");
    assert_eq!(plan.merged.extra["fullText"], json!(long_text));
    assert_eq!(plan.merged.extra["fullTextSource"], json!("domicilio"));

    // Conflito treated × discarded e escopo diferente.
    let mut discarded = loser.clone();
    discarded.treatment_status = TreatmentStatus::Discarded;
    discarded.discarded_at = Some("2026-09-15T10:00:00.000Z".into());
    discarded.treatment_started_at = None;
    discarded.treated_at = None;
    let error = merge_pair(&keeper, &discarded, "2026-09-29T12:00:00.000Z").expect_err("conflito");
    assert!(matches!(error, CoreError::MergeConflict(_)));
    assert_eq!(error.status_code(), 409);

    let mut private_other = keeper.clone();
    private_other.scope = Some("private".into());
    private_other.private_owner_user_id = Some("u-other".into());
    let error =
        merge_pair(&keeper, &private_other, "2026-09-29T12:00:00.000Z").expect_err("escopo");
    assert!(matches!(error, CoreError::MergeConflict(_)));

    // Idempotência: segunda fusão preserva mergedAt e o resultado.
    let alias_record = Publicacao {
        merged_into: Some(plan.alias.merged_into.clone()),
        merged_at: Some(plan.alias.merged_at.clone()),
        merge_reason: Some(plan.alias.reason.clone()),
        source_aliases: plan.alias.source_aliases.clone(),
        ..dom_long.clone()
    };
    let first =
        merge_pair(&djen_short, &alias_record, "2026-09-29T12:00:00.000Z").expect("primeira");
    let second =
        merge_pair(&first.merged, &alias_record, "2030-01-01T00:00:00.000Z").expect("segunda");
    assert_eq!(second.merged, first.merged);
    assert_eq!(
        second.alias.merged_at, first.alias.merged_at,
        "mergedAt original preservado"
    );
}

#[test]
fn dedupe_escolhe_keeper_eproc_corretamente_e_reescreve_tarefas() {
    let process = cnj("0000001", "2026", "8", "21", "0001");
    let event = "Intimação · Decisão";
    let keeper_record = eproc("keeper", &process, "2026-09-10", event, "Texto eproc.");
    let legacy = legacy_eproc(
        "legado-2",
        &process,
        "2026-09-10",
        event,
        "Texto legado com outros detalhes.",
    );
    let mut alias_djen = djen("88", &process, "2026-09-10", event, "Texto djen.");
    alias_djen.source_reported_deadline_at = None;
    let records = vec![legacy.clone(), keeper_record.clone(), alias_djen.clone()];
    let deduped = dedupe_publications(&records, "2026-09-29T12:00:00.000Z");
    let keeper = deduped
        .iter()
        .find(|record| record.id == keeper_record.id)
        .expect("keeper");
    assert_eq!(keeper.merged_into, None);
    let losers: Vec<&Publicacao> = deduped
        .iter()
        .filter(|record| record.merged_into.is_some())
        .collect();
    assert_eq!(losers.len(), 2);
    for loser in losers {
        assert_eq!(
            loser.merged_into.as_deref(),
            Some(keeper_record.id.as_str())
        );
        assert_eq!(loser.merge_reason.as_deref(), Some("duplicate-identity"));
        assert_eq!(loser.merged_at.as_deref(), Some("2026-09-29T12:00:00.000Z"));
    }

    let mut state = AppState::default();
    state.intimations = vec![legacy.clone(), keeper_record.clone(), alias_djen.clone()];
    state.tasks = vec![
        Tarefa {
            id: "task-a".into(),
            title: "Tarefa A".into(),
            intimation_id: Some(legacy.id.clone()),
            ..Tarefa::default()
        },
        Tarefa {
            id: "task-b".into(),
            title: "Tarefa B".into(),
            intimation_id: Some(legacy.id.clone()),
            source_intimation_id: Some(legacy.external_id.clone()),
            publication_id: Some(legacy.id.clone()),
            ..Tarefa::default()
        },
    ];
    let report = dedupe_state(&mut state, "2026-09-29T12:00:00.000Z");
    assert!(report.changed);
    assert_eq!(report.merges.len(), 2);
    let task_a = state.tasks.iter().find(|t| t.id == "task-a").expect("a");
    let task_b = state.tasks.iter().find(|t| t.id == "task-b").expect("b");
    assert_eq!(
        task_a.intimation_id.as_deref(),
        Some(keeper_record.id.as_str())
    );
    assert_eq!(
        task_b.intimation_id.as_deref(),
        Some(keeper_record.id.as_str())
    );
    assert_eq!(
        task_b.source_intimation_id.as_deref(),
        Some(keeper_record.id.as_str())
    );
    assert_eq!(
        task_b.publication_id.as_deref(),
        Some(keeper_record.id.as_str())
    );
    assert!(report.rewritten_task_ids.contains(&"task-a".to_string()));
    assert!(report.rewritten_task_ids.contains(&"task-b".to_string()));
    assert!(state
        .audit
        .iter()
        .any(|entry| entry["action"] == json!("Publicações duplicadas fundidas")));
    let keeper_state = state
        .intimations
        .iter()
        .find(|record| record.id == keeper_record.id)
        .expect("keeper no estado");
    assert!(keeper_state.linked_task_ids.contains(&"task-a".to_string()));
    assert!(keeper_state.linked_task_ids.contains(&"task-b".to_string()));

    let absorbed = absorbed_intimation_keys(&report.merges);
    assert!(absorbed.contains(&legacy.id));
    let new_events = select_new_publication_events(&state.intimations, &[], &absorbed);
    assert!(
        new_events.iter().all(|record| !record.is_alias()
            && record.id != legacy.id
            && record.id != alias_djen.id),
        "alias e perdedor absorvido nunca viram novidade"
    );

    assert_eq!(
        resolve_publication_alias(&state.intimations, &legacy.id).map(|record| record.id.as_str()),
        Some(keeper_record.id.as_str())
    );
    assert_eq!(
        resolve_publication_alias(&state.intimations, &legacy.external_id)
            .map(|record| record.id.as_str()),
        Some(keeper_record.id.as_str())
    );
    let chain = vec![
        Publicacao {
            id: "a".into(),
            external_id: "ext-a".into(),
            merged_into: Some("b".into()),
            ..Publicacao::default()
        },
        Publicacao {
            id: "b".into(),
            external_id: "ext-b".into(),
            merged_into: Some("c".into()),
            ..Publicacao::default()
        },
        Publicacao {
            id: "c".into(),
            ..Publicacao::default()
        },
        Publicacao {
            id: "x".into(),
            merged_into: Some("y".into()),
            ..Publicacao::default()
        },
        Publicacao {
            id: "y".into(),
            merged_into: Some("x".into()),
            ..Publicacao::default()
        },
    ];
    assert_eq!(
        resolve_publication_alias(&chain, "a").map(|r| r.id.as_str()),
        Some("c")
    );
    assert_eq!(
        resolve_publication_alias(&chain, "ext-a").map(|r| r.id.as_str()),
        Some("c")
    );
    assert!(
        resolve_publication_alias(&chain, "x").is_none(),
        "ciclo resolve para ausência"
    );

    // Estado já processado: segunda passada é idempotente quanto às fusões.
    let second = dedupe_state(&mut state, "2026-09-30T12:00:00.000Z");
    assert!(second.merges.is_empty());
    assert!(!second.changed);

    // Conflito treated × discarded não funde e registra pendência sem duplicar no replay.
    let mut treated_conflict = eproc("conf-t", &process, "2026-09-12", event, "Texto conflito.");
    treated_conflict.treatment_status = TreatmentStatus::Treated;
    treated_conflict.treated_at = Some("2026-09-13T10:00:00.000Z".into());
    let mut discarded_conflict =
        legacy_eproc("conf-d", &process, "2026-09-12", event, "Texto conflito.");
    discarded_conflict.treatment_status = TreatmentStatus::Discarded;
    discarded_conflict.discarded_at = Some("2026-09-14T10:00:00.000Z".into());
    let mut conflict_state = AppState::default();
    conflict_state.intimations = vec![treated_conflict.clone(), discarded_conflict.clone()];
    let conflict_report = dedupe_state(&mut conflict_state, "2026-09-29T12:00:00.000Z");
    assert!(conflict_report.merges.is_empty());
    assert_eq!(conflict_report.conflicts.len(), 1);
    assert_eq!(conflict_report.conflicts[0].reason, "treatment-conflict");
    assert!(conflict_report.changed);
    assert!(conflict_state
        .intimations
        .iter()
        .all(|record| !record.is_alias()));
    assert!(
        conflict_state
            .audit
            .iter()
            .any(|entry| entry["action"]
                == json!("Publicações duplicadas com conflito de tratamento"))
    );
    let audit_len = conflict_state.audit.len();
    let replay = dedupe_state(&mut conflict_state, "2026-09-30T12:00:00.000Z");
    assert!(!replay.changed);
    assert_eq!(conflict_state.audit.len(), audit_len);
}

fn synthetic_state() -> AppState {
    let process_a = cnj("0000001", "2026", "8", "21", "0001");
    let process_b = cnj("0000002", "2026", "8", "21", "0001");
    let process_c = cnj("0000003", "2026", "8", "21", "0001");
    let mut state = AppState::default();
    state.processes = vec![
        {
            let mut process = Processo {
                id: "proc-1".into(),
                number: process_b.clone(),
                client: "Cliente Teste".into(),
                court: "TJRS".into(),
                responsible_user_ids: vec![owner().user_id.clone()],
                scope: Some("office".into()),
                ..Processo::default()
            };
            process.extra.insert(
                "lastMovement".into(),
                json!("Sentença publicada sinteticamente"),
            );
            process.extra.insert(
                "movements".into(),
                json!([
                    {"id": "mov-1", "description": "Despacho de saneamento sintético", "date": "2026-09-01"},
                    {"id": "mov-2", "description": "Conclusão para sentença", "date": "2026-09-02"}
                ]),
            );
            process.extra.insert(
                "judicialParties".into(),
                json!([
                    {"name": "Cliente Teste", "role": "autor", "lawyers": [{"name": "Advogada Teste", "oabUf": "RS", "oabNumber": "000000"}]}
                ]),
            );
            process.extra.insert(
                "expenses".into(),
                json!([{"id": "exp-1", "description": "Custas processuais raras", "amount": 125, "status": "pendente", "date": "2026-09-01"}]),
            );
            process
        },
        Processo {
            id: "proc-priv".into(),
            number: process_a.clone(),
            client: "Cliente Particular Teste".into(),
            scope: Some("private".into()),
            private_owner_user_id: Some(owner().user_id.clone()),
            owner_user_id: Some(owner().user_id.clone()),
            ..Processo::default()
        },
        Processo {
            id: "proc-secret".into(),
            number: process_c.clone(),
            client: "Cliente Secreto Teste".into(),
            court: "TJSP".into(),
            secrecy: true,
            ..Processo::default()
        },
    ];
    state.contacts = vec![{
        let mut contact = Contato {
            id: "contact-1".into(),
            name: "Cliente Teste".into(),
            email: "teste@example.test".into(),
            phone: "0000-0000".into(),
            contact_type: "cliente".into(),
            related_process_numbers: vec![process_b.clone()],
            ..Contato::default()
        };
        contact.extra.insert("city".into(), json!("Ijuí"));
        contact
            .extra
            .insert("document".into(), json!("000.111.222-33"));
        contact
    }];
    state.intimations = vec![
        {
            let mut publication = Publicacao {
                id: "pub-1".into(),
                title: "Intimação Cliente Teste sobre decisão".into(),
                process: process_b.clone(),
                client: "Cliente Teste".into(),
                text: "Texto sintético sem prazo".into(),
                treatment_status: TreatmentStatus::Untreated,
                unread: true,
                ..Publicacao::default()
            };
            publication.work_notes = vec![json!({
                "id": "note-1",
                "text": "Estratégia interna sintética rara",
                "createdBy": "Advogada Teste"
            })];
            publication
        },
        Publicacao {
            id: "pub-alias".into(),
            external_id: "djen:alias".into(),
            merged_into: Some("pub-1".into()),
            title: "Alias único não indexado".into(),
            treatment_status: TreatmentStatus::Untreated,
            ..Publicacao::default()
        },
        Publicacao {
            id: "pub-secret".into(),
            title: "Intimação Cliente Secreto Teste".into(),
            process: process_c.clone(),
            client: "Cliente Secreto Teste".into(),
            text: "Teor sigiloso Cliente Secreto Teste".into(),
            restricted: true,
            ..Publicacao::default()
        },
        Publicacao {
            id: "pub-priv".into(),
            title: "Publicação Palavra Privada Única".into(),
            scope: Some("private".into()),
            private_owner_user_id: Some(owner().user_id.clone()),
            owner_user_id: Some(owner().user_id.clone()),
            treatment_status: TreatmentStatus::Untreated,
            ..Publicacao::default()
        },
    ];
    state.tasks = vec![
        {
            let mut task = Tarefa {
                id: "task-1".into(),
                title: "Revisar contrato sintético".into(),
                description: "Conferência humana obrigatória".into(),
                process: process_b.clone(),
                status: "triagem".into(),
                priority: "urgentissima".into(),
                active: true,
                ..Tarefa::default()
            };
            task.extra
                .insert("taskDefinition".into(), json!("Revisão sintética"));
            task
        },
        Tarefa {
            id: "task-absorbed".into(),
            title: "Tarefa absorvida estranha".into(),
            active: false,
            ..Tarefa::default()
        },
        Tarefa {
            id: "task-private".into(),
            title: "Tarefa privada única".into(),
            scope: Some("private".into()),
            private_owner_user_id: Some(owner().user_id.clone()),
            owner_user_id: Some(owner().user_id.clone()),
            active: true,
            ..Tarefa::default()
        },
    ];
    state.agenda = vec![Compromisso {
        id: "app-1".into(),
        title: "Pauta sintética de conferência".into(),
        date: "2026-09-08".into(),
        time: Some("14:00".into()),
        process_id: Some("proc-1".into()),
        process: process_b.clone(),
        client: "Cliente Teste".into(),
        ..Compromisso::default()
    }];
    state.documents = vec![json!({
        "id": "doc-1",
        "name": "laudo-sintetico.pdf",
        "originalName": "laudo-sintetico.pdf",
        "ownerType": "process",
        "ownerId": "proc-1",
        "documentType": "Laudo",
        "documentDate": "2026-09-01",
        "metadata": {
            "origin": "Digitalização local",
            "tags": ["perícia rara"],
            "summary": "Resumo documental quartzo",
            "context": "Contexto supervisionado âmbar",
            "entities": [{"type": "organization", "label": "Entidade Jade", "identifier": "ID-JADE"}]
        }
    })];
    state.custom_prompts = vec![json!({
        "id": "prompt-1",
        "title": "Síntese sintética supervisionada",
        "category": "Cível",
        "description": "Modelo sintético",
        "prompt": "Organize o relatório sem inventar fatos."
    })];
    let synthetic_secret_detail =
        format!("apiKey=AIza{}", "SyntheticSecretMustNeverBeIndexed123456");
    state.audit = vec![
        json!({
            "id": "audit-1",
            "at": "2026-09-01T12:00:00.000Z",
            "actor": "Advogada Teste",
            "action": "Documento revisado",
            "detail": "Revisão supervisionada concluída."
        }),
        json!({
            "id": "audit-secret",
            "at": "2026-09-01T12:01:00.000Z",
            "actor": "Sistema",
            "action": "Configuração protegida",
            "detail": synthetic_secret_detail
        }),
    ];
    state.office_expenses = vec![LancamentoFinanceiro {
        id: "fin-1".into(),
        description: "Honorários sintéticos".into(),
        amount: 1000.0,
        status: "pendente".into(),
        process_id: Some("proc-1".into()),
        created_by_user_id: Some(owner().user_id.clone()),
        ..LancamentoFinanceiro::default()
    }];
    state.extra.insert(
        "leads".into(),
        json!([{
            "id": "lead-1",
            "client": "Cliente Teste",
            "serviceType": "Planejamento sintético",
            "status": "novo",
            "process": process_b,
            "notes": "Entrevista sintética inicial"
        }]),
    );
    state
}

#[test]
fn privacidade_particular_visivel_so_ao_dono_e_nao_conta_pendencia() {
    let mut state = synthetic_state();
    state.intimations.push(Publicacao {
        id: "pub-priv-sem-processo".into(),
        title: "Publicação particular avulsa".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(owner().user_id.clone()),
        treatment_status: TreatmentStatus::Untreated,
        ..Publicacao::default()
    });
    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;

    let private_pub = state
        .intimations
        .iter()
        .find(|item| item.id == "pub-priv")
        .expect("privada");
    assert!(is_private_scope(
        private_pub.scope.as_deref(),
        private_pub.private_owner_user_id.as_deref(),
        private_pub.owner_user_id.as_deref()
    ));
    assert!(can_access_publication(
        &owner(),
        private_pub,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_publication(
        &other(),
        private_pub,
        &state.processes,
        &teams,
        now
    ));
    assert!(
        !can_access_publication(&manager(), private_pub, &state.processes, &teams, now),
        "gestor não vê o particular alheio"
    );
    let avulsa = state
        .intimations
        .iter()
        .find(|item| item.id == "pub-priv-sem-processo")
        .expect("avulsa");
    assert!(can_access_publication(
        &owner(),
        avulsa,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_publication(
        &other(),
        avulsa,
        &state.processes,
        &teams,
        now
    ));

    let pending_owner = pending_publications_for(&state, &owner(), &teams, now);
    let pending_other = pending_publications_for(&state, &other(), &teams, now);
    let pending_manager = pending_publications_for(&state, &manager(), &teams, now);
    assert_eq!(
        pending_owner, 3,
        "dono conta as particulares e a pendência de escritório acessível"
    );
    assert_eq!(
        pending_other, 0,
        "particular alheia não vira pendência de outro"
    );
    assert_eq!(
        pending_manager, 2,
        "gestor conta só as pendências de escritório, nunca as particulares"
    );
    let alias = state
        .intimations
        .iter()
        .find(|item| item.id == "pub-alias")
        .expect("alias");
    assert!(!can_access_publication(
        &manager(),
        alias,
        &state.processes,
        &teams,
        now
    ));

    let private_process = state
        .processes
        .iter()
        .find(|p| p.id == "proc-priv")
        .expect("processo privado");
    assert!(can_access_process(&owner(), private_process, &teams, now));
    assert!(!can_access_process(&other(), private_process, &teams, now));
    assert!(!can_access_process(
        &manager(),
        private_process,
        &teams,
        now
    ));

    let private_task = state
        .tasks
        .iter()
        .find(|t| t.id == "task-private")
        .expect("tarefa privada");
    assert!(can_access_task(
        &owner(),
        private_task,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_task(
        &other(),
        private_task,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_task(
        &manager(),
        private_task,
        &state.processes,
        &teams,
        now
    ));

    // Dependente de processo particular alheio fica bloqueado mesmo sem escopo próprio.
    let dependent = Tarefa {
        id: "task-dependente".into(),
        process: private_process.number.clone(),
        ..Tarefa::default()
    };
    assert!(can_access_task(
        &owner(),
        &dependent,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_task(
        &other(),
        &dependent,
        &state.processes,
        &teams,
        now
    ));

    let private_contact = Contato {
        id: "contact-priv".into(),
        name: "Cliente Particular Teste".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(owner().user_id.clone()),
        ..Contato::default()
    };
    assert!(can_access_contact(
        &owner(),
        &private_contact,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_contact(
        &other(),
        &private_contact,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_contact(
        &manager(),
        &private_contact,
        &state.processes,
        &teams,
        now
    ));

    let private_agenda = Compromisso {
        id: "ag-priv".into(),
        title: "Compromisso particular".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(owner().user_id.clone()),
        ..Compromisso::default()
    };
    assert!(can_access_agenda(
        &owner(),
        &private_agenda,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_agenda(
        &other(),
        &private_agenda,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_agenda(
        &manager(),
        &private_agenda,
        &state.processes,
        &teams,
        now
    ));

    let private_calc = CalculoSalvo {
        id: "calc-priv".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(owner().user_id.clone()),
        created_by_user_id: Some(owner().user_id.clone()),
        ..CalculoSalvo::default()
    };
    assert!(can_access_calculation(
        &owner(),
        &private_calc,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_calculation(
        &other(),
        &private_calc,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_calculation(
        &manager(),
        &private_calc,
        &state.processes,
        &teams,
        now
    ));

    let private_finance = LancamentoFinanceiro {
        id: "fin-priv".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(owner().user_id.clone()),
        created_by_user_id: Some(owner().user_id.clone()),
        ..LancamentoFinanceiro::default()
    };
    let owner_finance = UserAccess::with_permissions(
        owner().user_id.clone(),
        owner().username.clone(),
        ["finance.read"],
    );
    assert!(can_access_financial_entry(
        &owner_finance,
        &private_finance,
        &state.processes,
        &teams,
        now
    ));
    assert!(
        !can_access_financial_entry(&owner(), &private_finance, &state.processes, &teams, now),
        "sem finance.read/office.manage o acesso financeiro deve ser negado"
    );
    assert!(!can_access_financial_entry(
        &other(),
        &private_finance,
        &state.processes,
        &teams,
        now
    ));
    assert!(!can_access_financial_entry(
        &manager(),
        &private_finance,
        &state.processes,
        &teams,
        now
    ));

    // Registro suprimido é invisível para todos.
    let mut suppressed = private_process.clone();
    suppressed.capture_suppressed = true;
    assert!(!can_access_process(&owner(), &suppressed, &teams, now));
    assert!(!can_access_process(&manager(), &suppressed, &teams, now));
}

#[test]
fn acl_por_atribuicao_equipe_concessao_e_financeiro() {
    let process = cnj("0000004", "2026", "8", "21", "0001");
    let office = Processo {
        id: "proc-office".into(),
        number: process.clone(),
        responsible_user_ids: vec![owner().user_id.clone()],
        ..Processo::default()
    };
    let teams = vec![TeamRef {
        id: "equipe-1".into(),
        member_ids: vec![other().user_id.clone()],
    }];
    let other_user = other();
    let now = 1_780_000_000_000i64;
    assert!(can_access_process(&owner(), &office, &teams, now));
    assert!(!can_access_process(&other_user, &office, &teams, now));
    assert!(can_access_process(&manager(), &office, &teams, now));

    let mut team_process = office.clone();
    team_process.id = "proc-team".into();
    team_process.responsible_user_ids.clear();
    team_process.assigned_team_ids = vec!["equipe-1".into()];
    assert!(can_access_process(&other_user, &team_process, &teams, now));
    assert!(!can_access_process(&owner(), &team_process, &teams, now));

    let grantee = UserAccess::with_permissions("u-grant", "convidada.teste", Vec::<String>::new());
    let mut granted = office.clone();
    granted.id = "proc-grant".into();
    granted.responsible_user_ids.clear();
    granted.access_grants = vec![AccessGrant {
        user_id: Some("u-grant".into()),
        expires_at: Some("2026-10-01".into()),
        expires_at_ms: None,
        extra: Default::default(),
    }];
    // 2026-10-01 23:59:59 BRT = 2026-10-02T02:59:59Z => 1790910000000 aprox.
    let before_expiry =
        atrium_core::calendar::date_only_end_of_day_brt_ms("2026-10-01").expect("data");
    assert!(can_access_process(
        &grantee,
        &granted,
        &[],
        before_expiry - 1
    ));
    assert!(!can_access_process(
        &grantee,
        &granted,
        &[],
        before_expiry + 1
    ));
    granted.access_grants[0].expires_at = Some("texto-invalido".into());
    assert!(!can_access_process(&grantee, &granted, &[], before_expiry));
    granted.access_grants[0].expires_at = None;
    granted.access_grants[0].expires_at_ms = Some(1000);
    assert!(!can_access_process(&grantee, &granted, &[], 2000));
    assert!(can_access_process(&grantee, &granted, &[], 500));

    // Financeiro segregado: por processo, por autor e escopo privado.
    let mut finance_owner = office.clone();
    finance_owner.id = "proc-fin-owner".into();
    finance_owner.responsible_user_ids = vec![owner().user_id.clone()];
    let entry = LancamentoFinanceiro {
        id: "fin-office".into(),
        description: "Honorários sintéticos".into(),
        amount: 100.0,
        status: "pendente".into(),
        process_id: Some("proc-fin-owner".into()),
        created_by_user_id: Some(other().user_id.clone()),
        ..LancamentoFinanceiro::default()
    };
    let finance_user = UserAccess::with_permissions("u-fin", "financeiro.teste", ["finance.read"]);
    assert!(can_access_financial_entry(
        &finance_user,
        &entry,
        &[finance_owner.clone()],
        &teams,
        now
    ));
    assert!(
        !can_access_financial_entry(&owner(), &entry, &[finance_owner.clone()], &teams, now),
        "acesso ao processo não concede leitura financeira sem finance.read/office.manage"
    );
    assert!(!can_access_financial_entry(
        &other_user,
        &entry,
        &[finance_owner.clone()],
        &teams,
        now
    ));
    let unlinked = LancamentoFinanceiro {
        id: "fin-unlinked".into(),
        description: "Despesa sintética própria".into(),
        created_by_user_id: Some(other().user_id.clone()),
        ..LancamentoFinanceiro::default()
    };
    assert!(
        !can_access_financial_entry(&other_user, &unlinked, &[], &teams, now),
        "sem finance.read/office.manage não acessa despesa mesmo sendo criador"
    );
    assert!(!can_access_financial_entry(
        &owner(),
        &unlinked,
        &[],
        &teams,
        now
    ));
    assert!(atrium_core::roles::UserAccess::with_permissions(
        "u-w",
        "escrita.teste",
        ["finance.write"]
    )
    .has_permission("finance.write"));
}

#[test]
fn segredo_de_justica_mascara_nomes_partes_e_dados_sensiveis() {
    let process = Processo {
        id: "proc-seg".into(),
        number: cnj("0000005", "2026", "8", "21", "0001"),
        client: "Cliente Teste".into(),
        court: "TJRS".into(),
        status: "ativo".into(),
        secrecy: true,
        extra: [
            (
                "judicialParties".to_string(),
                json!([{
                    "name": "Parte Secreta Teste",
                    "role": "autor",
                    "document": "000.111.222-33",
                    "lawyers": [{"name": "Advogada Teste", "oabUf": "RS", "oabNumber": "000000"}]
                }]),
            ),
            ("observacao".to_string(), json!("dado sensível sintético")),
        ]
        .into_iter()
        .collect(),
        ..Processo::default()
    };
    assert!(process_is_secret(&process));
    let masked = mask_process_secret(&process).expect("mascarar");
    assert_eq!(masked.client, SEGREDO_PLACEHOLDER);
    assert_eq!(
        masked.number, process.number,
        "número do processo permanece"
    );
    assert_eq!(masked.court, "TJRS");
    assert_eq!(process.client, "Cliente Teste", "original não é alterado");
    let parties = masked.extra["judicialParties"].as_array().expect("partes");
    assert_eq!(parties[0]["name"], json!(SEGREDO_PLACEHOLDER));
    assert_eq!(parties[0]["role"], json!("autor"));
    assert_eq!(parties[0]["document"], json!(SEGREDO_PLACEHOLDER));

    let mut publication = Publicacao {
        id: "pub-seg".into(),
        title: "Intimação Cliente Teste".into(),
        text: "Teor com nome Cliente Teste.".into(),
        description: "Descrição com nome".into(),
        process: process.number.clone(),
        client: "Cliente Teste".into(),
        event: "Decisão".into(),
        published_at: "2026-09-10".into(),
        restricted: true,
        treatment_status: TreatmentStatus::InReview,
        ..Publicacao::default()
    };
    publication.extra.insert(
        "domicilioMeta".into(),
        json!({"segredoJustica": true, "nivelSigilo": 2}),
    );
    publication.treatment_note = Some("Nota sensível com nome Cliente Teste".into());
    assert!(publication_is_secret(&publication));
    assert!(extra_is_secret(&publication.extra));
    let masked_pub = mask_publication_secret(&publication).expect("mascarar publicação");
    assert_eq!(masked_pub.title, SEGREDO_PLACEHOLDER);
    assert_eq!(masked_pub.text, SEGREDO_PLACEHOLDER);
    assert_eq!(masked_pub.client, SEGREDO_PLACEHOLDER);
    assert_eq!(masked_pub.process, process.number);
    assert_eq!(masked_pub.event, "Decisão");
    assert_eq!(masked_pub.published_at, "2026-09-10");
    assert_eq!(masked_pub.treatment_status, TreatmentStatus::InReview);
    assert_eq!(
        masked_pub.treatment_note.as_deref(),
        Some(SEGREDO_PLACEHOLDER),
        "nota de tratamento é mascarada em segredo de justiça"
    );
    assert_eq!(publication.title, "Intimação Cliente Teste");

    let masked_json = mask_secret_value(&json!({
        "process": "0000005-00.2026.8.21.0001",
        "client": "Cliente Teste",
        "nested": {"email": "teste@example.test", "ok": true}
    }));
    assert_eq!(masked_json["client"], json!(SEGREDO_PLACEHOLDER));
    assert_eq!(masked_json["process"], json!("0000005-00.2026.8.21.0001"));
    assert_eq!(masked_json["nested"]["email"], json!(SEGREDO_PLACEHOLDER));
    assert_eq!(masked_json["nested"]["ok"], json!(true));
}

#[test]
fn busca_full_text_respeita_permissoes_escopo_e_ranking() {
    let state = synthetic_state();
    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;
    let owner_user = owner();
    let other_user = other();
    let manager_user = manager();
    let auditor_user = auditor();
    let owner_opts = options_for(&owner_user, &teams, now);
    let other_opts = options_for(&other_user, &teams, now);
    let manager_opts = options_for(&manager_user, &teams, now);
    let auditor_opts = options_for(&auditor_user, &teams, now);

    let results = search_state(&state, "cliente teste", &owner_opts);
    assert!(results
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Contact));
    assert!(results
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Process));
    assert!(results
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Publication));

    // Acentos/caixa e diversos tipos.
    assert!(search_state(&state, "SINTESE", &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Prompt));
    assert!(
        search_state(&state, "síntese sintética supervisionada", &owner_opts)
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Prompt)
    );
    let cnj_digits: String = state.processes[0]
        .number
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    assert!(search_state(&state, &cnj_digits, &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Process));
    assert!(search_state(&state, "teste@example.test", &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Contact));
    assert!(
        search_state(&state, "estrategia interna sintetica rara", &owner_opts)
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Note)
    );
    assert!(search_state(&state, "despacho de saneamento", &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Movement));
    assert!(
        !search_state(&state, "custas processuais raras", &owner_opts)
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Financial),
        "sem finance.read/office.manage a busca financeira não deve retornar resultados"
    );
    let finance_owner_user = UserAccess::with_permissions(
        owner().user_id.clone(),
        owner().username.clone(),
        ["finance.read"],
    );
    let finance_owner_opts = SearchOptions {
        user: Some(&finance_owner_user),
        ..owner_opts
    };
    assert!(
        search_state(&state, "custas processuais raras", &finance_owner_opts)
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Financial)
    );
    assert!(search_state(&state, "pauta sintetica", &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Appointment));
    assert!(search_state(&state, "quartzo", &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Document));
    assert!(search_state(&state, "planejamento sintetico", &owner_opts)
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Lead));

    // Escopo privado: dono vê, outro e gestor não veem.
    let private_query = "palavra privada unica";
    let owner_private = search_state(&state, private_query, &owner_opts);
    assert!(owner_private.iter().any(|result| result.id == "pub-priv"));
    assert!(search_state(&state, private_query, &other_opts).is_empty());
    assert!(search_state(&state, private_query, &manager_opts).is_empty());
    assert!(search_state(&state, "tarefa privada unica", &other_opts).is_empty());
    assert!(search_state(&state, "tarefa privada unica", &owner_opts)
        .iter()
        .any(|result| result.id == "task-private"));
    assert!(search_state(&state, "cliente particular teste", &other_opts).is_empty());

    // Filtro de escopo.
    let office_only = SearchOptions {
        scope: SearchScopeFilter::Office,
        ..owner_opts.clone()
    };
    assert!(search_state(&state, private_query, &office_only).is_empty());
    let private_only = SearchOptions {
        scope: SearchScopeFilter::Private,
        ..owner_opts.clone()
    };
    assert!(search_state(&state, private_query, &private_only)
        .iter()
        .any(|result| result.id == "pub-priv"));

    // Filtro de tipo.
    let only_publication = SearchOptions {
        entity_types: Some(&[SearchEntityType::Publication]),
        ..owner_opts.clone()
    };
    let filtered = search_state(&state, "decisao", &only_publication);
    assert!(!filtered.is_empty());
    assert!(filtered
        .iter()
        .all(|result| result.entity_type == SearchEntityType::Publication));

    // Permissão por processo: outro não vê processo/tarefa/documento do escritório.
    assert!(search_state(&state, "revisar contrato sintetico", &other_opts).is_empty());
    assert!(search_state(&state, "laudo sintetico", &other_opts).is_empty());
    assert!(
        search_state(&state, "revisar contrato sintetico", &owner_opts)
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Task)
    );
    assert!(
        search_state(&state, "revisar contrato sintetico", &manager_opts)
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Task)
    );

    // Aliases, tarefas inativas e segredos explícitos não entram.
    assert!(search_state(&state, "alias unico nao indexado", &manager_opts).is_empty());
    assert!(search_state(&state, "absorvida estranha", &manager_opts).is_empty());
    assert!(search_state(&state, "SyntheticSecretMustNeverBeIndexed", &auditor_opts).is_empty());
    assert!(contains_secret_material("token=abcdef"));
    assert!(contains_secret_material("senha: super-secreta"));
    assert!(!contains_secret_material(
        "texto jurídico comum sobre prazos"
    ));

    // Auditoria exige permissão.
    assert!(search_state(&state, "revisao supervisionada concluida", &owner_opts).is_empty());
    let audit_results = search_state(&state, "revisao supervisionada concluida", &auditor_opts);
    assert_eq!(audit_results.len(), 1);
    assert_eq!(audit_results[0].entity_type, SearchEntityType::Audit);
    assert_eq!(audit_results[0].id, "audit-1");

    // Segredo de justiça: nomes/partes mascarados não são encontrados;
    // número do processo continua localizável e o resultado não vaza o nome.
    assert!(search_state(&state, "cliente secreto teste", &manager_opts).is_empty());
    let secret_process_digits: String = state.processes[2]
        .number
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    let secret_results = search_state(&state, &secret_process_digits, &manager_opts);
    assert!(secret_results
        .iter()
        .any(|result| result.entity_type == SearchEntityType::Process));
    let serialized = serde_json::to_string(&secret_results).expect("json");
    assert!(!serialized.contains("Cliente Secreto Teste"));
    assert!(serialized.contains(SEGREDO_PLACEHOLDER) || serialized.contains("Secret"));

    // Determinismo e ranking/limite.
    let first = search_state(&state, "sintetica", &manager_opts);
    let second = search_state(&state, "sintetica", &manager_opts);
    assert_eq!(first, second);
    let scores: Vec<i64> = first.iter().map(|result| result.relevance).collect();
    let mut sorted = scores.clone();
    sorted.sort_by(|a, b| b.cmp(a));
    assert_eq!(scores, sorted, "resultados ordenados por relevância");

    let mut many = AppState::default();
    let process_number = cnj("0000001", "2026", "8", "21", "0001");
    many.processes.push(Processo {
        id: "proc-many".into(),
        number: process_number.clone(),
        responsible_user_ids: vec![owner().user_id.clone()],
        ..Processo::default()
    });
    for index in 0..32 {
        many.tasks.push(Tarefa {
            id: format!("tarefa-{index:02}"),
            title: format!("termo comum {index:02}"),
            process: process_number.clone(),
            status: "triagem".into(),
            active: true,
            ..Tarefa::default()
        });
    }
    let many_opts = SearchOptions {
        user: Some(&owner()),
        teams: &teams,
        now_ms: now,
        ..SearchOptions::default()
    };
    assert_eq!(search_state(&many, "termo comum", &many_opts).len(), 24);
    let limit_100 = SearchOptions {
        limit: Some(100),
        ..many_opts.clone()
    };
    assert_eq!(search_state(&many, "termo comum", &limit_100).len(), 30);
    let limit_zero = SearchOptions {
        limit: Some(0),
        ..many_opts.clone()
    };
    assert_eq!(search_state(&many, "termo comum", &limit_zero).len(), 24);
    let limited = search_state(
        &many,
        "termo comum",
        &SearchOptions {
            limit: Some(3),
            ..many_opts.clone()
        },
    );
    assert_eq!(
        limited.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        vec!["tarefa-00", "tarefa-01", "tarefa-02"]
    );
}

#[test]
fn busca_publicacao_particular_do_dono_e_sem_vazamento_em_mudanca_de_estado() {
    let mut state = synthetic_state();
    state.intimations.push(Publicacao {
        id: "pub-owner".into(),
        title: "Publicação Única do Dono".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(owner().user_id.clone()),
        owner_user_id: Some(owner().user_id.clone()),
        ..Publicacao::default()
    });
    let teams: Vec<TeamRef> = Vec::new();
    let before = serde_json::to_string(&state).expect("snapshot");
    let options = SearchOptions {
        user: Some(&owner()),
        teams: &teams,
        now_ms: 0,
        ..SearchOptions::default()
    };
    assert!(search_state(&state, "unica do dono", &options)
        .iter()
        .any(|result| result.id == "pub-owner"));
    assert_eq!(
        serde_json::to_string(&state).expect("json"),
        before,
        "busca não muta o estado"
    );

    // Confirma que a busca não indexa campos privados para terceiros.
    let other_options = SearchOptions {
        user: Some(&other()),
        teams: &teams,
        now_ms: 0,
        ..SearchOptions::default()
    };
    assert!(search_state(&state, "unica do dono", &other_options).is_empty());

    // Prazo/tratamento/ciência não são inferidos pela busca.
    let publication = state
        .intimations
        .iter()
        .find(|p| p.id == "pub-1")
        .expect("pub");
    assert_eq!(publication.deadline, None);
    assert!(atrium_core::deadline::effective_publication_deadline(
        DeadlineMode::Auto,
        publication,
        None
    )
    .is_none());
}

proptest! {
    #[test]
    fn fusao_deterministica_e_idempotente_com_dados_arbitrarios(
        text_a in "[a-zA-Z0-9 çãéô]{0,80}",
        text_b in "[a-zA-Z0-9 çãéô]{0,80}",
        client_a in "[a-zA-Z0-9 çãéô]{0,40}",
        client_b in "[a-zA-Z0-9 çãéô]{0,40}",
        deadline_a in prop::option::of("[0-9]{4}-[0-9]{2}-[0-9]{2}"),
        deadline_b in prop::option::of("[0-9]{4}-[0-9]{2}-[0-9]{2}"),
    ) {
        let process = cnj("0000007", "2026", "8", "21", "0001");
        let event = "Ato sintético";
        let mut keeper = eproc("p", &process, "2026-09-10", event, &text_a);
        keeper.client = client_a;
        keeper.deadline = deadline_a;
        let mut loser = legacy_eproc("l", &process, "2026-09-10", event, &text_b);
        loser.client = client_b;
        loser.deadline = deadline_b;
        let first = merge_pair(&keeper, &loser, "2026-09-29T12:00:00.000Z").expect("fusão sem conflito");
        let alias = Publicacao {
            merged_into: Some(first.alias.merged_into.clone()),
            merged_at: Some(first.alias.merged_at.clone()),
            merge_reason: Some(first.alias.reason.clone()),
            source_aliases: first.alias.source_aliases.clone(),
            ..loser
        };
        let second = merge_pair(&first.merged, &alias, "2026-09-29T12:00:00.000Z").expect("segunda fusão");
        prop_assert_eq!(&second.merged, &first.merged);
        prop_assert_eq!(compute_identity(&first.merged).strong, compute_identity(&keeper).strong);
    }
}

#[test]
fn busca_nao_vaza_metadados_de_documento_e_extras_de_registro_secreto() {
    let process_number = cnj("0000006", "2026", "8", "21", "0001");
    let mut state = AppState::default();
    let mut secret_process = Processo {
        id: "proc-doc-secret".into(),
        number: process_number.clone(),
        client: "Cliente Secreto Documento Teste".into(),
        court: "TJRS".into(),
        secrecy: true,
        ..Processo::default()
    };
    secret_process
        .extra
        .insert("lastMovement".into(), json!("MovimentoSecretoUnicoTeste"));
    secret_process
        .extra
        .insert("subject".into(), json!("AssuntoSecretoUnicoTeste"));
    secret_process.extra.insert(
        "movements".into(),
        json!([{
            "id": "mv-secret",
            "description": "DescricaoMovimentoSecretaTeste",
            "detail": "DetalheMovimentoSecretoTeste",
            "complement": "ComplementoMovimentoSecretoTeste",
            "date": "2026-09-01"
        }]),
    );
    state.processes.push(secret_process);
    state.documents.push(json!({
        "id": "doc-secret",
        "name": "laudo-secreto-unico.pdf",
        "originalName": "laudo-secreto-unico.pdf",
        "secrecy": true,
        "ownerType": "process",
        "ownerId": "proc-doc-secret",
        "documentType": "TipoDocumentoSecretoUnicoTeste",
        "documentDate": "2026-09-01",
        "sourceDocumentId": "OrigemDocumentoSecretaTeste",
        "metadata": {
            "origin": "OrigemSecretaUnicaTeste",
            "tags": ["TagSecretaUnicaTeste"],
            "summary": "ResumoSecretoUnicoTeste",
            "context": "ContextoSecretoUnicoTeste",
            "entities": [{
                "type": "organization",
                "label": "ParteSecretaUnicaTeste",
                "identifier": "DocumentoSecretoUnicoTeste"
            }]
        }
    }));
    let mut secret_publication = Publicacao {
        id: "pub-secret-note".into(),
        title: "Intimação sigilosa".into(),
        text: "Teor sigiloso".into(),
        restricted: true,
        treatment_note: Some("NotaSecretaTratamentoTeste".into()),
        ..Publicacao::default()
    };
    secret_publication.extra.insert(
        "lastMovement".into(),
        json!("MovimentoPublicacaoSecretoTeste"),
    );

    let masked_doc = mask_secret_value(&state.documents[0]);
    assert_eq!(masked_doc["name"], json!(SEGREDO_PLACEHOLDER));
    assert_eq!(
        masked_doc["metadata"]["summary"],
        json!(SEGREDO_PLACEHOLDER)
    );
    assert_eq!(
        masked_doc["metadata"]["context"],
        json!(SEGREDO_PLACEHOLDER)
    );
    assert_eq!(
        masked_doc["metadata"]["tags"][0],
        json!(SEGREDO_PLACEHOLDER)
    );
    assert_eq!(
        masked_doc["metadata"]["entities"][0]["label"],
        json!(SEGREDO_PLACEHOLDER)
    );
    assert_eq!(
        masked_doc["metadata"]["entities"][0]["identifier"],
        json!(SEGREDO_PLACEHOLDER)
    );
    assert_eq!(masked_doc["metadata"]["origin"], json!(SEGREDO_PLACEHOLDER));
    assert_eq!(
        masked_doc["metadata"]["entities"][0]["type"],
        json!("organization")
    );

    let masked_process = mask_process_secret(&state.processes[0]).expect("mascarar processo");
    assert_eq!(
        masked_process.extra.get("lastMovement"),
        Some(&json!(SEGREDO_PLACEHOLDER))
    );
    assert_eq!(
        masked_process.extra.get("subject"),
        Some(&json!(SEGREDO_PLACEHOLDER))
    );
    let masked_publication =
        mask_publication_secret(&secret_publication).expect("mascarar publicação");
    assert_eq!(
        masked_publication.treatment_note.as_deref(),
        Some(SEGREDO_PLACEHOLDER)
    );
    assert_eq!(
        masked_publication.extra.get("lastMovement"),
        Some(&json!(SEGREDO_PLACEHOLDER))
    );

    let manager_user = manager();
    let teams: Vec<TeamRef> = Vec::new();
    let options = SearchOptions {
        user: Some(&manager_user),
        teams: &teams,
        now_ms: 0,
        ..SearchOptions::default()
    };
    let secret_queries = [
        "ResumoSecretoUnicoTeste",
        "ContextoSecretoUnicoTeste",
        "ParteSecretaUnicaTeste",
        "DocumentoSecretoUnicoTeste",
        "OrigemSecretaUnicaTeste",
        "TagSecretaUnicaTeste",
        "TipoDocumentoSecretoUnicoTeste",
        "OrigemDocumentoSecretaTeste",
        "MovimentoSecretoUnicoTeste",
        "AssuntoSecretoUnicoTeste",
        "DescricaoMovimentoSecretaTeste",
        "DetalheMovimentoSecretoTeste",
        "ComplementoMovimentoSecretoTeste",
        "Cliente Secreto Documento Teste",
    ];
    for query in secret_queries {
        let results = search_state(&state, query, &options);
        assert!(
            results.is_empty(),
            "consulta secreta não pode vazar conteúdo: {query} -> {results:?}"
        );
    }
    let public_results = search_state(&state, &process_number, &options);
    assert!(
        public_results
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Process),
        "número CNJ do processo secreto continua localizável"
    );
    let serialized = serde_json::to_string(&public_results).expect("json");
    for secret in secret_queries {
        assert!(!serialized.contains(secret), "resultado vazou {secret}");
    }
}

#[test]
fn escopo_particular_exclusivo_do_dono_mesmo_contra_criador_e_gestor() {
    let alice = UserAccess::with_permissions("u-alice", "alice.teste", ["finance.read"]);
    let bob = UserAccess::with_permissions(
        "u-bob",
        "bob.teste",
        ["finance.read", "finance.write", "office.manage"],
    );
    let manager_user = manager();
    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;

    let entry = LancamentoFinanceiro {
        id: "fin-owner-alice".into(),
        description: "Honorários sintéticos".into(),
        amount: 100.0,
        status: "pendente".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(alice.user_id.clone()),
        created_by_user_id: Some(bob.user_id.clone()),
        ..LancamentoFinanceiro::default()
    };
    assert!(can_access_financial_entry(&alice, &entry, &[], &teams, now));
    assert!(
        !can_access_financial_entry(&bob, &entry, &[], &teams, now),
        "criador não acessa financeiro particular de outro dono"
    );
    assert!(
        !can_access_financial_entry(&manager_user, &entry, &[], &teams, now),
        "gestor não acessa financeiro particular alheio"
    );
    let entry_owner_alt = LancamentoFinanceiro {
        owner_user_id: Some(alice.user_id.clone()),
        private_owner_user_id: None,
        ..entry.clone()
    };
    assert!(can_access_financial_entry(
        &alice,
        &entry_owner_alt,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_financial_entry(
        &bob,
        &entry_owner_alt,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_financial_entry(
        &manager_user,
        &entry_owner_alt,
        &[],
        &teams,
        now
    ));

    let entry_creator_fallback = LancamentoFinanceiro {
        id: "fin-creator-only".into(),
        scope: Some("private".into()),
        private_owner_user_id: None,
        owner_user_id: None,
        created_by_user_id: Some(bob.user_id.clone()),
        ..entry.clone()
    };
    assert!(
        can_access_financial_entry(&bob, &entry_creator_fallback, &[], &teams, now),
        "createdByUserId é fallback quando não há dono particular declarado"
    );
    assert!(!can_access_financial_entry(
        &alice,
        &entry_creator_fallback,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_financial_entry(
        &manager_user,
        &entry_creator_fallback,
        &[],
        &teams,
        now
    ));

    let calc = CalculoSalvo {
        id: "calc-owner-alice".into(),
        tipo: "civel".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some(alice.user_id.clone()),
        created_by_user_id: Some(bob.user_id.clone()),
        created_by: Some("bob.teste".into()),
        ..CalculoSalvo::default()
    };
    assert!(can_access_calculation(&alice, &calc, &[], &teams, now));
    assert!(
        !can_access_calculation(&bob, &calc, &[], &teams, now),
        "criador não acessa cálculo particular de outro dono"
    );
    assert!(
        !can_access_calculation(&manager_user, &calc, &[], &teams, now),
        "gestor não acessa cálculo particular alheio"
    );
    let calc_owner_alt = CalculoSalvo {
        owner_user_id: Some(alice.user_id.clone()),
        private_owner_user_id: None,
        ..calc.clone()
    };
    assert!(can_access_calculation(
        &alice,
        &calc_owner_alt,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_calculation(
        &bob,
        &calc_owner_alt,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_calculation(
        &manager_user,
        &calc_owner_alt,
        &[],
        &teams,
        now
    ));
    let calc_creator_fallback = CalculoSalvo {
        id: "calc-creator-only".into(),
        scope: Some("private".into()),
        private_owner_user_id: None,
        owner_user_id: None,
        created_by_user_id: Some(bob.user_id.clone()),
        created_by: None,
        ..calc.clone()
    };
    assert!(can_access_calculation(
        &bob,
        &calc_creator_fallback,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_calculation(
        &alice,
        &calc_creator_fallback,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_calculation(
        &manager_user,
        &calc_creator_fallback,
        &[],
        &teams,
        now
    ));
}

#[test]
fn eventos_novos_excluem_segredo_tipado_e_publicacao_restrita() {
    let mut restricted = Publicacao {
        id: "djen:restricted".into(),
        external_id: "djen:restricted".into(),
        restricted: true,
        ..Publicacao::default()
    };
    restricted.extra.insert("secrecy".into(), json!(false));
    let mut secrecy = Publicacao {
        id: "djen:secrecy".into(),
        external_id: "djen:secrecy".into(),
        secrecy: true,
        ..Publicacao::default()
    };
    secrecy.extra.insert("restricted".into(), json!(false));
    let normal = Publicacao {
        id: "djen:normal".into(),
        external_id: "djen:normal".into(),
        ..Publicacao::default()
    };
    let records = vec![restricted, secrecy, normal];
    let selected = select_new_publication_events(&records, &[], &[]);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].id, "djen:normal");

    let mut private = Publicacao {
        id: "djen:private".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-owner".into()),
        ..Publicacao::default()
    };
    private.extra.insert("restricted".into(), json!(false));
    let private_records = [private];
    let selected = select_new_publication_events(&private_records, &[], &[]);
    assert!(selected.is_empty());
}

#[test]
fn busca_cobre_digitos_de_documento_prioridade_e_dono_de_documento() {
    let state = synthetic_state();
    let owner_user = owner();
    let teams: Vec<TeamRef> = Vec::new();
    let options = options_for(&owner_user, &teams, 0);

    let cpf_results = search_state(&state, "00011122233", &options);
    assert!(
        cpf_results
            .iter()
            .any(|result| result.entity_type == SearchEntityType::Contact),
        "CPF/documento sem pontuação deve localizar o contato"
    );
    let priority_results = search_state(&state, "urgentissima", &options);
    assert_eq!(
        priority_results
            .iter()
            .filter(|result| result.entity_type == SearchEntityType::Task)
            .map(|result| result.id.as_str())
            .collect::<Vec<_>>(),
        vec!["task-1"],
        "prioridade tipada da tarefa deve ser indexada"
    );

    let entries = build_search_entries(&state, &options);
    let document_entry = entries
        .iter()
        .find(|entry| entry.entity_type == SearchEntityType::Document)
        .expect("documento indexado");
    let owner_field = document_entry
        .fields
        .iter()
        .find(|field| field.name == "owner")
        .expect("campo owner preenchido fora de segredo");
    assert_eq!(owner_field.value, state.processes[0].number);
    assert!(owner_field.value.trim().len() > 10);
}

#[test]
fn regressao_audit2_b01_nivel_sigilo_raiz_e_cascata_busca_core() {
    let mut extra_num = serde_json::Map::new();
    extra_num.insert("nivelSigilo".into(), json!(2));
    assert!(atrium_core::privacy::extra_is_secret(&extra_num));

    let mut extra_str = serde_json::Map::new();
    extra_str.insert("nivelSigilo".into(), json!(" 3 "));
    assert!(atrium_core::privacy::extra_is_secret(&extra_str));

    for non_secret in [
        json!(0),
        json!("0"),
        json!(-1),
        json!("-2"),
        json!("abc"),
        json!(null),
    ] {
        let mut map = serde_json::Map::new();
        map.insert("nivelSigilo".into(), non_secret);
        assert!(!atrium_core::privacy::extra_is_secret(&map));
    }

    let mut state = AppState::default();
    let proc_number = "5001234-56.2025.8.21.0001".to_string();
    let mut secret_extra = serde_json::Map::new();
    secret_extra.insert("nivelSigilo".into(), json!(1));
    state.processes.push(Processo {
        id: "proc-sigilo-root".into(),
        number: proc_number.clone(),
        client: "ClienteSigiloRaizUnico".into(),
        court: "TJRS".into(),
        extra: secret_extra,
        ..Processo::default()
    });
    state.intimations.push(Publicacao {
        id: "pub-sigilo".into(),
        process_id: Some("proc-sigilo-root".into()),
        process: proc_number.clone(),
        title: "IntimacaoSigilosaCascataUnica".into(),
        client: "PartePubSigilosaUnica".into(),
        text: "TeorPubSigilosaUnica".into(),
        ..Publicacao::default()
    });
    state.tasks.push(Tarefa {
        id: "task-sigilo".into(),
        process_id: Some("proc-sigilo-root".into()),
        process: proc_number.clone(),
        title: "TarefaSigilosaCascataUnica".into(),
        description: "DescTarefaSigilosaUnica".into(),
        client: "ClienteTarefaSigilosaUnica".into(),
        ..Tarefa::default()
    });
    state.agenda.push(Compromisso {
        id: "ag-sigilo".into(),
        process_id: Some("proc-sigilo-root".into()),
        process: proc_number.clone(),
        title: "AudienciaSigilosaCascataUnica".into(),
        client: "ClienteAgendaSigilosaUnica".into(),
        notes: "NotaAgendaSigilosaUnica".into(),
        ..Compromisso::default()
    });
    state.office_expenses.push(LancamentoFinanceiro {
        id: "fin-sigilo".into(),
        process_id: Some("proc-sigilo-root".into()),
        description: "HonorarioSigilosoCascataUnico".into(),
        notes: "NotaFinSigilosaUnica".into(),
        amount: 500.0,
        status: "pendente".into(),
        ..LancamentoFinanceiro::default()
    });
    state.documents.push(json!({
        "id": "doc-sigilo",
        "name": "PeticaoSigilosaCascataUnica.pdf",
        "originalName": "PeticaoSigilosaCascataUnica.pdf",
        "ownerType": "process",
        "ownerId": "proc-sigilo-root",
        "processId": "proc-sigilo-root",
        "process": proc_number,
        "metadata": {
            "summary": "ResumoDocSigilosoUnico"
        }
    }));

    let mgr = manager();
    let teams: Vec<TeamRef> = Vec::new();
    let options = options_for(&mgr, &teams, 1_780_000_000_000);
    let sensitive_tokens = [
        "ClienteSigiloRaizUnico",
        "IntimacaoSigilosaCascataUnica",
        "PartePubSigilosaUnica",
        "TeorPubSigilosaUnica",
        "TarefaSigilosaCascataUnica",
        "DescTarefaSigilosaUnica",
        "AudienciaSigilosaCascataUnica",
        "NotaAgendaSigilosaUnica",
        "HonorarioSigilosoCascataUnico",
        "NotaFinSigilosaUnica",
        "PeticaoSigilosaCascataUnica",
        "ResumoDocSigilosoUnico",
    ];
    for token in sensitive_tokens {
        let hits = search_state(&state, token, &options);
        assert!(
            hits.is_empty(),
            "segredo em cascata não pode vazar na busca: {token} -> {hits:?}"
        );
    }

    let entries = build_search_entries(&state, &options);
    let serialized = serde_json::to_string(&entries).expect("json");
    for token in sensitive_tokens {
        assert!(!serialized.contains(token), "entrada vazou {token}");
    }
    assert!(serialized.contains(atrium_core::privacy::SEGREDO_PLACEHOLDER));
}

#[test]
fn regressao_audit2_b02_cross_workspace_cascata_e_fail_closed_calculo() {
    let mut mgr_ws_a = UserAccess::with_permissions(
        "u-mgr",
        "mgr.a",
        ["office.manage", "processes.read_all", "finance.read"],
    );
    mgr_ws_a.workspace_id = Some("ws-A".into());

    let mut owner_ws_a = UserAccess::with_permissions("u-alice", "alice.a", Vec::<String>::new());
    owner_ws_a.workspace_id = Some("ws-A".into());

    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;

    // 1. Cross-workspace bloqueado mesmo com office.manage/processes.read_all e mesmo em escopo privado.
    let proc_ws_b = Processo {
        id: "proc-ws-b".into(),
        number: "5009999-11.2025.8.21.0001".into(),
        workspace_id: Some("ws-B".into()),
        ..Processo::default()
    };
    assert!(
        !can_access_process(&mgr_ws_a, &proc_ws_b, &teams, now),
        "gestor de ws-A não pode acessar processo de ws-B"
    );

    let private_proc_ws_b = Processo {
        id: "proc-priv-ws-b".into(),
        number: "5009999-22.2025.8.21.0001".into(),
        workspace_id: Some("ws-B".into()),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-alice".into()),
        ..Processo::default()
    };
    assert!(
        !can_access_process(&owner_ws_a, &private_proc_ws_b, &teams, now),
        "colisão de user_id entre workspaces não pode vazar processo privado"
    );

    // 2. Cascata de capture_suppressed e processo privado de terceiro bloqueia mesmo filho privado do próprio usuário.
    let suppressed_proc = Processo {
        id: "proc-sup".into(),
        number: "5009999-33.2025.8.21.0001".into(),
        workspace_id: Some("ws-A".into()),
        capture_suppressed: true,
        ..Processo::default()
    };
    let other_private_proc = Processo {
        id: "proc-other-priv".into(),
        number: "5009999-44.2025.8.21.0001".into(),
        workspace_id: Some("ws-A".into()),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-bob".into()),
        ..Processo::default()
    };
    let procs = vec![suppressed_proc, other_private_proc];

    let priv_pub_on_sup = Publicacao {
        id: "pub-own-sup".into(),
        process_id: Some("proc-sup".into()),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-alice".into()),
        ..Publicacao::default()
    };
    assert!(!can_access_publication(
        &owner_ws_a,
        &priv_pub_on_sup,
        &procs,
        &teams,
        now
    ));

    let priv_task_on_other = Tarefa {
        id: "task-own-other".into(),
        process_id: Some("proc-other-priv".into()),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-alice".into()),
        ..Tarefa::default()
    };
    assert!(!can_access_task(
        &owner_ws_a,
        &priv_task_on_other,
        &procs,
        &teams,
        now
    ));

    let priv_agenda_on_sup = Compromisso {
        id: "ag-own-sup".into(),
        process_id: Some("proc-sup".into()),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-alice".into()),
        ..Compromisso::default()
    };
    assert!(!can_access_agenda(
        &owner_ws_a,
        &priv_agenda_on_sup,
        &procs,
        &teams,
        now
    ));

    let mut calc_extra = serde_json::Map::new();
    calc_extra.insert("processId".into(), json!("proc-other-priv"));
    let priv_calc_on_other = CalculoSalvo {
        id: "calc-own-other".into(),
        scope: Some("private".into()),
        private_owner_user_id: Some("u-alice".into()),
        extra: calc_extra,
        ..CalculoSalvo::default()
    };
    assert!(!can_access_calculation(
        &owner_ws_a,
        &priv_calc_on_other,
        &procs,
        &teams,
        now
    ));

    // 3. Fail-closed em can_access_calculation sem processo, sem permissão ampla e sem criador.
    let orphan_calc = CalculoSalvo {
        id: "calc-orphan".into(),
        ..CalculoSalvo::default()
    };
    assert!(
        !can_access_calculation(&owner_ws_a, &orphan_calc, &[], &teams, now),
        "cálculo órfão sem permissão nem autoria deve falhar fechado"
    );
    assert!(
        can_access_calculation(&mgr_ws_a, &orphan_calc, &[], &teams, now),
        "gestor/finance.read continua acessando cálculo órfão"
    );
}

#[test]
fn regressao_audit2_s04_merge_scoped_terms_limpa_owner_residual_oab() {
    let existing = vec![json!({
        "id": "term-oab-1",
        "name": "Dra. Teste",
        "oabNumber": "12345",
        "oabUf": "RS",
        "scope": "office",
        "privateOwnerUserId": "u-antigo",
        "ownerUserId": "u-antigo",
        "active": true
    })];
    let merged = atrium_core::office_insights::merge_scoped_terms(
        &existing,
        &[json!({
            "id": "term-oab-1",
            "name": "Dra. Teste",
            "oabNumber": "12345",
            "oabUf": "RS",
            "scope": "office",
            "privateOwnerUserId": "u-antigo",
            "ownerUserId": "u-antigo",
            "active": true
        })],
        "office",
        "",
        &[],
    )
    .expect("merge_scoped_terms");
    assert_eq!(merged.len(), 1);
    assert!(merged[0].get("privateOwnerUserId").is_none());
    assert!(merged[0].get("ownerUserId").is_none());
}

#[test]
fn regressao_audit2_r2_b1_search_state_bloqueia_cross_workspace_e_supressao_em_docs_e_leads() {
    let mut state = AppState::default();
    state.processes = vec![
        Processo {
            id: "proc-ws-b".into(),
            number: "5008888-11.2025.8.21.0001".into(),
            workspace_id: Some("ws-B".into()),
            ..Processo::default()
        },
        Processo {
            id: "proc-sup".into(),
            number: "5008888-22.2025.8.21.0001".into(),
            workspace_id: Some("ws-A".into()),
            capture_suppressed: true,
            ..Processo::default()
        },
    ];
    state.contacts = vec![Contato {
        id: "contact-sup".into(),
        name: "Contato Suprimido".into(),
        capture_suppressed: true,
        ..Contato::default()
    }];
    state.documents = vec![
        json!({
            "id": "doc-ws-b-office",
            "name": "DocWsBOfficeUnico.pdf",
            "ownerType": "process",
            "ownerId": "proc-ws-b"
        }),
        json!({
            "id": "doc-ws-b-own",
            "name": "DocWsBOwnPrivUnico.pdf",
            "ownerType": "process",
            "ownerId": "proc-ws-b",
            "scope": "private",
            "privateOwnerUserId": "u-alice"
        }),
        json!({
            "id": "doc-sup-proc-office",
            "name": "DocSupProcOfficeUnico.pdf",
            "processId": "proc-sup"
        }),
        json!({
            "id": "doc-sup-proc-own",
            "name": "DocSupProcOwnPrivUnico.pdf",
            "processId": "proc-sup",
            "scope": "private",
            "privateOwnerUserId": "u-alice"
        }),
        json!({
            "id": "doc-sup-contact-office",
            "name": "DocSupContactOfficeUnico.pdf",
            "ownerType": "contact",
            "ownerId": "contact-sup"
        }),
        json!({
            "id": "doc-sup-contact-own",
            "name": "DocSupContactOwnPrivUnico.pdf",
            "ownerType": "contact",
            "ownerId": "contact-sup",
            "scope": "private",
            "privateOwnerUserId": "u-alice"
        }),
    ];
    state.extra.insert(
        "leads".into(),
        json!([
            {
                "id": "lead-ws-b-office",
                "processId": "proc-ws-b",
                "client": "LeadWsBOfficeUnico"
            },
            {
                "id": "lead-ws-b-own",
                "processId": "proc-ws-b",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "client": "LeadWsBOwnPrivUnico"
            },
            {
                "id": "lead-sup-proc-office",
                "processId": "proc-sup",
                "client": "LeadSupProcOfficeUnico"
            },
            {
                "id": "lead-sup-proc-own",
                "processId": "proc-sup",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "client": "LeadSupProcOwnPrivUnico"
            },
            {
                "id": "lead-sup-contact-office",
                "contactId": "contact-sup",
                "client": "LeadSupContactOfficeUnico"
            },
            {
                "id": "lead-sup-contact-own",
                "contactId": "contact-sup",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "client": "LeadSupContactOwnPrivUnico"
            }
        ]),
    );

    let mut mgr_ws_a = UserAccess::with_permissions(
        "u-mgr",
        "mgr.a",
        [
            "office.manage",
            "documents.read_all",
            "clients.read_all",
            "crm.read_all",
        ],
    );
    mgr_ws_a.workspace_id = Some("ws-A".into());

    let mut owner_ws_a = UserAccess::with_permissions("u-alice", "alice.a", Vec::<String>::new());
    owner_ws_a.workspace_id = Some("ws-A".into());

    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;
    let tokens = [
        "DocWsBOfficeUnico",
        "DocWsBOwnPrivUnico",
        "DocSupProcOfficeUnico",
        "DocSupProcOwnPrivUnico",
        "DocSupContactOfficeUnico",
        "DocSupContactOwnPrivUnico",
        "LeadWsBOfficeUnico",
        "LeadWsBOwnPrivUnico",
        "LeadSupProcOfficeUnico",
        "LeadSupProcOwnPrivUnico",
        "LeadSupContactOfficeUnico",
        "LeadSupContactOwnPrivUnico",
    ];

    for user in [&mgr_ws_a, &owner_ws_a] {
        let options = options_for(user, &teams, now);
        for token in tokens {
            let hits = search_state(&state, token, &options);
            assert!(
                hits.is_empty(),
                "search_state vazou '{token}' para {}: {hits:?}",
                user.user_id
            );
        }
    }
}

#[test]
fn regressao_audit2_r2_b3_lead_vinculado_a_processo_sigiloso_mascara_busca() {
    let cnj_sigilo = "5007777-44.2025.8.21.0001";
    let mut proc_secret = Processo {
        id: "proc-lead-sigilo".into(),
        number: cnj_sigilo.into(),
        client: "ClienteProcLeadSigiloUnico".into(),
        court: "TJRS".into(),
        ..Processo::default()
    };
    proc_secret.extra.insert("nivelSigilo".into(), json!(2));

    let mut state = AppState::default();
    state.processes = vec![proc_secret];
    state.extra.insert(
        "leads".into(),
        json!([{
            "id": "lead-sigilo-1",
            "processId": "proc-lead-sigilo",
            "process": cnj_sigilo,
            "client": "InteressadoLeadSigiloUnico",
            "responsible": "ResponsavelLeadSigiloUnico",
            "serviceType": "previdenciario",
            "status": "triagem",
            "notes": "RelatoLeadSigiloUnico"
        }]),
    );

    let mgr = manager();
    let teams: Vec<TeamRef> = Vec::new();
    let options = options_for(&mgr, &teams, 1_780_000_000_000);

    for token in [
        "InteressadoLeadSigiloUnico",
        "ResponsavelLeadSigiloUnico",
        "RelatoLeadSigiloUnico",
    ] {
        let hits = search_state(&state, token, &options);
        assert!(
            hits.is_empty(),
            "lead vinculado a processo sigiloso não pode vazar '{token}': {hits:?}"
        );
    }

    let entries = build_search_entries(&state, &options);
    let lead_entry = entries
        .iter()
        .find(|entry| entry.entity_type == SearchEntityType::Lead && entry.id == "lead-sigilo-1")
        .expect("lead entry presente");
    let serialized = serde_json::to_string(lead_entry).expect("json");
    assert!(!serialized.contains("InteressadoLeadSigiloUnico"));
    assert!(!serialized.contains("ResponsavelLeadSigiloUnico"));
    assert!(!serialized.contains("RelatoLeadSigiloUnico"));
    assert!(serialized.contains(atrium_core::privacy::SEGREDO_PLACEHOLDER));
}
