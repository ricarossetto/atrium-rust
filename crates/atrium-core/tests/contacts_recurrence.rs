#![allow(clippy::field_reassign_with_default)]
//! Testes de vínculo conservador de contatos e recorrência de compromissos.
//! Fixtures sintéticas.

use atrium_core::contacts::{
    apply_contact_auto_links, document_digits, is_client_role, is_generic_client_name,
    normalize_contact_name, plan_contact_auto_links, ContactLinkKind,
};
use atrium_core::entities::{Contato, Processo, Publicacao};
use atrium_core::recurrence::{
    add_months, apply_recurrence_edit, describe_recurrence, expand_occurrences,
    is_series_exception, is_series_master, materialize_collection, materialize_series,
    normalize_recurrence, occurrence_id, parse_occurrence_id, RecurrenceEditRequest,
    RECURRENCE_MAX_OCCURRENCES,
};
use atrium_core::state::AppState;
use serde_json::json;

fn contact(id: &str, name: &str, document: &str, role: &str) -> Contato {
    let mut value = Contato {
        id: id.into(),
        name: name.into(),
        contact_type: role.into(),
        ..Contato::default()
    };
    value.extra.insert("document".into(), json!(document));
    value
}

fn process(id: &str, client: &str, document: &str) -> Processo {
    let mut value = Processo {
        id: id.into(),
        number: format!("00000{id}-00.2026.8.21.0001"),
        client: client.into(),
        ..Processo::default()
    };
    if !document.is_empty() {
        value.extra.insert("clientDocument".into(), json!(document));
    }
    value
}

fn publication(id: &str, external_id: &str, client: &str, document: &str) -> Publicacao {
    let mut value = Publicacao {
        id: id.into(),
        external_id: external_id.into(),
        title: "Publicação sintética".into(),
        client: client.into(),
        ..Publicacao::default()
    };
    if !document.is_empty() {
        value.extra.insert("clientDocument".into(), json!(document));
    }
    value
}

#[test]
fn identidade_e_papeis_de_contato() {
    assert_eq!(
        normalize_contact_name("  JOSÉ   da Silva "),
        "jose da silva"
    );
    assert_eq!(document_digits("000.111.222-33"), "00011122233");
    assert!(is_generic_client_name("SIGILO"));
    assert!(is_generic_client_name("Não informado"));
    assert!(is_generic_client_name("Cliente"));
    assert!(is_generic_client_name("Parte desconhecida"));
    assert!(!is_generic_client_name("Cliente Teste"));
    assert!(!is_client_role("adverso"));
    assert!(!is_client_role("parte contrária"));
    assert!(is_client_role("cliente"));
    assert!(is_client_role(""));
}

#[test]
fn plano_de_vinculo_conservador() {
    let contacts = vec![contact(
        "contact-1",
        "Cliente Teste",
        "000.111.222-33",
        "cliente",
    )];
    let plan = plan_contact_auto_links(
        &contacts,
        &[process("proc-doc", "Outro Nome", "00011122233")],
        &[],
    );
    assert_eq!(plan.links.len(), 1);
    assert_eq!(plan.links[0].matched_by, "documento");
    assert_eq!(plan.links[0].contact_id, "contact-1");
    assert_eq!(plan.ambiguous.len(), 0);

    let plan = plan_contact_auto_links(
        &contacts,
        &[process("proc-1", "CLIENTE TESTE", "")],
        &[publication("pub-1", "manual:1", "Cliente Teste", "")],
    );
    assert_eq!(plan.links.len(), 2);
    assert!(plan.links.iter().all(|link| link.matched_by == "nome"));
    assert_eq!(plan.links[0].kind, ContactLinkKind::Process);
    assert_eq!(plan.links[1].kind, ContactLinkKind::Intimation);

    let homonyms = vec![
        contact("c1", "Cliente Teste", "", "cliente"),
        contact("c2", "CLIENTE TESTE", "", "cliente"),
    ];
    let plan = plan_contact_auto_links(&homonyms, &[process("proc-1", "Cliente Teste", "")], &[]);
    assert!(plan.links.is_empty(), "homônimos nunca vinculam sozinhos");
    assert_eq!(plan.ambiguous.len(), 1);
    assert_eq!(plan.ambiguous[0].matched_by, "nome");

    let duplicated_doc = vec![
        contact("c1", "Cliente Teste", "00011122233", "cliente"),
        contact("c2", "Outro Nome", "000.111.222-33", "cliente"),
    ];
    let plan = plan_contact_auto_links(
        &duplicated_doc,
        &[process("proc-1", "Terceiro", "00011122233")],
        &[],
    );
    assert!(plan.links.is_empty());
    assert_eq!(plan.ambiguous[0].matched_by, "documento");

    let generic = vec![contact("c1", "SIGILO", "", "cliente")];
    let plan = plan_contact_auto_links(&generic, &[process("proc-1", "SIGILO", "")], &[]);
    assert!(plan.links.is_empty());
    assert_eq!(plan.skipped[0].reason, "cliente-generico");

    let adverse = vec![contact("adv-1", "Empresa Adversa", "", "adverso")];
    let plan = plan_contact_auto_links(&adverse, &[process("proc-1", "Empresa Adversa", "")], &[]);
    assert!(plan.links.is_empty());
    assert_eq!(plan.skipped[0].reason, "sem-candidato");

    let plan = plan_contact_auto_links(
        &contacts,
        &[
            process("proc-ok", "Cliente Teste", ""),
            process("proc-externo", "Cliente Teste", ""),
            process("proc-sem", "Fulano Desconhecido", ""),
        ],
        &[],
    );
    let _ = plan;
    // Já vinculado e vínculo externo.
    let mut already = process("proc-ok", "Cliente Teste", "");
    already.contact_id = Some("contact-1".into());
    let mut external = process("proc-externo", "Cliente Teste", "");
    external.contact_id = Some("contato-de-outro-workspace".into());
    let plan = plan_contact_auto_links(
        &contacts,
        &[
            already,
            external,
            process("proc-sem", "Fulano Desconhecido", ""),
        ],
        &[],
    );
    assert!(plan.links.is_empty());
    let reasons: Vec<String> = plan
        .skipped
        .iter()
        .map(|entry| format!("{}:{}", entry.id, entry.reason))
        .collect();
    assert!(reasons.contains(&"proc-ok:ja-vinculado".to_string()));
    assert!(reasons.contains(&"proc-externo:vinculo-externo".to_string()));
    assert!(reasons.contains(&"proc-sem:sem-candidato".to_string()));

    // DJEN sem documento não vincula por nome (destinatário não confirmado).
    let djen = publication("djen:1", "djen:1", "Cliente Teste", "");
    let plan = plan_contact_auto_links(&contacts, &[], &[djen]);
    assert!(plan.links.is_empty());
    assert_eq!(plan.skipped[0].reason, "djen-destinatario-nao-confirmado");
}

#[test]
fn aplicacao_do_vinculo_preenche_sem_sobrescrever_e_e_idempotente() {
    let mut state = AppState::default();
    state.contacts = vec![contact(
        "contact-1",
        "Cliente Teste",
        "00011122233",
        "cliente",
    )];
    state.processes = vec![
        process("proc-empty", "", "00011122233"),
        process("proc-same", "Cliente Teste", ""),
        process("proc-other", "Outra Pessoa", "00011122233"),
    ];
    let plan = plan_contact_auto_links(&state.contacts, &state.processes, &[]);
    let outcome = apply_contact_auto_links(
        &mut state,
        &plan,
        "Advogada Teste",
        "2026-09-28T12:00:00.000Z",
        50,
    );
    assert!(outcome.changed);
    assert_eq!(outcome.linked, 2);
    assert_eq!(outcome.audit_entries.len(), 2);
    assert_eq!(state.contacts.len(), 1, "nunca cria contato");
    let filled = state
        .processes
        .iter()
        .find(|item| item.id == "proc-empty")
        .expect("processo");
    assert_eq!(filled.contact_id.as_deref(), Some("contact-1"));
    assert_eq!(filled.client, "Cliente Teste");
    assert_eq!(
        filled.extra["autoLinkedBy"],
        json!("correspondência exata (documento)")
    );
    let diverged = state
        .processes
        .iter()
        .find(|item| item.id == "proc-other")
        .expect("divergente");
    assert_eq!(
        diverged.contact_id, None,
        "cliente divergente nunca é sobrescrito"
    );
    let again_plan = plan_contact_auto_links(&state.contacts, &state.processes, &[]);
    let again = apply_contact_auto_links(
        &mut state,
        &again_plan,
        "Advogada Teste",
        "2026-09-29T12:00:00.000Z",
        50,
    );
    assert!(!again.changed);
    assert_eq!(again.linked, 0);
    assert!(again.audit_entries.is_empty());

    // Registro particular não gera auditoria compartilhada.
    let mut private_state = AppState::default();
    let mut private_process = process("proc-priv", "", "");
    private_process.scope = Some("private".into());
    private_process.private_owner_user_id = Some("u-owner".into());
    private_process.client = "Cliente Teste".into();
    private_state.processes.push(private_process);
    let mut private_contact = contact("contact-priv", "Cliente Teste", "", "cliente");
    private_contact.scope = Some("private".into());
    private_contact.private_owner_user_id = Some("u-owner".into());
    private_state.contacts = vec![private_contact];
    let private_plan =
        plan_contact_auto_links(&private_state.contacts, &private_state.processes, &[]);
    let private_outcome = apply_contact_auto_links(
        &mut private_state,
        &private_plan,
        "Advogada Teste",
        "2026-09-28T12:00:00.000Z",
        50,
    );
    assert_eq!(private_outcome.linked, 1);
    assert!(private_outcome.audit_entries.is_empty());
}

fn series_master() -> serde_json::Value {
    json!({
        "id": "master-1",
        "title": "Compromisso Teste",
        "date": "2026-01-31",
        "time": "14:00",
        "status": "agendado",
        "ownerUserId": "u-owner",
        "recurrence": {
            "rule": {"frequency": "monthly", "interval": 1, "count": 4},
            "seriesId": "master-1",
            "startDate": "2026-01-31"
        }
    })
}

#[test]
fn regra_e_expansao_de_recorrencia() {
    let rule = normalize_recurrence(&json!({
        "frequency": "monthly",
        "interval": 99,
        "count": 999,
        "until": "2026-12-31"
    }))
    .expect("regra válida");
    assert_eq!(rule.interval, 12);
    assert_eq!(rule.count, Some(60));
    assert_eq!(rule.until.as_deref(), Some("2026-12-31"));
    assert!(normalize_recurrence(&json!({"frequency": "hourly"})).is_none());
    assert_eq!(
        normalize_recurrence(&json!({"frequency": "daily", "interval": "2", "count": 0}))
            .expect("regra")
            .count,
        Some(1)
    );
    assert_eq!(
        describe_recurrence(&normalize_recurrence(&json!({"frequency": "daily"})).expect("r")),
        "Repete a cada dia"
    );
    assert_eq!(
        describe_recurrence(
            &normalize_recurrence(
                &json!({"frequency": "weekly", "interval": 2, "until": "2026-10-01"})
            )
            .expect("r")
        ),
        "Repete a cada 2 semanas até 2026-10-01"
    );
    assert_eq!(
        describe_recurrence(
            &normalize_recurrence(&json!({"frequency": "monthly", "count": 1})).expect("r")
        ),
        "Repete a cada mês por 1 ocorrência"
    );

    let monthly = normalize_recurrence(&json!({"frequency": "monthly"})).expect("mensal");
    let dates = expand_occurrences(&monthly, "2026-01-31", None, None, 4);
    assert_eq!(
        dates,
        vec!["2026-01-31", "2026-02-28", "2026-03-31", "2026-04-30"]
    );
    assert_eq!(add_months("2024-01-31", 1).as_deref(), Some("2024-02-29"));
    assert_eq!(add_months("2026-01-31", 2).as_deref(), Some("2026-03-31"));

    let daily =
        normalize_recurrence(&json!({"frequency": "daily", "interval": 2})).expect("diária");
    let dates = expand_occurrences(&daily, "2026-09-01", Some("2026-09-05"), None, 10);
    assert_eq!(
        dates,
        vec![
            "2026-09-05",
            "2026-09-07",
            "2026-09-09",
            "2026-09-11",
            "2026-09-13",
            "2026-09-15",
            "2026-09-17",
            "2026-09-19",
            "2026-09-21",
            "2026-09-23"
        ]
    );
    let capped = expand_occurrences(&daily, "2026-01-01", None, None, 500);
    assert_eq!(capped.len(), RECURRENCE_MAX_OCCURRENCES);

    let id = occurrence_id("master-1", "2026-02-28");
    assert_eq!(id, "master-1::2026-02-28");
    assert_eq!(
        parse_occurrence_id(&id),
        Some(("master-1".to_string(), "2026-02-28".to_string()))
    );
    assert!(parse_occurrence_id("sem-separador").is_none());
    assert!(parse_occurrence_id("master::2026-02-30").is_none());
}

#[test]
fn materializacao_de_serie_e_excecoes_sem_criar_prazo() {
    let master = series_master();
    assert!(is_series_master(&master));
    assert!(!is_series_exception(&master));

    let normal = materialize_series(&master, &[], None, None, 10);
    assert_eq!(normal.len(), 4);
    assert_eq!(normal[0]["id"], json!("master-1::2026-01-31"));
    assert_eq!(normal[1]["id"], json!("master-1::2026-02-28"));
    assert_eq!(normal[1]["date"], json!("2026-02-28"));
    assert_eq!(
        normal[1]["recurrence"]["occurrenceDate"],
        json!("2026-02-28")
    );
    assert_eq!(normal[1]["seriesId"], json!("master-1"));
    assert_eq!(normal[1]["virtual"], json!(true));
    assert!(
        normal[1].get("deadline").is_none(),
        "recorrência não cria prazo"
    );
    assert!(normal[1].get("fatalDeadline").is_none());

    let exception = json!({
        "id": "master-1::2026-02-28",
        "title": "Compromisso alterado",
        "date": "2026-02-28",
        "recurrence": {
            "exceptionOf": "master-1",
            "occurrenceDate": "2026-02-28"
        }
    });
    let tombstone = json!({
        "id": "master-1::2026-03-31",
        "recurrence": {
            "exceptionOf": "master-1",
            "occurrenceDate": "2026-03-31",
            "skipped": true
        }
    });
    assert!(is_series_exception(&exception));
    let materialized = materialize_series(
        &master,
        &[exception.clone(), tombstone.clone()],
        None,
        None,
        10,
    );
    assert_eq!(
        materialized
            .iter()
            .map(|item| item["id"].as_str().unwrap_or(""))
            .collect::<Vec<_>>(),
        vec![
            "master-1::2026-01-31",
            "master-1::2026-02-28",
            "master-1::2026-04-30"
        ]
    );
    assert_eq!(materialized[1]["title"], json!("Compromisso alterado"));
    assert_eq!(materialized[1]["virtual"], json!(false));
    assert_eq!(
        materialized[1]["recurrence"]["exceptionId"],
        json!("master-1::2026-02-28")
    );

    let collection = vec![
        master.clone(),
        exception,
        tombstone,
        json!({"id": "avulso", "title": "Compromisso avulso", "date": "2026-09-01"}),
    ];
    let expanded = materialize_collection(&collection, None, None, 10);
    assert!(!expanded.iter().any(|item| item["id"] == json!("master-1")));
    assert!(!expanded
        .iter()
        .any(|item| item["id"] == json!("master-1::2026-02-28")
            && item
                .get("recurrence")
                .and_then(|r| r.get("exceptionOf"))
                .is_some()));
    assert!(expanded.iter().any(|item| item["id"] == json!("avulso")));
    assert_eq!(
        expanded
            .iter()
            .filter(|item| item["seriesId"] == json!("master-1"))
            .count(),
        3
    );
    assert_eq!(
        materialize_collection(
            &[json!({"id": "x", "title": "Sem recorrência"})],
            None,
            None,
            10
        ),
        vec![json!({"id": "x", "title": "Sem recorrência"})]
    );
}

#[test]
fn edicao_de_serie_por_escopo_e_recusa_sem_mutacao() {
    let items = vec![
        series_master(),
        json!({"id": "avulso", "date": "2026-09-01"}),
    ];

    let single = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-02-28",
            scope: "single",
            patch: &json!({"title": "Só esta ocorrência"}),
            remove: false,
            new_rule: None,
            new_series_id: None,
        },
    );
    assert!(single.ok);
    assert_eq!(single.scope, "single");
    assert!(single.items.iter().any(|item| {
        item["id"] == json!("master-1::2026-02-28")
            && item["recurrence"]["exceptionOf"] == json!("master-1")
            && item["title"] == json!("Só esta ocorrência")
    }));
    assert_eq!(items[0], series_master(), "entrada original não é mutada");

    let removed = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-03-31",
            scope: "single",
            patch: &json!({}),
            remove: true,
            new_rule: None,
            new_series_id: None,
        },
    );
    assert!(removed.ok);
    let tombstone = removed
        .items
        .iter()
        .find(|item| item["id"] == json!("master-1::2026-03-31"))
        .expect("tombstone");
    assert_eq!(tombstone["recurrence"]["skipped"], json!(true));
    let materialized = materialize_series(&series_master(), &removed.items, None, None, 10);
    assert!(!materialized
        .iter()
        .any(|item| item["id"] == json!("master-1::2026-03-31")));

    let following = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-02-28",
            scope: "following",
            patch: &json!({"title": "Nova série"}),
            remove: false,
            new_rule: None,
            new_series_id: Some("series-new"),
        },
    );
    assert!(following.ok);
    assert_eq!(following.new_series_id.as_deref(), Some("series-new"));
    let old_master = following
        .items
        .iter()
        .find(|item| item["id"] == json!("master-1"))
        .expect("mestre antigo");
    assert_eq!(
        old_master["recurrence"]["rule"]["until"],
        json!("2026-02-27")
    );
    let new_master = following
        .items
        .iter()
        .find(|item| item["id"] == json!("series-new"))
        .expect("novo mestre");
    assert_eq!(new_master["recurrence"]["startDate"], json!("2026-02-28"));
    assert_eq!(new_master["title"], json!("Nova série"));

    let before_start = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-01-31",
            scope: "following",
            patch: &json!({}),
            remove: false,
            new_rule: None,
            new_series_id: Some("series-new"),
        },
    );
    assert!(!before_start.ok);
    assert_eq!(before_start.reason, "following-before-start");
    assert_eq!(before_start.items, items);

    let series = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-02-28",
            scope: "series",
            patch: &json!({"title": "Série inteira"}),
            remove: false,
            new_rule: Some(&json!({"frequency": "weekly", "interval": 1})),
            new_series_id: None,
        },
    );
    assert!(series.ok);
    let updated = series
        .items
        .iter()
        .find(|item| item["id"] == json!("master-1"))
        .expect("mestre");
    assert_eq!(updated["title"], json!("Série inteira"));
    assert_eq!(updated["recurrence"]["rule"]["frequency"], json!("weekly"));

    let invalid_scope = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-02-28",
            scope: "invalido",
            patch: &json!({}),
            remove: false,
            new_rule: None,
            new_series_id: None,
        },
    );
    assert!(!invalid_scope.ok);
    assert_eq!(invalid_scope.items, items);
    let missing_master = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "nao-existe",
            occurrence_date: "2026-02-28",
            scope: "series",
            patch: &json!({}),
            remove: false,
            new_rule: None,
            new_series_id: None,
        },
    );
    assert!(!missing_master.ok);
    assert_eq!(missing_master.reason, "invalid-edit");
    let invalid_date = apply_recurrence_edit(
        &items,
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-02-30",
            scope: "series",
            patch: &json!({}),
            remove: false,
            new_rule: None,
            new_series_id: None,
        },
    );
    assert!(!invalid_date.ok);
    assert_eq!(invalid_date.items, items);
}

#[test]
fn following_preserva_patch_de_data_e_prazo_quando_mestre_nao_tem_campos() {
    let master = json!({
        "id": "mestra-sem-data",
        "title": "Compromisso sem data",
        "recurrence": {
            "rule": {"frequency": "weekly", "interval": 1},
            "seriesId": "mestra-sem-data",
            "startDate": "2026-03-03"
        }
    });
    let result = apply_recurrence_edit(
        std::slice::from_ref(&master),
        RecurrenceEditRequest {
            master_id: "mestra-sem-data",
            occurrence_date: "2026-03-10",
            scope: "following",
            patch: &json!({"date": "2026-03-15", "deadline": "2026-03-20"}),
            remove: false,
            new_rule: None,
            new_series_id: Some("series-sem-data"),
        },
    );
    assert!(result.ok);
    let new_master = result
        .items
        .iter()
        .find(|item| item["id"] == json!("series-sem-data"))
        .expect("novo mestre");
    assert_eq!(new_master["date"], json!("2026-03-15"));
    assert_eq!(new_master["deadline"], json!("2026-03-20"));
    assert!(new_master["deadline"].as_str().is_some());

    let dated_master = series_master();
    let dated_result = apply_recurrence_edit(
        &[dated_master],
        RecurrenceEditRequest {
            master_id: "master-1",
            occurrence_date: "2026-02-28",
            scope: "following",
            patch: &json!({"title": "Série dividida"}),
            remove: false,
            new_rule: None,
            new_series_id: Some("series-dated"),
        },
    );
    let dated_new = dated_result
        .items
        .iter()
        .find(|item| item["id"] == json!("series-dated"))
        .expect("novo mestre datado");
    assert_eq!(dated_new["date"], json!("2026-02-28"));
}
