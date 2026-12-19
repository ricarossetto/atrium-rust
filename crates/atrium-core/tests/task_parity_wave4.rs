use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, AccessMode, PrincipalContext,
    PrincipalRole, ProjectionError, WriteMergePolicy,
};
use atrium_core::{
    apply_task_group_consolidation, build_member_index, build_task_context_block,
    build_task_context_lines, complete_publication_text_key, format_date_br,
    item_visible_to_member, item_visible_to_member_values, match_member_by_name, member_id_of,
    member_keys, normalize_member_key, plan_task_auto_absorptions,
    plan_task_duplicate_candidate_pairs, resolve_member_id_list, resolve_task_assignees,
    resolve_task_assignees_for_task, split_member_names, task_autonomy_blocker, task_pair_keeper,
    tasks_share_isolated_scope, undo_task_group_consolidation, validate_state, AppState,
    Publicacao, Tarefa, TaskDuplicateVerdict, ABSORB_REASON_AUTONOMOUS, CURRENT_SCHEMA_VERSION,
    DEFAULT_MEMBER_ID_LIST_CAP, MAX_TASK_FOLLOWERS, SEGREDO_PLACEHOLDER,
    TASK_DUPLICATE_AUTO_ABSORB_CONFIDENCE, TASK_DUPLICATE_AUTO_ABSORB_LIMIT,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const CNJ: &str = "5012345-67.2026.8.21.0001";
const CNJ_B: &str = "5099999-00.2026.8.21.0002";

fn sample_members() -> Vec<Value> {
    vec![
        json!({
            "id": "u-ricardo",
            "username": "ricardo",
            "displayName": "Ricardo Teste",
            "email": "ricardo@example.test",
            "role": "admin",
            "status": "active"
        }),
        json!({
            "id": "u-rogerio",
            "username": "rogerio",
            "displayName": "Rogério Teste",
            "email": "rogerio@example.test",
            "role": "collaborator",
            "status": "active"
        }),
        json!({
            "id": "u-maria",
            "username": "maria",
            "displayName": "Maria Silva",
            "email": "maria@example.test",
            "role": "collaborator",
            "status": "active"
        }),
        json!({
            "id": "u-maria2",
            "username": "maria-costa",
            "displayName": "Maria Silva",
            "email": "maria2@example.test",
            "role": "collaborator",
            "status": "active"
        }),
        json!({
            "id": "u-inativo",
            "username": "inativo",
            "displayName": "Ex Membro",
            "email": "ex@example.test",
            "role": "collaborator",
            "status": "inactive"
        }),
    ]
}

fn source_task(id: &str, title: &str, deadline: &str, changed_at: &str, int_id: &str) -> Tarefa {
    let description = format!("Descrição sintética da tarefa {id}.");
    serde_json::from_value(json!({
        "id": id,
        "title": title,
        "description": description,
        "process": CNJ,
        "source": "eproc",
        "status": "triagem",
        "priority": "normal",
        "deadline": deadline,
        "deadlineSource": "eproc",
        "sourceReportedDeadlineAt": deadline,
        "sourceDeadlineChangedAt": changed_at,
        "sourceIntimationId": int_id,
        "sourceManagedSnapshot": {
            "title": title,
            "description": description,
            "deadline": deadline,
            "status": "triagem"
        },
        "updatedAt": changed_at,
        "createdAt": changed_at,
        "active": true
    }))
    .expect("tarefa sintética válida")
}

fn base_state_with_publications(publications: Option<Value>) -> Value {
    let mut state = json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "dataVersion": CURRENT_SCHEMA_VERSION,
        "appVersion": "3.5.1",
        "terms": [],
        "sources": [],
        "intimations": [],
        "tasks": [],
        "processes": [],
        "agenda": [],
        "contacts": [],
        "documents": [],
        "calculations": [],
        "officeExpenses": [],
        "officeRecurringExpenses": [],
        "officeImportRules": [],
        "audit": [],
        "customPrompts": [],
        "customLinks": [],
        "communications": [],
        "settings": {},
        "configuration": {},
        "migrationHistory": []
    });
    if let Some(pubs) = publications {
        state
            .as_object_mut()
            .expect("objeto estado")
            .insert("publications".into(), pubs);
    }
    state
}

fn principal(id: &str, role: PrincipalRole, perms: &[&str], teams: &[&str]) -> PrincipalContext {
    PrincipalContext::with_permissions(id, id, role, perms.iter().copied())
        .with_teams(teams.iter().copied())
}

// ---------------------------------------------------------------------------
// 1. task_assignees
// ---------------------------------------------------------------------------

#[test]
fn task_assignees_senda_parity_fixtures() {
    let members = sample_members();
    let fixtures: Vec<(Value, Option<&str>, Vec<&str>)> = vec![
        (
            json!({ "responsible": "Rogério Teste" }),
            Some("u-rogerio"),
            vec![],
        ),
        (
            json!({ "responsible": "rogerio", "responsibles": "Ricardo Teste, Maria" }),
            Some("u-rogerio"),
            vec!["u-ricardo", "u-maria"],
        ),
        (json!({ "responsible": "Maria Silva" }), None, vec![]),
        (json!({ "responsible": "Zé Ninguém" }), None, vec![]),
        (json!({ "responsible": "Ex Membro" }), None, vec![]),
        (
            json!({ "responsible": "", "assigneeUserId": "u-ricardo" }),
            Some("u-ricardo"),
            vec![],
        ),
        (
            json!({ "responsible": "", "assigneeUserId": "u-fantasma" }),
            None,
            vec![],
        ),
        (
            json!({
                "responsible": "Ricardo",
                "responsibles": ["u-rogerio", "fantasma", "Ricardo Teste", "Maria Silva", "Rogério Teste"]
            }),
            Some("u-ricardo"),
            vec!["u-rogerio"],
        ),
    ];

    for (input, expected_assignee, expected_followers) in fixtures {
        let resolved = resolve_task_assignees(&input, &members);
        assert_eq!(
            resolved.assignee_user_id.as_deref(),
            expected_assignee,
            "falha em assignee para {input}"
        );
        assert_eq!(
            resolved.follower_user_ids,
            expected_followers
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>(),
            "falha em followers para {input}"
        );
    }

    assert_eq!(
        resolve_member_id_list(
            &json!("Rogério Teste, ricardo, Maria Silva, Zé Ninguém"),
            &members,
            DEFAULT_MEMBER_ID_LIST_CAP
        ),
        vec!["u-rogerio", "u-ricardo"]
    );
    assert_eq!(
        resolve_member_id_list(
            &json!(["maria-costa", "Maria Silva", "Ex Membro"]),
            &members,
            DEFAULT_MEMBER_ID_LIST_CAP
        ),
        vec!["u-maria2"]
    );
    assert!(resolve_member_id_list(&json!("ricardo, rogerio"), &members, 0).is_empty());
    assert_eq!(
        resolve_member_id_list(&json!("ricardo; rogerio"), &members, 1),
        vec!["u-ricardo"]
    );
}

#[test]
fn task_assignees_visibility_utf8_and_caps() {
    let members = sample_members();
    let rogerio = &members[1];

    // Normalização com forma decomposta NFD (U+0301) e caixa alta.
    assert_eq!(
        normalize_member_key("  ROGE\u{0301}RIO TESTE  "),
        "rogerio teste"
    );
    assert_eq!(normalize_member_key("  ÇÃO ÁÉÍÓÚ Ü  "), "cao aeiou u");
    assert_eq!(
        match_member_by_name(&members, "  ROGERIO TESTE ")
            .and_then(member_id_of)
            .as_deref(),
        Some("u-rogerio")
    );
    assert!(match_member_by_name(&members, "Maria Silva").is_none());
    assert!(match_member_by_name(&members, "Ex Membro").is_none());

    let idx = build_member_index(&members);
    assert!(idx.is_ambiguous("Maria Silva"));
    assert!(!idx.is_ambiguous("Rogério Teste"));
    assert_eq!(idx.len(), 4);
    assert!(idx.get_by_id("u-inativo").is_none());

    // Mesmo membro com displayName == username não vira ambíguo.
    let single = vec![json!({
        "id": "u-self",
        "username": "ana",
        "displayName": "Ana",
        "email": "ana@example.test",
        "status": "active"
    })];
    assert!(!build_member_index(&single).is_ambiguous("ana"));
    assert_eq!(
        match_member_by_name(&single, "ANA")
            .and_then(member_id_of)
            .as_deref(),
        Some("u-self")
    );

    // Visibilidade: ids têm precedência absoluta sobre names.
    assert!(item_visible_to_member(
        Some(rogerio),
        &["u-rogerio".into()],
        &["Outro".into()]
    ));
    assert!(!item_visible_to_member(
        Some(rogerio),
        &["u-ricardo".into()],
        &["Rogério Teste".into()]
    ));
    assert!(item_visible_to_member_values(
        Some(rogerio),
        Some(&json!([])),
        Some(&json!("ROGE\u{0301}RIO TESTE, Outro"))
    ));
    assert!(!item_visible_to_member_values(
        Some(rogerio),
        Some(&json!([])),
        Some(&json!("Outro"))
    ));
    assert!(item_visible_to_member_values(
        Some(rogerio),
        Some(&json!([])),
        Some(&json!(""))
    ));
    assert!(item_visible_to_member(None, &["u-ricardo".into()], &[]));
    assert!(item_visible_to_member(
        Some(&Value::Null),
        &["u-ricardo".into()],
        &[]
    ));

    let keys = member_keys(rogerio);
    assert!(keys.contains("u-rogerio"));
    assert!(keys.contains("rogerio teste"));
    assert_eq!(split_member_names("a, b; c").len(), 3);

    // assigneeUserId inativo cai no responsible; whitespace-only id vira None.
    assert_eq!(
        resolve_task_assignees(
            &json!({ "assigneeUserId": "u-inativo", "responsible": "ricardo" }),
            &members
        )
        .assignee_user_id
        .as_deref(),
        Some("u-ricardo")
    );
    assert!(member_id_of(&json!({ "id": "   ", "username": "valido" })).is_none());
    assert_eq!(
        member_id_of(&json!({ "id": "", "username": "valido" })).as_deref(),
        Some("valido")
    );

    // Teto de 20 seguidores.
    let many_members: Vec<Value> = (0..25)
        .map(|i| {
            json!({
                "id": format!("u-{i}"),
                "username": format!("user{i}"),
                "displayName": format!("Membro {i}"),
                "status": "active"
            })
        })
        .collect();
    let many_ids: Vec<String> = (0..25).map(|i| format!("u-{i}")).collect();
    let task: Tarefa = serde_json::from_value(json!({
        "id": "t-many",
        "assigneeUserId": "u-0",
        "followerUserIds": many_ids
    }))
    .expect("tarefa válida");
    let resolved = resolve_task_assignees_for_task(&task, &many_members);
    assert_eq!(resolved.assignee_user_id.as_deref(), Some("u-0"));
    assert_eq!(resolved.follower_user_ids.len(), MAX_TASK_FOLLOWERS);
    assert!(!resolved.follower_user_ids.contains(&"u-0".to_string()));
}

// ---------------------------------------------------------------------------
// 2. task_context_brief
// ---------------------------------------------------------------------------

#[test]
fn task_context_brief_lines_block_dates_and_utf8() {
    assert_eq!(format_date_br("2026-10-15T14:30:00.000Z"), "15/10/2026");
    assert_eq!(format_date_br("2026-10-15"), "15/10/2026");
    assert_eq!(format_date_br("2026-10-15—ação"), "15/10/2026");
    assert_eq!(format_date_br("15/10/2026"), "15/10/2026");
    assert_eq!(format_date_br(""), "");
    assert_eq!(format_date_br("2026-10"), "2026-10");

    assert_eq!(build_task_context_block(None, None, None), "");

    let long_title = format!("{}⚖️", "Intimação ação çãõ ".repeat(12));
    let pub_val = json!({
        "title": long_title,
        "source": "eproc",
        "publishedAt": "2026-10-05T10:00:00Z",
        "sourceReportedDeadlineAt": "2026-10-20"
    });
    let proc_val = json!({
        "number": CNJ,
        "clientName": "Cliente Sintético S/A",
        "courtUnit": "1ª Vara Cível",
        "movements": [{ "text": "Despacho proferido 🚀", "date": "2026-10-06" }]
    });
    let task_val = json!({
        "deadline": "2026-10-25",
        "history": [
            { "action": "Criada", "actor": "Sistema" },
            { "action": format!("Revisão humana {}", "é".repeat(180)), "actor": "Ana Teste" }
        ]
    });

    let lines = build_task_context_lines(Some(&pub_val), Some(&proc_val), Some(&task_val), 0);
    assert_eq!(lines.len(), 5);
    assert!(lines[0].starts_with("Publicação: "));
    assert!(lines[0].contains("· eproc, 05/10/2026"));
    // Título truncado em exatamente 160 caracteres (sem pânico UTF-8).
    let pub_title_part = lines[0]
        .strip_prefix("Publicação: ")
        .and_then(|s| s.split(" · ").next())
        .expect("trecho título");
    assert_eq!(pub_title_part.chars().count(), 160);

    assert_eq!(
        lines[1],
        format!("Processo: {CNJ} · Cliente Sintético S/A · 1ª Vara Cível")
    );
    assert_eq!(
        lines[2],
        "Fonte oficial: declarou 20/10/2026 · a tarefa está com 25/10/2026 (digitação humana preservada)"
    );
    assert_eq!(lines[3], "Andamento: Despacho proferido 🚀 · 06/10/2026");
    assert!(lines[4].starts_with("Histórico: Revisão humana "));
    assert!(lines[4].ends_with(" · Ana Teste"));
    let hist_part = lines[4]
        .strip_prefix("Histórico: ")
        .and_then(|s| s.split(" · ").next())
        .expect("trecho histórico");
    assert_eq!(hist_part.chars().count(), 140);

    let limited = build_task_context_lines(Some(&pub_val), Some(&proc_val), Some(&task_val), 2);
    assert_eq!(limited.len(), 2);

    let block = build_task_context_block(Some(&pub_val), Some(&proc_val), Some(&task_val));
    assert!(block.starts_with("\n\nContexto da conferência:\n- Publicação: "));

    // Sem divergência de prazo e sem cliente -> referência explícita.
    let minimal_lines = build_task_context_lines(
        Some(&json!({ "subject": "Despacho", "sourceReportedDeadlineAt": "2026-10-20" })),
        None,
        Some(&json!({ "process": CNJ, "deadline": "2026-10-20" })),
        5,
    );
    assert_eq!(
        minimal_lines[0],
        "Publicação: Despacho · fonte não informada"
    );
    assert_eq!(
        minimal_lines[1],
        format!("Processo: {CNJ} · cliente não vinculado")
    );
    assert_eq!(
        minimal_lines[2],
        "Fonte oficial: declarou 20/10/2026 (referência, não é prazo)"
    );
}

#[test]
fn task_context_brief_masks_secret_justice_across_all_inputs() {
    let secret_pub = json!({
        "title": "Sentença sigilosa contra Maria Secreta",
        "subject": "Guarda de menor",
        "source": "eproc",
        "publishedAt": "2026-10-10",
        "domicilioMeta": { "nivelSigilo": 2 }
    });
    let proc_plain = json!({
        "number": CNJ,
        "client": "Maria Secreta",
        "courtUnit": "Vara de Família Sigilosa",
        "movements": [{ "text": "Audiência com Maria Secreta", "date": "2026-10-11" }]
    });
    let task_plain = json!({
        "client": "Maria Secreta",
        "sourceReportedDeadlineAt": "2026-10-20",
        "deadline": "2026-10-20",
        "history": [{ "action": "Ligou para Maria Secreta", "actor": "Dr. Confidencial" }]
    });

    // Sigilo apenas na publicação ainda mascara processo e tarefa vinculados.
    let lines_from_pub =
        build_task_context_lines(Some(&secret_pub), Some(&proc_plain), Some(&task_plain), 5);
    let joined_pub = lines_from_pub.join("\n");
    for forbidden in [
        "Maria Secreta",
        "Guarda de menor",
        "Vara de Família Sigilosa",
        "Audiência com",
        "Ligou para",
        "Dr. Confidencial",
    ] {
        assert!(
            !joined_pub.contains(forbidden),
            "dado sigiloso vazou ({forbidden}): {joined_pub}"
        );
    }
    assert!(joined_pub.contains(SEGREDO_PLACEHOLDER));
    assert!(joined_pub.contains(CNJ));
    assert!(joined_pub.contains("20/10/2026"));
    let duplicated = format!("{SEGREDO_PLACEHOLDER} · {SEGREDO_PLACEHOLDER}");
    assert!(
        !joined_pub.contains(&duplicated),
        "placeholder não deve repetir no mesmo trecho: {joined_pub}"
    );

    // Sigilo apenas no processo também mascara publicação e tarefa.
    let pub_plain = json!({ "title": "Intimação João Oculto", "source": "pje" });
    let proc_secret = json!({
        "number": CNJ,
        "client": "João Oculto",
        "secrecy": true,
        "lastMovement": "Detalhe sensível",
        "lastMovementAt": "2026-10-12"
    });
    let block = build_task_context_block(Some(&pub_plain), Some(&proc_secret), Some(&task_plain));
    assert!(!block.contains("João Oculto"));
    assert!(!block.contains("Detalhe sensível"));
    assert!(!block.contains("Maria Secreta"));
    assert!(!block.contains("Dr. Confidencial"));
    assert!(block.contains(SEGREDO_PLACEHOLDER));

    // Sigilo apenas na tarefa (flag restricted) também mascara tudo.
    let task_secret = json!({
        "restricted": true,
        "client": "Parte Restrita",
        "history": [{ "action": "Nota restrita", "actor": "Ator Restrito" }]
    });
    let from_task =
        build_task_context_lines(Some(&pub_plain), Some(&proc_plain), Some(&task_secret), 5)
            .join("\n");
    assert!(!from_task.contains("Parte Restrita"));
    assert!(!from_task.contains("Nota restrita"));
    assert!(!from_task.contains("João Oculto"));
    assert!(!from_task.contains("Maria Secreta"));
}

// ---------------------------------------------------------------------------
// 3. task_duplicate_review
// ---------------------------------------------------------------------------

#[test]
fn task_duplicate_complete_text_key_rules() {
    let valid_text = "Texto sintético completo para conferência de duplicata em processo judicial com acentuação çãõ. ".repeat(2);
    let pub_a: Publicacao = serde_json::from_value(json!({
        "id": "p-a",
        "fullText": valid_text
    }))
    .expect("pub válida");
    let pub_b: Publicacao = serde_json::from_value(json!({
        "id": "p-b",
        "fullText": valid_text.replace(' ', "   ")
    }))
    .expect("pub válida");

    let key_a = complete_publication_text_key(Some(&pub_a));
    let key_b = complete_publication_text_key(Some(&pub_b));
    assert_eq!(key_a.len(), 64);
    assert_eq!(key_a, key_b);

    let short: Publicacao =
        serde_json::from_value(json!({ "id": "s", "fullText": "curto" })).expect("pub");
    let truncated: Publicacao = serde_json::from_value(json!({
        "id": "t",
        "fullText": format!("{}…", "a".repeat(120))
    }))
    .expect("pub");
    let sigiloso: Publicacao = serde_json::from_value(json!({
        "id": "sig",
        "fullText": format!("{} processo sigiloso {}", "x".repeat(60), "y".repeat(60))
    }))
    .expect("pub");
    let indisponivel: Publicacao = serde_json::from_value(json!({
        "id": "ind",
        "fullText": format!("{} conteúdo indisponível {}", "x".repeat(60), "y".repeat(60))
    }))
    .expect("pub");

    assert_eq!(complete_publication_text_key(None), "");
    assert_eq!(complete_publication_text_key(Some(&short)), "");
    assert_eq!(complete_publication_text_key(Some(&truncated)), "");
    assert_eq!(complete_publication_text_key(Some(&sigiloso)), "");
    assert_eq!(complete_publication_text_key(Some(&indisponivel)), "");
}

#[test]
fn task_duplicate_candidate_pairs_priority_utf8_and_privacy_isolation() {
    let older_a = source_task(
        "old-a",
        &format!("Manifestação {}", "é".repeat(150)),
        "2026-11-20",
        "2026-01-01T10:00:00.000Z",
        "pub-a",
    );
    let mut older_b = source_task(
        "old-b",
        &format!("Manifestação {}", "é".repeat(150)),
        "2026-11-20",
        "2026-01-02T10:00:00.000Z",
        "pub-b",
    );
    older_b.description = "ação ".repeat(260);
    older_b.responsible = Some("Nome Não Deve Vazar".into());

    let same_pub = source_task(
        "same-pub",
        "Mesma origem",
        "2026-11-20",
        "2026-01-03T10:00:00.000Z",
        "pub-b",
    );
    let mut done = source_task(
        "done-1",
        "Concluída",
        "2026-11-20",
        "2026-01-04T10:00:00.000Z",
        "pub-d",
    );
    done.status = "concluida".into();
    let mut absorbed_bool = source_task(
        "abs-1",
        "Absorvida bool",
        "2026-11-20",
        "2026-01-05T10:00:00.000Z",
        "pub-e",
    );
    absorbed_bool
        .extra
        .insert("absorbedInto".into(), json!(true));
    let mut no_cnj = source_task(
        "no-cnj",
        "Sem CNJ",
        "2026-11-20",
        "2026-01-06T10:00:00.000Z",
        "pub-f",
    );
    no_cnj.process.clear();

    let source_text = "Texto sintético longo contendo fundamentos da decisão e detalhamento da intimação para manifestação da parte. ".repeat(2);
    let pub_a: Publicacao =
        serde_json::from_value(json!({ "id": "pub-a", "fullText": source_text })).expect("pub-a");
    let pub_b: Publicacao =
        serde_json::from_value(json!({ "id": "pub-b", "fullText": source_text })).expect("pub-b");
    let pub_map: BTreeMap<&str, &Publicacao> =
        BTreeMap::from([("old-a", &pub_a), ("old-b", &pub_b)]);

    let mut tasks = vec![older_a, older_b, same_pub, done, absorbed_bool, no_cnj];
    for i in 0..8 {
        tasks.push(source_task(
            &format!("new-{i}"),
            &format!("Outro ato {i}"),
            &format!("2026-12-0{}", i + 1),
            &format!("2026-10-0{}T10:00:00.000Z", i + 1),
            &format!("pub-new-{i}"),
        ));
    }

    let resolver = |t: &Tarefa| pub_map.get(t.id.as_str()).copied();
    let plan = plan_task_duplicate_candidate_pairs(&tasks, Some(&resolver), None, 12);
    assert!(plan.truncated);
    let top = &plan.pairs[0];
    assert_eq!(top.key, "old-a|old-b");
    assert_eq!(top.priority, 7); // 4 doc + 2 deadline + 1 title
    assert_eq!(top.a_title.chars().count(), 120);
    assert!(top
        .text
        .contains("O texto integral da publicação é idêntico"));
    assert!(!top.text.contains("Texto sintético longo"));
    assert!(!top.text.contains("Nome Não Deve Vazar"));
    assert!(top.text.contains("responsável: definido"));
    assert!(plan.pairs.iter().all(|p| !p.key.contains("done-1")
        && !p.key.contains("abs-1")
        && !p.key.contains("no-cnj")));
    assert!(plan
        .pairs
        .iter()
        .all(|p| p.key != "old-b|same-pub" && p.key != "same-pub|old-b"));

    // Revisado vai para o fim da fila.
    let reviewed = |p: &atrium_core::TaskDuplicateCandidatePair| p.key == "old-a|old-b";
    let plan_rev =
        plan_task_duplicate_candidate_pairs(&tasks, Some(&resolver), Some(&reviewed), 12);
    assert_ne!(plan_rev.pairs[0].key, "old-a|old-b");

    // Isolamento estrito de escopo privado e workspace.
    let mut office = source_task("off-1", "Ato X", "2026-11-20", "2026-09-01T10:00:00Z", "p1");
    office.scope = Some("office".into());
    let mut alice_1 = source_task("ali-1", "Ato X", "2026-11-20", "2026-09-02T10:00:00Z", "p2");
    alice_1.scope = Some("private".into());
    alice_1.private_owner_user_id = Some("alice".into());
    let mut alice_2 = source_task("ali-2", "Ato X", "2026-11-20", "2026-09-03T10:00:00Z", "p3");
    alice_2.scope = Some("private".into());
    alice_2.private_owner_user_id = Some("alice".into());
    let mut bob = source_task("bob-1", "Ato X", "2026-11-20", "2026-09-04T10:00:00Z", "p4");
    bob.scope = Some("private".into());
    bob.private_owner_user_id = Some("bob".into());
    let mut orphan_1 = source_task("orp-1", "Ato X", "2026-11-20", "2026-09-05T10:00:00Z", "p5");
    orphan_1.scope = Some("private".into());
    let mut orphan_2 = source_task("orp-2", "Ato X", "2026-11-20", "2026-09-06T10:00:00Z", "p6");
    orphan_2.scope = Some("private".into());
    let mut ws_b = source_task("wsb-1", "Ato X", "2026-11-20", "2026-09-07T10:00:00Z", "p7");
    ws_b.extra.insert("workspaceId".into(), json!("ws-b"));

    assert!(!tasks_share_isolated_scope(&office, None, &alice_1, None));
    assert!(!tasks_share_isolated_scope(&alice_1, None, &bob, None));
    assert!(!tasks_share_isolated_scope(
        &orphan_1, None, &orphan_2, None
    ));
    assert!(!tasks_share_isolated_scope(&office, None, &ws_b, None));
    assert!(tasks_share_isolated_scope(&alice_1, None, &alice_2, None));

    let isolated = plan_task_duplicate_candidate_pairs(
        &[office, alice_1, alice_2, bob, orphan_1, orphan_2, ws_b],
        None,
        None,
        12,
    );
    assert_eq!(isolated.pairs.len(), 1);
    assert_eq!(isolated.pairs[0].key, "ali-1|ali-2");

    // Tarefa secreta mascara título, descrição e ato no texto comparado.
    let mut sec_a = source_task(
        "sec-a",
        "Contestação Maria Oculta",
        "2026-11-20",
        "2026-09-01T10:00:00Z",
        "sp1",
    );
    sec_a.description = "Segredo da parte Maria Oculta".into();
    sec_a.extra.insert("secrecy".into(), json!(true));
    let mut sec_b = source_task(
        "sec-b",
        "Defesa Maria Oculta",
        "2026-11-20",
        "2026-09-02T10:00:00Z",
        "sp2",
    );
    sec_b.extra.insert("secrecy".into(), json!(true));
    let sec_plan = plan_task_duplicate_candidate_pairs(&[sec_a, sec_b], None, None, 12);
    assert_eq!(sec_plan.pairs.len(), 1);
    assert!(!sec_plan.pairs[0].text.contains("Maria Oculta"));
    assert_eq!(sec_plan.pairs[0].a_title, SEGREDO_PLACEHOLDER);
    assert_eq!(sec_plan.pairs[0].a_act_label, SEGREDO_PLACEHOLDER);
}

#[test]
fn task_duplicate_autonomy_blockers_freshness_isolation_and_undo() {
    let base = source_task(
        "t-base",
        "Conferir prazo informado pelo eproc — contestação",
        "2026-10-08",
        "2026-09-20T10:00:00.000Z",
        "fonte-ib",
    );
    assert_eq!(task_autonomy_blocker(&base, None), "");

    let mut no_source = base.clone();
    no_source.source_reported_deadline_at = None;
    assert_eq!(
        task_autonomy_blocker(&no_source, None),
        "sem-prazo-da-fonte"
    );

    let mut human_deadline = base.clone();
    human_deadline.deadline = Some("2026-10-20".into());
    assert_eq!(task_autonomy_blocker(&human_deadline, None), "prazo-humano");

    let mut fatal = base.clone();
    fatal.fatal_deadline = Some("2026-10-09".into());
    assert_eq!(task_autonomy_blocker(&fatal, None), "prazo-fatal-humano");

    for curated in [
        {
            let mut t = base.clone();
            t.responsible = Some("Advogada".into());
            t
        },
        {
            let mut t = base.clone();
            t.extra.insert("timeSpentMinutes".into(), json!(15));
            t
        },
        {
            let mut t = base.clone();
            t.priority = "urgente".into();
            t
        },
        {
            let mut t = base.clone();
            t.status = "andamento".into();
            t
        },
        {
            let mut t = base.clone();
            t.extra.insert("date".into(), json!("2026-10-01"));
            t
        },
        {
            let mut t = base.clone();
            t.extra.insert("time".into(), json!("14:30"));
            t
        },
        {
            let mut t = base.clone();
            t.extra.insert("resolution".into(), json!("Conferido"));
            t
        },
    ] {
        assert_eq!(task_autonomy_blocker(&curated, None), "curadoria-humana");
    }

    // Achado adversarial: declaração da fonte vence updatedAt mais recente.
    let mut newer_decl = source_task(
        "t-nova",
        "Conferir prazo informado pelo eproc — suspensão",
        "2026-10-15",
        "2026-09-21T10:00:00.000Z",
        "fonte-ia",
    );
    newer_decl
        .extra
        .insert("updatedAt".into(), json!("2026-09-21T10:00:00.000Z"));
    let mut older_decl = source_task(
        "t-velha",
        "Apresentar defesa escrita",
        "2026-10-08",
        "2026-09-20T10:00:00.000Z",
        "fonte-ib",
    );
    older_decl
        .extra
        .insert("updatedAt".into(), json!("2026-09-25T10:00:00.000Z"));
    assert_eq!(
        task_pair_keeper(&newer_decl, &older_decl, None, None).id,
        "t-nova"
    );

    let int_a: Publicacao = serde_json::from_value(json!({
        "id": "fonte-ia",
        "externalId": "fonte-ia",
        "sourceDeadlineChangedAt": "2026-09-25T09:00:00.000Z"
    }))
    .expect("int_a");
    let int_b: Publicacao = serde_json::from_value(json!({
        "id": "fonte-ib",
        "externalId": "fonte-ib",
        "sourceDeadlineChangedAt": "2026-09-28T09:00:00.000Z"
    }))
    .expect("int_b");
    assert_eq!(
        task_pair_keeper(&newer_decl, &older_decl, Some(&int_a), Some(&int_b)).id,
        "t-velha"
    );

    let verdict = |a: &str, b: &str, v: &str, c: f64| TaskDuplicateVerdict {
        key: format!("{a}|{b}"),
        a_id: a.into(),
        b_id: b.into(),
        verdict: v.into(),
        confidence: c,
        reason: "mesmo ato".into(),
    };

    let auto = plan_task_auto_absorptions(
        &[newer_decl.clone(), older_decl.clone()],
        &[verdict("t-nova", "t-velha", "mesma", 0.95)],
        TASK_DUPLICATE_AUTO_ABSORB_CONFIDENCE,
        TASK_DUPLICATE_AUTO_ABSORB_LIMIT,
        None,
    );
    assert_eq!(auto.absorptions.len(), 1);
    assert_eq!(auto.absorptions[0].keeper_id, "t-nova");
    assert_eq!(auto.absorptions[0].absorbed_id, "t-velha");
    assert_eq!(auto.absorptions[0].reason, ABSORB_REASON_AUTONOMOUS);

    // Falha fechada: NaN, reflexivo, abaixo do limiar, teto 0, dono com curadoria, escopo distinto.
    let mut curated_keeper = newer_decl.clone();
    curated_keeper.responsible = Some("Advogada".into());
    assert_eq!(
        plan_task_auto_absorptions(
            &[curated_keeper, older_decl.clone()],
            &[verdict("t-nova", "t-velha", "mesma", 0.95)],
            0.9,
            10,
            None
        )
        .kept[0]
            .motivo,
        "dono-com-curadoria"
    );
    assert_eq!(
        plan_task_auto_absorptions(
            &[newer_decl.clone(), older_decl.clone()],
            &[verdict("t-nova", "t-nova", "mesma", 0.99)],
            0.9,
            10,
            None
        )
        .kept[0]
            .motivo,
        "par-invalido"
    );
    assert_eq!(
        plan_task_auto_absorptions(
            &[newer_decl.clone(), older_decl.clone()],
            &[verdict("t-nova", "t-velha", "mesma", f64::NAN)],
            0.9,
            10,
            None
        )
        .kept[0]
            .motivo,
        "abaixo-do-limiar"
    );
    assert_eq!(
        plan_task_auto_absorptions(
            &[newer_decl.clone(), older_decl.clone()],
            &[verdict("t-nova", "t-velha", "mesma", 0.99)],
            f64::NAN,
            10,
            None
        )
        .kept[0]
            .motivo,
        "abaixo-do-limiar"
    );
    assert_eq!(
        plan_task_auto_absorptions(
            &[newer_decl.clone(), older_decl.clone()],
            &[verdict("t-nova", "t-velha", "mesma", 0.99)],
            0.9,
            0,
            None
        )
        .kept[0]
            .motivo,
        "teto-da-execucao"
    );

    let mut priv_alice = older_decl.clone();
    priv_alice.id = "t-alice".into();
    priv_alice.scope = Some("private".into());
    priv_alice.private_owner_user_id = Some("alice".into());
    assert_eq!(
        plan_task_auto_absorptions(
            &[newer_decl.clone(), priv_alice.clone()],
            &[verdict("t-nova", "t-alice", "mesma", 0.99)],
            0.9,
            10,
            None
        )
        .kept[0]
            .motivo,
        "escopo-incompativel"
    );

    // Consolidação reversível no AppState recusa escopo cruzado e remenda apenas mesmo escopo.
    let mut state: AppState = serde_json::from_value(json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "tasks": [newer_decl, older_decl, priv_alice],
        "intimations": [
            {
                "id": "fonte-ia",
                "externalId": "fonte-ia",
                "linkedTaskIds": ["t-nova", "t-velha"],
                "taskId": "t-velha"
            },
            {
                "id": "int-priv",
                "externalId": "int-priv",
                "scope": "private",
                "privateOwnerUserId": "alice",
                "linkedTaskIds": ["t-velha"],
                "taskId": "t-velha"
            }
        ]
    }))
    .expect("state válido");

    let outcome = apply_task_group_consolidation(
        &mut state,
        "t-nova",
        &["t-velha".into(), "t-alice".into()],
        "Atrium IA",
        "2026-09-30T03:00:00.000Z",
        ABSORB_REASON_AUTONOMOUS,
        "automatica",
    );
    assert!(outcome.changed);
    assert_eq!(outcome.absorbed, vec!["t-velha"]); // t-alice isolada, não absorvida!
    assert_eq!(state.intimations[0].linked_task_ids, vec!["t-nova"]);
    assert_eq!(
        state.intimations[0].extra.get("taskId"),
        Some(&json!("t-nova"))
    );
    // Publicação privada de Alice não foi tocada pela consolidação do escritório.
    assert_eq!(state.intimations[1].linked_task_ids, vec!["t-velha"]);
    assert_eq!(
        outcome.audit_entries[0].get("action"),
        Some(&json!(
            "Tarefas repetidas consolidadas automaticamente pelo Atrium IA"
        ))
    );
    let alice_after = state
        .tasks
        .iter()
        .find(|t| t.id == "t-alice")
        .expect("alice");
    assert!(alice_after.active);
    assert!(alice_after.extra.get("absorbedInto").is_none());

    let undone = undo_task_group_consolidation(
        &mut state,
        "t-velha",
        "Advogada Teste",
        "2026-09-30T04:00:00.000Z",
    );
    assert!(undone.changed);
    assert_eq!(undone.keeper_id.as_deref(), Some("t-nova"));
    let restored = state
        .tasks
        .iter()
        .find(|t| t.id == "t-velha")
        .expect("t-velha");
    assert!(restored.active);
    assert!(restored.extra.get("absorbedInto").is_none());
}

// ---------------------------------------------------------------------------
// 4. Proteção defensiva da chave raiz legada "publications" em projection/
// ---------------------------------------------------------------------------

#[test]
fn projection_never_synthesizes_publications_when_absent() {
    let persisted = base_state_with_publications(None);
    let alice = principal(
        "alice",
        PrincipalRole::Associate,
        &["publications.read_all"],
        &["team-a"],
    );
    let proj = project_state_for_principal(&persisted, &alice).expect("projeção");
    assert!(proj.state.get("publications").is_none());

    let merged = merge_projected_write(
        &persisted,
        &proj.state,
        &alice,
        &WriteMergePolicy::default(),
    )
    .expect("merge");
    assert!(merged.state.get("publications").is_none());
}

#[test]
fn projection_hardens_legacy_publications_read_and_write() {
    let persisted = base_state_with_publications(Some(json!([
        {
            "id": "pub-priv-alice",
            "title": "Publicação particular Alice",
            "scope": "private",
            "privateOwnerUserId": "alice",
            "processId": "proc-priv-alice"
        },
        {
            "id": "pub-team-a",
            "title": "Publicação Equipe A",
            "scope": "office",
            "processId": "proc-team-a",
            "apiKey": "deve-ser-removida"
        },
        {
            "id": "pub-team-b",
            "title": "Publicação Equipe B",
            "scope": "office",
            "processId": "proc-team-b"
        },
        {
            "id": "pub-office-unlinked",
            "title": "Publicação escritório sem processo",
            "scope": "office"
        },
        {
            "id": "pub-suppressed",
            "title": "Publicação suprimida",
            "scope": "office",
            "captureSuppressed": true
        },
        {
            "id": "pub-alias-priv",
            "title": "Alias para particular Alice",
            "scope": "office",
            "mergedInto": "pub-priv-alice"
        }
    ])));
    let mut persisted = persisted;
    persisted["processes"] = json!([
        {
            "id": "proc-priv-alice",
            "number": CNJ,
            "scope": "private",
            "privateOwnerUserId": "alice"
        },
        {
            "id": "proc-team-a",
            "number": CNJ_B,
            "scope": "office",
            "assignedTeamIds": ["team-a"]
        },
        {
            "id": "proc-team-b",
            "number": "5088888-00.2026.8.21.0003",
            "scope": "office",
            "assignedTeamIds": ["team-b"]
        }
    ]);
    persisted["tasks"] = json!([
        {
            "id": "task-ref-priv-pub",
            "title": "Tarefa vinculada a publicação legada privada",
            "scope": "office",
            "publicationId": "pub-priv-alice",
            "assigneeUserId": "bob"
        },
        {
            "id": "task-ref-alias-pub",
            "title": "Tarefa vinculada ao alias de publicação legada privada",
            "scope": "office",
            "publicationId": "pub-alias-priv",
            "assigneeUserId": "bob"
        }
    ]);
    assert!(validate_state(&persisted, Some(CURRENT_SCHEMA_VERSION)).is_ok());

    let secretary = PrincipalContext::from_role("sec", "sec", PrincipalRole::Secretary)
        .with_access_mode(AccessMode::Shadow);
    let alice = principal("alice", PrincipalRole::Associate, &[], &["team-a"]);
    let bob = principal("bob", PrincipalRole::Associate, &[], &["team-a"]);
    let manager = PrincipalContext::from_role("mgr", "mgr", PrincipalRole::OfficeManager);
    let unknown = PrincipalContext::from_role("unk", "unk", PrincipalRole::Unknown);

    let ids = |state: &Value, col: &str| -> Vec<String> {
        state[col]
            .as_array()
            .expect("array")
            .iter()
            .filter_map(|i| i.get("id").and_then(Value::as_str).map(str::to_string))
            .collect()
    };

    // Secretaria (mesmo em Shadow): bloqueio total de leitura e escrita não vazia.
    let sec_proj = project_state_for_principal(&persisted, &secretary).expect("sec");
    assert_eq!(sec_proj.state["publications"], json!([]));
    let mut sec_attack = sec_proj.state.clone();
    sec_attack["publications"] = json!([{ "id": "sec-pub", "title": "Injeção" }]);
    assert!(matches!(
        merge_projected_write(
            &persisted,
            &sec_attack,
            &secretary,
            &WriteMergePolicy::default()
        ),
        Err(ProjectionError::UnauthorizedMutation { .. })
    ));
    let sec_echo = merge_projected_write(
        &persisted,
        &sec_proj.state,
        &secretary,
        &WriteMergePolicy::default(),
    )
    .expect("sec echo");
    assert_eq!(
        sec_echo.state["publications"]
            .as_array()
            .expect("arr")
            .len(),
        6
    );

    // Papel desconhecido: bloqueio total.
    let unk_proj = project_state_for_principal(&persisted, &unknown).expect("unk");
    assert_eq!(unk_proj.state["publications"], json!([]));

    // Alice (team-a, sem publications.read_all): vê própria privada + equipe A (sem apiKey).
    let alice_proj = project_state_for_principal(&persisted, &alice).expect("alice");
    assert_eq!(
        ids(&alice_proj.state, "publications"),
        vec!["pub-priv-alice", "pub-team-a"]
    );
    let alice_team_a = alice_proj.state["publications"]
        .as_array()
        .expect("arr")
        .iter()
        .find(|p| p["id"] == "pub-team-a")
        .expect("team-a");
    assert!(alice_team_a.get("apiKey").is_none());

    // Bob (team-a, enforced): vê apenas team-a; não vê privada de Alice, team-b, sem vínculo,
    // suprimida, alias, nem tarefas em cascata que apontem para pub-priv-alice ou seu alias.
    let bob_proj = project_state_for_principal(&persisted, &bob).expect("bob");
    assert_eq!(ids(&bob_proj.state, "publications"), vec!["pub-team-a"]);
    assert_eq!(ids(&bob_proj.state, "tasks"), Vec::<String>::new());

    // OfficeManager não vê publicação privada de Alice nem suprimida/alias.
    let mgr_proj = project_state_for_principal(&persisted, &manager).expect("mgr");
    assert_eq!(
        ids(&mgr_proj.state, "publications"),
        vec!["pub-team-a", "pub-team-b", "pub-office-unlinked"]
    );

    // Colisão com publicação legada oculta (privada ou outra equipe) -> 409.
    let mut bob_collide = bob_proj.state.clone();
    bob_collide["publications"] = json!([
        { "id": "pub-team-a", "title": "Equipe A", "scope": "office", "processId": "proc-team-a" },
        { "id": "pub-priv-alice", "title": "Tentativa colisão" }
    ]);
    assert!(matches!(
        merge_projected_write(&persisted, &bob_collide, &bob, &WriteMergePolicy::default()),
        Err(ProjectionError::HiddenRecordCollision { ref collection, .. }) if collection == "publications"
    ));

    let mut bob_collide_team = bob_proj.state.clone();
    bob_collide_team["publications"] = json!([
        { "id": "pub-team-b", "title": "Tentativa equipe B" }
    ]);
    assert!(matches!(
        merge_projected_write(&persisted, &bob_collide_team, &bob, &WriteMergePolicy::default()),
        Err(ProjectionError::HiddenRecordCollision { ref collection, .. }) if collection == "publications"
    ));

    // Re-vinculação de publicação visível para processo privado alheio ou outra equipe -> 403.
    let mut bob_relink_priv = bob_proj.state.clone();
    bob_relink_priv["publications"] = json!([
        { "id": "pub-team-a", "title": "Equipe A", "scope": "office", "processId": "proc-priv-alice" }
    ]);
    assert!(matches!(
        merge_projected_write(
            &persisted,
            &bob_relink_priv,
            &bob,
            &WriteMergePolicy::default()
        ),
        Err(ProjectionError::UnauthorizedMutation { .. })
    ));

    let mut bob_relink_team = bob_proj.state.clone();
    bob_relink_team["publications"] = json!([
        { "id": "pub-team-a", "title": "Equipe A", "scope": "office", "processId": "proc-team-b" }
    ]);
    assert!(matches!(
        merge_projected_write(
            &persisted,
            &bob_relink_team,
            &bob,
            &WriteMergePolicy::default()
        ),
        Err(ProjectionError::UnauthorizedMutation { .. })
    ));

    // Tarefa nova tentando vincular a publicação legada privada -> 403.
    let mut bob_task_link = bob_proj.state.clone();
    bob_task_link["tasks"] = json!([
        { "id": "task-new", "title": "Nova", "scope": "office", "publicationId": "pub-priv-alice" }
    ]);
    assert!(matches!(
        merge_projected_write(
            &persisted,
            &bob_task_link,
            &bob,
            &WriteMergePolicy::default()
        ),
        Err(ProjectionError::UnauthorizedMutation { .. })
    ));

    // Modo estrito (server_authoritative_communications) bloqueia mutação em "publications".
    let mut bob_strict_mut = bob_proj.state.clone();
    bob_strict_mut["publications"] = json!([
        { "id": "pub-team-a", "title": "Alterada", "scope": "office", "processId": "proc-team-a" }
    ]);
    assert!(matches!(
        merge_projected_write(&persisted, &bob_strict_mut, &bob, &WriteMergePolicy::strict()),
        Err(ProjectionError::UnauthorizedMutation { ref target, .. }) if target == "publications"
    ));

    // Eco inalterado em modo estrito preserva registros ocultos.
    let bob_strict_echo = merge_projected_write(
        &persisted,
        &bob_proj.state,
        &bob,
        &WriteMergePolicy::strict(),
    )
    .expect("eco estrito");
    assert_eq!(
        bob_strict_echo.state["publications"]
            .as_array()
            .expect("arr")
            .len(),
        6
    );

    // Chave legada "publications" malformada (não array) falha fechado em leitura e escrita.
    let malformed = base_state_with_publications(Some(json!({ "leak": "segredo" })));
    let mal_proj = project_state_for_principal(&malformed, &manager).expect("malformed read");
    assert_eq!(mal_proj.state["publications"], json!([]));
    assert!(mal_proj.stats.hidden_unauthorized >= 1);
    let mut mal_write = mal_proj.state.clone();
    mal_write["publications"] = json!({ "leak": "segredo" });
    assert!(matches!(
        merge_projected_write(
            &malformed,
            &mal_write,
            &manager,
            &WriteMergePolicy::default()
        ),
        Err(ProjectionError::InvalidState(_))
    ));
}

// ---------------------------------------------------------------------------
// 5. Regressões REV-CORE-WAVE4 (B-1, B-2, I-1, I-2, I-3, S-1, S-2, S-3)
// ---------------------------------------------------------------------------

#[test]
fn rev_b1_task_context_brief_masks_event_court_movement_date_root_nivel_sigilo_and_numbers() {
    // Fallback em `event` com `title` vazio/espacos sob `segredoJustica: true`.
    let pub_event = json!({
        "title": "   ",
        "event": "Audiencia Violencia Domestica — Maria Secreta",
        "source": "eproc",
        "publishedAt": "2026-10-10",
        "segredoJustica": true
    });
    let proc_court = json!({
        "number": CNJ,
        "client": "Maria Secreta",
        "court": "2a Vara de Familia e Violencia Domestica",
        "movements": [{
            "text": "Andamento sensível",
            "date": "11/10/2026 — Audiencia Maria Secreta"
        }]
    });
    let task_hist = json!({
        "history": [{ "action": 555666, "actor": 777888 }]
    });
    let lines = build_task_context_lines(Some(&pub_event), Some(&proc_court), Some(&task_hist), 5);
    assert_eq!(
        lines[0],
        format!("Publicação: {SEGREDO_PLACEHOLDER} · eproc, 10/10/2026")
    );
    assert_eq!(lines[1], format!("Processo: {CNJ} · {SEGREDO_PLACEHOLDER}"));
    assert_eq!(lines[2], format!("Andamento: {SEGREDO_PLACEHOLDER}"));
    assert_eq!(lines[3], format!("Histórico: {SEGREDO_PLACEHOLDER}"));
    let joined = lines.join("\n");
    for leaked in [
        "Maria Secreta",
        "Audiencia Violencia Domestica",
        "2a Vara de Familia",
        "11/10/2026",
        "Andamento sensível",
        "555666",
        "777888",
    ] {
        assert!(!joined.contains(leaked), "vazou '{leaked}': {joined}");
    }

    // `nivelSigilo > 0` na raiz dispara mascaramento completo.
    let proc_top_nivel = json!({
        "number": CNJ,
        "client": "Maria Secreta TopNivel",
        "courtUnit": "Vara Sigilosa TopNivel",
        "lastMovement": "Segredo TopNivel",
        "lastMovementAt": "2026-10-12",
        "nivelSigilo": 1
    });
    let lines_nivel = build_task_context_lines(None, Some(&proc_top_nivel), None, 5);
    assert_eq!(
        lines_nivel,
        vec![
            format!("Processo: {CNJ} · {SEGREDO_PLACEHOLDER}"),
            format!("Andamento: {SEGREDO_PLACEHOLDER}"),
        ]
    );

    // Campos sensíveis numéricos (`Value::Number`) sob sigilo não vazam dígitos.
    let pub_num = json!({ "title": 987654321, "source": "eproc", "segredoJustica": true });
    let proc_num = json!({ "number": CNJ, "client": 12345678900i64, "court": "Vara Secreta" });
    let lines_num = build_task_context_lines(Some(&pub_num), Some(&proc_num), None, 5);
    assert_eq!(
        lines_num,
        vec![
            format!("Publicação: {SEGREDO_PLACEHOLDER} · eproc"),
            format!("Processo: {CNJ} · {SEGREDO_PLACEHOLDER}"),
        ]
    );
}

#[test]
fn rev_b2_duplicate_review_strict_scope_process_terms_and_audit_stamp() {
    // (a) Tarefa `office` vinculada a publicação `private` falha fechado no ramo (false, true).
    let mut office_linked = source_task(
        "t-office-linked",
        "Ato X",
        "2026-10-15",
        "2026-09-25T10:00:00Z",
        "pub-priv-alice",
    );
    office_linked.scope = Some("office".into());
    let mut priv_alice = source_task(
        "t-priv-alice",
        "Ato X",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "pub-priv-alice-2",
    );
    priv_alice.scope = Some("private".into());
    priv_alice.private_owner_user_id = Some("alice".into());
    let pub_priv_alice: Publicacao = serde_json::from_value(json!({
        "id": "pub-priv-alice",
        "externalId": "pub-priv-alice",
        "scope": "private",
        "privateOwnerUserId": "alice"
    }))
    .expect("pub priv");
    let map_pub = BTreeMap::from([("t-office-linked", &pub_priv_alice)]);
    let resolver = |t: &Tarefa| map_pub.get(t.id.as_str()).copied();

    assert!(!tasks_share_isolated_scope(
        &office_linked,
        Some(&pub_priv_alice),
        &priv_alice,
        None
    ));
    let conflict_tasks = [office_linked.clone(), priv_alice.clone()];
    let pairs = plan_task_duplicate_candidate_pairs(&conflict_tasks, Some(&resolver), None, 12);
    assert!(pairs.pairs.is_empty());
    let auto = plan_task_auto_absorptions(
        &conflict_tasks,
        &[TaskDuplicateVerdict {
            key: "t-office-linked|t-priv-alice".into(),
            a_id: "t-office-linked".into(),
            b_id: "t-priv-alice".into(),
            verdict: "mesma".into(),
            confidence: 0.99,
            reason: "mesmo ato".into(),
        }],
        0.9,
        10,
        Some(&resolver),
    );
    assert!(auto.absorptions.is_empty());
    assert_eq!(auto.kept[0].motivo, "escopo-incompativel");

    let mut conflict_state: AppState = serde_json::from_value(json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "tasks": [office_linked, priv_alice],
        "intimations": [pub_priv_alice]
    }))
    .expect("state");
    let conflict_out = apply_task_group_consolidation(
        &mut conflict_state,
        "t-office-linked",
        &["t-priv-alice".into()],
        "Atrium IA",
        "2026-09-30T03:00:00Z",
        ABSORB_REASON_AUTONOMOUS,
        "automatica",
    );
    assert!(!conflict_out.changed);
    assert_eq!(conflict_out.reason.as_deref(), Some("keeper-indisponivel"));

    // (b) Processo privado e termo monitorado privado em state.processes/state.terms.
    let mut t_off_proc = source_task(
        "t-off-proc",
        "Ato",
        "2026-10-15",
        "2026-09-25T10:00:00Z",
        "p1",
    );
    t_off_proc.scope = Some("office".into());
    t_off_proc.process_id = Some("proc-office".into());

    let mut t_priv_proc = source_task(
        "t-priv-proc",
        "Ato",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "p2",
    );
    t_priv_proc.scope = Some("office".into());
    t_priv_proc.process_id = Some("proc-priv-alice".into());

    let mut t_priv_term = source_task(
        "t-priv-term",
        "Ato",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "p3",
    );
    t_priv_term.scope = Some("office".into());
    t_priv_term
        .extra
        .insert("monitoredTermIds".into(), json!(["term-priv-alice"]));

    let mut t_supp_term = source_task(
        "t-supp-term",
        "Ato",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "p4",
    );
    t_supp_term.scope = Some("office".into());
    t_supp_term
        .extra
        .insert("monitoredTermIds".into(), json!(["term-supp"]));

    let mut proc_state: AppState = serde_json::from_value(json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "tasks": [t_off_proc, t_priv_proc, t_priv_term, t_supp_term],
        "processes": [
            { "id": "proc-office", "number": CNJ, "scope": "office" },
            { "id": "proc-priv-alice", "number": CNJ_B, "scope": "private", "privateOwnerUserId": "alice" }
        ],
        "terms": [
            { "id": "term-priv-alice", "scope": "private", "privateOwnerUserId": "alice" },
            { "id": "term-supp", "scope": "office", "captureSuppressed": true }
        ]
    }))
    .expect("state proc/terms");
    let blocked_out = apply_task_group_consolidation(
        &mut proc_state,
        "t-off-proc",
        &[
            "t-priv-proc".into(),
            "t-priv-term".into(),
            "t-supp-term".into(),
        ],
        "Atrium IA",
        "2026-09-30T03:00:00Z",
        ABSORB_REASON_AUTONOMOUS,
        "automatica",
    );
    assert!(!blocked_out.changed);
    assert!(blocked_out.absorbed.is_empty());

    // (c) Auditoria de consolidação privada carimba workspaceId/scope/privateOwnerUserId
    //     e não vaza para OfficeManager de outro workspace nem do mesmo workspace.
    let mut a1 = source_task(
        "t-secret-alice-1",
        "Ato",
        "2026-10-15",
        "2026-09-25T10:00:00Z",
        "pa1",
    );
    a1.scope = Some("private".into());
    a1.private_owner_user_id = Some("alice".into());
    a1.extra.insert("workspaceId".into(), json!("ws-alpha"));
    let mut a2 = source_task(
        "t-secret-alice-2",
        "Ato",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "pa2",
    );
    a2.scope = Some("private".into());
    a2.private_owner_user_id = Some("alice".into());
    a2.extra.insert("workspaceId".into(), json!("ws-alpha"));

    let mut priv_state: AppState = serde_json::from_value(json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "tasks": [a1, a2]
    }))
    .expect("priv state");
    let priv_out = apply_task_group_consolidation(
        &mut priv_state,
        "t-secret-alice-1",
        &["t-secret-alice-2".into()],
        "Alice",
        "2026-09-30T03:00:00Z",
        ABSORB_REASON_AUTONOMOUS,
        "humana",
    );
    assert!(priv_out.changed);
    let audit_entry = &priv_out.audit_entries[0];
    assert_eq!(audit_entry["workspaceId"], json!("ws-alpha"));
    assert_eq!(audit_entry["scope"], json!("private"));
    assert_eq!(audit_entry["privateOwnerUserId"], json!("alice"));

    let mut proj_input = base_state_with_publications(None);
    proj_input["audit"] = json!(priv_out.audit_entries);
    let mgr_beta =
        PrincipalContext::from_role("mgr-beta", "mgr-beta", PrincipalRole::OfficeManager)
            .with_workspace("ws-beta");
    let mgr_alpha =
        PrincipalContext::from_role("mgr-alpha", "mgr-alpha", PrincipalRole::OfficeManager)
            .with_workspace("ws-alpha");
    assert_eq!(
        project_state_for_principal(&proj_input, &mgr_beta)
            .expect("proj beta")
            .state["audit"],
        json!([])
    );
    assert_eq!(
        project_state_for_principal(&proj_input, &mgr_alpha)
            .expect("proj alpha")
            .state["audit"],
        json!([])
    );
}

#[test]
fn rev_i1_i2_s1_duplicate_review_absorbed_non_string_cnj_secret_and_edge_cases() {
    // I-1: absorbedInto truthy não-string bloqueia autonomia e absorção.
    let mut abs_bool = source_task("t-abs-b", "Ato", "2026-10-15", "2026-09-25T10:00:00Z", "p1");
    abs_bool.extra.insert("absorbedInto".into(), json!(true));
    assert_eq!(task_autonomy_blocker(&abs_bool, None), "sem-prazo-da-fonte");

    let mut abs_num = source_task("t-abs-n", "Ato", "2026-10-15", "2026-09-20T10:00:00Z", "p2");
    abs_num.extra.insert("absorbedInto".into(), json!(1));
    assert_eq!(task_autonomy_blocker(&abs_num, None), "sem-prazo-da-fonte");

    let plain = source_task("t-plain", "Ato", "2026-10-15", "2026-09-20T10:00:00Z", "p3");
    let abs_plan = plan_task_auto_absorptions(
        &[abs_bool, plain.clone()],
        &[TaskDuplicateVerdict {
            key: "t-abs-b|t-plain".into(),
            a_id: "t-abs-b".into(),
            b_id: "t-plain".into(),
            verdict: "mesma".into(),
            confidence: 0.99,
            reason: "mesmo".into(),
        }],
        0.9,
        10,
        None,
    );
    assert!(abs_plan.absorptions.is_empty());
    assert_eq!(abs_plan.kept[0].motivo, "dono-com-curadoria");

    // I-1: processos com CNJ distinto são recusados em plan_task_auto_absorptions.
    let mut other_cnj = source_task(
        "t-other-cnj",
        "Ato",
        "2026-10-15",
        "2026-09-25T10:00:00Z",
        "p4",
    );
    other_cnj.process = CNJ_B.into();
    let diff_cnj_plan = plan_task_auto_absorptions(
        &[plain.clone(), other_cnj],
        &[TaskDuplicateVerdict {
            key: "t-other-cnj|t-plain".into(),
            a_id: "t-other-cnj".into(),
            b_id: "t-plain".into(),
            verdict: "mesma".into(),
            confidence: 0.99,
            reason: "alucinação".into(),
        }],
        0.9,
        10,
        None,
    );
    assert!(diff_cnj_plan.absorptions.is_empty());
    assert_eq!(diff_cnj_plan.kept[0].motivo, "processo-distinto");

    // I-2: sigilo unilateral propaga para todo o par, oculta event e bloqueia SHA-256.
    let long_secret_text = "Fundamentos reservados da decisão judicial envolvendo menor e guarda compartilhada sigilosa. ".repeat(2);
    let secret_pub: Publicacao = serde_json::from_value(json!({
        "id": "sp1",
        "event": "Guarda de Menor — Maria Secreta",
        "fullText": long_secret_text,
        "segredoJustica": true
    }))
    .expect("secret pub");
    assert_eq!(complete_publication_text_key(Some(&secret_pub)), "");

    let root_nivel_pub: Publicacao = serde_json::from_value(json!({
        "id": "sp2",
        "fullText": long_secret_text,
        "nivelSigilo": 2
    }))
    .expect("root nivel pub");
    assert_eq!(complete_publication_text_key(Some(&root_nivel_pub)), "");

    let side_secret = source_task(
        "sec-1",
        "Contestação Maria Secreta",
        "2026-10-15",
        "2026-09-25T10:00:00Z",
        "sp1",
    );
    let mut side_plain = source_task(
        "sec-2",
        "Defesa Maria Secreta",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "sp-plain",
    );
    side_plain.description = "Detalhe Maria Secreta do outro lado".into();
    let plain_pub: Publicacao = serde_json::from_value(json!({
        "id": "sp-plain",
        "fullText": long_secret_text
    }))
    .expect("plain pub");
    let resolver = |t: &Tarefa| match t.id.as_str() {
        "sec-1" => Some(&secret_pub),
        "sec-2" => Some(&plain_pub),
        _ => None,
    };
    let sec_plan =
        plan_task_duplicate_candidate_pairs(&[side_secret, side_plain], Some(&resolver), None, 12);
    assert_eq!(sec_plan.pairs.len(), 1);
    let pair = &sec_plan.pairs[0];
    assert_eq!(pair.a_title, SEGREDO_PLACEHOLDER);
    assert_eq!(pair.b_title, SEGREDO_PLACEHOLDER);
    assert_eq!(pair.a_act_label, SEGREDO_PLACEHOLDER);
    assert_eq!(pair.b_act_label, SEGREDO_PLACEHOLDER);
    assert_eq!(pair.publication_fingerprint, "|");
    assert!(!pair.text.contains("Maria Secreta"));
    assert!(!pair.text.contains("Guarda de Menor"));
    assert!(!pair.text.contains("Detalhe Maria Secreta"));

    // S-1: IDs duplicados na entrada não emitem par reflexivo; undo recusa absorbed_id vazio.
    let dup_a = source_task(
        "dup-id",
        "Ato A",
        "2026-10-15",
        "2026-09-25T10:00:00Z",
        "da",
    );
    let dup_b = source_task(
        "dup-id",
        "Ato B",
        "2026-10-15",
        "2026-09-20T10:00:00Z",
        "db",
    );
    let dup_plan = plan_task_duplicate_candidate_pairs(&[dup_a, dup_b], None, None, 12);
    assert!(dup_plan.pairs.is_empty());

    let mut empty_id_task: Tarefa = serde_json::from_value(json!({
        "id": "",
        "absorbedInto": "t-keeper",
        "active": false
    }))
    .expect("empty id task");
    empty_id_task.id = String::new();
    let mut empty_state: AppState = serde_json::from_value(json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "tasks": [empty_id_task]
    }))
    .expect("state");
    assert!(
        !undo_task_group_consolidation(&mut empty_state, "", "Ana", "2026-09-30T04:00:00Z").changed
    );
    assert!(
        !undo_task_group_consolidation(&mut empty_state, "   ", "Ana", "2026-09-30T04:00:00Z")
            .changed
    );
}

#[test]
fn rev_i3_task_assignees_falsy_non_string_coercion() {
    let members = vec![
        json!({ "id": "u-1", "displayName": false, "username": 0, "status": "active" }),
        json!({ "id": "false", "displayName": "Falso Literal", "status": "active" }),
        json!({ "id": "0", "displayName": "Zero Literal", "status": "active" }),
        json!({ "id": "u-ana", "displayName": "Ana Ção", "username": "ana", "status": "active" }),
    ];
    assert!(match_member_by_name(&members, "false").is_none());
    assert!(match_member_by_name(&members, "0").is_none());
    assert!(resolve_member_id_list(&json!([false, 0]), &members, 10).is_empty());

    let ana = &members[3];
    assert!(item_visible_to_member_values(
        Some(ana),
        Some(&json!([false, 0])),
        Some(&json!("Ana Ção"))
    ));
    assert!(resolve_task_assignees(
        &json!({ "assigneeUserId": "u-ana", "followerUserIds": [false, 0] }),
        &members
    )
    .follower_user_ids
    .is_empty());
}

#[test]
fn rev_s2_s3_publications_unknown_absent_and_extended_cascades() {
    // S-2: PrincipalRole::Unknown enviando "publications": [] quando ausente é recusado (403).
    let absent = base_state_with_publications(None);
    let unknown = PrincipalContext::from_role("unk", "unk", PrincipalRole::Unknown);
    let mut unk_in = absent.clone();
    unk_in["publications"] = json!([]);
    assert!(matches!(
        merge_projected_write(&absent, &unk_in, &unknown, &WriteMergePolicy::default()),
        Err(ProjectionError::UnauthorizedMutation { ref target, .. }) if target == "publications"
    ));

    // S-3: cascata em contacts, 2-hop em documents, calculations.entrada.publicationId,
    //      monitoredTermIds privado, captureSuppressed: 1 e colisão case-insensitive em externalId.
    let mut persisted = base_state_with_publications(Some(json!([
        {
            "id": "pub-priv-alice",
            "externalId": "EXT-PRIV-001",
            "title": "Privada Alice",
            "scope": "private",
            "privateOwnerUserId": "alice"
        },
        {
            "id": "pub-priv-term",
            "title": "Via termo privado",
            "scope": "office",
            "monitoredTermIds": ["term-priv-alice"]
        },
        {
            "id": "pub-supp-num",
            "title": "Suprimida numérica",
            "scope": "office",
            "captureSuppressed": 1
        }
    ])));
    persisted["terms"] = json!([
        { "id": "term-priv-alice", "scope": "private", "privateOwnerUserId": "alice" }
    ]);
    persisted["contacts"] = json!([
        { "id": "c-priv-pub", "name": "Contato Priv", "publicationId": "pub-priv-alice" },
        { "id": "c-office", "name": "Contato Office" }
    ]);
    persisted["documents"] = json!([
        { "id": "d-2hop", "title": "Doc via contato oculto", "contactId": "c-priv-pub" },
        { "id": "d-office", "title": "Doc office", "contactId": "c-office" }
    ]);
    persisted["calculations"] = json!([
        {
            "id": "calc-priv-pub",
            "tipo": "civel",
            "entrada": { "publicationId": "pub-priv-alice" },
            "resultado": { "total": 100 }
        },
        {
            "id": "calc-office",
            "tipo": "civel",
            "entrada": {},
            "resultado": { "total": 50 }
        }
    ]);

    let bob = principal(
        "bob",
        PrincipalRole::Associate,
        &[
            "clients.read_all",
            "documents.read_all",
            "processes.read_all",
            "publications.read_all",
        ],
        &[],
    );
    let bob_proj = project_state_for_principal(&persisted, &bob).expect("bob proj");
    let ids = |state: &Value, col: &str| -> Vec<String> {
        state[col]
            .as_array()
            .expect("arr")
            .iter()
            .filter_map(|i| i.get("id").and_then(Value::as_str).map(str::to_string))
            .collect()
    };
    assert!(ids(&bob_proj.state, "publications").is_empty());
    assert_eq!(ids(&bob_proj.state, "contacts"), vec!["c-office"]);
    assert_eq!(ids(&bob_proj.state, "documents"), vec!["d-office"]);
    assert_eq!(ids(&bob_proj.state, "calculations"), vec!["calc-office"]);

    // Colisão case-insensitive em externalId -> 409 HiddenRecordCollision.
    let mut bob_ext_collide = bob_proj.state.clone();
    bob_ext_collide["publications"] = json!([
        { "id": "novo-id", "externalId": "ext-priv-001", "title": "Colisão ext" }
    ]);
    assert!(matches!(
        merge_projected_write(&persisted, &bob_ext_collide, &bob, &WriteMergePolicy::default()),
        Err(ProjectionError::HiddenRecordCollision { ref collection, .. }) if collection == "publications"
    ));

    // Novo cálculo tentando vincular em `entrada.publicationId` oculto -> 403.
    let mut bob_calc_link = bob_proj.state.clone();
    bob_calc_link["calculations"] = json!([
        { "id": "calc-office", "tipo": "civel", "entrada": {}, "resultado": { "total": 50 } },
        {
            "id": "calc-new",
            "tipo": "civel",
            "entrada": { "publicationId": "pub-priv-alice" },
            "resultado": { "total": 10 }
        }
    ]);
    assert!(matches!(
        merge_projected_write(
            &persisted,
            &bob_calc_link,
            &bob,
            &WriteMergePolicy::default()
        ),
        Err(ProjectionError::UnauthorizedMutation { .. })
    ));
}
