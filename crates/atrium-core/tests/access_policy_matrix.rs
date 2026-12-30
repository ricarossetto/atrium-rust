//! Matriz unificada da política de privacidade nos caminhos:
//! `AccessPolicy` direto, privacidade tipada (`privacy.rs`), projeção e busca,
//! mais o adaptador UI (`record_is_private`).

use atrium_core::access_policy::{AccessPolicy, AccessPrincipal, AccessReason, RecordAccess};
use atrium_core::entities::{Publicacao, TreatmentStatus};
use atrium_core::privacy::{
    can_access_publication, record_is_private, record_is_private as ui_is_private,
};
use atrium_core::projection::{
    classify_visibility, project_state_for_principal, PrincipalContext, PrincipalRole,
    VisibilityScope,
};
use atrium_core::roles::{TeamRef, UserAccess};
use atrium_core::search::{search_state, SearchEntityType, SearchOptions};
use atrium_core::state::AppState;
use serde_json::{json, Map, Value};

fn alice() -> UserAccess {
    let mut user = UserAccess::with_permissions("u-alice", "alice", Vec::<String>::new());
    user.workspace_id = Some("ws-A".into());
    user
}

fn manager() -> UserAccess {
    let mut user = UserAccess::with_permissions(
        "u-mgr",
        "manager",
        [
            "publications.read_all",
            "documents.read_all",
            "office.manage",
        ],
    );
    user.workspace_id = Some("ws-A".into());
    user
}

fn context_for(user: &UserAccess) -> PrincipalContext {
    PrincipalContext::with_permissions(
        user.user_id.clone(),
        user.username.clone(),
        if user.user_id == "u-mgr" {
            PrincipalRole::OfficeManager
        } else {
            PrincipalRole::Associate
        },
        user.permissions.iter().cloned(),
    )
    .with_workspace(user.workspace_id.clone().unwrap_or_default())
    .with_now_ms(1_780_000_000_000)
}

fn pub_with_extra(id: &str, title: &str, extra: Value) -> Publicacao {
    let mut publication = Publicacao {
        id: id.into(),
        title: title.into(),
        treatment_status: TreatmentStatus::Untreated,
        ..Publicacao::default()
    };
    if let Value::Object(map) = extra {
        publication.extra = map;
    }
    publication
}

#[test]
fn matriz_publicacao_cross_workspace_e_criador_nos_quatro_caminhos() {
    let alice = alice();
    let manager = manager();
    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;

    let mut creator_extra = Map::new();
    creator_extra.insert("workspaceId".into(), json!("ws-A"));
    creator_extra.insert("createdByUserId".into(), json!("u-alice"));
    let mut creator_private = pub_with_extra(
        "pub-creator",
        "TokenCreatorPrivado",
        Value::Object(creator_extra),
    );
    creator_private.scope = Some("private".into());

    let mut cross_extra = Map::new();
    cross_extra.insert("workspaceId".into(), json!("ws-B"));
    let mut cross = pub_with_extra(
        "pub-cross",
        "TokenCrossWorkspace",
        Value::Object(cross_extra),
    );
    cross.scope = Some("private".into());
    cross.private_owner_user_id = Some("u-alice".into());

    let mut office_other_ws = pub_with_extra(
        "pub-office-b",
        "TokenOfficeOutraWs",
        Value::Object({
            let mut m = Map::new();
            m.insert("workspaceId".into(), json!("ws-B"));
            m
        }),
    );
    office_other_ws.scope = Some("office".into());

    let owned_extra = {
        let mut m = Map::new();
        m.insert("workspaceId".into(), json!("ws-A"));
        m
    };
    let mut owned = pub_with_extra("pub-owned", "TokenOwnerAlice", Value::Object(owned_extra));
    owned.scope = Some("private".into());
    owned.private_owner_user_id = Some("u-alice".into());

    // 1. AccessPolicy direto.
    let json_creator = serde_json::to_value(&creator_private).unwrap();
    let record = RecordAccess::from_value(&json_creator);
    assert_eq!(
        AccessPolicy::new(record, Some(AccessPrincipal::User(&alice)))
            .decision()
            .reason,
        AccessReason::Visible,
        "criador fallback visível ao dono"
    );
    assert_eq!(
        AccessPolicy::new(record, Some(AccessPrincipal::User(&manager)))
            .decision()
            .reason,
        AccessReason::Private
    );
    let json_cross = serde_json::to_value(&cross).unwrap();
    assert_eq!(
        AccessPolicy::new(
            RecordAccess::from_value(&json_cross),
            Some(AccessPrincipal::User(&alice))
        )
        .decision()
        .reason,
        AccessReason::ForeignWorkspace,
        "workspace diverso falha fechado mesmo para o dono"
    );

    // 2. Privacy tipada.
    assert!(can_access_publication(
        &alice,
        &creator_private,
        &[],
        &teams,
        now
    ));
    assert!(!can_access_publication(
        &manager,
        &creator_private,
        &[],
        &teams,
        now
    ));
    assert!(can_access_publication(&alice, &owned, &[], &teams, now));
    assert!(!can_access_publication(&manager, &owned, &[], &teams, now));
    assert!(
        !can_access_publication(&alice, &cross, &[], &teams, now),
        "publicação de outro workspace não vaza nem para o dono"
    );

    // 3. Projeção.
    let persisted = json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "intimations": [
            serde_json::to_value(&creator_private).unwrap(),
            serde_json::to_value(&cross).unwrap(),
            serde_json::to_value(&office_other_ws).unwrap(),
            serde_json::to_value(&owned).unwrap(),
        ]
    });
    let alice_proj = project_state_for_principal(&persisted, &context_for(&alice))
        .expect("projeção alice")
        .state;
    let ids = |state: &Value| -> Vec<String> {
        state["intimations"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["id"].as_str().map(str::to_string))
            .collect()
    };
    assert!(ids(&alice_proj).contains(&"pub-creator".to_string()));
    assert!(ids(&alice_proj).contains(&"pub-owned".to_string()));
    assert!(!ids(&alice_proj).contains(&"pub-cross".to_string()));

    let manager_proj = project_state_for_principal(&persisted, &context_for(&manager))
        .expect("projeção manager")
        .state;
    assert!(
        ids(&manager_proj).is_empty(),
        "gestor não vê particular alheio nem outro workspace"
    );

    // 4. Busca (search_state).
    let state = AppState {
        intimations: vec![creator_private, cross, office_other_ws.clone(), owned],
        ..AppState::default()
    };
    let types = [SearchEntityType::Publication];
    fn options_for<'a>(
        user: &'a UserAccess,
        teams: &'a [TeamRef],
        now_ms: i64,
        types: &'a [SearchEntityType],
    ) -> SearchOptions<'a> {
        SearchOptions {
            user: Some(user),
            teams,
            now_ms,
            entity_types: Some(types),
            ..SearchOptions::default()
        }
    }
    for token in ["TokenCreatorPrivado", "TokenOwnerAlice"] {
        assert!(
            search_state(&state, token, &options_for(&manager, &teams, now, &types)).is_empty(),
            "gestor não vê particular alheio: {token}"
        );
        assert!(
            !search_state(&state, token, &options_for(&alice, &teams, now, &types)).is_empty(),
            "dono vê o próprio particular: {token}"
        );
    }
    assert!(search_state(
        &state,
        "TokenCrossWorkspace",
        &options_for(&alice, &teams, now, &types)
    )
    .is_empty());
    assert!(search_state(
        &state,
        "TokenOfficeOutraWs",
        &options_for(&manager, &teams, now, &types)
    )
    .is_empty());

    // 5. Adaptador UI compartilhado.
    assert!(ui_is_private(&json_cross));
    assert!(!ui_is_private(
        &serde_json::to_value(&office_other_ws).unwrap()
    ));
    assert!(record_is_private(&json_cross));
}

#[test]
fn matriz_supressao_truthy_e_escopo_malformado_projecao_busca_e_ui() {
    let manager = manager();
    let teams: Vec<TeamRef> = Vec::new();
    let now = 1_780_000_000_000i64;
    let docs = vec![
        json!({"id":"doc-ok","name":"TokenDocVisible.pdf","workspaceId":"ws-A"}),
        json!({"id":"doc-num","name":"TokenDocSupNum.pdf","workspaceId":"ws-A","captureSuppressed":1}),
        json!({"id":"doc-str","name":"TokenDocSupStr.pdf","workspaceId":"ws-A","captureSuppressed":"true"}),
        json!({"id":"doc-del","name":"TokenDocDeleted.pdf","workspaceId":"ws-A","deletedAt":"2026-01-01"}),
        json!({"id":"doc-scope","name":"TokenDocMalformedScope.pdf","workspaceId":"ws-A","scope":1}),
        json!({"id":"doc-ws","name":"TokenDocMalformedWs.pdf","workspaceId":1}),
        json!({"id":"doc-other","name":"TokenDocOutroWs.pdf","workspaceId":"ws-B"}),
    ];
    for doc in &docs {
        let policy = AccessPolicy::new(
            RecordAccess::from_value(doc),
            Some(AccessPrincipal::User(&manager)),
        );
        let visible = policy.visible();
        match doc["id"].as_str().unwrap() {
            "doc-ok" => assert!(visible),
            _ => assert!(!visible, "documento deveria estar oculto: {doc}"),
        }
    }
    assert_eq!(
        AccessPolicy::new(
            RecordAccess::from_value(&docs[1]),
            Some(AccessPrincipal::User(&manager))
        )
        .decision()
        .reason,
        AccessReason::Suppressed
    );
    assert_eq!(
        AccessPolicy::new(
            RecordAccess::from_value(&docs[4]),
            Some(AccessPrincipal::User(&manager))
        )
        .decision()
        .reason,
        AccessReason::Malformed
    );

    let persisted = json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "documents": docs,
    });
    let projected = project_state_for_principal(&persisted, &context_for(&manager))
        .expect("projeção")
        .state;
    let visible_ids: Vec<&str> = projected["documents"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["id"].as_str())
        .collect();
    assert_eq!(visible_ids, vec!["doc-ok"]);

    let state = AppState {
        documents: docs,
        ..AppState::default()
    };
    let options = SearchOptions {
        user: Some(&manager),
        teams: &teams,
        now_ms: now,
        entity_types: Some(&[SearchEntityType::Document]),
        ..SearchOptions::default()
    };
    assert!(!search_state(&state, "TokenDocVisible", &options).is_empty());
    for token in [
        "TokenDocSupNum",
        "TokenDocSupStr",
        "TokenDocDeleted",
        "TokenDocMalformedScope",
        "TokenDocMalformedWs",
        "TokenDocOutroWs",
    ] {
        assert!(
            search_state(&state, token, &options).is_empty(),
            "busca vazou documento oculto: {token}"
        );
    }

    // Adaptador UI: reconhece particular por escopo ou dono, como antes.
    let ui_private = json!({"scope":"private"});
    let ui_owner = json!({"ownerUserId":"u-alice"});
    let ui_creator_only = json!({"createdByUserId":"u-alice","scope":"office"});
    assert!(record_is_private(&ui_private));
    assert!(record_is_private(&ui_owner));
    assert!(!record_is_private(&ui_creator_only));
}

#[test]
fn matriz_termos_monitorados_alias_malformado_e_classify_visibility() {
    let manager = manager();
    let persisted = json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "terms": [
            { "id": "term-alias", "name": "Alias de termo", "scope": "office", "workspaceId": "ws-A", "mergedInto": "term-outro" },
            { "id": "term-malformed", "name": "Termo malformado", "scope": 1, "workspaceId": "ws-A" },
            { "id": "term-office", "name": "Termo do escritório", "scope": "office", "workspaceId": "ws-A" }
        ],
        "processes": [
            { "id": "p-term-alias", "number": "0000101-11.2024.8.21.0001", "client": "Um", "workspaceId": "ws-A", "monitoredTermIds": ["term-alias"] },
            { "id": "p-term-malformed", "number": "0000102-22.2024.8.21.0001", "client": "Dois", "workspaceId": "ws-A", "monitoredTermIds": ["term-malformed"] },
            { "id": "p-term-office", "number": "0000103-33.2024.8.21.0001", "client": "Três", "workspaceId": "ws-A", "monitoredTermIds": ["term-office"] }
        ]
    });
    let projected = project_state_for_principal(&persisted, &context_for(&manager))
        .expect("projeção")
        .state;
    let ids: Vec<&str> = projected["processes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(ids, vec!["p-term-office"]);

    let record_cross_ws_private = json!({
        "scope": "private",
        "privateOwnerUserId": "u-alice",
        "workspaceId": "ws-B"
    });
    assert_eq!(
        classify_visibility(&record_cross_ws_private),
        VisibilityScope::Private,
        "particular de outro workspace continua privado na classificação"
    );
    assert_eq!(
        classify_visibility(&json!({ "captureSuppressed": 1 })),
        VisibilityScope::Suppressed
    );
    assert_eq!(
        classify_visibility(&json!({ "scope": "office", "workspaceId": "ws-A" })),
        VisibilityScope::Office
    );
}
