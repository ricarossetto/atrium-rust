//! Testes de propriedades e invariantes de `atrium-core`.
//!
//! Cobrem sanitização/validação do estado (schema 12), numeração CNJ,
//! privacidade de registros particulares, fusão/deduplicação de publicações e
//! busca determinística sem vazamento de segredo. Somente APIs públicas e
//! dados sintéticos.

use atrium_core::cnj::{
    clean_cnj, compute_check_digits, describe, format_cnj, is_valid_cnj, normalize_origin_numbers,
    parse_segments, suggest_correction,
};
use atrium_core::entities::{Processo, Publicacao, TreatmentStatus};
use atrium_core::merge::{compute_identity, dedupe_publications, group_auto_merge};
use atrium_core::privacy::{
    can_access_publication, pending_publications_for, scope_partition, SEGREDO_PLACEHOLDER,
};
use atrium_core::roles::UserAccess;
use atrium_core::search::{
    contains_secret_material, search_state, SearchOptions, SearchScopeFilter,
};
use atrium_core::state::{
    find_dangerous_key, sanitize_state, sanitize_value, validate_state, DANGEROUS_KEYS,
    MAX_SANITIZE_ARRAY_ITEMS, MAX_SANITIZE_DEPTH,
};
use atrium_core::text::digits_only;
use atrium_core::AppState;
use proptest::prelude::*;
use serde_json::{json, Map, Value};

// ----- Geradores -----

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=96).prop_map(|chars| chars.into_iter().collect())
}

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|value| json!(value)),
        any::<f64>()
            .prop_filter("finito", |value| value.is_finite())
            .prop_map(|value| json!(value)),
        arb_text().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::vec(
                (
                    prop_oneof![
                        Just("__proto__".to_string()),
                        Just("constructor".to_string()),
                        Just("prototype".to_string()),
                        Just("schemaVersion".to_string()),
                        arb_text(),
                    ],
                    inner,
                ),
                0..6
            )
            .prop_map(|pairs| Value::Object(pairs.into_iter().collect::<Map<String, Value>>())),
        ]
    })
}

fn has_dangerous_key(value: &Value) -> bool {
    find_dangerous_key(value, "").is_some()
}

/// Caminha `levels` níveis de arrays e devolve o valor interno.
fn descend_arrays(value: &Value, levels: usize) -> Option<&Value> {
    let mut current = value;
    for _ in 0..levels {
        current = current.as_array()?.first()?;
    }
    Some(current)
}

// ----- Sanitização do estado -----

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn sanitize_value_nunca_panica_e_remove_chaves_perigosas(value in arb_json()) {
        let clean = sanitize_value(&value);
        prop_assert!(!has_dangerous_key(&clean), "sanitizado ainda tem chave perigosa: {clean}");
        // A sanitização é idempotente.
        prop_assert_eq!(sanitize_value(&clean.clone()), clean);

        let state_clean = sanitize_state(&value);
        prop_assert!(!has_dangerous_key(&state_clean), "estado sanitizado ainda tem chave perigosa");
        prop_assert_eq!(sanitize_state(&state_clean.clone()), state_clean);
    }

    #[test]
    fn validate_state_rejeita_schema_futuro(found in 13u32..=5000) {
        let state = json!({ "schemaVersion": found });
        let result = validate_state(&state, None);
        prop_assert!(
            matches!(result, Err(atrium_core::CoreError::FutureSchema { found: f, current: 12 }) if f == found),
            "schema {found} deveria ser FutureSchema: {result:?}"
        );
    }

    #[test]
    fn validate_state_aceita_schema_sintetico_ate_12(found in 0u32..=12) {
        let state = json!({ "schemaVersion": found, "dataVersion": found });
        let outcome = validate_state(&state, None)
            .map_err(|error| TestCaseError::fail(format!("schema {found} recusado: {error}")))?;
        prop_assert_eq!(outcome.schema_version, found.max(1));
    }
}

#[test]
fn validate_state_rejeita_chave_perigosa_em_qualquer_profundidade() {
    for state in [
        json!({ "__proto__": { "polluted": true } }),
        json!({ "intimations": [{ "extra": { "constructor": 1 } }] }),
        json!({ "settings": { "prototype": [] } }),
        json!([{ "__proto__": {} }]),
    ] {
        let result = validate_state(&state, None);
        assert!(
            matches!(result, Err(atrium_core::CoreError::Corrupted(_))),
            "esperava Corrupted para {state}: {result:?}"
        );
    }
}

#[test]
fn validate_state_current_aceita_estado_padrao_schema_12() {
    let value = AppState::default()
        .to_value()
        .expect("estado padrão serializa");
    let outcome = validate_state(&value, Some(12)).expect("estado padrão schema 12");
    assert_eq!(outcome.schema_version, 12);
    assert_eq!(outcome.data_version, 12);
    assert!(AppState::from_current_value(&value).is_ok());
}

#[test]
fn sanitize_state_remove_chaves_perigosas_aninhadas() {
    let state = json!({
        "schemaVersion": 12,
        "__proto__": { "x": 1 },
        "intimations": [{ "constructor": { "prototype": 1 }, "id": "ok" }],
    });
    let clean = sanitize_state(&state);
    assert!(!has_dangerous_key(&clean));
    assert_eq!(clean["intimations"][0]["id"], "ok");
    for key in DANGEROUS_KEYS {
        assert!(!clean.to_string().contains(&format!("\"{key}\"")));
    }
}

#[test]
fn sanitizacao_limita_arrays_profundidade_e_e_idempotente() {
    // Array acima do teto de sanitização é cortado.
    let big = Value::Array(vec![json!(1); MAX_SANITIZE_ARRAY_ITEMS + 1]);
    let clean = sanitize_value(&big);
    assert_eq!(
        clean.as_array().map(Vec::len),
        Some(MAX_SANITIZE_ARRAY_ITEMS)
    );

    // Profundidade no limite é preservada; acima do limite vira null.
    let mut at_limit = json!("fim");
    for _ in 0..MAX_SANITIZE_DEPTH {
        at_limit = Value::Array(vec![at_limit]);
    }
    let clean = sanitize_value(&at_limit);
    assert_eq!(
        descend_arrays(&clean, MAX_SANITIZE_DEPTH),
        Some(&json!("fim"))
    );

    let mut beyond = json!("fim");
    for _ in 0..=MAX_SANITIZE_DEPTH {
        beyond = Value::Array(vec![beyond]);
    }
    let clean = sanitize_value(&beyond);
    assert_eq!(
        descend_arrays(&clean, MAX_SANITIZE_DEPTH + 1),
        Some(&Value::Null)
    );
    assert_ne!(clean, beyond);

    // sanitize_state também é idempotente e corta arrays das coleções.
    let messy = json!({
        "schemaVersion": 12,
        "__proto__": { "x": 1 },
        "processes": [{ "id": "p1", "constructor": [1, 2] }],
        "calculations": [],
    });
    let once = sanitize_state(&messy);
    assert_eq!(sanitize_state(&once), once);
    assert!(!has_dangerous_key(&once));

    let state_big = json!({
        "terms": vec![json!({ "id": "t" }); MAX_SANITIZE_ARRAY_ITEMS + 5],
    });
    let clean = sanitize_state(&state_big);
    assert_eq!(
        clean["terms"].as_array().map(Vec::len),
        Some(MAX_SANITIZE_ARRAY_ITEMS)
    );
}

// ----- CNJ -----

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn cnj_nunca_panica_e_roundtrip_quando_ha_20_digitos(value in arb_text(), other in arb_text()) {
        let _ = is_valid_cnj(&value);
        let _ = describe(&value);
        let _ = suggest_correction(&value);
        let _ = compute_check_digits(&value);
        let _ = parse_segments(&value);
        let _ = normalize_origin_numbers(&[value.clone(), other]);
        let formatted = format_cnj(&value);
        let digits = clean_cnj(&value);
        prop_assert_eq!(clean_cnj(&formatted), digits.clone());
        if digits.len() == 20 {
            // Formatação idempotente e decomposição coerente.
            prop_assert_eq!(format_cnj(&formatted), formatted.clone());
            let segments = parse_segments(&value);
            prop_assert!(segments.is_some());
            let described = describe(&value);
            prop_assert!(described.is_some());
            if let (Some(segments), Some(described)) = (segments, described) {
                prop_assert_eq!(segments.formatted, formatted);
                prop_assert_eq!(described.valid, is_valid_cnj(&value));
            }
        } else {
            // Números legados permanecem livres.
            prop_assert_eq!(&formatted, &value);
            prop_assert!(parse_segments(&value).is_none());
        }
    }

    #[test]
    fn cnj_valido_tem_dv_estavel(base in proptest::collection::vec(0u8..=9, 18)) {
        let base: String = base.iter().map(|digit| char::from(b'0' + digit)).collect();
        let Some(check) = compute_check_digits(&base) else {
            prop_assert!(false, "base de 18 dígitos precisa calcular DV");
            return Ok(());
        };
        prop_assert_eq!(check.len(), 2);
        let full = format!("{}{}", &base[..7], check) + &base[7..];
        prop_assert_eq!(full.chars().count(), 20);
        prop_assert!(is_valid_cnj(&full), "CNJ sintético {full} deveria validar");
        prop_assert!(suggest_correction(&full).is_none());
        // O número formatado mantém os mesmos dígitos.
        prop_assert_eq!(digits_only(&format_cnj(&full)), full);
    }
}

#[test]
fn cnj_vetores_fixos_independentes_do_calculo() {
    // Vetores fixos já documentados nos testes do workspace (TJRS fictício).
    for valid in ["0001234-18.2024.8.21.0001", "00012341820248210001"] {
        assert!(is_valid_cnj(valid), "{valid} deveria ser válido");
        assert_eq!(format_cnj(valid), "0001234-18.2024.8.21.0001");
        assert_eq!(clean_cnj(valid), "00012341820248210001");
        assert!(describe(valid).expect("20 dígitos").valid);
        assert_eq!(suggest_correction(valid), None);
    }
    // DV trocado é recusado e a correção aponta o número certo.
    assert!(!is_valid_cnj("00012341920248210001"));
    assert_eq!(
        suggest_correction("00012341920248210001").as_deref(),
        Some("0001234-18.2024.8.21.0001")
    );
    assert!(!is_valid_cnj("00000000000000000000"));
    assert!(!is_valid_cnj("123"));
}

// ----- Privacidade -----

fn user(id: &str) -> UserAccess {
    UserAccess {
        user_id: id.to_string(),
        username: id.to_string(),
        ..UserAccess::default()
    }
}

fn private_publication(id: &str, owner: &str) -> Publicacao {
    Publicacao {
        id: id.to_string(),
        client: format!("Cliente particular de {owner}"),
        scope: Some("private".to_string()),
        private_owner_user_id: Some(owner.to_string()),
        treatment_status: TreatmentStatus::Untreated,
        ..Publicacao::default()
    }
}

fn office_publication(id: &str, client: &str) -> Publicacao {
    Publicacao {
        id: id.to_string(),
        client: client.to_string(),
        treatment_status: TreatmentStatus::Untreated,
        ..Publicacao::default()
    }
}

#[test]
fn particular_e_visivel_so_ao_dono_e_nao_vira_pendencia_de_terceiros() {
    let state = AppState {
        intimations: vec![
            private_publication("priv-ana", "ana"),
            office_publication("of-1", "Cliente do escritório"),
        ],
        ..AppState::default()
    };
    let ana = user("ana");
    let bia = user("bia");

    assert!(can_access_publication(
        &ana,
        &state.intimations[0],
        &[],
        &[],
        0
    ));
    assert!(!can_access_publication(
        &bia,
        &state.intimations[0],
        &[],
        &[],
        0
    ));
    // A publicação particular de ana conta para ela e nunca para bia; um
    // usuário sem permissão de leitura do escritório não vê a publicação comum.
    assert_eq!(pending_publications_for(&state, &ana, &[], 0), 1);
    assert_eq!(pending_publications_for(&state, &bia, &[], 0), 0);
    let gestor_ana = UserAccess::with_permissions(
        "ana",
        "ana",
        [atrium_core::roles::PERM_PUBLICATIONS_READ_ALL],
    );
    let gestor_bia = UserAccess::with_permissions(
        "bia",
        "bia",
        [atrium_core::roles::PERM_PUBLICATIONS_READ_ALL],
    );
    // O gestor vê a publicação do escritório; só ana vê o particular de ana.
    assert_eq!(pending_publications_for(&state, &gestor_ana, &[], 0), 2);
    assert_eq!(pending_publications_for(&state, &gestor_bia, &[], 0), 1);
    assert_eq!(
        scope_partition(Some("private"), Some("ana"), None),
        "private:ana"
    );
    assert_eq!(scope_partition(None, None, Some("bia")), "private:bia");
    assert_eq!(scope_partition(None, None, None), "office");
}

#[test]
fn processo_particular_bloqueia_publicacao_de_terceiro() {
    let state = AppState {
        processes: vec![Processo {
            id: "proc-privado".to_string(),
            number: "0000001-00.2024.8.21.0001".to_string(),
            scope: Some("private".to_string()),
            private_owner_user_id: Some("ana".to_string()),
            ..Processo::default()
        }],
        ..AppState::default()
    };
    let publication = Publicacao {
        id: "pub-1".to_string(),
        process: "0000001-00.2024.8.21.0001".to_string(),
        process_id: Some("proc-privado".to_string()),
        ..Publicacao::default()
    };
    assert!(can_access_publication(
        &user("ana"),
        &publication,
        &state.processes,
        &[],
        0
    ));
    assert!(!can_access_publication(
        &user("bia"),
        &publication,
        &state.processes,
        &[],
        0
    ));
}

// ----- Fusão/deduplicação -----

fn duplicate(id: &str) -> Publicacao {
    Publicacao {
        id: id.to_string(),
        external_id: "djen:qa-1".to_string(),
        process: "0000001-00.2024.8.21.0001".to_string(),
        event: "Intimação".to_string(),
        text: "Texto sintético da intimação de QA.".to_string(),
        published_at: "2026-01-02".to_string(),
        ..Publicacao::default()
    }
}

#[test]
fn dedupe_e_idempotente_e_nao_funde_privados_de_donos_diferentes() {
    let mut records = vec![duplicate("p1"), duplicate("p2")];
    let mut private_ana = duplicate("p3");
    private_ana.scope = Some("private".to_string());
    private_ana.private_owner_user_id = Some("ana".to_string());
    let mut private_bia = duplicate("p4");
    private_bia.scope = Some("private".to_string());
    private_bia.private_owner_user_id = Some("bia".to_string());
    records.push(private_ana);
    records.push(private_bia);

    // As duas cópias do escritório têm a mesma identidade e são agrupáveis.
    let groups = group_auto_merge(&records);
    assert!(
        groups
            .iter()
            .any(|group| group.member_indices.contains(&0) && group.member_indices.contains(&1)),
        "duplicatas do escritório deveriam agrupar: {groups:?}"
    );
    // Particulares de donos diferentes nunca compartilham partição.
    assert_ne!(
        compute_identity(&records[2]).scope_partition,
        compute_identity(&records[3]).scope_partition
    );

    let once = dedupe_publications(&records, "2026-01-03T00:00:00.000Z");
    let twice = dedupe_publications(&once, "2026-01-03T00:00:00.000Z");
    assert_eq!(once, twice, "dedupe precisa ser idempotente");

    for id in ["p3", "p4"] {
        let item = once
            .iter()
            .find(|item| item.id == id)
            .unwrap_or_else(|| panic!("{id} preservado (sem remoção física)"));
        assert!(
            item.merged_into.is_none(),
            "particular de dono diferente não pode ser fundido ({id})"
        );
    }
    assert!(
        once.iter().any(|item| item.merged_into.is_some()),
        "as duplicatas do escritório deveriam fundir"
    );
}

// ----- Busca -----

fn search_options<'a>(
    user_access: Option<&'a UserAccess>,
    teams: &'a [atrium_core::TeamRef],
) -> SearchOptions<'a> {
    SearchOptions {
        user: user_access,
        teams,
        now_ms: 0,
        scope: SearchScopeFilter::All,
        ..SearchOptions::default()
    }
}

#[test]
fn busca_e_deterministica_e_nao_vaza_segredo_nem_particular() {
    let state = AppState {
        processes: vec![Processo {
            id: "proc-secreto".to_string(),
            number: "0000001-00.2024.8.21.0001".to_string(),
            client: "Nome Protegido".to_string(),
            secrecy: true,
            ..Processo::default()
        }],
        intimations: vec![
            Publicacao {
                id: "pub-of".to_string(),
                client: "Cliente Teste".to_string(),
                process: "0000001-00.2024.8.21.0001".to_string(),
                ..Publicacao::default()
            },
            Publicacao {
                id: "pub-priv".to_string(),
                client: "Particular Ana".to_string(),
                scope: Some("private".to_string()),
                private_owner_user_id: Some("ana".to_string()),
                ..Publicacao::default()
            },
        ],
        ..AppState::default()
    };

    let teams: Vec<atrium_core::TeamRef> = Vec::new();
    let ana = user("ana");
    let bia = user("bia");

    // Particular de ana não aparece para bia, mas aparece para ana.
    let bia_results = search_state(&state, "particular", &search_options(Some(&bia), &teams));
    assert!(
        bia_results.iter().all(|result| result.id != "pub-priv"),
        "busca de bia não pode ver o particular de ana: {bia_results:?}"
    );
    let ana_results = search_state(&state, "particular", &search_options(Some(&ana), &teams));
    assert!(
        ana_results.iter().any(|result| result.id == "pub-priv"),
        "ana deveria encontrar o próprio particular: {ana_results:?}"
    );

    // Segredo de justiça: o nome bruto não aparece em nenhum campo, nem em
    // consultas parciais.
    let no_user = search_options(None, &teams);
    for partial in ["nome", "protegido", "nome protegido", "NOME"] {
        let results = search_state(&state, partial, &no_user);
        assert!(
            results.is_empty(),
            "busca parcial {partial:?} não pode achar nome sob segredo: {results:?}"
        );
    }
    let secret_results = search_state(&state, "nome protegido", &no_user);
    for result in &secret_results {
        for field in [
            &result.title,
            &result.context,
            &result.snippet,
            &result.matched_field,
        ] {
            assert!(
                !field.contains("Nome Protegido"),
                "nome sob segredo vazou na busca: {field:?}"
            );
        }
    }
    let masked = search_state(&state, "segredo", &no_user);
    assert!(
        masked.iter().all(|result| {
            !result.title.contains("Nome Protegido")
                && !result.context.contains("Nome Protegido")
                && !result.snippet.contains("Nome Protegido")
        }),
        "resultado mascarado não pode conter o nome real: {masked:?}"
    );
    assert!(
        masked
            .iter()
            .any(|result| result.context.contains(SEGREDO_PLACEHOLDER)),
        "o processo secreto deveria aparecer mascarado: {masked:?}"
    );

    // Determinismo: duas execuções devolvem exatamente a mesma lista.
    assert_eq!(
        search_state(&state, "cliente", &no_user),
        search_state(&state, "cliente", &no_user)
    );
}

#[test]
fn busca_descarta_material_de_credencial() {
    for secret in [
        "api_key: abc123",
        "senha=segredo",
        "token = xyz",
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
        "otpauth://totp/ATRIUM?secret=ABC",
    ] {
        assert!(
            contains_secret_material(secret),
            "{secret:?} deveria ser descartado"
        );
    }
    for harmless in ["Cliente Teste", "processo 0000001-00.2024.8.21.0001", ""] {
        assert!(
            !contains_secret_material(harmless),
            "{harmless:?} é texto comum"
        );
    }

    // O fluxo real de busca também precisa descartar o material.
    let mut extra = Map::new();
    extra.insert("lastMovement".to_string(), json!("token=xyz987"));
    let state = AppState {
        processes: vec![Processo {
            id: "proc-cred".to_string(),
            number: "0000001-00.2024.8.21.0001".to_string(),
            client: "Cliente Normal".to_string(),
            extra,
            ..Processo::default()
        }],
        intimations: vec![Publicacao {
            id: "pub-cred".to_string(),
            client: "Cliente Normal".to_string(),
            text: "api_key: abc123".to_string(),
            ..Publicacao::default()
        }],
        ..AppState::default()
    };
    let options = SearchOptions::default();
    for query in ["abc123", "api_key", "xyz987", "token"] {
        assert!(
            search_state(&state, query, &options).is_empty(),
            "credencial {query:?} não pode ser indexada"
        );
    }
    let results = search_state(&state, "cliente normal", &options);
    assert!(!results.is_empty(), "o registro em si continua buscável");
    for result in results {
        let debug = format!("{result:?}");
        assert!(!debug.contains("abc123") && !debug.contains("xyz987"));
    }
}
