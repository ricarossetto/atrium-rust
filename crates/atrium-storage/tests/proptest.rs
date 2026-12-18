//! Propriedades determinísticas das migrações, defaults e relógio.

use atrium_storage::{
    apply_safe_defaults, format_iso8601_ms, migrate_4_to_5, parse_iso8601_ms, run_state_migrations,
    MigrationContext, StorageError,
};
use proptest::prelude::*;
use serde_json::{json, Value};

fn safe_json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        (-1_000i64..1_000).prop_map(|number| json!(number)),
        "[a-zA-Z0-9 _-]{0,20}".prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::vec(("[a-zA-Z0-9_]{1,8}", inner), 0..4)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect())),
        ]
    })
}

fn safe_object_map() -> impl Strategy<Value = serde_json::Map<String, Value>> {
    safe_json_value().prop_filter_map("objeto JSON", |value| value.as_object().cloned())
}

fn safe_object() -> impl Strategy<Value = Value> {
    safe_object_map().prop_map(Value::Object)
}

fn migration_state() -> impl Strategy<Value = Value> {
    safe_object_map().prop_map(|mut map| {
        map.insert("version".to_string(), json!(1));
        map.remove("schemaVersion");
        Value::Object(map)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn migracoes_sao_deterministicas_e_idempotentes(input in migration_state()) {
        let ctx = MigrationContext::new("3.5.1", "2026-01-01T00:00:00.000Z");
        let first = run_state_migrations(&input, "3.5.1", &ctx.now_iso);
        let second = run_state_migrations(&input, "3.5.1", &ctx.now_iso);
        match (first, second) {
            (Ok(first), Ok(second)) => {
                prop_assert_eq!(&first.state, &second.state);
                prop_assert_eq!(&first.state["schemaVersion"], &json!(12));
                prop_assert!(atrium_core::state::validate_state(&first.state, Some(12)).is_ok());
                let rerun = run_state_migrations(&first.state, "3.5.1", &ctx.now_iso)
                    .expect("reexecução de estado migrado");
                prop_assert!(!rerun.migrated);
                prop_assert_eq!(&rerun.state, &first.state);
            }
            (Err(first), Err(second)) => {
                prop_assert_eq!(first.status_code(), second.status_code());
                prop_assert_eq!(first.to_string(), second.to_string());
            }
            (first, second) => prop_assert!(false, "resultados divergentes: {first:?} / {second:?}"),
        }
    }

    #[test]
    fn defaults_seguros_sao_idempotentes(input in safe_object()) {
        let once = apply_safe_defaults(&input);
        match once {
            Ok(once) => {
                let twice = apply_safe_defaults(&once).expect("segunda aplicação");
                prop_assert_eq!(once, twice);
            }
            Err(StorageError::CorruptedState(_)) => {}
            Err(other) => prop_assert!(false, "erro inesperado: {other:?}"),
        }
    }

    #[test]
    fn iso8601_ida_e_volta(ms in 0i64..4_102_444_800_000i64) {
        let iso = format_iso8601_ms(ms);
        prop_assert_eq!(parse_iso8601_ms(&iso), Some(ms));
    }

    #[test]
    fn now_iso_com_unicode_arbitrario_nunca_entra_em_panico_na_migracao(
        chars in prop::collection::vec(any::<char>(), 0..32)
    ) {
        let now_iso: String = chars.into_iter().collect();
        let context = MigrationContext::new("3.5.1", now_iso.clone());
        let input = json!({"schemaVersion": 4, "tasks": [{}], "agenda": [{}]});
        let result = migrate_4_to_5(&input, &context);
        prop_assert!(result.is_ok(), "migrate_4_to_5 falhou para now_iso={now_iso:?}: {result:?}");
        let state = result.expect("passo 4→5");
        let date = state["agenda"][0]["date"].as_str().unwrap_or("");
        prop_assert!(atrium_core::calendar::is_valid_date_only(date));
        let outcome = run_state_migrations(&input, "3.5.1", &now_iso);
        prop_assert!(outcome.is_ok());
        let outcome = outcome.expect("executor");
        prop_assert_eq!(outcome.to_version, 12);
    }
}
