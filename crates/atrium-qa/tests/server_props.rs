//! Testes de propriedades e invariantes de `atrium-server` (estáticos,
//! allowlist/travessia, configuração e validação de schema).
//!
//! Usa somente a API pública: `static_files`, `config`, `ports` e os
//! adaptadores de referência.

use atrium_qa::{corpus, DeterministicRng, StaticFixture};
use atrium_server::static_files::{
    decode_static_path, normalize_route, resolve_static_file, StaticResolution,
};
use atrium_server::{
    ports::{SchemaVersionValidator, StateValidationError, StateValidator},
    ServerConfig,
};
use proptest::prelude::*;
use proptest::test_runner::{TestCaseError, TestRunner};
use serde_json::{json, Value};

fn structured_path() -> impl Strategy<Value = String> {
    any::<u64>().prop_map(|seed| {
        let mut rng = DeterministicRng::new(seed);
        if seed % 2 == 0 {
            corpus::adversarial_path(&mut rng)
        } else {
            corpus::random_path_chars(&mut rng, 200)
        }
    })
}

fn path_strategy() -> impl Strategy<Value = String> {
    prop_oneof![any::<String>(), structured_path()]
}

fn schema_strategy() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(json!({})),
        (0u64..20).prop_map(|version| json!({ "schemaVersion": version })),
        (0u64..20).prop_map(|version| json!({ "dataVersion": version })),
        (0u64..20, 0u64..20)
            .prop_map(|(schema, data)| json!({ "schemaVersion": schema, "dataVersion": data })),
        any::<String>().prop_map(|text| json!({ "schemaVersion": text })),
        Just(json!({ "schemaVersion": -1 })),
        Just(json!({ "schemaVersion": 13, "dataVersion": 1 })),
        Just(json!({ "dataVersion": 13, "schemaVersion": 5 })),
        Just(json!({ "schemaVersion": u64::MAX })),
    ]
}

proptest! {
    #[test]
    fn decode_de_caminho_nunca_panica_e_e_idempotente(raw in any::<String>()) {
        if let Ok(decoded) = decode_static_path(&raw) {
            prop_assert_eq!(decode_static_path(&decoded), Ok(decoded));
        }
    }

    #[test]
    fn normalize_route_remove_barras_e_e_idempotente(raw in any::<String>()) {
        let route = normalize_route(&raw);
        prop_assert!(!route.starts_with('/'));
        prop_assert!(!route.ends_with('/'));
        prop_assert!(!route.contains('\\'));
        prop_assert_eq!(normalize_route(&route), route);
    }

    #[test]
    fn validador_de_schema_espelha_o_contrato(value in schema_strategy()) {
        let validator = SchemaVersionValidator;
        let found = value
            .get("schemaVersion")
            .and_then(Value::as_u64)
            .or_else(|| value.get("dataVersion").and_then(Value::as_u64));
        match validator.validate(&value) {
            Ok(()) => prop_assert!(found.is_none_or(|version| version <= 12)),
            Err(StateValidationError::FutureSchema { found_version }) => {
                prop_assert_eq!(found, Some(found_version));
                prop_assert!(found_version > 12);
            }
            Err(StateValidationError::Invalid(message)) => {
                prop_assert!(false, "validador de referência não invalida: {}", message);
            }
        }
    }
}

#[test]
fn estaticos_arbitrarios_nunca_saem_da_raiz() {
    let fixture = StaticFixture::new().expect("fixture temporária");
    let mut runner = TestRunner::deterministic();
    let outcome = runner.run(&path_strategy(), |raw| {
        fixture.check_resolution(&raw).map_err(TestCaseError::fail)
    });
    if let Err(error) = outcome {
        panic!("entrada adversarial falhou: {error}");
    }
}

#[test]
fn estaticos_adversariais_nunca_saem_da_raiz_por_lote() {
    let fixture = StaticFixture::new().expect("fixture temporária");
    let mut rng = DeterministicRng::new(0x000A_7710_2026);
    for _ in 0..600 {
        let raw = corpus::adversarial_path(&mut rng);
        fixture
            .check_resolution(&raw)
            .unwrap_or_else(|error| panic!("caminho adversarial {raw:?}: {error}"));
    }
    for _ in 0..400 {
        let raw = corpus::random_path_chars(&mut rng, 160);
        fixture
            .check_resolution(&raw)
            .unwrap_or_else(|error| panic!("caminho aleatório {raw:?}: {error}"));
    }
}

#[test]
fn caminhos_publicos_resolvem_e_privados_sao_negados() {
    let fixture = StaticFixture::new().expect("fixture temporária");
    for allowed in [
        "/",
        "/app",
        "/login/",
        "/index.html",
        "/favicon.ico",
        "/robots.txt",
        "/assets/app.css",
        "/assets/fonts/inter-400.ttf",
        "/css/site.css",
        "/js/app.js",
        "/assets/app.css?cache=1",
    ] {
        fixture
            .check_resolution(allowed)
            .unwrap_or_else(|error| panic!("{allowed}: {error}"));
        assert!(
            matches!(
                resolve_static_file(fixture.static_dir(), allowed),
                StaticResolution::File(_)
            ),
            "{allowed} deveria resolver"
        );
    }

    let denied = [
        "/.env",
        "/data/security.json",
        "/.git/config",
        "/lib/security.mjs",
        "/tests/x.mjs",
        "/scripts/ci.sh",
        "/package.json",
        "/Cargo.toml",
        "/js/app.exe",
        "/assets/chave.key",
        "/extras/pagina.html",
        "/../fora.txt",
        "/%2e%2e/fora.txt",
        "/%252e%252e/fora.txt",
        "/assets/..%2f.env",
        "/assets/%2e%2e/%2e%2e/.env",
        "/data/../.env",
        "\\..\\fora.txt",
        "//data//security.json",
        "/index.html%00.txt",
        "/%00",
        "/assets/escape.txt",
        "/assets/private-link.json",
    ];
    for raw in denied {
        fixture
            .check_resolution(raw)
            .unwrap_or_else(|error| panic!("{raw}: {error}"));
        assert!(
            matches!(
                resolve_static_file(fixture.static_dir(), raw),
                StaticResolution::NotFound
            ),
            "{raw} deveria ser NotFound: {:?}",
            resolve_static_file(fixture.static_dir(), raw)
        );
    }

    // Codificação aninhada além do limite aceito é inválida (não é 404).
    assert_eq!(
        resolve_static_file(fixture.static_dir(), "/%2525252525252e"),
        StaticResolution::InvalidPath
    );
}

#[test]
fn config_minima_usa_padroes_locais() {
    let config = ServerConfig::new("dados-sinteticos", "ui-sintetica");
    assert_eq!(config.bind_addr.to_string(), "127.0.0.1:4173");
    assert_eq!(
        config.data_dir,
        std::path::PathBuf::from("dados-sinteticos")
    );
    assert_eq!(config.static_dir, std::path::PathBuf::from("ui-sintetica"));
    assert_eq!(config.commit_sha, "unknown");
    assert_eq!(config.environment, "local");
    assert!(!config.secure_cookie);
    assert_eq!(
        config.max_state_bytes,
        ServerConfig::DEFAULT_MAX_STATE_BYTES
    );
    assert!(!config.version.is_empty());
}
