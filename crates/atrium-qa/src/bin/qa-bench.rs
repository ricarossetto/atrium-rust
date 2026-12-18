//! Microbenchmarks simples com `std::time::Instant` (sem `criterion`).
//!
//! Uso:
//! ```text
//! cargo run -p atrium-qa --bin qa-bench -- --small
//! cargo run -p atrium-qa --bin qa-bench -- --iterations 1000 --warmup 50 --json
//! ```
//!
//! Mede primitivas de `atrium-security`, `atrium-server`, `atrium-core`,
//! `atrium-storage`, `atrium-calculos`, `atrium-judicial` e `atrium-ui`,
//! incluindo projeção/mesclagem em estado grande, cofre judicial (seal/open/
//! rotação), extração sintética de PDF/XLSX, previdenciário/LC 142 e parsers
//! de contrato da UI. Sem rede e sem dados reais.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::time::{Duration, Instant};

use atrium_calculos::calendar as calc_calendar;
use atrium_calculos::cnis_pdf::extrair_texto_pdf_base64;
use atrium_calculos::cnis_planilha::parse_cnis_xlsx_base64;
use atrium_calculos::lc142::calculate_case;
use atrium_calculos::previdenciario::build_previdenciario_calculation;
use atrium_calculos::retorno::fator_previdenciario;
use atrium_core::cnj as core_cnj;
use atrium_core::entities::{Processo, Publicacao};
use atrium_core::privacy::{can_access_publication, pending_publications_for};
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, WriteMergePolicy,
};
use atrium_core::roles::UserAccess;
use atrium_core::search::{search_state, SearchOptions};
use atrium_core::state::{
    find_dangerous_key, sanitize_state, sanitize_value, validate_state, AppState,
};
use atrium_judicial::datajud::parse_datajud_record;
use atrium_judicial::djen::parse_djen_item;
use atrium_qa::{wave2_fixtures, StaticFixture};
use atrium_security::judicial_credentials::{
    reencrypt_credential_envelope, JudicialCredentialVault,
};
use atrium_security::{
    consume_recovery_code, create_encrypted_backup, decrypt_bytes, decrypt_encrypted_backup,
    encrypt_bytes, etag_matches, generate_recovery_codes, generate_totp, generate_totp_secret,
    hash_recovery_code, principal_tag, random_token_base64url, sha256_hex, state_etag,
    totp_counter_at, verify_totp, BackupMetadata, EncryptedBackup, EncryptionKey, LoginAttempts,
    Revision,
};
use atrium_server::ports::{SchemaVersionValidator, StateValidationError, StateValidator};
use atrium_server::static_files::{resolve_static_file, StaticResolution};
use atrium_storage::migrations::run_state_migrations;
use atrium_storage::workspace::WorkspacePaths;
use atrium_ui::api::{parse_collector_diagnose_response, parse_credentials, parse_state};
use atrium_ui::render::render_app;
use atrium_ui::state::{App, Screen};
use serde_json::json;

struct Args {
    iterations: u64,
    warmup: u64,
    json: bool,
}

struct BenchResult {
    name: &'static str,
    iterations: u64,
    total: Duration,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        iterations: 1000,
        warmup: 50,
        json: false,
    };
    let mut items = std::env::args().skip(1);
    while let Some(item) = items.next() {
        match item.as_str() {
            "--iterations" => args.iterations = parse_value(&mut items, "--iterations")?,
            "--warmup" => args.warmup = parse_value(&mut items, "--warmup")?,
            "--json" => args.json = true,
            "--small" => {
                args.iterations = 100;
                args.warmup = 5;
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("argumento desconhecido: {other}")),
        }
    }
    if args.iterations == 0 {
        return Err("--iterations deve ser maior que zero".into());
    }
    Ok(args)
}

fn parse_value(items: &mut impl Iterator<Item = String>, name: &str) -> Result<u64, String> {
    let raw = items
        .next()
        .ok_or_else(|| format!("{name} exige um valor"))?;
    raw.parse::<u64>()
        .map_err(|_| format!("{name}: valor inválido {raw:?}"))
}

fn print_help() {
    println!(
        "qa-bench — microbenchmarks do ATRIUM (std::time::Instant)\n\n\
         Uso: qa-bench [--iterations N] [--warmup N] [--small] [--json]\n\n\
         --iterations N  execuções cronometradas por benchmark (padrão 1000)\n\
         --warmup N      execuções descartadas antes de medir (padrão 50)\n\
         --small         atalho para --iterations 100 --warmup 5\n\
         --json          saída JSON em vez da tabela legível\n\
         -h, --help      mostra esta ajuda"
    );
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qa-bench: {message}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let fixture = StaticFixture::new()
        .map_err(|error| format!("não foi possível criar a fixture de estáticos: {error}"))?;
    let iterations = args.iterations;
    let warmup = args.warmup;

    let key = EncryptionKey::from_bytes([7u8; 32]);
    let plaintext_1k = vec![0x5Au8; 1024];
    let plaintext_64k = vec![0xA5u8; 64 * 1024];
    let payload_1k = encrypt_bytes(&key, &plaintext_1k)
        .map_err(|error| format!("encriptação inicial falhou: {error}"))?;
    let payload_64k = encrypt_bytes(&key, &plaintext_64k)
        .map_err(|error| format!("encriptação inicial falhou: {error}"))?;
    let data_1k = vec![0x42u8; 1024];

    let secret = generate_totp_secret();
    let now_ms = 1_700_000_040_000u64;
    let totp_code = generate_totp(&secret, totp_counter_at(now_ms))
        .map_err(|error| format!("TOTP inicial falhou: {error}"))?;

    let recovery = generate_recovery_codes()
        .map_err(|error| format!("geração de códigos de recuperação falhou: {error}"))?;
    let recovery_code = recovery
        .codes
        .first()
        .ok_or_else(|| "nenhum código de recuperação gerado".to_string())?
        .clone();
    let recovery_salt = recovery.salt_base64.clone();
    let mut recovery_hashes = recovery.hashes_base64url.clone();
    let miss_code = if recovery.codes.iter().any(|code| code == "00000-00000") {
        "00000-00001"
    } else {
        "00000-00000"
    };

    let throttle_keys: Vec<String> = (0..500)
        .map(|index| format!("attempt:198.51.100.{}:user{index}", index % 250))
        .collect();
    let mut throttle = LoginAttempts::new();
    let mut throttle_cursor = 0usize;

    let validator = SchemaVersionValidator;
    let state_ok = json!({ "schemaVersion": 12 });
    let state_future = json!({ "schemaVersion": 13 });

    let revision_text = "AAAAAAAAAAAAAAAAAAAAAAAA";
    let tag = principal_tag(
        "ws-qa",
        "ana",
        "enforced",
        "associate",
        false,
        &[],
        &["state.read".to_string(), "state.write".to_string()],
    );
    let etag = state_etag(revision_text, &tag);
    let static_dir = fixture.static_dir().to_path_buf();

    // --- Frente QA 2: crates agora integrados na main ---

    // Core: estado sintético com extensões e chaves perigosas para sanitização.
    let messy_state = json!({
        "schemaVersion": 12,
        "appVersion": "3.5.1",
        "__proto__": { "polluted": true },
        "settings": { "officeName": "Escritório Sintético", "suspensions": [] },
        "processes": [{
            "id": "proc-qa-1",
            "number": "0000001-00.2024.8.21.0001",
            "client": "Cliente Teste",
            "secrecy": true,
            "constructor": { "prototype": [1, 2, 3] },
        }],
        "intimations": [{
            "id": "pub-of-1",
            "client": "Cliente Teste",
            "process": "0000001-00.2024.8.21.0001",
            "treatmentStatus": "untreated",
        }],
    });
    let valid_state = AppState::default()
        .to_value()
        .map_err(|error| format!("estado padrão não serializa: {error}"))?;
    let cnj_text = "0000001-00.2024.8.21.0001";

    let ana = UserAccess {
        user_id: "ana".to_string(),
        username: "ana".to_string(),
        ..UserAccess::default()
    };
    let privacy_state = AppState {
        intimations: vec![Publicacao {
            id: "pub-priv".to_string(),
            scope: Some("private".to_string()),
            private_owner_user_id: Some("ana".to_string()),
            treatment_status: atrium_core::entities::TreatmentStatus::Untreated,
            ..Publicacao::default()
        }],
        ..AppState::default()
    };
    let privacy_publication = privacy_state.intimations[0].clone();

    let searchable_state = AppState {
        processes: vec![Processo {
            id: "proc-1".to_string(),
            number: cnj_text.to_string(),
            client: "Cliente Teste".to_string(),
            ..Processo::default()
        }],
        intimations: vec![Publicacao {
            id: "pub-1".to_string(),
            client: "Cliente Teste".to_string(),
            process: cnj_text.to_string(),
            ..Publicacao::default()
        }],
        ..AppState::default()
    };
    let search_options = SearchOptions::default();

    // Storage/backup: payload JSON sintético de ~1 KiB cifrado com chave de teste.
    let backup_plaintext = json!({
        "schemaVersion": 12,
        "settings": { "officeName": "Escritório Sintético" },
        "documents": [{ "id": "doc-1", "text": "a".repeat(900) }],
    })
    .to_string()
    .into_bytes();
    let backup = create_encrypted_backup(
        &key,
        &backup_plaintext,
        BackupMetadata {
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
            created_by: "qa-bench".to_string(),
            app_version: "3.5.1".to_string(),
            workspace_id: "ws-default".to_string(),
            purpose: None,
            source_revision: None,
        },
    )
    .map_err(|error| format!("backup inicial falhou: {error}"))?;
    let backup_json =
        serde_json::to_string(&backup).map_err(|error| format!("backup não serializa: {error}"))?;
    let workspace_dir = std::env::temp_dir();

    // Judicial: item DJEN e registro DataJud sintéticos.
    let djen_item = json!({
        "id": "qa-item-1",
        "numeroProcesso": cnj_text,
        "texto": "<p>Intimação sintética de QA.</p>",
        "dataDisponibilizacao": "2026-01-02",
        "tipoComunicacao": "Intimação",
        "destinatarios": [{ "nome": "Advogada Teste", "polo": "A" }],
        "destinatarioadvogados": [{
            "advogado": { "nome": "Advogada Teste", "numero_oab": "000000", "uf_oab": "RS" }
        }],
    });
    let datajud_record = json!({
        "numeroProcesso": cnj_text,
        "tribunal": "TJRS",
        "grau": "G1",
        "dataAjuizamento": "2024-01-10T10:00:00.000Z",
        "dataHoraUltimaAtualizacao": "2026-01-02T12:00:00.000Z",
        "orgaoJulgador": { "nome": "1ª Vara Cível", "codigo": "123" },
        "classe": { "nome": "Procedimento Comum", "codigo": "7" },
        "assuntos": [{ "nome": "Obrigação", "codigo": "1" }],
        "movimentos": [{
            "nome": "Distribuição",
            "dataHora": "2024-01-10T10:05:00.000Z",
            "codigo": "1",
        }],
    });

    let ui_app = App {
        screen: Screen::Dashboard,
        ..App::default()
    };

    let mut results = Vec::new();
    results.push(measure(iterations, warmup, "aes_gcm_encrypt_1kib", || {
        encrypt_bytes(&key, &plaintext_1k).is_ok()
    }));
    results.push(measure(iterations, warmup, "aes_gcm_decrypt_1kib", || {
        decrypt_bytes(&key, &payload_1k).is_ok()
    }));
    results.push(measure(iterations, warmup, "aes_gcm_encrypt_64kib", || {
        encrypt_bytes(&key, &plaintext_64k).is_ok()
    }));
    results.push(measure(iterations, warmup, "aes_gcm_decrypt_64kib", || {
        decrypt_bytes(&key, &payload_64k).is_ok()
    }));
    results.push(measure(iterations, warmup, "sha256_1kib", || {
        sha256_hex(&data_1k)
    }));
    results.push(measure(iterations, warmup, "base64url_token_32b", || {
        random_token_base64url(32).is_ok()
    }));
    results.push(measure(iterations, warmup, "revision_generate", || {
        Revision::generate().as_str().len()
    }));
    results.push(measure(iterations, warmup, "revision_parse", || {
        Revision::parse(revision_text).is_ok()
    }));
    results.push(measure(iterations, warmup, "state_etag", || {
        state_etag(black_box(revision_text), black_box(&tag))
    }));
    results.push(measure(iterations, warmup, "etag_matches", || {
        etag_matches(Some(&etag), &etag)
    }));
    results.push(measure(iterations, warmup, "totp_verify", || {
        verify_totp(&secret, &totp_code, now_ms)
    }));
    results.push(measure(iterations, warmup, "recovery_code_hash", || {
        hash_recovery_code(&recovery_code, &recovery_salt).is_ok()
    }));
    results.push(measure(
        iterations,
        warmup,
        "recovery_code_consume_miss",
        || consume_recovery_code(miss_code, &recovery_salt, &mut recovery_hashes),
    ));
    results.push(measure(
        iterations,
        warmup,
        "throttle_register_and_check",
        || {
            let key = &throttle_keys[throttle_cursor % throttle_keys.len()];
            throttle_cursor += 1;
            throttle.register_login_attempt(key, now_ms);
            throttle.assert_allowed(key, now_ms).is_ok()
        },
    ));
    results.push(measure(iterations, warmup, "static_resolve_hit", || {
        matches!(
            resolve_static_file(&static_dir, "/assets/app.css"),
            StaticResolution::File(_)
        )
    }));
    results.push(measure(
        iterations,
        warmup,
        "static_resolve_traversal",
        || {
            matches!(
                resolve_static_file(&static_dir, "/assets/%2e%2e/%2e%2e/.env"),
                StaticResolution::NotFound
            )
        },
    ));
    results.push(measure(iterations, warmup, "schema_validate_ok", || {
        validator.validate(&state_ok).is_ok()
    }));
    results.push(measure(
        iterations,
        warmup,
        "schema_validate_future",
        || {
            matches!(
                validator.validate(&state_future),
                Err(StateValidationError::FutureSchema { .. })
            )
        },
    ));

    // --- Frente QA 2: core, storage, cálculos, judicial e UI ---

    // Fixtures novas validadas antes de medir: um benchmark nunca deve
    // cronometrar um caminho de erro silencioso.
    assert!(
        find_dangerous_key(&sanitize_value(&messy_state), "").is_none(),
        "sanitize_value precisa remover as chaves perigosas da fixture"
    );
    assert!(
        find_dangerous_key(&sanitize_state(&messy_state), "").is_none(),
        "sanitize_state precisa remover as chaves perigosas da fixture"
    );
    assert_eq!(
        sanitize_state(&sanitize_state(&messy_state)),
        sanitize_state(&messy_state),
        "sanitize_state precisa ser idempotente na fixture"
    );
    assert_eq!(
        pending_publications_for(&privacy_state, &ana, &[], 0),
        1,
        "ana só enxerga a própria publicação particular"
    );
    assert!(can_access_publication(
        &ana,
        &privacy_publication,
        &[],
        &[],
        0
    ));
    assert!(!search_state(&searchable_state, "cliente", &search_options).is_empty());
    assert!(core_cnj::describe(cnj_text).is_some());
    assert_eq!(core_cnj::format_cnj(cnj_text), cnj_text);
    assert!(calc_calendar::add_days("2026-01-30", 45).is_ok());
    assert!(calc_calendar::derive_publication_date("2026-01-02")
        .published_at
        .is_some());
    assert!(fator_previdenciario("feminino", 60.0, 360, Some("24")).is_ok());
    assert!(WorkspacePaths::resolve(&workspace_dir, "ws-default").is_ok());
    assert!(run_state_migrations(&valid_state, "3.5.1", "2026-01-01T00:00:00.000Z").is_ok());
    assert!(decrypt_encrypted_backup(&key, &backup, Some("ws-default")).is_ok());
    assert!(EncryptedBackup::parse_json(&backup_json).is_ok());
    assert!(parse_djen_item(&djen_item).is_ok());
    assert!(parse_datajud_record(&datajud_record, None).is_ok());
    assert!(render_app(&ui_app).contains("Dashboard"));

    results.push(measure(iterations, warmup, "core_sanitize_value", || {
        sanitize_value(&messy_state)
    }));
    results.push(measure(iterations, warmup, "core_sanitize_state", || {
        sanitize_state(&messy_state)
    }));
    results.push(measure_ok(
        iterations,
        warmup,
        "core_validate_state_ok",
        || validate_state(&valid_state, Some(12)),
    ));
    results.push(measure_true(
        iterations,
        warmup,
        "core_validate_state_future",
        || {
            matches!(
                validate_state(&state_future, None),
                Err(atrium_core::CoreError::FutureSchema { .. })
            )
        },
    ));
    results.push(measure(
        iterations,
        warmup,
        "core_privacy_pending_count",
        || {
            let count = pending_publications_for(&privacy_state, &ana, &[], 0);
            assert_eq!(count, 1, "contagem de pendências particulares");
            count
        },
    ));
    results.push(measure_true(
        iterations,
        warmup,
        "core_privacy_can_access_private",
        || can_access_publication(&ana, &privacy_publication, &[], &[], 0),
    ));
    results.push(measure(iterations, warmup, "core_search_state", || {
        let found = search_state(&searchable_state, "cliente", &search_options);
        assert!(
            !found.is_empty(),
            "busca precisa encontrar o cliente sintético"
        );
        found
    }));
    results.push(measure(iterations, warmup, "core_cnj_describe", || {
        let described = core_cnj::describe(cnj_text);
        assert!(described.is_some(), "CNJ da fixture precisa descrever");
        described
    }));
    results.push(measure(iterations, warmup, "core_cnj_format", || {
        core_cnj::format_cnj(cnj_text)
    }));
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_calendar_add_days",
        || calc_calendar::add_days("2026-01-30", 45),
    ));
    results.push(measure(
        iterations,
        warmup,
        "calc_publication_derive",
        || {
            let derivation = calc_calendar::derive_publication_date("2026-01-02");
            assert!(derivation.published_at.is_some());
            derivation
        },
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_fator_previdenciario",
        || fator_previdenciario("feminino", 60.0, 360, Some("24")),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_workspace_resolve",
        || WorkspacePaths::resolve(&workspace_dir, "ws-default"),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_migration_noop",
        || run_state_migrations(&valid_state, "3.5.1", "2026-01-01T00:00:00.000Z"),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_backup_decrypt_1kib",
        || decrypt_encrypted_backup(&key, &backup, Some("ws-default")),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_backup_parse_json",
        || EncryptedBackup::parse_json(&backup_json),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "judicial_djen_parse_item",
        || parse_djen_item(&djen_item),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "judicial_datajud_parse_record",
        || parse_datajud_record(&datajud_record, None),
    ));
    results.push(measure(iterations, warmup, "ui_render_dashboard", || {
        render_app(&ui_app)
    }));

    // --- Frente QA Wave 2: projeção, cofre judicial, PDF/XLSX/LC142 e UI ---
    let proj_large = wave2_fixtures::build_projection_state(60, 20, 40);
    let proj_bob = wave2_fixtures::associate_bob_principal();
    let proj_view = project_state_for_principal(&proj_large, &proj_bob)
        .map_err(|err| format!("projeção inicial wave2 falhou: {err}"))?;
    let proj_policy = WriteMergePolicy::default();

    let vault_key_new = EncryptionKey::from_bytes([19u8; 32]);
    let vault = wave2_fixtures::synthetic_vault("ws-alpha", 4)?;
    let vault_env = vault
        .seal(&key, wave2_fixtures::SYNTHETIC_NOW_ISO)
        .map_err(|err| format!("seal inicial do cofre falhou: {err}"))?;
    let vault_bytes = vault_env
        .to_json_bytes()
        .map_err(|err| format!("serialização inicial do cofre falhou: {err}"))?;

    let pdf_b64 = wave2_fixtures::build_synthetic_pdf_base64(&[
        "Extrato Previdenciario CNIS sintetico QA",
        "Empresa Exemplo Alfa Ltda 01/2024 1.234,56 PEXT",
        "Empresa Exemplo Beta S/A 02/2024 2.345,67",
    ]);
    let xlsx_b64 =
        wave2_fixtures::build_synthetic_xlsx_base64(&wave2_fixtures::default_cnis_xlsx_rows());
    let prev_input = wave2_fixtures::synthetic_previdenciario_input(60);
    let lc142_case = wave2_fixtures::synthetic_lc142_case();

    let creds_json = wave2_fixtures::synthetic_credentials_json(6);
    let diag_json = wave2_fixtures::synthetic_diagnose_json();
    let state_large_json = json!({
        "state": proj_large,
        "revision": revision_text,
        "schemaVersion": 12
    })
    .to_string();

    results.push(measure_ok(
        iterations,
        warmup,
        "core_projection_large",
        || project_state_for_principal(&proj_large, &proj_bob),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "core_projection_merge_large",
        || merge_projected_write(&proj_large, &proj_view.state, &proj_bob, &proj_policy),
    ));
    results.push(measure_ok(iterations, warmup, "vault_seal_bytes", || {
        vault.seal_bytes(&key, wave2_fixtures::SYNTHETIC_NOW_ISO)
    }));
    results.push(measure_ok(iterations, warmup, "vault_open_bytes", || {
        JudicialCredentialVault::open_bytes(&vault_bytes, &key, "ws-alpha")
    }));
    results.push(measure_ok(iterations, warmup, "vault_reencrypt", || {
        reencrypt_credential_envelope(
            &vault_env,
            &key,
            &vault_key_new,
            "ws-alpha",
            "2026-02-01T12:00:00.000Z",
        )
    }));
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_pdf_extract_synthetic",
        || extrair_texto_pdf_base64(&pdf_b64),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_xlsx_parse_synthetic",
        || parse_cnis_xlsx_base64(&xlsx_b64),
    ));
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_previdenciario_build",
        || build_previdenciario_calculation(&prev_input),
    ));
    results.push(measure_ok(iterations, warmup, "calc_lc142_case", || {
        calculate_case(&lc142_case)
    }));
    results.push(measure_ok(
        iterations,
        warmup,
        "ui_parse_credentials",
        || parse_credentials(&creds_json),
    ));
    results.push(measure_ok(iterations, warmup, "ui_parse_diagnose", || {
        parse_collector_diagnose_response(&diag_json)
    }));
    results.push(measure_ok(
        iterations,
        warmup,
        "ui_parse_state_large",
        || parse_state(&state_large_json),
    ));

    if args.json {
        print_json(&args, &results);
    } else {
        print_table(&args, &results);
    }
    Ok(())
}

fn measure<F, R>(iterations: u64, warmup: u64, name: &'static str, mut operation: F) -> BenchResult
where
    F: FnMut() -> R,
{
    for _ in 0..warmup {
        black_box(operation());
    }
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(operation());
    }
    BenchResult {
        name,
        iterations,
        total: started.elapsed(),
    }
}

/// Como [`measure`], mas falha com diagnóstico se a operação devolver `Err`
/// (nenhum benchmark pode cronometrar um caminho de erro mascarado).
fn measure_ok<T, E, F>(
    iterations: u64,
    warmup: u64,
    name: &'static str,
    mut operation: F,
) -> BenchResult
where
    F: FnMut() -> Result<T, E>,
    E: std::fmt::Debug,
{
    fn check<T, E: std::fmt::Debug>(name: &str, result: Result<T, E>) -> T {
        match result {
            Ok(value) => value,
            Err(error) => panic!("qa-bench: {name} devolveu erro: {error:?}"),
        }
    }
    for _ in 0..warmup {
        black_box(check(name, operation()));
    }
    let started = Instant::now();
    for _ in 0..iterations {
        black_box(check(name, operation()));
    }
    BenchResult {
        name,
        iterations,
        total: started.elapsed(),
    }
}

/// Como [`measure`], mas falha se a operação devolver `false`.
fn measure_true<F>(
    iterations: u64,
    warmup: u64,
    name: &'static str,
    mut operation: F,
) -> BenchResult
where
    F: FnMut() -> bool,
{
    for _ in 0..warmup {
        assert!(operation(), "qa-bench: {name} devolveu false");
    }
    let started = Instant::now();
    for _ in 0..iterations {
        assert!(operation(), "qa-bench: {name} devolveu false");
    }
    BenchResult {
        name,
        iterations,
        total: started.elapsed(),
    }
}

fn ns_per_op(result: &BenchResult) -> f64 {
    result.total.as_nanos() as f64 / result.iterations as f64
}

fn format_duration(ns: f64) -> String {
    if ns < 1_000.0 {
        format!("{ns:.1} ns")
    } else if ns < 1_000_000.0 {
        format!("{:.3} µs", ns / 1_000.0)
    } else if ns < 1_000_000_000.0 {
        format!("{:.3} ms", ns / 1_000_000.0)
    } else {
        format!("{:.3} s", ns / 1_000_000_000.0)
    }
}

fn print_table(args: &Args, results: &[BenchResult]) {
    println!(
        "qa-bench (iterações={}, warmup={})",
        args.iterations, args.warmup
    );
    println!(
        "{:<32} {:>10} {:>12} {:>16}",
        "benchmark", "iterações", "total", "por operação"
    );
    for result in results {
        println!(
            "{:<32} {:>10} {:>12} {:>16}",
            result.name,
            result.iterations,
            format_duration(result.total.as_nanos() as f64),
            format_duration(ns_per_op(result))
        );
    }
}

fn print_json(args: &Args, results: &[BenchResult]) {
    print!(
        "{{\"iterations\":{},\"warmup\":{},\"benchmarks\":[",
        args.iterations, args.warmup
    );
    for (index, result) in results.iter().enumerate() {
        let separator = if index + 1 == results.len() { "" } else { "," };
        print!(
            "{{\"name\":\"{}\",\"iterations\":{},\"total_ns\":{},\"ns_per_op\":{:.3}}}{separator}",
            result.name,
            result.iterations,
            result.total.as_nanos(),
            ns_per_op(result)
        );
    }
    println!("]}}");
}
