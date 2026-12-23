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
//! rotação), snapshot cifrado de sessões (`sessions.enc.json`), BER PKCS#12
//! (`inspect_a1_pfx`), fila/documentos cifrados, sidecar read-only + redação,
//! extração sintética de PDF/XLSX, previdenciário/LC 142, parsers de contrato
//! da UI e, na Wave 4, `otpauth-migration` multi-conta, memorial previdenciário
//! HTML CSP-safe, conferência oficial de índices (60 competências), revisão de
//! duplicatas com isolamento privado/workspace e deep-link/sanitização de
//! filename da UI. Sem rede externa e sem dados reais.

#![forbid(unsafe_code)]

use std::hint::black_box;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use atrium_calculos::calendar as calc_calendar;
use atrium_calculos::cnis_pdf::extrair_texto_pdf_base64;
use atrium_calculos::cnis_planilha::parse_cnis_xlsx_base64;
use atrium_calculos::conferencia_indices::conferir_indices_oficiais;
use atrium_calculos::lc142::calculate_case;
use atrium_calculos::memorial::{gerar_memorial_previdenciario, renderizar_memorial_html};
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
use atrium_core::task_duplicate_review::plan_task_duplicate_candidate_pairs;
use atrium_judicial::a1::inspect_a1_pfx;
use atrium_judicial::datajud::parse_datajud_record;
use atrium_judicial::djen::parse_djen_item;
use atrium_judicial::http::{HttpClient, HttpRequest, HttpResponse, TransportError};
use atrium_judicial::sidecar::{
    collect_domicilio_via_sidecar_read_only, validate_pje_sidecar_read_only_request,
    DomicilioSidecarCollectOptions, LoopbackSidecarClient, SidecarConfig,
};
use atrium_qa::{wave2_fixtures, wave3_fixtures, wave4_fixtures, DeterministicRng, StaticFixture};
use atrium_security::judicial_credentials::{
    reencrypt_credential_envelope, JudicialCredentialVault,
};
use atrium_security::otpauth_migration::{
    parse_otpauth_migration_payload, select_migration_entry_by_index,
};
use atrium_security::{
    consume_recovery_code, create_encrypted_backup, decrypt_bytes, decrypt_encrypted_backup,
    encrypt_bytes, etag_matches, generate_recovery_codes, generate_totp, generate_totp_secret,
    hash_recovery_code, open_sessions_snapshot_bytes, principal_tag, random_token_base64url,
    seal_sessions_snapshot_bytes, sha256_hex, state_etag, totp_counter_at, verify_totp,
    BackupMetadata, EncryptedBackup, EncryptionKey, LoginAttempts, NewSession, Revision,
    SessionStore,
};
use atrium_server::ports::{SchemaVersionValidator, StateValidationError, StateValidator};
use atrium_server::static_files::{resolve_static_file, StaticResolution};
use atrium_storage::migrations::run_state_migrations;
use atrium_storage::workspace::WorkspacePaths;
use atrium_storage::{
    CollectorPortal, CollectorQueueStore, DocumentsStore, EnqueueJobRequest, PutDocumentInput,
    RunMetrics, VisibilityScope,
};
use atrium_ui::api::{
    parse_collector_diagnose_response, parse_credentials, parse_state, sanitize_memorial_filename,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{parse_deep_link, App, Screen};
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
    ensure(
        find_dangerous_key(&sanitize_value(&messy_state), "").is_none(),
        "sanitize_value precisa remover as chaves perigosas da fixture",
    )?;
    ensure(
        find_dangerous_key(&sanitize_state(&messy_state), "").is_none(),
        "sanitize_state precisa remover as chaves perigosas da fixture",
    )?;
    ensure(
        sanitize_state(&sanitize_state(&messy_state)) == sanitize_state(&messy_state),
        "sanitize_state precisa ser idempotente na fixture",
    )?;
    ensure(
        pending_publications_for(&privacy_state, &ana, &[], 0) == 1,
        "ana só enxerga a própria publicação particular",
    )?;
    ensure(
        can_access_publication(&ana, &privacy_publication, &[], &[], 0),
        "ana deve acessar própria publicação particular",
    )?;
    ensure(
        !search_state(&searchable_state, "cliente", &search_options).is_empty(),
        "busca precisa encontrar o cliente sintético",
    )?;
    ensure(
        core_cnj::describe(cnj_text).is_some(),
        "CNJ da fixture precisa descrever",
    )?;
    ensure(
        core_cnj::format_cnj(cnj_text) == cnj_text,
        "format_cnj deve preservar CNJ formatado",
    )?;
    ensure(
        calc_calendar::add_days("2026-01-30", 45).is_ok(),
        "add_days da fixture falhou",
    )?;
    ensure(
        calc_calendar::derive_publication_date("2026-01-02")
            .published_at
            .is_some(),
        "derive_publication_date da fixture falhou",
    )?;
    ensure(
        fator_previdenciario("feminino", 60.0, 360, Some("24")).is_ok(),
        "fator_previdenciario da fixture falhou",
    )?;
    ensure(
        WorkspacePaths::resolve(&workspace_dir, "ws-default").is_ok(),
        "WorkspacePaths::resolve falhou",
    )?;
    ensure(
        run_state_migrations(&valid_state, "3.5.1", "2026-01-01T00:00:00.000Z").is_ok(),
        "run_state_migrations falhou",
    )?;
    ensure(
        decrypt_encrypted_backup(&key, &backup, Some("ws-default")).is_ok(),
        "decrypt_encrypted_backup falhou",
    )?;
    ensure(
        EncryptedBackup::parse_json(&backup_json).is_ok(),
        "EncryptedBackup::parse_json falhou",
    )?;
    ensure(
        parse_djen_item(&djen_item).is_ok(),
        "parse_djen_item falhou",
    )?;
    ensure(
        parse_datajud_record(&datajud_record, None).is_ok(),
        "parse_datajud_record falhou",
    )?;
    ensure(
        render_app(&ui_app).contains("Visão geral"),
        "render_app precisa conter Visão geral",
    )?;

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
    )?);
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
    )?);
    results.push(measure_true(
        iterations,
        warmup,
        "core_privacy_pending_count",
        || pending_publications_for(&privacy_state, &ana, &[], 0) == 1,
    )?);
    results.push(measure_true(
        iterations,
        warmup,
        "core_privacy_can_access_private",
        || can_access_publication(&ana, &privacy_publication, &[], &[], 0),
    )?);
    results.push(measure_true(
        iterations,
        warmup,
        "core_search_state",
        || !search_state(&searchable_state, "cliente", &search_options).is_empty(),
    )?);
    results.push(measure_true(
        iterations,
        warmup,
        "core_cnj_describe",
        || core_cnj::describe(cnj_text).is_some(),
    )?);
    results.push(measure(iterations, warmup, "core_cnj_format", || {
        core_cnj::format_cnj(cnj_text)
    }));
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_calendar_add_days",
        || calc_calendar::add_days("2026-01-30", 45),
    )?);
    results.push(measure_true(
        iterations,
        warmup,
        "calc_publication_derive",
        || {
            calc_calendar::derive_publication_date("2026-01-02")
                .published_at
                .is_some()
        },
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_fator_previdenciario",
        || fator_previdenciario("feminino", 60.0, 360, Some("24")),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_workspace_resolve",
        || WorkspacePaths::resolve(&workspace_dir, "ws-default"),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_migration_noop",
        || run_state_migrations(&valid_state, "3.5.1", "2026-01-01T00:00:00.000Z"),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_backup_decrypt_1kib",
        || decrypt_encrypted_backup(&key, &backup, Some("ws-default")),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "storage_backup_parse_json",
        || EncryptedBackup::parse_json(&backup_json),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "judicial_djen_parse_item",
        || parse_djen_item(&djen_item),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "judicial_datajud_parse_record",
        || parse_datajud_record(&datajud_record, None),
    )?);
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

    // Pré-validação semântica das fixtures Wave 2 (REV-QA-WAVE2 S-1).
    ensure(
        parse_credentials(&creds_json)
            .map(|list| list.len() == 6)
            .unwrap_or(false),
        "creds_json deve desserializar 6 credenciais",
    )?;
    ensure(
        extrair_texto_pdf_base64(&pdf_b64)
            .map(|doc| !doc.texto.is_empty())
            .unwrap_or(false),
        "pdf_b64 deve extrair texto não vazio",
    )?;
    ensure(
        parse_cnis_xlsx_base64(&xlsx_b64)
            .map(|plan| plan.resumo.competencias == 3)
            .unwrap_or(false),
        "xlsx_b64 deve extrair 3 competências",
    )?;
    ensure(
        parse_state(&state_large_json)
            .map(|st| st.summary.processes == 81)
            .unwrap_or(false),
        "state_large_json deve conter 81 processos",
    )?;

    results.push(measure_ok(
        iterations,
        warmup,
        "core_projection_large",
        || project_state_for_principal(&proj_large, &proj_bob),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "core_projection_merge_large",
        || merge_projected_write(&proj_large, &proj_view.state, &proj_bob, &proj_policy),
    )?);
    results.push(measure_ok(iterations, warmup, "vault_seal_bytes", || {
        vault.seal_bytes(&key, wave2_fixtures::SYNTHETIC_NOW_ISO)
    })?);
    results.push(measure_ok(iterations, warmup, "vault_open_bytes", || {
        JudicialCredentialVault::open_bytes(&vault_bytes, &key, "ws-alpha")
    })?);
    results.push(measure_ok(iterations, warmup, "vault_reencrypt", || {
        reencrypt_credential_envelope(
            &vault_env,
            &key,
            &vault_key_new,
            "ws-alpha",
            "2026-02-01T12:00:00.000Z",
        )
    })?);
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_pdf_extract_synthetic",
        || extrair_texto_pdf_base64(&pdf_b64),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_xlsx_parse_synthetic",
        || parse_cnis_xlsx_base64(&xlsx_b64),
    )?);
    results.push(measure_ok(
        iterations,
        warmup,
        "calc_previdenciario_build",
        || build_previdenciario_calculation(&prev_input),
    )?);
    results.push(measure_ok(iterations, warmup, "calc_lc142_case", || {
        calculate_case(&lc142_case)
    })?);
    results.push(measure_ok(
        iterations,
        warmup,
        "ui_parse_credentials",
        || parse_credentials(&creds_json),
    )?);
    results.push(measure_ok(iterations, warmup, "ui_parse_diagnose", || {
        parse_collector_diagnose_response(&diag_json)
    })?);
    results.push(measure_ok(
        iterations,
        warmup,
        "ui_parse_state_large",
        || parse_state(&state_large_json),
    )?);

    // --- Frente QA Wave 3: BER PKCS#12, fila/docs cifrados, sidecar+redação e sessions.enc.json ---
    let der_nomac =
        wave3_fixtures::generate_synthetic_der_pfx(wave3_fixtures::SYNTHETIC_PFX_PASSWORD, true)?;
    let ber_pfx = wave3_fixtures::reencode_pfx_der_to_ber(&der_nomac, 32, true)?;
    ensure(
        ber_pfx.windows(3).any(|w| w == [0x24, 0x80, 0x04]),
        "ber_pfx sintético precisa conter OCTET STRING construído chunked (0x24 0x80 0x04)",
    )?;
    ensure(
        ber_pfx.windows(3).any(|w| w == [0xa0, 0x80, 0x04]),
        "ber_pfx sintético precisa conter [0] implícito construído chunked (0xa0 0x80 0x04)",
    )?;
    ensure(
        inspect_a1_pfx(
            &ber_pfx,
            wave3_fixtures::SYNTHETIC_PFX_PASSWORD,
            wave3_fixtures::WAVE3_NOW_SECS,
        )
        .is_ok(),
        "ber_pfx sintético (0x24/0xa0) deve validar em inspect_a1_pfx",
    )?;

    let w3_dir = std::env::temp_dir().join(format!("atrium-qa-bench-w3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&w3_dir);
    let bench_res = (|| -> Result<(), String> {
        let queue = CollectorQueueStore::for_workspace(
            &w3_dir,
            "ws-bench",
            EncryptionKey::from_bytes([7u8; 32]),
        )
        .map_err(|e| format!("queue bench init falhou: {e}"))?;
        let docs = DocumentsStore::for_workspace(
            &w3_dir,
            "ws-bench",
            EncryptionKey::from_bytes([7u8; 32]),
        )
        .map_err(|e| format!("docs bench init falhou: {e}"))?;
        let doc_bytes = vec![0x5Au8; 4096];

        let sidecar_tok = "tok-bench-sidecar-secret-11";
        let bearer_tok = "bearer-bench-secret-22";
        let tenant_tok = "tenant-bench-secret-33";
        let session_body = json!({
            "accessToken": bearer_tok,
            "tenantId": tenant_tok,
            "expiresIn": 900
        })
        .to_string();
        let mock_sidecar = BenchMockSidecar::start(session_body)?;
        let sidecar_cfg = SidecarConfig::new(&mock_sidecar.origin, sidecar_tok)
            .map_err(|e| format!("sidecar cfg bench falhou: {e}"))?;
        let sidecar_client = LoopbackSidecarClient::new(sidecar_cfg)
            .map_err(|e| format!("sidecar client bench falhou: {e}"))?;
        let mock_dom_api = BenchMockHttpClient {
            body: wave3_fixtures::synthetic_domicilio_items_with_secrets(&[
                sidecar_tok,
                bearer_tok,
                tenant_tok,
            ])
            .to_string(),
        };

        let mut sessions = SessionStore::new();
        let created = sessions
            .create(
                NewSession {
                    user_id: "u-bench-1".to_string(),
                    username: "bench_user".to_string(),
                    role: "owner".to_string(),
                    office_role_id: "owner".to_string(),
                    workspace_id: "ws-bench".to_string(),
                    permissions: vec!["state.read".to_string(), "state.write".to_string()],
                    is_principal: true,
                    team_ids: Vec::new(),
                    mfa_verified: true,
                    trusted_device: false,
                },
                wave3_fixtures::WAVE3_NOW_MS as u64,
            )
            .map_err(|e| format!("sessão inicial bench falhou: {e}"))?;
        let _ = created;
        let snap_bytes = seal_sessions_snapshot_bytes(
            &key,
            "ws-bench",
            &sessions,
            &[],
            wave3_fixtures::WAVE3_NOW_MS as u64,
        )
        .map_err(|e| format!("seal snapshot inicial bench falhou: {e}"))?;
        ensure(
            open_sessions_snapshot_bytes(
                &snap_bytes,
                &key,
                "ws-bench",
                wave3_fixtures::WAVE3_NOW_MS as u64,
            )
            .is_ok(),
            "snapshot inicial bench precisa abrir",
        )?;

        results.push(measure_ok(
            iterations,
            warmup,
            "judicial_inspect_a1_pfx_ber",
            || {
                inspect_a1_pfx(
                    &ber_pfx,
                    wave3_fixtures::SYNTHETIC_PFX_PASSWORD,
                    wave3_fixtures::WAVE3_NOW_SECS,
                )
            },
        )?);

        let mut q_seq = 0i64;
        results.push(measure_ok(
            iterations,
            warmup,
            "storage_queue_cycle",
            || {
                let now = wave3_fixtures::WAVE3_NOW_MS + q_seq * 10;
                q_seq += 1;
                let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
                req.term_id = Some("bench-term".to_string());
                let job = queue.enqueue_job(&req, now)?;
                let claimed = queue
                    .claim_next_due_job("bench-w", Some(CollectorPortal::Djen), Some(30_000), now)?
                    .ok_or_else(|| "claim retornou None".to_string())
                    .map_err(atrium_storage::StorageError::InvalidState)?;
                queue.complete_job(
                    &job.job_id,
                    claimed.lease_token(),
                    RunMetrics {
                        items_fetched: 5,
                        items_ingested: 5,
                        http_status: Some(200),
                        advance_watermark_to_ms: Some(now),
                    },
                    now + 1,
                )?;
                queue.prune_completed(now + 2, now + 2)
            },
        )?);

        results.push(measure_ok(
            iterations,
            warmup,
            "storage_docs_put_get_enc",
            || {
                docs.put(
                    PutDocumentInput {
                        id: "doc-bench-01",
                        process_id: Some("proc-bench"),
                        title: "Documento Sintético Bench",
                        mime_type: "application/pdf",
                        visibility_scope: VisibilityScope::Workspace,
                        owner_user_id: None,
                        bytes: &doc_bytes,
                    },
                    wave3_fixtures::WAVE3_NOW_MS,
                )?;
                docs.get("doc-bench-01")?
                    .ok_or_else(|| "doc-bench-01 ausente após put".to_string())
                    .map_err(atrium_storage::StorageError::InvalidState)
            },
        )?);

        let allowed_dom_origins = vec!["http://127.0.0.1:9999".to_string()];
        // Pré-validação semântica (REV-QA-WAVE3 S-2): confirma que o sidecar retorna e normaliza itens.
        let dom_warmup = collect_domicilio_via_sidecar_read_only(
            &sidecar_client,
            &mock_dom_api,
            &DomicilioSidecarCollectOptions {
                session_path: None,
                api_base_url: "http://127.0.0.1:9999/api/v1/comunicacao",
                allowed_origins: &allowed_dom_origins,
                allow_loopback_http_for_tests: true,
                uf_oab: "RS",
                numero_oab: "000001",
                data_inicio: "2026-01-25",
                data_fim: "2026-01-31",
                max_pages: 1,
                collected_at: "2026-01-31T12:00:00.000Z",
                now_unix: wave3_fixtures::WAVE3_NOW_SECS as u64,
                max_session_ttl_secs: Some(900),
            },
        )
        .map_err(|e| format!("pré-validação Domicílio falhou: {e}"))?;
        ensure(
            !dom_warmup.items.is_empty() && !dom_warmup.normalized.intimations.is_empty(),
            "pré-validação Domicílio precisa retornar itens e intimações normalizadas",
        )?;
        results.push(measure_ok(
            iterations,
            warmup,
            "judicial_sidecar_guard_redact",
            || {
                let _ = validate_pje_sidecar_read_only_request(
                    "pje-trt4-1g",
                    "expedientes",
                    "GET",
                    Some("pagina=1"),
                    "",
                )?;
                collect_domicilio_via_sidecar_read_only(
                    &sidecar_client,
                    &mock_dom_api,
                    &DomicilioSidecarCollectOptions {
                        session_path: None,
                        api_base_url: "http://127.0.0.1:9999/api/v1/comunicacao",
                        allowed_origins: &allowed_dom_origins,
                        allow_loopback_http_for_tests: true,
                        uf_oab: "RS",
                        numero_oab: "000001",
                        data_inicio: "2026-01-25",
                        data_fim: "2026-01-31",
                        max_pages: 1,
                        collected_at: "2026-01-31T12:00:00.000Z",
                        now_unix: wave3_fixtures::WAVE3_NOW_SECS as u64,
                        max_session_ttl_secs: Some(900),
                    },
                )
            },
        )?);

        results.push(measure_ok(
            iterations,
            warmup,
            "security_sessions_seal_open",
            || {
                let sealed = seal_sessions_snapshot_bytes(
                    &key,
                    "ws-bench",
                    &sessions,
                    &[],
                    wave3_fixtures::WAVE3_NOW_MS as u64,
                )?;
                open_sessions_snapshot_bytes(
                    &sealed,
                    &key,
                    "ws-bench",
                    wave3_fixtures::WAVE3_NOW_MS as u64,
                )
            },
        )?);
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&w3_dir);
    bench_res?;

    // --- Frente QA Wave 4: otpauth-migration, memorial HTML, conferência 60m, duplicatas e UI Wave 5 ---
    let mut mig_rng = DeterministicRng::new(2026);
    let mig_entries = wave4_fixtures::synthetic_migration_entries(&mut mig_rng, 8);
    let mig_raw = wave4_fixtures::encode_migration_payload(&mig_entries, 1, 1, 0, 42);
    let mig_uri = wave4_fixtures::encode_migration_uri(&mig_raw, false, true);
    let mig_pre = parse_otpauth_migration_payload(&mig_uri)
        .map_err(|e| format!("pré-validação otpauth-migration falhou: {e}"))?;
    ensure(
        mig_pre.entries().len() == 8,
        "pré-validação otpauth-migration precisa retornar 8 contas",
    )?;
    results.push(measure_ok(
        iterations,
        warmup,
        "security_parse_otpauth_migration_multi",
        || {
            let parsed = parse_otpauth_migration_payload(&mig_uri)?;
            let selected = select_migration_entry_by_index(parsed.entries(), 5)?;
            Ok::<usize, atrium_security::SecurityError>(selected.secret_base32().len())
        },
    )?);

    let (mem_prev, mem_fator) = wave4_fixtures::synthetic_prev_and_fator_corrigido(36, "feminino")?;
    let mem_opcoes = wave4_fixtures::synthetic_memorial_opcoes("Bench Sintético", 512_000);
    let mem_pre = gerar_memorial_previdenciario(&mem_prev, Some(&mem_fator), &mem_opcoes)
        .map_err(|e| format!("pré-validação memorial falhou: {e}"))?;
    ensure(
        mem_pre.total_linhas_originais >= 36,
        "pré-validação memorial 36m precisa construir tabela de >= 36 linhas",
    )?;
    let mem_html_pre = renderizar_memorial_html(&mem_pre, &mem_opcoes)
        .map_err(|e| format!("pré-validação HTML do memorial falhou: {e}"))?;
    ensure(
        mem_html_pre.contains("script-src 'none'"),
        "pré-validação HTML do memorial precisa conter CSP script-src 'none'",
    )?;
    results.push(measure_ok(
        iterations,
        warmup,
        "calculos_memorial_previdenciario_html",
        || {
            let memorial = gerar_memorial_previdenciario(&mem_prev, Some(&mem_fator), &mem_opcoes)?;
            renderizar_memorial_html(&memorial, &mem_opcoes)
        },
    )?);

    let (conf_calc, conf_table, conf_opts) = wave4_fixtures::synthetic_conferencia_series(60)?;
    let conf_pre = conferir_indices_oficiais(&conf_calc, &conf_table, &conf_opts)
        .map_err(|e| format!("pré-validação conferência 60m falhou: {e}"))?;
    ensure(
        conf_pre.fontes.len() == 1 && conf_pre.fontes[0].status == "confere",
        "pré-validação conferência 60m precisa confirmar status 'confere'",
    )?;
    results.push(measure_ok(
        iterations,
        warmup,
        "calculos_conferencia_indices_60m",
        || conferir_indices_oficiais(&conf_calc, &conf_table, &conf_opts),
    )?);

    let (dup_state, dup_pubs) = wave4_fixtures::synthetic_duplicate_review_batch(4);
    let pub_by_id: std::collections::BTreeMap<&str, &Publicacao> =
        dup_pubs.iter().map(|p| (p.id.as_str(), p)).collect();
    let resolve_pub = |task: &atrium_core::entities::Tarefa| -> Option<&Publicacao> {
        task.intimation_id
            .as_deref()
            .and_then(|id| pub_by_id.get(id).copied())
    };
    let dup_pre =
        plan_task_duplicate_candidate_pairs(&dup_state.tasks, Some(&resolve_pub), None, 100);
    ensure(
        dup_pre.pairs.len() >= 5,
        "pré-validação duplicate_review precisa retornar pares isolados dos 5 baldes",
    )?;
    results.push(measure_true(
        iterations,
        warmup,
        "core_task_duplicate_review_batch",
        || {
            let plan = plan_task_duplicate_candidate_pairs(
                &dup_state.tasks,
                Some(&resolve_pub),
                None,
                100,
            );
            !plan.pairs.is_empty()
        },
    )?);

    let bench_query = "?screen=acesso&tab=admin";
    let bench_filename = "../../relatorio_final <x>..memorial.htm";
    ensure(
        parse_deep_link(bench_query).is_some()
            && sanitize_memorial_filename(bench_filename).ends_with(".html"),
        "pré-validação UI Wave 5 deep-link/filename falhou",
    )?;
    results.push(measure_true(
        iterations,
        warmup,
        "ui_wave5_deeplink_and_filename_sanitize",
        || {
            let parsed = parse_deep_link(bench_query);
            let safe = sanitize_memorial_filename(bench_filename);
            parsed.is_some() && safe.ends_with(".html")
        },
    )?);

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

fn ensure(condition: bool, message: &str) -> Result<(), String> {
    if condition {
        Ok(())
    } else {
        Err(message.to_string())
    }
}

struct BenchMockSidecar {
    origin: String,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl BenchMockSidecar {
    fn start(session_body: String) -> Result<Self, String> {
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind loopback bench: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("nonblocking bench: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr bench: {e}"))?;
        let origin = format!("http://{addr}");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        if stream.read(&mut buf).unwrap_or(0) == 0 {
                            continue;
                        }
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{session_body}",
                            session_body.len()
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            origin,
            stop,
            handle: Some(handle),
        })
    }
}

impl Drop for BenchMockSidecar {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct BenchMockHttpClient {
    body: String,
}

impl HttpClient for BenchMockHttpClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        Ok(HttpResponse {
            status: 200,
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body: self.body.clone(),
            final_url: Some(request.url.clone()),
            hops: 0,
        })
    }

    fn execute_no_redirect(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute(request)
    }

    fn transport_id(&self) -> &str {
        "qa-bench-mock"
    }
}

/// Como [`measure`], mas propaga erro se a operação devolver `Err` (zero `panic!`,
/// e nenhum benchmark pode cronometrar um caminho de erro mascarado).
fn measure_ok<T, E, F>(
    iterations: u64,
    warmup: u64,
    name: &'static str,
    mut operation: F,
) -> Result<BenchResult, String>
where
    F: FnMut() -> Result<T, E>,
    E: std::fmt::Debug,
{
    for _ in 0..warmup {
        let value =
            operation().map_err(|error| format!("{name} devolveu erro no warmup: {error:?}"))?;
        black_box(value);
    }
    let started = Instant::now();
    for _ in 0..iterations {
        let value =
            operation().map_err(|error| format!("{name} devolveu erro na medição: {error:?}"))?;
        black_box(value);
    }
    Ok(BenchResult {
        name,
        iterations,
        total: started.elapsed(),
    })
}

/// Como [`measure`], mas propaga erro se a operação devolver `false`.
fn measure_true<F>(
    iterations: u64,
    warmup: u64,
    name: &'static str,
    mut operation: F,
) -> Result<BenchResult, String>
where
    F: FnMut() -> bool,
{
    for _ in 0..warmup {
        if !operation() {
            return Err(format!("{name} devolveu false no warmup"));
        }
    }
    let started = Instant::now();
    for _ in 0..iterations {
        if !operation() {
            return Err(format!("{name} devolveu false na medição"));
        }
    }
    Ok(BenchResult {
        name,
        iterations,
        total: started.elapsed(),
    })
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
