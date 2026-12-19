//! Harness de fuzz determinístico (sem `libfuzzer`).
//!
//! Uso:
//! ```text
//! cargo run -p atrium-qa --bin qa-fuzz -- --iterations 1000 --seed 1
//! ```
//!
//! Cada iteração gera uma entrada sintética a partir de um RNG determinístico
//! e verifica invariantes de vinte seções:
//!
//! - `aes-gcm/json`: roundtrip AES-256-GCM, determinismo de nonce explícito,
//!   unicidade de nonce de produção, rejeição de payload adulterado/truncado e
//!   parsing/decrypt de envelopes JSON arbitrários sem pânico;
//! - `static-path`: resolução de estáticos do servidor com caminhos
//!   adversariais (`..`, `%2e`, `%2f`, backslash, NUL, segmentos ocultos,
//!   extensões sensíveis, caminhos longos) nunca sai da raiz/allowlist;
//! - `tokens-schema`: revisões/ETags/base64url e validação de schema
//!   (`schemaVersion` > 12 deve virar `FutureSchema`);
//! - `core-json`: CNJ com texto arbitrário, sanitização/validação de estado JSON
//!   arbitrário (schema futuro recusado, nenhuma chave perigosa sobrevive),
//!   mascaramento de segredo e busca determinística;
//! - `storage-backup`: nomes de workspace/arquivo e JSON arbitrários,
//!   cria/decifra/adultera backup, migração sempre produzindo schema 12 válido;
//! - `calculos-parse`: decimal parse/format roundtrip, calendário e fator
//!   previdenciário (alfa por sexo, sem acréscimo de 5 anos);
//! - `judicial-parsers`: parsers/normalizadores judiciais (texto/HTML/JSON,
//!   CNJ, datas, DJEN, DataJud, eproc, Domicílio, PJe) sem pânico; Domicílio
//!   nunca converte ciência em prazo; guard PJe nega POST mutante;
//! - `ui-render`: renderização de todas as telas (`all()` + `extras()`) com
//!   texto arbitrário escapado, NEW_INSTALL como sucesso e nenhum `<script>`
//!   injetado;
//! - `core-projection`: isolamento multi-principal, validade sob
//!   `validate_state`, roundtrip preservando ocultos e recusa fail-closed de
//!   colisão de ID oculto (injeção financeira e remoção de auditoria ficam em
//!   `tests/projection_props.rs`);
//! - `security-vault`: parsing de `otpauth://`, payloads de QR, abertura
//!   adversarial de cofre/registro, selagem, isolamento de workspace e rotação
//!   (redação `Debug`/`Display`/`Serialize` fica em `tests/vault_props.rs`);
//! - `calculos-wave2`: PDF texto base64, XLSX base64, Fábrica/CNIS sem pânico
//!   e roundtrips sintéticos válidos;
//! - `ui-contracts`: `CredentialMetadata`, `PublicationDto`, QR data URL
//!   estrita, `parse_totp_verify_response`, diagnóstico e ETag/409 sem pânico;
//! - `judicial-ber-pfx`: envelopes BER PKCS#12 adversariais (indefinido `0x80`,
//!   `0x24`/`0xa0`, EOC faltando/extra, profundidade excessiva) em
//!   `inspect_a1_pfx` sem pânico e sem vazamento de senha;
//! - `judicial-sidecar`: validação loopback de URLs/origens e guarda read-only
//!   PJe (`%25`, NFD, camelCase, snake_case, `%00`, traversal, verbos mutantes);
//! - `storage-wave3`: entradas adversariais em `WorkspaceRegistry`,
//!   `CollectorQueueStore`, `DocumentsStore` e `CommunicationsStore` sem pânico
//!   e com roundtrip/redação em diretório temporário isolado;
//! - `ui-wave3-contracts`: parsers Wave 3 da UI (`parse_mfa_*`, `parse_step_up_*`,
//!   `parse_password_change_response`, `parse_admin_*`, `parse_ownership_transfer_response`,
//!   `parse_cnis_import_response`) sem pânico e com recusa fail-closed de `ok: false`;
//! - `otpauth-migration`: URIs `otpauth-migration://offline?data=...` válidas
//!   (round-trip multi-conta com segredo idêntico) e adversariais/malformadas
//!   (varint 11+, wire types 3/4/6/7, campo 0, limites, HOTP/MD5/SHA256/8 dígitos,
//!   controles em `data=`), validando zero pânico e ausência de vazamento de segredo;
//! - `calculos-memorial-xss`: memoriais HTML CSP-safe (`script-src 'none'`, tags
//!   seguras, determinismo e limite `max_bytes_html`), `format_br_decimal_str` (sem
//!   `+.` nem `-0` espúrio) e `conferencia_indices` (lacunas e fator zero);
//! - `core-tasks-wave4`: `task_assignees` (normalização/dedup sem pânico),
//!   `task_context_brief` (sigilo sob `segredoJustica`/`nivelSigilo`),
//!   `task_duplicate_review` (isolamento privado/workspace + coerência de auditoria)
//!   e projeção da chave legada `"publications"`;
//! - `ui-wave5-deeplink`: `parse_deep_link`/`format_deep_link_query` fail-closed,
//!   `sanitize_memorial_filename` (`[a-zA-Z0-9._-]`, `.html`, sem traversal) e
//!   parsers JSON Wave 5 (`memorial`, `inspect-qr`, `audit`) recusando `ok: false`.
//!
//! Em falha ou pânico o harness imprime seed, iteração, seção, entrada e
//! motivo, e sai com código diferente de zero. O resumo final inclui
//! contadores de cobertura que provam que as invariantes condicionais foram
//! alcançadas.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::process::ExitCode;

use atrium_calculos::calendar as calc_calendar;
use atrium_calculos::cnis_extrato::parse_cnis_extrato;
use atrium_calculos::cnis_oficial::{map_fabrica_cnis_result, normalize_fabrica_date};
use atrium_calculos::cnis_pdf::{
    analisar_pdf_cnis_base64_com_opcoes, extrair_texto_pdf_base64_com_opcoes, OpcoesExtracaoPdf,
};
use atrium_calculos::cnis_planilha::{
    competencia_de_celula, parse_cnis_xlsx_base64, valor_de_celula,
};
use atrium_calculos::cnis_xlsx::matriz_de_base64;
use atrium_calculos::conferencia_indices::{
    conferir_indices_oficiais, detectar_lacunas_competencia, ConferenciaOpcoes,
};
use atrium_calculos::decimal as calc_decimal;
use atrium_calculos::fabrica::{describe_fabrica_error, read_fabrica_envelope};
use atrium_calculos::memorial::{
    format_br_decimal_str, gerar_memorial_previdenciario, renderizar_memorial_html,
};
use atrium_calculos::retorno::fator_previdenciario;
use atrium_core::cnj as core_cnj;
use atrium_core::privacy::{mask_secret_value, SEGREDO_PLACEHOLDER};
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, AccessMode, PrincipalContext,
    PrincipalRole, ProjectionError, WriteMergePolicy, FINANCE_COLLECTIONS,
    SECRETARY_RESTRICTED_COLLECTIONS,
};
use atrium_core::search::{search_state, SearchOptions};
use atrium_core::state::{
    find_dangerous_key, sanitize_state, sanitize_value, validate_state, CURRENT_SCHEMA_VERSION,
};
use atrium_core::task_assignees::{
    build_member_index, normalize_member_key, resolve_task_assignees, MAX_TASK_FOLLOWERS,
};
use atrium_core::task_context_brief::{build_task_context_block, build_task_context_lines};
use atrium_core::task_duplicate_review::{
    apply_task_group_consolidation, plan_task_duplicate_candidate_pairs, tasks_share_isolated_scope,
};
use atrium_core::{AppState, CoreError};
use atrium_judicial::a1::inspect_a1_pfx;
use atrium_judicial::sidecar::{
    is_loopback_host, validate_loopback_sidecar_url, validate_pje_sidecar_read_only_request,
    SidecarConfig,
};
use atrium_judicial::{
    cnj as jud_cnj, datajud, dates as jud_dates, djen, domicilio, eproc, pje, secrecy,
    text as jud_text,
};
use atrium_qa::{
    corpus, wave2_fixtures, wave3_fixtures, wave4_fixtures, DeterministicRng, StaticFixture,
};
use atrium_security::judicial_credentials::{
    open_credential_record_bytes, parse_otpauth_uri, reencrypt_credential_envelope,
    JudicialCredentialVault, TotpCredential,
};
use atrium_security::otpauth_migration::{
    parse_otpauth_migration_payload, select_migration_entry_by_index,
};
use atrium_security::{
    base32_encode, base64_decode, base64_encode, base64url_decode, base64url_encode,
    create_encrypted_backup, decrypt_bytes, decrypt_encrypted_backup, encrypt_bytes,
    encrypt_with_nonce, etag_matches, principal_tag, state_etag, AesGcmPayload, BackupMetadata,
    EncryptedBackup, EncryptionKey, LegacyTenantStateEnvelope, Revision, SecurityError,
    StateEnvelope, VersionedEnvelope,
};
use atrium_server::ports::{SchemaVersionValidator, StateValidationError, StateValidator};
use atrium_storage::migrations::run_state_migrations;
use atrium_storage::workspace::{validate_file_name, validate_workspace_id, WorkspacePaths};
use atrium_storage::{
    validate_document_id, validate_registry_workspace_id, CollectorPortal, CollectorQueueStore,
    CommunicationSource, CommunicationsStore, DocumentsStore, EnqueueJobRequest, NewCommunication,
    PutDocumentInput, VisibilityScope, WorkspaceRegistry,
};
use atrium_ui::api::{
    map_state_mutation_error, parse_admin_invite_revoke_response, parse_admin_invites,
    parse_admin_user_mutation_response, parse_admin_users, parse_calculation_memorial_response,
    parse_cnis_import_response, parse_collector_diagnose_response, parse_create_invite_response,
    parse_credential_audit_response, parse_credentials, parse_mfa_disable_response,
    parse_mfa_enroll_response, parse_mfa_rotate_response, parse_mfa_verify_response,
    parse_ownership_transfer_response, parse_password_change_response, parse_qr_inspect_response,
    parse_revoke_trusted_device, parse_step_up_response, parse_totp_verify_response,
    sanitize_memorial_filename, sanitize_qr_data_url, CredentialMetadata, PublicationDto,
    StateSummary,
};
use atrium_ui::render::{escape_html, render_app};
use atrium_ui::state::{
    format_deep_link_query, parse_deep_link, AccountTab, App, LoadState, Screen, Theme,
};
use serde_json::{json, Value};

const SECTION_NAMES: [&str; 20] = [
    "aes-gcm/json",
    "static-path",
    "tokens-schema",
    "core-json",
    "storage-backup",
    "calculos-parse",
    "judicial-parsers",
    "ui-render",
    "core-projection",
    "security-vault",
    "calculos-wave2",
    "ui-contracts",
    "judicial-ber-pfx",
    "judicial-sidecar",
    "storage-wave3",
    "ui-wave3-contracts",
    "otpauth-migration",
    "calculos-memorial-xss",
    "core-tasks-wave4",
    "ui-wave5-deeplink",
];

/// Entrada sintética de uma iteração, com `Debug` para o relatório de falha.
#[derive(Debug, Clone)]
enum FuzzCase {
    AesGcm {
        key: [u8; 32],
        nonce: [u8; 12],
        plaintext: Vec<u8>,
        json_text: String,
    },
    StaticPath {
        raw: String,
    },
    TokensSchema {
        text: String,
        principal: String,
        schema: Value,
    },
    CoreJson {
        json_text: String,
        query: String,
    },
    StorageBackup {
        key: [u8; 32],
        state_text: String,
        tamper_index: usize,
        workspace_id: String,
        file_name: String,
    },
    CalculosParse {
        text: String,
        other: String,
        days: i64,
        sexo: String,
        expectativa: String,
    },
    JudicialParsers {
        text: String,
        html: String,
        json: Value,
        pje_method_index: usize,
    },
    UiRender {
        text: String,
        screen_index: usize,
        dark: bool,
    },
    CoreProjection {
        role_index: usize,
        shadow: bool,
        edit_suffix: String,
    },
    SecurityVault {
        key_a: [u8; 32],
        key_b: [u8; 32],
        otpauth_input: String,
        raw_envelope: Vec<u8>,
    },
    CalculosWave2 {
        pdf_b64: String,
        xlsx_b64: String,
        fabrica_json: Value,
        text: String,
    },
    UiContracts {
        json_text: String,
        qr_url: String,
        status: u16,
    },
    JudicialBerPfx {
        bytes: Vec<u8>,
        password: String,
    },
    JudicialSidecar {
        url: String,
        query: String,
        method: String,
    },
    StorageWave3 {
        key: [u8; 32],
        workspace_id: String,
        doc_id: String,
        payload: Vec<u8>,
    },
    UiWave3Contracts {
        json_text: String,
    },
    OtpauthMigration {
        valid_entries: Vec<wave4_fixtures::MigrationEntrySpec>,
        url_safe: bool,
        percent_encode: bool,
        adversarial_uri: String,
        adversarial_expect_rejection: bool,
        selected_index: usize,
    },
    CalculosMemorialXss {
        xss_text: String,
        decimal_text: String,
        sexo: String,
        max_bytes: usize,
        zero_factor: bool,
    },
    CoreTasksWave4 {
        marker: String,
        text: String,
        flag_on: u8,
        use_nivel: bool,
        owner_a_is_alice: bool,
        malformed_legacy_pubs: bool,
    },
    UiWave5Deeplink {
        query: String,
        filename: String,
        json_text: String,
        screen_index: usize,
        tab_index: usize,
    },
}

impl FuzzCase {
    fn section_index(&self) -> usize {
        match self {
            Self::AesGcm { .. } => 0,
            Self::StaticPath { .. } => 1,
            Self::TokensSchema { .. } => 2,
            Self::CoreJson { .. } => 3,
            Self::StorageBackup { .. } => 4,
            Self::CalculosParse { .. } => 5,
            Self::JudicialParsers { .. } => 6,
            Self::UiRender { .. } => 7,
            Self::CoreProjection { .. } => 8,
            Self::SecurityVault { .. } => 9,
            Self::CalculosWave2 { .. } => 10,
            Self::UiContracts { .. } => 11,
            Self::JudicialBerPfx { .. } => 12,
            Self::JudicialSidecar { .. } => 13,
            Self::StorageWave3 { .. } => 14,
            Self::UiWave3Contracts { .. } => 15,
            Self::OtpauthMigration { .. } => 16,
            Self::CalculosMemorialXss { .. } => 17,
            Self::CoreTasksWave4 { .. } => 18,
            Self::UiWave5Deeplink { .. } => 19,
        }
    }

    fn section_name(&self) -> &'static str {
        SECTION_NAMES[self.section_index()]
    }
}

/// Contadores de invariantes efetivamente alcançadas, impressos no resumo.
/// Provam que os blocos condicionais do fuzz não são código morto.
#[derive(Debug, Default)]
struct Coverage {
    fator_previdenciario_ok: u64,
    mask_secret_checked: u64,
    workspace_path_rejected: u64,
    file_name_rejected: u64,
    backup_tamper_rejected: u64,
    pje_get_allowed: u64,
    pje_blocked_mutation: u64,
    ui_rendered: u64,
    projection_roundtrip_ok: u64,
    projection_attack_blocked: u64,
    vault_rotated_ok: u64,
    pdf_or_xlsx_ok: u64,
    ui_contract_checked: u64,
    ber_pfx_rejected: u64,
    sidecar_url_blocked: u64,
    sidecar_guard_blocked: u64,
    storage_wave3_checked: u64,
    ui_wave3_checked: u64,
    migration_roundtrip_ok: u64,
    migration_rejected: u64,
    memorial_xss_checked: u64,
    conferencia_checked: u64,
    core_wave4_checked: u64,
    ui_wave5_checked: u64,
}

impl Coverage {
    fn print(&self) {
        for (name, value) in [
            ("fator_previdenciario_ok", self.fator_previdenciario_ok),
            ("mask_secret_checked", self.mask_secret_checked),
            ("workspace_path_rejected", self.workspace_path_rejected),
            ("file_name_rejected", self.file_name_rejected),
            ("backup_tamper_rejected", self.backup_tamper_rejected),
            ("pje_get_allowed", self.pje_get_allowed),
            ("pje_blocked_mutation", self.pje_blocked_mutation),
            ("ui_rendered", self.ui_rendered),
            ("projection_roundtrip_ok", self.projection_roundtrip_ok),
            ("projection_attack_blocked", self.projection_attack_blocked),
            ("vault_rotated_ok", self.vault_rotated_ok),
            ("pdf_or_xlsx_ok", self.pdf_or_xlsx_ok),
            ("ui_contract_checked", self.ui_contract_checked),
            ("ber_pfx_rejected", self.ber_pfx_rejected),
            ("sidecar_url_blocked", self.sidecar_url_blocked),
            ("sidecar_guard_blocked", self.sidecar_guard_blocked),
            ("storage_wave3_checked", self.storage_wave3_checked),
            ("ui_wave3_checked", self.ui_wave3_checked),
            ("migration_roundtrip_ok", self.migration_roundtrip_ok),
            ("migration_rejected", self.migration_rejected),
            ("memorial_xss_checked", self.memorial_xss_checked),
            ("conferencia_checked", self.conferencia_checked),
            ("core_wave4_checked", self.core_wave4_checked),
            ("ui_wave5_checked", self.ui_wave5_checked),
        ] {
            println!("  cobertura {name}: {value}");
        }
    }
}

struct Args {
    iterations: u64,
    seed: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        iterations: 1000,
        seed: 1,
    };
    let mut items = std::env::args().skip(1);
    while let Some(item) = items.next() {
        match item.as_str() {
            "--iterations" => args.iterations = parse_value(&mut items, "--iterations")?,
            "--seed" => args.seed = parse_value(&mut items, "--seed")?,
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
        "qa-fuzz — fuzz determinístico do ATRIUM\n\n\
         Uso: qa-fuzz [--iterations N] [--seed S]\n\n\
         --iterations N  número de iterações (padrão 1000)\n\
         --seed S        seed do RNG determinístico (padrão 1)\n\
         -h, --help      mostra esta ajuda"
    );
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("qa-fuzz: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    let fixture = StaticFixture::new()
        .map_err(|error| format!("não foi possível criar a fixture de estáticos: {error}"))?;
    let mut rng = DeterministicRng::new(args.seed);
    let mut counts = [0u64; SECTION_NAMES.len()];
    let mut coverage = Coverage::default();
    for iteration in 0..args.iterations {
        let case = next_case(&mut rng, iteration);
        let section = case.section_index();
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            check_case(&case, &fixture, &mut coverage)
        }));
        match outcome {
            Ok(Ok(())) => counts[section] += 1,
            Ok(Err(reason)) => {
                return Err(format!(
                    "falha: seed={} iteracao={iteration} secao={} entrada={case:?} motivo={reason}",
                    args.seed,
                    case.section_name()
                ));
            }
            Err(payload) => {
                return Err(format!(
                    "pânico: seed={} iteracao={iteration} secao={} entrada={case:?} motivo={}",
                    args.seed,
                    case.section_name(),
                    panic_message(payload)
                ));
            }
        }
    }
    println!("qa-fuzz: concluído sem falhas");
    println!("  seed={} iterações={}", args.seed, args.iterations);
    for (index, name) in SECTION_NAMES.iter().enumerate() {
        println!("  {name}: {}", counts[index]);
    }
    coverage.print();
    Ok(())
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "pânico sem mensagem textual".to_string()
    }
}

fn next_case(rng: &mut DeterministicRng, iteration: u64) -> FuzzCase {
    // Rotação uniforme pelas 20 seções garante cobertura completa já em 20+ iterações,
    // mantendo cada entrada 100% guiada pelo RNG determinístico da seed.
    let bucket = (iteration as usize) % SECTION_NAMES.len();
    let round = (iteration as usize) / SECTION_NAMES.len();
    match bucket {
        0 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&rng.bytes(32));
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&rng.bytes(12));
            let plaintext = if rng.coin() {
                let len = rng.index(257);
                rng.bytes(len)
            } else {
                corpus::json_like_text(rng).into_bytes()
            };
            FuzzCase::AesGcm {
                key,
                nonce,
                plaintext,
                json_text: corpus::json_like_text(rng),
            }
        }
        1 => FuzzCase::StaticPath {
            raw: if rng.coin() {
                corpus::adversarial_path(rng)
            } else {
                corpus::random_path_chars(rng, 120)
            },
        },
        2 => {
            let text = match rng.index(4) {
                0 => {
                    let len = rng.index(32);
                    base64url_encode(&rng.bytes(len))
                }
                1 => {
                    let len = rng.index(32);
                    format!("{}==", rng.alnum(len))
                }
                2 => {
                    let len = rng.index(64);
                    rng.alnum(len)
                }
                _ => "!!!".to_string(),
            };
            let principal_len = 1 + rng.index(12);
            FuzzCase::TokensSchema {
                text,
                principal: rng.alnum(principal_len),
                schema: corpus::random_schema_value(rng),
            }
        }
        3 => FuzzCase::CoreJson {
            json_text: if rng.coin() {
                corpus::json_like_text(rng)
            } else {
                corpus::random_json_value(rng, 3).to_string()
            },
            query: corpus::random_text(rng, 40),
        },
        4 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&rng.bytes(32));
            FuzzCase::StorageBackup {
                key,
                state_text: if rng.coin() {
                    corpus::json_like_text(rng)
                } else {
                    corpus::random_json_value(rng, 2).to_string()
                },
                tamper_index: rng.index(64),
                workspace_id: corpus::random_workspace_id(rng),
                file_name: corpus::random_file_name(rng),
            }
        }
        5 => FuzzCase::CalculosParse {
            text: corpus::random_text(rng, 24),
            other: corpus::random_text(rng, 16),
            days: rng.below(2001) as i64 - 1000,
            sexo: ["masculino", "feminino"][rng.index(2)].to_string(),
            expectativa: format!("{}.5", 20 + rng.below(10)),
        },
        6 => FuzzCase::JudicialParsers {
            text: corpus::random_text(rng, 48),
            html: if rng.coin() {
                corpus::random_text(rng, 96)
            } else {
                "<html><body><p>texto</p><script>x</script></body></html>".to_string()
            },
            json: corpus::random_json_value(rng, 3),
            pje_method_index: if round == 0 { 0 } else { rng.index(5) },
        },
        7 => FuzzCase::UiRender {
            text: corpus::random_text(rng, 32),
            screen_index: rng.index(Screen::all().len() + Screen::extras().len()),
            dark: rng.coin(),
        },
        8 => FuzzCase::CoreProjection {
            role_index: rng.index(6),
            shadow: rng.coin(),
            edit_suffix: rng.alnum(8),
        },
        9 => {
            let mut key_a = [0u8; 32];
            key_a.copy_from_slice(&rng.bytes(32));
            let mut key_b = [0u8; 32];
            key_b.copy_from_slice(&rng.bytes(32));
            if key_b == key_a {
                key_b[0] ^= 0xFF;
            }
            FuzzCase::SecurityVault {
                key_a,
                key_b,
                otpauth_input: wave2_fixtures::adversarial_otpauth_uri(rng),
                raw_envelope: if rng.coin() {
                    let len = rng.index(128);
                    rng.bytes(len)
                } else {
                    corpus::json_like_text(rng).into_bytes()
                },
            }
        }
        10 => {
            // Na primeira rodada garante ao menos uma entrada PDF/XLSX sintética válida
            // para comprovar alcance do caminho positivo em qualquer seed.
            let (pdf_b64, xlsx_b64) = if round == 0 {
                (
                    wave2_fixtures::build_synthetic_pdf_base64(&[
                        "Extrato Previdenciario CNIS sintetico",
                        "Empresa Exemplo Alfa Ltda 01/2024 1.234,56 PEXT",
                    ]),
                    wave2_fixtures::build_synthetic_xlsx_base64(
                        &wave2_fixtures::default_cnis_xlsx_rows(),
                    ),
                )
            } else {
                (
                    wave2_fixtures::adversarial_pdf_base64(rng),
                    wave2_fixtures::adversarial_xlsx_base64(rng),
                )
            };
            FuzzCase::CalculosWave2 {
                pdf_b64,
                xlsx_b64,
                fabrica_json: corpus::random_json_value(rng, 2),
                text: corpus::random_text(rng, 32),
            }
        }
        11 => FuzzCase::UiContracts {
            json_text: wave2_fixtures::adversarial_ui_json(rng),
            qr_url: wave2_fixtures::adversarial_qr_data_url(rng),
            status: [200u16, 401, 403, 409, 422, 423, 429, 500][rng.index(8)],
        },
        12 => FuzzCase::JudicialBerPfx {
            bytes: wave3_fixtures::adversarial_ber_pfx(rng),
            password: format!("SENHA-FUZZ-BER-{}", rng.alnum(14)),
        },
        13 => FuzzCase::JudicialSidecar {
            url: wave3_fixtures::adversarial_sidecar_url(rng),
            query: wave3_fixtures::adversarial_pje_sidecar_query(rng),
            method: ["GET", "POST", "PUT", "PATCH", "DELETE"][rng.index(5)].to_string(),
        },
        14 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&rng.bytes(32));
            let payload_len = rng.index(128);
            FuzzCase::StorageWave3 {
                key,
                workspace_id: corpus::random_workspace_id(rng),
                doc_id: if rng.coin() {
                    format!("doc-{}", rng.alnum(8).to_ascii_lowercase())
                } else {
                    corpus::random_file_name(rng)
                },
                payload: rng.bytes(payload_len),
            }
        }
        15 => FuzzCase::UiWave3Contracts {
            json_text: wave3_fixtures::adversarial_ui_wave3_json(rng),
        },
        16 => {
            let count = 1 + rng.index(4);
            let (adversarial_uri, adversarial_expect_rejection) =
                wave4_fixtures::adversarial_otpauth_migration_uri(rng);
            FuzzCase::OtpauthMigration {
                valid_entries: wave4_fixtures::synthetic_migration_entries(rng, count),
                url_safe: rng.coin(),
                percent_encode: rng.coin(),
                adversarial_uri,
                adversarial_expect_rejection,
                selected_index: rng.index(count),
            }
        }
        17 => FuzzCase::CalculosMemorialXss {
            xss_text: wave4_fixtures::adversarial_memorial_xss(rng),
            decimal_text: wave4_fixtures::adversarial_decimal_str(rng),
            sexo: ["masculino", "feminino"][rng.index(2)].to_string(),
            max_bytes: if round == 0 { 8_192 } else { 256_000 },
            zero_factor: round == 0 || rng.coin(),
        },
        18 => FuzzCase::CoreTasksWave4 {
            marker: format!("SIGILO-FUZZ-{}", rng.alnum(10)),
            text: corpus::random_text(rng, 32),
            flag_on: rng.index(3) as u8,
            use_nivel: rng.coin(),
            owner_a_is_alice: rng.coin(),
            malformed_legacy_pubs: round == 0 || rng.coin(),
        },
        _ => FuzzCase::UiWave5Deeplink {
            query: wave4_fixtures::adversarial_deep_link(rng),
            filename: wave4_fixtures::adversarial_memorial_filename(rng),
            json_text: wave4_fixtures::adversarial_ui_wave5_json(rng),
            screen_index: rng.index(Screen::all().len() + Screen::extras().len()),
            tab_index: rng.index(3),
        },
    }
}

fn check_case(
    case: &FuzzCase,
    fixture: &StaticFixture,
    coverage: &mut Coverage,
) -> Result<(), String> {
    match case {
        FuzzCase::AesGcm {
            key,
            nonce,
            plaintext,
            json_text,
        } => check_aes_gcm(key, nonce, plaintext, json_text),
        FuzzCase::StaticPath { raw } => fixture.check_resolution(raw),
        FuzzCase::TokensSchema {
            text,
            principal,
            schema,
        } => check_tokens_schema(text, principal, schema),
        FuzzCase::CoreJson { json_text, query } => check_core_json(json_text, query, coverage),
        FuzzCase::StorageBackup {
            key,
            state_text,
            tamper_index,
            workspace_id,
            file_name,
        } => check_storage_backup(
            key,
            state_text,
            *tamper_index,
            workspace_id,
            file_name,
            coverage,
        ),
        FuzzCase::CalculosParse {
            text,
            other,
            days,
            sexo,
            expectativa,
        } => check_calculos(text, other, *days, sexo, expectativa, coverage),
        FuzzCase::JudicialParsers {
            text,
            html,
            json,
            pje_method_index,
        } => check_judicial(text, html, json, *pje_method_index, coverage),
        FuzzCase::UiRender {
            text,
            screen_index,
            dark,
        } => check_ui_render(text, *screen_index, *dark, coverage),
        FuzzCase::CoreProjection {
            role_index,
            shadow,
            edit_suffix,
        } => check_core_projection(*role_index, *shadow, edit_suffix, coverage),
        FuzzCase::SecurityVault {
            key_a,
            key_b,
            otpauth_input,
            raw_envelope,
        } => check_security_vault(key_a, key_b, otpauth_input, raw_envelope, coverage),
        FuzzCase::CalculosWave2 {
            pdf_b64,
            xlsx_b64,
            fabrica_json,
            text,
        } => check_calculos_wave2(pdf_b64, xlsx_b64, fabrica_json, text, coverage),
        FuzzCase::UiContracts {
            json_text,
            qr_url,
            status,
        } => check_ui_contracts(json_text, qr_url, *status, coverage),
        FuzzCase::JudicialBerPfx { bytes, password } => {
            check_judicial_ber_pfx(bytes, password, coverage)
        }
        FuzzCase::JudicialSidecar { url, query, method } => {
            check_judicial_sidecar(url, query, method, coverage)
        }
        FuzzCase::StorageWave3 {
            key,
            workspace_id,
            doc_id,
            payload,
        } => check_storage_wave3(key, workspace_id, doc_id, payload, coverage),
        FuzzCase::UiWave3Contracts { json_text } => check_ui_wave3_contracts(json_text, coverage),
        FuzzCase::OtpauthMigration {
            valid_entries,
            url_safe,
            percent_encode,
            adversarial_uri,
            adversarial_expect_rejection,
            selected_index,
        } => check_otpauth_migration(
            valid_entries,
            *url_safe,
            *percent_encode,
            adversarial_uri,
            *adversarial_expect_rejection,
            *selected_index,
            coverage,
        ),
        FuzzCase::CalculosMemorialXss {
            xss_text,
            decimal_text,
            sexo,
            max_bytes,
            zero_factor,
        } => check_calculos_memorial_xss(
            xss_text,
            decimal_text,
            sexo,
            *max_bytes,
            *zero_factor,
            coverage,
        ),
        FuzzCase::CoreTasksWave4 {
            marker,
            text,
            flag_on,
            use_nivel,
            owner_a_is_alice,
            malformed_legacy_pubs,
        } => check_core_tasks_wave4(
            marker,
            text,
            *flag_on,
            *use_nivel,
            *owner_a_is_alice,
            *malformed_legacy_pubs,
            coverage,
        ),
        FuzzCase::UiWave5Deeplink {
            query,
            filename,
            json_text,
            screen_index,
            tab_index,
        } => check_ui_wave5_deeplink(
            query,
            filename,
            json_text,
            *screen_index,
            *tab_index,
            coverage,
        ),
    }
}

fn check_aes_gcm(
    key_bytes: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    json_text: &str,
) -> Result<(), String> {
    let key = EncryptionKey::from_bytes(*key_bytes);
    let payload = encrypt_with_nonce(&key, nonce, plaintext)
        .map_err(|error| format!("encriptação com nonce explícito falhou: {error}"))?;
    let opened =
        decrypt_bytes(&key, &payload).map_err(|error| format!("roundtrip falhou: {error}"))?;
    if opened.as_slice() != plaintext {
        return Err("roundtrip devolveu texto diferente".into());
    }
    let payload_again = encrypt_with_nonce(&key, nonce, plaintext)
        .map_err(|error| format!("encriptação repetida falhou: {error}"))?;
    if payload_again != payload {
        return Err("nonce explícito não é determinístico".into());
    }
    match base64_decode(&payload.iv) {
        Ok(iv) if iv.len() == 12 => {}
        _ => return Err("iv não tem 12 bytes".into()),
    }
    match base64_decode(&payload.tag) {
        Ok(tag) if tag.len() == 16 => {}
        _ => return Err("tag não tem 16 bytes".into()),
    }

    // Nonces de produção precisam ser únicos dentro do lote.
    let mut nonces = HashSet::new();
    for _ in 0..8 {
        let fresh = encrypt_bytes(&key, plaintext)
            .map_err(|error| format!("encriptação de produção falhou: {error}"))?;
        if !nonces.insert(fresh.iv.clone()) {
            return Err("nonce repetido em encrypt_bytes".into());
        }
        let opened = decrypt_bytes(&key, &fresh).map_err(|error| format!("{error}"))?;
        if opened.as_slice() != plaintext {
            return Err("roundtrip de produção divergiu".into());
        }
    }

    // Chave errada nunca abre.
    let mut other_key = *key_bytes;
    other_key[0] ^= 0xFF;
    match decrypt_bytes(&EncryptionKey::from_bytes(other_key), &payload) {
        Err(SecurityError::DecryptionFailed) => {}
        Ok(_) => return Err("abriu com chave errada".into()),
        Err(other) => return Err(format!("erro inesperado com chave errada: {other}")),
    }

    // Mutações de um byte em iv/tag/ciphertext sempre falham na autenticação.
    let mut local = DeterministicRng::new(u64::from_le_bytes(
        key_bytes[..8]
            .try_into()
            .map_err(|_| "recorte de chave inválido".to_string())?,
    ));
    for _ in 0..6 {
        if let Some(tampered) = mutate_payload(&mut local, &payload)? {
            if tampered == payload {
                continue;
            }
            match decrypt_bytes(&key, &tampered) {
                Err(SecurityError::DecryptionFailed) => {}
                Ok(_) => return Err("abriu payload adulterado".into()),
                Err(other) => return Err(format!("erro inesperado em adulterado: {other}")),
            }
        }
    }

    // Campos vazios, comprimentos errados e base64 inválido também falham.
    let mut wrong_iv = payload.clone();
    wrong_iv.iv = base64_encode(&[0u8; 11]);
    let mut invalid_base64 = payload.clone();
    invalid_base64.tag = "%%%".to_string();
    for bad in [wrong_iv, invalid_base64] {
        match decrypt_bytes(&key, &bad) {
            Err(SecurityError::DecryptionFailed) => {}
            Ok(_) => return Err("abriu payload estruturalmente inválido".into()),
            Err(other) => return Err(format!("erro inesperado em inválido: {other}")),
        }
    }

    // Parsing/decrypt de JSON arbitrário: nunca pode entrar em pânico.
    if let Ok(parsed) = serde_json::from_str::<AesGcmPayload>(json_text) {
        let _ = decrypt_bytes(&key, &parsed);
    }
    if let Ok(envelope) = serde_json::from_str::<StateEnvelope>(json_text) {
        let _ = envelope.decrypt(&key);
        let _ = envelope.revision_value();
        let _ = envelope.revision_or_updated_at();
    }
    if let Ok(legacy) = serde_json::from_str::<LegacyTenantStateEnvelope>(json_text) {
        let _ = legacy.validate();
        let _ = legacy.decrypt(&key);
    }
    if let Ok(versioned) = serde_json::from_str::<VersionedEnvelope>(json_text) {
        let _ = versioned.validate(1);
        let _ = versioned.decrypt_bytes(&key, 1);
    }
    if let Ok(backup) = EncryptedBackup::parse_json(json_text) {
        let _ = backup.decrypt(&key, Some("ws-sintetico"));
    }
    Ok(())
}

fn mutate_payload(
    rng: &mut DeterministicRng,
    payload: &AesGcmPayload,
) -> Result<Option<AesGcmPayload>, String> {
    let mut iv = base64_decode(&payload.iv)
        .map_err(|error| format!("iv do payload não decodifica: {error}"))?;
    let mut tag = base64_decode(&payload.tag)
        .map_err(|error| format!("tag do payload não decodifica: {error}"))?;
    let mut ciphertext = base64_decode(&payload.ciphertext)
        .map_err(|error| format!("ciphertext do payload não decodifica: {error}"))?;
    let target = match rng.index(3) {
        0 => &mut iv,
        1 => &mut tag,
        _ => &mut ciphertext,
    };
    if target.is_empty() {
        return Ok(None);
    }
    let index = rng.index(target.len());
    let mask = 1u8 << rng.index(8);
    target[index] ^= mask;
    Ok(Some(AesGcmPayload {
        iv: base64_encode(&iv),
        tag: base64_encode(&tag),
        ciphertext: base64_encode(&ciphertext),
    }))
}

fn check_tokens_schema(text: &str, principal: &str, schema: &Value) -> Result<(), String> {
    // base64url: decodificação arbitrária nunca entra em pânico e a
    // re-codificação exata decodifica de volta aos mesmos bytes.
    if let Ok(bytes) = base64url_decode(text) {
        let encoded = base64url_encode(&bytes);
        let decoded_again = base64url_decode(&encoded)
            .map_err(|error| format!("re-decodificação falhou: {error}"))?;
        if decoded_again != bytes {
            return Err("base64url não é estável na re-codificação".into());
        }
    }

    // Revision: quando o parsing aceita, o formato do Senda é exato.
    if let Ok(revision) = Revision::parse(text) {
        if revision.as_str().len() != 24 || revision.as_bytes().len() != 18 {
            return Err("revisão aceita com tamanho fora do contrato".into());
        }
        if !matches!(Revision::parse(revision.as_str()), Ok(again) if again == revision) {
            return Err("revisão não é estável no re-parse".into());
        }
        let as_json =
            serde_json::to_string(&revision).map_err(|error| format!("serde falhou: {error}"))?;
        if !matches!(serde_json::from_str::<Revision>(&as_json), Ok(again) if again == revision) {
            return Err("revisão não sobrevive ao JSON".into());
        }
    }

    // ETag: sempre cotada, 32 hex, forte/fraca coerentes.
    let tag = principal_tag(
        "ws-qa",
        principal,
        "enforced",
        "associate",
        false,
        &["equipe-a".to_string()],
        &["state.read".to_string(), "state.write".to_string()],
    );
    let etag = state_etag(text, &tag);
    if !(etag.starts_with('"') && etag.ends_with('"') && etag.len() == 34) {
        return Err(format!("ETag fora do formato: {etag}"));
    }
    if !etag
        .trim_matches('"')
        .chars()
        .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        return Err("ETag não é hex minúsculo".into());
    }
    if !etag_matches(Some(&etag), &etag) || !etag_matches(Some(&format!("W/{etag}")), &etag) {
        return Err("ETag forte/fraca não casa consigo mesma".into());
    }
    if etag_matches(None, &etag) || etag_matches(Some("\"outro\""), &etag) {
        return Err("ETag casa com valor errado".into());
    }

    // Validador de schema: espelha exatamente o contrato público.
    let validator = SchemaVersionValidator;
    let found = schema
        .get("schemaVersion")
        .and_then(Value::as_u64)
        .or_else(|| schema.get("dataVersion").and_then(Value::as_u64));
    match validator.validate(schema) {
        Ok(()) => {
            if found.is_some_and(|version| version > 12) {
                return Err("aceitou schema futuro".into());
            }
        }
        Err(StateValidationError::FutureSchema { found_version }) => {
            if found != Some(found_version) || found_version <= 12 {
                return Err(format!(
                    "FutureSchema inconsistente: found={found:?} versão={found_version}"
                ));
            }
        }
        Err(StateValidationError::Invalid(message)) => {
            return Err(format!("validador de referência recusou: {message}"));
        }
    }
    Ok(())
}

fn check_core_json(json_text: &str, query: &str, coverage: &mut Coverage) -> Result<(), String> {
    // CNJ com texto arbitrário: formatação preserva os dígitos e nada panica.
    let formatted = core_cnj::format_cnj(query);
    if core_cnj::clean_cnj(&formatted) != core_cnj::clean_cnj(query) {
        return Err("CNJ: formatação alterou os dígitos".into());
    }
    let _ = core_cnj::describe(query);
    let _ = core_cnj::suggest_correction(query);
    let _ = core_cnj::compute_check_digits(query);
    let _ = core_cnj::normalize_origin_numbers(&[query.to_string()]);

    let Ok(value) = serde_json::from_str::<Value>(json_text) else {
        return Ok(());
    };
    let sanitized = sanitize_value(&value);
    if find_dangerous_key(&sanitized, "").is_some() {
        return Err("sanitize_value deixou chave perigosa".into());
    }
    if sanitize_value(&sanitized) != sanitized {
        return Err("sanitize_value não é idempotente".into());
    }
    let state_clean = sanitize_state(&value);
    if find_dangerous_key(&state_clean, "").is_some() {
        return Err("sanitize_state deixou chave perigosa".into());
    }
    match validate_state(&value, None) {
        Ok(validated) => {
            if validated.schema_version > 12 {
                return Err(format!(
                    "validate_state aceitou schema futuro {}",
                    validated.schema_version
                ));
            }
            let _ = AppState::from_value(&value);
        }
        Err(CoreError::FutureSchema { found, current }) => {
            if found <= 12 || current != 12 {
                return Err(format!(
                    "FutureSchema inconsistente: found={found} current={current}"
                ));
            }
        }
        Err(_) => {}
    }
    let _ = mask_secret_value(&value);
    // Máscara de segredo: conteúdo sensível vira placeholder e metadados
    // seguros (número do processo) permanecem visíveis.
    let secret_record = json!({
        "client": "Fulano Sintético",
        "process": "0000001-00.2024.8.21.0001",
        "text": "conversa sigilosa",
    });
    let masked = mask_secret_value(&secret_record);
    if masked["client"] != Value::String(SEGREDO_PLACEHOLDER.to_string())
        || masked["text"] != Value::String(SEGREDO_PLACEHOLDER.to_string())
    {
        return Err("mask_secret_value não mascarou conteúdo sensível".into());
    }
    if masked["process"] != json!("0000001-00.2024.8.21.0001") {
        return Err("mask_secret_value alterou metadado seguro (processo)".into());
    }
    let masked_text = masked.to_string();
    if masked_text.contains("Fulano Sintético") || masked_text.contains("conversa sigilosa") {
        return Err("mask_secret_value preservou o conteúdo sensível".into());
    }
    coverage.mask_secret_checked += 1;

    // Busca determinística com estado padrão e consulta arbitrária.
    let state = AppState::default();
    let options = SearchOptions::default();
    let first = search_state(&state, query, &options);
    let second = search_state(&state, query, &options);
    if first != second {
        return Err("busca não determinística".into());
    }
    Ok(())
}

fn check_storage_backup(
    key_bytes: &[u8; 32],
    state_text: &str,
    tamper_index: usize,
    workspace_id: &str,
    file_name: &str,
    coverage: &mut Coverage,
) -> Result<(), String> {
    let key = EncryptionKey::from_bytes(*key_bytes);

    // Nomes arbitrários: o contrato é rejeitar vazio, `.`/`..`, separadores e
    // NUL, e aceitar o resto. A validação nunca panica.
    let expected_file_invalid = file_name.is_empty()
        || file_name == "."
        || file_name == ".."
        || file_name.contains('/')
        || file_name.contains('\\')
        || file_name.contains('\0');
    let file_result = validate_file_name(file_name);
    if file_result.is_ok() == expected_file_invalid {
        return Err(format!(
            "validate_file_name divergiu do contrato para {file_name:?}"
        ));
    }
    if file_result.is_err() {
        coverage.file_name_rejected += 1;
    }

    // Workspace: resolução e validação pública precisam concordar (travessia
    // é recusada pelo validador).
    let base = std::env::temp_dir().join("atrium-qa-fuzz");
    let resolved = WorkspacePaths::resolve(&base, workspace_id);
    let validated = validate_workspace_id(workspace_id);
    if resolved.is_ok() != validated.is_ok() {
        return Err(format!(
            "WorkspacePaths::resolve divergiu de validate_workspace_id para {workspace_id:?}"
        ));
    }
    if resolved.is_err() {
        coverage.workspace_path_rejected += 1;
    }

    // JSON arbitrário como backup/envelope: parsing e decrypt nunca panicam.
    if let Ok(backup) = EncryptedBackup::parse_json(state_text) {
        let _ = decrypt_encrypted_backup(&key, &backup, Some("ws-default"));
    }
    if let Ok(value) = serde_json::from_str::<Value>(state_text) {
        if let Ok(outcome) = run_state_migrations(&value, "3.5.1", "2026-01-01T00:00:00.000Z") {
            if outcome.to_version != 12 {
                return Err(format!(
                    "migração terminou no schema {} em vez de 12",
                    outcome.to_version
                ));
            }
            atrium_core::state::validate_state_current(&outcome.state)
                .map_err(|error| format!("migração produziu estado inválido: {error}"))?;
        }
    }

    // Backup sintético: roundtrip, checksum e adulteração.
    let plaintext = br#"{"schemaVersion":12,"processes":[],"settings":{}}"#;
    let backup = create_encrypted_backup(
        &key,
        plaintext,
        BackupMetadata {
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
            created_by: "qa-fuzz".to_string(),
            app_version: "3.5.1".to_string(),
            workspace_id: "ws-default".to_string(),
            purpose: None,
            source_revision: None,
        },
    )
    .map_err(|error| format!("criação de backup falhou: {error}"))?;
    let opened = decrypt_encrypted_backup(&key, &backup, Some("ws-default"))
        .map_err(|error| format!("backup não decifrou: {error}"))?;
    if opened != plaintext {
        return Err("roundtrip do backup divergiu".into());
    }
    let mut bad_checksum = backup.clone();
    bad_checksum.checksum = Some("0".repeat(64));
    if decrypt_encrypted_backup(&key, &bad_checksum, Some("ws-default")).is_ok() {
        return Err("abriu backup com checksum adulterado".into());
    }
    let mut tampered = backup.clone();
    let mut ciphertext = base64_decode(&tampered.encrypted_state.ciphertext)
        .map_err(|error| format!("ciphertext do backup inválido: {error}"))?;
    if !ciphertext.is_empty() {
        let index = tamper_index % ciphertext.len();
        ciphertext[index] ^= 0x01;
        tampered.encrypted_state.ciphertext = base64_encode(&ciphertext);
        if decrypt_encrypted_backup(&key, &tampered, Some("ws-default")).is_ok() {
            return Err("abriu backup com ciphertext adulterado".into());
        }
        coverage.backup_tamper_rejected += 1;
    }
    if decrypt_encrypted_backup(&key, &backup, Some("ws-outro")).is_ok() {
        return Err("abriu backup com workspace divergente".into());
    }
    Ok(())
}

fn check_calculos(
    text: &str,
    other: &str,
    days: i64,
    sexo: &str,
    expectativa: &str,
    coverage: &mut Coverage,
) -> Result<(), String> {
    if let Ok(value) = calc_decimal::parse_dec(text) {
        let full = value
            .to_fixed_string(18, calc_decimal::RoundingMode::HalfUp)
            .map_err(|error| format!("formatação decimal falhou: {error}"))?;
        let reparsed = calc_decimal::parse_dec(&full)
            .map_err(|error| format!("reparse decimal falhou: {error}"))?;
        if !value.eq_dec(&reparsed) {
            return Err("decimal não reparseia para o mesmo valor".into());
        }
        let _ = value.format_br(2, calc_decimal::RoundingMode::HalfUp);
    }

    let _ = calc_calendar::parts_from_iso(text, "data");
    let _ = calc_calendar::month_of(text);
    let _ = calc_calendar::add_days(text, days);
    let _ = calc_calendar::add_years(text, days);
    let _ = calc_calendar::days_between(text, other);
    let _ = calc_calendar::days_in_month(text);
    let _ = calc_calendar::month_fractions(text, other);
    let _ = calc_calendar::periods_in_range(text, other);
    let _ = calc_calendar::previous_periods_between(text, other);
    let _ = calc_calendar::is_weekend(text);
    let _ = calc_calendar::is_national_holiday(text);
    let _ = calc_calendar::is_business_day(text);
    let _ = calc_calendar::next_business_day(text);
    let _ = calc_calendar::derive_publication_date(text);
    let _ = calc_calendar::parse_iso_date_lc142(text);
    let _ = calc_calendar::next_competence_lc142(text);
    let _ = calc_calendar::add_days_iso_lc142(text, days);
    let _ = calc_calendar::period_days_30_360(text, other);
    let pairs = vec![(text.to_string(), other.to_string())];
    let _ = calc_calendar::merge_periods(&pairs);
    let _ = calc_calendar::duration_until(&pairs, text);
    let _ = calc_calendar::salary_days_30_360(&pairs, text);
    let _ = calc_calendar::covered_competences(&pairs);

    // Entrada sempre válida: garante que o bloco de invariantes é alcançado.
    let factor = fator_previdenciario(
        sexo,
        (days.abs() % 110) as f64,
        days.abs() % 1200,
        Some(expectativa),
    )
    .map_err(|error| format!("fator previdenciário falhou com entrada válida: {error}"))?;
    if factor.alfa != "0.26" && factor.alfa != "0.31" {
        return Err(format!("alfa inesperado: {}", factor.alfa));
    }
    if factor.acrescimo_mulher_anos != 0.0 {
        return Err("acréscimo artificial de 5 anos reapareceu".into());
    }
    if factor.alfa == "0.26" && factor.sexo != "feminino" {
        return Err("alfa 0.26 aplicado a sexo não feminino".into());
    }
    if factor.alfa == "0.31" && factor.sexo != "masculino" {
        return Err("alfa 0.31 aplicado a sexo não masculino".into());
    }
    if factor.tempo_contribuicao_anos != factor.tempo_contribuicao_efetivo_anos {
        return Err("tempo efetivo difere do tempo de contribuição".into());
    }
    coverage.fator_previdenciario_ok += 1;
    Ok(())
}

fn check_judicial(
    text: &str,
    html: &str,
    value: &Value,
    pje_method_index: usize,
    coverage: &mut Coverage,
) -> Result<(), String> {
    // Texto/HTML.
    let _ = jud_text::html_to_text(html);
    let _ = jud_text::decode_html_entities(html);
    let _ = jud_text::clean_html_fragment(html);
    let _ = jud_text::remove_tagged_blocks(html, &["script", "style"]);
    let _ = jud_text::folded_chars(text);

    // CNJ: formatação preserva dígitos e descreve quando válido.
    let formatted = jud_cnj::format_cnj(text);
    if jud_cnj::clean_cnj(&formatted) != jud_cnj::clean_cnj(text) {
        return Err("CNJ judicial: formatação alterou dígitos".into());
    }
    if jud_cnj::is_valid_cnj(text) && jud_cnj::describe_cnj(text).is_none() {
        return Err("CNJ válido sem descritor".into());
    }

    // Datas.
    let _ = jud_dates::find_br_dates(text);
    let _ = jud_dates::br_datetime_to_iso(text);
    let _ = jud_dates::normalize_datetime_to_iso(text);
    let _ = jud_dates::derive_publication_date(text);

    // DJEN.
    let _ = djen::parse_djen_item(value);
    let _ = djen::parse_djen_response(value);
    let _ = djen::normalize_djen_capture_errors_queue(Some(value));
    let _ = djen::summarize_djen_capture_errors(Some(value));

    // DataJud.
    let _ = datajud::parse_datajud_record(value, Some(text));
    let _ = datajud::parse_datajud_search_response(value, Some(text));
    let _ = datajud::extract_public_key_from_wiki_html(html);
    let _ = datajud::normalize_datajud_datetime(text);

    // eproc.
    let _ = eproc::detect_eproc_captcha(html);
    let _ = eproc::parse_eproc_public_key_form(html, text);
    let _ = eproc::extract_process_secrecy(html);
    let _ = eproc::extract_eproc_access_key(html);
    let _ = eproc::parse_eproc_case_details(html);
    let _ = eproc::parse_eproc_parties(html);

    // Domicílio: referência de ciência nunca vira prazo.
    if let Some(item) = domicilio::normalize_domicilio_comunicacao(value, text) {
        let serialized = serde_json::to_value(&item)
            .map_err(|error| format!("serialização do Domicílio falhou: {error}"))?;
        if serialized.get("deadline").is_some() || serialized.get("fatalDeadline").is_some() {
            return Err("Domicílio converteu ciência em prazo".into());
        }
    }
    let _ = domicilio::parse_domicilio_central_html(html);

    // Guarda PJe: motivos sempre coerentes e POST mutante nunca permitido.
    let Some(portal) = pje::PJE_CONFIRMED_PORTALS.first() else {
        return Err("nenhum portal PJe confirmado".into());
    };
    // Entrada arbitrária ainda passa pelo classificador (sem pânico).
    let _ = pje::classify_pje_request(&pje::PjeRequestInput {
        method: text,
        url: text,
        body: html,
        portal: Some(portal),
        resource_type: html,
        allow_local_helper: false,
    });

    let Some(origin) = pje::get_allowed_pje_origins(portal).into_iter().next() else {
        return Err("portal PJe sem origem permitida".into());
    };
    let methods = ["GET", "HEAD", "POST", "PUT", "DELETE"];
    let method = methods[pje_method_index % methods.len()];
    let url = format!("{origin}/consulta/publica");
    let verdict = pje::classify_pje_request(&pje::PjeRequestInput {
        method,
        url: &url,
        body: "",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    match method {
        "GET" | "HEAD" => {
            if !verdict.allowed || verdict.reason != "read_only" {
                return Err(format!(
                    "{method} em origem confiável deveria ser read_only: {verdict:?}"
                ));
            }
            coverage.pje_get_allowed += 1;
        }
        "POST" => {
            // POST sem marcador de leitura é default-deny.
            if verdict.allowed || verdict.reason != "blocked_unknown_mutation_risk" {
                return Err(format!(
                    "POST desconhecido deveria ser default-deny: {verdict:?}"
                ));
            }
        }
        _ => {
            if verdict.allowed || verdict.reason != "blocked_method" {
                return Err(format!("{method} deveria ser blocked_method: {verdict:?}"));
            }
        }
    }

    // POST mutante em origem confiável: bloqueado pela detecção de token.
    let mutation_post = pje::classify_pje_request(&pje::PjeRequestInput {
        method: "POST",
        url: &format!("{origin}/painel/consulta"),
        body: "acao=excluir",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    if mutation_post.allowed
        || mutation_post.reason != "blocked_mutation"
        || mutation_post.matched.is_empty()
    {
        return Err(format!(
            "POST mutante deveria ser blocked_mutation: {mutation_post:?}"
        ));
    }
    coverage.pje_blocked_mutation += 1;

    // Mascaramento local de sigilo.
    let _ = secrecy::looks_like_secrecy_signal(text);
    let _ = secrecy::mask_name_for_secrecy(text);
    let _ = secrecy::mask_document_for_secrecy(text);
    Ok(())
}

fn check_ui_render(
    text: &str,
    screen_index: usize,
    dark: bool,
    coverage: &mut Coverage,
) -> Result<(), String> {
    let mut screens: Vec<Screen> = Screen::all().to_vec();
    screens.extend_from_slice(&Screen::extras());
    let app = App {
        screen: screens[screen_index % screens.len()],
        theme: if dark { Theme::Dark } else { Theme::Light },
        process_query: text.to_string(),
        publication_query: text.to_string(),
        task_query: text.to_string(),
        agenda_query: text.to_string(),
        contact_query: text.to_string(),
        notice: Some(text.to_string()),
        load: LoadState::Error(text.to_string()),
        api: atrium_ui::api::ApiInfo {
            detail: Some(text.to_string()),
            ..atrium_ui::api::ApiInfo::default()
        },
        ..App::default()
    };
    let html = render_app(&app);
    if !html.contains("id=\"appMain\"") {
        return Err("render sem #appMain".into());
    }
    if html.contains("<script") {
        return Err("texto injetado virou tag script".into());
    }
    if !text.is_empty() && !html.contains(&escape_html(text)) {
        return Err("texto injetado não aparece escapado".into());
    }
    if render_app(&app) != html {
        return Err("render não determinístico".into());
    }
    coverage.ui_rendered += 1;

    // NEW_INSTALL é sucesso de instalação nova, não estado degradado.
    let mut new_install = App::default();
    new_install.api_health_recorded(true);
    new_install.api_health_details(Some("NEW_INSTALL".into()), Some("ok".into()));
    new_install.api_state_loaded(StateSummary {
        state_status: Some("NEW_INSTALL".into()),
        schema_version: Some(12),
        ..StateSummary::default()
    });
    if !matches!(new_install.load, LoadState::ApiReady) {
        return Err("NEW_INSTALL não tratado como sucesso".into());
    }
    if render_app(&new_install).contains("resposta degradada") {
        return Err("NEW_INSTALL marcado como degradado".into());
    }
    Ok(())
}

fn check_core_projection(
    role_index: usize,
    shadow: bool,
    edit_suffix: &str,
    coverage: &mut Coverage,
) -> Result<(), String> {
    let roles = [
        PrincipalRole::Associate,
        PrincipalRole::Secretary,
        PrincipalRole::Finance,
        PrincipalRole::OfficeManager,
        PrincipalRole::OfficePrincipal,
        PrincipalRole::Unknown,
    ];
    let role = roles[role_index % roles.len()];
    let principal = PrincipalContext::from_role("u-bob", "bob", role)
        .with_workspace("ws-alpha")
        .with_teams(["team-civel"])
        .with_access_mode(if shadow {
            AccessMode::Shadow
        } else {
            AccessMode::Enforced
        })
        .with_now_ms(wave2_fixtures::SYNTHETIC_NOW_MS);

    let persisted = wave2_fixtures::build_projection_state(5, 4, 4);
    let projected = project_state_for_principal(&persisted, &principal)
        .map_err(|err| format!("projeção falhou: {err}"))?;
    validate_state(&projected.state, Some(CURRENT_SCHEMA_VERSION))
        .map_err(|err| format!("estado projetado inválido: {err}"))?;

    let projected_text = projected.state.to_string();
    if projected_text.contains("SEGREDO-PRIV-ALICE")
        || projected_text.contains("SEGREDO-SUP-")
        || projected_text.contains("SEGREDO-OUTRO-WS")
        || projected_text.contains("sintetico-api-key-processo")
        || projected_text.contains("sintetico-bearer-token")
    {
        return Err("vazamento de registro oculto/segredo na projeção".into());
    }
    if !principal.can_read_finance() {
        for col in FINANCE_COLLECTIONS {
            if projected
                .state
                .get(col)
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
            {
                return Err(format!("coleção financeira {col} vazou"));
            }
        }
    }
    if principal.is_secretary_restricted() {
        for col in SECRETARY_RESTRICTED_COLLECTIONS {
            if projected
                .state
                .get(col)
                .and_then(Value::as_array)
                .is_some_and(|arr| !arr.is_empty())
            {
                return Err(format!("coleção restrita {col} vazou para secretary"));
            }
        }
    }

    let mut incoming = projected.state.clone();
    if let Some(obj) = incoming
        .get_mut("processes")
        .and_then(Value::as_array_mut)
        .and_then(|arr| arr.first_mut())
        .and_then(Value::as_object_mut)
    {
        obj.insert(
            "client".to_string(),
            json!(format!("Editado {edit_suffix}")),
        );
    }
    let policy = WriteMergePolicy::default();
    let merged = merge_projected_write(&persisted, &incoming, &principal, &policy)
        .map_err(|err| format!("merge legítimo falhou: {err}"))?;
    validate_state(&merged.state, Some(CURRENT_SCHEMA_VERSION))
        .map_err(|err| format!("estado mesclado inválido: {err}"))?;
    if !merged.state.to_string().contains("SEGREDO-PRIV-ALICE") {
        return Err("registro privado oculto perdido no roundtrip de merge".into());
    }
    coverage.projection_roundtrip_ok += 1;

    // Tentativa de colisão com ID privado oculto deve falhar fechada (409).
    let mut collision = projected.state.clone();
    if let Some(arr) = collision.get_mut("processes").and_then(Value::as_array_mut) {
        arr.push(json!({
            "id": "proc-priv-0",
            "number": wave2_fixtures::synthetic_cnj(99_991),
            "client": "Ataque",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    }
    match merge_projected_write(&persisted, &collision, &principal, &policy) {
        Err(ProjectionError::HiddenRecordCollision { .. }) => {
            coverage.projection_attack_blocked += 1;
        }
        other => {
            return Err(format!(
                "colisão de ID oculto deveria retornar 409, obteve {other:?}"
            ));
        }
    }
    Ok(())
}

fn check_security_vault(
    key_a_bytes: &[u8; 32],
    key_b_bytes: &[u8; 32],
    otpauth_input: &str,
    raw_envelope: &[u8],
    coverage: &mut Coverage,
) -> Result<(), String> {
    let key_a = EncryptionKey::from_bytes(*key_a_bytes);
    let key_b = EncryptionKey::from_bytes(*key_b_bytes);

    // Entradas adversariais nunca entram em pânico.
    let _ = parse_otpauth_uri(otpauth_input);
    let _ = TotpCredential::from_qr_payload(otpauth_input);
    let _ = JudicialCredentialVault::open_bytes(raw_envelope, &key_a, "ws-alpha");
    let _ = open_credential_record_bytes(raw_envelope, &key_a, "ws-alpha");

    // Roundtrip + rotação + isolamento de workspace.
    let vault = wave2_fixtures::synthetic_vault("ws-alpha", 2)?;
    let env = vault
        .seal(&key_a, wave2_fixtures::SYNTHETIC_NOW_ISO)
        .map_err(|err| format!("seal falhou: {err}"))?;
    if !matches!(
        JudicialCredentialVault::open(&env, &key_a, "ws-beta"),
        Err(SecurityError::CredentialWorkspaceMismatch)
    ) {
        return Err("cofre abriu com workspaceId divergente".into());
    }
    let rotated =
        reencrypt_credential_envelope(&env, &key_a, &key_b, "ws-alpha", "2026-02-01T12:00:00.000Z")
            .map_err(|err| format!("rotação falhou: {err}"))?;
    if !matches!(
        JudicialCredentialVault::open(&rotated, &key_a, "ws-alpha"),
        Err(SecurityError::DecryptionFailed)
    ) {
        return Err("chave antiga abriu cofre rotacionado".into());
    }
    let reopened = JudicialCredentialVault::open(&rotated, &key_b, "ws-alpha")
        .map_err(|err| format!("abertura pós-rotação falhou: {err}"))?;
    if reopened.len() != 2 {
        return Err("contagem divergente após rotação".into());
    }
    coverage.vault_rotated_ok += 1;
    Ok(())
}

fn check_calculos_wave2(
    pdf_b64: &str,
    xlsx_b64: &str,
    fabrica_json: &Value,
    text: &str,
    coverage: &mut Coverage,
) -> Result<(), String> {
    let opts = OpcoesExtracaoPdf {
        max_bytes: 64 * 1024,
        max_paginas: 16,
    };
    let pdf_res = extrair_texto_pdf_base64_com_opcoes(pdf_b64, &opts);
    let _ = analisar_pdf_cnis_base64_com_opcoes(pdf_b64, &opts);
    let _ = matriz_de_base64(xlsx_b64);
    let xlsx_res = parse_cnis_xlsx_base64(xlsx_b64);
    if pdf_res.is_ok() || xlsx_res.is_ok() {
        coverage.pdf_or_xlsx_ok += 1;
    }

    let _ = read_fabrica_envelope(fabrica_json);
    let _ = describe_fabrica_error(fabrica_json, 422);
    let _ = map_fabrica_cnis_result(fabrica_json);
    let _ = normalize_fabrica_date(Some(text));
    let _ = parse_cnis_extrato(text, false);
    let _ = competencia_de_celula(text);
    let _ = valor_de_celula(text);
    Ok(())
}

fn check_ui_contracts(
    json_text: &str,
    qr_url: &str,
    status: u16,
    coverage: &mut Coverage,
) -> Result<(), String> {
    if let Ok(value) = serde_json::from_str::<Value>(json_text) {
        let _ = serde_json::from_value::<CredentialMetadata>(value.clone());
        if let Ok(dto) = serde_json::from_value::<PublicationDto>(value) {
            let _ = dto.to_view(0);
        }
    }
    let _ = parse_credentials(json_text);
    let _ = parse_totp_verify_response(json_text);
    let _ = parse_collector_diagnose_response(json_text);
    let _ = parse_revoke_trusted_device(json_text);
    let _ = map_state_mutation_error(status, json_text, Some("30"));

    if let Some(clean) = sanitize_qr_data_url(qr_url) {
        let lower = clean.to_ascii_lowercase();
        let allowed_prefix = lower.starts_with("data:image/png;base64,")
            || lower.starts_with("data:image/jpeg;base64,")
            || lower.starts_with("data:image/gif;base64,")
            || lower.starts_with("data:image/webp;base64,");
        if !allowed_prefix || lower.contains("svg") || lower.contains("<script") {
            return Err(format!(
                "sanitize_qr_data_url aceitou URL insegura: {clean}"
            ));
        }
    }
    coverage.ui_contract_checked += 1;
    Ok(())
}

fn check_judicial_ber_pfx(
    bytes: &[u8],
    password: &str,
    coverage: &mut Coverage,
) -> Result<(), String> {
    match inspect_a1_pfx(bytes, password, wave3_fixtures::WAVE3_NOW_SECS) {
        Ok(_) => Err("envelope BER adversarial não deveria abrir como PFX válido".into()),
        Err(err) => {
            let rendered = format!("{err} | {err:?}");
            if rendered.contains(password) {
                return Err("senha vazou em erro/Debug de inspect_a1_pfx".into());
            }
            coverage.ber_pfx_rejected += 1;
            Ok(())
        }
    }
}

fn check_judicial_sidecar(
    url: &str,
    query: &str,
    method: &str,
    coverage: &mut Coverage,
) -> Result<(), String> {
    let _ = is_loopback_host(url);
    match validate_loopback_sidecar_url(url) {
        Ok(parts) => {
            if !is_loopback_host(&parts.host)
                || !matches!(parts.scheme.as_str(), "http" | "https")
                || parts.port == Some(0)
                || parts.username.is_some()
                || parts.password.is_some()
            {
                return Err(format!(
                    "validate_loopback_sidecar_url aceitou URL insegura: scheme={} host={} port={:?}",
                    parts.scheme, parts.host, parts.port
                ));
            }
        }
        Err(_) => coverage.sidecar_url_blocked += 1,
    }
    let _ = SidecarConfig::new(url, "tok-fuzz-sintetico");
    let pje_res = validate_pje_sidecar_read_only_request(
        "pje-trt4-1g",
        "expedientes",
        method,
        Some(query),
        "",
    );
    match pje_res {
        Ok(_) if method != "GET" => {
            return Err(format!(
                "validate_pje_sidecar_read_only_request aceitou verbo mutante {method}"
            ));
        }
        Ok(_) => {}
        Err(_) => coverage.sidecar_guard_blocked += 1,
    }
    Ok(())
}

fn check_storage_wave3(
    key_bytes: &[u8; 32],
    workspace_id: &str,
    doc_id: &str,
    payload: &[u8],
    coverage: &mut Coverage,
) -> Result<(), String> {
    let _ = validate_registry_workspace_id(workspace_id);
    let _ = validate_document_id(doc_id);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("atrium-qa-fuzz-w3-{pid}"));
    let _ = std::fs::remove_dir_all(&dir);
    let outcome = (|| -> Result<(), String> {
        let key = EncryptionKey::from_bytes(*key_bytes);
        let reg = WorkspaceRegistry::new(&dir);
        let _ = reg.register(
            "ws-fuzz-w3",
            "Workspace Fuzz W3",
            wave3_fixtures::WAVE3_NOW_MS,
        );
        let _ = reg.register(workspace_id, "Adversarial", wave3_fixtures::WAVE3_NOW_MS);

        let queue = CollectorQueueStore::for_workspace(&dir, "ws-fuzz-w3", key)
            .map_err(|err| format!("queue fuzz init falhou: {err}"))?;
        let mut req = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
        req.term_id = Some("term-fuzz".to_string());
        let job = queue
            .enqueue_job(&req, wave3_fixtures::WAVE3_NOW_MS)
            .map_err(|err| format!("queue fuzz enqueue falhou: {err}"))?;
        let claimed = queue
            .claim_next_due_job(
                "fuzz-worker",
                Some(CollectorPortal::Djen),
                Some(10_000),
                wave3_fixtures::WAVE3_NOW_MS,
            )
            .map_err(|err| format!("queue fuzz claim falhou: {err}"))?
            .ok_or_else(|| "queue fuzz claim retornou None".to_string())?;
        if claimed.job.job_id != job.job_id {
            return Err("queue fuzz claim retornou job diferente".into());
        }

        let docs = DocumentsStore::for_workspace(
            &dir,
            "ws-fuzz-w3",
            EncryptionKey::from_bytes(*key_bytes),
        )
        .map_err(|err| format!("docs fuzz init falhou: {err}"))?;
        let _ = docs.put(
            PutDocumentInput {
                id: doc_id,
                process_id: Some("proc-fuzz"),
                title: "SEGREDO-DOC-FUZZ",
                mime_type: "application/octet-stream",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: None,
                bytes: payload,
            },
            wave3_fixtures::WAVE3_NOW_MS,
        );
        let saved = docs
            .put(
                PutDocumentInput {
                    id: "doc-fuzz-ok",
                    process_id: Some("proc-fuzz"),
                    title: "SEGREDO-DOC-FUZZ",
                    mime_type: "application/octet-stream",
                    visibility_scope: VisibilityScope::Workspace,
                    owner_user_id: None,
                    bytes: payload,
                },
                wave3_fixtures::WAVE3_NOW_MS,
            )
            .map_err(|err| format!("docs fuzz put falhou: {err}"))?;
        let loaded = docs
            .get(&saved.id)
            .map_err(|err| format!("docs fuzz get falhou: {err}"))?
            .ok_or_else(|| "docs fuzz get retornou None".to_string())?;
        if loaded.bytes != payload {
            return Err("docs fuzz roundtrip divergiu".into());
        }
        if format!("{loaded:?}").contains("SEGREDO-DOC-FUZZ") {
            return Err("título vazou em Debug de LoadedDocument".into());
        }

        // REV-QA-WAVE3 I-2: exercita CommunicationsStore (upsert, idempotência e redação Debug).
        let comms = CommunicationsStore::for_workspace(
            &dir,
            "ws-fuzz-w3",
            EncryptionKey::from_bytes(*key_bytes),
        )
        .map_err(|err| format!("comms fuzz init falhou: {err}"))?;
        let item = NewCommunication {
            source: CommunicationSource::Djen,
            external_id: Some("fuzz-comm-1".to_string()),
            process_number: Some("0000001-00.2024.8.21.0001".to_string()),
            organ: Some("Vara Fuzz".to_string()),
            published_at: Some("2026-01-10".to_string()),
            summary: "SEGREDO-COMM-FUZZ".to_string(),
            body: Some("CORPO-SEGREDO-COMM-FUZZ".to_string()),
            deadline_ref: None,
        };
        let first = comms
            .upsert_batch(std::slice::from_ref(&item), wave3_fixtures::WAVE3_NOW_MS)
            .map_err(|err| format!("comms fuzz upsert 1 falhou: {err}"))?;
        let second = comms
            .upsert_batch(
                std::slice::from_ref(&item),
                wave3_fixtures::WAVE3_NOW_MS + 1,
            )
            .map_err(|err| format!("comms fuzz upsert 2 falhou: {err}"))?;
        if first.inserted != 1 || second.inserted != 0 || second.deduplicated != 1 {
            return Err("comms fuzz idempotência violada".into());
        }
        let rec = comms
            .get(
                &comms
                    .list_page(&Default::default())
                    .map_err(|err| format!("comms fuzz list_page falhou: {err}"))?
                    .items
                    .first()
                    .ok_or_else(|| "comms fuzz list_page retornou vazio".to_string())?
                    .id,
            )
            .map_err(|err| format!("comms fuzz get falhou: {err}"))?
            .ok_or_else(|| "comms fuzz get retornou None".to_string())?;
        let comm_dbg = format!("{rec:?}");
        if comm_dbg.contains("SEGREDO-COMM-FUZZ") || comm_dbg.contains("CORPO-SEGREDO-COMM-FUZZ") {
            return Err("conteúdo vazou em Debug de CommunicationRecord".into());
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    outcome?;
    coverage.storage_wave3_checked += 1;
    Ok(())
}

fn check_ui_wave3_contracts(json_text: &str, coverage: &mut Coverage) -> Result<(), String> {
    let _ = parse_mfa_enroll_response(json_text);
    let _ = parse_mfa_verify_response(json_text);
    let _ = parse_mfa_disable_response(json_text);
    let _ = parse_mfa_rotate_response(json_text);
    let _ = parse_step_up_response(json_text);
    let _ = parse_password_change_response(json_text);
    let _ = parse_admin_users(json_text);
    let _ = parse_admin_invites(json_text);
    let _ = parse_create_invite_response(json_text);
    let _ = parse_admin_invite_revoke_response(json_text);
    let _ = parse_admin_user_mutation_response(json_text);
    let _ = parse_ownership_transfer_response(json_text);
    let _ = parse_cnis_import_response(json_text);

    // Qualquer resposta com ok: false precisa falhar nos parsers de confirmação.
    if let Ok(value) = serde_json::from_str::<Value>(json_text) {
        if value.get("ok").and_then(Value::as_bool) == Some(false) {
            for (name, rejected) in [
                (
                    "parse_mfa_enroll_response",
                    parse_mfa_enroll_response(json_text).is_err(),
                ),
                (
                    "parse_mfa_verify_response",
                    parse_mfa_verify_response(json_text).is_err(),
                ),
                (
                    "parse_mfa_disable_response",
                    parse_mfa_disable_response(json_text).is_err(),
                ),
                (
                    "parse_mfa_rotate_response",
                    parse_mfa_rotate_response(json_text).is_err(),
                ),
                (
                    "parse_step_up_response",
                    parse_step_up_response(json_text).is_err(),
                ),
                (
                    "parse_password_change_response",
                    parse_password_change_response(json_text).is_err(),
                ),
                ("parse_admin_users", parse_admin_users(json_text).is_err()),
                (
                    "parse_admin_invites",
                    parse_admin_invites(json_text).is_err(),
                ),
                (
                    "parse_create_invite_response",
                    parse_create_invite_response(json_text).is_err(),
                ),
                (
                    "parse_admin_invite_revoke_response",
                    parse_admin_invite_revoke_response(json_text).is_err(),
                ),
                (
                    "parse_admin_user_mutation_response",
                    parse_admin_user_mutation_response(json_text).is_err(),
                ),
                (
                    "parse_ownership_transfer_response",
                    parse_ownership_transfer_response(json_text).is_err(),
                ),
                (
                    "parse_cnis_import_response",
                    parse_cnis_import_response(json_text).is_err(),
                ),
            ] {
                if !rejected {
                    return Err(format!("{name} aceitou ok: false"));
                }
            }
        }
    }
    coverage.ui_wave3_checked += 1;
    Ok(())
}

fn check_otpauth_migration(
    valid_entries: &[wave4_fixtures::MigrationEntrySpec],
    url_safe: bool,
    percent_encode: bool,
    adversarial_uri: &str,
    adversarial_expect_rejection: bool,
    selected_index: usize,
    coverage: &mut Coverage,
) -> Result<(), String> {
    // 1. Round-trip multi-conta válido + sigilo em Debug/Display/Serialize.
    let raw = wave4_fixtures::encode_migration_payload(valid_entries, 1, 1, 0, 17);
    let uri = wave4_fixtures::encode_migration_uri(&raw, url_safe, percent_encode);
    let payload = parse_otpauth_migration_payload(&uri)
        .map_err(|err| format!("migration válida rejeitada: {err}"))?;
    if payload.entries().len() != valid_entries.len() {
        return Err("quantidade de contas decodificadas divergiu".into());
    }
    let idx = selected_index % valid_entries.len();
    let entry = select_migration_entry_by_index(payload.entries(), idx)
        .map_err(|err| format!("seleção por índice falhou: {err}"))?;
    let expected_b32 = base32_encode(&valid_entries[idx].secret);
    if entry.secret_base32() != expected_b32 {
        return Err("segredo base32 divergiu no round-trip".into());
    }
    let cred = entry
        .to_totp_credential()
        .map_err(|err| format!("conversão para TotpCredential falhou: {err}"))?;
    if cred.secret_base32() != expected_b32 {
        return Err("segredo de TotpCredential divergiu".into());
    }
    let dbg_payload = format!("{payload:?}");
    let dbg_entry = format!("{entry:?}");
    let disp_entry = format!("{entry}");
    let json_payload = serde_json::to_string(&payload)
        .map_err(|err| format!("serialize MigrationPayload falhou: {err}"))?;
    for (ctx, text) in [
        ("Debug(payload)", dbg_payload.as_str()),
        ("Debug(entry)", dbg_entry.as_str()),
        ("Display(entry)", disp_entry.as_str()),
        ("Serialize(payload)", json_payload.as_str()),
    ] {
        if text.contains(&expected_b32) || text.contains("data=") {
            return Err(format!("{ctx} vazou segredo ou data="));
        }
        if text.contains(&valid_entries[idx].name) {
            return Err(format!("{ctx} vazou nome bruto completo"));
        }
    }
    coverage.migration_roundtrip_ok += 1;

    // 2. Entrada adversarial/malformada: zero pânico, erro sanitizado e falha explícita
    // caso um ramo sabidamente inválido/incompatível (0..=10) seja aceito como TOTP válido.
    match parse_otpauth_migration_payload(adversarial_uri) {
        Ok(adv_payload) => {
            let mut any_rejected = false;
            // Caso SHA256/SHA512/8 dígitos (aceito no parse): deve falhar em to_totp_credential.
            for item in adv_payload.entries() {
                if !item.is_totp_compatible() {
                    if let Err(err) = item.to_totp_credential() {
                        if err.to_string().contains("data=")
                            || err.to_string().contains(item.secret_base32())
                        {
                            return Err("erro de incompatibilidade vazou segredo ou data=".into());
                        }
                        any_rejected = true;
                        coverage.migration_rejected += 1;
                    } else {
                        return Err("entrada incompatível converteu para TotpCredential".into());
                    }
                }
            }
            if adversarial_expect_rejection && !any_rejected {
                return Err(
                    "ramo adversarial de otpauth-migration foi aceito como TOTP compatível".into(),
                );
            }
        }
        Err(err) => {
            if err.to_string().contains("data=") {
                return Err("erro de migration adversarial vazou data=".into());
            }
            coverage.migration_rejected += 1;
        }
    }
    Ok(())
}

fn check_calculos_memorial_xss(
    xss_text: &str,
    decimal_text: &str,
    sexo: &str,
    max_bytes: usize,
    zero_factor: bool,
    coverage: &mut Coverage,
) -> Result<(), String> {
    // 1. Memorial HTML com payload hostil + tabela real de 24 competências corrigidas (B-2).
    let (prev, fator) = wave4_fixtures::synthetic_prev_and_fator_corrigido(24, sexo)?;
    let expected_alfa = if sexo == "feminino" { "0,26" } else { "0,31" };
    if fator.acrescimo_mulher_anos != 0.0 {
        return Err("acrescimo_mulher_anos precisa ser 0.0".into());
    }
    let opcoes = wave4_fixtures::synthetic_memorial_opcoes(xss_text, max_bytes);
    let mem = gerar_memorial_previdenciario(&prev, Some(&fator), &opcoes)
        .map_err(|err| format!("memorial estruturado falhou: {err}"))?;
    if mem.total_linhas_originais < 24 {
        return Err(format!(
            "memorial corrigido 24m sem tabela completa: {} linhas",
            mem.total_linhas_originais
        ));
    }
    if let Some(fm) = &mem.fator_previdenciario {
        if fm.alfa != expected_alfa || fm.acrescimo_mulher_anos != "0,00" {
            return Err(format!(
                "invariante de fator previdenciário no memorial violada: alfa={} acrescimo={}",
                fm.alfa, fm.acrescimo_mulher_anos
            ));
        }
    } else {
        return Err("fator_previdenciario ausente no memorial".into());
    }
    let html_res = renderizar_memorial_html(&mem, &opcoes);
    let html_res_2 = renderizar_memorial_html(&mem, &opcoes);
    if html_res != html_res_2 {
        return Err("renderizar_memorial_html não é determinístico".into());
    }
    match html_res {
        Ok(html) => {
            if html.len() > max_bytes.clamp(4_096, atrium_calculos::memorial::HARD_MAX_BYTES_HTML) {
                return Err("HTML excedeu max_bytes_html".into());
            }
            let lower = html.to_ascii_lowercase();
            if !lower.contains("script-src 'none'") {
                return Err("CSP script-src 'none' ausente no HTML".into());
            }
            for tag in ["<script", "<img", "<svg", "<iframe"] {
                if lower.contains(tag) {
                    return Err(format!("tag proibida {tag} presente no HTML"));
                }
            }
            if html
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return Err("caractere de controle cru presente no HTML".into());
            }
            let mut cursor = html.as_str();
            while let Some(start) = cursor.find('<') {
                let rest = &cursor[start + 1..];
                let Some(end) = rest.find('>') else {
                    return Err("tag HTML não fechada no memorial".into());
                };
                let tag_body = rest[..end].to_ascii_lowercase();
                for bad in ["onerror=", "onload=", "onclick=", "javascript:"] {
                    if tag_body.contains(bad) {
                        return Err(format!("atributo/URI perigoso {bad} dentro de tag real"));
                    }
                }
                cursor = &rest[end + 1..];
            }
        }
        Err(_) => {
            if max_bytes > 64_000 {
                return Err("memorial de 24m abortou com limite folgado".into());
            }
        }
    }

    // 2. format_br_decimal_str nunca emite `+.` nem `-0` espúrio para zero.
    let fmt_none = format_br_decimal_str(decimal_text, None);
    let fmt_two = format_br_decimal_str(decimal_text, Some(2));
    if fmt_none.contains("+.") || fmt_two.contains("+.") {
        return Err(format!(
            "format_br_decimal_str emitiu +. para {decimal_text:?}"
        ));
    }
    let trimmed = decimal_text.trim();
    if matches!(trimmed, "-0" | "-0.0" | "-0.00" | "-0,00")
        && (fmt_none.starts_with('-') || fmt_two.starts_with('-'))
    {
        return Err(format!(
            "format_br_decimal_str emitiu -0 espúrio para {decimal_text:?}"
        ));
    }
    coverage.memorial_xss_checked += 1;

    // 3. conferência de índices (fronteira 9999-12, lacunas e fator zero sem divisão por zero).
    let tabela = json!({
        "9999-12": { "ipca": "0.0000" },
        "2025-01": { "ipca": "0.0050" },
        "2025-03": { "ipca": "0.0040" }
    });
    let lacunas_9999 = detectar_lacunas_competencia(&tabela, "9999-12", "9999-12", "ipca")
        .map_err(|err| format!("detectar_lacunas 9999-12 falhou: {err}"))?;
    if !lacunas_9999.is_empty() {
        return Err("fronteira 9999-12 retornou lacuna inesperada".into());
    }
    let (de, ate, fator) = if zero_factor {
        ("9999-12", "9999-12", "0")
    } else {
        ("2025-01", "2025-03", "1.009020000000")
    };
    let calculo = json!({
        "fontes": [{ "serie": "IPCA", "de": de, "ate": ate }],
        "memoria": [{
            "tipo": "correcao",
            "segmentos": [{ "serie": "IPCA", "de": de, "ate": ate, "fator": fator }]
        }]
    });
    let conf = conferir_indices_oficiais(
        &calculo,
        &tabela,
        &ConferenciaOpcoes {
            tolerancia: Some("0.001".to_string()),
            agora: Some(wave2_fixtures::SYNTHETIC_NOW_ISO.to_string()),
        },
    )
    .map_err(|err| format!("conferir_indices_oficiais falhou: {err}"))?;
    if zero_factor {
        if conf.fontes[0].status != "divergente" || conf.fontes[0].diferenca_percentual.is_some() {
            return Err("fator zero não falhou fechado sem divisão por zero".into());
        }
    } else if conf.fontes[0].lacunas != vec!["2025-02".to_string()] {
        return Err("lacuna 2025-02 não foi detectada corretamente".into());
    }
    coverage.conferencia_checked += 1;
    Ok(())
}

fn check_core_tasks_wave4(
    marker: &str,
    text: &str,
    flag_on: u8,
    use_nivel: bool,
    owner_a_is_alice: bool,
    malformed_legacy_pubs: bool,
    coverage: &mut Coverage,
) -> Result<(), String> {
    // 1. task_assignees: normalização, ambiguidade e deduplicação.
    let members = wave4_fixtures::synthetic_members();
    let idx = build_member_index(&members);
    if idx.get_by_name("João Silva").is_some() {
        return Err("nome ambíguo resolveu membro".into());
    }
    let _ = normalize_member_key(text);
    let task_assign = json!({
        "assigneeUserId": text,
        "responsible": "Alice Martins",
        "followerUserIds": ["u-alice", "u-bob", "u-bob", "u-inactive"],
        "responsibles": ["Alice Martins", "João Silva", text]
    });
    let resolved = resolve_task_assignees(&task_assign, &members);
    if resolved.follower_user_ids.len() > MAX_TASK_FOLLOWERS {
        return Err("followers excederam MAX_TASK_FOLLOWERS".into());
    }
    let unique_followers: HashSet<&String> = resolved.follower_user_ids.iter().collect();
    if unique_followers.len() != resolved.follower_user_ids.len() {
        return Err("follower_user_ids contém duplicatas".into());
    }
    if let Some(ref primary) = resolved.assignee_user_id {
        if resolved.follower_user_ids.contains(primary) {
            return Err("responsável principal duplicado em follower_user_ids".into());
        }
    }

    // 2. task_context_brief: sigilo em qualquer uma das três entradas (B-1).
    let cnj = wave2_fixtures::synthetic_cnj(444);
    let mut pub_obj =
        json!({ "title": format!("Pub {marker}"), "source": "djen", "publishedAt": "2026-01-10" });
    let mut proc_obj = json!({ "number": cnj, "client": format!("Cli {marker}"), "court": format!("Vara {marker}"), "lastMovement": format!("Mov {marker}") });
    let mut task_obj = json!({ "process": cnj, "client": format!("CliT {marker}"), "history": [{ "action": format!("Ato {marker}"), "actor": format!("Ator {marker}") }] });
    let target = match flag_on % 3 {
        0 => &mut pub_obj,
        1 => &mut proc_obj,
        _ => &mut task_obj,
    };
    if use_nivel {
        target["nivelSigilo"] = json!(2);
    } else {
        target["segredoJustica"] = json!(true);
    }
    let lines = build_task_context_lines(Some(&pub_obj), Some(&proc_obj), Some(&task_obj), 5);
    let block = build_task_context_block(Some(&pub_obj), Some(&proc_obj), Some(&task_obj));
    if lines.iter().any(|l| l.contains(marker)) || block.contains(marker) {
        return Err("B-1 regressão: marcador sigiloso vazou no task_context_brief".into());
    }
    if !block.contains(SEGREDO_PLACEHOLDER) {
        return Err("task_context_brief sob sigilo omitiu SEGREDO_PLACEHOLDER".into());
    }

    // 3. task_duplicate_review: isolamento privado, cross-workspace independente (B-1) e auditoria.
    let owner_a = if owner_a_is_alice { "u-alice" } else { "u-bob" };
    let owner_b = if owner_a_is_alice { "u-bob" } else { "u-alice" };
    let t_a1 = wave4_fixtures::make_synthetic_task(
        "fa-1",
        &cnj,
        "fp-1",
        "2026-03-01",
        "private",
        Some(owner_a),
        "ws-alpha",
        "2026-01-10T10:00:00.000Z",
    );
    let t_a2 = wave4_fixtures::make_synthetic_task(
        "fa-2",
        &cnj,
        "fp-2",
        "2026-03-01",
        "private",
        Some(owner_a),
        "ws-alpha",
        "2026-01-11T10:00:00.000Z",
    );
    let t_b1 = wave4_fixtures::make_synthetic_task(
        "fb-1",
        &cnj,
        "fp-3",
        "2026-03-01",
        "private",
        Some(owner_b),
        "ws-alpha",
        "2026-01-10T10:00:00.000Z",
    );
    let t_a_ws_beta = wave4_fixtures::make_synthetic_task(
        "fa-ws-beta",
        &cnj,
        "fp-4",
        "2026-03-01",
        "private",
        Some(owner_a),
        "ws-beta",
        "2026-01-10T10:00:00.000Z",
    );
    let t_off_alpha = wave4_fixtures::make_synthetic_task(
        "foff-alpha",
        &cnj,
        "fp-5",
        "2026-03-01",
        "office",
        None,
        "ws-alpha",
        "2026-01-10T10:00:00.000Z",
    );
    let t_off_beta = wave4_fixtures::make_synthetic_task(
        "foff-beta",
        &cnj,
        "fp-6",
        "2026-03-01",
        "office",
        None,
        "ws-beta",
        "2026-01-10T10:00:00.000Z",
    );
    if tasks_share_isolated_scope(&t_a1, None, &t_b1, None) {
        return Err("tarefas de donos diferentes compartilharam escopo".into());
    }
    if tasks_share_isolated_scope(&t_a1, None, &t_a_ws_beta, None) {
        return Err(
            "tarefas privadas do mesmo dono em workspaces distintos compartilharam escopo".into(),
        );
    }
    if tasks_share_isolated_scope(&t_off_alpha, None, &t_off_beta, None) {
        return Err("tarefas office em workspaces distintos compartilharam escopo".into());
    }
    let tasks = vec![t_a1, t_a2, t_b1, t_a_ws_beta, t_off_alpha, t_off_beta];
    let plan = plan_task_duplicate_candidate_pairs(&tasks, None, None, 10);
    if plan.pairs.len() != 1 {
        return Err(format!(
            "esperava 1 par isolado, obteve {}",
            plan.pairs.len()
        ));
    }
    let mut state = AppState {
        schema_version: 12,
        data_version: Some(12),
        app_version: Some("3.5.1".to_string()),
        tasks,
        ..AppState::default()
    };
    let outcome = apply_task_group_consolidation(
        &mut state,
        "fa-2",
        &[
            "fa-1".to_string(),
            "fb-1".to_string(),
            "fa-ws-beta".to_string(),
            "foff-alpha".to_string(),
            "foff-beta".to_string(),
        ],
        "QA",
        wave2_fixtures::SYNTHETIC_NOW_ISO,
        "dup",
        "humana",
    );
    if outcome.absorbed != vec!["fa-1".to_string()] || outcome.audit_entries.len() != 1 {
        return Err("consolidação não isolou fa-1 de outros donos/workspaces".into());
    }
    let audit = &outcome.audit_entries[0];
    if audit.get("scope").and_then(Value::as_str) != Some("private")
        || audit.get("privateOwnerUserId").and_then(Value::as_str) != Some(owner_a)
        || audit.get("workspaceId").and_then(Value::as_str) != Some("ws-alpha")
    {
        return Err("audit_entries sem scope/owner/workspaceId coerentes".into());
    }

    // 4. projection chave legada "publications".
    let leg_state = wave4_fixtures::synthetic_legacy_publications_state(malformed_legacy_pubs);
    let secretary = PrincipalContext::from_role("u-sec", "u-sec", PrincipalRole::Secretary)
        .with_workspace("ws-alpha")
        .with_access_mode(AccessMode::Enforced);
    let proj = project_state_for_principal(&leg_state, &secretary)
        .map_err(|err| format!("projeção publications secretária falhou: {err}"))?;
    let pub_count = proj.state["publications"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(usize::MAX);
    if pub_count != 0 {
        return Err("secretária recebeu itens da chave legada publications".into());
    }
    coverage.core_wave4_checked += 1;
    Ok(())
}

fn check_ui_wave5_deeplink(
    query: &str,
    filename: &str,
    json_text: &str,
    screen_index: usize,
    tab_index: usize,
    coverage: &mut Coverage,
) -> Result<(), String> {
    // 1. Round-trip determinístico de deep-link para tela/aba selecionada.
    let screens: Vec<Screen> = Screen::all().into_iter().chain(Screen::extras()).collect();
    let screen = screens[screen_index % screens.len()];
    let tab = [AccountTab::Account, AccountTab::Admin, AccountTab::Backups][tab_index % 3];
    let formatted = format_deep_link_query(screen, tab);
    let parsed_roundtrip = parse_deep_link(&formatted)
        .ok_or_else(|| format!("roundtrip deep-link falhou para {formatted}"))?;
    if parsed_roundtrip.screen != screen {
        return Err("screen divergiu no roundtrip de deep-link".into());
    }
    if screen == Screen::Acesso && parsed_roundtrip.account_tab != Some(tab) {
        return Err("account_tab divergiu no roundtrip de deep-link".into());
    }

    // Query adversarial: sem pânico, e se aceitar nunca pode combinar `tab` com tela != Acesso.
    if let Some(link) = parse_deep_link(query) {
        if link.screen != Screen::Acesso && link.account_tab.is_some() {
            return Err("parse_deep_link aceitou tab em tela diferente de Acesso".into());
        }
    }

    // 2. Sanitização de filename do memorial.
    let safe = sanitize_memorial_filename(filename);
    if !safe.ends_with(".html") || safe.contains('/') || safe.contains('\\') || safe.contains("..")
    {
        return Err(format!("filename sanitizado inválido: {safe:?}"));
    }
    if !safe
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(format!(
            "filename sanitizado contém caractere inválido: {safe:?}"
        ));
    }
    if sanitize_memorial_filename(&safe) != safe {
        return Err("sanitize_memorial_filename não é idempotente".into());
    }

    // 3. Parsers Wave 5 sem pânico e rejeitando `ok: false`.
    let _ = parse_calculation_memorial_response(json_text);
    let _ = parse_qr_inspect_response(json_text);
    let _ = parse_credential_audit_response(json_text);
    if let Ok(value) = serde_json::from_str::<Value>(json_text) {
        if value.get("ok").and_then(Value::as_bool) == Some(false) {
            for (name, rejected) in [
                (
                    "parse_calculation_memorial_response",
                    parse_calculation_memorial_response(json_text).is_err(),
                ),
                (
                    "parse_qr_inspect_response",
                    parse_qr_inspect_response(json_text).is_err(),
                ),
                (
                    "parse_credential_audit_response",
                    parse_credential_audit_response(json_text).is_err(),
                ),
            ] {
                if !rejected {
                    return Err(format!("{name} aceitou ok: false"));
                }
            }
        }
    }
    coverage.ui_wave5_checked += 1;
    Ok(())
}
