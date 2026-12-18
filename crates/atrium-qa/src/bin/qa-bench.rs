//! Microbenchmarks simples com `std::time::Instant` (sem `criterion`).
//!
//! Uso:
//! ```text
//! cargo run -p atrium-qa --bin qa-bench -- --small
//! cargo run -p atrium-qa --bin qa-bench -- --iterations 1000 --warmup 50 --json
//! ```
//!
//! Mede primitivas de `atrium-security` e `atrium-server` já integradas na main:
//! AES-256-GCM (1 KiB/64 KiB, encrypt/decrypt), SHA-256, token base64url,
//! revisão/ETag, verificação TOTP, hash/consumo de código de recuperação,
//! throttle, resolução de estáticos e validação de schema. Sem rede e sem
//! dados reais; os tempos são os observados nesta máquina.

use std::hint::black_box;
use std::time::{Duration, Instant};

use atrium_qa::StaticFixture;
use atrium_security::{
    consume_recovery_code, decrypt_bytes, encrypt_bytes, etag_matches, generate_recovery_codes,
    generate_totp, generate_totp_secret, hash_recovery_code, principal_tag, random_token_base64url,
    sha256_hex, state_etag, totp_counter_at, verify_totp, EncryptionKey, LoginAttempts, Revision,
};
use atrium_server::ports::{SchemaVersionValidator, StateValidationError, StateValidator};
use atrium_server::static_files::{resolve_static_file, StaticResolution};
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
