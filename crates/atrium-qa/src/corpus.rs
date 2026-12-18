//! Geração de entradas sintéticas adversariais para testes, fuzz e benchmarks.
//!
//! Nada aqui usa dados reais: caminhos, envelopes e valores de schema são
//! montados a partir de tokens e templates públicos do contrato.

use crate::rng::DeterministicRng;
use serde_json::{json, Value};

/// Tokens de caminho usados para montar entradas adversariais de estáticos.
pub const PATH_TOKENS: &[&str] = &[
    "..",
    ".",
    "%2e",
    "%2e%2e",
    "%252e%252e",
    "%2f",
    "%5c",
    "%00",
    "\\",
    "....",
    "..%2f",
    "..%5c",
    ".%2e",
    "%2e.",
    "assets",
    "assets/..",
    "css",
    "js",
    "data",
    "lib",
    "tests",
    "scripts",
    ".git",
    ".env",
    "index.html",
    "app.css",
    "app.js",
    "security.json",
    "Cargo.toml",
    "package.json",
    "x.key",
    "x.pem",
    "x.exe",
    "x.html",
    "x.json",
    "x",
    "",
    "trabalho",
    "processos",
    "login",
    "é",
    "😀",
];

const PATH_PREFIXES: &[&str] = &[
    "",
    "/",
    "//",
    "\\",
    "/assets/",
    "/assets/../",
    "/assets/%2e%2e/",
    "/%2e%2e/",
    "/data/",
    "/.git/",
    "/js/",
    "/css/",
    "/trabalho/processos/",
    "/login",
    "/%00",
];

const PATH_SEPARATORS: &[&str] = &["/", "//", "\\", "%2f", "%5c", "/./"];

const QUERY_FRAGMENTS: &[&str] = &[
    "?x=1",
    "?cache=..",
    "?file=.env",
    "?p=%2e%2e",
    "#frag",
    "#../x",
    "#%00",
];

/// Caminho adversarial montado a partir de tokens de travessia, segmentos
/// ocultos, separadores alternativos, query/fragment e sequências longas.
pub fn adversarial_path(rng: &mut DeterministicRng) -> String {
    let mut output = String::new();
    if let Some(prefix) = rng.pick(PATH_PREFIXES) {
        output.push_str(prefix);
    }
    let segments = rng.index(6);
    for index in 0..segments {
        if index > 0 {
            if let Some(separator) = rng.pick(PATH_SEPARATORS) {
                output.push_str(separator);
            }
        }
        if let Some(token) = rng.pick(PATH_TOKENS) {
            output.push_str(token);
        }
    }
    if rng.chance(25) {
        if let Some(fragment) = rng.pick(QUERY_FRAGMENTS) {
            output.push_str(fragment);
        }
    }
    if rng.chance(10) {
        output.push_str(&"a".repeat(rng.index(300)));
    }
    output
}

/// String de caminho composta por caracteres arbitrários (inclui NUL, Unicode
/// e percent-encoding incompleto), limitada a `max_len` bytes aproximados.
pub fn random_path_chars(rng: &mut DeterministicRng, max_len: usize) -> String {
    const CHARS: &[char] = &[
        'a', 'b', 'c', '.', '/', '\\', '%', '2', 'e', 'f', '5', 'c', '0', '-', '_', '~', '?', '#',
        ':', '\0', 'é', '😀', ' ', '@',
    ];
    let len = rng.index(max_len + 1);
    let mut output = String::new();
    for _ in 0..len {
        if let Some(character) = rng.pick(CHARS) {
            output.push(*character);
        }
    }
    output
}

fn random_b64ish(rng: &mut DeterministicRng) -> String {
    const ALPHABET: &[&str] = &[
        "A", "b", "C", "d", "0", "9", "-", "_", "+", "/", "=", "==", "!", " ", "é",
    ];
    let len = rng.index(48);
    let mut output = String::new();
    for _ in 0..len {
        if let Some(token) = rng.pick(ALPHABET) {
            output.push_str(token);
        }
    }
    output
}

/// Texto parecido com um envelope JSON (às vezes válido, às vezes truncado).
pub fn json_like_text(rng: &mut DeterministicRng) -> String {
    let mut object = serde_json::Map::new();
    match rng.index(6) {
        0 => {
            object.insert("iv".into(), json!(random_b64ish(rng)));
            object.insert("tag".into(), json!(random_b64ish(rng)));
            object.insert("ciphertext".into(), json!(random_b64ish(rng)));
        }
        1 => {
            object.insert("version".into(), json!(rng.below(3)));
            object.insert(
                "algorithm".into(),
                json!(["aes-256-gcm", "outro"][rng.index(2)]),
            );
            object.insert(
                "encrypted".into(),
                json!({
                    "iv": random_b64ish(rng),
                    "tag": random_b64ish(rng),
                    "ciphertext": random_b64ish(rng),
                }),
            );
        }
        2 => {
            object.insert("version".into(), json!(1));
            object.insert("schemaVersion".into(), json!(rng.below(16)));
            object.insert("appVersion".into(), json!("3.5.1"));
            object.insert("algorithm".into(), json!("aes-256-gcm"));
            object.insert("revision".into(), json!(random_b64ish(rng)));
            object.insert(
                "encrypted".into(),
                json!({
                    "iv": random_b64ish(rng),
                    "tag": random_b64ish(rng),
                    "ciphertext": random_b64ish(rng),
                }),
            );
            object.insert("updatedAt".into(), json!("2026-01-01T00:00:00.000Z"));
        }
        3 => {
            object.insert("version".into(), json!(rng.below(16)));
            object.insert("revision".into(), json!(random_b64ish(rng)));
            object.insert(
                "encrypted".into(),
                json!({
                    "iv": random_b64ish(rng),
                    "tag": random_b64ish(rng),
                    "ciphertext": random_b64ish(rng),
                }),
            );
            object.insert("updatedAt".into(), json!("2026-01-01T00:00:00.000Z"));
        }
        4 => {
            object.insert("format".into(), json!("atrium-encrypted-backup-v1"));
            object.insert("workspaceId".into(), json!("ws-sintetico"));
            object.insert("checksum".into(), json!(rng.alnum(64)));
            object.insert(
                "encryptedState".into(),
                json!({
                    "iv": random_b64ish(rng),
                    "tag": random_b64ish(rng),
                    "ciphertext": random_b64ish(rng),
                }),
            );
        }
        _ => {}
    }
    let mut text = Value::Object(object).to_string();
    match rng.index(5) {
        0 if !text.is_empty() => {
            let mut cut = rng.index(text.len());
            while cut > 0 && !text.is_char_boundary(cut) {
                cut -= 1;
            }
            text.truncate(cut);
        }
        1 => text.push_str("%%%"),
        2 => text.push('"'),
        _ => {}
    }
    text
}

/// Valor JSON arbitrário com foco nos campos de schema do estado.
pub fn random_schema_value(rng: &mut DeterministicRng) -> Value {
    let number = rng.below(20);
    match rng.index(9) {
        0 => json!({}),
        1 => json!({ "schemaVersion": number }),
        2 => json!({ "dataVersion": number }),
        3 => json!({ "schemaVersion": number, "dataVersion": rng.below(20) }),
        4 => {
            let text = ["12", "13", "futuro", "-1", ""][rng.index(5)];
            json!({ "schemaVersion": text })
        }
        5 => json!({ "schemaVersion": -1.5 }),
        6 => json!({ "dataVersion": 99, "schemaVersion": 5 }),
        7 => json!({ "schemaVersion": u64::MAX }),
        _ => json!({
            "schemaVersion": 12,
            "colecoes": { "processos": [], "publicacoes": [] },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geradores_sao_deterministicos_por_seed() {
        let mut first = DeterministicRng::new(11);
        let mut second = DeterministicRng::new(11);
        for _ in 0..32 {
            assert_eq!(adversarial_path(&mut first), adversarial_path(&mut second));
            assert_eq!(json_like_text(&mut first), json_like_text(&mut second));
            assert_eq!(
                random_schema_value(&mut first),
                random_schema_value(&mut second)
            );
        }
    }

    #[test]
    fn texto_json_gerado_as_vezes_e_valido() {
        let mut rng = DeterministicRng::new(3);
        let mut valid = 0;
        for _ in 0..200 {
            if serde_json::from_str::<Value>(&json_like_text(&mut rng)).is_ok() {
                valid += 1;
            }
        }
        assert!(valid > 0, "o gerador precisa produzir JSON válido");
    }
}
