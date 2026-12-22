//! Rotas HTTP de importação CNIS e execução de cálculos jurídicos no servidor.
//!
//! Contratos alinhados a `crates/atrium-ui/src/api.rs`:
//! - `POST /api/calculations/cnis/import`: `{ format, contentBase64?, text? }`
//!   -> `200 { ok: true, source, links: [...], warnings: [...] }`
//! - `POST /api/calculations/run`: `{ kind, payload }`
//!   -> `200 { ok: true, kind, result }`
//! - `POST /api/calculations/memorial`: `{ kind, titulo?, numeroProcesso?, interessado?, payload }`
//!   -> `200 { ok: true, kind, filename, contentType, sha256, memorial, html }`
//!
//! Toda decodificação, cálculo e geração de memorial roda em
//! `tokio::task::spawn_blocking`, usando exclusivamente `atrium-calculos`
//! (preservando o fator previdenciário com alfa `0,31` masculino / `0,26`
//! feminino sem acréscimo de 5 anos e o motor LC 142 34/34). O teto de 10 MiB
//! decodificados do CNIS é aplicado apenas na rota de importação, sem ampliar
//! o teto global das demais rotas.

use std::collections::BTreeSet;
use std::fmt;

use atrium_calculos::civel::{build_civel_calculation, CivelInput, CivelResult, SemDependencias};
use atrium_calculos::cnis::parse_cnis_text;
use atrium_calculos::cnis_extrato::{parse_cnis_extrato, CnisExtrato};
use atrium_calculos::cnis_pdf::{analisar_pdf_cnis_base64_com_opcoes, OpcoesExtracaoPdf};
use atrium_calculos::cnis_planilha::{
    parse_cnis_planilha, parse_cnis_xlsx_base64, CnisPlanilhaInput,
};
use atrium_calculos::conferencia_indices::{
    conferir_indices_civel, ConferenciaOpcoes, ConferenciaResultado,
};
use atrium_calculos::lc142::calculate_case as calculate_lc142_case;
use atrium_calculos::lc142_persistence::json_ordenado;
use atrium_calculos::memorial::{
    gerar_memorial_civel, gerar_memorial_lc142, gerar_memorial_previdenciario,
    gerar_memorial_trabalhista, renderizar_memorial_html, ContextoProcesso, MemorialCalculo,
    MemorialLimites, MemorialOpcoes, DEFAULT_MAX_CARACTERES_TEXTO, DEFAULT_MAX_LINHAS_TABELA,
};
use atrium_calculos::previdenciario::{
    build_previdenciario_calculation, PrevidenciarioInput, PrevidenciarioResult,
};
use atrium_calculos::retorno::{fator_previdenciario, FatorPrevidenciarioResult};
use atrium_calculos::tempo_contribuicao::{calcular_tempo_contribuicao, TempoInput};
use atrium_calculos::trabalhista::{
    build_trabalhista_calculation, TrabalhistaInput, TrabalhistaResult,
};
use atrium_security::{sha256_hex, SecretString};
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::app::{
    code_payload_too_large, context_from_request, ensure_allowed_origin, ensure_json_content_type,
    now_ms_i64, parse_json_body, principal_context_from_session, read_body_limited,
    require_mutation_session_async, scrub_opt_string, scrub_string, AppState,
};
use crate::error::ApiError;
use crate::timefmt::format_iso8601_utc;

/// Limite máximo decodificado do arquivo/texto CNIS (10 MiB).
pub const MAX_CNIS_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
/// Limite do corpo JSON da rota de importação CNIS (15 MiB para comportar base64 de 10 MiB).
pub const CNIS_IMPORT_BODY_LIMIT: usize = 15 * 1024 * 1024;
/// Limite do corpo JSON da rota de execução de cálculos (1 MiB).
pub const CALCULATION_RUN_BODY_LIMIT: usize = 1024 * 1024;
/// Limite do corpo JSON da rota de geração de memorial (2 MiB).
pub const CALCULATION_MEMORIAL_BODY_LIMIT: usize = 2 * 1024 * 1024;
/// Teto máximo do HTML gerado pelo memorial (1 MiB).
pub const MEMORIAL_MAX_BYTES_HTML: usize = 1_048_576;
/// Limite máximo de caracteres do título opcional do memorial.
pub const MEMORIAL_MAX_TITULO_CHARS: usize = 160;
/// Limite máximo de caracteres do número do processo opcional do memorial.
pub const MEMORIAL_MAX_PROCESSO_CHARS: usize = 64;
/// Limite máximo de caracteres do interessado opcional do memorial.
pub const MEMORIAL_MAX_INTERESSADO_CHARS: usize = 160;
/// Tipos de cálculo aceitos por `POST /api/calculations/run`.
pub const CALCULATION_KINDS: &[&str] = &[
    "cnis",
    "previdenciario",
    "lc142",
    "tempo_contribuicao",
    "civel",
    "trabalhista",
];
/// Tipos de cálculo aceitos por `POST /api/calculations/memorial`.
pub const MEMORIAL_KINDS: &[&str] = &["previdenciario", "lc142", "civel", "trabalhista"];

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CnisImportRequest {
    #[serde(default)]
    format: String,
    #[serde(default, alias = "content_base64", alias = "base64")]
    content_base64: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

impl fmt::Debug for CnisImportRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CnisImportRequest")
            .field("format", &self.format)
            .field(
                "content_base64",
                &self.content_base64.as_ref().map(|_| "<redigido>"),
            )
            .field("text", &self.text.as_ref().map(|_| "<redigido>"))
            .finish()
    }
}

impl Drop for CnisImportRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.format);
        scrub_opt_string(&mut self.content_base64);
        scrub_opt_string(&mut self.text);
    }
}

#[derive(Default, Deserialize)]
struct CalculationRunRequest {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    payload: Value,
}

impl fmt::Debug for CalculationRunRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalculationRunRequest")
            .field("kind", &self.kind)
            .field("payload", &"<redigido>")
            .finish()
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CalculationMemorialRequest {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    titulo: Option<String>,
    #[serde(default, alias = "numero_processo")]
    numero_processo: Option<String>,
    #[serde(default)]
    interessado: Option<String>,
    #[serde(default)]
    payload: Value,
}

impl fmt::Debug for CalculationMemorialRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CalculationMemorialRequest")
            .field("kind", &self.kind)
            .field("titulo", &self.titulo.as_ref().map(|_| "<redigido>"))
            .field(
                "numero_processo",
                &self.numero_processo.as_ref().map(|_| "<redigido>"),
            )
            .field(
                "interessado",
                &self.interessado.as_ref().map(|_| "<redigido>"),
            )
            .field("payload", &"<redigido>")
            .finish()
    }
}

impl Drop for CalculationMemorialRequest {
    fn drop(&mut self) {
        scrub_string(&mut self.kind);
        scrub_opt_string(&mut self.titulo);
        scrub_opt_string(&mut self.numero_processo);
        scrub_opt_string(&mut self.interessado);
    }
}

fn validate_memorial_meta_field(
    raw: Option<String>,
    max_chars: usize,
    label: &str,
) -> Result<Option<String>, ApiError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    if value.chars().any(char::is_control) {
        return Err(ApiError::bad_request(format!(
            "O campo {label} contém caracteres de controle inválidos."
        ))
        .with_code("INVALID_CALCULATION_PAYLOAD"));
    }
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().count() > max_chars {
        return Err(ApiError::bad_request(format!(
            "O campo {label} excede o limite de {max_chars} caracteres."
        ))
        .with_code("INVALID_CALCULATION_PAYLOAD"));
    }
    Ok(Some(trimmed.to_string()))
}

fn sanitize_memorial_filename(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dot = false;
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        let allowed = lower.is_ascii_lowercase()
            || lower.is_ascii_digit()
            || lower == '-'
            || lower == '_'
            || lower == '.';
        if !allowed {
            continue;
        }
        if lower == '.' && prev_dot {
            continue;
        }
        prev_dot = lower == '.';
        out.push(lower);
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "memorial.html".to_string()
    } else if trimmed.ends_with(".html") {
        trimmed.to_string()
    } else {
        format!("{trimmed}.html")
    }
}

fn build_memorial_filename(kind: &str, gerado_em: &str) -> String {
    let date_digits: String = gerado_em
        .chars()
        .take(10)
        .filter(|ch| ch.is_ascii_digit())
        .collect();
    let date_suffix = if date_digits.len() == 8 {
        date_digits
    } else {
        "00000000".to_string()
    };
    sanitize_memorial_filename(&format!("memorial-{kind}-{date_suffix}.html"))
}

fn apply_custom_memorial_title(
    memorial: &mut MemorialCalculo,
    titulo: Option<&str>,
) -> Result<(), ApiError> {
    let Some(custom) = titulo else {
        return Ok(());
    };
    memorial.titulo = custom.to_string();
    memorial.sha256.clear();
    memorial.codigo_verificacao.clear();
    let value = serde_json::to_value(&*memorial).map_err(|_| ApiError::internal())?;
    let hash = sha256_hex(json_ordenado(&value).as_bytes());
    let short_id: String = hash.chars().take(12).collect::<String>().to_uppercase();
    memorial.codigo_verificacao = format!("ATR-{short_id}");
    memorial.sha256 = hash;
    Ok(())
}

fn no_store_json_response(status: StatusCode, value: Value) -> Response {
    let mut response = (status, Json(value)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn ensure_calculations_allowed(
    state: &AppState,
    session: &crate::ports::SessionInfo,
) -> Result<(), ApiError> {
    let principal = principal_context_from_session(session, now_ms_i64(state));
    if principal.is_unknown() || principal.is_secretary_restricted() {
        return Err(
            ApiError::forbidden("Você não tem permissão para acessar cálculos jurídicos.")
                .with_code("FORBIDDEN"),
        );
    }
    Ok(())
}

fn normalize_base64_input(raw: &str) -> Result<String, ApiError> {
    let mut compact: String = raw.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        scrub_string(&mut compact);
        return Err(
            ApiError::bad_request("Conteúdo base64 do arquivo CNIS ausente ou vazio.")
                .with_code("INVALID_CNIS_INPUT"),
        );
    }
    let max_encoded_len = MAX_CNIS_UPLOAD_BYTES.div_ceil(3).saturating_mul(4);
    if compact.len() > max_encoded_len {
        scrub_string(&mut compact);
        return Err(
            ApiError::payload_too_large("O arquivo CNIS excede o limite de 10 MiB.")
                .with_code("PAYLOAD_TOO_LARGE"),
        );
    }
    Ok(compact)
}

/// Valida o alfabeto, o padding e o tamanho exato decodificado de um payload
/// base64 **sem** alocar o buffer binário decodificado, evitando dupla
/// decodificação quando `atrium-calculos` recebe a string base64 (S-01).
fn validate_base64_limited(raw: &str) -> Result<SecretString, ApiError> {
    let mut compact = normalize_base64_input(raw)?;
    let bytes = compact.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        scrub_string(&mut compact);
        return Err(
            ApiError::bad_request("Conteúdo base64 do arquivo CNIS inválido.")
                .with_code("INVALID_CNIS_INPUT"),
        );
    }
    let padding = if bytes.ends_with(b"==") {
        2usize
    } else if bytes.ends_with(b"=") {
        1usize
    } else {
        0usize
    };
    let body_len = bytes.len() - padding;
    let alphabet_ok = bytes[..body_len]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/');
    if !alphabet_ok {
        scrub_string(&mut compact);
        return Err(
            ApiError::bad_request("Conteúdo base64 do arquivo CNIS inválido.")
                .with_code("INVALID_CNIS_INPUT"),
        );
    }
    let decoded_len = (bytes.len() / 4).saturating_mul(3).saturating_sub(padding);
    if decoded_len == 0 {
        scrub_string(&mut compact);
        return Err(ApiError::bad_request("O arquivo CNIS enviado está vazio.")
            .with_code("INVALID_CNIS_INPUT"));
    }
    if decoded_len > MAX_CNIS_UPLOAD_BYTES {
        scrub_string(&mut compact);
        return Err(
            ApiError::payload_too_large("O arquivo CNIS excede o limite de 10 MiB.")
                .with_code("PAYLOAD_TOO_LARGE"),
        );
    }
    Ok(SecretString::new(compact))
}

fn decode_base64_bytes_limited(raw: &str) -> Result<Vec<u8>, ApiError> {
    let compact = validate_base64_limited(raw)?;
    let decoded = STANDARD
        .decode(compact.expose_secret().as_bytes())
        .map_err(|_| {
            ApiError::bad_request("Conteúdo base64 do arquivo CNIS inválido.")
                .with_code("INVALID_CNIS_INPUT")
        })?;
    if decoded.is_empty() {
        return Err(ApiError::bad_request("O arquivo CNIS enviado está vazio.")
            .with_code("INVALID_CNIS_INPUT"));
    }
    if decoded.len() > MAX_CNIS_UPLOAD_BYTES {
        return Err(
            ApiError::payload_too_large("O arquivo CNIS excede o limite de 10 MiB.")
                .with_code("PAYLOAD_TOO_LARGE"),
        );
    }
    Ok(decoded)
}

fn extrato_to_links(extrato: &CnisExtrato) -> Vec<Value> {
    extrato
        .vinculos
        .iter()
        .map(|vinculo| {
            let mut indicadores = BTreeSet::new();
            for comp in &vinculo.competencias {
                for ind in &comp.indicadores {
                    let trimmed = ind.trim();
                    if !trimmed.is_empty() {
                        indicadores.insert(trimmed.to_string());
                    }
                }
            }
            let mut value = serde_json::to_value(vinculo).unwrap_or_else(|_| json!({}));
            if let Some(obj) = value.as_object_mut() {
                let ind_list: Vec<String> = indicadores.into_iter().collect();
                if !ind_list.is_empty() {
                    obj.insert("indicadores".to_string(), json!(ind_list));
                }
            }
            value
        })
        .collect()
}

fn import_from_text_or_fallback(
    text: &str,
    source_label: &str,
    extra_warnings: Vec<String>,
) -> Result<Value, ApiError> {
    if let Ok(extrato) = parse_cnis_extrato(text, false) {
        if !extrato.vinculos.is_empty() {
            let mut warnings = extra_warnings;
            warnings.extend(extrato.avisos.clone());
            return Ok(json!({
                "ok": true,
                "source": source_label,
                "links": extrato_to_links(&extrato),
                "warnings": warnings,
                "summary": extrato.resumo,
            }));
        }
    }
    let parsed = parse_cnis_text(text)
        .map_err(|err| ApiError::bad_request(err.to_string()).with_code("INVALID_CNIS_INPUT"))?;
    let link = json!({
        "empregador": "Texto CNIS importado",
        "competencias": parsed.competencias,
    });
    let mut warnings = extra_warnings;
    warnings.extend(parsed.avisos);
    Ok(json!({
        "ok": true,
        "source": source_label,
        "links": [link],
        "warnings": warnings,
        "summary": parsed.resumo,
    }))
}

fn extract_text_payload(
    text: Option<SecretString>,
    content_base64: Option<SecretString>,
) -> Result<SecretString, ApiError> {
    if let Some(raw_text) = text {
        let raw_slice = raw_text.expose_secret();
        if raw_slice.len() > MAX_CNIS_UPLOAD_BYTES {
            return Err(
                ApiError::payload_too_large("O texto CNIS excede o limite de 10 MiB.")
                    .with_code("PAYLOAD_TOO_LARGE"),
            );
        }
        let stripped = raw_slice.strip_prefix('\u{feff}').unwrap_or(raw_slice);
        let trimmed = stripped.trim();
        if !trimmed.is_empty() {
            return Ok(SecretString::new(trimmed.to_string()));
        }
    }
    if let Some(b64) = content_base64 {
        let mut bytes = decode_base64_bytes_limited(b64.expose_secret())?;
        let slice = bytes
            .strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(bytes.as_slice());
        let decoded_text = match std::str::from_utf8(slice) {
            Ok(text) => text,
            Err(_) => {
                bytes.fill(0);
                std::hint::black_box(&bytes);
                return Err(ApiError::bad_request(
                    "O arquivo CNIS não está em UTF-8 válido. Converta CSV/TXT salvos em Windows-1252/ISO-8859-1 para UTF-8.",
                )
                .with_code("INVALID_CNIS_INPUT"));
            }
        };
        let trimmed = decoded_text.trim().to_string();
        bytes.fill(0);
        std::hint::black_box(&bytes);
        if trimmed.is_empty() {
            return Err(ApiError::bad_request("O arquivo CNIS enviado está vazio.")
                .with_code("INVALID_CNIS_INPUT"));
        }
        return Ok(SecretString::new(trimmed));
    }
    Err(
        ApiError::bad_request("Envie o conteúdo do extrato CNIS em texto ou base64.")
            .with_code("INVALID_CNIS_INPUT"),
    )
}

fn run_cnis_import(
    format: String,
    content_base64: Option<SecretString>,
    text: Option<SecretString>,
) -> Result<Value, ApiError> {
    match format.as_str() {
        "xlsx" => {
            let b64 = content_base64.ok_or_else(|| {
                ApiError::bad_request("A importação XLSX exige o campo contentBase64.")
                    .with_code("INVALID_CNIS_INPUT")
            })?;
            let compact = validate_base64_limited(b64.expose_secret())?;
            let extrato = parse_cnis_xlsx_base64(compact.expose_secret()).map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CNIS_FILE")
            })?;
            Ok(json!({
                "ok": true,
                "source": "xlsx",
                "links": extrato_to_links(&extrato),
                "warnings": extrato.avisos,
                "summary": extrato.resumo,
            }))
        }
        "pdf" => {
            let b64 = content_base64.ok_or_else(|| {
                ApiError::bad_request("A importação PDF exige o campo contentBase64.")
                    .with_code("INVALID_CNIS_INPUT")
            })?;
            let compact = validate_base64_limited(b64.expose_secret())?;
            let options = OpcoesExtracaoPdf {
                max_bytes: MAX_CNIS_UPLOAD_BYTES,
                ..OpcoesExtracaoPdf::default()
            };
            let analysis = analisar_pdf_cnis_base64_com_opcoes(compact.expose_secret(), &options)
                .map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CNIS_FILE")
            })?;
            let mut extra_warnings = Vec::new();
            if analysis.texto.trim().is_empty() {
                extra_warnings.push(
                    "O PDF não contém texto selecionável; revise o arquivo original ou envie CSV/texto."
                        .to_string(),
                );
                return Ok(json!({
                    "ok": true,
                    "source": "pdf",
                    "links": [],
                    "warnings": extra_warnings,
                    "pages": analysis.total_paginas,
                }));
            }
            if analysis.modo_recomendado == "ocr" {
                extra_warnings.push(
                    "Qualidade textual baixa detectada no PDF; confira todos os valores extraídos."
                        .to_string(),
                );
            }
            match import_from_text_or_fallback(&analysis.texto, "pdf", extra_warnings.clone()) {
                Ok(mut value) => {
                    if let Some(obj) = value.as_object_mut() {
                        obj.insert("pages".to_string(), json!(analysis.total_paginas));
                    }
                    Ok(value)
                }
                Err(_) => {
                    extra_warnings.push(
                        "Nenhuma competência ou vínculo foi reconhecido automaticamente no texto do PDF."
                            .to_string(),
                    );
                    Ok(json!({
                        "ok": true,
                        "source": "pdf",
                        "links": [],
                        "warnings": extra_warnings,
                        "pages": analysis.total_paginas,
                    }))
                }
            }
        }
        "csv" => {
            let csv_text = extract_text_payload(text, content_base64)?;
            let mut input = CnisPlanilhaInput {
                content: Some(csv_text.expose_secret().to_string()),
                base64: None,
            };
            let res = parse_cnis_planilha(&input, false);
            if let Some(content) = input.content.as_mut() {
                scrub_string(content);
            }
            drop(input);
            drop(csv_text);
            let extrato = res.map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CNIS_FILE")
            })?;
            Ok(json!({
                "ok": true,
                "source": "csv",
                "links": extrato_to_links(&extrato),
                "warnings": extrato.avisos,
                "summary": extrato.resumo,
            }))
        }
        "text" => {
            let raw_text = extract_text_payload(text, content_base64)?;
            import_from_text_or_fallback(raw_text.expose_secret(), "text", Vec::new())
        }
        _ => Err(
            ApiError::bad_request("Formato CNIS inválido. Use xlsx, pdf, csv ou text.")
                .with_code("INVALID_CNIS_FORMAT"),
        ),
    }
}

fn value_as_f64_opt(value: Option<&Value>) -> Option<f64> {
    match value {
        Some(Value::Number(num)) => num.as_f64(),
        Some(Value::String(text)) => text.trim().replace(',', ".").parse::<f64>().ok(),
        _ => None,
    }
}

fn value_as_i64_opt(value: Option<&Value>) -> Option<i64> {
    match value {
        Some(Value::Number(num)) => {
            if let Some(i) = num.as_i64() {
                return Some(i);
            }
            let f = num.as_f64()?;
            if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f < i64::MAX as f64 {
                Some(f as i64)
            } else {
                None
            }
        }
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            if let Ok(i) = trimmed.parse::<i64>() {
                return Some(i);
            }
            let normalized = trimmed.replace(',', ".");
            let f = normalized.parse::<f64>().ok()?;
            if f.is_finite() && f.fract() == 0.0 && f >= i64::MIN as f64 && f < i64::MAX as f64 {
                Some(f as i64)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn value_as_string_opt(value: Option<&Value>) -> Option<String> {
    match value {
        Some(Value::String(text)) => {
            let trimmed = text.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        }
        Some(Value::Number(num)) => Some(num.to_string()),
        _ => None,
    }
}

type FatorParams = (String, f64, i64, Option<String>);

fn extract_fator_request(payload: &Map<String, Value>) -> Result<Option<FatorParams>, ApiError> {
    const FATOR_KEYS: &[&str] = &[
        "expectativaSobrevidaAnos",
        "expectativa_sobrevida_anos",
        "expectativaSobrevida",
        "idadeAnos",
        "idade_anos",
        "idade",
        "tempoContribuicaoMeses",
        "tempo_contribuicao_meses",
        "mesesContribuicao",
    ];
    let (source, explicit) = match payload.get("fatorPrevidenciario") {
        Some(Value::Object(obj)) => (obj, true),
        Some(Value::Null) => (payload, false),
        Some(_) => {
            return Err(ApiError::bad_request(
                "O campo fatorPrevidenciario deve ser um objeto JSON.",
            )
            .with_code("INVALID_CALCULATION_PAYLOAD"));
        }
        None => {
            let any_top_level = FATOR_KEYS.iter().any(|k| payload.contains_key(*k));
            (payload, any_top_level)
        }
    };
    if !explicit {
        return Ok(None);
    }
    let expectativa = value_as_string_opt(
        source
            .get("expectativaSobrevidaAnos")
            .or_else(|| source.get("expectativa_sobrevida_anos"))
            .or_else(|| source.get("expectativaSobrevida")),
    )
    .ok_or_else(|| {
        ApiError::bad_request(
            "Parâmetro expectativaSobrevidaAnos ausente ou inválido em fatorPrevidenciario.",
        )
        .with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    let idade = value_as_f64_opt(
        source
            .get("idadeAnos")
            .or_else(|| source.get("idade_anos"))
            .or_else(|| source.get("idade")),
    )
    .ok_or_else(|| {
        ApiError::bad_request("Parâmetro idadeAnos ausente ou inválido em fatorPrevidenciario.")
            .with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    let meses = value_as_i64_opt(
        source
            .get("tempoContribuicaoMeses")
            .or_else(|| source.get("tempo_contribuicao_meses"))
            .or_else(|| source.get("mesesContribuicao")),
    )
    .ok_or_else(|| {
        ApiError::bad_request(
            "Parâmetro tempoContribuicaoMeses ausente ou inválido em fatorPrevidenciario.",
        )
        .with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    let sexo = value_as_string_opt(source.get("sexo").or_else(|| payload.get("sexo")))
        .unwrap_or_else(|| "masculino".to_string())
        .to_ascii_lowercase();
    Ok(Some((sexo, idade, meses, Some(expectativa))))
}

fn run_lc142_payload(lc142_payload: &Value) -> Result<Value, ApiError> {
    calculate_lc142_case(lc142_payload).map_err(|err| {
        ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
    })
}

fn run_previdenciario_and_fator(
    object: &Map<String, Value>,
    payload: &Value,
) -> Result<(PrevidenciarioResult, Option<FatorPrevidenciarioResult>), ApiError> {
    let fator_req = extract_fator_request(object)?;
    let input: PrevidenciarioInput = serde_json::from_value(payload.clone()).map_err(|_| {
        ApiError::bad_request("Parâmetros do cálculo previdenciário inválidos.")
            .with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    let result = build_previdenciario_calculation(&input).map_err(|err| {
        ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    let fator = match fator_req {
        Some((sexo, idade, meses, expectativa)) => Some(
            fator_previdenciario(&sexo, idade, meses, expectativa.as_deref()).map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
            })?,
        ),
        None => None,
    };
    Ok((result, fator))
}

fn run_civel_payload(payload: Value) -> Result<CivelResult, ApiError> {
    let input: CivelInput = serde_json::from_value(payload).map_err(|_| {
        ApiError::bad_request("Parâmetros do cálculo cível inválidos.")
            .with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    build_civel_calculation(&input, &SemDependencias).map_err(|err| {
        ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
    })
}

fn run_trabalhista_payload(payload: Value) -> Result<TrabalhistaResult, ApiError> {
    let input: TrabalhistaInput = serde_json::from_value(payload).map_err(|_| {
        ApiError::bad_request("Parâmetros do cálculo trabalhista inválidos.")
            .with_code("INVALID_CALCULATION_PAYLOAD")
    })?;
    build_trabalhista_calculation(&input).map_err(|err| {
        ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
    })
}

fn parse_optional_civel_conferencia(
    object: &Map<String, Value>,
    civel_result: &CivelResult,
    gerado_em: &str,
) -> Result<Option<ConferenciaResultado>, ApiError> {
    let conf_value = object.get("conferencia").filter(|value| !value.is_null());
    let tabela_value = object
        .get("tabelaOficial")
        .or_else(|| object.get("tabela_oficial"))
        .filter(|value| !value.is_null());
    if conf_value.is_some() && tabela_value.is_some() {
        return Err(ApiError::bad_request(
            "Informe apenas conferencia ou tabelaOficial no cálculo cível, não ambos.",
        )
        .with_code("INVALID_CALCULATION_PAYLOAD"));
    }
    if let Some(raw_conf) = conf_value {
        let parsed: ConferenciaResultado =
            serde_json::from_value(raw_conf.clone()).map_err(|_| {
                ApiError::bad_request("Parâmetro conferencia inválido para o memorial cível.")
                    .with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
        return Ok(Some(parsed));
    }
    if let Some(tabela) = tabela_value {
        let opcoes = ConferenciaOpcoes {
            tolerancia: None,
            agora: Some(gerado_em.to_string()),
        };
        let parsed = conferir_indices_civel(civel_result, tabela, &opcoes).map_err(|err| {
            ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
        })?;
        return Ok(Some(parsed));
    }
    Ok(None)
}

fn run_calculation(kind: &str, payload: Value) -> Result<Value, ApiError> {
    let Some(object) = payload.as_object() else {
        return Err(
            ApiError::bad_request("O payload do cálculo deve ser um objeto JSON.")
                .with_code("INVALID_CALCULATION_PAYLOAD"),
        );
    };

    match kind {
        "cnis" => {
            if let Some(text) = object.get("text").and_then(Value::as_str) {
                return import_from_text_or_fallback(text, "text", Vec::new());
            }
            if let Some(content) = object.get("content").and_then(Value::as_str) {
                return run_cnis_import(
                    "csv".to_string(),
                    None,
                    Some(SecretString::new(content.to_string())),
                );
            }
            if let Some(b64) = object
                .get("contentBase64")
                .or_else(|| object.get("base64"))
                .and_then(Value::as_str)
            {
                let fmt = object
                    .get("format")
                    .and_then(Value::as_str)
                    .unwrap_or("xlsx")
                    .trim()
                    .to_ascii_lowercase();
                return run_cnis_import(fmt, Some(SecretString::new(b64.to_string())), None);
            }
            Err(ApiError::bad_request(
                "Payload CNIS inválido. Envie text, content ou contentBase64.",
            )
            .with_code("INVALID_CALCULATION_PAYLOAD"))
        }
        "previdenciario" => {
            if let Some(lc142_payload) = object.get("lc142") {
                return run_lc142_payload(lc142_payload);
            }
            if object.get("modo").and_then(Value::as_str) == Some("lc142") {
                return run_lc142_payload(&payload);
            }
            let has_competencias = object
                .get("competencias")
                .and_then(Value::as_array)
                .is_some();
            if has_competencias {
                let (result, fator) = run_previdenciario_and_fator(object, &payload)?;
                let mut result_json =
                    serde_json::to_value(result).map_err(|_| ApiError::internal())?;
                if let Some(fator) = fator {
                    if let Some(map) = result_json.as_object_mut() {
                        map.insert(
                            "fatorPrevidenciario".to_string(),
                            serde_json::to_value(fator).map_err(|_| ApiError::internal())?,
                        );
                    }
                }
                return Ok(result_json);
            }
            if let Some((sexo, idade, meses, expectativa)) = extract_fator_request(object)? {
                let fator = fator_previdenciario(&sexo, idade, meses, expectativa.as_deref())
                    .map_err(|err| {
                        ApiError::bad_request(err.to_string())
                            .with_code("INVALID_CALCULATION_PAYLOAD")
                    })?;
                return serde_json::to_value(fator).map_err(|_| ApiError::internal());
            }
            Err(ApiError::bad_request(
                "Informe competencias, parâmetros de fatorPrevidenciario ou lc142.",
            )
            .with_code("INVALID_CALCULATION_PAYLOAD"))
        }
        "lc142" => run_lc142_payload(object.get("lc142").unwrap_or(&payload)),
        "tempo_contribuicao" => {
            let input: TempoInput = serde_json::from_value(payload).map_err(|_| {
                ApiError::bad_request("Parâmetros de tempo de contribuição inválidos.")
                    .with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            let result = calcular_tempo_contribuicao(&input).map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            serde_json::to_value(result).map_err(|_| ApiError::internal())
        }
        "civel" => {
            let result = run_civel_payload(payload)?;
            serde_json::to_value(result).map_err(|_| ApiError::internal())
        }
        "trabalhista" => {
            let result = run_trabalhista_payload(payload)?;
            serde_json::to_value(result).map_err(|_| ApiError::internal())
        }
        _ => Err(ApiError::bad_request(
            "Tipo de cálculo inválido. Use cnis, previdenciario, tempo_contribuicao, civel, trabalhista ou lc142.",
        )
        .with_code("INVALID_CALCULATION_KIND")),
    }
}

fn generate_memorial_bundle(
    requested_kind: &str,
    titulo: Option<String>,
    numero_processo: Option<String>,
    interessado: Option<String>,
    payload: Value,
    gerado_em: String,
) -> Result<Value, ApiError> {
    let Some(object) = payload.as_object() else {
        return Err(
            ApiError::bad_request("O payload do cálculo deve ser um objeto JSON.")
                .with_code("INVALID_CALCULATION_PAYLOAD"),
        );
    };

    let opcoes = MemorialOpcoes {
        processo: ContextoProcesso {
            numero: numero_processo.unwrap_or_default(),
            autor: interessado.unwrap_or_default(),
            ..ContextoProcesso::default()
        },
        gerado_em: Some(gerado_em.clone()),
        limites: MemorialLimites {
            max_linhas_tabela: DEFAULT_MAX_LINHAS_TABELA,
            max_caracteres_texto: DEFAULT_MAX_CARACTERES_TEXTO,
            max_bytes_html: MEMORIAL_MAX_BYTES_HTML,
        },
        ..MemorialOpcoes::default()
    };

    let (effective_kind, mut memorial) = match requested_kind {
        "lc142" => {
            let lc142_input = object
                .get("lc142")
                .filter(|value| !value.is_null())
                .unwrap_or(&payload);
            let lc142_result = run_lc142_payload(lc142_input)?;
            if lc142_result.get("status").and_then(Value::as_str) == Some("blocked") {
                return Err(ApiError::unprocessable(
                    "Memorial LC 142 indisponível: o cálculo está bloqueado.",
                )
                .with_code("LC142_BLOCKED"));
            }
            let memorial = gerar_memorial_lc142(&lc142_result, &opcoes).map_err(|err| {
                ApiError::unprocessable(err.to_string()).with_code("LC142_MEMORIAL_UNAVAILABLE")
            })?;
            ("lc142", memorial)
        }
        "previdenciario" => {
            if let Some(lc142_input) = object.get("lc142").filter(|value| !value.is_null()) {
                let lc142_result = run_lc142_payload(lc142_input)?;
                if lc142_result.get("status").and_then(Value::as_str) == Some("blocked") {
                    return Err(ApiError::unprocessable(
                        "Memorial LC 142 indisponível: o cálculo está bloqueado.",
                    )
                    .with_code("LC142_BLOCKED"));
                }
                let memorial = gerar_memorial_lc142(&lc142_result, &opcoes).map_err(|err| {
                    ApiError::unprocessable(err.to_string()).with_code("LC142_MEMORIAL_UNAVAILABLE")
                })?;
                ("lc142", memorial)
            } else if object.get("modo").and_then(Value::as_str) == Some("lc142") {
                let lc142_result = run_lc142_payload(&payload)?;
                if lc142_result.get("status").and_then(Value::as_str) == Some("blocked") {
                    return Err(ApiError::unprocessable(
                        "Memorial LC 142 indisponível: o cálculo está bloqueado.",
                    )
                    .with_code("LC142_BLOCKED"));
                }
                let memorial = gerar_memorial_lc142(&lc142_result, &opcoes).map_err(|err| {
                    ApiError::unprocessable(err.to_string()).with_code("LC142_MEMORIAL_UNAVAILABLE")
                })?;
                ("lc142", memorial)
            } else {
                let has_competencias = object
                    .get("competencias")
                    .and_then(Value::as_array)
                    .is_some();
                if !has_competencias {
                    return Err(ApiError::bad_request(
                        "O memorial previdenciário exige competencias (e opcionalmente fatorPrevidenciario).",
                    )
                    .with_code("INVALID_CALCULATION_PAYLOAD"));
                }
                let (result, fator) = run_previdenciario_and_fator(object, &payload)?;
                let memorial = gerar_memorial_previdenciario(&result, fator.as_ref(), &opcoes)
                    .map_err(|err| {
                        ApiError::bad_request(err.to_string())
                            .with_code("INVALID_CALCULATION_PAYLOAD")
                    })?;
                ("previdenciario", memorial)
            }
        }
        "civel" => {
            let result = run_civel_payload(payload.clone())?;
            let conferencia = parse_optional_civel_conferencia(object, &result, &gerado_em)?;
            let memorial =
                gerar_memorial_civel(&result, conferencia.as_ref(), &opcoes).map_err(|err| {
                    ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
                })?;
            ("civel", memorial)
        }
        "trabalhista" => {
            let result = run_trabalhista_payload(payload)?;
            let memorial = gerar_memorial_trabalhista(&result, &opcoes).map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            ("trabalhista", memorial)
        }
        _ => {
            return Err(ApiError::bad_request(
                "Tipo de memorial inválido. Use previdenciario, lc142, civel ou trabalhista.",
            )
            .with_code("INVALID_CALCULATION_KIND"));
        }
    };

    apply_custom_memorial_title(&mut memorial, titulo.as_deref())?;
    let html = renderizar_memorial_html(&memorial, &opcoes).map_err(|err| {
        ApiError::payload_too_large(err.to_string()).with_code("MEMORIAL_TOO_LARGE")
    })?;
    if html.len() > MEMORIAL_MAX_BYTES_HTML {
        return Err(ApiError::payload_too_large(
            "O HTML do memorial excedeu o limite seguro de 1 MiB.",
        )
        .with_code("MEMORIAL_TOO_LARGE"));
    }
    let html_sha256 = sha256_hex(html.as_bytes());
    let filename = build_memorial_filename(effective_kind, &gerado_em);

    Ok(json!({
        "ok": true,
        "kind": effective_kind,
        "filename": filename,
        "contentType": "text/html; charset=utf-8",
        "sha256": html_sha256,
        "memorial": memorial,
        "html": html,
    }))
}

/// `POST /api/calculations/cnis/import`
pub(crate) async fn import_cnis(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    ensure_calculations_allowed(&state, &session)?;

    let bytes = read_body_limited(request, CNIS_IMPORT_BODY_LIMIT).await?;
    let result = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut body: CnisImportRequest =
            parse_json_body(&bytes, "JSON de importação CNIS inválido.")?;
        let format = body.format.trim().to_ascii_lowercase();
        if !matches!(format.as_str(), "xlsx" | "pdf" | "csv" | "text") {
            return Err(ApiError::bad_request(
                "Formato CNIS inválido. Use xlsx, pdf, csv ou text.",
            )
            .with_code("INVALID_CNIS_FORMAT"));
        }
        let content_base64 = body.content_base64.take().map(SecretString::new);
        let text = body.text.take().map(SecretString::new);
        run_cnis_import(format, content_base64, text)
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(Json(result))
}

/// `POST /api/calculations/run`
pub(crate) async fn run_calculation_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Json<Value>, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    ensure_calculations_allowed(&state, &session)?;

    let bytes = read_body_limited(request, CALCULATION_RUN_BODY_LIMIT).await?;
    let (kind, result) =
        tokio::task::spawn_blocking(move || -> Result<(String, Value), ApiError> {
            let body: CalculationRunRequest = parse_json_body(&bytes, "JSON de cálculo inválido.")?;
            let kind = body.kind.trim().to_ascii_lowercase();
            if !CALCULATION_KINDS.contains(&kind.as_str()) {
                return Err(ApiError::bad_request(
                    "Tipo de cálculo inválido. Use cnis, previdenciario, lc142, tempo_contribuicao, civel ou trabalhista.",
                )
                .with_code("INVALID_CALCULATION_KIND"));
            }
            if !body.payload.is_object() {
                return Err(
                    ApiError::bad_request("O payload do cálculo deve ser um objeto JSON.")
                        .with_code("INVALID_CALCULATION_PAYLOAD"),
                );
            }
            let result = run_calculation(&kind, body.payload)?;
            Ok((kind, result))
        })
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "ok": true,
        "kind": kind,
        "result": result,
    })))
}

/// `POST /api/calculations/memorial`
pub(crate) async fn memorial_handler(
    State(state): State<AppState>,
    request: Request,
) -> Result<Response, ApiError> {
    let ctx = context_from_request(&request);
    let headers = request.headers().clone();
    ensure_allowed_origin(&headers)?;
    ensure_json_content_type(&headers)?;
    let csrf = headers
        .get("x-csrf-token")
        .and_then(|value| value.to_str().ok());
    let (_, session) = require_mutation_session_async(&state, ctx, csrf).await?;
    ensure_calculations_allowed(&state, &session)?;

    let bytes = read_body_limited(request, CALCULATION_MEMORIAL_BODY_LIMIT)
        .await
        .map_err(code_payload_too_large)?;
    let gerado_em = format_iso8601_utc(state.inner.clock.now_unix());

    let result = tokio::task::spawn_blocking(move || -> Result<Value, ApiError> {
        let mut body: CalculationMemorialRequest =
            parse_json_body(&bytes, "JSON de memorial de cálculo inválido.")?;
        let kind = body.kind.trim().to_ascii_lowercase();
        if !MEMORIAL_KINDS.contains(&kind.as_str()) {
            return Err(ApiError::bad_request(
                "Tipo de memorial inválido. Use previdenciario, lc142, civel ou trabalhista.",
            )
            .with_code("INVALID_CALCULATION_KIND"));
        }
        if !body.payload.is_object() {
            return Err(
                ApiError::bad_request("O payload do cálculo deve ser um objeto JSON.")
                    .with_code("INVALID_CALCULATION_PAYLOAD"),
            );
        }
        let titulo =
            validate_memorial_meta_field(body.titulo.take(), MEMORIAL_MAX_TITULO_CHARS, "titulo")?;
        let numero_processo = validate_memorial_meta_field(
            body.numero_processo.take(),
            MEMORIAL_MAX_PROCESSO_CHARS,
            "numeroProcesso",
        )?;
        let interessado = validate_memorial_meta_field(
            body.interessado.take(),
            MEMORIAL_MAX_INTERESSADO_CHARS,
            "interessado",
        )?;
        let payload = std::mem::take(&mut body.payload);
        generate_memorial_bundle(
            &kind,
            titulo,
            numero_processo,
            interessado,
            payload,
            gerado_em,
        )
    })
    .await
    .map_err(|_| ApiError::internal())??;
    Ok(no_store_json_response(StatusCode::OK, result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redige_conteudo_sensivel() {
        let req = CnisImportRequest {
            format: "csv".to_string(),
            content_base64: Some("c2VjcmV0".to_string()),
            text: Some("01/2024 5.000,00".to_string()),
        };
        let rendered = format!("{req:?}");
        assert!(!rendered.contains("c2VjcmV0"));
        assert!(!rendered.contains("5.000,00"));
        assert!(rendered.contains("<redigido>"));

        let calc = CalculationRunRequest {
            kind: "previdenciario".to_string(),
            payload: json!({ "cpf": "12345678901" }),
        };
        let calc_rendered = format!("{calc:?}");
        assert!(!calc_rendered.contains("12345678901"));
        assert!(calc_rendered.contains("<redigido>"));

        let mem = CalculationMemorialRequest {
            kind: "previdenciario".to_string(),
            titulo: Some("Título Secreto".to_string()),
            numero_processo: Some("5000001-79.2026.8.21.0016".to_string()),
            interessado: Some("Fulano de Tal".to_string()),
            payload: json!({ "cpf": "99988877766" }),
        };
        let mem_rendered = format!("{mem:?}");
        assert!(!mem_rendered.contains("Título Secreto"));
        assert!(!mem_rendered.contains("5000001"));
        assert!(!mem_rendered.contains("Fulano"));
        assert!(!mem_rendered.contains("99988877766"));
        assert!(mem_rendered.contains("<redigido>"));
    }

    #[test]
    fn sanitiza_nome_arquivo_e_valida_metadados_memorial() {
        assert_eq!(
            build_memorial_filename("previdenciario", "2026-12-19T06:00:00Z"),
            "memorial-previdenciario-20261219.html"
        );
        assert_eq!(
            sanitize_memorial_filename("../MEMORIAL/..\\x\0y.html"),
            "memorial.xy.html"
        );
        assert_eq!(sanitize_memorial_filename(".../\\"), "memorial.html");
        assert_eq!(
            sanitize_memorial_filename("sem-extensao"),
            "sem-extensao.html"
        );
        assert!(validate_memorial_meta_field(
            Some("a".repeat(MEMORIAL_MAX_TITULO_CHARS + 1)),
            MEMORIAL_MAX_TITULO_CHARS,
            "titulo"
        )
        .is_err());
        assert!(validate_memorial_meta_field(
            Some("linha1\nlinha2".to_string()),
            MEMORIAL_MAX_TITULO_CHARS,
            "titulo"
        )
        .is_err());
        assert!(validate_memorial_meta_field(
            Some("X\n".to_string()),
            MEMORIAL_MAX_TITULO_CHARS,
            "titulo"
        )
        .is_err());
        assert!(validate_memorial_meta_field(
            Some("\tX".to_string()),
            MEMORIAL_MAX_TITULO_CHARS,
            "titulo"
        )
        .is_err());
    }
}
