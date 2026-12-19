//! Rotas HTTP de importação CNIS e execução de cálculos jurídicos no servidor.
//!
//! Contratos alinhados a `crates/atrium-ui/src/api.rs`:
//! - `POST /api/calculations/cnis/import`: `{ format, contentBase64?, text? }`
//!   -> `200 { ok: true, source, links: [...], warnings: [...] }`
//! - `POST /api/calculations/run`: `{ kind, payload }`
//!   -> `200 { ok: true, kind, result }`
//!
//! Toda decodificação e cálculo roda em `tokio::task::spawn_blocking`, usando
//! exclusivamente `atrium-calculos` (preservando o fator previdenciário com
//! alfa `0,31` masculino / `0,26` feminino sem acréscimo de 5 anos e o motor
//! LC 142 34/34). O teto de 10 MiB decodificados do CNIS é aplicado apenas na
//! rota de importação, sem ampliar o teto global das demais rotas.

use std::collections::BTreeSet;
use std::fmt;

use atrium_calculos::civel::{build_civel_calculation, CivelInput, SemDependencias};
use atrium_calculos::cnis::parse_cnis_text;
use atrium_calculos::cnis_extrato::{parse_cnis_extrato, CnisExtrato};
use atrium_calculos::cnis_pdf::{analisar_pdf_cnis_base64_com_opcoes, OpcoesExtracaoPdf};
use atrium_calculos::cnis_planilha::{
    parse_cnis_planilha, parse_cnis_xlsx_base64, CnisPlanilhaInput,
};
use atrium_calculos::lc142::calculate_case as calculate_lc142_case;
use atrium_calculos::previdenciario::{build_previdenciario_calculation, PrevidenciarioInput};
use atrium_calculos::retorno::fator_previdenciario;
use atrium_calculos::tempo_contribuicao::{calcular_tempo_contribuicao, TempoInput};
use atrium_calculos::trabalhista::{build_trabalhista_calculation, TrabalhistaInput};
use axum::extract::{Request, State};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::app::{
    context_from_request, ensure_allowed_origin, ensure_json_content_type, now_ms_i64,
    parse_json_body, principal_context_from_session, read_body_limited,
    require_mutation_session_async, scrub_opt_string, scrub_string, AppState,
};
use crate::error::ApiError;

/// Limite máximo decodificado do arquivo/texto CNIS (10 MiB).
pub const MAX_CNIS_UPLOAD_BYTES: usize = 10 * 1024 * 1024;
/// Limite do corpo JSON da rota de importação CNIS (15 MiB para comportar base64 de 10 MiB).
pub const CNIS_IMPORT_BODY_LIMIT: usize = 15 * 1024 * 1024;
/// Limite do corpo JSON da rota de execução de cálculos (1 MiB).
pub const CALCULATION_RUN_BODY_LIMIT: usize = 1024 * 1024;
/// Tipos de cálculo aceitos por `POST /api/calculations/run`.
pub const CALCULATION_KINDS: &[&str] = &[
    "cnis",
    "previdenciario",
    "tempo_contribuicao",
    "civel",
    "trabalhista",
];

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
    let compact: String = raw.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err(
            ApiError::bad_request("Conteúdo base64 do arquivo CNIS ausente ou vazio.")
                .with_code("INVALID_CNIS_INPUT"),
        );
    }
    let max_encoded_len = MAX_CNIS_UPLOAD_BYTES.div_ceil(3).saturating_mul(4);
    if compact.len() > max_encoded_len {
        return Err(
            ApiError::payload_too_large("O arquivo CNIS excede o limite de 10 MiB.")
                .with_code("PAYLOAD_TOO_LARGE"),
        );
    }
    Ok(compact)
}

fn decode_base64_limited(raw: &str) -> Result<(String, Vec<u8>), ApiError> {
    let compact = normalize_base64_input(raw)?;
    let decoded = STANDARD.decode(compact.as_bytes()).map_err(|_| {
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
    Ok((compact, decoded))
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
    text: Option<String>,
    content_base64: Option<String>,
) -> Result<String, ApiError> {
    if let Some(raw_text) = text {
        if raw_text.len() > MAX_CNIS_UPLOAD_BYTES {
            return Err(
                ApiError::payload_too_large("O texto CNIS excede o limite de 10 MiB.")
                    .with_code("PAYLOAD_TOO_LARGE"),
            );
        }
        let trimmed = raw_text.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    if let Some(b64) = content_base64 {
        let (_, bytes) = decode_base64_limited(&b64)?;
        let decoded_text = String::from_utf8(bytes).map_err(|_| {
            ApiError::bad_request("O conteúdo do arquivo CNIS deve estar em UTF-8 válido.")
                .with_code("INVALID_CNIS_INPUT")
        })?;
        let trimmed = decoded_text.trim();
        if trimmed.is_empty() {
            return Err(ApiError::bad_request("O arquivo CNIS enviado está vazio.")
                .with_code("INVALID_CNIS_INPUT"));
        }
        return Ok(trimmed.to_string());
    }
    Err(
        ApiError::bad_request("Envie o conteúdo do extrato CNIS em texto ou base64.")
            .with_code("INVALID_CNIS_INPUT"),
    )
}

fn run_cnis_import(
    format: String,
    content_base64: Option<String>,
    text: Option<String>,
) -> Result<Value, ApiError> {
    match format.as_str() {
        "xlsx" => {
            let b64 = content_base64.ok_or_else(|| {
                ApiError::bad_request("A importação XLSX exige o campo contentBase64.")
                    .with_code("INVALID_CNIS_INPUT")
            })?;
            let (compact, _) = decode_base64_limited(&b64)?;
            let extrato = parse_cnis_xlsx_base64(&compact).map_err(|err| {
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
            let (compact, _) = decode_base64_limited(&b64)?;
            let options = OpcoesExtracaoPdf {
                max_bytes: MAX_CNIS_UPLOAD_BYTES,
                ..OpcoesExtracaoPdf::default()
            };
            let analysis =
                analisar_pdf_cnis_base64_com_opcoes(&compact, &options).map_err(|err| {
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
            let input = CnisPlanilhaInput {
                content: Some(csv_text),
                base64: None,
            };
            let extrato = parse_cnis_planilha(&input, false).map_err(|err| {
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
            import_from_text_or_fallback(&raw_text, "text", Vec::new())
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
        Some(Value::Number(num)) => num.as_i64(),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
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

fn extract_fator_request(
    payload: &Map<String, Value>,
) -> Option<(String, f64, i64, Option<String>)> {
    let source = payload
        .get("fatorPrevidenciario")
        .and_then(Value::as_object)
        .unwrap_or(payload);
    let expectativa = value_as_string_opt(
        source
            .get("expectativaSobrevidaAnos")
            .or_else(|| source.get("expectativa_sobrevida_anos"))
            .or_else(|| source.get("expectativaSobrevida")),
    )?;
    let idade = value_as_f64_opt(
        source
            .get("idadeAnos")
            .or_else(|| source.get("idade_anos"))
            .or_else(|| source.get("idade")),
    )?;
    let meses = value_as_i64_opt(
        source
            .get("tempoContribuicaoMeses")
            .or_else(|| source.get("tempo_contribuicao_meses"))
            .or_else(|| source.get("mesesContribuicao")),
    )?;
    let sexo = value_as_string_opt(source.get("sexo").or_else(|| payload.get("sexo")))
        .unwrap_or_else(|| "masculino".to_string())
        .to_ascii_lowercase();
    Some((sexo, idade, meses, Some(expectativa)))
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
                return run_cnis_import("csv".to_string(), None, Some(content.to_string()));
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
                return run_cnis_import(fmt, Some(b64.to_string()), None);
            }
            Err(ApiError::bad_request(
                "Payload CNIS inválido. Envie text, content ou contentBase64.",
            )
            .with_code("INVALID_CALCULATION_PAYLOAD"))
        }
        "previdenciario" => {
            if let Some(lc142_payload) = object.get("lc142") {
                let result = calculate_lc142_case(lc142_payload).map_err(|err| {
                    ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
                })?;
                return Ok(result);
            }
            if object.get("modo").and_then(Value::as_str) == Some("lc142") {
                let result = calculate_lc142_case(&payload).map_err(|err| {
                    ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
                })?;
                return Ok(result);
            }
            let fator_req = extract_fator_request(object);
            let has_competencias = object
                .get("competencias")
                .and_then(Value::as_array)
                .is_some();
            if has_competencias {
                let input: PrevidenciarioInput =
                    serde_json::from_value(payload.clone()).map_err(|_| {
                        ApiError::bad_request("Parâmetros do cálculo previdenciário inválidos.")
                            .with_code("INVALID_CALCULATION_PAYLOAD")
                    })?;
                let result = build_previdenciario_calculation(&input).map_err(|err| {
                    ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
                })?;
                let mut result_json =
                    serde_json::to_value(result).map_err(|_| ApiError::internal())?;
                if let Some((sexo, idade, meses, expectativa)) = fator_req {
                    let fator =
                        fator_previdenciario(&sexo, idade, meses, expectativa.as_deref()).map_err(
                            |err| {
                                ApiError::bad_request(err.to_string())
                                    .with_code("INVALID_CALCULATION_PAYLOAD")
                            },
                        )?;
                    if let Some(map) = result_json.as_object_mut() {
                        map.insert(
                            "fatorPrevidenciario".to_string(),
                            serde_json::to_value(fator).map_err(|_| ApiError::internal())?,
                        );
                    }
                }
                return Ok(result_json);
            }
            if let Some((sexo, idade, meses, expectativa)) = fator_req {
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
            let input: CivelInput = serde_json::from_value(payload).map_err(|_| {
                ApiError::bad_request("Parâmetros do cálculo cível inválidos.")
                    .with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            let result = build_civel_calculation(&input, &SemDependencias).map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            serde_json::to_value(result).map_err(|_| ApiError::internal())
        }
        "trabalhista" => {
            let input: TrabalhistaInput = serde_json::from_value(payload).map_err(|_| {
                ApiError::bad_request("Parâmetros do cálculo trabalhista inválidos.")
                    .with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            let result = build_trabalhista_calculation(&input).map_err(|err| {
                ApiError::bad_request(err.to_string()).with_code("INVALID_CALCULATION_PAYLOAD")
            })?;
            serde_json::to_value(result).map_err(|_| ApiError::internal())
        }
        _ => Err(ApiError::bad_request(
            "Tipo de cálculo inválido. Use cnis, previdenciario, tempo_contribuicao, civel ou trabalhista.",
        )
        .with_code("INVALID_CALCULATION_KIND")),
    }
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
    let mut body: CnisImportRequest = parse_json_body(&bytes, "JSON de importação CNIS inválido.")?;
    let format = body.format.trim().to_ascii_lowercase();
    if !matches!(format.as_str(), "xlsx" | "pdf" | "csv" | "text") {
        return Err(
            ApiError::bad_request("Formato CNIS inválido. Use xlsx, pdf, csv ou text.")
                .with_code("INVALID_CNIS_FORMAT"),
        );
    }
    let content_base64 = body.content_base64.take();
    let text = body.text.take();

    let result = tokio::task::spawn_blocking(move || run_cnis_import(format, content_base64, text))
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
    let body: CalculationRunRequest = parse_json_body(&bytes, "JSON de cálculo inválido.")?;
    let kind = body.kind.trim().to_ascii_lowercase();
    if !CALCULATION_KINDS.contains(&kind.as_str()) {
        return Err(ApiError::bad_request(
            "Tipo de cálculo inválido. Use cnis, previdenciario, tempo_contribuicao, civel ou trabalhista.",
        )
        .with_code("INVALID_CALCULATION_KIND"));
    }
    if !body.payload.is_object() {
        return Err(
            ApiError::bad_request("O payload do cálculo deve ser um objeto JSON.")
                .with_code("INVALID_CALCULATION_PAYLOAD"),
        );
    }

    let kind_for_task = kind.clone();
    let payload = body.payload;
    let result = tokio::task::spawn_blocking(move || run_calculation(&kind_for_task, payload))
        .await
        .map_err(|_| ApiError::internal())??;
    Ok(Json(json!({
        "ok": true,
        "kind": kind,
        "result": result,
    })))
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
    }
}
