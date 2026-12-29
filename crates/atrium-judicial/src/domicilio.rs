//! Domicílio Eletrônico (PDPJ/Jus.br) — captura e normalização somente leitura.
//!
//! Porta `lib/judicial/domicilio/domicilio-normalizer.mjs`,
//! `domicilio-client.mjs` (contrato/erros/janela), `domicilio-portal.mjs`
//! (respostas JSON da Central e mapeamento de itens) e
//! `domicilio-sync-state.mjs` (janela durável 7 dias na primeira captura por
//! workspace e 2 dias nos ciclos seguintes).
//!
//! Regras de prazo/ciência preservadas:
//! - `prazo` declarado pela fonte entra apenas como `sourceReportedDeadlineAt`
//!   com `sourceReportedDeadlineSource: "domicilio"` — referência, nunca prazo
//!   operativo;
//! - `dataFinalCiencia` vira `noticeDeadlineAt`, nunca `deadline`;
//! - `deadline`/`fatalDeadline` nunca são inferidos;
//! - ciência no portal é estado da fonte (`domicilioMeta.ciente`), jamais
//!   tratamento no ATRIUM (`treatmentStatus` permanece `untreated`);
//! - qualquer escrita/ciência no portal é proibida; só existem requisições `GET`;
//! - fluxos concretos [`list_domicilio_communications`],
//!   [`fetch_domicilio_ticket`], [`fetch_domicilio_central_page`],
//!   [`fetch_domicilio_central_html`] e
//!   [`collect_domicilio_central_communications`] executam os GETs já
//!   construídos sobre [`HttpClient`], com Bearer/tenant em memória.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::cnj::format_cnj;
use crate::dates::DateOnly;
use crate::error::{json_field, json_text};
use crate::hash::sha256_hex_texto;
use crate::http::{
    current_unix_ms, encode_query_pairs, parse_retry_after_seconds, parse_url,
    percent_encode_component, HttpClient, HttpRequest,
};
use crate::text::{collapse_whitespace, digits_only, html_to_text, truncate_chars};

/// Base oficial da API do Domicílio Eletrônico (gateway PDPJ).
pub const DOMICILIO_BASE_URL: &str = "https://gateway.cloud.pje.jus.br/domicilio-eletronico";
/// Identificador do portal Domicílio Eletrônico.
pub const DOMICILIO_PORTAL_ID: &str = "domicilio-eletronico";
/// Origem do portal de serviços PDPJ.
pub const DOMICILIO_PORTAL_ORIGIN: &str = "https://portaldeservicos.pdpj.jus.br";
/// Habilitação de interface da Central de Comunicações.
pub const DOMICILIO_CENTRAL_PATH: &str = "/central-comunicacoes";
/// Endpoint da busca unificada da Central.
pub const DOMICILIO_CENTRAL_API: &str = "/api/v1/comunicacao";
/// Endpoint da aba Domicílio Eletrônico da Central.
pub const DOMICILIO_TAB_API: &str = "/api/v1/domicilio-eletronico/comunicacao";
/// Janela da primeira captura por workspace (limite oficial da API).
pub const DOMICILIO_FIRST_CAPTURE_DAYS: i64 = 7;
/// Janela dos ciclos seguintes.
pub const DOMICILIO_ROUTINE_CAPTURE_DAYS: i64 = 2;
/// Limite oficial de dias por consulta da API.
pub const DOMICILIO_MAX_WINDOW_DAYS: i64 = 7;
/// Nome padrão do marcador durável de sincronização.
pub const DOMICILIO_SYNC_FILE: &str = "domicilio-sync.json";
/// Tamanho padrão de página.
pub const DOMICILIO_DEFAULT_PAGE_SIZE: u32 = 50;
/// Teto de páginas do cliente.
pub const DOMICILIO_MAX_PAGES: u32 = 40;
/// Fontes de API permitidas para o Bearer da Central.
pub const DOMICILIO_ALLOWED_API_ORIGINS: [&str; 2] =
    [DOMICILIO_PORTAL_ORIGIN, "https://gateway.cloud.pje.jus.br"];
/// Limite de links de documentos preservados.
pub const DOMICILIO_MAX_DOCUMENT_LINKS: usize = 10;
/// Limite de advogados preservados.
pub const DOMICILIO_MAX_LAWYERS: usize = 20;
/// Limite de texto integral preservado.
pub const DOMICILIO_TEXT_MAX_CHARS: usize = 200_000;

// ---------------------------------------------------------------------
// Erros tipados e mensagens públicas
// ---------------------------------------------------------------------

/// Erro tipado do Domicílio Eletrônico (sem segredos nem conteúdo judicial).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("{message}")]
pub struct DomicilioError {
    pub code: String,
    pub message: String,
    pub status_code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
}

impl DomicilioError {
    /// Cria um erro tipado.
    pub fn new(code: &str, status_code: u16, message: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            message: collapse_whitespace(&message.into(), 300),
            status_code,
            retry_after_seconds: None,
        }
    }

    fn with_retry_after(mut self, segundos: Option<u64>) -> Self {
        self.retry_after_seconds = segundos;
        self
    }
}

const PUBLIC_ERROR_MESSAGES: [(&str, &str); 26] = [
    (
        "DOMICILIO_OAB_MISSING",
        "Informe a OAB (UF e número) do escritório para consultar a Central de Comunicações.",
    ),
    (
        "DOMICILIO_CENTRAL_UNAVAILABLE",
        "A Central de Comunicações não expôs a consulta autenticada nesta execução. Nada foi lido.",
    ),
    (
        "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
        "A consulta da Central de Comunicações apontou para uma origem não permitida. Nada foi lido.",
    ),
    (
        "DOMICILIO_CENTRAL_HTTP",
        "A Central de Comunicações recusou a consulta.",
    ),
    (
        "DOMICILIO_CENTRAL_RESPONSE_INVALID",
        "A Central de Comunicações retornou uma lista em formato inesperado. Janela mantida para nova tentativa.",
    ),
    (
        "DOMICILIO_CENTRAL_PARTIAL",
        "Leitura parcial na Central de Comunicações. Janela mantida para nova tentativa.",
    ),
    (
        "DOMICILIO_CENTRAL_ERROR",
        "Não foi possível concluir a leitura na Central de Comunicações.",
    ),
    (
        "DOMICILIO_CAPTURE_FAILED",
        "Falha na captura pela Central de Comunicações.",
    ),
    (
        "DOMICILIO_CREDENTIALS_MISSING",
        "Configure o Certificado A1 ou a conta PDPJ para coletar no Domicílio Eletrônico.",
    ),
    (
        "DOMICILIO_PORTAL_BLOCKED",
        "O portal do Domicílio Eletrônico recusou o acesso deste servidor. Nenhuma leitura foi feita.",
    ),
    (
        "DOMICILIO_AUTH_FAILED",
        "Falha técnica ao autenticar no Domicílio Eletrônico (rede, navegador ou tempo esgotado). Nenhuma leitura foi feita; tente de novo no próximo ciclo.",
    ),
    (
        "DOMICILIO_LOGIN_REQUIRED",
        "O portal exigiu interação humana (CAPTCHA/2FA) ou recusou as credenciais configuradas. Nada foi contornado.",
    ),
    (
        "IDENTITY_OWNER_REQUIRED",
        "Certificado particular sem dono definido.",
    ),
    (
        "DOMICILIO_RUNNER_ERROR",
        "Não foi possível concluir a captura do Domicílio Eletrônico.",
    ),
    (
        "DOMICILIO_WINDOW_INVALID",
        "Informe dataInicio e dataFim (AAAA-MM-DD) válidas para consultar o Domicílio Eletrônico.",
    ),
    (
        "DOMICILIO_WINDOW_EXCEEDED",
        "A API do Domicílio Eletrônico aceita no máximo 7 dias por consulta.",
    ),
    (
        "DOMICILIO_NOT_AUTHENTICATED",
        "Sessão do Domicílio Eletrônico não configurada (Bearer + tenantId ausentes).",
    ),
    (
        "DOMICILIO_WRITE_FORBIDDEN",
        "O Domicílio Eletrônico é consultado somente em leitura neste produto.",
    ),
    (
        "DOMICILIO_BAD_REQUEST",
        "O Domicílio Eletrônico recusou os parâmetros da consulta.",
    ),
    (
        "DOMICILIO_UNAUTHORIZED",
        "Sessão do Domicílio Eletrônico ausente, inválida ou expirada.",
    ),
    (
        "DOMICILIO_FORBIDDEN",
        "O Domicílio Eletrônico recusou a requisição (403).",
    ),
    (
        "DOMICILIO_NOT_FOUND",
        "Recurso não localizado no Domicílio Eletrônico.",
    ),
    (
        "DOMICILIO_RATE_LIMITED",
        "Limite temporário do Domicílio Eletrônico atingido.",
    ),
    (
        "DOMICILIO_UNAVAILABLE",
        "Domicílio Eletrônico indisponível.",
    ),
    (
        "DOMICILIO_HTTP",
        "Domicílio Eletrônico respondeu com erro HTTP.",
    ),
    (
        "DOMICILIO_EMPTY_RESPONSE",
        "O Domicílio Eletrônico respondeu sem conteúdo utilizável.",
    ),
];

/// Mensagem pública fixa de um código conhecido (sem texto de exceção).
pub fn public_domicilio_error_message(code: &str) -> &'static str {
    PUBLIC_ERROR_MESSAGES
        .iter()
        .find(|(conhecido, _)| *conhecido == code)
        .map(|(_, mensagem)| *mensagem)
        .unwrap_or("Não foi possível concluir a captura do Domicílio Eletrônico.")
}

/// Constrói um erro público a partir do código, acrescentando apenas o status
/// HTTP numérico (100–599) quando informado, como `sanitizeDomicilioError`.
pub fn sanitize_domicilio_error(code: &str, status_code: Option<u16>) -> DomicilioError {
    let mensagem = public_domicilio_error_message(code);
    let status = status_code.filter(|s| (100..=599).contains(s));
    let texto = match status {
        Some(s) => format!("{mensagem} HTTP {s}."),
        None => mensagem.to_string(),
    };
    DomicilioError {
        code: code.to_string(),
        message: texto,
        status_code: status.unwrap_or(502),
        retry_after_seconds: None,
    }
}

/// Mensagens e códigos dos status HTTP do cliente (mesmos do Senda).
pub fn describe_domicilio_status(status: u16) -> (&'static str, String) {
    match status {
        400 => (
            "DOMICILIO_BAD_REQUEST",
            "O Domicílio Eletrônico recusou os parâmetros da consulta.".to_string(),
        ),
        401 => (
            "DOMICILIO_UNAUTHORIZED",
            "Sessão do Domicílio Eletrônico ausente, inválida ou expirada.".to_string(),
        ),
        403 => (
            "DOMICILIO_FORBIDDEN",
            "O Domicílio Eletrônico recusou a requisição (403).".to_string(),
        ),
        404 => (
            "DOMICILIO_NOT_FOUND",
            "Recurso não localizado no Domicílio Eletrônico.".to_string(),
        ),
        429 => (
            "DOMICILIO_RATE_LIMITED",
            "Limite temporário do Domicílio Eletrônico atingido.".to_string(),
        ),
        500.. => (
            "DOMICILIO_UNAVAILABLE",
            format!("Domicílio Eletrônico indisponível (HTTP {status})."),
        ),
        _ => (
            "DOMICILIO_HTTP",
            format!("Domicílio Eletrônico respondeu HTTP {status}."),
        ),
    }
}

/// Erro tipado para um status HTTP da API do Domicílio.
pub fn domicilio_error_from_status(
    status: u16,
    retry_after_seconds: Option<u64>,
) -> DomicilioError {
    let (code, message) = describe_domicilio_status(status);
    DomicilioError::new(code, status, message).with_retry_after(retry_after_seconds)
}

// ---------------------------------------------------------------------
// Janela (7 dias na primeira captura, 2 dias depois) e validação
// ---------------------------------------------------------------------

/// Janela de captura do Domicílio Eletrônico (`dataInicio`/`dataFim`/`days`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioWindow {
    pub data_inicio: String,
    pub data_fim: String,
    pub days: i64,
    pub primeira_captura: bool,
}

/// Data de calendário em São Paulo (UTC-3, sem horário de verão desde 2019)
/// para um instante Unix; função pura para relógio injetado.
pub fn sao_paulo_date_from_unix(segundos: i64) -> DateOnly {
    let dias = (segundos - 3 * 3600).div_euclid(86_400);
    DateOnly::from_days(dias)
}

fn iso_date_from_str(value: &str) -> Option<DateOnly> {
    DateOnly::parse_iso(value.trim())
}

/// Valida a janela contra o limite oficial de 7 dias corridos por consulta.
/// Aceita somente `AAAA-MM-DD`; inverte ou excede → erro tipado.
pub fn assert_domicilio_window(
    data_inicio: &str,
    data_fim: &str,
    max_days: i64,
) -> Result<(String, String, i64), DomicilioError> {
    let inicio = iso_date_from_str(data_inicio)
        .ok_or_else(|| sanitize_domicilio_error("DOMICILIO_WINDOW_INVALID", Some(400)))?;
    let fim = iso_date_from_str(data_fim)
        .ok_or_else(|| sanitize_domicilio_error("DOMICILIO_WINDOW_INVALID", Some(400)))?;
    if fim < inicio {
        return Err(DomicilioError::new(
            "DOMICILIO_WINDOW_INVALID",
            400,
            "A janela do Domicílio Eletrônico tem data final anterior à inicial.",
        ));
    }
    let dias = fim.days_since(inicio) + 1;
    let limite = max_days.max(1);
    if dias > limite {
        return Err(DomicilioError::new(
            "DOMICILIO_WINDOW_EXCEEDED",
            400,
            format!(
                "A API do Domicílio Eletrônico aceita no máximo {limite} dias por consulta (recebido: {dias})."
            ),
        ));
    }
    Ok((inicio.to_iso_string(), fim.to_iso_string(), dias))
}

/// Janela de captura: 7 dias na primeira execução por workspace e 2 dias nos
/// ciclos seguintes. `now_date` é a data corrente em `America/Sao_Paulo`.
pub fn capture_window(now_date: DateOnly, primeira_captura: bool) -> DomicilioWindow {
    let days = if primeira_captura {
        DOMICILIO_FIRST_CAPTURE_DAYS
    } else {
        DOMICILIO_ROUTINE_CAPTURE_DAYS
    };
    let data_fim = now_date.to_iso_string();
    let data_inicio = now_date.add_days(-(days - 1)).to_iso_string();
    DomicilioWindow {
        data_inicio,
        data_fim,
        days,
        primeira_captura,
    }
}

/// Janela derivada de um instante Unix (relógio injetado, fuso de São Paulo).
pub fn capture_window_from_unix(segundos: i64, primeira_captura: bool) -> DomicilioWindow {
    capture_window(sao_paulo_date_from_unix(segundos), primeira_captura)
}

// ---------------------------------------------------------------------
// Estado durável da captura (janela pendente/idempotência; sem PII)
// ---------------------------------------------------------------------

fn pending_window_from_value(value: &Value) -> Option<DomicilioWindow> {
    let objeto = value.as_object()?;
    let inicio = objeto.get("dataInicio")?.as_str()?;
    let fim = objeto.get("dataFim")?.as_str()?;
    let inicio_data = iso_date_from_str(inicio)?;
    let fim_data = iso_date_from_str(fim)?;
    if fim_data < inicio_data {
        return None;
    }
    let days = fim_data.days_since(inicio_data) + 1;
    if !(1..=DOMICILIO_FIRST_CAPTURE_DAYS).contains(&days) {
        return None;
    }
    Some(DomicilioWindow {
        data_inicio: inicio_data.to_iso_string(),
        data_fim: fim_data.to_iso_string(),
        days,
        primeira_captura: objeto
            .get("primeiraCaptura")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// Estado durável da captura do Domicílio por workspace (apenas metadados de
/// janela e contadores; nunca conteúdo judicial, nomes ou PII).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioSyncState {
    pub version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending_window: Option<DomicilioWindow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_captured_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_captured_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_data_inicio: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_data_fim: Option<String>,
    pub captures: u64,
    pub last_recebidas: u64,
    pub last_normalizadas: u64,
}

impl Default for DomicilioSyncState {
    fn default() -> Self {
        empty_domicilio_sync_state()
    }
}

/// Estado inicial da captura (nenhuma janela pendente; primeira captura pendente).
pub fn empty_domicilio_sync_state() -> DomicilioSyncState {
    DomicilioSyncState {
        version: 1,
        pending_window: None,
        first_captured_at: None,
        last_captured_at: None,
        last_data_inicio: None,
        last_data_fim: None,
        captures: 0,
        last_recebidas: 0,
        last_normalizadas: 0,
    }
}

fn inteiro_nao_negativo(value: Option<&Value>) -> u64 {
    match value {
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().map(|v| v.max(0.0).floor() as u64))
            .unwrap_or(0),
        Some(Value::String(s)) => s
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| v.is_finite() && *v >= 0.0)
            .map(|v| v.floor() as u64)
            .unwrap_or(0),
        _ => 0,
    }
}

/// Normaliza o marcador lido de disco; JSON ausente/corrompido vira estado
/// vazio (a captura recomeça como primeira, sem travar).
pub fn normalize_domicilio_sync_state(raw: Option<&Value>) -> DomicilioSyncState {
    let Some(objeto) = raw.and_then(Value::as_object) else {
        return empty_domicilio_sync_state();
    };
    let fatia = |chave: &str, limite: usize| -> Option<String> {
        objeto
            .get(chave)
            .and_then(Value::as_str)
            .map(|texto| texto.chars().take(limite).collect::<String>())
            .filter(|texto| !texto.is_empty())
    };
    DomicilioSyncState {
        version: 1,
        pending_window: objeto
            .get("pendingWindow")
            .and_then(pending_window_from_value),
        first_captured_at: fatia("firstCapturedAt", 32),
        last_captured_at: fatia("lastCapturedAt", 32),
        last_data_inicio: fatia("lastDataInicio", 10),
        last_data_fim: fatia("lastDataFim", 10),
        captures: inteiro_nao_negativo(objeto.get("captures")),
        last_recebidas: inteiro_nao_negativo(objeto.get("lastRecebidas")),
        last_normalizadas: inteiro_nao_negativo(objeto.get("lastNormalizadas")),
    }
}

/// Nome do arquivo do marcador por identidade (`office-primary`/vazio usa o
/// arquivo padrão). Identidade inválida falha fechado.
pub fn domicilio_sync_file_name(identity_id: Option<&str>) -> Result<String, DomicilioError> {
    let id = identity_id.unwrap_or("").trim();
    if id.is_empty() || id == "office-primary" {
        return Ok(DOMICILIO_SYNC_FILE.to_string());
    }
    let valido = (1..=64).contains(&id.len())
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !valido {
        return Err(DomicilioError::new(
            "DOMICILIO_IDENTITY_INVALID",
            400,
            "Identificador de identidade inválido para o marcador do Domicílio.",
        ));
    }
    Ok(format!("domicilio-sync.{id}.json"))
}

/// Janela do próximo ciclo: 7 dias quando o workspace nunca capturou, 2 dias
/// depois; uma janela pendente de tentativa parcial é preservada.
pub fn compute_domicilio_window(state: &DomicilioSyncState, now_date: DateOnly) -> DomicilioWindow {
    let normalizado =
        normalize_domicilio_sync_state(Some(&serde_json::to_value(state).unwrap_or(Value::Null)));
    if let Some(pendente) = normalizado.pending_window {
        return pendente;
    }
    let primeira = normalizado
        .first_captured_at
        .as_deref()
        .map(str::trim)
        .filter(|valor| !valor.is_empty())
        .is_none();
    capture_window(now_date, primeira)
}

/// Marca uma janela como pendente (para nova tentativa quando a leitura não
/// fecha); preserva pendência anterior.
pub fn mark_domicilio_pending(
    state: &DomicilioSyncState,
    window: &DomicilioWindow,
) -> Result<DomicilioSyncState, DomicilioError> {
    let actual =
        normalize_domicilio_sync_state(Some(&serde_json::to_value(state).unwrap_or(Value::Null)));
    let pendente = if let Some(existente) = actual.pending_window.clone() {
        existente
    } else {
        let _ = assert_domicilio_window(
            &window.data_inicio,
            &window.data_fim,
            DOMICILIO_MAX_WINDOW_DAYS,
        )?;
        DomicilioWindow {
            data_inicio: window.data_inicio.clone(),
            data_fim: window.data_fim.clone(),
            days: window.days.clamp(1, DOMICILIO_MAX_WINDOW_DAYS),
            primeira_captura: window.primeira_captura,
        }
    };
    let mut next = actual;
    next.pending_window = Some(pendente);
    Ok(next)
}

/// Marca o ciclo como capturado (idempotente pela janela: repetir a mesma
/// janela não duplica contagem nem move `firstCapturedAt`). Exige concluir a
/// janela pendente antes de avançar.
pub fn mark_domicilio_captured(
    state: &DomicilioSyncState,
    now_iso: &str,
    window: Option<&DomicilioWindow>,
    recebidas: u64,
    normalizadas: u64,
) -> Result<DomicilioSyncState, DomicilioError> {
    let actual =
        normalize_domicilio_sync_state(Some(&serde_json::to_value(state).unwrap_or(Value::Null)));
    let data_inicio = window
        .map(|w| w.data_inicio.clone())
        .or_else(|| actual.last_data_inicio.clone());
    let data_fim = window
        .map(|w| w.data_fim.clone())
        .filter(|v| !v.is_empty())
        .or_else(|| {
            let prefixo: String = now_iso.chars().take(10).collect();
            iso_date_from_str(&prefixo).map(|d| d.to_iso_string())
        });
    let Some(data_fim) = data_fim else {
        return Err(DomicilioError::new(
            "DOMICILIO_WINDOW_INVALID",
            400,
            "Data inválida para a janela do Domicílio.",
        ));
    };
    let fecha_pendente = match &actual.pending_window {
        None => true,
        Some(pendente) => {
            pendente.data_inicio == data_inicio.as_deref().unwrap_or("")
                && pendente.data_fim == data_fim
        }
    };
    if !fecha_pendente {
        return Err(DomicilioError::new(
            "DOMICILIO_PENDING_WINDOW",
            409,
            "Conclua a janela pendente do Domicílio antes de avançar.",
        ));
    }
    let repetida = actual.last_data_inicio.as_deref() == data_inicio.as_deref()
        && actual.last_data_fim.as_deref() == Some(data_fim.as_str());
    let next = DomicilioSyncState {
        version: 1,
        pending_window: None,
        first_captured_at: actual
            .first_captured_at
            .clone()
            .or_else(|| Some(now_iso.to_string())),
        last_captured_at: Some(now_iso.to_string()),
        last_data_inicio: data_inicio.clone(),
        last_data_fim: Some(data_fim),
        captures: actual.captures + if repetida { 0 } else { 1 },
        last_recebidas: recebidas,
        last_normalizadas: normalizadas,
    };
    Ok(normalize_domicilio_sync_state(Some(
        &serde_json::to_value(&next).unwrap_or(Value::Null),
    )))
}

// ---------------------------------------------------------------------
// Endereços permitidos, sessão e requisições GET
// ---------------------------------------------------------------------

/// Sessão em memória do Domicílio (Bearer do próprio usuário + tenantId do
/// escritório). Nunca sai do crate em resultado/log e o `Debug` é redigido.
#[derive(Clone, PartialEq, Eq)]
pub struct DomicilioSession {
    pub access_token: String,
    pub tenant_id: String,
}

impl fmt::Debug for DomicilioSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomicilioSession")
            .field("access_token", &"***")
            .field("tenant_id", &"***")
            .finish()
    }
}

/// Devolve a URL validada quando HTTPS, sem credenciais embutidas e na origem
/// permitida da Central/API; caso contrário, `None`.
pub fn allowed_domicilio_api_url(value: &str) -> Option<String> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    allowed_domicilio_api_url_with_policy(value, &origens, false)
}

/// Valida URL da API/Central contra uma lista explícita de origens. Em
/// produção use [`allowed_domicilio_api_url`]; o parâmetro
/// `allow_loopback_http` existe somente para testes sintéticos com
/// `http://127.0.0.1` (configuração local explícita).
pub fn allowed_domicilio_api_url_with_policy(
    value: &str,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Option<String> {
    let url = parse_url(value)?;
    if url.username.is_some() || url.password.is_some() {
        return None;
    }
    let loopback_http = url.scheme.eq_ignore_ascii_case("http")
        && url.host.eq_ignore_ascii_case("127.0.0.1")
        && allow_loopback_http;
    if !url.is_https() && !loopback_http {
        return None;
    }
    let origem = url.origin();
    let origem_inicial =
        url.scheme.eq_ignore_ascii_case("http") || url.scheme.eq_ignore_ascii_case("https");
    if !origem_inicial || !allowed_origins.iter().any(|permitida| permitida == &origem) {
        return None;
    }
    Some(url.to_url_string())
}

/// Parâmetros de listagem da API oficial de comunicações do representante.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomicilioListingParams {
    pub data_inicio: String,
    pub data_fim: String,
    pub numero_processo: Option<String>,
    pub tipo_comunicacao: Option<String>,
    pub ciente: Option<bool>,
    pub representado: Option<String>,
    pub pagina: u32,
    pub itens_por_pagina: u32,
}

impl DomicilioListingParams {
    /// Listagem da janela informada com defaults oficiais.
    pub fn for_window(data_inicio: &str, data_fim: &str, pagina: u32) -> Self {
        Self {
            data_inicio: data_inicio.to_string(),
            data_fim: data_fim.to_string(),
            numero_processo: None,
            tipo_comunicacao: None,
            ciente: None,
            representado: None,
            pagina,
            itens_por_pagina: DOMICILIO_DEFAULT_PAGE_SIZE,
        }
    }
}

fn validar_sessao(session: &DomicilioSession) -> Result<(String, String), DomicilioError> {
    let token = session.access_token.trim();
    let tenant = session.tenant_id.trim();
    if token.is_empty() || tenant.is_empty() {
        return Err(DomicilioError::new(
            "DOMICILIO_NOT_AUTHENTICATED",
            409,
            "Sessão do Domicílio Eletrônico não configurada (Bearer + tenantId ausentes).",
        ));
    }
    Ok((token.to_string(), tenant.to_string()))
}

fn url_base_domicilio_with_policy(
    base_url: &str,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<String, DomicilioError> {
    let bruto = base_url.trim();
    let base = if bruto.is_empty() {
        DOMICILIO_BASE_URL.to_string()
    } else {
        bruto.trim_end_matches('/').to_string()
    };
    if allowed_domicilio_api_url_with_policy(&base, allowed_origins, allow_loopback_http).is_none()
    {
        return Err(sanitize_domicilio_error(
            "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
            None,
        ));
    }
    Ok(base)
}

/// Monta o `GET` de listagem `/api/v1/comunicacoes-representantes` com
/// `Authorization: Bearer` e `tenantId`. Somente leitura; segredos em memória.
pub fn build_domicilio_listing_request(
    base_url: &str,
    session: &DomicilioSession,
    params: &DomicilioListingParams,
) -> Result<HttpRequest, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    build_domicilio_listing_request_with_policy(base_url, session, params, &origens, false)
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
pub fn build_domicilio_listing_request_with_policy(
    base_url: &str,
    session: &DomicilioSession,
    params: &DomicilioListingParams,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<HttpRequest, DomicilioError> {
    let (token, tenant) = validar_sessao(session)?;
    let (inicio, fim, _dias) = assert_domicilio_window(
        &params.data_inicio,
        &params.data_fim,
        DOMICILIO_MAX_WINDOW_DAYS,
    )?;
    let base = url_base_domicilio_with_policy(base_url, allowed_origins, allow_loopback_http)?;
    let tamanho = if params.itens_por_pagina == 0 {
        DOMICILIO_DEFAULT_PAGE_SIZE
    } else {
        params.itens_por_pagina.clamp(1, 200)
    };
    let pagina = params.pagina.to_string();
    let tamanho_str = tamanho.to_string();
    let numero = params
        .numero_processo
        .as_deref()
        .map(digits_only)
        .filter(|v| !v.is_empty());
    let tipo = params
        .tipo_comunicacao
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let representado = params
        .representado
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty());
    let ciente_str = params.ciente.map(|v| v.to_string());
    let mut pares: Vec<(&str, &str)> =
        vec![("dataInicio", inicio.as_str()), ("dataFim", fim.as_str())];
    if let Some(valor) = numero.as_deref() {
        pares.push(("numeroProcesso", valor));
    }
    if let Some(valor) = tipo {
        pares.push(("tipoComunicacao", valor));
    }
    if let Some(valor) = ciente_str.as_deref() {
        pares.push(("ciente", valor));
    }
    if let Some(valor) = representado {
        pares.push(("representado", valor));
    }
    pares.push(("pagina", pagina.as_str()));
    pares.push(("itensPorPagina", tamanho_str.as_str()));
    let query = encode_query_pairs(&pares);
    let url = format!("{base}/api/v1/comunicacoes-representantes?{query}");

    if allowed_domicilio_api_url_with_policy(&url, allowed_origins, allow_loopback_http).is_none() {
        return Err(sanitize_domicilio_error(
            "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
            None,
        ));
    }
    Ok(HttpRequest::get(url)
        .with_header("Accept", "application/json")
        .with_header("Authorization", format!("Bearer {token}"))
        .with_header("tenantId", tenant.clone())
        .with_secret(token)
        .with_secret(tenant))
}

/// Monta o `GET` do ticket oficial de uma comunicação (apenas consulta do
/// link; nenhuma ação de ciência é montada ou permitida).
pub fn build_domicilio_ticket_request(
    base_url: &str,
    session: &DomicilioSession,
    numero_processo: &str,
    numero_comunicacao: &str,
) -> Result<HttpRequest, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    build_domicilio_ticket_request_with_policy(
        base_url,
        session,
        numero_processo,
        numero_comunicacao,
        &origens,
        false,
    )
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
pub fn build_domicilio_ticket_request_with_policy(
    base_url: &str,
    session: &DomicilioSession,
    numero_processo: &str,
    numero_comunicacao: &str,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<HttpRequest, DomicilioError> {
    let (token, tenant) = validar_sessao(session)?;
    let processo = digits_only(numero_processo);
    let comunicacao = numero_comunicacao.trim();
    let comunicacao_valida = (1..=120).contains(&comunicacao.len())
        && comunicacao
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if processo.is_empty() || !comunicacao_valida {
        return Err(DomicilioError::new(
            "DOMICILIO_TICKET_INVALID",
            400,
            "Informe processo e comunicação válidos para consultar o ticket oficial.",
        ));
    }
    let comunicacao_segmento = percent_encode_component(comunicacao);
    let base = url_base_domicilio_with_policy(base_url, allowed_origins, allow_loopback_http)?;
    let url =
        format!("{base}/api/v1/processo/{processo}/comunicacao/{comunicacao_segmento}/ticket");
    if allowed_domicilio_api_url_with_policy(&url, allowed_origins, allow_loopback_http).is_none() {
        return Err(sanitize_domicilio_error(
            "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
            None,
        ));
    }
    Ok(HttpRequest::get(url)
        .with_header("Accept", "application/json")
        .with_header("Authorization", format!("Bearer {token}"))
        .with_header("tenantId", tenant.clone())
        .with_secret(token)
        .with_secret(tenant))
}

/// `GET` HTML da Central de Comunicações (Spring/JSP) usando Bearer + tenant
/// em memória, com a mesma policy de origem da API.
pub fn build_domicilio_central_html_request(
    base_url: &str,
    session: &DomicilioSession,
) -> Result<HttpRequest, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    build_domicilio_central_html_request_with_policy(base_url, session, &origens, false)
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
pub fn build_domicilio_central_html_request_with_policy(
    base_url: &str,
    session: &DomicilioSession,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<HttpRequest, DomicilioError> {
    let (token, tenant) = validar_sessao(session)?;
    let base = url_base_domicilio_with_policy(base_url, allowed_origins, allow_loopback_http)?;
    let url = format!("{base}{DOMICILIO_CENTRAL_PATH}");
    if allowed_domicilio_api_url_with_policy(&url, allowed_origins, allow_loopback_http).is_none() {
        return Err(sanitize_domicilio_error(
            "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
            None,
        ));
    }
    Ok(HttpRequest::get(url)
        .with_header("Accept", "text/html,application/xhtml+xml")
        .with_header("Authorization", format!("Bearer {token}"))
        .with_header("tenantId", tenant.clone())
        .with_secret(token)
        .with_secret(tenant))
}

/// Monta o `GET` da API da Central (busca unificada `/api/v1/comunicacao` ou
/// aba `/api/v1/domicilio-eletronico/comunicacao`), com os parâmetros oficiais
/// (`djen=false` na busca unificada; ISO na aba). Origem precisa ser permitida.
pub fn build_domicilio_central_api_request(
    base_api_url: &str,
    session: &DomicilioSession,
    uf_oab: &str,
    numero_oab: &str,
    data_inicio: &str,
    data_fim: &str,
    pagina_index: u32,
) -> Result<HttpRequest, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    build_domicilio_central_api_request_with_policy(
        base_api_url,
        session,
        uf_oab,
        numero_oab,
        data_inicio,
        data_fim,
        pagina_index,
        &origens,
        false,
    )
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
#[allow(clippy::too_many_arguments)]
pub fn build_domicilio_central_api_request_with_policy(
    base_api_url: &str,
    session: &DomicilioSession,
    uf_oab: &str,
    numero_oab: &str,
    data_inicio: &str,
    data_fim: &str,
    pagina_index: u32,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<HttpRequest, DomicilioError> {
    let (token, tenant) = validar_sessao(session)?;
    let uf = uf_oab.trim().to_ascii_uppercase();
    let numero = digits_only(numero_oab);
    if uf.len() != 2 || !uf.chars().all(|c| c.is_ascii_alphabetic()) || numero.is_empty() {
        return Err(sanitize_domicilio_error("DOMICILIO_OAB_MISSING", None));
    }
    let (inicio, fim, _) =
        assert_domicilio_window(data_inicio, data_fim, DOMICILIO_MAX_WINDOW_DAYS)?;
    let base =
        allowed_domicilio_api_url_with_policy(base_api_url, allowed_origins, allow_loopback_http)
            .ok_or_else(|| sanitize_domicilio_error("DOMICILIO_CENTRAL_ORIGIN_BLOCKED", None))?;
    let base_parte = parse_url(&base)
        .ok_or_else(|| sanitize_domicilio_error("DOMICILIO_CENTRAL_ORIGIN_BLOCKED", None))?;
    let caminho_oficial =
        base_parte.path == DOMICILIO_CENTRAL_API || base_parte.path == DOMICILIO_TAB_API;
    if !caminho_oficial {
        return Err(sanitize_domicilio_error(
            "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
            None,
        ));
    }
    let base_sem_query = format!("{}{}", base_parte.origin(), base_parte.path);
    let is_tab_api = base_parte.path == DOMICILIO_TAB_API;
    let pagina = pagina_index.to_string();
    let query = if is_tab_api {
        let inicio_iso = format!("{inicio}T00:00:00Z");
        let fim_iso = format!("{fim}T23:59:59Z");
        let mut pares: Vec<(&str, &str)> = vec![
            ("dataInicio", inicio_iso.as_str()),
            ("dataFim", fim_iso.as_str()),
        ];
        if pagina_index > 0 {
            pares.push(("pagina", pagina.as_str()));
        }
        encode_query_pairs(&pares)
    } else {
        let pagina_um = (pagina_index + 1).to_string();
        encode_query_pairs(&[
            ("numeroProcesso", ""),
            ("ufOab", uf.as_str()),
            ("numeroOab", numero.as_str()),
            ("dataDisponibilizacaoInicio", inicio.as_str()),
            ("dataDisponibilizacaoFim", fim.as_str()),
            ("djen", "false"),
            ("pagina", pagina_um.as_str()),
        ])
    };
    let url = format!("{base_sem_query}?{query}");
    if allowed_domicilio_api_url_with_policy(&url, allowed_origins, allow_loopback_http).is_none() {
        return Err(sanitize_domicilio_error(
            "DOMICILIO_CENTRAL_ORIGIN_BLOCKED",
            None,
        ));
    }
    Ok(HttpRequest::get(url)
        .with_header("Accept", "application/json")
        .with_header("Authorization", format!("Bearer {token}"))
        .with_header("tenantId", tenant.clone())
        .with_secret(token)
        .with_secret(tenant))
}

// ---------------------------------------------------------------------
// Respostas JSON da API e da Central + HTML Spring
// ---------------------------------------------------------------------

fn valor_numerico_ou_texto(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64().or_else(|| {
            n.as_f64()
                .filter(|v| v.is_finite())
                .map(|v| v.trunc() as i64)
        }),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Extrai a lista de comunicações de um payload do cliente Domicílio.
pub fn extract_domicilio_items(payload: &Value) -> Vec<Value> {
    if let Some(lista) = payload.as_array() {
        return lista.clone();
    }
    for chave in [
        "content",
        "comunicacoes",
        "items",
        "data",
        "results",
        "registros",
    ] {
        if let Some(lista) = payload.get(chave).and_then(Value::as_array) {
            return lista.clone();
        }
    }
    Vec::new()
}

/// Metadados de paginação de uma resposta da API do Domicílio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioPageInfo {
    pub page: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_pages: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_elements: Option<i64>,
    pub last: bool,
}

/// Interpreta `number`/`pagina`/`page`, `totalPages`, `totalElements`, `last`.
pub fn domicilio_page_info(payload: &Value, fallback_page: i64) -> DomicilioPageInfo {
    let pagina = valor_numerico_ou_texto(
        payload
            .get("number")
            .or_else(|| payload.get("pagina"))
            .or_else(|| payload.get("page")),
    )
    .unwrap_or(fallback_page);
    let total_pages = valor_numerico_ou_texto(
        payload
            .get("totalPages")
            .or_else(|| payload.get("totalPaginas")),
    );
    let total_elements = valor_numerico_ou_texto(
        payload
            .get("totalElements")
            .or_else(|| payload.get("total"))
            .or_else(|| payload.get("count")),
    );
    let ultimo = payload.get("last").and_then(Value::as_bool) == Some(true)
        || payload.get("ultima").and_then(Value::as_bool) == Some(true)
        || matches!((total_pages, Some(pagina)), (Some(total), Some(atual)) if atual + 1 >= total);
    DomicilioPageInfo {
        page: pagina,
        total_pages,
        total_elements,
        last: ultimo,
    }
}

/// Página reconhecida da API do Domicílio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioListingPage {
    pub items: Vec<Value>,
    pub info: DomicilioPageInfo,
}

/// Interpreta a resposta da API de comunicações do representante; formato
/// inesperado falha fechado com `DOMICILIO_RESPONSE_INVALID`.
pub fn parse_domicilio_listing_response(
    payload: &Value,
    fallback_page: i64,
) -> Result<DomicilioListingPage, DomicilioError> {
    let reconhecido = payload.is_array()
        || [
            "content",
            "comunicacoes",
            "items",
            "data",
            "results",
            "registros",
        ]
        .iter()
        .any(|chave| payload.get(chave).map(Value::is_array).unwrap_or(false));
    if !reconhecido {
        return Err(DomicilioError::new(
            "DOMICILIO_RESPONSE_INVALID",
            502,
            "O Domicílio Eletrônico retornou uma lista em formato inesperado. Tente novamente mais tarde.",
        ));
    }
    Ok(DomicilioListingPage {
        items: extract_domicilio_items(payload),
        info: domicilio_page_info(payload, fallback_page),
    })
}

/// Resumo de uma página lida do Domicílio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomicilioPageSummary {
    /// Número da página devolvido pela API (base 0).
    pub page: i64,
    /// Quantidade de comunicações na página.
    pub items: usize,
}

/// Resultado do laço de paginação da listagem do Domicílio (GET somente leitura).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioListingResult {
    pub data_inicio: String,
    pub data_fim: String,
    pub days: i64,
    pub items: Vec<Value>,
    pub pages: Vec<DomicilioPageSummary>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_pages: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total_elements: Option<i64>,
}

fn erro_de_resposta_domicilio(resposta: &crate::http::HttpResponse) -> DomicilioError {
    if resposta.status == 403 && crate::http::is_geo_or_waf_blocked_403(resposta) {
        return DomicilioError::new(
            "DOMICILIO_GEO_BLOCKED",
            403,
            "O acesso ao Domicílio Eletrônico (PDPJ) foi bloqueado geograficamente (WAF/GeoIP HTTP 403) a partir do IP atual do servidor. Execute a partir de um IP brasileiro ou configure ATRIUM_JUDICIAL_EGRESS_PROXY.",
        );
    }
    let retry = resposta
        .header("retry-after")
        .and_then(|valor| parse_retry_after_seconds(valor, current_unix_ms(), 3_600_000));
    domicilio_error_from_status(resposta.status, retry)
}

const DOMICILIO_MAX_RETRY_ATTEMPTS: u32 = 3;
const DOMICILIO_RETRY_BASE_MS: u64 = 250;
const DOMICILIO_RETRY_MAX_MS: u64 = 5_000;

fn is_domicilio_retryable_status(status: u16) -> bool {
    matches!(status, 429 | 502 | 503 | 504)
}

fn execute_domicilio_with_retry(
    client: &dyn HttpClient,
    request: &HttpRequest,
    operacao: &str,
    allow_loopback_http: bool,
) -> Result<crate::http::HttpResponse, DomicilioError> {
    let mut attempt = 1u32;
    let mut last_retryable: Option<crate::http::HttpResponse> = None;
    loop {
        match client.execute(request) {
            Ok(resposta) => {
                if is_domicilio_retryable_status(resposta.status)
                    && attempt < DOMICILIO_MAX_RETRY_ATTEMPTS
                {
                    let retry_after_ms = resposta.header("retry-after").and_then(|valor| {
                        crate::http::parse_retry_after_ms(
                            valor,
                            current_unix_ms(),
                            DOMICILIO_RETRY_MAX_MS,
                        )
                    });
                    last_retryable = Some(resposta);
                    let delay_ms = if allow_loopback_http {
                        retry_after_ms.unwrap_or(0).min(50)
                    } else if let Some(ms) = retry_after_ms {
                        ms.min(DOMICILIO_RETRY_MAX_MS)
                    } else {
                        let shift = attempt.saturating_sub(1).min(10);
                        DOMICILIO_RETRY_BASE_MS
                            .saturating_mul(1u64 << shift)
                            .min(DOMICILIO_RETRY_MAX_MS)
                    };
                    if delay_ms > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    }
                    attempt += 1;
                    continue;
                }
                return Ok(resposta);
            }
            Err(_) => {
                if attempt < DOMICILIO_MAX_RETRY_ATTEMPTS {
                    let delay_ms = if allow_loopback_http {
                        0
                    } else {
                        let shift = attempt.saturating_sub(1).min(10);
                        DOMICILIO_RETRY_BASE_MS
                            .saturating_mul(1u64 << shift)
                            .min(DOMICILIO_RETRY_MAX_MS)
                    };
                    if delay_ms > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                    }
                    attempt += 1;
                    continue;
                }
                if let Some(previous) = last_retryable {
                    return Ok(previous);
                }
                return Err(erro_rede_domicilio(operacao));
            }
        }
    }
}

fn erro_resposta_invalida_domicilio() -> DomicilioError {
    DomicilioError::new(
        "DOMICILIO_RESPONSE_INVALID",
        502,
        "O Domicílio Eletrônico retornou uma lista em formato inesperado. Tente novamente mais tarde.",
    )
}

/// Percorre páginas da API de comunicações do representante sobre o
/// [`HttpClient`] injetado, respeitando o teto de páginas. Marca `truncated`
/// quando a paginação não fechou em `loaded`/última página (coleta parcial,
/// nunca sucesso silencioso). Somente `GET`, com Bearer + tenantId em memória.
pub fn list_domicilio_communications(
    client: &dyn HttpClient,
    base_url: &str,
    session: &DomicilioSession,
    params: &DomicilioListingParams,
    max_pages: u32,
) -> Result<DomicilioListingResult, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    list_domicilio_communications_with_policy(
        client, base_url, session, params, max_pages, &origens, false,
    )
}

/// Variante de [`list_domicilio_communications`] com policy explícita de
/// origens/loopback para testes sintéticos.
pub fn list_domicilio_communications_with_policy(
    client: &dyn HttpClient,
    base_url: &str,
    session: &DomicilioSession,
    params: &DomicilioListingParams,
    max_pages: u32,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<DomicilioListingResult, DomicilioError> {
    let (data_inicio, data_fim, days) = assert_domicilio_window(
        &params.data_inicio,
        &params.data_fim,
        DOMICILIO_MAX_WINDOW_DAYS,
    )?;
    let limite = max_pages.max(1);
    let mut itens: Vec<Value> = Vec::new();
    let mut paginas: Vec<DomicilioPageSummary> = Vec::new();
    let mut pagina_atual = params.pagina as i64;
    let mut total_pages: Option<i64> = None;
    let mut total_elements: Option<i64> = None;
    let mut last = false;
    let mut lidas: u32 = 0;
    while !last && lidas < limite {
        let mut params_pagina = params.clone();
        params_pagina.pagina = pagina_atual.max(0) as u32;
        let requisicao = build_domicilio_listing_request_with_policy(
            base_url,
            session,
            &params_pagina,
            allowed_origins,
            allow_loopback_http,
        )?;
        let resposta = execute_domicilio_with_retry(
            client,
            &requisicao,
            "listarComunicacoes",
            allow_loopback_http,
        )?;
        if !resposta.is_success() {
            return Err(erro_de_resposta_domicilio(&resposta));
        }
        let payload = if resposta.status == 204 {
            Value::Array(Vec::new())
        } else if resposta.body.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str::<Value>(&resposta.body)
                .map_err(|_| erro_resposta_invalida_domicilio())?
        };
        let pagina = parse_domicilio_listing_response(&payload, pagina_atual)?;
        let quantidade = pagina.items.len();
        itens.extend(pagina.items);
        paginas.push(DomicilioPageSummary {
            page: pagina.info.page,
            items: quantidade,
        });
        if pagina.info.total_pages.is_some() {
            total_pages = pagina.info.total_pages;
        }
        if pagina.info.total_elements.is_some() {
            total_elements = pagina.info.total_elements;
        }
        last = pagina.info.last || quantidade == 0;
        pagina_atual += 1;
        lidas += 1;
    }
    let truncated = !last && lidas >= limite;
    Ok(DomicilioListingResult {
        data_inicio,
        data_fim,
        days,
        items: itens,
        pages: paginas,
        truncated,
        total_pages,
        total_elements,
    })
}

fn reported_total(value: Option<&Value>) -> Option<u64> {
    match value? {
        Value::Number(n) => n
            .as_u64()
            .or_else(|| n.as_i64().filter(|v| *v >= 0).map(|v| v as u64)),
        Value::String(s) => {
            let limpo = s.trim();
            if !limpo.is_empty() && limpo.chars().all(|c| c.is_ascii_digit()) {
                limpo.parse::<u64>().ok()
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Página da Central de Comunicações (payload `dadosResposta` ou equivalente).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioCentralPage {
    pub items: Vec<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    pub has_next: bool,
}

/// Interpreta a resposta JSON da Central: `dadosResposta.items`,
/// `dadosResposta.comunicacoes` ou o próprio `dadosResposta` em lista; paginação
/// por `hasNext`/`hasNextPage`/`hasMore`/`last`/`nextPage`/`totalPages`/`count`.
pub fn parse_domicilio_central_response(
    payload: &Value,
    pagina_atual: u64,
) -> Result<DomicilioCentralPage, DomicilioError> {
    let invalido = || {
        DomicilioError::new(
            "DOMICILIO_CENTRAL_RESPONSE_INVALID",
            502,
            public_domicilio_error_message("DOMICILIO_CENTRAL_RESPONSE_INVALID"),
        )
    };
    let objeto = payload.as_object().ok_or_else(invalido)?;
    let dados = objeto.get("dadosResposta").ok_or_else(invalido)?;
    let items_valor = if let Some(array) = dados.as_array() {
        Some((array.clone(), dados, payload))
    } else if let Some(mapa) = dados.as_object() {
        mapa.get("items")
            .and_then(Value::as_array)
            .or_else(|| mapa.get("comunicacoes").and_then(Value::as_array))
            .map(|lista| (lista.clone(), dados, payload))
    } else {
        None
    };
    let (items, info_dados, info_raiz) = items_valor.ok_or_else(invalido)?;
    let total = if info_dados
        .as_object()
        .map(|m| m.contains_key("count"))
        .unwrap_or(false)
    {
        reported_total(info_dados.get("count"))
    } else {
        reported_total(info_raiz.get("count"))
    };
    let next_page_reported = [info_dados, info_raiz]
        .iter()
        .any(|info| pagina_reportada(info, pagina_atual));
    Ok(DomicilioCentralPage {
        items,
        total,
        has_next: next_page_reported,
    })
}

fn pagina_reportada(info: &Value, pagina_atual: u64) -> bool {
    if info.get("hasNext").and_then(Value::as_bool) == Some(true)
        || info.get("hasNextPage").and_then(Value::as_bool) == Some(true)
        || info.get("hasMore").and_then(Value::as_bool) == Some(true)
        || info.get("last").and_then(Value::as_bool) == Some(false)
    {
        return true;
    }
    if let Some(proxima) = reported_total(info.get("nextPage")) {
        if proxima > pagina_atual {
            return true;
        }
    }
    if let Some(total_paginas) = reported_total(info.get("totalPages")) {
        if total_paginas > pagina_atual + 1 {
            return true;
        }
    }
    false
}

/// Formulário HTML (Spring/JSP) extraído da Central de Comunicações.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioCentralHtmlForm {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub method: String,
    pub fields: Vec<(String, String)>,
    pub has_search_button: bool,
}

fn campo_html_sensivel(nome: &str) -> bool {
    let minusculo = nome.to_ascii_lowercase();
    minusculo.starts_with('_')
        || [
            "csrf",
            "token",
            "segredo",
            "secret",
            "senha",
            "password",
            "viewstate",
            "cookie",
            "jsessionid",
            "tenant",
            "captcha",
        ]
        .iter()
        .any(|marca| minusculo.contains(marca))
}

impl fmt::Debug for DomicilioCentralHtmlForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let campos: Vec<(&str, &str)> = self
            .fields
            .iter()
            .map(|(nome, valor)| {
                if campo_html_sensivel(nome) {
                    (nome.as_str(), "***")
                } else {
                    (nome.as_str(), valor.as_str())
                }
            })
            .collect();
        f.debug_struct("DomicilioCentralHtmlForm")
            .field("id", &self.id)
            .field("action", &self.action)
            .field("method", &self.method)
            .field("fields", &campos)
            .field("has_search_button", &self.has_search_button)
            .finish()
    }
}

/// Leitura da página HTML Spring da Central (sem executar scripts nem gravar).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioCentralHtml {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub forms: Vec<DomicilioCentralHtmlForm>,
    pub has_central_marker: bool,
    pub suggests_auth: bool,
    pub suggests_captcha: bool,
    pub api_paths: Vec<String>,
}

impl fmt::Debug for DomicilioCentralHtml {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomicilioCentralHtml")
            .field("title", &self.title)
            .field("forms", &self.forms)
            .field("has_central_marker", &self.has_central_marker)
            .field("suggests_auth", &self.suggests_auth)
            .field("suggests_captcha", &self.suggests_captcha)
            .field("api_paths", &self.api_paths)
            .finish()
    }
}

fn regex_cached_local(padrao: &str) -> Option<Regex> {
    static CACHE: LazyLock<std::sync::Mutex<std::collections::HashMap<String, Option<Regex>>>> =
        LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut guard = CACHE.lock().ok()?;
    if let Some(existente) = guard.get(padrao) {
        return existente.clone();
    }
    let compilado = Regex::new(padrao).ok();
    guard.insert(padrao.to_string(), compilado.clone());
    compilado
}

fn captura_html(regex: &Option<Regex>, texto: &str, grupo: usize) -> String {
    regex
        .as_ref()
        .and_then(|re| re.captures(texto))
        .and_then(|c| c.get(grupo))
        .map(|m| m.as_str().to_string())
        .unwrap_or_default()
}

fn atributo_html_com_regex(tag: &str, re: &Regex) -> Option<String> {
    let valor = re.captures(tag)?.get(1)?.as_str();
    Some(crate::text::decode_html_entities(valor).trim().to_string())
}

fn atributo_html(tag: &str, nome: &str) -> Option<String> {
    static ATTR_TYPE_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"(?is)\btype=["']([^"']*)["']"#).ok());
    static ATTR_NAME_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"(?is)\bname=["']([^"']*)["']"#).ok());
    static ATTR_VALUE_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"(?is)\bvalue=["']([^"']*)["']"#).ok());
    static ATTR_ACTION_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"(?is)\baction=["']([^"']*)["']"#).ok());
    static ATTR_METHOD_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"(?is)\bmethod=["']([^"']*)["']"#).ok());
    static ATTR_ID_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r#"(?is)\bid=["']([^"']*)["']"#).ok());

    match nome {
        "type" => atributo_html_com_regex(tag, ATTR_TYPE_RE.as_ref()?),
        "name" => atributo_html_com_regex(tag, ATTR_NAME_RE.as_ref()?),
        "value" => atributo_html_com_regex(tag, ATTR_VALUE_RE.as_ref()?),
        "action" => atributo_html_com_regex(tag, ATTR_ACTION_RE.as_ref()?),
        "method" => atributo_html_com_regex(tag, ATTR_METHOD_RE.as_ref()?),
        "id" => atributo_html_com_regex(tag, ATTR_ID_RE.as_ref()?),
        _ => {
            let padrao = format!(r#"(?is)\b{}=["']([^"']*)["']"#, regex::escape(nome));
            let re = regex_cached_local(&padrao)?;
            atributo_html_com_regex(tag, &re)
        }
    }
}

/// Interpreta o HTML Spring da Central de Comunicações: título, formulários
/// (action/method/campos/hiddens), marcadores de login/CAPTCHA e caminhos de
/// API referenciados. Nunca executa JavaScript nem abre recurso externo.
pub fn parse_domicilio_central_html(html: &str) -> DomicilioCentralHtml {
    let titulo = captura_html(
        &regex_cached_local(r"(?is)<title[^>]*>([\s\S]*?)</title>"),
        html,
        1,
    );
    let title = {
        let limpo = collapse_whitespace(&crate::text::html_to_text(&titulo), 200);
        (!limpo.is_empty()).then_some(limpo)
    };
    let mut forms = Vec::new();
    if let Some(form_re) = regex_cached_local(r"(?is)<form\b([^>]*)>([\s\S]*?)</form\s*>") {
        if let Some(input_re) = regex_cached_local(r"(?is)<input\b[^>]*>") {
            if let Some(select_re) =
                regex_cached_local(r"(?is)<select\b([^>]*)>([\s\S]*?)</select\s*>")
            {
                if let Some(option_re) =
                    regex_cached_local(r"(?is)<option\b([^>]*)>([\s\S]*?)</option\s*>")
                {
                    for captura in form_re.captures_iter(html) {
                        let attrs = captura.get(1).map(|m| m.as_str()).unwrap_or("");
                        let corpo = captura.get(2).map(|m| m.as_str()).unwrap_or("");
                        let action = atributo_html(&format!("<form {attrs}>"), "action")
                            .filter(|v| !v.is_empty());
                        let method_bruto =
                            atributo_html(&format!("<form {attrs}>"), "method").unwrap_or_default();
                        let method = match method_bruto.trim().to_ascii_lowercase().as_str() {
                            "post" => "POST".to_string(),
                            _ => "GET".to_string(),
                        };
                        let id = atributo_html(&format!("<form {attrs}>"), "id")
                            .filter(|v| !v.is_empty());
                        const MAX_FORM_FIELDS: usize = 1024;
                        let mut fields: Vec<(String, String)> = Vec::new();
                        let mut field_indices: std::collections::HashMap<String, usize> =
                            std::collections::HashMap::new();
                        let mut registra = |nome: String, valor: String| {
                            if nome.is_empty() {
                                return;
                            }
                            if let Some(&idx) = field_indices.get(&nome) {
                                if let Some(existente) = fields.get_mut(idx) {
                                    existente.1 = valor;
                                }
                            } else if fields.len() < MAX_FORM_FIELDS {
                                let idx = fields.len();
                                field_indices.insert(nome.clone(), idx);
                                fields.push((nome, valor));
                            }
                        };
                        for input in input_re.find_iter(corpo).map(|m| m.as_str()) {
                            let tipo = atributo_html(input, "type")
                                .unwrap_or_default()
                                .to_ascii_lowercase();
                            if matches!(
                                tipo.as_str(),
                                "submit" | "button" | "file" | "image" | "reset"
                            ) {
                                continue;
                            }
                            if let Some(nome) = atributo_html(input, "name") {
                                let valor = atributo_html(input, "value").unwrap_or_default();
                                registra(nome, valor);
                            }
                        }
                        for select in select_re.captures_iter(corpo) {
                            let attrs_select = select.get(1).map(|m| m.as_str()).unwrap_or("");
                            let corpo_select = select.get(2).map(|m| m.as_str()).unwrap_or("");
                            let Some(nome) =
                                atributo_html(&format!("<select {attrs_select}>"), "name")
                            else {
                                continue;
                            };
                            let mut valor = String::new();
                            for option in option_re.captures_iter(corpo_select) {
                                let attrs_option = option.get(1).map(|m| m.as_str()).unwrap_or("");
                                let tag = format!("<option {attrs_option}>");
                                let value = atributo_html(&tag, "value").unwrap_or_else(|| {
                                    collapse_whitespace(
                                        &crate::text::html_to_text(
                                            option.get(2).map(|m| m.as_str()).unwrap_or(""),
                                        ),
                                        120,
                                    )
                                });
                                if valor.is_empty() {
                                    valor = value.clone();
                                }
                                if regex_cached_local(r"(?is)\bselected\b")
                                    .map(|re| re.is_match(&tag))
                                    .unwrap_or(false)
                                {
                                    valor = value;
                                    break;
                                }
                            }
                            registra(nome, valor);
                        }
                        let has_search_button = regex_cached_local(r"(?is)<button\b")
                            .map(|re| re.is_match(corpo))
                            .unwrap_or(false)
                            || nome_de_botao_busca(corpo);
                        forms.push(DomicilioCentralHtmlForm {
                            id,
                            action,
                            method,
                            fields,
                            has_search_button,
                        });
                    }
                }
            }
        }
    }
    let api_paths: Vec<String> = regex_cached_local(r#"(?i)/api/v1/[a-z0-9_\-/]+"#)
        .map(|re| {
            let mut vistos = BTreeSet::new();
            re.find_iter(html)
                .map(|m| m.as_str().to_string())
                .filter(|caminho| vistos.insert(caminho.clone()))
                .collect()
        })
        .unwrap_or_default();
    let has_central_marker = regex_cached_local(
        r"(?i)central-comunicacoes|Central de Comunica[çc][õo]es|Domic[ií]lio Eletr[ôo]nico",
    )
    .map(|re| re.is_match(html))
    .unwrap_or(false);
    let suggests_auth = regex_cached_local(
        r"(?i)efetue o login|realize o login|fa[çc]a login|sess[ãa]o expirada|sua sess[ãa]o foi encerrada|entre com (?:seu )?(?:certificado|usu[áa]rio)|autentica[çc][ãa]o necess[áa]ria|login/certificado",
    )
    .map(|re| re.is_match(html))
    .unwrap_or(false);
    let suggests_captcha =
        regex_cached_local(r"(?i)captcha|recaptcha|hcaptcha|cf-turnstile|turnstile")
            .map(|re| re.is_match(html))
            .unwrap_or(false);
    DomicilioCentralHtml {
        title,
        forms,
        has_central_marker,
        suggests_auth,
        suggests_captcha,
        api_paths,
    }
}

fn erro_rede_domicilio(operacao: &str) -> DomicilioError {
    DomicilioError::new(
        "DOMICILIO_NETWORK",
        502,
        format!("Falha de rede ao consultar o Domicílio Eletrônico ({operacao})."),
    )
}

fn erro_central_invalida() -> DomicilioError {
    DomicilioError::new(
        "DOMICILIO_CENTRAL_RESPONSE_INVALID",
        502,
        public_domicilio_error_message("DOMICILIO_CENTRAL_RESPONSE_INVALID"),
    )
}

/// `GET` real do ticket oficial sobre o [`HttpClient`] (somente leitura; nunca
/// informa ciência). Devolve o JSON da fonte sem persistir token/tenant.
pub fn fetch_domicilio_ticket(
    client: &dyn HttpClient,
    base_url: &str,
    session: &DomicilioSession,
    numero_processo: &str,
    numero_comunicacao: &str,
) -> Result<Value, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    fetch_domicilio_ticket_with_policy(
        client,
        base_url,
        session,
        numero_processo,
        numero_comunicacao,
        &origens,
        false,
    )
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
pub fn fetch_domicilio_ticket_with_policy(
    client: &dyn HttpClient,
    base_url: &str,
    session: &DomicilioSession,
    numero_processo: &str,
    numero_comunicacao: &str,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<Value, DomicilioError> {
    let requisicao = build_domicilio_ticket_request_with_policy(
        base_url,
        session,
        numero_processo,
        numero_comunicacao,
        allowed_origins,
        allow_loopback_http,
    )?;
    let resposta =
        execute_domicilio_with_retry(client, &requisicao, "ticket", allow_loopback_http)?;
    if !resposta.is_success() {
        return Err(erro_de_resposta_domicilio(&resposta));
    }
    if resposta.status == 204 || resposta.body.trim().is_empty() {
        return Err(DomicilioError::new(
            "DOMICILIO_EMPTY_RESPONSE",
            resposta.status,
            public_domicilio_error_message("DOMICILIO_EMPTY_RESPONSE"),
        ));
    }
    let payload: Value = serde_json::from_str(&resposta.body).map_err(|_| {
        DomicilioError::new(
            "DOMICILIO_RESPONSE_INVALID",
            502,
            "O Domicílio Eletrônico retornou um ticket em formato inesperado.",
        )
    })?;
    if payload.is_null() {
        return Err(DomicilioError::new(
            "DOMICILIO_EMPTY_RESPONSE",
            resposta.status,
            public_domicilio_error_message("DOMICILIO_EMPTY_RESPONSE"),
        ));
    }
    Ok(payload)
}

/// `GET` de uma página JSON da API da Central de Comunicações.
#[allow(clippy::too_many_arguments)]
pub fn fetch_domicilio_central_page(
    client: &dyn HttpClient,
    base_api_url: &str,
    session: &DomicilioSession,
    uf_oab: &str,
    numero_oab: &str,
    data_inicio: &str,
    data_fim: &str,
    pagina_index: u32,
) -> Result<DomicilioCentralPage, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    fetch_domicilio_central_page_with_policy(
        client,
        base_api_url,
        session,
        uf_oab,
        numero_oab,
        data_inicio,
        data_fim,
        pagina_index,
        &origens,
        false,
    )
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
#[allow(clippy::too_many_arguments)]
pub fn fetch_domicilio_central_page_with_policy(
    client: &dyn HttpClient,
    base_api_url: &str,
    session: &DomicilioSession,
    uf_oab: &str,
    numero_oab: &str,
    data_inicio: &str,
    data_fim: &str,
    pagina_index: u32,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<DomicilioCentralPage, DomicilioError> {
    let requisicao = build_domicilio_central_api_request_with_policy(
        base_api_url,
        session,
        uf_oab,
        numero_oab,
        data_inicio,
        data_fim,
        pagina_index,
        allowed_origins,
        allow_loopback_http,
    )?;
    let resposta =
        execute_domicilio_with_retry(client, &requisicao, "Central", allow_loopback_http)?;
    if !resposta.is_success() {
        return Err(erro_de_resposta_domicilio(&resposta));
    }
    if resposta.status == 204 {
        return Ok(DomicilioCentralPage {
            items: Vec::new(),
            total: None,
            has_next: false,
        });
    }
    if resposta.body.trim().is_empty() {
        return Err(erro_central_invalida());
    }
    let payload: Value =
        serde_json::from_str(&resposta.body).map_err(|_| erro_central_invalida())?;
    parse_domicilio_central_response(&payload, u64::from(pagina_index))
}

/// `GET` real da página HTML Spring da Central de Comunicações, parseada pelo
/// [`parse_domicilio_central_html`] determinístico (sem executar scripts).
pub fn fetch_domicilio_central_html(
    client: &dyn HttpClient,
    base_url: &str,
    session: &DomicilioSession,
) -> Result<DomicilioCentralHtml, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    fetch_domicilio_central_html_with_policy(client, base_url, session, &origens, false)
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
pub fn fetch_domicilio_central_html_with_policy(
    client: &dyn HttpClient,
    base_url: &str,
    session: &DomicilioSession,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<DomicilioCentralHtml, DomicilioError> {
    let requisicao = build_domicilio_central_html_request_with_policy(
        base_url,
        session,
        allowed_origins,
        allow_loopback_http,
    )?;
    let resposta = client
        .execute(&requisicao)
        .map_err(|_| erro_rede_domicilio("Central (HTML)"))?;
    if !resposta.is_success() {
        return Err(erro_de_resposta_domicilio(&resposta));
    }
    Ok(parse_domicilio_central_html(&resposta.body))
}

/// Resultado da leitura paginada da Central com itens normalizados.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioCentralCollection {
    pub items: Vec<Value>,
    pub normalized: DomicilioBatchResult,
    pub pages: Vec<DomicilioPageSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<u64>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial_error: Option<DomicilioError>,
}

/// Percorre as páginas da API JSON da Central (GET somente leitura) até
/// `hasNext=false`, congelando itens e paginação já lidos em caso de falha
/// posterior (leitura parcial explícita). Aplica `map_domicilio_portal_item` e
/// `normalize_domicilio_batch` existentes; nenhuma ciência/escrita.
#[allow(clippy::too_many_arguments)]
pub fn collect_domicilio_central_communications(
    client: &dyn HttpClient,
    base_api_url: &str,
    session: &DomicilioSession,
    uf_oab: &str,
    numero_oab: &str,
    data_inicio: &str,
    data_fim: &str,
    max_pages: u32,
    collected_at: &str,
) -> Result<DomicilioCentralCollection, DomicilioError> {
    let origens: Vec<String> = DOMICILIO_ALLOWED_API_ORIGINS
        .iter()
        .map(|origem| origem.to_string())
        .collect();
    collect_domicilio_central_communications_with_policy(
        client,
        base_api_url,
        session,
        uf_oab,
        numero_oab,
        data_inicio,
        data_fim,
        max_pages,
        collected_at,
        &origens,
        false,
    )
}

/// Variante com policy explícita de origens/loopback para testes sintéticos.
#[allow(clippy::too_many_arguments)]
pub fn collect_domicilio_central_communications_with_policy(
    client: &dyn HttpClient,
    base_api_url: &str,
    session: &DomicilioSession,
    uf_oab: &str,
    numero_oab: &str,
    data_inicio: &str,
    data_fim: &str,
    max_pages: u32,
    collected_at: &str,
    allowed_origins: &[String],
    allow_loopback_http: bool,
) -> Result<DomicilioCentralCollection, DomicilioError> {
    let limite = max_pages.max(1);
    let mut items: Vec<Value> = Vec::new();
    let mut vistos: BTreeSet<String> = BTreeSet::new();
    let mut pages: Vec<DomicilioPageSummary> = Vec::new();
    let mut total: Option<u64> = None;
    let mut partial_error: Option<DomicilioError> = None;
    let mut last = false;
    let mut pagina: u32 = 0;
    while pagina < limite {
        let resultado = fetch_domicilio_central_page_with_policy(
            client,
            base_api_url,
            session,
            uf_oab,
            numero_oab,
            data_inicio,
            data_fim,
            pagina,
            allowed_origins,
            allow_loopback_http,
        );
        let pagina_lida = match resultado {
            Ok(pagina_lida) => pagina_lida,
            Err(erro) if pagina == 0 => return Err(erro),
            Err(erro) => {
                partial_error = Some(erro);
                break;
            }
        };
        if pagina_lida.total.is_some() {
            total = pagina_lida.total;
        }
        let quantidade = pagina_lida.items.len();
        pages.push(DomicilioPageSummary {
            page: i64::from(pagina),
            items: quantidade,
        });
        for item in pagina_lida.items {
            let chave = external_id_domicilio(&item);
            if vistos.insert(chave) {
                items.push(item);
            }
        }
        if quantidade == 0 {
            if pagina_lida.has_next {
                partial_error = Some(DomicilioError::new(
                    "DOMICILIO_CENTRAL_PARTIAL",
                    502,
                    public_domicilio_error_message("DOMICILIO_CENTRAL_PARTIAL"),
                ));
            }
            last = !pagina_lida.has_next;
            break;
        }
        if !pagina_lida.has_next {
            last = true;
            break;
        }
        pagina = pagina.saturating_add(1);
    }
    let truncated = !last || partial_error.is_some();
    let mapeados: Vec<Value> = items.iter().map(map_domicilio_portal_item).collect();
    let normalized = normalize_domicilio_batch(&mapeados, collected_at);
    Ok(DomicilioCentralCollection {
        items,
        normalized,
        pages,
        total,
        truncated,
        partial_error,
    })
}

fn nome_de_botao_busca(corpo: &str) -> bool {
    regex_cached_local(r"(?i)>\s*Buscar\s*<")
        .map(|re| re.is_match(corpo))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------
// Normalização de comunicações (regra de prazo/ciência)
// ---------------------------------------------------------------------

/// Advogado/representante declarado pela fonte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomicilioLawyer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oab: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uf: Option<String>,
}

/// Metadados da fonte (ciência no portal é estado da fonte, não tratamento).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioMeta {
    pub tipo_comunicacao: Option<String>,
    pub tipo_intimacao: Option<String>,
    pub urgente: bool,
    pub tutela_urgencia: bool,
    pub segredo_justica: bool,
    pub nivel_sigilo: Option<i64>,
    pub status_fonte: Option<String>,
    pub ciente: bool,
    pub data_ciente: Option<String>,
    pub meio_envio: Option<String>,
}

/// Comunicação do Domicílio normalizada para o acervo oficial de intimações.
/// Não possui `deadline` nem `fatalDeadline` por construção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioIntimation {
    pub id: String,
    pub external_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub source_portal: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub court: Option<String>,
    pub process: String,
    pub process_number: String,
    pub title: String,
    pub event: String,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disponibilizado_em: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_reported_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_reported_deadline_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_reported_deadline_source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice_deadline_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_collected_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publication_lawyers: Option<Vec<DomicilioLawyer>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lawyers: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_documents: Option<Vec<String>>,
    #[serde(rename = "domicilioMeta_hash", skip_serializing_if = "Option::is_none")]
    pub domicilio_meta_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub full_text_source: Option<String>,
    pub domicilio_meta: DomicilioMeta,
    pub status: String,
    pub unread: bool,
    pub treatment_status: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Resumo do lote normalizado.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioBatchSummary {
    pub recebidas: usize,
    pub normalizadas: usize,
    pub ignoradas: usize,
    pub com_referencia_de_prazo: usize,
    pub com_referencia_de_ciencia: usize,
    pub urgentes: usize,
}

/// Resultado de normalizar um lote de comunicações.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomicilioBatchResult {
    pub intimations: Vec<DomicilioIntimation>,
    pub resumo: DomicilioBatchSummary,
}

/// Resumo de log/auditoria sem PII (sem nomes, partes ou texto).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomicilioLogSummary {
    pub external_id: Option<String>,
    pub process: Option<String>,
    pub data: Option<String>,
    pub event: Option<String>,
    pub has_deadline_reference: bool,
    pub has_notice_reference: bool,
    pub urgent: bool,
}

fn campo_opcional(raw: &Value, chaves: &[&str], max: usize) -> Option<String> {
    let valor = json_field(raw, chaves)?;
    if valor.is_null() {
        return None;
    }
    let texto = collapse_whitespace(&json_text(valor), max);
    (!texto.is_empty()).then_some(texto)
}

fn texto_com_limite(raw: &Value, chaves: &[&str], max: usize) -> String {
    campo_opcional(raw, chaves, max).unwrap_or_default()
}

fn first_non_null<'a>(raw: &'a Value, chaves: &[&str]) -> Option<&'a Value> {
    chaves
        .iter()
        .filter_map(|chave| raw.get(*chave))
        .find(|valor| !valor.is_null())
}

fn date_only_domicilio(valor: Option<&Value>) -> Option<String> {
    let raw = valor.map(json_text).unwrap_or_default();
    let texto = raw.trim();
    if texto.is_empty() {
        return None;
    }
    if texto.len() == 10 {
        return DateOnly::parse_iso(texto).map(|d| d.to_iso_string());
    }
    let prefixo: String = texto.chars().take(10).collect();
    if let Some(data) = DateOnly::parse_iso(&prefixo) {
        let resto = texto.chars().nth(10);
        if resto == Some('T') || resto == Some(' ') {
            return Some(data.to_iso_string());
        }
    }
    if let Some((dia, mes_ano)) = prefixo.split_once('/') {
        if let Some((mes, ano)) = mes_ano.split_once('/') {
            if dia.len() == 2 && mes.len() == 2 && ano.len() == 4 {
                if let (Ok(d), Ok(m), Ok(a)) =
                    (dia.parse::<u32>(), mes.parse::<u32>(), ano.parse::<i32>())
                {
                    return DateOnly::new(a, m, d).map(|data| data.to_iso_string());
                }
            }
        }
    }
    None
}

fn format_cnj_domicilio(raw: &Value) -> String {
    let texto = texto_com_limite(raw, &["numeroProcesso"], 80);
    let digitos = digits_only(&texto);
    if digitos.len() == 20 {
        format_cnj(&digitos)
    } else {
        texto
    }
}

fn has_domicilio_html(raw: &str) -> bool {
    regex_cached_local(
        r"(?i)<(?:!doctype\s+html|\/?(?:html|head|body|p|div|br|span|table|script|style)\b)",
    )
    .map(|re| re.is_match(raw))
    .unwrap_or(false)
}

fn communication_text(value: Option<&Value>) -> (String, String) {
    let raw_completo = value.map(json_text).unwrap_or_default();
    let raw: String = raw_completo
        .chars()
        .take(DOMICILIO_TEXT_MAX_CHARS)
        .collect();
    if raw.trim().is_empty() {
        return (String::new(), String::new());
    }
    if !has_domicilio_html(&raw) {
        let limpo = collapse_whitespace(&raw, DOMICILIO_TEXT_MAX_CHARS);
        return (limpo.clone(), limpo);
    }
    let texto = html_to_text(&raw);
    let texto = truncate_chars(&texto, DOMICILIO_TEXT_MAX_CHARS);
    (texto.clone(), texto)
}

fn build_domicilio_text(raw: &Value) -> String {
    let mut partes: Vec<String> = Vec::new();
    for (rotulo, chaves, max) in [
        ("Tribunal", vec!["tribunalOrigem"], 120usize),
        ("Vara", vec!["varaJudicial"], 160),
        ("Órgão", vec!["orgaoLegal", "orgaoJulgador"], 160),
        ("Classe", vec!["classe"], 120),
        ("Assunto", vec!["assunto"], 240),
        ("Magistrado", vec!["magistrado"], 160),
        ("Meio de envio", vec!["meioEnvio"], 40),
    ] {
        let valor = campo_opcional(raw, &chaves, max).unwrap_or_default();
        if !valor.is_empty() {
            partes.push(format!("{rotulo}: {valor}"));
        }
    }
    partes.push(
        "Comunicação capturada do Domicílio Eletrônico (PDPJ/Jus.br). Prazo oficial é o do eproc quando divergir."
            .to_string(),
    );
    partes.join("\n")
}

fn safe_https_links(raw: &Value) -> Vec<String> {
    let mut valores: Vec<&Value> = Vec::new();
    for chave in ["linksDocumentos", "linksDocumentosAdicionais"] {
        if let Some(lista) = raw.get(chave).and_then(Value::as_array) {
            valores.extend(lista.iter());
        }
    }
    if let Some(link) = raw.get("link").filter(|v| v.is_string()) {
        valores.push(link);
    }
    let mut saida = Vec::new();
    let mut vistos = BTreeSet::new();
    for valor in valores {
        let bruto = match valor {
            Value::String(s) => s.trim().to_string(),
            Value::Object(mapa) => mapa
                .get("url")
                .or_else(|| mapa.get("link"))
                .map(json_text)
                .unwrap_or_default()
                .trim()
                .to_string(),
            _ => continue,
        };
        let Some(url) = parse_url(&bruto) else {
            continue;
        };
        if !url.is_https() || url.username.is_some() || url.password.is_some() {
            continue;
        }
        let href = url.to_url_string();
        if vistos.insert(href.clone()) {
            saida.push(href);
            if saida.len() >= DOMICILIO_MAX_DOCUMENT_LINKS {
                break;
            }
        }
    }
    saida
}

fn normalize_lawyers(raw: &Value) -> Vec<DomicilioLawyer> {
    let Some(lista) = raw.get("representantes").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut saida: Vec<DomicilioLawyer> = Vec::new();
    let mut vistos: BTreeSet<String> = BTreeSet::new();
    for bruto in lista {
        let representante = bruto
            .get("advogado")
            .filter(|v| v.is_object())
            .unwrap_or(bruto);
        let nome = texto_com_limite(
            representante,
            &["nome", "nomeAdvogado", "representante"],
            160,
        );
        let oab = digits_only(&texto_com_limite(
            representante,
            &["numeroOab", "oab", "inscricaoOab"],
            20,
        ));
        let uf = texto_com_limite(representante, &["ufOab", "oabUf", "uf"], 2).to_ascii_uppercase();
        if nome.is_empty() && oab.is_empty() {
            continue;
        }
        let uf_valida =
            (uf.len() == 2 && uf.chars().all(|c| c.is_ascii_alphabetic())).then_some(uf.clone());
        let chave = format!("{nome}|{oab}|{}", uf_valida.clone().unwrap_or_default());
        if !vistos.insert(chave) {
            continue;
        }
        saida.push(DomicilioLawyer {
            name: (!nome.is_empty()).then_some(nome),
            oab: (!oab.is_empty()).then_some(oab),
            uf: uf_valida,
        });
        if saida.len() >= DOMICILIO_MAX_LAWYERS {
            break;
        }
    }
    saida
}

fn format_lawyers_label(lawyers: &[DomicilioLawyer]) -> String {
    let texto = lawyers
        .iter()
        .map(
            |advogado| match (&advogado.name, &advogado.oab, &advogado.uf) {
                (Some(nome), Some(oab), Some(uf)) => format!("{nome} (OAB/{uf} {oab})"),
                (Some(nome), None, _) | (Some(nome), Some(_), None) if !nome.is_empty() => {
                    nome.clone()
                }
                (_, Some(oab), Some(uf)) => format!("OAB/{uf} {oab}"),
                (_, Some(oab), None) => oab.clone(),
                _ => String::new(),
            },
        )
        .filter(|item| !item.is_empty())
        .collect::<Vec<_>>()
        .join(" · ");
    truncate_chars(&texto, 400)
}

fn external_id_domicilio(raw: &Value) -> String {
    let numero = first_non_null(raw, &["numeroComunicacao", "numero", "id"])
        .map(json_text)
        .map(|v| collapse_whitespace(&v, 60))
        .unwrap_or_default();
    if !numero.is_empty() {
        return format!("domicilio:{numero}");
    }
    let partes = [
        "numeroProcesso",
        "dataComunicacao",
        "tipoComunicacao",
        "tipoIntimacao",
    ]
    .iter()
    .map(|chave| {
        raw.get(*chave)
            .filter(|v| !v.is_null())
            .map(json_text)
            .unwrap_or_default()
    })
    .collect::<Vec<_>>()
    .join("|");
    let hash = sha256_hex_texto(&partes);
    format!("domicilio:fp:{}", hash.chars().take(32).collect::<String>())
}

fn nivel_sigilo(raw: &Value) -> Option<i64> {
    let valor = raw.get("nivelSigilo")?;
    let nivel = match valor {
        Value::Null => return Some(0),
        Value::Bool(b) => return Some(i64::from(*b)),
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => match s.trim().parse::<f64>() {
            Ok(n) => n,
            Err(_) => return Some(1),
        },
        _ => return Some(1),
    };
    if !nivel.is_finite() {
        return Some(1);
    }
    if nivel < 0.0 {
        return Some(1);
    }
    if nivel == 0.0 {
        return Some(0);
    }
    Some(nivel.ceil().min(i64::MAX as f64) as i64)
}

fn booleano_raw(raw: &Value, chave: &str) -> bool {
    match raw.get(chave) {
        Some(Value::Bool(valor)) => *valor,
        Some(Value::Number(numero)) => match numero.as_f64() {
            Some(v) if v == 1.0 => true,
            Some(v) if v == 0.0 => false,
            _ => chave == "segredoJustica",
        },
        Some(Value::String(texto)) => match texto.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "1.0" => true,
            "false" | "0" | "0.0" => false,
            _ => chave == "segredoJustica",
        },
        Some(Value::Null) | None => false,
        _ => chave == "segredoJustica",
    }
}

/// Normaliza uma comunicação do Domicílio para o registro oficial.
///
/// O `prazo` declarado vira apenas `sourceReportedDeadlineAt` com fonte
/// `domicilio`; `dataFinalCiencia` vira `noticeDeadlineAt`; nunca cria
/// `deadline`, `fatalDeadline` ou tratamento automático. `collected_at` deve
/// vir do relógio injetado pelo chamador (função pura).
pub fn normalize_domicilio_comunicacao(
    raw: &Value,
    collected_at: &str,
) -> Option<DomicilioIntimation> {
    normalize_domicilio_comunicacao_com_portal(raw, collected_at, DOMICILIO_PORTAL_ID)
}

/// Igual a `normalize_domicilio_comunicacao`, com portal explícito.
pub fn normalize_domicilio_comunicacao_com_portal(
    raw: &Value,
    collected_at: &str,
    portal_id: &str,
) -> Option<DomicilioIntimation> {
    if !raw.is_object() {
        return None;
    }
    let external_id = external_id_domicilio(raw);
    let process_number = format_cnj_domicilio(raw);
    let comunicado_em = date_only_domicilio(raw.get("dataComunicacao"));
    let source_reported_deadline_at = date_only_domicilio(raw.get("prazo"));
    let notice_deadline_at = date_only_domicilio(raw.get("dataFinalCiencia"));
    let tipo_comunicacao = texto_com_limite(raw, &["tipoComunicacao"], 80);
    let tipo_intimacao = texto_com_limite(raw, &["tipoIntimacao"], 80);
    let lawyers = normalize_lawyers(raw);
    let mut links_valores: Vec<Value> = Vec::new();
    for chave in ["linksDocumentos", "linksDocumentosAdicionais"] {
        if let Some(lista) = raw.get(chave).and_then(Value::as_array) {
            links_valores.extend(lista.iter().cloned());
        }
    }
    if let Some(link) = raw.get("link").filter(|v| v.is_string()) {
        links_valores.push(link.clone());
    }
    let links_raw = Value::Array(links_valores);
    let document_links = safe_https_links(&Value::Object({
        let mut m = Map::new();
        m.insert("linksDocumentos".to_string(), links_raw);
        m
    }));
    let portal_hash = texto_com_limite(raw, &["hash"], 120);
    let (texto_integral, _texto_plano) = communication_text(raw.get("texto"));

    let title = if tipo_comunicacao.is_empty() {
        "Comunicação do Domicílio Eletrônico".to_string()
    } else {
        tipo_comunicacao.clone()
    };
    let event = if !tipo_comunicacao.is_empty() {
        tipo_comunicacao.clone()
    } else if !tipo_intimacao.is_empty() {
        tipo_intimacao.clone()
    } else {
        "Comunicação".to_string()
    };
    let text = if texto_integral.is_empty() {
        build_domicilio_text(raw)
    } else {
        let resumido: String = texto_integral.chars().take(240).collect();
        if texto_integral.chars().count() > 240 {
            format!("{resumido}…")
        } else {
            resumido
        }
    };
    let mut disclosed_deadline_source = None;
    if source_reported_deadline_at.is_some() {
        disclosed_deadline_source = Some("domicilio".to_string());
    }
    let criado = if collected_at.is_empty() {
        String::new()
    } else {
        collected_at.to_string()
    };
    let source = "Domicílio Eletrônico (PDPJ)".to_string();
    let domicilio_meta = DomicilioMeta {
        tipo_comunicacao: (!tipo_comunicacao.is_empty()).then_some(tipo_comunicacao),
        tipo_intimacao: (!tipo_intimacao.is_empty()).then_some(tipo_intimacao),
        urgente: booleano_raw(raw, "urgente"),
        tutela_urgencia: booleano_raw(raw, "tutelaUrgencia"),
        segredo_justica: booleano_raw(raw, "segredoJustica"),
        nivel_sigilo: nivel_sigilo(raw),
        status_fonte: campo_opcional(raw, &["status"], 60),
        ciente: booleano_raw(raw, "ciente"),
        data_ciente: date_only_domicilio(raw.get("dataCiente")),
        meio_envio: campo_opcional(raw, &["meioEnvio"], 40),
    };
    let lawyers_label = if lawyers.is_empty() {
        None
    } else {
        Some(format_lawyers_label(&lawyers))
    };
    Some(DomicilioIntimation {
        id: external_id.clone(),
        external_id,
        kind: "domicilio".to_string(),
        source,
        source_portal: portal_id.to_string(),
        court: campo_opcional(raw, &["tribunalOrigem"], 120),
        process: process_number.clone(),
        process_number,
        title,
        event,
        text,
        disponibilizado_em: comunicado_em.clone(),
        source_reported_at: comunicado_em,
        source_reported_deadline_at,
        source_reported_deadline_source: disclosed_deadline_source,
        notice_deadline_at,
        source_collected_at: (!collected_at.is_empty()).then(|| collected_at.to_string()),
        publication_lawyers: (!lawyers.is_empty()).then_some(lawyers),
        lawyers: lawyers_label,
        source_documents: (!document_links.is_empty()).then_some(document_links),
        domicilio_meta_hash: (!portal_hash.is_empty()).then_some(portal_hash),
        full_text_source: (!texto_integral.is_empty()).then(|| "domicilio".to_string()),
        full_text: (!texto_integral.is_empty()).then_some(texto_integral),
        domicilio_meta,
        status: "nova".to_string(),
        unread: true,
        treatment_status: "untreated".to_string(),
        created_at: criado.clone(),
        updated_at: criado,
    })
}

/// Normaliza um lote, devolvendo também o resumo honesto (recebidas,
/// normalizadas, ignoradas e referências declaradas de prazo/ciência).
pub fn normalize_domicilio_batch(items: &[Value], collected_at: &str) -> DomicilioBatchResult {
    let mut intimations = Vec::new();
    let mut ignoradas = 0usize;
    for raw in items {
        match normalize_domicilio_comunicacao(raw, collected_at) {
            Some(item) => intimations.push(item),
            None => ignoradas += 1,
        }
    }
    let com_referencia_de_prazo = intimations
        .iter()
        .filter(|i| i.source_reported_deadline_at.is_some())
        .count();
    let com_referencia_de_ciencia = intimations
        .iter()
        .filter(|i| i.notice_deadline_at.is_some())
        .count();
    let urgentes = intimations
        .iter()
        .filter(|i| i.domicilio_meta.urgente || i.domicilio_meta.tutela_urgencia)
        .count();
    DomicilioBatchResult {
        resumo: DomicilioBatchSummary {
            recebidas: items.len(),
            normalizadas: intimations.len(),
            ignoradas,
            com_referencia_de_prazo,
            com_referencia_de_ciencia,
            urgentes,
        },
        intimations,
    }
}

/// Minimização para log/auditoria: nunca inclui nomes, partes ou texto.
pub fn summarize_domicilio_intimation(intimation: &DomicilioIntimation) -> DomicilioLogSummary {
    DomicilioLogSummary {
        external_id: Some(intimation.external_id.clone()).filter(|v| !v.is_empty()),
        process: Some(intimation.process.clone()).filter(|v| !v.is_empty()),
        data: intimation
            .source_reported_at
            .clone()
            .or_else(|| intimation.disponibilizado_em.clone()),
        event: Some(intimation.event.clone()).filter(|v| !v.is_empty()),
        has_deadline_reference: intimation.source_reported_deadline_at.is_some(),
        has_notice_reference: intimation.notice_deadline_at.is_some(),
        urgent: intimation.domicilio_meta.urgente || intimation.domicilio_meta.tutela_urgencia,
    }
}

fn primeiro_texto_nao_vazio(item: &Value, chaves: &[&str]) -> String {
    for chave in chaves {
        if let Some(valor) = item.get(*chave) {
            if valor.is_null() {
                continue;
            }
            let texto = json_text(valor);
            if !texto.is_empty() {
                return texto;
            }
        }
    }
    String::new()
}

/// Mapeia um item bruto da Central para o contrato do normalizador, preservando
/// o texto integral e os campos declarados pela fonte. Campos vazios caem para
/// a próxima chave (semântica `||` do adaptador do Senda).
pub fn map_domicilio_portal_item(item: &Value) -> Value {
    let campo = |chaves: &[&str]| -> String { primeiro_texto_nao_vazio(item, chaves) };
    let processo = digits_only(&primeiro_texto_nao_vazio(
        item,
        &["numeroprocessocommascara", "numero_processo"],
    ));
    let numero_comunicacao = primeiro_texto_nao_vazio(item, &["numeroComunicacao", "hash"]);
    let mut mapa = Map::new();
    mapa.insert("numeroComunicacao".to_string(), json!(numero_comunicacao));
    mapa.insert("numeroProcesso".to_string(), json!(processo));
    mapa.insert(
        "tribunalOrigem".to_string(),
        json!(primeiro_texto_nao_vazio(
            item,
            &["siglaTribunal", "tribunal"]
        )),
    );
    let tipo_doc = campo(&["tipoDocumento"]);
    let nome_classe = campo(&["nomeClasse"]);
    mapa.insert(
        "tipoComunicacao".to_string(),
        json!(if !tipo_doc.is_empty() {
            tipo_doc.clone()
        } else if !nome_classe.is_empty() {
            nome_classe
        } else {
            "Comunicação".to_string()
        }),
    );
    mapa.insert("tipoIntimacao".to_string(), json!(tipo_doc));
    mapa.insert(
        "dataComunicacao".to_string(),
        json!(primeiro_texto_nao_vazio(
            item,
            &["datadisponibilizacao", "dataDisponibilizacao"]
        )),
    );
    let prazo = item
        .get("prazo")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| json!(""));
    mapa.insert("prazo".to_string(), prazo);
    let ciencia = item
        .get("dataFinalCiencia")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or_else(|| json!(""));
    mapa.insert("dataFinalCiencia".to_string(), ciencia);
    mapa.insert(
        "texto".to_string(),
        json!(item.get("texto").map(json_text).unwrap_or_default()),
    );
    mapa.insert(
        "meioEnvio".to_string(),
        json!(primeiro_texto_nao_vazio(item, &["meio", "meiocompleto"])),
    );
    mapa.insert(
        "link".to_string(),
        json!(item.get("link").map(json_text).unwrap_or_default()),
    );
    mapa.insert(
        "hash".to_string(),
        json!(item.get("hash").map(json_text).unwrap_or_default()),
    );
    mapa.insert(
        "destinatarios".to_string(),
        item.get("destinatarios").cloned().unwrap_or(Value::Null),
    );
    mapa.insert(
        "representantes".to_string(),
        item.get("destinatarioadvogados")
            .filter(|v| v.is_array())
            .cloned()
            .unwrap_or_else(|| json!([])),
    );
    for chave in [
        "segredoJustica",
        "nivelSigilo",
        "urgente",
        "tutelaUrgencia",
        "ciente",
        "dataCiente",
        "status",
        "varaJudicial",
        "orgaoLegal",
        "orgaoJulgador",
        "classe",
        "assunto",
        "magistrado",
        "linksDocumentos",
        "linksDocumentosAdicionais",
    ] {
        if let Some(valor) = item.get(chave) {
            mapa.insert(chave.to_string(), valor.clone());
        }
    }
    Value::Object(mapa)
}

#[cfg(test)]
mod test {
    use super::*;

    const CNJ: &str = "0001234-18.2024.8.21.0001";
    const CNJ_DIGITS: &str = "00012341820248210001";
    const COLETADO: &str = "2026-09-16T12:00:00.000Z";
    fn sessao() -> DomicilioSession {
        DomicilioSession {
            access_token: "token-sintetico-de-teste".to_string(),
            tenant_id: "00000000-0000-4000-8000-000000000000".to_string(),
        }
    }

    #[test]
    fn janela_oficial_e_captura() {
        assert_eq!(
            assert_domicilio_window("2026-09-15", "2026-09-21", 7).unwrap(),
            ("2026-09-15".to_string(), "2026-09-21".to_string(), 7)
        );
        let excedeu = assert_domicilio_window("2026-09-01", "2026-09-21", 7).unwrap_err();
        assert_eq!(excedeu.code, "DOMICILIO_WINDOW_EXCEEDED");
        assert_eq!(excedeu.status_code, 400);
        let invertida = assert_domicilio_window("2026-09-21", "2026-09-15", 7).unwrap_err();
        assert_eq!(invertida.code, "DOMICILIO_WINDOW_INVALID");
        assert!(assert_domicilio_window("15/09/2026", "2026-09-21", 7).is_err());
        assert!(assert_domicilio_window("2026-02-31", "2026-03-02", 7).is_err());

        let primeira = capture_window(DateOnly::new(2026, 9, 21).unwrap(), true);
        assert_eq!(primeira.data_inicio, "2026-09-15");
        assert_eq!(primeira.data_fim, "2026-09-21");
        assert_eq!(primeira.days, 7);
        assert!(primeira.primeira_captura);
        let rotina = capture_window(DateOnly::new(2026, 9, 21).unwrap(), false);
        assert_eq!(rotina.data_inicio, "2026-09-20");
        assert_eq!(rotina.data_fim, "2026-09-21");
        assert_eq!(rotina.days, 2);
        assert!(!rotina.primeira_captura);
        // 2026-09-21T10:00:00Z -> 2026-09-21 em São Paulo.
        let por_unix = capture_window_from_unix(1_789_984_800, true);
        assert_eq!(por_unix.data_fim, "2026-09-21");
    }

    #[test]
    fn estado_duravel_janela_idempotencia_e_sem_pii() {
        let vazio = normalize_domicilio_sync_state(None);
        assert_eq!(vazio, empty_domicilio_sync_state());
        assert_eq!(
            normalize_domicilio_sync_state(Some(&json!("lixo"))),
            empty_domicilio_sync_state()
        );
        assert_eq!(domicilio_sync_file_name(None).unwrap(), DOMICILIO_SYNC_FILE);
        assert_eq!(
            domicilio_sync_file_name(Some("office-primary")).unwrap(),
            DOMICILIO_SYNC_FILE
        );
        assert_eq!(
            domicilio_sync_file_name(Some("identidade_1")).unwrap(),
            "domicilio-sync.identidade_1.json"
        );
        assert!(domicilio_sync_file_name(Some("../fora")).is_err());

        let now1 = DateOnly::new(2026, 9, 21).unwrap();
        let primeira = compute_domicilio_window(&vazio, now1);
        assert_eq!(primeira.days, 7);
        assert_eq!(primeira.data_inicio, "2026-09-15");

        let marcado =
            mark_domicilio_captured(&vazio, "2026-09-21T12:00:00.000Z", Some(&primeira), 4, 4)
                .unwrap();
        assert_eq!(marcado.captures, 1);
        assert_eq!(
            marcado.first_captured_at.as_deref(),
            Some("2026-09-21T12:00:00.000Z")
        );
        assert_eq!(marcado.last_recebidas, 4);

        let rotina = compute_domicilio_window(&marcado, now1);
        assert_eq!(rotina.days, 2);
        assert_eq!(rotina.data_inicio, "2026-09-20");

        let repetido =
            mark_domicilio_captured(&marcado, "2026-09-21T19:00:00.000Z", Some(&rotina), 1, 1)
                .unwrap();
        assert_eq!(repetido.captures, 2);
        assert_eq!(
            repetido.first_captured_at.as_deref(),
            Some("2026-09-21T12:00:00.000Z")
        );
        let repetido_mesma =
            mark_domicilio_captured(&repetido, "2026-09-21T19:30:00.000Z", Some(&rotina), 1, 1)
                .unwrap();
        assert_eq!(
            repetido_mesma.captures, 2,
            "mesma janela não duplica contagem"
        );

        let json_estado = serde_json::to_value(&repetido_mesma).unwrap();
        let texto = json_estado.to_string();
        assert!(!texto.contains("0001234"));
        assert!(!texto.contains("Advogada"));
        assert!(!texto.contains("Cliente"));
        assert_eq!(
            normalize_domicilio_sync_state(Some(&json!({ "captures": -3, "firstCapturedAt": 42 }))),
            empty_domicilio_sync_state()
        );
        let com_vazio = normalize_domicilio_sync_state(Some(&json!({ "firstCapturedAt": "" })));
        assert!(com_vazio.first_captured_at.is_none());
        assert_eq!(
            compute_domicilio_window(&com_vazio, now1).days,
            7,
            "firstCapturedAt vazio conta como primeira captura"
        );

        let pendente = mark_domicilio_pending(&marcado, &rotina).unwrap();
        assert_eq!(pendente.pending_window.as_ref().unwrap().days, 2);
        assert_eq!(
            compute_domicilio_window(&pendente, now1).data_inicio,
            "2026-09-20"
        );
        let avancar_errado = mark_domicilio_captured(
            &pendente,
            "2026-09-22T07:00:00.000Z",
            Some(&capture_window(DateOnly::new(2026, 9, 22).unwrap(), false)),
            0,
            0,
        )
        .unwrap_err();
        assert_eq!(avancar_errado.code, "DOMICILIO_PENDING_WINDOW");
    }

    #[test]
    fn normalizador_prazo_e_ciencia_somente_referencia() {
        let raw = json!({
            "numeroComunicacao": "555444",
            "numeroProcesso": CNJ_DIGITS,
            "tribunalOrigem": "TJRS",
            "varaJudicial": "1ª Vara Cível",
            "orgaoLegal": "Poder Judiciário",
            "classe": "Procedimento Comum",
            "assunto": "Obrigação de fazer",
            "magistrado": "Juiz Teste",
            "tipoComunicacao": "Intimação",
            "tipoIntimacao": "Intimação para manifestação",
            "dataComunicacao": "2026-09-16T10:00:00Z",
            "dataFinalCiencia": "2026-09-23",
            "prazo": "2026-09-30",
            "urgente": false,
            "tutelaUrgencia": false,
            "segredoJustica": true,
            "nivelSigilo": 2,
            "status": "NAO_CIENTE",
            "ciente": false,
            "meioEnvio": "DOMICILIO_ELETRONICO",
            "representantes": [
                {"nome": "Advogada Teste", "numeroOab": "000000", "ufOab": "RS"},
                {"nome": "Advogada Teste", "numeroOab": "000000", "ufOab": "RS"}
            ],
            "linksDocumentos": [
                "https://docs.exemplo.test/intimacao.pdf",
                "http://inseguro.test/x.pdf"
            ],
            "autoresReclamantes": [{"nome": "Parte Autora Teste"}]
        });
        let item = normalize_domicilio_comunicacao(&raw, COLETADO).unwrap();
        assert_eq!(item.external_id, "domicilio:555444");
        assert_eq!(item.kind, "domicilio");
        assert_eq!(item.process, CNJ);
        assert_eq!(item.disponibilizado_em.as_deref(), Some("2026-09-16"));
        assert_eq!(item.source_reported_at.as_deref(), Some("2026-09-16"));
        assert_eq!(
            item.source_reported_deadline_at.as_deref(),
            Some("2026-09-30")
        );
        assert_eq!(
            item.source_reported_deadline_source.as_deref(),
            Some("domicilio")
        );
        assert_eq!(item.notice_deadline_at.as_deref(), Some("2026-09-23"));
        assert_eq!(item.treatment_status, "untreated");
        assert!(item.unread);
        assert!(!item.domicilio_meta.ciente);
        assert!(item.domicilio_meta.segredo_justica);
        assert_eq!(item.publication_lawyers.as_ref().unwrap().len(), 1);
        assert_eq!(
            item.publication_lawyers.as_ref().unwrap()[0].oab.as_deref(),
            Some("000000")
        );
        assert!(item.lawyers.as_deref().unwrap().contains("OAB/RS 000000"));
        assert_eq!(
            item.source_documents.as_deref(),
            Some(&["https://docs.exemplo.test/intimacao.pdf".to_string()][..])
        );
        assert!(item.text.contains("Domicílio Eletrônico"));
        assert!(!item.text.contains("Parte Autora Teste"));
        assert_eq!(item.event, "Intimação");

        let valor = serde_json::to_value(&item).unwrap();
        assert!(
            valor.get("deadline").is_none(),
            "nunca infere prazo operativo"
        );
        assert!(valor.get("fatalDeadline").is_none());
        let identity = crate::identities::compute_intimation_identity(&valor);
        assert_eq!(identity.source, "domicilio");
        assert!(identity.eligible);
        assert!(identity.matchable);
        assert_eq!(identity.data_iso.as_deref(), Some("2026-09-16"));

        // HTML da Central vira texto sem cabeçalho/scripts/estilos.
        let com_html = json!({
            "numeroComunicacao": "sintetico",
            "numero_processo": CNJ_DIGITS,
            "datadisponibilizacao": "2026-09-20",
            "prazo": "2026-09-30",
            "dataFinalCiencia": "2026-09-25",
            "texto": "<!DOCTYPE html><html><head><title>Ignorar</title></head><body><p>Processo sigiloso</p><p>Consulte os autos &amp; documentos.</p><script>ignorar()</script></body></html>"
        });
        let mapeado = map_domicilio_portal_item(&com_html);
        let item_html = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
        assert_eq!(
            item_html.text,
            "Processo sigiloso Consulte os autos & documentos."
        );
        assert_eq!(
            item_html.full_text.as_deref(),
            Some(item_html.text.as_str())
        );
        assert_eq!(
            item_html.source_reported_deadline_at.as_deref(),
            Some("2026-09-30")
        );
        assert_eq!(item_html.notice_deadline_at.as_deref(), Some("2026-09-25"));
        assert_eq!(item_html.disponibilizado_em.as_deref(), Some("2026-09-20"));

        // Sem número oficial, identidade por impressão digital determinística.
        let sem_numero = json!({
            "numeroProcesso": CNJ_DIGITS,
            "dataComunicacao": "2026-09-16",
            "tipoComunicacao": "Intimação"
        });
        let a = normalize_domicilio_comunicacao(&sem_numero, COLETADO).unwrap();
        let b = normalize_domicilio_comunicacao(&sem_numero, COLETADO).unwrap();
        assert!(a.external_id.starts_with("domicilio:fp:"));
        assert_eq!(a.external_id.len(), "domicilio:fp:".len() + 32);
        assert_eq!(a.external_id, b.external_id);

        let lote = normalize_domicilio_batch(
            &[raw, json!({"numeroComunicacao": "556"}), Value::Null],
            COLETADO,
        );
        assert_eq!(lote.intimations.len(), 2);
        assert_eq!(lote.resumo.normalizadas, 2);
        assert_eq!(lote.resumo.ignoradas, 1);
        assert_eq!(lote.resumo.com_referencia_de_prazo, 1);
        assert_eq!(lote.resumo.com_referencia_de_ciencia, 1);

        let sumario = summarize_domicilio_intimation(&item);
        let mut chaves: Vec<String> = serde_json::to_value(&sumario)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        chaves.sort();
        let mut esperadas = vec![
            "externalId",
            "process",
            "data",
            "event",
            "hasDeadlineReference",
            "hasNoticeReference",
            "urgent",
        ];
        esperadas.sort();
        assert_eq!(chaves, esperadas);
        assert!(!serde_json::to_string(&sumario)
            .unwrap()
            .contains("Advogada"));
    }

    #[test]
    fn paginacao_e_respostas_da_api_e_da_central() {
        let pagina = parse_domicilio_listing_response(
            &json!({
                "content": [{"numeroComunicacao": "1"}, {"numeroComunicacao": "2"}],
                "number": 0,
                "totalPages": 2,
                "last": false
            }),
            0,
        )
        .unwrap();
        assert_eq!(pagina.items.len(), 2);
        assert_eq!(pagina.info.page, 0);
        assert_eq!(pagina.info.total_pages, Some(2));
        assert!(!pagina.info.last);
        let ultima = parse_domicilio_listing_response(
            &json!({"content": [{"numeroComunicacao": "3"}], "number": 1, "totalPages": 2, "last": true}),
            1,
        )
        .unwrap();
        assert!(ultima.info.last);
        let invalida = parse_domicilio_listing_response(&json!({"foo": []}), 0).unwrap_err();
        assert_eq!(invalida.code, "DOMICILIO_RESPONSE_INVALID");
        let vazia = parse_domicilio_listing_response(&json!([]), 0).unwrap();
        assert!(vazia.items.is_empty());

        let central = parse_domicilio_central_response(
            &json!({
                "dadosResposta": {
                    "items": [{"numeroComunicacao": "DOM-1"}],
                    "count": 3,
                    "hasNext": true
                }
            }),
            0,
        )
        .unwrap();
        assert_eq!(central.items.len(), 1);
        assert_eq!(central.total, Some(3));
        assert!(central.has_next);
        let central_comunicacoes = parse_domicilio_central_response(
            &json!({"dadosResposta": {"comunicacoes": [{"numero": "X"}], "totalPages": 2}}),
            0,
        )
        .unwrap();
        assert_eq!(central_comunicacoes.items.len(), 1);
        assert!(central_comunicacoes.has_next);
        let central_array =
            parse_domicilio_central_response(&json!({"dadosResposta": [{"a": 1}], "count": 1}), 0)
                .unwrap();
        assert_eq!(central_array.items.len(), 1);
        assert_eq!(central_array.total, Some(1));
        assert!(!central_array.has_next);
        let invalida = parse_domicilio_central_response(&json!({"outra": 1}), 0).unwrap_err();
        assert_eq!(invalida.code, "DOMICILIO_CENTRAL_RESPONSE_INVALID");
    }

    #[test]
    fn html_spring_da_central() {
        let html = r#"<!DOCTYPE html>
<html lang="pt-BR"><head><title>Central de Comunicações — PDPJ</title></head>
<body>
<div id="central-comunicacoes">
<form id="formBusca" method="post" action="/central-comunicacoes/buscar">
  <input type="hidden" name="_csrf" value="token-sintetico" />
  <input type="text" name="ufOab" value="RS" />
  <input type="text" name="numeroOab" value="000000" />
  <select name="tipoComunicacao"><option value="">Todas</option><option value="Intimacao" selected>Intimação</option></select>
  <button type="submit">Buscar</button>
</form>
<script>const endpoint = "/api/v1/comunicacao";</script>
</div></body></html>"#;
        let pagina = parse_domicilio_central_html(html);
        assert_eq!(
            pagina.title.as_deref(),
            Some("Central de Comunicações — PDPJ")
        );
        assert!(pagina.has_central_marker);
        assert!(!pagina.suggests_auth);
        assert!(!pagina.suggests_captcha);
        assert_eq!(pagina.api_paths, vec!["/api/v1/comunicacao"]);
        assert_eq!(pagina.forms.len(), 1);
        let form = &pagina.forms[0];
        assert_eq!(form.id.as_deref(), Some("formBusca"));
        assert_eq!(form.action.as_deref(), Some("/central-comunicacoes/buscar"));
        assert_eq!(form.method, "POST");
        let debug_html = format!("{pagina:?}");
        let debug_form = format!("{form:?}");
        assert!(!debug_html.contains("token-sintetico"));
        assert!(!debug_form.contains("token-sintetico"));
        assert!(debug_form.contains("_csrf"));
        assert_eq!(
            form.fields,
            vec![
                ("_csrf".to_string(), "token-sintetico".to_string()),
                ("ufOab".to_string(), "RS".to_string()),
                ("numeroOab".to_string(), "000000".to_string()),
                ("tipoComunicacao".to_string(), "Intimacao".to_string()),
            ]
        );
        assert!(form.has_search_button);

        let login = parse_domicilio_central_html(
            r#"<html><head><title>Login</title></head><body>Sua sessão foi encerrada. Faça login com certificado digital.</body></html>"#,
        );
        assert!(login.suggests_auth);
        assert!(!login.has_central_marker);
        let captcha =
            parse_domicilio_central_html(r#"<div class="cf-turnstile">Verificação</div>"#);
        assert!(captcha.suggests_captcha);
        let vazia = parse_domicilio_central_html("");
        assert!(vazia.forms.is_empty());
        assert!(!vazia.has_central_marker);
        let metodo_invalido = parse_domicilio_central_html(
            r#"<form method="delete" action="/x"><input name="ufOab" value="RS"></form>"#,
        );
        assert_eq!(metodo_invalido.forms[0].method, "GET");
    }

    #[test]
    fn requisicoes_somente_get_e_origens_permitidas() {
        let params = DomicilioListingParams {
            numero_processo: Some(CNJ_DIGITS.to_string()),
            ..DomicilioListingParams::for_window("2026-09-15", "2026-09-21", 0)
        };
        let req = build_domicilio_listing_request("", &sessao(), &params).unwrap();
        assert_eq!(req.method.to_string(), "GET");
        assert!(req.url.starts_with(
            "https://gateway.cloud.pje.jus.br/domicilio-eletronico/api/v1/comunicacoes-representantes?"
        ));
        assert!(req.url.contains("dataInicio=2026-09-15"));
        assert!(req.url.contains("dataFim=2026-09-21"));
        assert!(req.url.contains(&format!("numeroProcesso={CNJ_DIGITS}")));
        assert!(req.url.contains("pagina=0"));
        assert!(req.url.contains("itensPorPagina=50"));
        assert_eq!(
            req.header("Authorization"),
            Some("Bearer token-sintetico-de-teste")
        );
        assert_eq!(
            req.header("tenantId"),
            Some("00000000-0000-4000-8000-000000000000")
        );
        let debug = format!("{req:?}");
        assert!(!debug.contains("token-sintetico-de-teste"));
        assert!(debug.contains("***"));

        let sem_token = build_domicilio_listing_request(
            "",
            &DomicilioSession {
                access_token: String::new(),
                tenant_id: "x".to_string(),
            },
            &params,
        )
        .unwrap_err();
        assert_eq!(sem_token.code, "DOMICILIO_NOT_AUTHENTICATED");
        assert_eq!(sem_token.status_code, 409);

        let janela_ruim = build_domicilio_listing_request(
            "",
            &sessao(),
            &DomicilioListingParams::for_window("2026-09-01", "2026-09-21", 0),
        )
        .unwrap_err();
        assert_eq!(janela_ruim.code, "DOMICILIO_WINDOW_EXCEEDED");

        let hostil =
            build_domicilio_listing_request("https://exemplo.test/domicilio", &sessao(), &params)
                .unwrap_err();
        assert_eq!(hostil.code, "DOMICILIO_CENTRAL_ORIGIN_BLOCKED");

        let ticket = build_domicilio_ticket_request("", &sessao(), CNJ_DIGITS, "998877").unwrap();
        assert_eq!(ticket.method.to_string(), "GET");
        assert!(ticket.url.ends_with(&format!(
            "/api/v1/processo/{CNJ_DIGITS}/comunicacao/998877/ticket"
        )));
        assert!(build_domicilio_ticket_request("", &sessao(), "", "").is_err());
        for invalida in ["1?x=y/../../outro", "1/2", "..", "a b", "1#frag", "1%2F2"] {
            let erro_ticket = build_domicilio_ticket_request("", &sessao(), CNJ_DIGITS, invalida)
                .expect_err("número de comunicação inseguro deve ser rejeitado");
            assert_eq!(erro_ticket.code, "DOMICILIO_TICKET_INVALID");
        }

        let central = build_domicilio_central_api_request(
            "https://portaldeservicos.pdpj.jus.br/api/v1/comunicacao",
            &sessao(),
            "RS",
            "000000",
            "2026-09-15",
            "2026-09-21",
            0,
        )
        .unwrap();
        assert_eq!(central.method.to_string(), "GET");
        assert!(central
            .url
            .starts_with("https://portaldeservicos.pdpj.jus.br/api/v1/comunicacao?"));
        assert!(central.url.contains("ufOab=RS"));
        assert!(central.url.contains("numeroOab=000000"));
        assert!(central.url.contains("djen=false"));
        assert!(central.url.contains("pagina=1"));
        assert!(central
            .url
            .contains("dataDisponibilizacaoInicio=2026-09-15"));

        let tab = build_domicilio_central_api_request(
            "https://gateway.cloud.pje.jus.br/api/v1/domicilio-eletronico/comunicacao",
            &sessao(),
            "RS",
            "000000",
            "2026-09-15",
            "2026-09-21",
            1,
        )
        .unwrap();
        assert!(tab.url.contains("dataInicio=2026-09-15T00%3A00%3A00Z"));
        assert!(tab.url.contains("dataFim=2026-09-21T23%3A59%3A59Z"));
        assert!(tab.url.contains("pagina=1"));

        assert_eq!(
            allowed_domicilio_api_url("https://portaldeservicos.pdpj.jus.br/x").as_deref(),
            Some("https://portaldeservicos.pdpj.jus.br/x")
        );
        assert!(allowed_domicilio_api_url("http://portaldeservicos.pdpj.jus.br/x").is_none());
        assert!(allowed_domicilio_api_url("https://exemplo.test/x").is_none());
        assert!(allowed_domicilio_api_url("https://u:p@portaldeservicos.pdpj.jus.br/x").is_none());

        let caminho_ruim = build_domicilio_central_api_request(
            "https://portaldeservicos.pdpj.jus.br/api/v1/outro",
            &sessao(),
            "RS",
            "000000",
            "2026-09-15",
            "2026-09-21",
            0,
        )
        .unwrap_err();
        assert_eq!(caminho_ruim.code, "DOMICILIO_CENTRAL_ORIGIN_BLOCKED");
        let origem_ruim = build_domicilio_central_api_request(
            "https://exemplo.test/api/v1/comunicacao",
            &sessao(),
            "RS",
            "000000",
            "2026-09-15",
            "2026-09-21",
            0,
        )
        .unwrap_err();
        assert_eq!(origem_ruim.code, "DOMICILIO_CENTRAL_ORIGIN_BLOCKED");
    }

    #[test]
    fn erros_publicos_sem_vazar_corpo() {
        let erro = domicilio_error_from_status(429, Some(12));
        assert_eq!(erro.code, "DOMICILIO_RATE_LIMITED");
        assert_eq!(erro.status_code, 429);
        assert_eq!(erro.retry_after_seconds, Some(12));
        assert_eq!(
            domicilio_error_from_status(401, None).code,
            "DOMICILIO_UNAUTHORIZED"
        );
        assert_eq!(
            domicilio_error_from_status(403, None).code,
            "DOMICILIO_FORBIDDEN"
        );
        assert_eq!(
            domicilio_error_from_status(404, None).code,
            "DOMICILIO_NOT_FOUND"
        );
        assert_eq!(
            domicilio_error_from_status(503, None).code,
            "DOMICILIO_UNAVAILABLE"
        );
        let sanitizado = sanitize_domicilio_error("DOMICILIO_CENTRAL_HTTP", Some(500));
        assert_eq!(
            sanitizado.message,
            "A Central de Comunicações recusou a consulta. HTTP 500."
        );
        let desconhecido = sanitize_domicilio_error("DESCONHECIDO", Some(200));
        assert_eq!(desconhecido.code, "DESCONHECIDO");
        assert!(desconhecido.message.contains("HTTP 200"));
        assert!(!desconhecido.message.contains("token"));

        let valor = serde_json::to_value(&erro).unwrap();
        assert_eq!(valor["statusCode"], 429);
        assert_eq!(valor["retryAfterSeconds"], 12);
        assert!(valor.get("status_code").is_none());
        assert!(valor.get("retry_after_seconds").is_none());

        let sessao_debug = DomicilioSession {
            access_token: "TOKEN-SECRETO-DEBUG".to_string(),
            tenant_id: "TENANT-SECRETO-DEBUG".to_string(),
        };
        let debug = format!("{sessao_debug:?}");
        assert!(!debug.contains("TOKEN-SECRETO-DEBUG"));
        assert!(!debug.contains("TENANT-SECRETO-DEBUG"));
        assert!(debug.contains("***"));
    }

    #[test]
    fn mapeamento_preserva_sigilo_urgencia_ciencia_e_campos_da_central() {
        let item = json!({
            "numeroComunicacao": "777",
            "numero_processo": CNJ_DIGITS,
            "datadisponibilizacao": "2026-09-16",
            "tipoDocumento": "Intimação",
            "varaJudicial": "2ª Vara Cível",
            "classe": "Procedimento Comum",
            "assunto": "Obrigação de fazer",
            "magistrado": "Juiz Teste",
            "segredoJustica": "true",
            "nivelSigilo": "2",
            "urgente": 1,
            "tutelaUrgencia": "false",
            "ciente": 0,
            "dataCiente": "2026-09-18",
            "status": "CIENTE",
            "link": "https://docs.exemplo.test/x.pdf",
            "linksDocumentos": ["https://docs.exemplo.test/y.pdf"]
        });
        let mapeado = map_domicilio_portal_item(&item);
        assert_eq!(mapeado["segredoJustica"], json!("true"));
        assert_eq!(mapeado["nivelSigilo"], json!("2"));
        assert_eq!(mapeado["urgente"], json!(1));
        assert_eq!(mapeado["tutelaUrgencia"], json!("false"));
        assert_eq!(mapeado["ciente"], json!(0));
        assert_eq!(mapeado["dataCiente"], json!("2026-09-18"));
        assert_eq!(mapeado["status"], json!("CIENTE"));
        assert_eq!(mapeado["varaJudicial"], json!("2ª Vara Cível"));
        assert_eq!(mapeado["classe"], json!("Procedimento Comum"));
        assert_eq!(mapeado["assunto"], json!("Obrigação de fazer"));
        assert_eq!(mapeado["magistrado"], json!("Juiz Teste"));
        assert_eq!(
            mapeado["linksDocumentos"],
            json!(["https://docs.exemplo.test/y.pdf"])
        );

        let normalizado = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
        assert!(normalizado.domicilio_meta.segredo_justica);
        assert_eq!(normalizado.domicilio_meta.nivel_sigilo, Some(2));
        assert!(normalizado.domicilio_meta.urgente);
        assert!(!normalizado.domicilio_meta.tutela_urgencia);
        assert!(!normalizado.domicilio_meta.ciente);
        assert_eq!(
            normalizado.domicilio_meta.data_ciente.as_deref(),
            Some("2026-09-18")
        );
        assert_eq!(
            normalizado.domicilio_meta.status_fonte.as_deref(),
            Some("CIENTE")
        );
        assert!(normalizado.text.contains("2ª Vara Cível"));
        assert!(normalizado.text.contains("Procedimento Comum"));
        assert!(normalizado.text.contains("Obrigação de fazer"));
        assert!(normalizado.text.contains("Juiz Teste"));
        let links = normalizado.source_documents.unwrap_or_default();
        assert!(links.contains(&"https://docs.exemplo.test/y.pdf".to_string()));
        assert!(links.contains(&"https://docs.exemplo.test/x.pdf".to_string()));

        assert!(booleano_raw(&json!({"x": true}), "x"));
        assert!(booleano_raw(&json!({"x": "true"}), "x"));
        assert!(booleano_raw(&json!({"x": 1}), "x"));
        assert!(!booleano_raw(&json!({"x": "false"}), "x"));
        assert!(!booleano_raw(&json!({"x": 0}), "x"));
    }

    #[test]
    fn mapeamento_sigilo_numerico_fracionario_e_negativo_falha_fechado() {
        for valor in [
            json!(1.0),
            json!("1.0"),
            json!("1"),
            json!(true),
            json!("true"),
        ] {
            let item = json!({"numeroComunicacao": "x", "segredoJustica": valor});
            let mapeado = map_domicilio_portal_item(&item);
            let normalizado = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
            assert!(
                normalizado.domicilio_meta.segredo_justica,
                "segredoJustica deveria ser true para {valor}"
            );
        }
        for valor in [
            json!(0),
            json!(0.0),
            json!("0"),
            json!("0.0"),
            json!(false),
            json!("false"),
        ] {
            let item = json!({"numeroComunicacao": "x", "segredoJustica": valor});
            let mapeado = map_domicilio_portal_item(&item);
            let normalizado = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
            assert!(
                !normalizado.domicilio_meta.segredo_justica,
                "segredoJustica deveria ser false para {valor}"
            );
        }
        assert!(booleano_raw(
            &json!({"segredoJustica": "desconhecido"}),
            "segredoJustica"
        ));

        for valor in [
            json!(0.5),
            json!("0.5"),
            json!(-1),
            json!("-1"),
            json!("invalido"),
            json!(true),
        ] {
            let item = json!({"numeroComunicacao": "x", "nivelSigilo": valor});
            let mapeado = map_domicilio_portal_item(&item);
            let normalizado = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
            assert!(
                normalizado
                    .domicilio_meta
                    .nivel_sigilo
                    .is_some_and(|n| n > 0),
                "nivelSigilo deveria ser restrito para {valor}"
            );
        }
        for valor in [json!(0), json!("0"), json!(false), json!(null)] {
            let item = json!({"numeroComunicacao": "x", "nivelSigilo": valor});
            let mapeado = map_domicilio_portal_item(&item);
            let normalizado = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
            assert!(
                normalizado
                    .domicilio_meta
                    .nivel_sigilo
                    .is_none_or(|n| n <= 0),
                "nivelSigilo deveria ser público para {valor}"
            );
        }
        let sem_nivel = normalize_domicilio_comunicacao(
            &map_domicilio_portal_item(&json!({"numeroComunicacao": "x"})),
            COLETADO,
        )
        .unwrap();
        assert!(sem_nivel.domicilio_meta.nivel_sigilo.is_none_or(|n| n <= 0));
        assert_eq!(nivel_sigilo(&json!({"nivelSigilo": 0.5})), Some(1));
        assert_eq!(nivel_sigilo(&json!({"nivelSigilo": 2})), Some(2));
    }

    #[test]
    fn mapeamento_campos_vazios_cai_para_proxima_chave() {
        let item = json!({
            "numeroComunicacao": "",
            "hash": "HASH-SINTETICO-1",
            "numeroprocessocommascara": "",
            "numero_processo": CNJ_DIGITS,
            "datadisponibilizacao": "",
            "dataDisponibilizacao": "2026-09-18",
            "tipoDocumento": "",
            "nomeClasse": "Intimação",
            "meio": "",
            "meiocompleto": "DOMICILIO_ELETRONICO"
        });
        let mapeado = map_domicilio_portal_item(&item);
        assert_eq!(mapeado["numeroComunicacao"], "HASH-SINTETICO-1");
        assert_eq!(mapeado["numeroProcesso"], CNJ_DIGITS);
        assert_eq!(mapeado["dataComunicacao"], "2026-09-18");
        assert_eq!(mapeado["tipoComunicacao"], "Intimação");
        assert_eq!(mapeado["meioEnvio"], "DOMICILIO_ELETRONICO");
        let normalizado = normalize_domicilio_comunicacao(&mapeado, COLETADO).unwrap();
        assert_eq!(normalizado.external_id, "domicilio:HASH-SINTETICO-1");
        assert_eq!(normalizado.process, CNJ);
    }

    struct ClienteListagem {
        respostas: Vec<crate::http::HttpResponse>,
        chamadas: std::cell::RefCell<Vec<crate::http::HttpRequest>>,
    }

    impl crate::http::HttpClient for ClienteListagem {
        fn execute(
            &self,
            request: &crate::http::HttpRequest,
        ) -> Result<crate::http::HttpResponse, crate::http::TransportError> {
            self.chamadas.borrow_mut().push(request.clone());
            let indice = self.chamadas.borrow().len() - 1;
            self.respostas.get(indice).cloned().ok_or_else(|| {
                crate::http::TransportError::new(
                    crate::http::TransportErrorCode::NetworkError,
                    "sem resposta sintética",
                )
            })
        }
    }

    #[test]
    fn paginacao_lista_e_trunca_com_transporte_sintetico() {
        let cliente = ClienteListagem {
            respostas: vec![
                crate::http::HttpResponse::new(
                    200,
                    json!({
                        "content": [{"numeroComunicacao": "1"}, {"numeroComunicacao": "2"}],
                        "number": 0, "totalPages": 2, "totalElements": 3, "last": false
                    })
                    .to_string(),
                ),
                crate::http::HttpResponse::new(
                    200,
                    json!({
                        "content": [{"numeroComunicacao": "3"}],
                        "number": 1, "totalPages": 2, "totalElements": 3, "last": true
                    })
                    .to_string(),
                ),
            ],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let params = DomicilioListingParams {
            numero_processo: Some(CNJ_DIGITS.to_string()),
            ..DomicilioListingParams::for_window("2026-09-15", "2026-09-21", 0)
        };
        let resultado = list_domicilio_communications(&cliente, "", &sessao(), &params, 5).unwrap();
        assert_eq!(resultado.items.len(), 3);
        assert_eq!(resultado.pages.len(), 2);
        assert_eq!(resultado.pages[0].items, 2);
        assert_eq!(resultado.total_pages, Some(2));
        assert_eq!(resultado.total_elements, Some(3));
        assert!(!resultado.truncated);
        assert_eq!(cliente.chamadas.borrow().len(), 2);
        assert!(cliente.chamadas.borrow()[0].url.contains("pagina=0"));
        assert!(cliente.chamadas.borrow()[1].url.contains("pagina=1"));
        assert_eq!(cliente.chamadas.borrow()[0].method.to_string(), "GET");

        let truncado = ClienteListagem {
            respostas: vec![crate::http::HttpResponse::new(
                200,
                json!({
                    "content": [{"numeroComunicacao": "9"}],
                    "number": 0, "last": false
                })
                .to_string(),
            )],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let resultado_truncado =
            list_domicilio_communications(&truncado, "", &sessao(), &params, 1).unwrap();
        assert!(
            resultado_truncado.truncated,
            "teto de páginas marca coleta parcial"
        );
        assert_eq!(resultado_truncado.items.len(), 1);

        let erro_http = ClienteListagem {
            respostas: vec![crate::http::HttpResponse::new(503, "")],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let erro =
            list_domicilio_communications(&erro_http, "", &sessao(), &params, 1).unwrap_err();
        assert_eq!(erro.code, "DOMICILIO_UNAVAILABLE");
        assert_eq!(erro.status_code, 503);
        let debug_resp = format!(
            "{:?}",
            crate::http::HttpResponse::new(503, "corpo-sigiloso")
        );
        assert!(!debug_resp.contains("corpo-sigiloso"));
    }

    #[test]
    fn domicilio_retry_429_503_e_deteccao_geo_blocked() {
        let params = DomicilioListingParams::for_window("2026-04-01", "2026-04-05", 0);
        let mut resp_429 = crate::http::HttpResponse::new(429, "");
        resp_429
            .headers
            .push(("Retry-After".to_string(), "0".to_string()));
        let cliente_retry = ClienteListagem {
            respostas: vec![
                resp_429,
                crate::http::HttpResponse::new(503, ""),
                crate::http::HttpResponse::new(
                    200,
                    json!({
                        "content": [{"numeroComunicacao": "42"}],
                        "number": 0,
                        "last": true
                    })
                    .to_string(),
                ),
            ],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let resultado = list_domicilio_communications_with_policy(
            &cliente_retry,
            "",
            &sessao(),
            &params,
            1,
            &DOMICILIO_ALLOWED_API_ORIGINS
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>(),
            true,
        )
        .expect("deve recuperar na 3a tentativa");
        assert_eq!(resultado.items.len(), 1);
        assert_eq!(cliente_retry.chamadas.borrow().len(), 3);

        let mut resp_403 = crate::http::HttpResponse::new(403, "403 Forbidden");
        resp_403
            .headers
            .push(("server".to_string(), "awselb/2.0".to_string()));
        let cliente_geo = ClienteListagem {
            respostas: vec![resp_403],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let erro = list_domicilio_communications(&cliente_geo, "", &sessao(), &params, 1)
            .expect_err("403 awselb deve classificar como GeoBlocked");
        assert_eq!(erro.code, "DOMICILIO_GEO_BLOCKED");
        assert_eq!(erro.status_code, 403);
        assert!(erro.message.contains("ATRIUM_JUDICIAL_EGRESS_PROXY"));
    }

    #[test]
    fn r2_b3_domicilio_403_json_com_cf_ray_ou_cloudfront_preserva_forbidden() {
        let params = DomicilioListingParams::for_window("2026-04-01", "2026-04-05", 0);

        let mut resp_cf =
            crate::http::HttpResponse::new(403, r#"{"code":"FORBIDDEN","message":"Sem acesso"}"#);
        resp_cf.headers.push((
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ));
        resp_cf
            .headers
            .push(("cf-ray".to_string(), "abc123-GRU".to_string()));
        let cliente_cf = ClienteListagem {
            respostas: vec![resp_cf],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let erro_cf = list_domicilio_communications(&cliente_cf, "", &sessao(), &params, 1)
            .expect_err("403 JSON com cf-ray deve preservar DOMICILIO_FORBIDDEN");
        assert_eq!(erro_cf.code, "DOMICILIO_FORBIDDEN");
        assert_eq!(erro_cf.status_code, 403);

        let mut resp_aws =
            crate::http::HttpResponse::new(403, r#"{"code":"FORBIDDEN","message":"Sem acesso"}"#);
        resp_aws
            .headers
            .push(("Content-Type".to_string(), "application/json".to_string()));
        resp_aws
            .headers
            .push(("x-cache".to_string(), "Error from cloudfront".to_string()));
        let cliente_aws = ClienteListagem {
            respostas: vec![resp_aws],
            chamadas: std::cell::RefCell::new(Vec::new()),
        };
        let erro_aws = list_domicilio_communications(&cliente_aws, "", &sessao(), &params, 1)
            .expect_err("403 JSON com x-cache cloudfront deve preservar DOMICILIO_FORBIDDEN");
        assert_eq!(erro_aws.code, "DOMICILIO_FORBIDDEN");
        assert_eq!(erro_aws.status_code, 403);
    }
}
