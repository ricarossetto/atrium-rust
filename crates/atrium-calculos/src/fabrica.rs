//! Cliente e contratos da Fábrica de Cálculos (TRF3).
//! Porta `readFabricaEnvelope`, `describeFabricaError`,
//! `joinUrl`/`buildQuery`, limites, validação de tabelas/índices e
//! `summarizeFabricaResult` de `lib/calc/fabrica.mjs`. O transporte é
//! injetável (`FabricaTransport`), sem rede no crate.
//!
//! Lacuna declarada: o envio de documentos (multipart/FormData, função
//! `lerDocumento` do Senda) não está modelado neste port; apenas os
//! contratos de leitura por base64/JSON estão implementados.

use serde::{Deserialize, Serialize};
use std::fmt;

/// URL base da Fábrica (constante, sem chamada de rede).
pub const FABRICA_BASE_URL: &str = "https://fabrica-de-calculos.app.trf3.jus.br";

/// Cabeçalhos de identificação do cliente (não autenticação).
pub const FABRICA_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub const FABRICA_ACCEPT_LANGUAGE: &str = "pt-BR,pt;q=0.9,en;q=0.8";

/// Limites públicos da Fábrica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricaLimites {
    pub public_posts_per_minute: u32,
    pub institutional_posts_per_minute: u32,
    pub default_upload_bytes: u64,
    pub judiciary_upload_bytes: u64,
    pub cnis_max_pages: usize,
    pub mcp_body_bytes: usize,
}

/// Valores de `FABRICA_LIMITS` do Senda.
pub const FABRICA_LIMITS: FabricaLimites = FabricaLimites {
    public_posts_per_minute: 30,
    institutional_posts_per_minute: 120,
    default_upload_bytes: 20 * 1024 * 1024,
    judiciary_upload_bytes: 150 * 1024 * 1024,
    cnis_max_pages: 5_000,
    mcp_body_bytes: 8 * 1024 * 1024,
};

/// Tabelas de índice aceitas pelo endpoint de índices.
pub const INDICADORES_PERMITIDOS: &[&str] = &[
    "adiantamento",
    "moedas",
    "os121",
    "reajuste",
    "reajuste-pre-real",
    "tabela",
    "tabua-mortalidade",
];

/// Tipos de documento aceitos pela leitura oficial.
pub const TIPOS_DOCUMENTO_PERMITIDOS: &[&str] = &["cnis", "carta", "rdctc", "pap", "prevjud"];

/// Erro tipado da Fábrica.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FabricaError {
    pub status_code: u16,
    pub code: String,
    pub retry_after_seconds: Option<i64>,
    pub messages: Vec<String>,
}

impl FabricaError {
    /// Cria erro tipado com mensagem em pt-BR.
    pub fn new(
        _message: impl Into<String>,
        status_code: u16,
        code: &str,
        retry_after_seconds: Option<i64>,
        messages: Vec<String>,
    ) -> Self {
        Self {
            status_code,
            code: code.to_string(),
            retry_after_seconds,
            messages,
        }
    }
}

impl fmt::Display for FabricaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.messages.join(" "))
    }
}

impl std::error::Error for FabricaError {}

/// Envelope de resposta da Fábrica.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FabricaEnvelope {
    pub status: String,
    pub ok: bool,
    pub in_progress: bool,
    pub code: Option<String>,
    pub error_code: Option<String>,
    pub messages: Vec<String>,
    pub result: Option<serde_json::Value>,
    pub permalink: Option<String>,
}

/// Lê um valor escalar de `code`/`errorCode` (JS: `payload?.code ?? null`).
fn json_scalar_string(value: Option<&serde_json::Value>) -> Option<String> {
    match value {
        None => None,
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s.clone()),
        Some(v) => Some(v.to_string()),
    }
}

/// Lê o envelope de uma resposta da Fábrica.
pub fn read_fabrica_envelope(payload: &serde_json::Value) -> FabricaEnvelope {
    let status = payload
        .get("status")
        .and_then(|v| v.as_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    let ok = status == "ok";
    let in_progress = status == "in-progress";
    let status = if status.is_empty() {
        "unknown".to_string()
    } else {
        status
    };
    let messages = payload
        .get("messages")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .map(|m| match m {
                    serde_json::Value::String(s) => s.clone(),
                    serde_json::Value::Number(n) => n.to_string(),
                    serde_json::Value::Bool(b) => b.to_string(),
                    _ => String::new(),
                })
                .map(|s| s.chars().take(500).collect::<String>())
                .collect()
        })
        .unwrap_or_default();
    FabricaEnvelope {
        status,
        ok,
        in_progress,
        code: json_scalar_string(payload.get("code")),
        error_code: json_scalar_string(payload.get("errorCode")),
        messages,
        result: payload.get("result").cloned(),
        permalink: payload
            .get("permalink")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
    }
}

/// Mapeia uma resposta de erro para `FabricaError` (pt-BR).
pub fn describe_fabrica_error(payload: &serde_json::Value, status: u16) -> FabricaError {
    let envelope = read_fabrica_envelope(payload);
    let detail = envelope
        .messages
        .iter()
        .filter(|m| !m.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    let (code, default_message) = match status {
        401 | 403 => (
            "FABRICA_UNAUTHORIZED",
            "A Fábrica de Cálculos recusou a chave de API.".to_string(),
        ),
        404 => (
            "FABRICA_NOT_FOUND",
            "Recurso não encontrado na Fábrica de Cálculos.".to_string(),
        ),
        413 => (
            "FABRICA_PAYLOAD_TOO_LARGE",
            "Documento acima do limite aceito pela Fábrica de Cálculos.".to_string(),
        ),
        422 => (
            "FABRICA_UNPROCESSABLE",
            "A Fábrica de Cálculos não conseguiu processar o conteúdo enviado.".to_string(),
        ),
        429 => (
            "FABRICA_RATE_LIMITED",
            "Cota temporária da Fábrica de Cálculos atingida.".to_string(),
        ),
        504 => (
            "FABRICA_TIMEOUT",
            "A Fábrica de Cálculos excedeu o tempo de processamento.".to_string(),
        ),
        _ => (
            "FABRICA_UPSTREAM",
            format!("A Fábrica de Cálculos respondeu {status}."),
        ),
    };
    let message = if detail.is_empty() {
        default_message
    } else {
        detail
    };
    let status_code = if status >= 500 { 502 } else { status };
    FabricaError {
        status_code,
        code: code.to_string(),
        retry_after_seconds: None,
        messages: if envelope.messages.is_empty() {
            vec![message]
        } else {
            envelope.messages
        },
    }
}

/// `joinUrl(baseUrl, pathname)` do Senda.
pub fn join_url(base_url: &str, pathname: &str) -> String {
    let base = if base_url.trim().is_empty() {
        FABRICA_BASE_URL
    } else {
        base_url.trim_end_matches('/')
    };
    if pathname.starts_with('/') {
        format!("{base}{pathname}")
    } else {
        format!("{base}/{pathname}")
    }
}

/// Junção de query string a partir de pares nome/valor.
pub fn build_query(params: &[(String, String)]) -> String {
    let mut partes: Vec<String> = Vec::new();
    for (k, v) in params {
        if k.is_empty() || v.is_empty() {
            continue;
        }
        partes.push(format!("{k}={}", url_encode(v)));
    }
    if partes.is_empty() {
        return String::new();
    }
    format!("?{}", partes.join("&"))
}

fn url_encode(valor: &str) -> String {
    let mut out = String::new();
    for b in valor.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Valida a tabela de índice (contrato da Fábrica).
pub fn validar_indice(tabela: &str) -> Result<(), FabricaError> {
    if INDICADORES_PERMITIDOS.contains(&tabela) {
        Ok(())
    } else {
        Err(FabricaError::new(
            "Tabela de índice desconhecida na Fábrica de Cálculos.".to_string(),
            400,
            "FABRICA_INDEX_TABLE",
            None,
            Vec::new(),
        ))
    }
}

/// Valida o tipo de documento aceito pela leitura oficial.
pub fn validar_tipo_documento(tipo: &str) -> Result<(), FabricaError> {
    if TIPOS_DOCUMENTO_PERMITIDOS.contains(&tipo) {
        Ok(())
    } else {
        Err(FabricaError::new(
            "Tipo de documento não suportado pela leitura oficial.".to_string(),
            400,
            "FABRICA_DOCUMENT_TYPE",
            None,
            Vec::new(),
        ))
    }
}

/// Resumo minimizado de um resultado (nunca carrega PII).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FabricaSummary {
    pub status: String,
    pub code: Option<String>,
    pub permalink: Option<String>,
    pub messages: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<String>>,
}

/// `summarizeFabricaResult` do Senda.
pub fn summarize_fabrica_result(envelope: &FabricaEnvelope) -> FabricaSummary {
    let mut summary = FabricaSummary {
        status: envelope.status.clone(),
        code: envelope.code.clone(),
        permalink: envelope.permalink.clone(),
        messages: envelope.messages.iter().take(5).cloned().collect(),
        items: None,
        fields: None,
    };
    match &envelope.result {
        Some(serde_json::Value::Array(_)) => {
            if let Some(a) = envelope.result.as_ref().and_then(|v| v.as_array()) {
                summary.items = Some(a.len());
            }
        }
        Some(serde_json::Value::Object(_)) => {
            if let Some(o) = envelope.result.as_ref().and_then(|v| v.as_object()) {
                summary.fields = Some(o.keys().take(20).cloned().collect());
            }
        }
        _ => {}
    }
    summary
}

// ---------------------------------------------------------------------------
// Transporte injetável e cliente
// ---------------------------------------------------------------------------

/// Requisição que o transporte recebe (URL, método, headers, corpo).
#[derive(Debug, Clone)]
pub struct RequisicaoFabrica {
    pub metodo: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub corpo: Option<serde_json::Value>,
}

/// Resposta que o transporte produz.
#[derive(Debug, Clone)]
pub struct RespostaFabrica {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub corpo: serde_json::Value,
}

/// Transporte de requisições; injetado em testes (sem rede).
pub trait FabricaTransport {
    fn requisitar(&mut self, requisicao: &RequisicaoFabrica) -> Result<RespostaFabrica, String>;
}

/// Opções do cliente.
pub struct FabricaClienteOptions {
    pub api_key: String,
    pub base_url: String,
    pub max_retries: u32,
    pub sleep: Box<dyn Fn(u64)>,
}

/// Cliente da Fábrica com transporte injetável.
pub struct FabricaClient {
    api_key: String,
    base_url: String,
    max_retries: u32,
    sleep: Box<dyn Fn(u64)>,
    transport: Box<dyn FabricaTransport>,
}

impl FabricaClient {
    /// Cria o cliente com transporte injetado.
    pub fn create(transport: Box<dyn FabricaTransport>, options: FabricaClienteOptions) -> Self {
        Self {
            api_key: options.api_key,
            base_url: options.base_url,
            max_retries: options.max_retries,
            sleep: options.sleep,
            transport,
        }
    }

    fn sleep(&self, millis: u64) {
        (self.sleep)(millis);
    }

    fn sem_chave() -> FabricaError {
        FabricaError::new(
            "A Fábrica de Cálculos não está configurada neste servidor (FC_API_KEY ausente)."
                .to_string(),
            409,
            "FABRICA_NOT_CONFIGURED",
            None,
            Vec::new(),
        )
    }

    fn retry_after_seconds(headers: &[(String, String)]) -> Option<f64> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
            .and_then(|(_, v)| v.trim().parse::<f64>().ok())
            .filter(|s| *s > 0.0)
    }

    fn requisitar(
        &mut self,
        requisicao: RequisicaoFabrica,
        allow_statusless: bool,
        allow_in_progress: bool,
    ) -> Result<FabricaEnvelope, FabricaError> {
        if self.api_key.trim().is_empty() {
            return Err(Self::sem_chave());
        }
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let res = match self.transport.requisitar(&requisicao) {
                Ok(res) => res,
                Err(e) => {
                    if attempt <= self.max_retries {
                        self.sleep((500 * attempt) as u64);
                        continue;
                    }
                    return Err(FabricaError::new(
                        format!("Falha de rede ao falar com a Fábrica de Cálculos ({e})."),
                        502,
                        "FABRICA_NETWORK",
                        None,
                        Vec::new(),
                    ));
                }
            };
            if res.status == 429 && attempt <= self.max_retries {
                let wait = match Self::retry_after_seconds(&res.headers) {
                    Some(s) => s.min(60.0),
                    None => (5 * attempt) as f64,
                };
                self.sleep((wait * 1000.0) as u64);
                continue;
            }
            if !(200..300).contains(&res.status) {
                let mut err = describe_fabrica_error(&res.corpo, res.status);
                if let Some(s) = Self::retry_after_seconds(&res.headers) {
                    err.retry_after_seconds = Some(s as i64);
                }
                return Err(err);
            }
            return resolver_envelope(&res, allow_statusless, allow_in_progress);
        }
    }

    pub fn indices(
        &mut self,
        tabela: &str,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        validar_indice(tabela)?;
        let path = if tabela == "tabela" {
            "/indices/api/v1/tabela".to_string()
        } else {
            format!("/indices/api/v1/{tabela}")
        };
        let base = join_url(&self.base_url, &path);
        let mut params: Vec<(String, String)> = Vec::new();
        if let Some(query) = query {
            params.extend(query.iter().cloned());
        }
        let url = format!("{base}{}", build_query(&params));
        let headers = vec![
            ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
            (
                "accept-language".to_string(),
                FABRICA_ACCEPT_LANGUAGE.to_string(),
            ),
            ("x-api-key".to_string(), self.api_key.clone()),
            ("accept".to_string(), "application/json".to_string()),
        ];
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers,
            corpo: None,
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn info(&mut self) -> Result<FabricaEnvelope, FabricaError> {
        let url = join_url(&self.base_url, "/info");
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                ("x-api-key".to_string(), self.api_key.clone()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, true, false)
    }

    pub fn health(&mut self, servico: &str) -> Result<FabricaEnvelope, FabricaError> {
        let servico = if servico.trim().is_empty() {
            "calculadoras".to_string()
        } else {
            servico.trim().to_string()
        };
        let path = format!("/status/{}/health", url_encode(&servico));
        let url = join_url(&self.base_url, &path);
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                ("x-api-key".to_string(), self.api_key.clone()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, true, false)
    }

    pub fn fundamentos(&mut self) -> Result<FabricaEnvelope, FabricaError> {
        let url = join_url(&self.base_url, "/rgps/api/v1/fundamentos");
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                ("x-api-key".to_string(), self.api_key.clone()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn marcos_temporais(&mut self) -> Result<FabricaEnvelope, FabricaError> {
        let url = join_url(&self.base_url, "/rgps/api/v1/marcos-temporais");
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                ("x-api-key".to_string(), self.api_key.clone()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn calculadoras(&mut self) -> Result<FabricaEnvelope, FabricaError> {
        let url = join_url(&self.base_url, "/apps/api/v1/calculadoras");
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                ("x-api-key".to_string(), self.api_key.clone()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn documentos_legais(
        &mut self,
        slug: Option<&str>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let path = match slug {
            Some(slug) => format!("/apps/api/v1/documentos-legais/{}", url_encode(slug)),
            None => "/apps/api/v1/documentos-legais".to_string(),
        };
        let url = join_url(&self.base_url, &path);
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                ("x-api-key".to_string(), self.api_key.clone()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn calcular_rmi(
        &mut self,
        body: serde_json::Value,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let url = join_url(&self.base_url, "/rgps/api/v1/calculos-rmi");
        let headers = vec![
            ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
            (
                "accept-language".to_string(),
                FABRICA_ACCEPT_LANGUAGE.to_string(),
            ),
            ("x-api-key".to_string(), self.api_key.clone()),
            ("accept".to_string(), "application/json".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ];
        let requisicao = RequisicaoFabrica {
            metodo: "POST".to_string(),
            url,
            headers,
            corpo: Some(body),
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn criar_job_rmi(
        &mut self,
        body: serde_json::Value,
        idempotencia: Option<&str>,
        numero_maximo_iteracoes: Option<i64>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let url = join_url(&self.base_url, "/rgps/api/v1/calculos-rmi/async");
        let mut headers = vec![
            ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
            (
                "accept-language".to_string(),
                FABRICA_ACCEPT_LANGUAGE.to_string(),
            ),
            ("x-api-key".to_string(), self.api_key.clone()),
            ("accept".to_string(), "application/json".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
        ];
        if let Some(idem) = idempotencia {
            headers.push((
                "idempotency-key".to_string(),
                idem.chars().take(128).collect::<String>(),
            ));
        }
        let mut query: Vec<(String, String)> = Vec::new();
        if let Some(numero) = numero_maximo_iteracoes {
            if numero != 0 {
                query.push(("numeroMaximoIteracoes".to_string(), numero.to_string()));
            }
        }
        let url = format!("{url}{}", build_query(&query));
        let requisicao = RequisicaoFabrica {
            metodo: "POST".to_string(),
            url,
            headers,
            corpo: Some(body),
        };
        self.requisitar(requisicao, false, true)
    }
}

/// Converte a resposta do transporte em envelope, aplicando o contrato do
/// Senda (statusless para `/info` e jobs).
fn resolver_envelope(
    res: &RespostaFabrica,
    allow_statusless: bool,
    allow_in_progress: bool,
) -> Result<FabricaEnvelope, FabricaError> {
    let mut envelope = read_fabrica_envelope(&res.corpo);
    if allow_statusless && envelope.status == "unknown" {
        envelope.result = envelope.result.clone().or_else(|| Some(res.corpo.clone()));
        return Ok(envelope);
    }
    if !envelope.ok && !(allow_in_progress && envelope.in_progress) {
        let detail = envelope
            .messages
            .iter()
            .filter(|m| !m.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        let message = if detail.is_empty() {
            "A Fábrica de Cálculos não confirmou a operação.".to_string()
        } else {
            detail
        };
        let code = envelope
            .error_code
            .clone()
            .unwrap_or_else(|| "FABRICA_NOT_OK".to_string());
        return Err(FabricaError::new(
            message,
            502,
            &code,
            None,
            envelope.messages,
        ));
    }
    Ok(envelope)
}
