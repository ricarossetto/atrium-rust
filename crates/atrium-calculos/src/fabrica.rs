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

/// Par de cabeçalhos de identificação equivalentes a `FABRICA_BROWSER_HEADERS` do Senda.
pub const FABRICA_BROWSER_HEADERS: &[(&str, &str)] = &[
    ("user-agent", FABRICA_USER_AGENT),
    ("accept-language", FABRICA_ACCEPT_LANGUAGE),
];

/// Limites públicos da Fábrica.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FabricaLimites {
    #[serde(alias = "public_posts_per_minute")]
    pub public_posts_per_minute: u32,
    #[serde(alias = "institutional_posts_per_minute")]
    pub institutional_posts_per_minute: u32,
    #[serde(alias = "default_upload_bytes")]
    pub default_upload_bytes: u64,
    #[serde(alias = "judiciary_upload_bytes")]
    pub judiciary_upload_bytes: u64,
    #[serde(alias = "cnis_max_pages")]
    pub cnis_max_pages: usize,
    #[serde(alias = "mcp_body_bytes")]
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
#[derive(Debug, Clone, PartialEq)]
pub struct FabricaError {
    pub status_code: u16,
    pub code: String,
    pub retry_after_seconds: Option<f64>,
    pub message: String,
    pub messages: Vec<String>,
}

impl FabricaError {
    /// Cria erro tipado com mensagem em pt-BR.
    pub fn new(
        message: impl Into<String>,
        status_code: u16,
        code: &str,
        retry_after_seconds: Option<f64>,
        messages: Vec<String>,
    ) -> Self {
        Self {
            status_code,
            code: code.to_string(),
            retry_after_seconds,
            message: message.into(),
            messages,
        }
    }
}

impl fmt::Display for FabricaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.message.is_empty() {
            return write!(f, "{}", self.message);
        }
        let detalhe = self
            .messages
            .iter()
            .filter(|mensagem| !mensagem.is_empty())
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        if !detalhe.is_empty() {
            write!(f, "{detalhe}")
        } else if !self.code.is_empty() {
            write!(f, "Erro na Fábrica de Cálculos ({}).", self.code)
        } else {
            write!(f, "Erro na Fábrica de Cálculos.")
        }
    }
}

impl std::error::Error for FabricaError {}

/// Envelope de resposta da Fábrica.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FabricaEnvelope {
    pub status: String,
    pub ok: bool,
    #[serde(alias = "in_progress")]
    pub in_progress: bool,
    pub code: Option<serde_json::Value>,
    #[serde(alias = "error_code")]
    pub error_code: Option<serde_json::Value>,
    pub messages: Vec<String>,
    pub result: Option<serde_json::Value>,
    pub permalink: Option<String>,
}

/// Lê um valor escalar de `code`/`errorCode` (JS: `payload?.code ?? null`).
fn json_scalar_value(value: Option<&serde_json::Value>) -> Option<serde_json::Value> {
    match value {
        None => None,
        Some(serde_json::Value::Null) => None,
        Some(v) => Some(v.clone()),
    }
}

/// Converte uma mensagem como `String(message || '')` (JS).
fn mensagem_de_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => {
            if n.as_f64().map(|f| f != 0.0).unwrap_or(false) {
                n.to_string()
            } else {
                String::new()
            }
        }
        serde_json::Value::Bool(b) => {
            if *b {
                "true".to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// Lê o envelope de uma resposta da Fábrica.
pub fn read_fabrica_envelope(payload: &serde_json::Value) -> FabricaEnvelope {
    let status_raw = match payload.get("status") {
        None | Some(serde_json::Value::Null) => String::new(),
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => {
            if n.as_f64().map(|valor| valor == 0.0).unwrap_or(false) {
                String::new()
            } else {
                n.to_string()
            }
        }
        Some(serde_json::Value::Bool(b)) => {
            if *b {
                "true".to_string()
            } else {
                String::new()
            }
        }
        Some(v) => v.to_string(),
    };
    let status = status_raw.to_lowercase();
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
                .map(mensagem_de_json)
                .map(|s| s.chars().take(500).collect::<String>())
                .collect()
        })
        .unwrap_or_default();
    FabricaEnvelope {
        status,
        ok,
        in_progress,
        code: json_scalar_value(payload.get("code")),
        error_code: json_scalar_value(payload.get("errorCode")),
        messages,
        result: payload
            .get("result")
            .filter(|valor| !valor.is_null())
            .cloned(),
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
        message,
        messages: envelope.messages,
    }
}

/// `joinUrl(baseUrl, pathname)` do Senda.
pub fn join_url(base_url: &str, pathname: &str) -> String {
    let base = if base_url.is_empty() {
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
        if v.is_empty() {
            continue;
        }
        partes.push(format!("{}={}", url_encode_query(k), url_encode_query(v)));
    }
    if partes.is_empty() {
        return String::new();
    }
    format!("?{}", partes.join("&"))
}

/// Junção de query string com múltiplos valores por chave (espelha o suporte
/// a arrays de `buildQuery` em `fabrica.mjs`).
pub fn build_query_multi(params: &[(String, Vec<String>)]) -> String {
    let mut partes: Vec<String> = Vec::new();
    for (k, valores) in params {
        for v in valores {
            if v.is_empty() {
                continue;
            }
            partes.push(format!("{}={}", url_encode_query(k), url_encode_query(v)));
        }
    }
    if partes.is_empty() {
        return String::new();
    }
    format!("?{}", partes.join("&"))
}

/// Especificação pura e validada de envio documental (`lerDocumento`), sem
/// depender de biblioteca externa HTTP/multipart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DocumentoUploadSpec {
    /// Tipo validado (`cnis`, `carta`, `rdctc`, `pap`, `prevjud`).
    pub tipo: String,
    /// Caminho da operação na Fábrica.
    pub path: String,
    /// Nome de arquivo limitado a 120 caracteres.
    pub filename: String,
    /// Tipo MIME (`application/pdf` ou `text/plain`).
    pub content_type: String,
    /// Tamanho declarado em bytes.
    pub byte_len: usize,
    /// Filtro JSON opcional (limitado a 4.000 caracteres).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opcoes_filtro_json: Option<String>,
}

/// Valida os parâmetros de `lerDocumento` (espelha o contrato puro de
/// `fabrica.mjs` sem montar transporte multipart).
pub fn preparar_envio_documento(
    tipo: &str,
    filename: Option<&str>,
    pdf_len: Option<usize>,
    text_len: Option<usize>,
    opcoes_filtro: Option<&serde_json::Value>,
) -> Result<DocumentoUploadSpec, FabricaError> {
    validar_tipo_documento(tipo)?;
    let (content_type, byte_len, ext) = match (pdf_len, text_len) {
        (Some(len), _) if len > 0 => ("application/pdf", len, "pdf"),
        (_, Some(len)) if len > 0 => ("text/plain", len, "txt"),
        _ => {
            return Err(FabricaError::new(
                "Envie o documento (PDF ou texto) para a leitura oficial.".to_string(),
                400,
                "FABRICA_DOCUMENT_MISSING",
                None,
                Vec::new(),
            ));
        }
    };
    let limite = FABRICA_LIMITS.default_upload_bytes as usize;
    if byte_len > limite {
        return Err(FabricaError::new(
            "Documento acima do limite padrão aceito pela Fábrica de Cálculos.".to_string(),
            413,
            "FABRICA_PAYLOAD_TOO_LARGE",
            None,
            Vec::new(),
        ));
    }
    let nome_base = filename
        .map(|raw| {
            raw.chars()
                .filter(|c| !matches!(c, '\r' | '\n' | '"' | '/' | '\\') && !c.is_control())
                .collect::<String>()
        })
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{tipo}.{ext}"));
    let safe_filename: String = nome_base.chars().take(120).collect();
    let opcoes_filtro_json = match opcoes_filtro {
        Some(v) if !v.is_null() => Some(
            serde_json::to_string(v)
                .map_err(|e| {
                    FabricaError::new(
                        format!("opcoesFiltro inválido: {e}."),
                        400,
                        "FABRICA_INVALID_FILTER",
                        None,
                        Vec::new(),
                    )
                })?
                .chars()
                .take(4_000)
                .collect::<String>(),
        ),
        _ => None,
    };
    Ok(DocumentoUploadSpec {
        tipo: tipo.to_string(),
        path: format!("/rgps/api/v1/documentos/{tipo}/ler"),
        filename: safe_filename,
        content_type: content_type.to_string(),
        byte_len,
        opcoes_filtro_json,
    })
}

/// Envelope acompanhado do texto bruto exato recebido do provedor (útil para
/// provar proveniência via SHA-256 sem alterar `FabricaEnvelope`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FabricaEnvelopeBruto {
    /// Envelope interpretado.
    #[serde(flatten)]
    pub envelope: FabricaEnvelope,
    /// Corpo textual exato recebido do provedor.
    pub raw: String,
}

/// Lê o envelope preservando o corpo textual exato recebido.
pub fn read_fabrica_envelope_bruto(raw: &str) -> FabricaEnvelopeBruto {
    let payload: serde_json::Value = serde_json::from_str(raw).unwrap_or(serde_json::Value::Null);
    FabricaEnvelopeBruto {
        envelope: read_fabrica_envelope(&payload),
        raw: raw.to_string(),
    }
}

/// `encodeURIComponent` do JS: preserva alfanuméricos e `- _ . ! ~ * ' ( )`,
/// codifica espaço como `%20`.
fn url_encode_path(valor: &str) -> String {
    let mut out = String::new();
    for b in valor.bytes() {
        match b {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'~'
            | b'*'
            | b'\''
            | b'('
            | b')' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// `URLSearchParams` (application/x-www-form-urlencoded): preserva
/// alfanuméricos e `* - . _`, espaço vira `+` e `~ ! ' ( )` são codificados.
fn url_encode_query(valor: &str) -> String {
    let mut out = String::new();
    for b in valor.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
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
            "Tabela de índices desconhecida na Fábrica de Cálculos.".to_string(),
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
#[serde(rename_all = "camelCase")]
pub struct FabricaSummary {
    pub status: String,
    pub code: Option<serde_json::Value>,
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
        status: if envelope.status.is_empty() {
            "unknown".to_string()
        } else {
            envelope.status.clone()
        },
        code: envelope.code.clone(),
        permalink: envelope.permalink.clone().filter(|p| !p.is_empty()),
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

impl Default for FabricaClienteOptions {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            base_url: FABRICA_BASE_URL.to_string(),
            max_retries: 2,
            sleep: Box::new(|_| {}),
        }
    }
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
            api_key: options.api_key.trim().to_string(),
            base_url: options.base_url,
            max_retries: options.max_retries,
            sleep: options.sleep,
            transport,
        }
    }

    /// Cliente configurado (chave de API presente).
    pub fn configured(&self) -> bool {
        !self.api_key.is_empty()
    }

    /// Indica se há chave de API configurada.
    pub fn key_present(&self) -> bool {
        self.configured()
    }

    /// URL base configurada no cliente.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn base_headers(&self, with_json_body: bool) -> Vec<(String, String)> {
        let mut headers = vec![
            ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
            (
                "accept-language".to_string(),
                FABRICA_ACCEPT_LANGUAGE.to_string(),
            ),
            ("x-api-key".to_string(), self.api_key.clone()),
            ("accept".to_string(), "application/json".to_string()),
        ];
        if with_json_body {
            headers.push(("content-type".to_string(), "application/json".to_string()));
        }
        headers
    }

    fn get_path(
        &mut self,
        path: &str,
        query: Option<&[(String, String)]>,
        allow_statusless: bool,
        allow_in_progress: bool,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let base = join_url(&self.base_url, path);
        let url = format!("{base}{}", build_query(query.unwrap_or(&[])));
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: self.base_headers(false),
            corpo: None,
        };
        self.requisitar(requisicao, allow_statusless, allow_in_progress)
    }

    fn post_path(
        &mut self,
        path: &str,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let base = join_url(&self.base_url, path);
        let url = format!("{base}{}", build_query(query.unwrap_or(&[])));
        let requisicao = RequisicaoFabrica {
            metodo: "POST".to_string(),
            url,
            headers: self.base_headers(true),
            corpo: Some(body),
        };
        self.requisitar(requisicao, false, false)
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
                    err.retry_after_seconds = Some(s);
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
                (
                    "accept-language".to_string(),
                    FABRICA_ACCEPT_LANGUAGE.to_string(),
                ),
                ("x-api-key".to_string(), self.api_key.clone()),
                ("accept".to_string(), "application/json".to_string()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, true, false)
    }

    pub fn health(&mut self, servico: &str) -> Result<FabricaEnvelope, FabricaError> {
        let servico = if servico.is_empty() {
            "calculadoras".to_string()
        } else {
            servico.to_string()
        };
        let path = format!("/status/{}/health", url_encode_path(&servico));
        let url = join_url(&self.base_url, &path);
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                (
                    "accept-language".to_string(),
                    FABRICA_ACCEPT_LANGUAGE.to_string(),
                ),
                ("x-api-key".to_string(), self.api_key.clone()),
                ("accept".to_string(), "application/json".to_string()),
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
                (
                    "accept-language".to_string(),
                    FABRICA_ACCEPT_LANGUAGE.to_string(),
                ),
                ("x-api-key".to_string(), self.api_key.clone()),
                ("accept".to_string(), "application/json".to_string()),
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
                (
                    "accept-language".to_string(),
                    FABRICA_ACCEPT_LANGUAGE.to_string(),
                ),
                ("x-api-key".to_string(), self.api_key.clone()),
                ("accept".to_string(), "application/json".to_string()),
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
                (
                    "accept-language".to_string(),
                    FABRICA_ACCEPT_LANGUAGE.to_string(),
                ),
                ("x-api-key".to_string(), self.api_key.clone()),
                ("accept".to_string(), "application/json".to_string()),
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
            Some(slug) if !slug.is_empty() => {
                format!("/apps/api/v1/documentos-legais/{}", url_encode_path(slug))
            }
            _ => "/apps/api/v1/documentos-legais".to_string(),
        };
        let url = join_url(&self.base_url, &path);
        let requisicao = RequisicaoFabrica {
            metodo: "GET".to_string(),
            url,
            headers: vec![
                ("user-agent".to_string(), FABRICA_USER_AGENT.to_string()),
                (
                    "accept-language".to_string(),
                    FABRICA_ACCEPT_LANGUAGE.to_string(),
                ),
                ("x-api-key".to_string(), self.api_key.clone()),
                ("accept".to_string(), "application/json".to_string()),
            ],
            corpo: None,
        };
        self.requisitar(requisicao, false, false)
    }

    pub fn calcular_rmi(
        &mut self,
        body: serde_json::Value,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.calcular_rmi_com_query(body, None)
    }

    /// Variante de `calcular_rmi` com query string opcional (como
    /// `calcularRmi(body, query = null)` do Senda).
    pub fn calcular_rmi_com_query(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let base = join_url(&self.base_url, "/rgps/api/v1/calculos-rmi");
        let params = query.unwrap_or(&[]);
        let url = format!("{base}{}", build_query(params));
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
            if !idem.is_empty() {
                headers.push((
                    "idempotency-key".to_string(),
                    idem.chars().take(128).collect::<String>(),
                ));
            }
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

    /// Consulta a tabela oficial para uma competência específica (`tabelaCompetencia`).
    pub fn tabela_competencia(
        &mut self,
        competencia: &str,
    ) -> Result<FabricaEnvelope, FabricaError> {
        let path = format!("/indices/api/v1/tabela/{}", url_encode_path(competencia));
        self.get_path(&path, None, false, false)
    }

    /// Calcula tempo de contribuição (`POST /rgps/api/v1/calculos-tempo`).
    pub fn calcular_tempo(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.post_path("/rgps/api/v1/calculos-tempo", body, query)
    }

    /// Calcula tempo por grupos (`POST /rgps/api/v1/calculos-tempo/por-grupos`).
    pub fn calcular_tempo_por_grupos(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.post_path("/rgps/api/v1/calculos-tempo/por-grupos", body, query)
    }

    /// Calcula tempo no formato PrevJud (`POST /rgps/api/v1/calculos-tempo/prevjud/calcular`).
    pub fn calcular_tempo_prevjud(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.post_path("/rgps/api/v1/calculos-tempo/prevjud/calcular", body, query)
    }

    /// Calcula atrasados (`POST /rgps/api/v1/calculos-atrasados`).
    pub fn calcular_atrasados(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.post_path("/rgps/api/v1/calculos-atrasados", body, query)
    }

    /// Calcula RMI por fundamento (`POST /rgps/api/v1/calculos-rmi/por-fundamento`).
    pub fn calcular_rmi_por_fundamento(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.post_path("/rgps/api/v1/calculos-rmi/por-fundamento", body, query)
    }

    /// Calcula RMI desvinculada (`POST /rgps/api/v1/calculos-rmi/desvinculada`).
    pub fn calcular_rmi_desvinculada(
        &mut self,
        body: serde_json::Value,
        query: Option<&[(String, String)]>,
    ) -> Result<FabricaEnvelope, FabricaError> {
        self.post_path("/rgps/api/v1/calculos-rmi/desvinculada", body, query)
    }

    /// Consulta status de job assíncrono de RMI (`GET /rgps/api/v1/calculos-rmi/jobs/{jobId}`).
    pub fn job_rmi(&mut self, job_id: &str) -> Result<FabricaEnvelope, FabricaError> {
        let path = format!("/rgps/api/v1/calculos-rmi/jobs/{}", url_encode_path(job_id));
        self.get_path(&path, None, false, true)
    }

    /// Obtém o resultado final de job assíncrono de RMI.
    pub fn resultado_job_rmi(&mut self, job_id: &str) -> Result<FabricaEnvelope, FabricaError> {
        let path = format!(
            "/rgps/api/v1/calculos-rmi/jobs/{}/resultado",
            url_encode_path(job_id)
        );
        self.get_path(&path, None, false, false)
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
        let code = match envelope.error_code.clone() {
            Some(serde_json::Value::String(s)) if !s.is_empty() => s,
            Some(serde_json::Value::Bool(true)) => "true".to_string(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => "FABRICA_NOT_OK".to_string(),
        };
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
