//! Cliente e contrato estrito de Sidecar Loopback (somente leitura) para
//! PJe SSO / PJeOffice (`:8800` ou porta loopback configurada) e aquisição de
//! sessão efêmera do Domicílio Eletrônico (PDPJ).
//!
//! Invariantes invioláveis:
//! - Exclusivamente loopback literal (`127.0.0.1` ou `[::1]`) em `http`/`https`;
//!   qualquer outro host (`localhost`, `0.0.0.0`, IPs privados, domínios
//!   externos, credenciais embutidas ou esquemas fora de `http`/`https`) é
//!   rejeitado fail-closed antes de abrir socket.
//! - Nenhum redirecionamento HTTP (`3xx`) é seguido (`max_redirects(0)`);
//!   redirects para fora do loopback ou cross-origin são bloqueados com
//!   [`SidecarErrorCode::RedirectBlocked`] para impedir vazamento de
//!   `X-Sidecar-Token`.
//! - O token efêmero (`X-Sidecar-Token`) e a sessão Domicílio (`Bearer` +
//!   `tenantId`) permanecem apenas em memória em [`Zeroizing`], sem
//!   `Serialize`/`Deserialize`, nunca gravados em disco e sempre redigidos em
//!   `Debug`, erros e respostas.
//! - Timeouts curtos estritos (teto de 15s) e limite de corpo de 2 MiB.
//! - Operações mutantes, de ciência ou de assinatura são bloqueadas com
//!   [`SidecarErrorCode::ReadOnlyViolation`] **antes** de contatar o sidecar.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::{Zeroize, Zeroizing};

use crate::domicilio::{
    collect_domicilio_central_communications, collect_domicilio_central_communications_with_policy,
    DomicilioCentralCollection, DomicilioError, DomicilioIntimation, DomicilioSession,
};
use crate::eproc::{
    decode_percent_repeated, ensure_eproc_read_only_url, normalize_action_text, ReadOnlyViolation,
};
use crate::error::{redact_secrets, sanitize_error_message};
use crate::http::{
    current_unix_ms, encode_form_pairs, parse_retry_after_seconds, parse_url, resolve_redirect_url,
    HttpClient, HttpMethod, HttpRequest, HttpResponse, TransportError, TransportErrorCode,
    UrlParts,
};
use crate::pje::{
    assert_trusted_pje_target, classify_pje_request, confirmed_pje_read_route,
    find_pje_mutation_tokens, get_pje_portal_by_id, sanitize_pje_url_for_telemetry, PjePortal,
    PjeReadOnlyViolation, PjeRequestInput,
};
use crate::text::collapse_whitespace;

/// Cabeçalho de autenticação efêmera exigido em toda chamada ao sidecar local.
pub const SIDECAR_TOKEN_HEADER: &str = "X-Sidecar-Token";
/// Porta loopback padrão histórica do PJeOffice.
pub const SIDECAR_DEFAULT_PORT: u16 = 8800;
/// Timeout curto padrão de conexão do cliente de sidecar.
pub const SIDECAR_DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Timeout curto padrão por chamada do cliente de sidecar.
pub const SIDECAR_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Teto máximo permitido para timeouts do sidecar local.
pub const SIDECAR_MAX_TIMEOUT: Duration = Duration::from_secs(15);
/// Teto máximo do corpo de resposta do sidecar (2 MiB).
pub const SIDECAR_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Teto máximo de cabeçalhos de resposta do sidecar (32 KiB).
const SIDECAR_MAX_HEADER_BYTES: usize = 32 * 1024;
/// Teto máximo do token efêmero do sidecar.
const SIDECAR_MAX_TOKEN_BYTES: usize = 512;

/// Caminho padrão de saúde somente leitura do PJeOffice local.
pub const PJEOFFICE_HEALTH_PATH: &str = "/pjeoffice/status";
/// Allowlist estrita (default-deny) de caminhos de health-check do PJeOffice.
pub const PJEOFFICE_ALLOWED_HEALTH_PATHS: &[&str] = &["/pjeoffice/status", "/pjeoffice/versao"];
/// Caminho padrão de leitura proxy de rota PJe confirmada no sidecar local.
pub const PJEOFFICE_FETCH_PATH: &str = "/pjeoffice/read-only/fetch";
/// Allowlist estrita (default-deny) de caminhos de proxy read-only PJeOffice.
pub const PJEOFFICE_ALLOWED_FETCH_PATHS: &[&str] = &["/pjeoffice/read-only/fetch"];
/// Caminho padrão de aquisição de sessão efêmera do Domicílio no sidecar local.
pub const DOMICILIO_SIDECAR_SESSION_PATH: &str = "/domicilio/session";
/// Allowlist estrita (default-deny) de caminhos de sessão do Domicílio no sidecar.
pub const DOMICILIO_ALLOWED_SESSION_PATHS: &[&str] = &["/domicilio/session"];
/// Validade padrão (15 min) quando o sidecar não informa expiração explícita.
pub const DOMICILIO_SIDECAR_DEFAULT_SESSION_TTL_SECS: u64 = 900;
/// Teto absoluto de validade (1 hora) para sessão efêmera em memória.
pub const DOMICILIO_SIDECAR_MAX_SESSION_TTL_SECS: u64 = 3_600;

/// Tokens adicionais de mutação/assinatura específicos de sidecar/PJeOffice.
const SIDECAR_MUTATION_WORDS: &[&str] = &[
    "sign",
    "signing",
    "signature",
    "pkcs7",
    "requisicao",
    "desafio",
    "tarefa",
    "executar",
    "write",
    "delete",
    "update",
    "submit",
    "protocol",
    "sign_doc",
];

/// Códigos estáveis de erro do cliente e contrato de sidecar loopback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SidecarErrorCode {
    InvalidUrl,
    NonLoopbackBlocked,
    OriginBlocked,
    InsecureSchemeBlocked,
    InvalidToken,
    RedirectBlocked,
    Timeout,
    NetworkError,
    ResponseTooLarge,
    TlsError,
    HttpError,
    ParseError,
    SessionExpired,
    ReadOnlyViolation,
    RouteNotConfirmed,
}

impl SidecarErrorCode {
    /// Representação estável em maiúsculas.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidUrl => "INVALID_URL",
            Self::NonLoopbackBlocked => "NON_LOOPBACK_BLOCKED",
            Self::OriginBlocked => "ORIGIN_BLOCKED",
            Self::InsecureSchemeBlocked => "INSECURE_SCHEME_BLOCKED",
            Self::InvalidToken => "INVALID_TOKEN",
            Self::RedirectBlocked => "REDIRECT_BLOCKED",
            Self::Timeout => "TIMEOUT",
            Self::NetworkError => "NETWORK_ERROR",
            Self::ResponseTooLarge => "RESPONSE_TOO_LARGE",
            Self::TlsError => "TLS_ERROR",
            Self::HttpError => "HTTP_ERROR",
            Self::ParseError => "PARSE_ERROR",
            Self::SessionExpired => "SESSION_EXPIRED",
            Self::ReadOnlyViolation => "READ_ONLY_VIOLATION",
            Self::RouteNotConfirmed => "ROUTE_NOT_CONFIRMED",
        }
    }
}

impl fmt::Display for SidecarErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Erro tipado e sanitizado do sidecar loopback (nunca carrega segredos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "camelCase")]
#[error("Falha de sidecar ({code}): {message}")]
pub struct SidecarError {
    pub code: SidecarErrorCode,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_target: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched: Vec<String>,
}

impl SidecarError {
    fn new(code: SidecarErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: sanitize_error_message(&message.into(), &[]),
            status_code: None,
            retry_after_seconds: None,
            blocked_target: None,
            matched: Vec::new(),
        }
    }

    fn with_status(mut self, status: u16) -> Self {
        self.status_code = Some(status);
        self
    }

    fn with_retry_after(mut self, seconds: Option<u64>) -> Self {
        self.retry_after_seconds = seconds;
        self
    }

    fn with_blocked_target(mut self, target: impl Into<String>) -> Self {
        self.blocked_target = Some(collapse_whitespace(&target.into(), 160));
        self
    }

    fn with_matched(mut self, matched: Vec<String>) -> Self {
        self.matched = matched;
        self
    }

    fn redact(mut self, secrets: &[&str]) -> Self {
        self.message = sanitize_error_message(&self.message, secrets);
        self.blocked_target = self
            .blocked_target
            .map(|t| collapse_whitespace(&redact_secrets(&t, secrets), 160));
        self
    }

    /// `true` quando o erro decorre do bloqueio inviolável somente leitura
    /// (inclui rota PJe não confirmada ou portal fora do registry oficial).
    pub fn is_read_only_violation(&self) -> bool {
        matches!(
            self.code,
            SidecarErrorCode::ReadOnlyViolation | SidecarErrorCode::RouteNotConfirmed
        )
    }
}

impl From<ReadOnlyViolation> for SidecarError {
    fn from(value: ReadOnlyViolation) -> Self {
        Self::new(SidecarErrorCode::ReadOnlyViolation, value.reason)
            .with_blocked_target(value.blocked_target)
    }
}

impl From<PjeReadOnlyViolation> for SidecarError {
    fn from(value: PjeReadOnlyViolation) -> Self {
        let mut err = Self::new(SidecarErrorCode::ReadOnlyViolation, value.message)
            .with_matched(value.matched);
        if let Some(origin) = value.origin {
            err = err.with_blocked_target(origin);
        }
        err
    }
}

/// Verifica se `host` é estritamente um endereço IP literal de loopback
/// (`127.0.0.1` ou `[::1]`). Rejeita `localhost`, `0.0.0.0`, `[::]`,
/// sub-endereços `127.x.x.x` distintos, representações ambíguas e domínios.
pub fn is_loopback_host(host: &str) -> bool {
    let limpo = host.trim().to_ascii_lowercase();
    matches!(limpo.as_str(), "127.0.0.1" | "[::1]")
}

/// Valida uma URL absoluta de sidecar: exige esquema `http`/`https`, ausência de
/// credenciais embutidas, porta válida (se informada, ≠ 0) e host estritamente
/// loopback (`127.0.0.1` ou `[::1]`).
pub fn validate_loopback_sidecar_url(url: &str) -> Result<UrlParts, SidecarError> {
    let bruto = url.trim();
    let partes = parse_url(bruto).ok_or_else(|| {
        SidecarError::new(
            SidecarErrorCode::InvalidUrl,
            "URL de sidecar inválida ou malformada.",
        )
    })?;
    if partes.username.is_some() || partes.password.is_some() {
        return Err(SidecarError::new(
            SidecarErrorCode::InvalidUrl,
            "URL de sidecar com credenciais embutidas foi bloqueada.",
        ));
    }
    if !matches!(partes.scheme.as_str(), "http" | "https") {
        return Err(SidecarError::new(
            SidecarErrorCode::InsecureSchemeBlocked,
            "Esquema de URL não permitido para sidecar; use apenas http ou https em loopback.",
        ));
    }
    if partes.port == Some(0) {
        return Err(SidecarError::new(
            SidecarErrorCode::InvalidUrl,
            "Porta 0 não é permitida na URL do sidecar.",
        ));
    }
    if !is_loopback_host(&partes.host) {
        return Err(SidecarError::new(
            SidecarErrorCode::NonLoopbackBlocked,
            "Host de sidecar fora do loopback foi bloqueado; apenas 127.0.0.1 ou [::1] são permitidos.",
        )
        .with_blocked_target(partes.origin()));
    }
    Ok(partes)
}

fn validate_sidecar_token(token: &str) -> Result<Zeroizing<String>, SidecarError> {
    let limpo = token.trim();
    if limpo.is_empty() {
        return Err(SidecarError::new(
            SidecarErrorCode::InvalidToken,
            "Token efêmero X-Sidecar-Token ausente ou vazio.",
        ));
    }
    if limpo.len() > SIDECAR_MAX_TOKEN_BYTES {
        return Err(SidecarError::new(
            SidecarErrorCode::InvalidToken,
            "Token efêmero X-Sidecar-Token excede o tamanho máximo permitido.",
        ));
    }
    if limpo
        .chars()
        .any(|c| c.is_control() || matches!(c, '\r' | '\n'))
    {
        return Err(SidecarError::new(
            SidecarErrorCode::InvalidToken,
            "Token efêmero X-Sidecar-Token contém caracteres inválidos.",
        ));
    }
    Ok(Zeroizing::new(limpo.to_string()))
}

/// Configuração imutável e fail-closed do cliente de sidecar loopback.
///
/// Não implementa `Serialize` nem `Deserialize`; o token `X-Sidecar-Token` vive
/// em [`Zeroizing`] e é sempre omitido no `Debug`.
#[derive(Clone)]
pub struct SidecarConfig {
    base_origin: String,
    token: Zeroizing<String>,
    connect_timeout: Duration,
    timeout: Duration,
    max_body_bytes: usize,
    test_root_certs_der: Vec<Vec<u8>>,
}

impl fmt::Debug for SidecarConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarConfig")
            .field("base_origin", &self.base_origin)
            .field("token", &"<redacted>")
            .field("connect_timeout", &self.connect_timeout)
            .field("timeout", &self.timeout)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("test_root_certs_count", &self.test_root_certs_der.len())
            .finish()
    }
}

impl SidecarConfig {
    /// Cria configuração validando origem estritamente loopback (`127.0.0.1` ou
    /// `[::1]`, sem path/query/fragment) e token efêmero `X-Sidecar-Token`.
    pub fn new(
        base_url: impl Into<String>,
        token: impl Into<String>,
    ) -> Result<Self, SidecarError> {
        let bruto = base_url.into();
        let partes = validate_loopback_sidecar_url(&bruto)?;
        if !(partes.path.is_empty() || partes.path == "/")
            || partes.query.is_some()
            || partes.fragment.is_some()
        {
            return Err(SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "A URL base do sidecar deve informar apenas origem loopback (esquema://host[:porta]).",
            ));
        }
        let mut token_bruto = token.into();
        let validated_token = validate_sidecar_token(&token_bruto);
        token_bruto.zeroize();
        let validated_token = validated_token?;
        Ok(Self {
            base_origin: partes.origin(),
            token: validated_token,
            connect_timeout: SIDECAR_DEFAULT_CONNECT_TIMEOUT,
            timeout: SIDECAR_DEFAULT_TIMEOUT,
            max_body_bytes: SIDECAR_MAX_BODY_BYTES,
            test_root_certs_der: Vec::new(),
        })
    }

    /// Ajusta timeouts curtos estritos (rejeita zero e limita ao teto de 15s).
    pub fn with_timeouts(
        mut self,
        connect_timeout: Duration,
        total_timeout: Duration,
    ) -> Result<Self, SidecarError> {
        if connect_timeout.is_zero() || total_timeout.is_zero() {
            return Err(SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "Timeouts do sidecar devem ser maiores que zero.",
            ));
        }
        let total = total_timeout.min(SIDECAR_MAX_TIMEOUT);
        let connect = connect_timeout.min(total);
        self.connect_timeout = connect;
        self.timeout = total;
        Ok(self)
    }

    /// Ajusta o teto de leitura do corpo (rejeita zero e limita a 2 MiB).
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Result<Self, SidecarError> {
        if max_body_bytes == 0 {
            return Err(SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "Limite de corpo do sidecar deve ser maior que zero.",
            ));
        }
        self.max_body_bytes = max_body_bytes.min(SIDECAR_MAX_BODY_BYTES);
        Ok(self)
    }

    /// Define âncoras CA raiz explícitas (DER) exclusivamente para testes
    /// locais TLS em `127.0.0.1` / `[::1]`.
    pub fn with_custom_root_certs_for_tests(mut self, roots_der: Vec<Vec<u8>>) -> Self {
        self.test_root_certs_der = roots_der;
        self
    }

    /// Origem loopback validada (`esquema://host[:porta]`).
    pub fn base_origin(&self) -> &str {
        &self.base_origin
    }

    /// Teto efetivo de leitura de corpo em bytes.
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// Timeout efetivo por chamada.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    pub(crate) fn token_str(&self) -> &str {
        self.token.as_str()
    }
}

fn build_sidecar_agent(config: &SidecarConfig) -> Result<ureq::Agent, SidecarError> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let root_certs = if config.test_root_certs_der.is_empty() {
        ureq::tls::RootCerts::WebPki
    } else {
        let mut store = rustls::RootCertStore::empty();
        let ders = config
            .test_root_certs_der
            .iter()
            .cloned()
            .map(rustls::pki_types::CertificateDer::from);
        let (added, _) = store.add_parsable_certificates(ders);
        if added == 0 {
            return Err(SidecarError::new(
                SidecarErrorCode::TlsError,
                "Nenhuma âncora CA raiz de teste válida foi informada para o sidecar TLS.",
            ));
        }
        let ureq_certs: Vec<ureq::tls::Certificate<'static>> = config
            .test_root_certs_der
            .iter()
            .map(|der| ureq::tls::Certificate::from_der(der.as_slice()).to_owned())
            .collect();
        ureq::tls::RootCerts::Specific(Arc::new(ureq_certs))
    };

    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(root_certs)
        .unversioned_rustls_crypto_provider(provider)
        .build();

    let agent_cfg = ureq::config::Config::builder()
        .tls_config(tls)
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent("ATRIUM/1.0 (+loopback-sidecar-readonly)")
        .timeout_connect(Some(config.connect_timeout))
        .timeout_resolve(Some(config.connect_timeout))
        .timeout_recv_response(Some(config.timeout))
        .timeout_recv_body(Some(config.timeout))
        .timeout_send_request(Some(config.timeout))
        .timeout_send_body(Some(config.timeout))
        .timeout_global(Some(config.timeout))
        .timeout_per_call(Some(config.timeout))
        .max_response_header_size(SIDECAR_MAX_HEADER_BYTES)
        .build();
    Ok(ureq::Agent::new_with_config(agent_cfg))
}

fn validate_sidecar_headers(headers: &[(String, String)]) -> Result<(), SidecarError> {
    for (nome, valor) in headers {
        if nome.is_empty()
            || nome
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == ':')
            || valor.chars().any(|c| c == '\r' || c == '\n')
        {
            return Err(SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "Cabeçalho HTTP inválido bloqueado no cliente de sidecar.",
            ));
        }
    }
    Ok(())
}

fn apply_sidecar_headers<B>(
    mut req: ureq::RequestBuilder<B>,
    headers: &[(String, String)],
) -> Result<ureq::RequestBuilder<B>, SidecarError> {
    for (nome, valor) in headers {
        let name = ureq::http::HeaderName::from_bytes(nome.as_bytes()).map_err(|_| {
            SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "Nome de cabeçalho HTTP inválido bloqueado no sidecar.",
            )
        })?;
        let value = ureq::http::HeaderValue::from_str(valor).map_err(|_| {
            SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "Valor de cabeçalho HTTP inválido bloqueado no sidecar.",
            )
        })?;
        req = req.header(name, value);
    }
    Ok(req)
}

fn map_ureq_sidecar_error(err: ureq::Error) -> SidecarError {
    match err {
        ureq::Error::Timeout(_) => SidecarError::new(
            SidecarErrorCode::Timeout,
            "Tempo limite excedido ao consultar o sidecar local.",
        ),
        ureq::Error::Io(io_err) => {
            if io_err
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>())
            {
                SidecarError::new(
                    SidecarErrorCode::TlsError,
                    "Falha de TLS/certificado ao conectar ao sidecar loopback.",
                )
            } else {
                SidecarError::new(
                    SidecarErrorCode::NetworkError,
                    "Falha de conexão com o sidecar loopback.",
                )
            }
        }
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) | ureq::Error::Pem(_) => SidecarError::new(
            SidecarErrorCode::TlsError,
            "Falha de TLS/certificado ao conectar ao sidecar loopback.",
        ),
        ureq::Error::BodyExceedsLimit(_) => SidecarError::new(
            SidecarErrorCode::ResponseTooLarge,
            "Resposta do sidecar excede o limite máximo permitido.",
        ),
        ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => SidecarError::new(
            SidecarErrorCode::RedirectBlocked,
            "Redirecionamento HTTP bloqueado no cliente de sidecar.",
        ),
        ureq::Error::BadUri(_) | ureq::Error::Http(_) => SidecarError::new(
            SidecarErrorCode::InvalidUrl,
            "URL ou cabeçalhos inválidos para o sidecar loopback.",
        ),
        _ => SidecarError::new(
            SidecarErrorCode::NetworkError,
            "Falha de transporte ao consultar o sidecar loopback.",
        ),
    }
}

/// Cliente HTTP estritamente loopback para comunicação com o sidecar local.
///
/// Características:
/// - Aceita exclusivamente a origem loopback configurada (`127.0.0.1` ou `[::1]`);
/// - Injeta sempre `X-Sidecar-Token` (removendo qualquer valor conflitante do
///   chamador);
/// - Jamais segue redirecionamentos `3xx`;
/// - Redige o token efêmero e demais segredos em `Debug` e em todo erro.
pub struct LoopbackSidecarClient {
    config: SidecarConfig,
    agent: ureq::Agent,
}

impl fmt::Debug for LoopbackSidecarClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackSidecarClient")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl LoopbackSidecarClient {
    /// Inicializa o cliente de sidecar estritamente loopback com TLS pure Rust.
    pub fn new(config: SidecarConfig) -> Result<Self, SidecarError> {
        let agent = build_sidecar_agent(&config)?;
        Ok(Self { config, agent })
    }

    /// Origem loopback fixada para este cliente.
    pub fn base_origin(&self) -> &str {
        self.config.base_origin()
    }

    /// Configuração efetiva (sem expor o token no `Debug`).
    pub fn config(&self) -> &SidecarConfig {
        &self.config
    }

    /// Redige o token efêmero `X-Sidecar-Token` de um texto arbitrário.
    pub(crate) fn redact_text(&self, text: &str) -> String {
        redact_secrets(text, &[self.config.token_str()])
    }

    pub(crate) fn token_str(&self) -> &str {
        self.config.token_str()
    }

    fn secret_refs<'a>(&'a self, request: &'a HttpRequest) -> Vec<&'a str> {
        let mut refs = Vec::with_capacity(request.secrets.len() + 1);
        refs.push(self.config.token_str());
        for s in &request.secrets {
            if !s.is_empty() {
                refs.push(s.as_str());
            }
        }
        refs
    }

    fn build_url_from_path(&self, raw_path: &str) -> Result<String, SidecarError> {
        let path = raw_path.trim();
        if path.is_empty()
            || !path.starts_with('/')
            || path.starts_with("//")
            || path.contains('\\')
            || path.contains("://")
            || path.contains('#')
            || path.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(SidecarError::new(
                SidecarErrorCode::InvalidUrl,
                "Caminho do endpoint do sidecar inválido.",
            ));
        }
        let decoded = decode_percent_until_stable(path);
        if decoded.chars().any(char::is_control) {
            return Err(SidecarError::new(
                SidecarErrorCode::ReadOnlyViolation,
                "Caminho do sidecar com caractere de controle/byte nulo foi bloqueado.",
            ));
        }
        let raw_no_query = path.split('?').next().unwrap_or(path);
        let decoded_no_query = decoded.split('?').next().unwrap_or(&decoded);
        let raw_lower = raw_no_query.to_ascii_lowercase();
        if raw_lower.contains("%2f") || raw_lower.contains("%5c") {
            return Err(SidecarError::new(
                SidecarErrorCode::ReadOnlyViolation,
                "Caminho do sidecar com separador codificado foi bloqueado.",
            ));
        }
        for candidate in [raw_no_query, decoded_no_query] {
            if candidate.contains('\\')
                || candidate
                    .split('/')
                    .any(|segment| segment == ".." || segment == ".")
            {
                return Err(SidecarError::new(
                    SidecarErrorCode::ReadOnlyViolation,
                    "Traversal de caminho no sidecar foi bloqueado.",
                ));
            }
        }
        let full = format!("{}{}", self.config.base_origin, path);
        let parsed = validate_loopback_sidecar_url(&full)?;
        if parsed.origin() != self.config.base_origin {
            return Err(SidecarError::new(
                SidecarErrorCode::NonLoopbackBlocked,
                "Destino do sidecar diverge da origem loopback configurada.",
            ));
        }
        Ok(parsed.to_url_string())
    }

    /// Executa exatamente um salto HTTP para a origem loopback configurada,
    /// injetando `X-Sidecar-Token` e bloqueando qualquer redirecionamento `3xx`.
    pub fn execute_sidecar(&self, request: &HttpRequest) -> Result<HttpResponse, SidecarError> {
        let secrets = self.secret_refs(request);
        let parsed =
            validate_loopback_sidecar_url(&request.url).map_err(|err| err.redact(&secrets))?;
        if parsed.origin() != self.config.base_origin {
            return Err(SidecarError::new(
                SidecarErrorCode::NonLoopbackBlocked,
                "Requisição para origem diferente do sidecar loopback configurado foi bloqueada.",
            )
            .with_blocked_target(parsed.origin())
            .redact(&secrets));
        }
        validate_sidecar_headers(&request.headers).map_err(|err| err.redact(&secrets))?;

        let mut headers_hop: Vec<(String, String)> = request
            .headers
            .iter()
            .filter(|(nome, _)| !nome.eq_ignore_ascii_case(SIDECAR_TOKEN_HEADER))
            .cloned()
            .collect();
        headers_hop.push((
            SIDECAR_TOKEN_HEADER.to_string(),
            self.config.token.as_str().to_string(),
        ));

        let deadline = Instant::now()
            .checked_add(self.config.timeout)
            .ok_or_else(|| {
                SidecarError::new(
                    SidecarErrorCode::Timeout,
                    "Timeout inválido configurado para o sidecar.",
                )
            })?;
        let restante = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| {
                SidecarError::new(
                    SidecarErrorCode::Timeout,
                    "Tempo limite excedido antes da chamada ao sidecar.",
                )
            })?;

        let target_url = parsed.to_url_string();
        let outcome = match request.method {
            HttpMethod::Get => {
                if request.form.is_some() || request.body.is_some() {
                    return Err(SidecarError::new(
                        SidecarErrorCode::InvalidUrl,
                        "Requisição GET ao sidecar não pode carregar corpo.",
                    ));
                }
                let req = apply_sidecar_headers(self.agent.get(&target_url), &headers_hop)?;
                let req = req
                    .config()
                    .timeout_global(Some(restante))
                    .timeout_per_call(Some(restante))
                    .build();
                req.call()
            }
            HttpMethod::Post => {
                let payload = if let Some(campos) = request.form.as_ref() {
                    if !headers_hop
                        .iter()
                        .any(|(nome, _)| nome.eq_ignore_ascii_case("content-type"))
                    {
                        headers_hop.push((
                            "Content-Type".to_string(),
                            "application/x-www-form-urlencoded".to_string(),
                        ));
                    }
                    Some(encode_form_pairs(campos))
                } else {
                    request.body.clone()
                };
                let req = apply_sidecar_headers(self.agent.post(&target_url), &headers_hop)?;
                let req = req
                    .config()
                    .timeout_global(Some(restante))
                    .timeout_per_call(Some(restante))
                    .build();
                match payload {
                    Some(texto) => req.send(texto.as_str()),
                    None => req.send_empty(),
                }
            }
        };

        let mut response = match outcome {
            Ok(resp) => resp,
            Err(err) => return Err(map_ureq_sidecar_error(err).redact(&secrets)),
        };

        let status = response.status().as_u16();
        let response_headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(nome, valor)| {
                (
                    nome.as_str().to_string(),
                    valor.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = response_headers
                .iter()
                .find(|(nome, _)| nome.eq_ignore_ascii_case("location"))
                .map(|(_, valor)| valor.as_str());
            let message = match location.and_then(|loc| resolve_redirect_url(&target_url, loc)) {
                Some(resolved) => match validate_loopback_sidecar_url(&resolved) {
                    Ok(next) if next.origin() != self.config.base_origin => {
                        "Redirecionamento cross-origin do sidecar bloqueado para proteger X-Sidecar-Token."
                    }
                    Ok(_) => "Redirecionamento HTTP bloqueado no cliente de sidecar.",
                    Err(_) => "Redirecionamento do sidecar para fora do loopback foi bloqueado.",
                },
                None => "Redirecionamento do sidecar inválido ou sem destino permitido foi bloqueado.",
            };
            return Err(
                SidecarError::new(SidecarErrorCode::RedirectBlocked, message)
                    .with_status(status)
                    .redact(&secrets),
            );
        }

        let raw_bytes = response
            .body_mut()
            .with_config()
            .limit(self.config.max_body_bytes as u64)
            .lossy_utf8(true)
            .read_to_vec()
            .map_err(|err| map_ureq_sidecar_error(err).redact(&secrets))?;
        let body = String::from_utf8_lossy(&raw_bytes).into_owned();

        Ok(HttpResponse {
            status,
            headers: response_headers,
            body,
            final_url: Some(target_url),
            hops: 0,
        })
    }
}

impl HttpClient for LoopbackSidecarClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute_sidecar(request).map_err(|err| {
            let code = match err.code {
                SidecarErrorCode::InvalidUrl | SidecarErrorCode::InvalidToken => {
                    TransportErrorCode::InvalidUrl
                }
                SidecarErrorCode::NonLoopbackBlocked | SidecarErrorCode::OriginBlocked => {
                    TransportErrorCode::HostNotAllowed
                }
                SidecarErrorCode::InsecureSchemeBlocked => TransportErrorCode::InsecureTransport,
                SidecarErrorCode::RedirectBlocked => TransportErrorCode::RedirectBlocked,
                SidecarErrorCode::Timeout => TransportErrorCode::Timeout,
                SidecarErrorCode::NetworkError => TransportErrorCode::NetworkError,
                SidecarErrorCode::ResponseTooLarge => TransportErrorCode::ResponseTooLarge,
                SidecarErrorCode::TlsError => TransportErrorCode::TlsError,
                _ => TransportErrorCode::TransportError,
            };
            TransportError::new(code, err.message)
        })
    }

    fn execute_no_redirect(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute(request)
    }

    fn transport_id(&self) -> &str {
        "loopback-sidecar"
    }
}

fn decode_percent_until_stable(text: &str) -> String {
    let mut current = decode_percent_repeated(text);
    for _ in 0..2 {
        let next = decode_percent_repeated(&current);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

fn is_combining_mark_local(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036f}'
            | '\u{1ab0}'..='\u{1aff}'
            | '\u{1dc0}'..='\u{1dff}'
            | '\u{20d0}'..='\u{20ff}'
            | '\u{fe20}'..='\u{fe2f}'
    )
}

fn split_camel_and_normalize(text: &str) -> String {
    let chars: Vec<char> = text
        .chars()
        .filter(|c| !is_combining_mark_local(*c))
        .collect();
    let mut out = String::with_capacity(chars.len() + 8);
    for (idx, &c) in chars.iter().enumerate() {
        if idx > 0 {
            let prev = chars[idx - 1];
            let next = chars.get(idx + 1).copied();
            let boundary_lower_upper =
                (prev.is_lowercase() || prev.is_ascii_digit()) && c.is_uppercase();
            let boundary_acronym_word =
                prev.is_uppercase() && c.is_uppercase() && next.is_some_and(char::is_lowercase);
            if boundary_lower_upper || boundary_acronym_word {
                out.push(' ');
            }
        }
        let base = crate::text::strip_accents_char(c);
        for lower in base.to_lowercase() {
            out.push(lower);
        }
    }
    out
}

fn find_sidecar_mutation_word(text: &str) -> Option<&'static str> {
    let decoded = decode_percent_until_stable(text);
    let raw_split = split_camel_and_normalize(text);
    let decoded_split = split_camel_and_normalize(&decoded);
    let decoded_norm = normalize_action_text(&decoded);
    for candidate in [
        raw_split.as_str(),
        decoded_split.as_str(),
        decoded_norm.as_str(),
    ] {
        for token in candidate
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|part| !part.is_empty())
        {
            if let Some(found) = SIDECAR_MUTATION_WORDS
                .iter()
                .copied()
                .find(|bad| *bad == token || (*bad == "sign_doc" && token.contains("signdoc")))
            {
                return Some(found);
            }
        }
        if candidate.contains("sign_doc") || candidate.contains("signdoc") {
            return Some("sign_doc");
        }
    }
    None
}

fn ensure_sidecar_text_read_only(text: &str, context: &str) -> Result<(), SidecarError> {
    if text.is_empty() {
        return Ok(());
    }
    let decoded = decode_percent_until_stable(text);
    if text.chars().any(char::is_control) || decoded.chars().any(char::is_control) {
        return Err(SidecarError::new(
            SidecarErrorCode::ReadOnlyViolation,
            format!(
                "Caractere de controle ou byte nulo bloqueado em {context} antes de contatar o sidecar."
            ),
        ));
    }
    ensure_eproc_read_only_url(text).map_err(SidecarError::from)?;
    ensure_eproc_read_only_url(&decoded).map_err(SidecarError::from)?;
    let decoded_norm = normalize_action_text(&decoded);
    for candidate in [text, decoded.as_str(), decoded_norm.as_str()] {
        let pje_matches = find_pje_mutation_tokens(candidate);
        if !pje_matches.is_empty() {
            return Err(SidecarError::new(
                SidecarErrorCode::ReadOnlyViolation,
                format!("Operação mutante bloqueada em {context} antes de contatar o sidecar."),
            )
            .with_matched(pje_matches.into_iter().map(str::to_string).collect()));
        }
    }
    if let Some(word) = find_sidecar_mutation_word(text) {
        return Err(SidecarError::new(
            SidecarErrorCode::ReadOnlyViolation,
            format!(
                "Ação de assinatura/escrita bloqueada em {context} antes de contatar o sidecar ({word})."
            ),
        )
        .with_matched(vec![word.to_string()]));
    }
    Ok(())
}

fn validate_allowed_sidecar_path<'a>(
    raw_path: &'a str,
    allowlist: &[&str],
    context: &str,
) -> Result<&'a str, SidecarError> {
    let path = raw_path.trim();
    ensure_sidecar_text_read_only(path, context)?;
    let decoded = decode_percent_until_stable(path);
    if path.contains('?') || decoded.contains('?') {
        return Err(SidecarError::new(
            SidecarErrorCode::ReadOnlyViolation,
            format!("Parâmetros de query não são permitidos em {context} (default-deny)."),
        ));
    }
    if !allowlist.contains(&path) {
        return Err(SidecarError::new(
            SidecarErrorCode::ReadOnlyViolation,
            format!(
                "Caminho fora da allowlist confirmada de {context} foi bloqueado (default-deny)."
            ),
        ));
    }
    Ok(path)
}

fn sidecar_http_status_error(
    response: &HttpResponse,
    secrets: &[&str],
    context: &str,
) -> SidecarError {
    let retry_after = response
        .header("retry-after")
        .and_then(|v| parse_retry_after_seconds(v, current_unix_ms(), 3_600_000));
    let message = match response.status {
        401 | 403 => format!(
            "Sidecar recusou autenticação ou autorização em {context} (HTTP {}).",
            response.status
        ),
        429 => format!("Sidecar limitou requisições em {context} (HTTP 429)."),
        500..=599 => format!(
            "Sidecar respondeu com indisponibilidade em {context} (HTTP {}).",
            response.status
        ),
        other => format!("Sidecar respondeu HTTP {other} inesperado em {context}."),
    };
    SidecarError::new(SidecarErrorCode::HttpError, message)
        .with_status(response.status)
        .with_retry_after(retry_after)
        .redact(secrets)
}

// ---------------------------------------------------------------------
// PJe SSO / PJeOffice (saúde somente leitura e leitura de rotas confirmadas)
// ---------------------------------------------------------------------

/// Resultado sanitizado da verificação de disponibilidade do PJeOffice local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeOfficeHealthStatus {
    pub available: bool,
    pub status_code: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub read_only: bool,
}

/// Checa disponibilidade e versão do PJeOffice/sidecar local sem assinar,
/// sem emitir desafio de peticionamento e sem enviar dados de processo.
pub fn check_pjeoffice_read_only_health(
    client: &LoopbackSidecarClient,
    health_path: Option<&str>,
) -> Result<PjeOfficeHealthStatus, SidecarError> {
    let path = validate_allowed_sidecar_path(
        health_path.unwrap_or(PJEOFFICE_HEALTH_PATH),
        PJEOFFICE_ALLOWED_HEALTH_PATHS,
        "health-check PJeOffice",
    )?;
    let url = client.build_url_from_path(path)?;
    let req = HttpRequest::get(url)
        .with_header("Accept", "application/json,text/plain;q=0.8")
        .with_secret(client.token_str());
    let response = client.execute_sidecar(&req)?;
    let secrets = [client.token_str()];

    if matches!(response.status, 401 | 403 | 429) {
        return Err(sidecar_http_status_error(
            &response,
            &secrets,
            "health-check PJeOffice",
        ));
    }
    if !(200..300).contains(&response.status) {
        return Ok(PjeOfficeHealthStatus {
            available: false,
            status_code: response.status,
            version: None,
            detail: Some(sanitize_error_message(
                &format!("PJeOffice/sidecar indisponível (HTTP {}).", response.status),
                &secrets,
            )),
            read_only: true,
        });
    }

    let trimmed = response.body.trim();
    let (available, version, detail) = if let Ok(json) = serde_json::from_str::<Value>(trimmed) {
        let ok = json
            .get("available")
            .and_then(Value::as_bool)
            .or_else(|| json.get("ok").and_then(Value::as_bool))
            .unwrap_or(true);
        let ver = json
            .get("version")
            .or_else(|| json.get("versao"))
            .and_then(Value::as_str)
            .map(|v| sanitize_error_message(v, &secrets))
            .filter(|v| !v.is_empty());
        let status_text = json
            .get("status")
            .and_then(Value::as_str)
            .map(|v| sanitize_error_message(v, &secrets))
            .filter(|v| !v.is_empty());
        (ok, ver, status_text)
    } else if !trimmed.is_empty() && trimmed.len() <= 64 {
        (true, Some(sanitize_error_message(trimmed, &secrets)), None)
    } else {
        (true, None, None)
    };

    Ok(PjeOfficeHealthStatus {
        available,
        status_code: response.status,
        version,
        detail,
        read_only: true,
    })
}

/// Solicitação de leitura de rota confirmada PJe via sidecar local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeSidecarFetchRequest {
    pub portal_id: String,
    pub route_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_suffix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecar_path: Option<String>,
}

/// Resposta sanitizada da leitura de rota confirmada PJe via sidecar local.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PjeSidecarFetchResponse {
    pub portal_id: String,
    pub route_key: String,
    pub target_url: String,
    pub status_code: u16,
    pub body: String,
    pub read_only: bool,
}

/// Validador puro da política somente leitura para leitura PJe via sidecar.
///
/// Rejeita método diferente de `GET`, tokens mutantes/de assinatura/ciência,
/// portal desconhecido, rota não confirmada (`panel`/`acervo`/`expedientes`),
/// destino não confiável ([`assert_trusted_pje_target`]) e qualquer negativa do
/// classificador ([`classify_pje_request`]) **antes** de contatar o sidecar.
pub fn validate_pje_sidecar_read_only_request(
    portal_id: &str,
    route_key: &str,
    method: &str,
    query_suffix: Option<&str>,
    body: &str,
) -> Result<(&'static PjePortal, String), SidecarError> {
    if !method.trim().eq_ignore_ascii_case("GET") {
        return Err(SidecarError::new(
            SidecarErrorCode::ReadOnlyViolation,
            "Leitura PJe via sidecar permite apenas método GET.",
        ));
    }
    ensure_sidecar_text_read_only(route_key, "rota PJe")?;
    ensure_sidecar_text_read_only(body, "corpo PJe")?;

    let portal = get_pje_portal_by_id(portal_id).ok_or_else(|| {
        SidecarError::new(
            SidecarErrorCode::RouteNotConfirmed,
            "Portal PJe não encontrado no registro oficial confirmado.",
        )
    })?;
    let confirmed_url = confirmed_pje_read_route(portal, route_key).ok_or_else(|| {
        SidecarError::new(
            SidecarErrorCode::RouteNotConfirmed,
            "Rota PJe solicitada não é confirmada para leitura (permitidas: panel, acervo, expedientes).",
        )
    })?;

    let target_url = if let Some(raw_query) = query_suffix.map(str::trim).filter(|q| !q.is_empty())
    {
        if raw_query.contains('#')
            || raw_query.contains("://")
            || raw_query.contains('\\')
            || raw_query
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(SidecarError::new(
                SidecarErrorCode::ReadOnlyViolation,
                "Parâmetros de consulta PJe inválidos foram bloqueados antes de contatar o sidecar.",
            ));
        }
        ensure_sidecar_text_read_only(raw_query, "query PJe")?;
        let cleaned = raw_query.strip_prefix('?').unwrap_or(raw_query);
        let sep = if confirmed_url.contains('?') {
            '&'
        } else {
            '?'
        };
        format!("{confirmed_url}{sep}{cleaned}")
    } else {
        confirmed_url.to_string()
    };

    assert_trusted_pje_target(&target_url, portal.url, portal)?;

    let verdict = classify_pje_request(&PjeRequestInput {
        method: "GET",
        url: &target_url,
        body,
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    if !verdict.allowed {
        return Err(SidecarError::new(
            SidecarErrorCode::ReadOnlyViolation,
            format!(
                "Requisição PJe bloqueada pelo modo somente leitura ({}).",
                verdict.reason
            ),
        )
        .with_blocked_target(sanitize_pje_url_for_telemetry(&target_url))
        .with_matched(verdict.matched.into_iter().map(str::to_string).collect()));
    }

    Ok((portal, target_url))
}

/// Busca uma rota confirmada do registry PJe (`panel`/`acervo`/`expedientes`)
/// via sidecar loopback, validando política somente leitura e origem confiável
/// **antes** de emitir qualquer requisição HTTP ao sidecar.
pub fn fetch_pje_via_sidecar_read_only(
    client: &LoopbackSidecarClient,
    request: &PjeSidecarFetchRequest,
) -> Result<PjeSidecarFetchResponse, SidecarError> {
    let sidecar_path = validate_allowed_sidecar_path(
        request
            .sidecar_path
            .as_deref()
            .unwrap_or(PJEOFFICE_FETCH_PATH),
        PJEOFFICE_ALLOWED_FETCH_PATHS,
        "caminho do sidecar PJe",
    )?;
    let (portal, target_url) = validate_pje_sidecar_read_only_request(
        &request.portal_id,
        &request.route_key,
        "GET",
        request.query_suffix.as_deref(),
        "",
    )?;

    let endpoint = client.build_url_from_path(sidecar_path)?;
    let payload = json!({
        "method": "GET",
        "portalId": portal.id,
        "routeKey": request.route_key,
        "targetUrl": target_url,
        "readOnly": true,
    })
    .to_string();

    let http_req = HttpRequest::post_json(endpoint, payload)
        .with_header("Accept", "application/json,text/html;q=0.9,*/*;q=0.8")
        .with_header("Content-Type", "application/json")
        .with_secret(client.token_str());
    let response = client.execute_sidecar(&http_req)?;
    let secrets = [client.token_str()];

    if !(200..300).contains(&response.status) {
        return Err(sidecar_http_status_error(
            &response,
            &secrets,
            "leitura PJe via sidecar",
        ));
    }

    Ok(PjeSidecarFetchResponse {
        portal_id: portal.id.to_string(),
        route_key: request.route_key.clone(),
        target_url: sanitize_pje_url_for_telemetry(&target_url),
        status_code: response.status,
        body: client.redact_text(&response.body),
        read_only: true,
    })
}

// ---------------------------------------------------------------------
// Domicílio Eletrônico via sidecar de sessão efêmera (somente leitura)
// ---------------------------------------------------------------------

/// Sessão efêmera do Domicílio Eletrônico obtida do sidecar loopback.
///
/// Mantém `access_token` (Bearer) e `tenant_id` exclusivamente em memória em
/// [`Zeroizing`], com expiração obrigatória. Não implementa `Serialize` nem
/// `Deserialize` e seu `Debug` sempre omite os valores sensíveis.
pub struct DomicilioSidecarSession {
    access_token: Zeroizing<String>,
    tenant_id: Zeroizing<String>,
    issued_at_unix: u64,
    expires_at_unix: u64,
}

impl fmt::Debug for DomicilioSidecarSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DomicilioSidecarSession")
            .field("access_token", &"<redacted>")
            .field("tenant_id", &"<redacted>")
            .field("issued_at_unix", &self.issued_at_unix)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl DomicilioSidecarSession {
    /// Instante Unix (segundos) em que a sessão foi obtida.
    pub fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Instante Unix (segundos) de expiração forçada em memória.
    pub fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// `true` quando a sessão atingiu ou ultrapassou sua expiração.
    pub fn is_expired_at(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at_unix
    }

    /// Converte temporariamente para [`DomicilioSession`] em memória,
    /// rejeitando sessões expiradas.
    pub fn to_domicilio_session(&self, now_unix: u64) -> Result<DomicilioSession, SidecarError> {
        if self.is_expired_at(now_unix) {
            return Err(SidecarError::new(
                SidecarErrorCode::SessionExpired,
                "Sessão efêmera do Domicílio Eletrônico expirada.",
            ));
        }
        Ok(DomicilioSession {
            access_token: self.access_token.as_str().to_string(),
            tenant_id: self.tenant_id.as_str().to_string(),
        })
    }

    fn secret_refs<'a>(&'a self, sidecar_token: &'a str) -> [&'a str; 3] {
        [
            sidecar_token,
            self.access_token.as_str(),
            self.tenant_id.as_str(),
        ]
    }
}

fn validate_session_secret_value(
    valor: &str,
    campo: &str,
) -> Result<Zeroizing<String>, SidecarError> {
    let limpo = valor.trim();
    if limpo.is_empty() {
        return Err(SidecarError::new(
            SidecarErrorCode::ParseError,
            format!("Campo {campo} ausente na resposta de sessão do sidecar."),
        ));
    }
    if limpo
        .chars()
        .any(|c| c.is_control() || matches!(c, '\r' | '\n'))
    {
        return Err(SidecarError::new(
            SidecarErrorCode::ParseError,
            format!("Campo {campo} inválido na resposta de sessão do sidecar."),
        ));
    }
    Ok(Zeroizing::new(limpo.to_string()))
}

/// Solicita ao sidecar loopback uma sessão efêmera do Domicílio Eletrônico
/// (`Bearer` + `tenantId` em [`Zeroizing`], jamais gravada em disco/Debug/logs,
/// com validade limitada).
pub fn acquire_domicilio_sidecar_session(
    client: &LoopbackSidecarClient,
    session_path: Option<&str>,
    now_unix: u64,
    max_ttl_secs: Option<u64>,
) -> Result<DomicilioSidecarSession, SidecarError> {
    let path = validate_allowed_sidecar_path(
        session_path.unwrap_or(DOMICILIO_SIDECAR_SESSION_PATH),
        DOMICILIO_ALLOWED_SESSION_PATHS,
        "sessão Domicílio no sidecar",
    )?;
    let endpoint = client.build_url_from_path(path)?;
    let http_req = HttpRequest::get(endpoint)
        .with_header("Accept", "application/json")
        .with_secret(client.token_str());
    let mut response = client.execute_sidecar(&http_req)?;
    let sidecar_secrets = [client.token_str()];

    if !(200..300).contains(&response.status) {
        let err = sidecar_http_status_error(&response, &sidecar_secrets, "sessão do Domicílio");
        response.body.zeroize();
        return Err(err);
    }

    let parsed_result = serde_json::from_str::<Value>(&response.body);
    response.body.zeroize();
    let payload: Value = parsed_result.map_err(|_| {
        SidecarError::new(
            SidecarErrorCode::ParseError,
            "Resposta inválida do sidecar ao obter sessão do Domicílio.",
        )
    })?;
    let access_raw = payload
        .get("accessToken")
        .or_else(|| payload.get("access_token"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SidecarError::new(
                SidecarErrorCode::ParseError,
                "Resposta do sidecar sem accessToken do Domicílio.",
            )
        })?;
    let tenant_raw = payload
        .get("tenantId")
        .or_else(|| payload.get("tenant_id"))
        .and_then(Value::as_str)
        .ok_or_else(|| {
            SidecarError::new(
                SidecarErrorCode::ParseError,
                "Resposta do sidecar sem tenantId do Domicílio.",
            )
        })?;

    let access_token = validate_session_secret_value(access_raw, "accessToken")?;
    let tenant_id = validate_session_secret_value(tenant_raw, "tenantId")?;

    let ttl_cap = max_ttl_secs
        .unwrap_or(DOMICILIO_SIDECAR_MAX_SESSION_TTL_SECS)
        .clamp(1, DOMICILIO_SIDECAR_MAX_SESSION_TTL_SECS);

    let explicit_exp = payload
        .get("expiresAtUnix")
        .or_else(|| payload.get("expires_at_unix"))
        .or_else(|| payload.get("expiresAt"))
        .or_else(|| payload.get("expires_at"))
        .and_then(Value::as_u64);
    let explicit_ttl = payload
        .get("expiresIn")
        .or_else(|| payload.get("expires_in"))
        .and_then(Value::as_u64);

    let expires_at_unix = if let Some(exp) = explicit_exp {
        if exp <= now_unix {
            return Err(SidecarError::new(
                SidecarErrorCode::SessionExpired,
                "Sessão devolvida pelo sidecar já está expirada.",
            ));
        }
        exp.min(now_unix.saturating_add(ttl_cap))
    } else if let Some(ttl) = explicit_ttl {
        if ttl == 0 {
            return Err(SidecarError::new(
                SidecarErrorCode::SessionExpired,
                "Sessão devolvida pelo sidecar possui validade zero.",
            ));
        }
        now_unix.saturating_add(ttl.min(ttl_cap))
    } else {
        now_unix.saturating_add(DOMICILIO_SIDECAR_DEFAULT_SESSION_TTL_SECS.min(ttl_cap))
    };

    Ok(DomicilioSidecarSession {
        access_token,
        tenant_id,
        issued_at_unix: now_unix,
        expires_at_unix,
    })
}

/// Parâmetros para encadear sessão efêmera do sidecar com
/// [`collect_domicilio_central_communications`] em modo somente leitura.
#[derive(Debug, Clone)]
pub struct DomicilioSidecarCollectOptions<'a> {
    pub session_path: Option<&'a str>,
    pub api_base_url: &'a str,
    pub allowed_origins: &'a [String],
    /// Somente testes locais explícitos: libera `http://127.0.0.1` na API sintética.
    pub allow_loopback_http_for_tests: bool,
    pub uf_oab: &'a str,
    pub numero_oab: &'a str,
    pub data_inicio: &'a str,
    pub data_fim: &'a str,
    pub max_pages: u32,
    pub collected_at: &'a str,
    pub now_unix: u64,
    pub max_session_ttl_secs: Option<u64>,
}

fn sidecar_error_from_domicilio(err: DomicilioError, secrets: &[&str]) -> SidecarError {
    let code = match err.code.as_str() {
        "DOMICILIO_WRITE_FORBIDDEN" => SidecarErrorCode::ReadOnlyViolation,
        "DOMICILIO_CENTRAL_ORIGIN_BLOCKED" => SidecarErrorCode::OriginBlocked,
        "DOMICILIO_NETWORK" => SidecarErrorCode::NetworkError,
        "DOMICILIO_UNAUTHORIZED" | "DOMICILIO_NOT_AUTHENTICATED" => SidecarErrorCode::HttpError,
        "DOMICILIO_CENTRAL_RESPONSE_INVALID" => SidecarErrorCode::ParseError,
        _ => SidecarErrorCode::HttpError,
    };
    SidecarError::new(code, err.message)
        .with_status(err.status_code)
        .with_retry_after(err.retry_after_seconds)
        .redact(secrets)
}

fn redact_json_value(value: &mut Value, secrets: &[&str]) {
    match value {
        Value::String(s) => {
            *s = redact_secrets(s, secrets);
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, secrets);
            }
        }
        Value::Object(map) => {
            let entries: Vec<(String, Value)> = std::mem::take(map).into_iter().collect();
            for (k, mut v) in entries {
                let clean_k = redact_secrets(&k, secrets);
                redact_json_value(&mut v, secrets);
                map.insert(clean_k, v);
            }
        }
        _ => {}
    }
}

pub(crate) fn redact_domicilio_intimation(intimation: &mut DomicilioIntimation, secrets: &[&str]) {
    let redact_opt = |opt: &mut Option<String>| {
        if let Some(val) = opt.as_mut() {
            *val = redact_secrets(val, secrets);
        }
    };
    intimation.id = redact_secrets(&intimation.id, secrets);
    intimation.external_id = redact_secrets(&intimation.external_id, secrets);
    intimation.kind = redact_secrets(&intimation.kind, secrets);
    intimation.source = redact_secrets(&intimation.source, secrets);
    intimation.source_portal = redact_secrets(&intimation.source_portal, secrets);
    redact_opt(&mut intimation.court);
    intimation.process = redact_secrets(&intimation.process, secrets);
    intimation.process_number = redact_secrets(&intimation.process_number, secrets);
    intimation.title = redact_secrets(&intimation.title, secrets);
    intimation.event = redact_secrets(&intimation.event, secrets);
    intimation.text = redact_secrets(&intimation.text, secrets);
    redact_opt(&mut intimation.disponibilizado_em);
    redact_opt(&mut intimation.source_reported_at);
    redact_opt(&mut intimation.source_reported_deadline_at);
    redact_opt(&mut intimation.source_reported_deadline_source);
    redact_opt(&mut intimation.notice_deadline_at);
    redact_opt(&mut intimation.source_collected_at);
    if let Some(lawyers) = intimation.publication_lawyers.as_mut() {
        for lawyer in lawyers {
            redact_opt(&mut lawyer.name);
            redact_opt(&mut lawyer.oab);
            redact_opt(&mut lawyer.uf);
        }
    }
    redact_opt(&mut intimation.lawyers);
    if let Some(docs) = intimation.source_documents.as_mut() {
        for doc in docs {
            *doc = redact_secrets(doc, secrets);
        }
    }
    redact_opt(&mut intimation.domicilio_meta_hash);
    redact_opt(&mut intimation.full_text);
    redact_opt(&mut intimation.full_text_source);
    redact_opt(&mut intimation.domicilio_meta.tipo_comunicacao);
    redact_opt(&mut intimation.domicilio_meta.tipo_intimacao);
    redact_opt(&mut intimation.domicilio_meta.status_fonte);
    redact_opt(&mut intimation.domicilio_meta.data_ciente);
    redact_opt(&mut intimation.domicilio_meta.meio_envio);
    intimation.status = redact_secrets(&intimation.status, secrets);
    intimation.treatment_status = redact_secrets(&intimation.treatment_status, secrets);
    intimation.created_at = redact_secrets(&intimation.created_at, secrets);
    intimation.updated_at = redact_secrets(&intimation.updated_at, secrets);
}

fn redact_domicilio_collection(collection: &mut DomicilioCentralCollection, secrets: &[&str]) {
    if let Some(err) = collection.partial_error.as_mut() {
        err.code = sanitize_error_message(&err.code, secrets);
        err.message = sanitize_error_message(&err.message, secrets);
    }
    for item in &mut collection.items {
        redact_json_value(item, secrets);
    }
    for intimation in &mut collection.normalized.intimations {
        redact_domicilio_intimation(intimation, secrets);
    }
}

struct DomicilioSessionGuard(DomicilioSession);

impl Drop for DomicilioSessionGuard {
    fn drop(&mut self) {
        self.0.access_token.zeroize();
        self.0.tenant_id.zeroize();
    }
}

/// Adquire uma sessão efêmera do sidecar loopback e encadeia diretamente com
/// [`collect_domicilio_central_communications`] (ou variante `_with_policy`
/// quando `allowed_origins`/`allow_loopback_http_for_tests` são informados),
/// em modo estritamente somente leitura.
///
/// A cópia transitória de [`DomicilioSession`] é zerada em memória via `Drop`
/// assim que a coleta termina (mesmo em caso de erro ou panic em cliente
/// customizado), e `X-Sidecar-Token`/`Bearer`/`tenantId` são redigidos de
/// qualquer erro ou coleção retornada (incluindo `items` brutos).
pub fn collect_domicilio_via_sidecar_read_only(
    sidecar_client: &LoopbackSidecarClient,
    api_client: &dyn HttpClient,
    options: &DomicilioSidecarCollectOptions<'_>,
) -> Result<DomicilioCentralCollection, SidecarError> {
    let session_guard = acquire_domicilio_sidecar_session(
        sidecar_client,
        options.session_path,
        options.now_unix,
        options.max_session_ttl_secs,
    )?;
    let session = DomicilioSessionGuard(session_guard.to_domicilio_session(options.now_unix)?);
    let result = if options.allowed_origins.is_empty() && !options.allow_loopback_http_for_tests {
        collect_domicilio_central_communications(
            api_client,
            options.api_base_url,
            &session.0,
            options.uf_oab,
            options.numero_oab,
            options.data_inicio,
            options.data_fim,
            options.max_pages,
            options.collected_at,
        )
    } else {
        collect_domicilio_central_communications_with_policy(
            api_client,
            options.api_base_url,
            &session.0,
            options.uf_oab,
            options.numero_oab,
            options.data_inicio,
            options.data_fim,
            options.max_pages,
            options.collected_at,
            options.allowed_origins,
            options.allow_loopback_http_for_tests,
        )
    };
    drop(session);

    let secrets = session_guard.secret_refs(sidecar_client.token_str());
    match result {
        Ok(mut collection) => {
            redact_domicilio_collection(&mut collection, &secrets);
            Ok(collection)
        }
        Err(err) => Err(sidecar_error_from_domicilio(err, &secrets)),
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn valida_estritamente_loopback_e_bloqueia_hosts_externos() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("[::1]"));
        for bad in [
            "localhost",
            "0.0.0.0",
            "[::]",
            "127.0.0.2",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "example.com",
            "127.0.0.1.evil.test",
            "[::ffff:127.0.0.1]",
            "[0:0:0:0:0:0:0:1]",
        ] {
            assert!(!is_loopback_host(bad), "não deveria aceitar {bad}");
        }

        assert!(validate_loopback_sidecar_url("http://127.0.0.1:8800/pjeoffice/status").is_ok());
        assert!(validate_loopback_sidecar_url("https://[::1]:8800/domicilio/session").is_ok());
        assert_eq!(
            validate_loopback_sidecar_url("http://example.com:8800/x")
                .unwrap_err()
                .code,
            SidecarErrorCode::NonLoopbackBlocked
        );
        assert_eq!(
            validate_loopback_sidecar_url("http://10.0.0.1:8800/x")
                .unwrap_err()
                .code,
            SidecarErrorCode::NonLoopbackBlocked
        );
        assert_eq!(
            validate_loopback_sidecar_url("http://0.0.0.0:8800/x")
                .unwrap_err()
                .code,
            SidecarErrorCode::NonLoopbackBlocked
        );
        assert_eq!(
            validate_loopback_sidecar_url("ws://127.0.0.1:8800/pjeoffice/status")
                .unwrap_err()
                .code,
            SidecarErrorCode::InsecureSchemeBlocked
        );
        assert_eq!(
            validate_loopback_sidecar_url("file:///etc/passwd")
                .unwrap_err()
                .code,
            SidecarErrorCode::InvalidUrl
        );
        assert_eq!(
            validate_loopback_sidecar_url("file://127.0.0.1/etc/passwd")
                .unwrap_err()
                .code,
            SidecarErrorCode::InsecureSchemeBlocked
        );
        assert_eq!(
            validate_loopback_sidecar_url("gopher://127.0.0.1:8800/")
                .unwrap_err()
                .code,
            SidecarErrorCode::InsecureSchemeBlocked
        );
        assert_eq!(
            validate_loopback_sidecar_url("http://127.0.0.1:8800@example.com/x")
                .unwrap_err()
                .code,
            SidecarErrorCode::InvalidUrl
        );
    }

    #[test]
    fn sidecar_config_redige_token_e_impoe_limites() {
        let token = "tok-efemero-super-secreto-xyz";
        let cfg = SidecarConfig::new("http://127.0.0.1:8800", token).unwrap();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains(token));
        assert!(dbg.contains("<redacted>"));

        assert_eq!(
            SidecarConfig::new("http://127.0.0.1:8800", "   ")
                .unwrap_err()
                .code,
            SidecarErrorCode::InvalidToken
        );
        assert_eq!(
            SidecarConfig::new("http://127.0.0.1:8800/extra", token)
                .unwrap_err()
                .code,
            SidecarErrorCode::InvalidUrl
        );
        let clamped = cfg
            .with_timeouts(Duration::from_secs(60), Duration::from_secs(60))
            .unwrap()
            .with_max_body_bytes(50 * 1024 * 1024)
            .unwrap();
        assert_eq!(clamped.timeout(), SIDECAR_MAX_TIMEOUT);
        assert_eq!(clamped.max_body_bytes(), SIDECAR_MAX_BODY_BYTES);
    }

    #[test]
    fn pje_guard_aceita_rotas_confirmadas_incluindo_pendentes_manifestacao_e_bloqueia_mutacao() {
        assert!(validate_pje_sidecar_read_only_request(
            "pje-trt4-1g",
            "expedientes",
            "GET",
            Some("pagina=1"),
            ""
        )
        .is_ok());
        assert!(
            validate_pje_sidecar_read_only_request("pje-tjmt-1g", "panel", "GET", None, "").is_ok()
        );
        assert_eq!(
            validate_pje_sidecar_read_only_request(
                "pje-trt4-1g",
                "expedientes",
                "GET",
                Some("acao=dar_ciencia"),
                ""
            )
            .unwrap_err()
            .code,
            SidecarErrorCode::ReadOnlyViolation
        );
        assert_eq!(
            validate_pje_sidecar_read_only_request(
                "pje-trt4-1g",
                "expedientes",
                "GET",
                Some("acao=registrar%20ci%65%CC%82ncia"),
                ""
            )
            .unwrap_err()
            .code,
            SidecarErrorCode::ReadOnlyViolation
        );
        assert_eq!(
            validate_pje_sidecar_read_only_request("pje-trt4-1g", "assinar", "GET", None, "")
                .unwrap_err()
                .code,
            SidecarErrorCode::ReadOnlyViolation
        );
        assert_eq!(
            validate_pje_sidecar_read_only_request("pje-trt4-1g", "panel", "POST", None, "")
                .unwrap_err()
                .code,
            SidecarErrorCode::ReadOnlyViolation
        );
        assert_eq!(
            validate_pje_sidecar_read_only_request("pje-tjmt-1g", "acervo", "GET", None, "")
                .unwrap_err()
                .code,
            SidecarErrorCode::RouteNotConfirmed
        );
    }
}
