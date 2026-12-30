//! Transporte HTTP(S) real (somente leitura) e helpers puros de URL/requisição/formulário.
//!
//! O crate expõe o trait [`HttpClient`] (síncrono) e a implementação concreta
//! [`ConcreteHttpClient`] sobre `ureq` + `rustls` (provider pure-Rust), com
//! verificação de certificado, timeouts, limite de bytes, redirecionamentos
//! validados hop-a-hop, retry/backoff limitado e cookies em memória via
//! [`CookieJar`]. Requisições são restritas a `GET`/`POST` de consulta, HTTPS e
//! allowlist de hosts; HTTP sem TLS só é aceito para `127.0.0.1` quando a
//! configuração de teste explícita `allow_insecure_loopback` está ligada.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::a1::{A1CertificateMetadata, A1Identity};
use crate::error::redact_secrets;

/// Método HTTP permitido nas integrações somente leitura.
///
/// Só existem `GET` e `POST`: o enum elimina por construção operações de
/// escrita (PUT/PATCH/DELETE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    Get,
    Post,
}

impl HttpMethod {
    /// Representação textual do método.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Requisição de consulta pronta para um [`HttpClient`].
///
/// Os segredos informados em `secrets` nunca aparecem no `Debug`; campos de
/// formulário/headers sensíveis também são mascarados.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub form: Option<Vec<(String, String)>>,
    pub body: Option<String>,
    pub secrets: Vec<String>,
}

impl HttpRequest {
    /// Requisição `GET` sem corpo.
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            url: url.into(),
            headers: Vec::new(),
            form: None,
            body: None,
            secrets: Vec::new(),
        }
    }

    /// Requisição `POST` de formulário (navegação/consulta), sem segredos ainda.
    pub fn post_form(url: impl Into<String>, form: Vec<(String, String)>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: Vec::new(),
            form: Some(form),
            body: None,
            secrets: Vec::new(),
        }
    }

    /// Requisição `POST` com corpo JSON já serializado (ex.: consulta DataJud).
    pub fn post_json(url: impl Into<String>, corpo: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Post,
            url: url.into(),
            headers: Vec::new(),
            form: None,
            body: Some(corpo.into()),
            secrets: Vec::new(),
        }
    }

    /// Adiciona (ou substitui por nome, sem diferenciar caixa) um cabeçalho.
    pub fn with_header(mut self, nome: impl Into<String>, valor: impl Into<String>) -> Self {
        let nome = nome.into();
        let valor = valor.into();
        if let Some(item) = self
            .headers
            .iter_mut()
            .find(|(existente, _)| existente.eq_ignore_ascii_case(&nome))
        {
            item.1 = valor;
        } else {
            self.headers.push((nome, valor));
        }
        self
    }

    /// Registra um valor secreto apenas em memória para redação de diagnóstico.
    pub fn with_secret(mut self, segredo: impl Into<String>) -> Self {
        let segredo = segredo.into();
        if !segredo.is_empty() && !self.secrets.contains(&segredo) {
            self.secrets.push(segredo);
        }
        self
    }

    /// Lê um cabeçalho pelo nome (insensível à caixa).
    pub fn header(&self, nome: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(chave, _)| chave.eq_ignore_ascii_case(nome))
            .map(|(_, valor)| valor.as_str())
    }

    /// Lê um campo de formulário pelo nome.
    pub fn form_field(&self, nome: &str) -> Option<&str> {
        self.form
            .as_ref()
            .and_then(|campos| campos.iter().find(|(chave, _)| chave == nome))
            .map(|(_, valor)| valor.as_str())
    }
}

fn campo_sensivel(nome: &str) -> bool {
    let minusculo = nome.trim().to_ascii_lowercase();
    if matches!(
        minusculo.as_str(),
        "code"
            | "state"
            | "execution"
            | "tab_id"
            | "otp"
            | "nonce"
            | "session_state"
            | "session_code"
            | "id_token"
            | "access_token"
            | "refresh_token"
            | "code_verifier"
            | "code_challenge"
    ) {
        return true;
    }
    [
        "authorization",
        "cookie",
        "token",
        "senha",
        "password",
        "secret",
        "totp",
        "otp",
        "2fa",
        "mfa",
        "accesskey",
        "access_key",
        "chave",
        "tenant",
        "key",
        "api",
        "session",
        "sid",
        "bearer",
        "jwt",
        "auth",
    ]
    .iter()
    .any(|marca| minusculo.contains(marca))
}

fn valor_redigido(valor: &str, segredos: &[String]) -> String {
    let referencias: Vec<&str> = segredos.iter().map(String::as_str).collect();
    redact_secrets(valor, &referencias)
}

fn campo_url_redirecionamento(nome: &str) -> bool {
    matches!(
        nome.trim().to_ascii_lowercase().as_str(),
        "redirect_uri" | "return_url" | "callback" | "next" | "continue" | "url"
    )
}

fn query_debug_segura_depth(query: &str, depth: u8) -> String {
    query
        .split('&')
        .map(|par| match par.split_once('=') {
            Some((nome, _)) if campo_sensivel(nome) => format!("{nome}=***"),
            Some((nome, valor)) => {
                let decoded_nome = crate::eproc::decode_percent_repeated(nome);
                if campo_sensivel(&decoded_nome) {
                    format!("{nome}=***")
                } else if depth < 2 && campo_url_redirecionamento(&decoded_nome) {
                    let decoded_val = crate::eproc::decode_percent_repeated(valor);
                    if parse_url(&decoded_val).is_some()
                        || decoded_val.contains('?')
                        || decoded_val.contains('@')
                    {
                        let redacted_nested = url_debug_segura_depth(&decoded_val, &[], depth + 1);
                        format!("{nome}={redacted_nested}")
                    } else {
                        par.to_string()
                    }
                } else {
                    par.to_string()
                }
            }
            None if campo_sensivel(par) => "***".to_string(),
            None => par.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn url_debug_segura_depth(url: &str, segredos: &[String], depth: u8) -> String {
    let sanitizada = match parse_url(url) {
        Some(mut partes) => {
            if partes.username.is_some() {
                partes.username = Some("***".to_string());
            }
            if partes.password.is_some() {
                partes.password = Some("***".to_string());
            }
            if let Some(query) = partes.query.take() {
                partes.query = Some(query_debug_segura_depth(&query, depth));
            }
            if partes.fragment.is_some() {
                partes.fragment = Some("***".to_string());
            }
            partes.to_url_string()
        }
        None => {
            if url.starts_with('/')
                && !url.contains('@')
                && !url.contains("://")
                && !url.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                let (sem_frag, tem_frag) = match url.split_once('#') {
                    Some((antes, _)) => (antes, true),
                    None => (url, false),
                };
                let mut out = match sem_frag.split_once('?') {
                    Some((caminho, query)) => {
                        format!("{caminho}?{}", query_debug_segura_depth(query, depth))
                    }
                    None => sem_frag.to_string(),
                };
                if tem_frag {
                    out.push_str("#***");
                }
                out
            } else if url.contains("://")
                || url.contains('@')
                || url.contains('?')
                || url.contains('#')
                || url.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                "<invalid-url>".to_string()
            } else {
                url.to_string()
            }
        }
    };
    valor_redigido(&sanitizada, segredos)
}

fn url_debug_segura(url: &str, segredos: &[String]) -> String {
    url_debug_segura_depth(url, segredos, 0)
}

/// Redige credenciais/query sensível de uma URL para uso em `Debug`/telemetria.
pub(crate) fn redact_url_for_debug(url: &str) -> String {
    url_debug_segura(url, &[])
}

fn cabecalho_resposta_seguro_para_debug(nome: &str) -> bool {
    matches!(
        nome.to_ascii_lowercase().as_str(),
        "content-type"
            | "content-length"
            | "content-encoding"
            | "cache-control"
            | "date"
            | "server"
            | "retry-after"
    )
}

fn cabecalho_requisicao_seguro_para_debug(nome: &str) -> bool {
    matches!(
        nome.to_ascii_lowercase().as_str(),
        "accept"
            | "accept-language"
            | "accept-encoding"
            | "content-type"
            | "content-length"
            | "user-agent"
            | "cache-control"
            | "pragma"
    )
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(nome, valor)| {
                if campo_sensivel(nome) || !cabecalho_requisicao_seguro_para_debug(nome) {
                    (nome.clone(), "***".to_string())
                } else {
                    (nome.clone(), valor_redigido(valor, &self.secrets))
                }
            })
            .collect();
        let form: Option<Vec<(String, String)>> = self.form.as_ref().map(|campos| {
            campos
                .iter()
                .map(|(nome, valor)| {
                    if campo_sensivel(nome) {
                        (nome.clone(), "***".to_string())
                    } else {
                        (nome.clone(), valor_redigido(valor, &self.secrets))
                    }
                })
                .collect()
        });
        let body = self
            .body
            .as_ref()
            .map(|texto| valor_redigido(texto, &self.secrets));
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &url_debug_segura(&self.url, &self.secrets))
            .field("headers", &headers)
            .field("form", &form)
            .field("body", &body)
            .finish()
    }
}

/// Resposta bruta de um [`HttpClient`] (corpo textual limitado pelo transporte).
///
/// O `Debug` é redigido: nunca imprime o corpo da resposta nem valores de
/// cabeçalhos sensíveis (`Set-Cookie`, `Authorization`, tokens etc.); a URL
/// final é reduzida a origem + caminho.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub final_url: Option<String>,
    pub hops: u32,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(nome, valor)| {
                if campo_sensivel(nome) || !cabecalho_resposta_seguro_para_debug(nome) {
                    (nome.clone(), "***".to_string())
                } else {
                    (nome.clone(), valor.clone())
                }
            })
            .collect();
        let final_url = self.final_url.as_deref().map(|url| {
            parse_url(url)
                .map(|partes| {
                    let path = if partes.path.is_empty() {
                        "/"
                    } else {
                        &partes.path
                    };
                    format!("{}{}", partes.origin(), path)
                })
                .unwrap_or_else(|| "invalid-url".to_string())
        });
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &headers)
            .field("body_len", &self.body.len())
            .field("final_url", &final_url)
            .field("hops", &self.hops)
            .finish()
    }
}

impl HttpResponse {
    /// Constrói uma resposta sintética/transportada.
    pub fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            final_url: None,
            hops: 0,
        }
    }

    /// Lê um cabeçalho pelo nome (insensível à caixa).
    pub fn header(&self, nome: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(chave, _)| chave.eq_ignore_ascii_case(nome))
            .map(|(_, valor)| valor.as_str())
    }

    /// Todas as ocorrências de um cabeçalho pelo nome (insensível à caixa).
    pub fn headers_all(&self, nome: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(chave, _)| chave.eq_ignore_ascii_case(nome))
            .map(|(_, valor)| valor.as_str())
            .collect()
    }

    /// Valores de todos os cabeçalhos `Set-Cookie` recebidos.
    pub fn set_cookie_headers(&self) -> Vec<String> {
        self.headers_all("set-cookie")
            .into_iter()
            .map(str::to_string)
            .collect()
    }

    /// `true` para status 2xx.
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Códigos estáveis de erro de transporte (sem estado externo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportErrorCode {
    InvalidUrl,
    InsecureTransport,
    HostNotAllowed,
    RedirectBlocked,
    RedirectInvalid,
    TooManyRedirects,
    Timeout,
    NetworkError,
    ResponseTooLarge,
    TlsError,
    TransportError,
}

impl fmt::Display for TransportErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TransportErrorCode {
    /// Código estável em maiúsculas (mesmos nomes do transporte do Senda).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidUrl => "INVALID_URL",
            Self::InsecureTransport => "INSECURE_TRANSPORT",
            Self::HostNotAllowed => "HOST_NOT_ALLOWED",
            Self::RedirectBlocked => "REDIRECT_BLOCKED",
            Self::RedirectInvalid => "REDIRECT_INVALID",
            Self::TooManyRedirects => "TOO_MANY_REDIRECTS",
            Self::Timeout => "TIMEOUT",
            Self::NetworkError => "NETWORK_ERROR",
            Self::ResponseTooLarge => "RESPONSE_TOO_LARGE",
            Self::TlsError => "TLS_ERROR",
            Self::TransportError => "TRANSPORT_ERROR",
        }
    }
}

/// Erro de transporte sanitizado (nunca carrega segredos).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Falha de transporte ({codigo}): {mensagem}")]
pub struct TransportError {
    pub codigo: TransportErrorCode,
    pub mensagem: String,
}

impl TransportError {
    /// Cria um erro com mensagem já considerada pública.
    pub fn new(codigo: TransportErrorCode, mensagem: impl Into<String>) -> Self {
        Self {
            codigo,
            mensagem: crate::text::collapse_whitespace(&mensagem.into(), 300),
        }
    }

    /// Redige segredos por valor exato na mensagem.
    pub fn redigir(mut self, segredos: &[&str]) -> Self {
        self.mensagem = redact_secrets(&self.mensagem, segredos);
        self
    }
}

/// Cliente HTTP síncrono usado pelas integrações somente leitura.
///
/// O transporte concreto deste crate é [`ConcreteHttpClient`]; testes também
/// podem injetar implementações sintéticas em memória. Contrato para qualquer
/// implementação: exigir HTTPS e allowlist oficial de hosts (inclusive após
/// redirecionamentos), impor timeouts e limite de bytes, não persistir
/// segredos, não registrar a chave de acesso em log/telemetria e preservar
/// cookies de sessão em memória conforme o fluxo de consulta do portal.
pub trait HttpClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;

    /// Executa apenas um salto HTTP sem seguir redirecionamentos `3xx`,
    /// preservando `Location` e `Set-Cookie` para validação pré-salto pelo
    /// chamador (ex.: guarda somente leitura do eproc TJRS).
    fn execute_no_redirect(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute(request)
    }

    /// Informa se o transporte apresenta certificado cliente mTLS (A1).
    fn has_client_identity(&self) -> bool {
        false
    }

    /// Indica se o transporte autoriza envio de mTLS (certificado cliente A1)
    /// para uma origem exata (`esquema://host[:porta]`).
    ///
    /// Retorna `None` quando o cliente não impõe uma lista explícita por
    /// origem (cabendo ao chamador aplicar a política do portal).
    fn allows_mtls_origin(&self, _origin: &str) -> Option<bool> {
        None
    }

    /// Identificador curto do transporte para proveniência (padrão: `injected`).
    fn transport_id(&self) -> &str {
        "injected"
    }
}

/// Componentes mínimos de uma URL absoluta (sem decodificação de path/query).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts {
    pub scheme: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
    pub query: Option<String>,
    pub fragment: Option<String>,
}

impl UrlParts {
    /// `true` quando o esquema é `https`.
    pub fn is_https(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("https")
    }

    /// `true` quando o host é `jus.br` ou subdomínio oficial.
    pub fn is_https_jus_br(&self) -> bool {
        let host = self.host.to_ascii_lowercase();
        self.is_https() && (host == "jus.br" || host.ends_with(".jus.br"))
    }

    /// Origem normalizada (`esquema://host[:porta]`), omitindo porta padrão.
    pub fn origin(&self) -> String {
        let porta = match (self.scheme.as_str(), self.port) {
            ("https", Some(443)) | ("http", Some(80)) => None,
            (_, Some(valor)) => Some(valor),
            _ => None,
        };
        match porta {
            Some(valor) => format!("{}://{}:{}", self.scheme, self.host, valor),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }

    /// Recompõe a URL a partir das partes.
    pub fn to_url_string(&self) -> String {
        let mut texto = format!("{}://", self.scheme);
        if let Some(usuario) = &self.username {
            texto.push_str(usuario);
            if let Some(senha) = &self.password {
                texto.push(':');
                texto.push_str(senha);
            }
            texto.push('@');
        }
        texto.push_str(&self.host);
        if let Some(porta) = self.port {
            let padrao =
                (self.scheme == "https" && porta == 443) || (self.scheme == "http" && porta == 80);
            if !padrao {
                texto.push(':');
                texto.push_str(&porta.to_string());
            }
        }
        texto.push_str(&self.path);
        if let Some(query) = &self.query {
            texto.push('?');
            texto.push_str(query);
        }
        if let Some(fragmento) = &self.fragment {
            texto.push('#');
            texto.push_str(fragmento);
        }
        texto
    }
}

/// Analisa uma URL absoluta simples (http/https ou outro esquema válido).
/// Devolve `None` para entradas inválidas, com espaços/controle ou host vazio.
pub fn parse_url(entrada: &str) -> Option<UrlParts> {
    if entrada.is_empty() || entrada.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (scheme_bruto, resto) = entrada.split_once("://")?;
    if scheme_bruto.is_empty()
        || !scheme_bruto
            .chars()
            .next()
            .map(|c| c.is_ascii_alphabetic())
            .unwrap_or(false)
        || !scheme_bruto
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    {
        return None;
    }
    let scheme = scheme_bruto.to_ascii_lowercase();

    let (sem_fragmento, fragment) = match resto.split_once('#') {
        Some((antes, depois)) => (antes, Some(depois.to_string())),
        None => (resto, None),
    };
    let (autoridade_e_path, query) = match sem_fragmento.split_once('?') {
        Some((antes, depois)) => (antes, Some(depois.to_string())),
        None => (sem_fragmento, None),
    };
    let (autoridade, path) = match autoridade_e_path.find('/') {
        Some(indice) => {
            let (a, p) = autoridade_e_path.split_at(indice);
            (a, p.to_string())
        }
        None => (autoridade_e_path, "/".to_string()),
    };
    if autoridade.is_empty() {
        return None;
    }

    let (username, password, hostport) = match autoridade.rsplit_once('@') {
        Some((userinfo, hostport)) => {
            let (usuario, senha) = match userinfo.split_once(':') {
                Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                None => (Some(userinfo.to_string()), None),
            };
            (usuario, senha, hostport)
        }
        None => (None, None, autoridade),
    };
    if hostport.is_empty() {
        return None;
    }

    let (host, port) = if let Some(sem_abre) = hostport.strip_prefix('[') {
        let fechamento = sem_abre.find(']')?;
        let host = format!("[{}]", &sem_abre[..fechamento]);
        let resto_porta = &sem_abre[fechamento + 1..];
        let port = if resto_porta.is_empty() {
            None
        } else {
            let bruto = resto_porta.strip_prefix(':')?;
            Some(bruto.parse::<u16>().ok()?)
        };
        (host.to_ascii_lowercase(), port)
    } else if let Some((h, p)) = hostport.split_once(':') {
        if p.is_empty() || h.is_empty() {
            return None;
        }
        let port = p.parse::<u16>().ok()?;
        (h.to_ascii_lowercase(), Some(port))
    } else {
        (hostport.to_ascii_lowercase(), None)
    };
    if host.is_empty()
        || !host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '[' | ']' | ':'))
    {
        return None;
    }

    Some(UrlParts {
        scheme,
        username,
        password,
        host,
        port,
        path,
        query,
        fragment,
    })
}

fn has_url_scheme(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Resolve `relativa` contra `base` conforme RFC 3986 §5.2.2 (suficiente para
/// ações de formulário e links relativos de portais), removendo `#fragment` e
/// normalizando segmentos `.` e `..`.
pub fn resolve_url(base: &str, relativa: &str) -> Option<String> {
    if has_url_scheme(relativa) {
        let sem_fragmento = relativa
            .split_once('#')
            .map_or(relativa, |(antes, _)| antes);
        return parse_url(sem_fragmento).map(|url| url.to_url_string());
    }
    let base = parse_url(base)?;
    let sem_fragmento = relativa
        .split_once('#')
        .map_or(relativa, |(antes, _)| antes);
    if sem_fragmento.starts_with("//") {
        let composta = format!("{}:{}", base.scheme, sem_fragmento);
        return parse_url(&composta).map(|url| url.to_url_string());
    }
    let (path_rel, query_rel) = match sem_fragmento.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (sem_fragmento, None),
    };
    let (caminho, query) = if path_rel.is_empty() {
        (
            base.path.clone(),
            query_rel.map(str::to_string).or_else(|| base.query.clone()),
        )
    } else {
        let caminho = if path_rel.starts_with('/') {
            normalizar_caminho(path_rel)
        } else {
            let diretorio = match base.path.rfind('/') {
                Some(indice) => &base.path[..=indice],
                None => "/",
            };
            normalizar_caminho(&format!("{diretorio}{path_rel}"))
        };
        (caminho, query_rel.map(str::to_string))
    };
    let origem = base.origin();
    let mut composta = format!("{origem}{caminho}");
    if let Some(q) = query {
        composta.push('?');
        composta.push_str(&q);
    }
    parse_url(&composta).map(|url| url.to_url_string())
}

fn normalizar_caminho(caminho: &str) -> String {
    let mut segmentos: Vec<&str> = Vec::new();
    let absoluto = caminho.starts_with('/');
    for segmento in caminho.split('/') {
        match segmento {
            "" | "." => {}
            ".." => {
                segmentos.pop();
            }
            outro => segmentos.push(outro),
        }
    }
    let mut resultado = if absoluto {
        "/".to_string()
    } else {
        String::new()
    };
    resultado.push_str(&segmentos.join("/"));
    if caminho.ends_with('/') && !resultado.ends_with('/') {
        resultado.push('/');
    }
    resultado
}

/// Codifica um componente conforme RFC 3986 (não deixa `!*'()` livres).
pub fn percent_encode_component(valor: &str) -> String {
    let mut saida = String::with_capacity(valor.len());
    for byte in valor.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '~') {
            saida.push(c);
        } else {
            saida.push_str(&format!("%{byte:02X}"));
        }
    }
    saida
}

/// Codificação equivalente a `encodeURIComponent` do JavaScript, usada para
/// localizar segredos em URLs antes da redação.
pub fn encode_uri_component(valor: &str) -> String {
    let mut saida = String::with_capacity(valor.len());
    for byte in valor.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric()
            || matches!(c, '-' | '_' | '.' | '!' | '~' | '*' | '\'' | '(' | ')')
        {
            saida.push(c);
        } else {
            saida.push_str(&format!("%{byte:02X}"));
        }
    }
    saida
}

/// Codificação de `application/x-www-form-urlencoded`/`URLSearchParams`
/// (espaço vira `+`; `*`, `-`, `.`, `_` ficam livres).
pub fn form_encode_component(valor: &str) -> String {
    let mut saida = String::with_capacity(valor.len());
    for byte in valor.as_bytes() {
        let c = *byte as char;
        if c.is_ascii_alphanumeric() || matches!(c, '*' | '-' | '.' | '_') {
            saida.push(c);
        } else if c == ' ' {
            saida.push('+');
        } else {
            saida.push_str(&format!("%{byte:02X}"));
        }
    }
    saida
}

/// Serializa pares de query no formato `URLSearchParams` (ordem preservada).
pub fn encode_query_pairs(pares: &[(&str, &str)]) -> String {
    pares
        .iter()
        .map(|(chave, valor)| {
            format!(
                "{}={}",
                form_encode_component(chave),
                form_encode_component(valor)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Serializa campos de formulário no formato `application/x-www-form-urlencoded`.
pub fn encode_form_pairs(pares: &[(String, String)]) -> String {
    pares
        .iter()
        .map(|(chave, valor)| {
            format!(
                "{}={}",
                form_encode_component(chave),
                form_encode_component(valor)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Normaliza uma allowlist de hosts/origens para um conjunto de hostnames.
pub fn normalize_allowlist(entradas: &[String]) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    for entrada in entradas {
        let bruto = entrada.trim();
        if bruto.is_empty() {
            continue;
        }
        if bruto.contains("://") {
            if let Some(url) = parse_url(bruto) {
                hosts.insert(url.host);
            }
            continue;
        }
        let sem_path = bruto.split('/').next().unwrap_or("");
        let sem_porta = if sem_path.starts_with('[') {
            sem_path
                .split(']')
                .next()
                .map(|h| format!("{h}]"))
                .unwrap_or_default()
        } else {
            sem_path.split(':').next().unwrap_or("").to_string()
        };
        let host = sem_porta.trim().to_ascii_lowercase();
        if !host.is_empty() {
            hosts.insert(host);
        }
    }
    hosts
}

/// `true` quando `host` é igual a um item da allowlist ou subdomínio dele.
pub fn host_is_allowed(host: &str, allowlist: &BTreeSet<String>) -> bool {
    if allowlist.is_empty() {
        return false;
    }
    let host = host.trim().to_ascii_lowercase();
    allowlist
        .iter()
        .any(|permitido| host == *permitido || host.ends_with(&format!(".{permitido}")))
}

/// Valida uma URL de consulta: HTTPS obrigatório, sem credenciais embutidas e
/// host na allowlist (falha fechada quando a allowlist está vazia).
pub fn validate_https_url_against_allowlist(
    url: &str,
    allowlist: &BTreeSet<String>,
) -> Result<UrlParts, TransportError> {
    let partes = parse_url(url).ok_or_else(|| {
        TransportError::new(TransportErrorCode::InvalidUrl, "URL de consulta inválida.")
    })?;
    if !partes.is_https() {
        return Err(TransportError::new(
            TransportErrorCode::InsecureTransport,
            "A consulta exige HTTPS; transporte inseguro bloqueado.",
        ));
    }
    if partes.username.is_some() || partes.password.is_some() {
        return Err(TransportError::new(
            TransportErrorCode::InvalidUrl,
            "URL de consulta com credenciais embutidas foi bloqueada.",
        ));
    }
    if !host_is_allowed(&partes.host, allowlist) {
        return Err(TransportError::new(
            TransportErrorCode::HostNotAllowed,
            format!(
                "Host {} não pertence à allowlist do portal e foi bloqueado.",
                partes.host
            ),
        ));
    }
    Ok(partes)
}

/// Cookie jar simples em memória por host, útil para a sessão de consulta
/// pública do eproc (nunca persistido; nunca inclui segredos em log).
#[derive(Default)]
pub struct CookieJar {
    por_host: BTreeMap<String, BTreeMap<String, String>>,
}

impl fmt::Debug for CookieJar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hosts: Vec<(&str, Vec<&str>)> = self
            .por_host
            .iter()
            .map(|(host, cookies)| {
                (
                    host.as_str(),
                    cookies.keys().map(String::as_str).collect::<Vec<_>>(),
                )
            })
            .collect();
        f.debug_struct("CookieJar").field("hosts", &hosts).finish()
    }
}

impl CookieJar {
    /// Cria um jar vazio.
    pub fn new() -> Self {
        Self::default()
    }

    /// Armazena cookies de uma resposta `Set-Cookie` (lista simples de valores).
    pub fn store_from_set_cookie(&mut self, host: &str, set_cookies: &[String]) {
        let chave = host.trim().to_ascii_lowercase();
        let cookies = self.por_host.entry(chave.clone()).or_default();
        for bruto in set_cookies {
            let par = bruto.split(';').next().unwrap_or("").trim();
            let Some((nome, valor)) = par.split_once('=') else {
                continue;
            };
            let nome = nome.trim();
            if nome.is_empty() {
                continue;
            }
            let minusculo = bruto.to_ascii_lowercase();
            if minusculo.contains("max-age=0") || minusculo.contains("expires=thu, 01 jan 1970") {
                cookies.remove(nome);
            } else {
                cookies.insert(nome.to_string(), valor.trim().to_string());
            }
        }
        if cookies.is_empty() {
            self.por_host.remove(&chave);
        }
    }

    /// Cabeçalho `Cookie` para o host, se houver cookies.
    pub fn cookie_header(&self, host: &str) -> Option<String> {
        let cookies = self.por_host.get(&host.trim().to_ascii_lowercase())?;
        if cookies.is_empty() {
            return None;
        }
        Some(
            cookies
                .iter()
                .map(|(nome, valor)| format!("{nome}={valor}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    /// Valores dos cookies armazenados para o host (uso interno de redação).
    pub(crate) fn cookie_values(&self, host: &str) -> Vec<String> {
        self.por_host
            .get(&host.trim().to_ascii_lowercase())
            .map(|cookies| cookies.values().cloned().collect())
            .unwrap_or_default()
    }
}

/// Códigos HTTP transitórios que admitem retentativa controlada (mesma lista
/// seletiva do Senda para APIs CNJ: nunca 400/401/403/404/422/501/505).
pub fn is_transient_http_status(status: u16) -> bool {
    matches!(status, 429 | 500 | 502 | 503 | 504 | 520..=524)
}

/// Converte `Retry-After` (segundos decimais ou data HTTP RFC 7231) em
/// milissegundos, limitado a `max_ms`. Devolve `None` quando ausente/inválido.
pub fn parse_retry_after_ms(valor: &str, now_unix_ms: u64, max_ms: u64) -> Option<u64> {
    let bruto = valor.trim();
    if bruto.is_empty() {
        return None;
    }
    if let Ok(segundos) = bruto.parse::<f64>() {
        if segundos.is_finite() && segundos >= 0.0 {
            let limite = max_ms as f64 / 1000.0;
            if segundos >= limite {
                return Some(max_ms);
            }
            let ms = (segundos * 1000.0).round();
            return Some((ms as u64).min(max_ms));
        }
        return None;
    }
    let instante = httpdate::parse_http_date(bruto).ok()?;
    let ms_data = instante.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64;
    Some(ms_data.saturating_sub(now_unix_ms).min(max_ms))
}

fn agora_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Instante atual em milissegundos Unix (para interpretar `Retry-After` em data).
pub fn current_unix_ms() -> u64 {
    agora_unix_ms()
}

/// Converte `Retry-After` em segundos inteiros (arredondando para cima),
/// limitado por `max_ms`; `None` para ausente/inválido ou zero.
pub fn parse_retry_after_seconds(valor: &str, now_unix_ms: u64, max_ms: u64) -> Option<u64> {
    let ms = parse_retry_after_ms(valor, now_unix_ms, max_ms)?;
    (ms > 0).then(|| ms.div_ceil(1_000))
}

/// Timeout padrão de conexão do cliente concreto.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Timeout padrão de leitura (cabeçalhos/corpo) do cliente concreto.
pub const DEFAULT_HTTP_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Timeout padrão de escrita do cliente concreto.
pub const DEFAULT_HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Teto total por chamada (inclui retentativas de rede/redirecionamentos).
pub const DEFAULT_HTTP_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
/// Limite padrão de bytes do corpo textual (2 MiB, igual ao transporte eproc).
pub const DEFAULT_HTTP_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Limite padrão de redirecionamentos controlados hop-a-hop.
pub const DEFAULT_HTTP_MAX_REDIRECTS: u32 = 5;
/// Retentativas padrão para falhas transitórias (429/5xx/transporte).
pub const DEFAULT_HTTP_MAX_RETRIES: u32 = 2;
/// Backoff exponencial inicial (milissegundos).
pub const DEFAULT_HTTP_RETRY_BASE_DELAY: Duration = Duration::from_millis(2_000);
/// Teto do backoff e do `Retry-After` respeitado.
pub const DEFAULT_HTTP_RETRY_MAX_DELAY: Duration = Duration::from_secs(15);
/// Piso de espera quando o servidor envia `Retry-After` válido.
pub const DEFAULT_HTTP_RETRY_MIN_DELAY: Duration = Duration::from_secs(1);
/// User-Agent padrão das consultas públicas do crate.
pub const DEFAULT_HTTP_USER_AGENT: &str = "ATRIUM/1.0 (+monitoramento-judicial-readonly)";

/// Configuração do [`ConcreteHttpClient`].
///
/// `allowlist` é obrigatória e fail-closed (vazia bloqueia todo host). TLS é o
/// padrão com verificação de certificado via raízes Mozilla (`webpki-roots`).
/// Quando `a1_identity` está configurada, o cliente apresenta o certificado A1
/// no handshake TLS (mTLS); mantenha na allowlist apenas origens confiáveis
/// destinadas a receber essa identidade.
/// `allow_insecure_loopback` só deve ser ligado em testes/configuração local
/// explícita: libera `http://127.0.0.1[:porta]` (e somente esse host) para o
/// servidor sintético; nenhum outro host HTTP é aceito.
#[derive(Clone)]
pub struct ConcreteHttpConfig {
    pub allowlist: Vec<String>,
    pub allow_insecure_loopback: bool,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub total_timeout: Duration,
    pub max_body_bytes: usize,
    pub max_redirects: u32,
    pub max_retries: u32,
    pub retry_base_delay: Duration,
    pub retry_max_delay: Duration,
    pub retry_min_delay: Duration,
    /// Permite retentar também `POST` (somente consultas read-only idempotentes).
    pub retry_post: bool,
    /// Envia/armazena cookies em memória por host via [`CookieJar`].
    pub automatic_cookies: bool,
    pub user_agent: String,
    /// Identidade cliente A1 opcional (mTLS) mantida somente em memória.
    pub a1_identity: Option<Arc<A1Identity>>,
    /// Origens HTTPS exatas (`esquema://host[:porta]`) explicitamente autorizadas
    /// a receber o certificado cliente A1 (mTLS). Quando vazia, mantém o
    /// comportamento padrão fail-closed (bloqueia redirect cross-origin com mTLS).
    pub mtls_allowed_origins: Vec<String>,
    /// Âncoras CA raiz explícitas apenas para testes locais em `127.0.0.1`.
    test_root_certs_der: Vec<Vec<u8>>,
    /// Proxy HTTP(S) de egresso explícito e opt-in (ex.: saída por IP brasileiro
    /// via `ATRIUM_JUDICIAL_EGRESS_PROXY`). Por padrão é `None` (fail-closed,
    /// ignorando `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` do ambiente). Nunca é
    /// aplicado a destinos loopback literais (`127.0.0.1`/`[::1]`).
    pub egress_proxy_url: Option<String>,
}

/// Variável de ambiente dedicada para proxy HTTP(S) de egresso judicial opt-in.
pub const EGRESS_PROXY_ENV: &str = "ATRIUM_JUDICIAL_EGRESS_PROXY";

/// Detecta respostas HTTP `403` características de bloqueio geográfico ou WAF
/// (CloudFront, AWS ELB/WAF, Cloudflare).
pub fn is_geo_or_waf_blocked_403(response: &HttpResponse) -> bool {
    if response.status != 403 {
        return false;
    }
    let snippet_end = response
        .body
        .char_indices()
        .nth(2048)
        .map(|(idx, _)| idx)
        .unwrap_or(response.body.len());
    let body_lower = response.body[..snippet_end].to_ascii_lowercase();
    let explicit_geo_block = body_lower.contains("block access from your country")
        || body_lower.contains("configured to block access");

    let content_type = response
        .header("content-type")
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_json = content_type == "application/json"
        || content_type == "application/problem+json"
        || content_type.ends_with("+json");
    if is_json {
        return explicit_geo_block;
    }

    if explicit_geo_block {
        return true;
    }

    let server = response.header("server").unwrap_or("").to_ascii_lowercase();
    if server.contains("cloudfront") || server.contains("awselb") {
        return true;
    }

    let x_cache = response
        .header("x-cache")
        .unwrap_or("")
        .to_ascii_lowercase();
    if x_cache.contains("error from cloudfront") {
        return body_lower.contains("generated by cloudfront")
            || body_lower.contains("request blocked")
            || body_lower.contains("cloudfront");
    }

    if response.header("cf-ray").is_some() {
        return body_lower.contains("attention required")
            || body_lower.contains("access denied")
            || body_lower.contains("error 1020")
            || body_lower.contains("sorry, you have been blocked")
            || body_lower.contains("cloudflare");
    }

    body_lower.contains("generated by cloudfront") || body_lower.contains("cloudfront")
}

impl PartialEq for ConcreteHttpConfig {
    fn eq(&self, other: &Self) -> bool {
        let same_identity = match (&self.a1_identity, &other.a1_identity) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        self.allowlist == other.allowlist
            && self.allow_insecure_loopback == other.allow_insecure_loopback
            && self.connect_timeout == other.connect_timeout
            && self.read_timeout == other.read_timeout
            && self.write_timeout == other.write_timeout
            && self.total_timeout == other.total_timeout
            && self.max_body_bytes == other.max_body_bytes
            && self.max_redirects == other.max_redirects
            && self.max_retries == other.max_retries
            && self.retry_base_delay == other.retry_base_delay
            && self.retry_max_delay == other.retry_max_delay
            && self.retry_min_delay == other.retry_min_delay
            && self.retry_post == other.retry_post
            && self.automatic_cookies == other.automatic_cookies
            && self.user_agent == other.user_agent
            && same_identity
            && self.mtls_allowed_origins == other.mtls_allowed_origins
            && self.test_root_certs_der == other.test_root_certs_der
            && self.egress_proxy_url == other.egress_proxy_url
    }
}

impl Eq for ConcreteHttpConfig {}

impl Default for ConcreteHttpConfig {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            allow_insecure_loopback: false,
            connect_timeout: DEFAULT_HTTP_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_HTTP_READ_TIMEOUT,
            write_timeout: DEFAULT_HTTP_WRITE_TIMEOUT,
            total_timeout: DEFAULT_HTTP_TOTAL_TIMEOUT,
            max_body_bytes: DEFAULT_HTTP_MAX_BODY_BYTES,
            max_redirects: DEFAULT_HTTP_MAX_REDIRECTS,
            max_retries: DEFAULT_HTTP_MAX_RETRIES,
            retry_base_delay: DEFAULT_HTTP_RETRY_BASE_DELAY,
            retry_max_delay: DEFAULT_HTTP_RETRY_MAX_DELAY,
            retry_min_delay: DEFAULT_HTTP_RETRY_MIN_DELAY,
            retry_post: false,
            automatic_cookies: true,
            user_agent: DEFAULT_HTTP_USER_AGENT.to_string(),
            a1_identity: None,
            mtls_allowed_origins: Vec::new(),
            test_root_certs_der: Vec::new(),
            egress_proxy_url: None,
        }
    }
}

impl fmt::Debug for ConcreteHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcreteHttpConfig")
            .field("allowlist", &self.allowlist)
            .field("allow_insecure_loopback", &self.allow_insecure_loopback)
            .field("connect_timeout", &self.connect_timeout)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("total_timeout", &self.total_timeout)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_redirects", &self.max_redirects)
            .field("max_retries", &self.max_retries)
            .field("retry_base_delay", &self.retry_base_delay)
            .field("retry_max_delay", &self.retry_max_delay)
            .field("retry_min_delay", &self.retry_min_delay)
            .field("retry_post", &self.retry_post)
            .field("automatic_cookies", &self.automatic_cookies)
            .field("user_agent", &self.user_agent)
            .field(
                "a1_identity",
                &self.a1_identity.as_ref().map(|id| id.metadata()),
            )
            .field("mtls_allowed_origins", &self.mtls_allowed_origins)
            .field("test_root_certs_count", &self.test_root_certs_der.len())
            .field(
                "egress_proxy_url",
                &self.egress_proxy_url.as_ref().map(|_| "<redigido>"),
            )
            .finish()
    }
}

impl ConcreteHttpConfig {
    /// Cria configuração segura com allowlist de hosts e TLS obrigatório.
    pub fn with_allowlist<I, S>(mut self, hosts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowlist = hosts.into_iter().map(Into::into).collect();
        self
    }

    /// Configura identidade cliente A1 (mTLS) mantida somente em memória.
    ///
    /// A allowlist deve conter apenas as origens autorizadas a receber o
    /// certificado cliente.
    pub fn with_a1_identity(mut self, identity: Arc<A1Identity>) -> Self {
        self.a1_identity = Some(identity);
        self
    }

    /// Restringe o envio do certificado cliente A1 (mTLS) a origens HTTPS exatas
    /// (`esquema://host[:porta]`), sem curingas nem correspondência de subdomínio.
    /// Quando configurada, permite redirecionamento cross-origin controlado apenas
    /// entre origens presentes nesta lista (preservando isolamento de cookies e
    /// remoção de cabeçalhos sensíveis).
    pub fn with_mtls_allowed_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.mtls_allowed_origins = origins.into_iter().map(Into::into).collect();
        self
    }

    /// Liga HTTP loopback explícito (`127.0.0.1`) para testes sintéticos.
    pub fn allow_loopback_http_for_tests(mut self) -> Self {
        self.allow_insecure_loopback = true;
        self
    }

    /// Define âncoras CA raiz explícitas (DER) somente para testes locais de
    /// TLS/mTLS em `127.0.0.1`, preservando verificação estrita do servidor.
    pub fn with_custom_root_certs_for_tests(mut self, roots_der: Vec<Vec<u8>>) -> Self {
        self.test_root_certs_der = roots_der;
        self
    }

    /// Configura proxy HTTP(S) de egresso explícito e opt-in.
    ///
    /// Deve iniciar com `http://` ou `https://`. Nunca é aplicado a destinos
    /// loopback literais (`127.0.0.1`/`[::1]`) nem ao sidecar.
    pub fn with_egress_proxy(mut self, proxy_url: impl Into<String>) -> Self {
        let trimmed = proxy_url.into().trim().to_string();
        self.egress_proxy_url = (!trimmed.is_empty()).then_some(trimmed);
        self
    }

    /// Lê `ATRIUM_JUDICIAL_EGRESS_PROXY` do ambiente (opt-in explícito),
    /// continuando a ignorar `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`.
    pub fn with_egress_proxy_from_env(mut self) -> Self {
        if let Ok(raw) = std::env::var(EGRESS_PROXY_ENV) {
            let trimmed = raw.trim().to_string();
            if !trimmed.is_empty() {
                self.egress_proxy_url = Some(trimmed);
            }
        }
        self
    }
}

/// Cliente HTTP(S) concreto, síncrono e somente leitura.
///
/// Implementa TLS via `ureq` + `rustls` com provider criptográfico pure-Rust
/// (`rustls-rustcrypto`) e raízes Mozilla (com suporte opcional a mTLS via
/// [`A1Identity`]); não usa OpenSSL, `native-tls` nem compilação C.
/// Redirecionamentos são seguidos manualmente, validando cada salto contra
/// HTTPS/allowlist, sem downgrade de esquema. O `Debug` nunca imprime valores
/// de cookies, chave privada ou segredos.
pub struct ConcreteHttpClient {
    agent: Option<ureq::Agent>,
    init_error: Option<TransportError>,
    config: ConcreteHttpConfig,
    allowlist: BTreeSet<String>,
    mtls_allowed_origins: BTreeSet<String>,
    cookies: Mutex<CookieJar>,
}

fn normalize_mtls_origins(origins: &[String]) -> Result<BTreeSet<String>, TransportError> {
    let mut normalized = BTreeSet::new();
    for raw in origins {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Origem mTLS vazia não é permitida.",
            ));
        }
        if trimmed.contains('*') {
            return Err(erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Curinga não é permitido na allowlist de origens mTLS.",
            ));
        }
        let parts = parse_url(trimmed).ok_or_else(|| {
            erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Origem mTLS inválida na configuração do cliente HTTP.",
            )
        })?;
        if !parts.is_https() {
            return Err(erro_estatico(
                TransportErrorCode::InsecureTransport,
                "Origens mTLS exigem HTTPS.",
            ));
        }
        if parts.username.is_some() || parts.password.is_some() {
            return Err(erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Origem mTLS com credenciais embutidas foi bloqueada.",
            ));
        }
        if parts.path != "/" && !parts.path.is_empty()
            || parts.query.is_some()
            || parts.fragment.is_some()
        {
            return Err(erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Origem mTLS deve conter apenas esquema, host e porta opcional.",
            ));
        }
        normalized.insert(parts.origin());
    }
    Ok(normalized)
}

impl fmt::Debug for ConcreteHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcreteHttpClient")
            .field("config", &self.config)
            .field("allowlist_size", &self.allowlist.len())
            .field("automatic_cookies", &self.config.automatic_cookies)
            .field("has_client_identity", &self.config.a1_identity.is_some())
            .finish_non_exhaustive()
    }
}

fn erro_estatico(codigo: TransportErrorCode, mensagem: &str) -> TransportError {
    TransportError::new(codigo, mensagem)
}

fn redigir_erro_transporte(erro: TransportError, segredos: &[String]) -> TransportError {
    let refs: Vec<&str> = segredos.iter().map(String::as_str).collect();
    erro.redigir(&refs)
}

fn mapear_erro_ureq(erro: ureq::Error) -> TransportError {
    match erro {
        ureq::Error::StatusCode(status) => TransportError::new(
            TransportErrorCode::TransportError,
            format!("O servidor respondeu HTTP {status}."),
        ),
        ureq::Error::Timeout(_) => erro_estatico(
            TransportErrorCode::Timeout,
            "Tempo limite excedido na consulta HTTP.",
        ),
        ureq::Error::Io(io_err) => {
            if io_err
                .get_ref()
                .is_some_and(|inner| inner.is::<rustls::Error>())
            {
                erro_estatico(
                    TransportErrorCode::TlsError,
                    "Falha de TLS/certificado ao consultar o endpoint.",
                )
            } else if io_err.kind() == std::io::ErrorKind::PermissionDenied {
                TransportError::new(
                    TransportErrorCode::HostNotAllowed,
                    io_err.to_string(),
                )
            } else {
                erro_estatico(
                    TransportErrorCode::NetworkError,
                    "Falha de rede ao consultar o endpoint.",
                )
            }
        }
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed | ureq::Error::Protocol(_) => {
            erro_estatico(
                TransportErrorCode::NetworkError,
                "Falha de rede ao consultar o endpoint.",
            )
        }
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) | ureq::Error::Pem(_) => erro_estatico(
            TransportErrorCode::TlsError,
            "Falha de TLS/certificado ao consultar o endpoint.",
        ),
        ureq::Error::BodyExceedsLimit(_) => erro_estatico(
            TransportErrorCode::ResponseTooLarge,
            "A resposta excede o limite de tamanho configurado.",
        ),
        ureq::Error::TooManyRedirects => erro_estatico(
            TransportErrorCode::TooManyRedirects,
            "Redirecionamentos excessivos na consulta.",
        ),
        ureq::Error::BadUri(_) | ureq::Error::Http(_) => erro_estatico(
            TransportErrorCode::InvalidUrl,
            "URL ou cabeçalhos inválidos para a consulta HTTP.",
        ),
        ureq::Error::RedirectFailed | ureq::Error::InvalidProxyUrl => erro_estatico(
            TransportErrorCode::TransportError,
            "Falha de transporte na consulta HTTP.",
        ),
        _ => erro_estatico(
            TransportErrorCode::TransportError,
            "Falha de transporte na consulta HTTP.",
        ),
    }
}

fn cabecalho_seguro_cross_origin(nome: &str) -> bool {
    matches!(
        nome.to_ascii_lowercase().as_str(),
        "accept"
            | "accept-language"
            | "accept-encoding"
            | "user-agent"
            | "cache-control"
            | "pragma"
    )
}

fn texto_contem_segredo(valor: &str, segredos: &[String]) -> bool {
    if segredos.is_empty() {
        return false;
    }
    let referencias: Vec<&str> = segredos.iter().map(String::as_str).collect();
    redact_secrets(valor, &referencias) != valor
}

/// Resolve `Location` de redirecionamento conforme RFC 3986 §5.2.2
/// (caminho relativo sem `?` não herda a query da URL anterior).
pub(crate) fn resolve_redirect_url(base: &str, location: &str) -> Option<String> {
    resolver_redirecionamento(base, location)
}

fn resolver_redirecionamento(base: &str, location: &str) -> Option<String> {
    let bruto = location.trim();
    if bruto.is_empty() {
        return None;
    }
    if bruto.contains("://") {
        let mut partes = parse_url(bruto)?;
        partes.fragment = None;
        return Some(partes.to_url_string());
    }
    let base = parse_url(base)?;
    if let Some(sem_esquema) = bruto.strip_prefix("//") {
        let composta = format!("{}://{}", base.scheme, sem_esquema);
        let mut partes = parse_url(&composta)?;
        partes.fragment = None;
        return Some(partes.to_url_string());
    }
    let sem_fragmento = bruto.split_once('#').map(|(a, _)| a).unwrap_or(bruto);
    let (path_rel, query_rel) = match sem_fragmento.split_once('?') {
        Some((p, q)) => (p, Some(q.to_string())),
        None => (sem_fragmento, None),
    };
    let path = if path_rel.is_empty() {
        base.path.clone()
    } else if path_rel.starts_with('/') {
        normalizar_caminho(path_rel)
    } else {
        let diretorio = match base.path.rfind('/') {
            Some(indice) => &base.path[..=indice],
            None => "/",
        };
        normalizar_caminho(&format!("{diretorio}{path_rel}"))
    };
    let mut composta = format!("{}{}", base.origin(), path);
    if let Some(query) = query_rel {
        composta.push('?');
        composta.push_str(&query);
    }
    parse_url(&composta).map(|partes| partes.to_url_string())
}

fn restante_ate(deadline: Instant) -> Option<Duration> {
    let agora = Instant::now();
    if agora >= deadline {
        None
    } else {
        Some(deadline.saturating_duration_since(agora))
    }
}

fn erro_timeout_total() -> TransportError {
    erro_estatico(
        TransportErrorCode::Timeout,
        "Tempo limite total da consulta HTTP excedido.",
    )
}

fn dormir_ate(atraso: Duration, deadline: Instant) -> bool {
    let Some(restante) = restante_ate(deadline) else {
        return false;
    };
    let pausa = atraso.min(restante);
    if !pausa.is_zero() {
        std::thread::sleep(pausa);
    }
    restante_ate(deadline).is_some()
}

fn cabecalhos_validos(headers: &[(String, String)]) -> Result<(), TransportError> {
    for (nome, valor) in headers {
        if nome.is_empty()
            || nome
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == ':')
            || valor.chars().any(|c| c == '\r' || c == '\n')
        {
            return Err(erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Cabeçalho HTTP inválido foi bloqueado.",
            ));
        }
    }
    Ok(())
}

fn aplicar_cabecalhos<B>(
    mut req: ureq::RequestBuilder<B>,
    headers: &[(String, String)],
) -> Result<ureq::RequestBuilder<B>, TransportError> {
    for (nome, valor) in headers {
        let valor_estatico = ureq::http::HeaderValue::from_str(valor).map_err(|_| {
            erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Valor de cabeçalho HTTP inválido foi bloqueado.",
            )
        })?;
        let nome_proprio = ureq::http::HeaderName::from_bytes(nome.as_bytes()).map_err(|_| {
            erro_estatico(
                TransportErrorCode::InvalidUrl,
                "Nome de cabeçalho HTTP inválido foi bloqueado.",
            )
        })?;
        req = req.header(nome_proprio, valor_estatico);
    }
    Ok(req)
}

fn validate_egress_proxy(raw: &str) -> Result<ureq::Proxy, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(erro_estatico(
            TransportErrorCode::InvalidUrl,
            "Proxy de egresso judicial inválido.",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        return Err(erro_estatico(
            TransportErrorCode::InvalidUrl,
            "Proxy de egresso judicial deve usar esquema http:// ou https://.",
        ));
    }
    ureq::Proxy::new(trimmed).map_err(|_| {
        erro_estatico(
            TransportErrorCode::InvalidUrl,
            "URL de proxy de egresso judicial inválida.",
        )
    })
}

#[derive(Debug)]
struct JudicialGuardedResolver {
    allowlist: BTreeSet<String>,
    allow_insecure_loopback: bool,
    test_root_certs: bool,
    proxy_host: Option<String>,
}

fn resolver_error(message: &str) -> ureq::Error {
    ureq::Error::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        message.to_string(),
    ))
}

fn host_matches_allowlist(host: &str, allowlist: &BTreeSet<String>) -> bool {
    if host_is_allowed(host, allowlist) {
        return true;
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    allowlist
        .iter()
        .any(|allowed| allowed.trim_start_matches('[').trim_end_matches(']') == bare)
}

impl ureq::unversioned::resolver::Resolver for JudicialGuardedResolver {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: ureq::unversioned::transport::NextTimeout,
    ) -> std::result::Result<ureq::unversioned::resolver::ResolvedSocketAddrs, ureq::Error> {
        let raw_host = uri
            .host()
            .ok_or_else(|| ureq::Error::BadUri("URI sem host para resolução DNS".to_string()))?;
        let host = raw_host.to_ascii_lowercase();
        if self
            .proxy_host
            .as_deref()
            .is_some_and(|proxy| proxy.eq_ignore_ascii_case(&host))
        {
            return ureq::unversioned::resolver::DefaultResolver::default()
                .resolve(uri, config, timeout);
        }
        if !host_matches_allowlist(&host, &self.allowlist) {
            return Err(resolver_error(&format!(
                "Host {host} não pertence à allowlist do portal e foi bloqueado."
            )));
        }
        let resolved = ureq::unversioned::resolver::DefaultResolver::default()
            .resolve(uri, config, timeout)
            .map_err(|err| match err {
                ureq::Error::Timeout(t) => ureq::Error::Timeout(t),
                other => resolver_error(&format!(
                    "Falha ao resolver DNS para '{host}': {other}"
                )),
            })?;
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let literal_loopback = bare == "127.0.0.1" || bare == "::1";
        let explicit_loopback = self.allowlist.iter().any(|h| {
            let h = h.trim_start_matches('[').trim_end_matches(']');
            h == "127.0.0.1" || h == "::1"
        });
        let allow_loopback = (literal_loopback
            && (self.allow_insecure_loopback || explicit_loopback))
            || (self.test_root_certs && bare == "127.0.0.1");
        for addr in resolved.iter() {
            let ip = addr.ip();
            if is_forbidden_ip(ip) && !(allow_loopback && ip.is_loopback()) {
                return Err(resolver_error(
                    "Resolução DNS apontou para endereço IP privado ou reservado (bloqueado).",
                ));
            }
        }
        Ok(resolved)
    }
}

fn build_agent(config: &ConcreteHttpConfig) -> Result<ureq::Agent, TransportError> {
    let resolved_proxy = match config.egress_proxy_url.as_deref() {
        Some(raw) => {
            let proxy = validate_egress_proxy(raw)?;
            let targets_loopback = config.allow_insecure_loopback
                || config
                    .allowlist
                    .iter()
                    .any(|host| crate::sidecar::is_loopback_host(host));
            if targets_loopback {
                None
            } else {
                Some(proxy)
            }
        }
        None => None,
    };
    let proxy_host = resolved_proxy.as_ref().and_then(|_| {
        config
            .egress_proxy_url
            .as_deref()
            .and_then(parse_url)
            .map(|parts| parts.host.to_ascii_lowercase())
    });
    let provider = Arc::new(rustls_rustcrypto::provider());

    let (root_certs_ureq, root_store) = if config.test_root_certs_der.is_empty() {
        (ureq::tls::RootCerts::WebPki, None)
    } else {
        let mut store = rustls::RootCertStore::empty();
        let ders = config
            .test_root_certs_der
            .iter()
            .cloned()
            .map(rustls::pki_types::CertificateDer::from);
        let (added, _) = store.add_parsable_certificates(ders);
        if added == 0 {
            return Err(erro_estatico(
                TransportErrorCode::TlsError,
                "Nenhuma âncora CA raiz de teste válida foi informada.",
            ));
        }
        let ureq_certs: Vec<ureq::tls::Certificate<'static>> = config
            .test_root_certs_der
            .iter()
            .map(|der| ureq::tls::Certificate::from_der(der.as_slice()).to_owned())
            .collect();
        (
            ureq::tls::RootCerts::Specific(Arc::new(ureq_certs)),
            Some(store),
        )
    };

    let mut tls_builder = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(root_certs_ureq)
        .unversioned_rustls_crypto_provider(provider.clone());

    if let Some(identity) = config.a1_identity.as_ref() {
        let validation_store =
            root_store.unwrap_or_else(|| rustls::RootCertStore { roots: Vec::new() });
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| {
                erro_estatico(
                    TransportErrorCode::TlsError,
                    "Não foi possível inicializar versões TLS seguras para mTLS.",
                )
            })?
            .with_root_certificates(validation_store)
            .with_client_auth_cert(identity.rustls_cert_chain(), identity.rustls_private_key())
            .map_err(|_| {
                erro_estatico(
                    TransportErrorCode::TlsError,
                    "Certificado cliente A1 ou chave privada inválidos para mTLS.",
                )
            })?;
        let client_cert = identity
            .to_ureq_client_cert()
            .map_err(|msg| erro_estatico(TransportErrorCode::TlsError, &msg))?;
        tls_builder = tls_builder.client_cert(Some(client_cert));
    }

    let tls = tls_builder.build();
    let agente_cfg = ureq::config::Config::builder()
        .tls_config(tls)
        .proxy(resolved_proxy)
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(config.user_agent.clone())
        .timeout_connect(Some(config.connect_timeout))
        .timeout_resolve(Some(config.connect_timeout))
        .timeout_recv_response(Some(config.read_timeout))
        .timeout_recv_body(Some(config.read_timeout))
        .timeout_send_request(Some(config.write_timeout))
        .timeout_send_body(Some(config.write_timeout))
        .timeout_global(Some(config.total_timeout))
        .timeout_per_call(Some(config.total_timeout))
        .max_response_header_size(64 * 1024)
        .build();
    let resolver = JudicialGuardedResolver {
        allowlist: normalize_allowlist(&config.allowlist),
        allow_insecure_loopback: config.allow_insecure_loopback,
        test_root_certs: !config.test_root_certs_der.is_empty(),
        proxy_host,
    };
    Ok(ureq::Agent::with_parts(
        agente_cfg,
        ureq::unversioned::transport::DefaultConnector::default(),
        resolver,
    ))
}

/// Indica se um endereço IPv4 pertence a faixa privada, reservada, loopback,
/// link-local, CGNAT, documentação ou multicast (bloqueio anti-SSRF).
fn is_forbidden_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    a == 0
        || a == 10
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 168)
        || (a == 198 && (18..=19).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

/// Indica se um endereço IP (IPv4 ou IPv6) pertence a faixa privada/reservada
/// proibida para requisições de saída dos coletores judiciais (anti-SSRF).
pub fn is_forbidden_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(v4);
            }
            let segs = v6.segments();
            let is_ipv4_compatible = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_ipv4_translated_siit = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0xffff
                && segs[5] == 0;
            let is_nat64_well_known = segs[0] == 0x0064
                && segs[1] == 0xff9b
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            let is_nat64_local = segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001;
            let is_discard = segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0;
            let is_teredo = segs[0] == 0x2001 && segs[1] == 0x0000;
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            let is_6to4 = segs[0] == 0x2002;
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            let is_site_local = (segs[0] & 0xffc0) == 0xfec0;
            let is_multicast = (segs[0] & 0xff00) == 0xff00;

            is_ipv4_compatible
                || is_ipv4_translated_siit
                || is_nat64_well_known
                || is_nat64_local
                || is_discard
                || is_teredo
                || is_doc
                || is_6to4
                || is_ula
                || is_link_local
                || is_site_local
                || is_multicast
        }
    }
}

impl ConcreteHttpClient {
    /// Cria o cliente concreto com TLS verificado, mTLS opcional e allowlist fail-closed.
    pub fn try_new(config: ConcreteHttpConfig) -> Result<Self, TransportError> {
        let allowlist = normalize_allowlist(&config.allowlist);
        let mtls_allowed_origins = normalize_mtls_origins(&config.mtls_allowed_origins)?;
        let agent = build_agent(&config)?;
        Ok(Self {
            agent: Some(agent),
            init_error: None,
            config,
            allowlist,
            mtls_allowed_origins,
            cookies: Mutex::new(CookieJar::new()),
        })
    }

    /// Cria o cliente concreto com TLS verificado e allowlist fail-closed.
    ///
    /// Caso a configuração TLS/mTLS seja inválida, o cliente falha fechado em
    /// toda chamada com [`TransportErrorCode::TlsError`] sem entrar em pânico.
    /// Prefira [`Self::try_new`] quando usar identidade A1.
    pub fn new(config: ConcreteHttpConfig) -> Self {
        let allowlist = normalize_allowlist(&config.allowlist);
        let (mtls_allowed_origins, origin_err) =
            match normalize_mtls_origins(&config.mtls_allowed_origins) {
                Ok(origins) => (origins, None),
                Err(err) => (BTreeSet::new(), Some(err)),
            };
        let (agent, init_error) = if let Some(err) = origin_err {
            (None, Some(err))
        } else {
            match build_agent(&config) {
                Ok(agent) => (Some(agent), None),
                Err(err) => (None, Some(err)),
            }
        };
        Self {
            agent,
            init_error,
            config,
            allowlist,
            mtls_allowed_origins,
            cookies: Mutex::new(CookieJar::new()),
        }
    }

    /// Configuração efetiva do cliente (sem segredos).
    pub fn config(&self) -> &ConcreteHttpConfig {
        &self.config
    }

    /// Indica se o cliente foi configurado com certificado cliente A1 (mTLS).
    pub fn has_client_identity(&self) -> bool {
        self.config.a1_identity.is_some()
    }

    /// Metadados mascarados do certificado cliente A1 configurado, quando houver.
    pub fn client_identity_metadata(&self) -> Option<&A1CertificateMetadata> {
        self.config.a1_identity.as_ref().map(|id| id.metadata())
    }

    fn validar_hop(&self, url: &str) -> Result<UrlParts, TransportError> {
        let partes = parse_url(url).ok_or_else(|| {
            erro_estatico(TransportErrorCode::InvalidUrl, "URL de consulta inválida.")
        })?;
        if partes.username.is_some() || partes.password.is_some() {
            return Err(erro_estatico(
                TransportErrorCode::InvalidUrl,
                "URL de consulta com credenciais embutidas foi bloqueada.",
            ));
        }
        let loopback_http = partes.scheme.eq_ignore_ascii_case("http")
            && matches!(partes.host.as_str(), "127.0.0.1" | "[::1]" | "::1")
            && self.config.allow_insecure_loopback;
        if !partes.is_https() && !loopback_http {
            return Err(erro_estatico(
                TransportErrorCode::InsecureTransport,
                "A consulta exige HTTPS; transporte inseguro bloqueado.",
            ));
        }
        if !self.config.test_root_certs_der.is_empty()
            && !partes.host.eq_ignore_ascii_case("127.0.0.1")
        {
            return Err(erro_estatico(
                TransportErrorCode::HostNotAllowed,
                "Âncoras CA raiz de teste são permitidas exclusivamente para 127.0.0.1.",
            ));
        }
        if !host_is_allowed(&partes.host, &self.allowlist) {
            return Err(TransportError::new(
                TransportErrorCode::HostNotAllowed,
                format!(
                    "Host {} não pertence à allowlist do portal e foi bloqueado.",
                    partes.host
                ),
            ));
        }
        let raw_host = partes
            .host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&partes.host);
        let explicit_loopback_literal = self
            .allowlist
            .iter()
            .any(|h| h == "127.0.0.1" || h == "::1" || h == "[::1]");
        let allow_loopback_literal = self.config.allow_insecure_loopback
            || !self.config.test_root_certs_der.is_empty()
            || explicit_loopback_literal;
        if let Ok(ip) = raw_host.parse::<std::net::IpAddr>() {
            if is_forbidden_ip(ip) && !(allow_loopback_literal && ip.is_loopback()) {
                return Err(erro_estatico(
                    TransportErrorCode::HostNotAllowed,
                    "Endereço IP privado ou reservado bloqueado pela política anti-SSRF.",
                ));
            }
        }
        if self.config.a1_identity.is_some()
            && !self.mtls_allowed_origins.is_empty()
            && !self.mtls_allowed_origins.contains(&partes.origin())
        {
            return Err(erro_estatico(
                TransportErrorCode::HostNotAllowed,
                "Origem fora da allowlist explícita de mTLS (certificado cliente A1).",
            ));
        }
        Ok(partes)
    }

    fn atraso_retry(&self, tentativa_retry: u32, retry_after: Option<&str>) -> Duration {
        let max_ms = self.config.retry_max_delay.as_millis() as u64;
        if max_ms == 0 {
            return Duration::ZERO;
        }
        let min_ms = self.config.retry_min_delay.as_millis() as u64;
        if let Some(ms) = retry_after.and_then(|v| parse_retry_after_ms(v, agora_unix_ms(), max_ms))
        {
            return Duration::from_millis(ms.max(min_ms).min(max_ms));
        }
        let base_ms = self.config.retry_base_delay.as_millis() as u64;
        let expoente = tentativa_retry.saturating_sub(1).min(30);
        let fator = 1u64.checked_shl(expoente).unwrap_or(u64::MAX);
        let ms = base_ms.saturating_mul(fator).min(max_ms);
        Duration::from_millis(ms)
    }

    fn cookie_do_host(&self, origem: &str) -> Option<String> {
        self.cookies
            .lock()
            .ok()
            .and_then(|jar| jar.cookie_header(origem))
    }

    fn armazenar_cookies(&self, origem: &str, headers: &[(String, String)]) {
        let set_cookies: Vec<String> = headers
            .iter()
            .filter(|(nome, _)| nome.eq_ignore_ascii_case("set-cookie"))
            .map(|(_, valor)| valor.clone())
            .collect();
        if set_cookies.is_empty() {
            return;
        }
        if let Ok(mut jar) = self.cookies.lock() {
            jar.store_from_set_cookie(origem, &set_cookies);
        }
    }

    fn executar_sem_retry(
        &self,
        request: &HttpRequest,
        deadline: Instant,
        follow_redirects: bool,
    ) -> Result<HttpResponse, TransportError> {
        let Some(agent) = self.agent.as_ref() else {
            return Err(self.init_error.clone().unwrap_or_else(|| {
                erro_estatico(
                    TransportErrorCode::TlsError,
                    "Cliente HTTP/TLS não pôde ser inicializado.",
                )
            }));
        };
        cabecalhos_validos(&request.headers)?;
        let mut current_url = request.url.clone();
        let mut method = request.method;
        let mut form = request.form.clone();
        let mut body = request.body.clone();
        let mut headers = request.headers.clone();
        let mut hops: u32 = 0;
        let origem_inicial = parse_url(&request.url).map(|u| u.origin());

        loop {
            if restante_ate(deadline).is_none() {
                return Err(erro_timeout_total());
            }
            let partes = self.validar_hop(&current_url)?;
            let origem_atual = partes.origin();
            let cross_origin = hops > 0
                && origem_inicial
                    .as_deref()
                    .map(|inicial| inicial != origem_atual)
                    .unwrap_or(true);

            let mut headers_hop = headers.clone();
            if cross_origin {
                headers_hop.retain(|(nome, valor)| {
                    cabecalho_seguro_cross_origin(nome)
                        && !texto_contem_segredo(valor, &request.secrets)
                });
            }
            let tem_cookie = headers_hop
                .iter()
                .any(|(nome, _)| nome.eq_ignore_ascii_case("cookie"));
            if !tem_cookie && self.config.automatic_cookies {
                if let Some(cookie) = self.cookie_do_host(&origem_atual) {
                    headers_hop.push(("Cookie".to_string(), cookie));
                }
            }
            let restante = restante_ate(deadline).ok_or_else(erro_timeout_total)?;
            let resultado = match method {
                HttpMethod::Get => {
                    if form.is_some() || body.is_some() {
                        return Err(erro_estatico(
                            TransportErrorCode::InvalidUrl,
                            "Requisição GET não pode carregar corpo.",
                        ));
                    }
                    let req = aplicar_cabecalhos(agent.get(&current_url), &headers_hop)?;
                    let req = req
                        .config()
                        .timeout_global(Some(restante))
                        .timeout_per_call(Some(restante))
                        .build();
                    req.call()
                }
                HttpMethod::Post => {
                    let corpo_codificado = if let Some(campos) = form.as_ref() {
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
                        body.clone()
                    };
                    let req = aplicar_cabecalhos(agent.post(&current_url), &headers_hop)?;
                    let req = req
                        .config()
                        .timeout_global(Some(restante))
                        .timeout_per_call(Some(restante))
                        .build();
                    match corpo_codificado {
                        Some(texto) => req.send(texto.as_str()),
                        None => req.send_empty(),
                    }
                }
            };

            let response = match resultado {
                Ok(resp) => resp,
                Err(erro) => {
                    return Err(redigir_erro_transporte(
                        mapear_erro_ureq(erro),
                        &request.secrets,
                    ));
                }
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

            if self.config.automatic_cookies {
                self.armazenar_cookies(&origem_atual, &response_headers);
            }

            if follow_redirects && matches!(status, 301 | 302 | 303 | 307 | 308) {
                if let Some(location) = response_headers
                    .iter()
                    .find(|(nome, _)| nome.eq_ignore_ascii_case("location"))
                    .map(|(_, valor)| valor.as_str())
                {
                    hops = hops.saturating_add(1);
                    if hops > self.config.max_redirects {
                        return Err(redigir_erro_transporte(
                            erro_estatico(
                                TransportErrorCode::TooManyRedirects,
                                "Redirecionamentos excessivos na consulta.",
                            ),
                            &request.secrets,
                        ));
                    }
                    let proxima =
                        resolver_redirecionamento(&current_url, location).ok_or_else(|| {
                            erro_estatico(
                                TransportErrorCode::RedirectInvalid,
                                "Redirecionamento inválido na consulta.",
                            )
                        })?;
                    if texto_contem_segredo(&proxima, &request.secrets) {
                        return Err(redigir_erro_transporte(
                            erro_estatico(
                                TransportErrorCode::RedirectBlocked,
                                "Redirecionamento com segredo no destino foi bloqueado.",
                            ),
                            &request.secrets,
                        ));
                    }
                    let proxima_partes = parse_url(&proxima).ok_or_else(|| {
                        erro_estatico(
                            TransportErrorCode::RedirectInvalid,
                            "Redirecionamento inválido na consulta.",
                        )
                    })?;
                    let loopback_permitido = proxima_partes.scheme.eq_ignore_ascii_case("http")
                        && matches!(
                            proxima_partes.host.as_str(),
                            "127.0.0.1" | "[::1]" | "::1"
                        )
                        && self.config.allow_insecure_loopback;
                    let custom_roots_bloqueado = !self.config.test_root_certs_der.is_empty()
                        && !proxima_partes.host.eq_ignore_ascii_case("127.0.0.1");
                    if (!proxima_partes.is_https() && !loopback_permitido)
                        || custom_roots_bloqueado
                        || proxima_partes.username.is_some()
                        || proxima_partes.password.is_some()
                        || !host_is_allowed(&proxima_partes.host, &self.allowlist)
                    {
                        return Err(redigir_erro_transporte(
                            erro_estatico(
                                TransportErrorCode::RedirectBlocked,
                                "Redirecionamento para destino fora da allowlist HTTPS do portal foi bloqueado.",
                            ),
                            &request.secrets,
                        ));
                    }
                    let destino_cross_origin = origem_atual != proxima_partes.origin();
                    if destino_cross_origin {
                        if self.config.a1_identity.is_some()
                            && !self.mtls_allowed_origins.contains(&proxima_partes.origin())
                        {
                            return Err(redigir_erro_transporte(
                                erro_estatico(
                                    TransportErrorCode::RedirectBlocked,
                                    "Redirecionamento cross-origin bloqueado com certificado cliente A1 (mTLS) ativo.",
                                ),
                                &request.secrets,
                            ));
                        }
                        if matches!(status, 307 | 308) && method == HttpMethod::Post {
                            return Err(redigir_erro_transporte(
                                erro_estatico(
                                    TransportErrorCode::RedirectBlocked,
                                    "Redirecionamento cross-origin de POST (307/308) foi bloqueado para não encaminhar corpo ou segredo.",
                                ),
                                &request.secrets,
                            ));
                        }
                        headers.retain(|(nome, valor)| {
                            cabecalho_seguro_cross_origin(nome)
                                && !texto_contem_segredo(valor, &request.secrets)
                        });
                    }
                    let degradar = status == 303
                        || (matches!(status, 301 | 302) && method == HttpMethod::Post);
                    if degradar {
                        method = HttpMethod::Get;
                        form = None;
                        body = None;
                        headers.retain(|(nome, _)| {
                            !nome.eq_ignore_ascii_case("content-type")
                                && !nome.eq_ignore_ascii_case("content-length")
                        });
                    }
                    current_url = proxima_partes.to_url_string();
                    continue;
                }
            }

            if restante_ate(deadline).is_none() {
                return Err(erro_timeout_total());
            }
            let mut response = response;
            let corpo = response
                .body_mut()
                .with_config()
                .limit(self.config.max_body_bytes as u64)
                .lossy_utf8(true)
                .read_to_vec();
            let body_text = match corpo {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(ureq::Error::BodyExceedsLimit(_)) => {
                    return Err(erro_estatico(
                        TransportErrorCode::ResponseTooLarge,
                        "A resposta excede o limite de tamanho configurado.",
                    ));
                }
                Err(erro) => {
                    return Err(redigir_erro_transporte(
                        mapear_erro_ureq(erro),
                        &request.secrets,
                    ));
                }
            };

            return Ok(HttpResponse {
                status,
                headers: response_headers,
                body: body_text,
                final_url: Some(current_url),
                hops,
            });
        }
    }
}

impl ConcreteHttpClient {
    fn execute_with_policy(
        &self,
        request: &HttpRequest,
        follow_redirects: bool,
    ) -> Result<HttpResponse, TransportError> {
        let pode_retentar_metodo =
            matches!(request.method, HttpMethod::Get) || self.config.retry_post;
        let max_retries = if pode_retentar_metodo {
            self.config.max_retries
        } else {
            0
        };
        let deadline = Instant::now()
            .checked_add(self.config.total_timeout)
            .ok_or_else(erro_timeout_total)?;
        let mut retry = 0u32;
        loop {
            if restante_ate(deadline).is_none() {
                return Err(erro_timeout_total());
            }
            match self.executar_sem_retry(request, deadline, follow_redirects) {
                Ok(resposta) => {
                    if is_transient_http_status(resposta.status) && retry < max_retries {
                        let retry_after = resposta.header("retry-after").map(str::to_string);
                        let atraso = self.atraso_retry(retry + 1, retry_after.as_deref());
                        if !dormir_ate(atraso, deadline) {
                            return Err(erro_timeout_total());
                        }
                        retry += 1;
                        continue;
                    }
                    return Ok(resposta);
                }
                Err(erro) => {
                    let erro = redigir_erro_transporte(erro, &request.secrets);
                    let retentavel = matches!(
                        erro.codigo,
                        TransportErrorCode::Timeout
                            | TransportErrorCode::NetworkError
                            | TransportErrorCode::TransportError
                    );
                    if retentavel && retry < max_retries {
                        let atraso = self.atraso_retry(retry + 1, None);
                        if !dormir_ate(atraso, deadline) {
                            return Err(erro_timeout_total());
                        }
                        retry += 1;
                        continue;
                    }
                    return Err(erro);
                }
            }
        }
    }
}

impl HttpClient for ConcreteHttpClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute_with_policy(request, true)
    }

    fn execute_no_redirect(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        self.execute_with_policy(request, false)
    }

    fn has_client_identity(&self) -> bool {
        self.config.a1_identity.is_some()
    }

    fn allows_mtls_origin(&self, origin: &str) -> Option<bool> {
        if self.init_error.is_some() {
            return Some(false);
        }
        if self.mtls_allowed_origins.is_empty() {
            None
        } else {
            let Some(parts) = parse_url(origin) else {
                return Some(false);
            };
            if !parts.is_https()
                || parts.username.is_some()
                || parts.password.is_some()
                || (!parts.path.is_empty() && parts.path != "/")
                || parts.query.is_some()
                || parts.fragment.is_some()
            {
                return Some(false);
            }
            Some(self.mtls_allowed_origins.contains(&parts.origin()))
        }
    }

    fn transport_id(&self) -> &str {
        if self.config.a1_identity.is_some() {
            "concrete-http-rustls-mtls"
        } else {
            "concrete-http-rustls"
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn parse_url_e_origem() {
        let url =
            parse_url("https://eproc1g.tjrs.jus.br/eproc/externo_controlador.php?acao=x#frag")
                .unwrap();
        assert_eq!(url.scheme, "https");
        assert_eq!(url.host, "eproc1g.tjrs.jus.br");
        assert_eq!(url.path, "/eproc/externo_controlador.php");
        assert_eq!(url.query.as_deref(), Some("acao=x"));
        assert_eq!(url.fragment.as_deref(), Some("frag"));
        assert_eq!(url.origin(), "https://eproc1g.tjrs.jus.br");
        assert!(url.is_https_jus_br());
        assert!(parse_url("http://x").is_some());
        assert!(parse_url("//sem-esquema").is_none());
        assert!(parse_url("https://exemplo.test com espaco/").is_none());
        assert!(parse_url("https://usuario:senha@exemplo.test/")
            .unwrap()
            .username
            .is_some());
    }

    #[test]
    fn resolve_url_relativa() {
        let base = "https://eproc1g.tjrs.jus.br/eproc/";
        assert_eq!(
            resolve_url(base, "controlador.php?acao=consultar").as_deref(),
            Some("https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=consultar")
        );
        assert_eq!(
            resolve_url("https://exemplo.test/a/b", "../c").as_deref(),
            Some("https://exemplo.test/c")
        );
        assert_eq!(
            resolve_url(base, "/x/y").as_deref(),
            Some("https://eproc1g.tjrs.jus.br/x/y")
        );
        assert_eq!(
            resolve_url(base, "https://outro.test/z").as_deref(),
            Some("https://outro.test/z")
        );
    }

    #[test]
    fn codificacao_de_componentes() {
        assert_eq!(percent_encode_component("chave/a b~"), "chave%2Fa%20b~");
        assert_eq!(encode_uri_component("a b!'()*~"), "a%20b!'()*~");
        assert_eq!(form_encode_component("a b/c"), "a+b%2Fc");
        assert_eq!(
            encode_query_pairs(&[("acao", "processo_consulta_publica_chave/consultar")]),
            "acao=processo_consulta_publica_chave%2Fconsultar"
        );
    }

    #[test]
    fn allowlist_e_validacao_https() {
        let allow = normalize_allowlist(&[
            "eproc1g.tjrs.jus.br".to_string(),
            "https://eproc2g.tjrs.jus.br/eproc/".to_string(),
        ]);
        assert!(host_is_allowed("sub.eproc1g.tjrs.jus.br", &allow));
        assert!(host_is_allowed("EPROC1G.TJRS.JUS.BR", &allow));
        assert!(!host_is_allowed("tjrs.jus.br", &allow));
        assert!(
            validate_https_url_against_allowlist("https://eproc1g.tjrs.jus.br/eproc/", &allow)
                .is_ok()
        );
        let erro =
            validate_https_url_against_allowlist("http://eproc1g.tjrs.jus.br/eproc/", &allow)
                .unwrap_err();
        assert_eq!(erro.codigo, TransportErrorCode::InsecureTransport);
        let erro_host =
            validate_https_url_against_allowlist("https://outro.test/", &allow).unwrap_err();
        assert_eq!(erro_host.codigo, TransportErrorCode::HostNotAllowed);
    }

    #[test]
    fn debug_redige_segredo() {
        let req = HttpRequest::post_form(
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php",
            vec![
                (
                    "txtNumProcesso".to_string(),
                    "0001234-18.2024.8.21.0001".to_string(),
                ),
                (
                    "txtNumChaveDocumento".to_string(),
                    "CHAVE-SINTETICA-0001".to_string(),
                ),
            ],
        )
        .with_header("Authorization", "Bearer token-sintetico")
        .with_secret("CHAVE-SINTETICA-0001");
        let texto = format!("{req:?}");
        assert!(!texto.contains("CHAVE-SINTETICA-0001"));
        assert!(!texto.contains("token-sintetico"));
        assert!(texto.contains("***"));
        assert_eq!(
            req.form_field("txtNumChaveDocumento"),
            Some("CHAVE-SINTETICA-0001")
        );
    }

    #[test]
    fn cookie_jar_por_host() {
        let mut jar = CookieJar::new();
        jar.store_from_set_cookie(
            "eproc1g.tjrs.jus.br",
            &[
                "JSESSIONID=abc123; Path=/".to_string(),
                "outro=1".to_string(),
            ],
        );
        assert_eq!(
            jar.cookie_header("eproc1g.tjrs.jus.br").as_deref(),
            Some("JSESSIONID=abc123; outro=1")
        );
        let debug = format!("{jar:?}");
        assert!(
            !debug.contains("abc123"),
            "CookieJar Debug não vaza valores"
        );
        assert!(debug.contains("JSESSIONID"));
        assert!(jar.cookie_header("outro.host").is_none());
        jar.store_from_set_cookie(
            "eproc1g.tjrs.jus.br",
            &["JSESSIONID=xyz; Max-Age=0".to_string()],
        );
        assert_eq!(
            jar.cookie_header("eproc1g.tjrs.jus.br").as_deref(),
            Some("outro=1")
        );
    }

    #[test]
    fn retry_after_segundos_e_data_http() {
        assert_eq!(parse_retry_after_ms("12", 0, 45_000), Some(12_000));
        assert_eq!(parse_retry_after_ms("0.5", 0, 45_000), Some(500));
        assert_eq!(parse_retry_after_ms("120", 0, 45_000), Some(45_000));
        assert_eq!(
            parse_retry_after_ms(
                "Sun, 06 Nov 1994 08:49:37 GMT",
                784_111_777_000 - 10_000,
                45_000
            ),
            Some(10_000)
        );
        assert_eq!(
            parse_retry_after_ms(
                "Sun, 06 Nov 1994 08:49:37 GMT",
                784_111_777_000 + 8_000,
                45_000
            ),
            Some(0)
        );
        assert_eq!(parse_retry_after_ms("", 0, 45_000), None);
        assert_eq!(parse_retry_after_ms("inválido", 0, 45_000), None);
        assert_eq!(parse_retry_after_seconds("12", 0, 45_000), Some(12));
        assert_eq!(parse_retry_after_seconds("0.5", 0, 45_000), Some(1));
        assert_eq!(parse_retry_after_seconds("0", 0, 45_000), None);
        assert!(is_transient_http_status(429));
        assert!(is_transient_http_status(503));
        assert!(!is_transient_http_status(400));
        assert!(!is_transient_http_status(401));
        assert!(!is_transient_http_status(403));
        assert!(!is_transient_http_status(404));
    }

    #[test]
    fn debug_de_resposta_e_url_redige_segredos() {
        let mut resposta = HttpResponse::new(200, "conteúdo judicial sintético");
        resposta.headers.push((
            "Set-Cookie".to_string(),
            "JSESSIONID=COOKIE-SECRETO-123; Path=/".to_string(),
        ));
        resposta.headers.push((
            "Authorization".to_string(),
            "Bearer HEADER-SECRETO-456".to_string(),
        ));
        resposta
            .headers
            .push(("Content-Type".to_string(), "application/json".to_string()));
        resposta.headers.push((
            "Location".to_string(),
            "https://eproc1g.tjrs.jus.br/x?token=LOCATION-SECRETO-000".to_string(),
        ));
        resposta.headers.push((
            "X-Debug".to_string(),
            "TOKEN-X-DEBUG-SECRETO-111".to_string(),
        ));
        resposta.final_url =
            Some("https://eproc1g.tjrs.jus.br/eproc/x?token=QUERY-SECRETO-789".to_string());
        let debug = format!("{resposta:?}");
        assert!(!debug.contains("COOKIE-SECRETO-123"));
        assert!(!debug.contains("HEADER-SECRETO-456"));
        assert!(!debug.contains("LOCATION-SECRETO-000"));
        assert!(!debug.contains("X-DEBUG-SECRETO-111"));
        assert!(!debug.contains("QUERY-SECRETO-789"));
        assert!(!debug.contains("conteúdo judicial sintético"));
        assert!(debug.contains("body_len"));
        assert!(debug.contains("application/json"));

        let req_custom = HttpRequest::get("https://exemplo.test/x")
            .with_header("X-Custom-Segredo", "CUSTOM-NAO-REGISTRADO")
            .with_header("Accept", "application/json");
        let debug_custom = format!("{req_custom:?}");
        assert!(!debug_custom.contains("CUSTOM-NAO-REGISTRADO"));
        assert!(debug_custom.contains("application/json"));

        let req = HttpRequest::get("https://usuario:senha@exemplo.test/path?k=segredo");
        let debug_req = format!("{req:?}");
        assert!(!debug_req.contains("usuario"));
        assert!(!debug_req.contains("senha"));
        assert!(debug_req.contains("***"));

        let req_query =
            HttpRequest::get("https://exemplo.test/path?token=QUERY-NAO-REGISTRADO&acao=x");
        let debug_query = format!("{req_query:?}");
        assert!(!debug_query.contains("QUERY-NAO-REGISTRADO"));
        assert!(debug_query.contains("token=***"));
        assert!(debug_query.contains("acao=x"));
    }

    #[test]
    fn s1_url_debug_segura_malformada_e_redirect_uri_recursivo_e_variantes_otp() {
        // URL malformada com credenciais/query/espaço/controle falha fechado.
        let malformed_space = "https://user:pass@sso.cloud.pje.jus.br/cb?code=SECRET_123 bad";
        let redacted_space = redact_url_for_debug(malformed_space);
        assert_eq!(redacted_space, "<invalid-url>");
        assert!(!redacted_space.contains("user"));
        assert!(!redacted_space.contains("pass"));
        assert!(!redacted_space.contains("SECRET_123"));

        let malformed_ctrl = "https://sso.cloud.pje.jus.br/cb?code=SECRET_CTRL\n";
        assert_eq!(redact_url_for_debug(malformed_ctrl), "<invalid-url>");

        // redirect_uri com parâmetros sensíveis aninhados.
        let nested = "https://sso.cloud.pje.jus.br/auth?client_id=eproc&redirect_uri=https%3A%2F%2Feproc1g.tjrs.jus.br%2Fcb%3Fcode%3DNESTED_CODE%26state%3DNESTED_STATE";
        let redacted_nested = redact_url_for_debug(nested);
        assert!(!redacted_nested.contains("NESTED_CODE"));
        assert!(!redacted_nested.contains("NESTED_STATE"));
        assert!(redacted_nested.contains("client_id=eproc"));

        // Variantes de OTP/2FA.
        let otp_url = "https://eproc1g.tjrs.jus.br/auth?otp_code=111222&txtOtp=333444&codigo_2fa=555666&verificacao_2fa=777888";
        let redacted_otp = redact_url_for_debug(otp_url);
        for secret in ["111222", "333444", "555666", "777888"] {
            assert!(
                !redacted_otp.contains(secret),
                "vazou {secret} em {redacted_otp}"
            );
        }
    }

    #[test]
    fn s2_allows_mtls_origin_fail_closed_em_init_error_e_url_invalida() {
        let invalid_cfg = ConcreteHttpConfig::default()
            .with_allowlist(["sso.cloud.pje.jus.br"])
            .with_mtls_allowed_origins(["https://*.jus.br"]);
        let broken_client = ConcreteHttpClient::new(invalid_cfg);
        assert_eq!(
            broken_client.allows_mtls_origin("https://sso.cloud.pje.jus.br"),
            Some(false)
        );

        let valid_cfg = ConcreteHttpConfig::default()
            .with_allowlist(["sso.cloud.pje.jus.br"])
            .with_mtls_allowed_origins(["https://sso.cloud.pje.jus.br"]);
        let client = ConcreteHttpClient::try_new(valid_cfg).unwrap();
        assert_eq!(
            client.allows_mtls_origin("https://sso.cloud.pje.jus.br"),
            Some(true)
        );
        for bad in [
            "https://user:pass@sso.cloud.pje.jus.br",
            "https://sso.cloud.pje.jus.br/auth",
            "https://sso.cloud.pje.jus.br?x=1",
            "https://sso.cloud.pje.jus.br#frag",
            "http://sso.cloud.pje.jus.br",
        ] {
            assert_eq!(
                client.allows_mtls_origin(bad),
                Some(false),
                "allows_mtls_origin deveria rejeitar {bad}"
            );
        }
    }

    #[test]
    fn i4_resolve_url_segue_rfc3986_sem_vazar_base_query_nem_corromper_fragmento() {
        let base = "https://host.jus.br/dir/login?code=SECRET&state=XYZ";
        // Caminho relativo absoluto descarta base.query.
        assert_eq!(
            resolve_url(base, "/painel").as_deref(),
            Some("https://host.jus.br/painel")
        );
        // Caminho relativo sem barra descarta base.query.
        assert_eq!(
            resolve_url(base, "painel").as_deref(),
            Some("https://host.jus.br/dir/painel")
        );
        // Query-only substitui base.query e preserva base.path.
        assert_eq!(
            resolve_url(base, "?a=1").as_deref(),
            Some("https://host.jus.br/dir/login?a=1")
        );
        // Referência vazia herda base.path e base.query.
        assert_eq!(
            resolve_url(base, "").as_deref(),
            Some("https://host.jus.br/dir/login?code=SECRET&state=XYZ")
        );
        // Fragmento puro herda base.path e base.query (sem o fragmento).
        assert_eq!(
            resolve_url(base, "#topo").as_deref(),
            Some("https://host.jus.br/dir/login?code=SECRET&state=XYZ")
        );
        // Caminho com fragmento remove fragmento e descarta base.query.
        assert_eq!(
            resolve_url(base, "/painel#secao").as_deref(),
            Some("https://host.jus.br/painel")
        );
        // Caminho com query e fragmento mantém apenas a query relativa.
        assert_eq!(
            resolve_url(base, "/painel?tab=2#secao").as_deref(),
            Some("https://host.jus.br/painel?tab=2")
        );
        // Relativa contendo "://" na query ou no fragmento continua relativa (OBS-1).
        assert_eq!(
            resolve_url(base, "/login?next=https://host.jus.br/painel").as_deref(),
            Some("https://host.jus.br/login?next=https://host.jus.br/painel")
        );
        assert_eq!(
            resolve_url(
                base,
                "?next=https://host.jus.br/painel#https://outro.jus.br"
            )
            .as_deref(),
            Some("https://host.jus.br/dir/login?next=https://host.jus.br/painel")
        );
    }

    #[test]
    fn egress_proxy_redige_debug_valida_esquema_e_nao_quebra_loopback() {
        let cfg = ConcreteHttpConfig::default()
            .with_allowlist(["comunicaapi.pje.jus.br"])
            .with_egress_proxy("http://usuario:senha-ultra-secreta@proxy.br.example:8080");
        let debug_str = format!("{cfg:?}");
        assert!(
            !debug_str.contains("senha-ultra-secreta"),
            "Debug não pode vazar credenciais do proxy"
        );
        assert!(
            !debug_str.contains("proxy.br.example"),
            "Debug deve redigir URL do proxy"
        );
        assert!(debug_str.contains("<redigido>"));

        let valid = ConcreteHttpClient::try_new(cfg);
        assert!(valid.is_ok(), "proxy http:// válido deve inicializar");

        let invalid_scheme = ConcreteHttpClient::try_new(
            ConcreteHttpConfig::default()
                .with_allowlist(["comunicaapi.pje.jus.br"])
                .with_egress_proxy("socks5://proxy.example:1080"),
        );
        assert!(
            invalid_scheme.is_err(),
            "esquema fora de http:// ou https:// deve ser recusado"
        );
    }

    #[test]
    fn r2_b3_is_geo_or_waf_blocked_403_evita_falso_positivo_json_e_detecta_waf_real() {
        // 403 JSON com cf-ray não deve ser classificado como bloqueio geográfico/WAF.
        let mut json_cf =
            HttpResponse::new(403, r#"{"code":"FORBIDDEN","message":"Sem permissão"}"#);
        json_cf.headers.push((
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ));
        json_cf
            .headers
            .push(("cf-ray".to_string(), "abc-GRU".to_string()));
        assert!(!is_geo_or_waf_blocked_403(&json_cf));

        // 403 JSON com x-cache: Error from cloudfront (e até server: CloudFront) não vira GeoBlocked.
        let mut json_cf_aws =
            HttpResponse::new(403, r#"{"error":"forbidden","detail":"token expirado"}"#);
        json_cf_aws
            .headers
            .push(("Content-Type".to_string(), "application/json".to_string()));
        json_cf_aws
            .headers
            .push(("x-cache".to_string(), "Error from cloudfront".to_string()));
        assert!(!is_geo_or_waf_blocked_403(&json_cf_aws));

        // 403 problem+json de origem também retorna false.
        let mut problem_json = HttpResponse::new(403, r#"{"title":"Forbidden"}"#);
        problem_json.headers.push((
            "Content-Type".to_string(),
            "application/problem+json".to_string(),
        ));
        problem_json
            .headers
            .push(("cf-ray".to_string(), "xyz-GRU".to_string()));
        assert!(!is_geo_or_waf_blocked_403(&problem_json));

        // 403 HTML CloudFront real continua retornando true.
        let mut html_cloudfront = HttpResponse::new(
            403,
            "<html><body>The Amazon CloudFront distribution is configured to block access from your country.</body></html>",
        );
        html_cloudfront
            .headers
            .push(("Content-Type".to_string(), "text/html".to_string()));
        html_cloudfront
            .headers
            .push(("server".to_string(), "CloudFront".to_string()));
        html_cloudfront
            .headers
            .push(("x-cache".to_string(), "Error from cloudfront".to_string()));
        assert!(is_geo_or_waf_blocked_403(&html_cloudfront));

        // 403 HTML Cloudflare real continua retornando true.
        let mut html_cloudflare = HttpResponse::new(
            403,
            "<!DOCTYPE html><html><head><title>Attention Required! | Cloudflare</title></head><body>Sorry, you have been blocked</body></html>",
        );
        html_cloudflare.headers.push((
            "Content-Type".to_string(),
            "text/html; charset=UTF-8".to_string(),
        ));
        html_cloudflare
            .headers
            .push(("cf-ray".to_string(), "999999-GRU".to_string()));
        assert!(is_geo_or_waf_blocked_403(&html_cloudflare));
    }
}
