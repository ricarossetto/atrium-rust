//! Transporte HTTP abstrato e helpers puros de URL/requisição/formulário.
//!
//! O crate não abre sockets: expõe o trait [`HttpClient`] (síncrono) para que a
//! integração concreta (TLS/egresso) fique no servidor e possa ser injetada nos
//! testes. Os construtores de requisição são funções puras, com validação de
//! HTTPS/allowlist, método restrito a `GET`/`POST` de consulta e redação de
//! segredos no `Debug`.
//!
//! Não há cliente HTTP concreto com TLS neste crate, evitando dependências C
//! (openssl/ring/cc) na VPS; a camada de transporte real entra em integração.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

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
    let minusculo = nome.to_ascii_lowercase();
    [
        "authorization",
        "cookie",
        "token",
        "senha",
        "password",
        "secret",
        "totp",
        "accesskey",
        "access_key",
        "chave",
        "tenant",
    ]
    .iter()
    .any(|marca| minusculo.contains(marca))
}

fn valor_redigido(valor: &str, segredos: &[String]) -> String {
    let referencias: Vec<&str> = segredos.iter().map(String::as_str).collect();
    redact_secrets(valor, &referencias)
}

fn url_debug_segura(url: &str, segredos: &[String]) -> String {
    let sanitizada = match parse_url(url) {
        Some(mut partes) => {
            if partes.username.is_some() {
                partes.username = Some("***".to_string());
            }
            if partes.password.is_some() {
                partes.password = Some("***".to_string());
            }
            partes.to_url_string()
        }
        None => url.to_string(),
    };
    valor_redigido(&sanitizada, segredos)
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(String, String)> = self
            .headers
            .iter()
            .map(|(nome, valor)| {
                if campo_sensivel(nome) {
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
                if campo_sensivel(nome) {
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

/// Cliente HTTP abstrato: a implementação concreta (TLS/egresso) fica fora do
/// crate. Testes usam implementações sintéticas em memória, sem rede.
///
/// Contrato para implementações concretas de integração: exigir HTTPS e
/// allowlist oficial de hosts (inclusive após redirecionamentos), impor
/// timeouts e limite de bytes, não persistir segredos, não registrar a chave de
/// acesso em log/telemetria e preservar cookies de sessão em memória conforme o
/// fluxo de consulta do portal. Este crate não fornece transporte de rede
/// concreto (evita dependências C na VPS).
pub trait HttpClient {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;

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

/// Resolve `relativa` contra `base` (suficiente para ações de formulário e
/// links relativos de portais), normalizando segmentos `.` e `..`.
pub fn resolve_url(base: &str, relativa: &str) -> Option<String> {
    if relativa.contains("://") {
        return parse_url(relativa).map(|url| url.to_url_string());
    }
    let base = parse_url(base)?;
    if relativa.starts_with("//") {
        let composta = format!("{}:{}", base.scheme, relativa);
        return parse_url(&composta).map(|url| url.to_url_string());
    }
    if relativa.starts_with('?') {
        let origem = base.origin();
        let mut caminho = base.path.clone();
        caminho.push_str(relativa);
        let composta = format!("{origem}{caminho}");
        return parse_url(&composta).map(|url| url.to_url_string());
    }
    let (path_rel, query_rel) = match relativa.split_once('?') {
        Some((p, q)) => (p.to_string(), Some(q.to_string())),
        None => (relativa.to_string(), None),
    };
    let caminho = if path_rel.starts_with('/') {
        normalizar_caminho(&path_rel)
    } else {
        let diretorio = match base.path.rfind('/') {
            Some(indice) => &base.path[..=indice],
            None => "/",
        };
        normalizar_caminho(&format!("{diretorio}{path_rel}"))
    };
    let origem = base.origin();
    let query = query_rel.or_else(|| base.query.clone());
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
        resposta.final_url =
            Some("https://eproc1g.tjrs.jus.br/eproc/x?token=QUERY-SECRETO-789".to_string());
        let debug = format!("{resposta:?}");
        assert!(!debug.contains("COOKIE-SECRETO-123"));
        assert!(!debug.contains("HEADER-SECRETO-456"));
        assert!(!debug.contains("QUERY-SECRETO-789"));
        assert!(!debug.contains("conteúdo judicial sintético"));
        assert!(debug.contains("body_len"));
        assert!(debug.contains("application/json"));

        let req = HttpRequest::get("https://usuario:senha@exemplo.test/path?k=segredo");
        let debug_req = format!("{req:?}");
        assert!(!debug_req.contains("usuario"));
        assert!(!debug_req.contains("senha"));
        assert!(debug_req.contains("***"));
    }
}
