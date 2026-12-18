//! Testes sintéticos ponta a ponta do transporte HTTP concreto e dos fluxos
//! somente leitura, usando um servidor HTTP local em `127.0.0.1` (sem TLS
//! externo, sem portal real e sem dados reais). Todas as respostas usam
//! Advogada/Advogado Teste, Cliente Teste, teste@example.test, OAB/RS 000000 e
//! CNJs fictícios válidos.

use std::cell::RefCell;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use atrium_judicial::datajud::{self, DataJudFlowErrorKind, DataJudSearchOptions};
use atrium_judicial::dates::DateOnly;
use atrium_judicial::djen::{self, DjenFetchErrorKind, DjenFetchOptions, DjenQuery};
use atrium_judicial::domicilio::{self, DomicilioListingParams, DomicilioSession};
use atrium_judicial::eproc::{self, EprocSearchFailureReason, EprocSearchTarget};
use atrium_judicial::http::{
    self, ConcreteHttpClient, ConcreteHttpConfig, HttpClient, HttpMethod, HttpRequest,
    HttpResponse, TransportErrorCode,
};
use atrium_judicial::pje;
use flate2::write::GzEncoder;
use flate2::Compression;
use serde_json::{json, Value};

const CNJ_TJRS: &str = "0001234-18.2024.8.21.0001";
const CNJ_EPROC: &str = "5000001-79.2026.8.21.0016";
const CHAVE_EPROC: &str = "CHAVE-SINTETICA-TESTE-0001";
const CHAVE_DATAJUD: &str = "chavePublicaSintetica0000000001";
const TOKEN_DOMICILIO: &str = "token-sintetico-nao-usar-em-producao";
const TENANT_DOMICILIO: &str = "tenant-sintetico-0001";

const DJEN_PAGE: &str = include_str!("fixtures/djen_page.json");
const DATAJUD_SEARCH: &str = include_str!("fixtures/datajud_search.json");
const EPROC_FORM: &str = include_str!("fixtures/eproc_key_form.html");
const EPROC_CAPTCHA_IMAGE: &str = include_str!("fixtures/eproc_key_form_captcha_image.html");
const EPROC_SUCCESS: &str = include_str!("fixtures/eproc_key_success.html");
const DOMICILIO_COMUNICACOES: &str = include_str!("fixtures/domicilio_comunicacoes.json");
const DOMICILIO_CENTRAL_PAGE: &str = include_str!("fixtures/domicilio_central_page.json");
const DOMICILIO_CENTRAL_HTML: &str = include_str!("fixtures/domicilio_central.html");

#[derive(Clone)]
struct RespostaSintetica {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Duration,
}

impl RespostaSintetica {
    fn new(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into().into_bytes(),
            delay: Duration::ZERO,
        }
    }

    fn new_bytes(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: body.into(),
            delay: Duration::ZERO,
        }
    }

    fn com_header(mut self, nome: &str, valor: &str) -> Self {
        self.headers.push((nome.to_string(), valor.to_string()));
        self
    }

    fn com_atraso(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }
}

#[derive(Debug, Clone)]
struct RequisicaoRecebida {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl RequisicaoRecebida {
    fn header(&self, nome: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(chave, _)| chave.eq_ignore_ascii_case(nome))
            .map(|(_, valor)| valor.as_str())
    }
}

struct ServidorSintetico {
    porta: u16,
    requisicoes: Arc<Mutex<Vec<RequisicaoRecebida>>>,
    thread: Option<JoinHandle<()>>,
}

impl ServidorSintetico {
    fn iniciar(respostas: Vec<RespostaSintetica>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("porta local disponível");
        let porta = listener.local_addr().expect("endereço local").port();
        let requisicoes = Arc::new(Mutex::new(Vec::new()));
        let registros = requisicoes.clone();
        let thread = thread::spawn(move || {
            for resposta in respostas {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let requisicao = ler_requisicao(&mut stream);
                if let Ok(req) = requisicao {
                    if let Ok(mut guard) = registros.lock() {
                        guard.push(req);
                    }
                }
                if !resposta.delay.is_zero() {
                    thread::sleep(resposta.delay);
                }
                let resposta_bytes = montar_resposta(&resposta);
                let _ = stream.write_all(&resposta_bytes);
                let _ = stream.flush();
            }
        });
        Self {
            porta,
            requisicoes,
            thread: Some(thread),
        }
    }

    fn origem(&self) -> String {
        format!("http://127.0.0.1:{}", self.porta)
    }

    fn url(&self, caminho: &str) -> String {
        format!("{}{}", self.origem(), caminho)
    }

    fn requisicoes(&self) -> Vec<RequisicaoRecebida> {
        self.requisicoes
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn finalizar(mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn ler_requisicao(stream: &mut TcpStream) -> Result<RequisicaoRecebida, String> {
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|erro| erro.to_string())?;
    let mut buf: Vec<u8> = Vec::new();
    let mut bloco = [0u8; 1024];
    let fim_cabecalhos = loop {
        if let Some(pos) = buf.windows(4).position(|janela| janela == b"\r\n\r\n") {
            break pos;
        }
        let lidos = stream.read(&mut bloco).map_err(|erro| erro.to_string())?;
        if lidos == 0 {
            return Err("conexão encerrada sem cabeçalhos".to_string());
        }
        buf.extend_from_slice(&bloco[..lidos]);
        if buf.len() > 128 * 1024 {
            return Err("cabeçalhos grandes demais".to_string());
        }
    };
    let cabecalhos_texto = String::from_utf8_lossy(&buf[..fim_cabecalhos]).into_owned();
    let mut linhas = cabecalhos_texto.split("\r\n");
    let primeira = linhas.next().unwrap_or_default();
    let mut partes = primeira.split_whitespace();
    let method = partes.next().unwrap_or_default().to_string();
    let path = partes.next().unwrap_or_default().to_string();
    let mut headers = Vec::new();
    for linha in linhas {
        if let Some((nome, valor)) = linha.split_once(':') {
            headers.push((nome.trim().to_string(), valor.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(nome, _)| nome.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, valor)| valor.trim().parse::<usize>().ok())
        .unwrap_or(0);
    if headers.iter().any(|(nome, valor)| {
        nome.eq_ignore_ascii_case("expect") && valor.eq_ignore_ascii_case("100-continue")
    }) {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
    }
    let mut body_bytes = buf[(fim_cabecalhos + 4)..].to_vec();
    while body_bytes.len() < content_length {
        let lidos = stream.read(&mut bloco).map_err(|erro| erro.to_string())?;
        if lidos == 0 {
            break;
        }
        body_bytes.extend_from_slice(&bloco[..lidos]);
    }
    body_bytes.truncate(content_length);
    Ok(RequisicaoRecebida {
        method,
        path,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

fn montar_resposta(resposta: &RespostaSintetica) -> Vec<u8> {
    let motivo = match resposta.status {
        200 => "OK",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut texto = format!("HTTP/1.1 {} {}\r\n", resposta.status, motivo);
    for (nome, valor) in &resposta.headers {
        texto.push_str(&format!("{nome}: {valor}\r\n"));
    }
    texto.push_str(&format!("Content-Length: {}\r\n", resposta.body.len()));
    texto.push_str("Connection: close\r\n\r\n");
    let mut bytes = texto.into_bytes();
    if resposta.status != 204 {
        bytes.extend_from_slice(&resposta.body);
    }
    bytes
}

fn cliente_local(max_retries: u32) -> ConcreteHttpClient {
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.max_retries = max_retries;
    cfg.retry_base_delay = Duration::from_millis(1);
    cfg.retry_max_delay = Duration::from_millis(5);
    cfg.retry_min_delay = Duration::ZERO;
    ConcreteHttpClient::new(cfg)
}

fn origens_locais(servidor: &ServidorSintetico) -> Vec<String> {
    vec![servidor.origem()]
}

fn target_eproc_local(servidor: &ServidorSintetico) -> EprocSearchTarget {
    EprocSearchTarget {
        id: "portal-eproc-sintetico".to_string(),
        court: "TJRS".to_string(),
        level: 1,
        base_url: format!("{}/eproc/", servidor.origem()),
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica".to_string(),
        allow_insecure_loopback_http: true,
    }
}

#[test]
fn http_concreto_tls_padrao_allowlist_e_redacao() {
    // Sem loopback explícito, HTTP é recusado antes de qualquer conexão.
    let padrao =
        ConcreteHttpClient::new(ConcreteHttpConfig::default().with_allowlist(["127.0.0.1"]));
    let erro = padrao
        .execute(&HttpRequest::get("http://127.0.0.1:9/nao-conecta"))
        .expect_err("HTTP sem configuração explícita é bloqueado");
    assert_eq!(erro.codigo, TransportErrorCode::InsecureTransport);

    // Host fora da allowlist é bloqueado antes de DNS/TLS.
    let erro_host = padrao
        .execute(&HttpRequest::get(
            "https://fora-da-allowlist.exemplo.test/x",
        ))
        .expect_err("host fora da allowlist é bloqueado");
    assert_eq!(erro_host.codigo, TransportErrorCode::HostNotAllowed);

    // Allowlist vazia falha fechada.
    let sem_allowlist = ConcreteHttpClient::new(ConcreteHttpConfig::default());
    let erro_vazio = sem_allowlist
        .execute(&HttpRequest::get("https://eproc1g.tjrs.jus.br/eproc/"))
        .expect_err("allowlist vazia bloqueia");
    assert_eq!(erro_vazio.codigo, TransportErrorCode::HostNotAllowed);

    let req = HttpRequest::get("https://eproc1g.tjrs.jus.br/x?token=SEGREDO-SINTETICO")
        .with_header("Authorization", "Bearer SEGREDO-SINTETICO")
        .with_secret("SEGREDO-SINTETICO");
    let debug = format!("{req:?}");
    assert!(!debug.contains("SEGREDO-SINTETICO"));

    let req_query =
        HttpRequest::get("https://eproc1g.tjrs.jus.br/x?token=QUERY-SEM-REGISTRO&acao=consultar");
    let debug_query = format!("{req_query:?}");
    assert!(!debug_query.contains("QUERY-SEM-REGISTRO"));
    assert!(debug_query.contains("token=***"));
    assert!(debug_query.contains("acao=consultar"));

    let form_jsession = atrium_judicial::eproc::EprocPublicKeyForm {
        action:
            "https://eproc1g.tjrs.jus.br/eproc/controlador.php?acao=x&jsessionid=ACAO-SENSIVEL-123"
                .to_string(),
        method: "POST".to_string(),
        fields: vec![(
            "txtNumProcesso".to_string(),
            "0001234-18.2024.8.21.0001".to_string(),
        )],
        process_field: "txtNumProcesso".to_string(),
        key_field: "txtNumChaveDocumento".to_string(),
    };
    let debug_form = format!("{form_jsession:?}");
    assert!(!debug_form.contains("ACAO-SENSIVEL-123"));

    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, "ok")]);
    let local = cliente_local(0);
    let resposta = local
        .execute(&HttpRequest::get(servidor.url("/tls-ok")))
        .expect("loopback explícito funciona");
    assert_eq!(resposta.status, 200);
    assert_eq!(resposta.body, "ok");
    assert_eq!(resposta.hops, 0);
    assert!(servidor
        .requisicoes()
        .first()
        .and_then(|r| r.header("user-agent"))
        .is_some_and(|ua| ua.contains("ATRIUM")));
    servidor.finalizar();
}

#[test]
fn http_concreto_redirect_limite_corpo_retry_e_timeout() {
    // Redirecionamento permitido na allowlist, validado hop-a-hop.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(302, "").com_header("Location", "/destino"),
        RespostaSintetica::new(200, "ok-apos-redirect"),
    ]);
    let cliente = cliente_local(0);
    let resposta = cliente
        .execute(&HttpRequest::get(servidor.url("/inicio")))
        .expect("redirect local permitido");
    assert_eq!(resposta.status, 200);
    assert_eq!(resposta.body, "ok-apos-redirect");
    assert_eq!(resposta.hops, 1);
    assert!(resposta
        .final_url
        .as_deref()
        .is_some_and(|url| url.ends_with("/destino")));
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 2);
    assert_eq!(chamadas[0].path, "/inicio");
    assert_eq!(chamadas[1].path, "/destino");
    servidor.finalizar();

    // Redirecionamento para fora da allowlist é bloqueado.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(302, "").com_header("Location", "http://fora.exemplo.test/x")
    ]);
    let erro = cliente
        .execute(&HttpRequest::get(servidor.url("/inicio-bloqueado")))
        .expect_err("redirect externo bloqueado");
    assert_eq!(erro.codigo, TransportErrorCode::RedirectBlocked);
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();

    // Limite de corpo ativo.
    let servidor =
        ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, "0123456789ABCDEFGHIJ")]);
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.max_retries = 0;
    cfg.max_body_bytes = 8;
    let pequeno = ConcreteHttpClient::new(cfg);
    let erro = pequeno
        .execute(&HttpRequest::get(servidor.url("/grande")))
        .expect_err("corpo acima do limite");
    assert_eq!(erro.codigo, TransportErrorCode::ResponseTooLarge);
    servidor.finalizar();

    // Retry limitado de GET transitório (503 com Retry-After 0) e sucesso.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(503, "").com_header("Retry-After", "0"),
        RespostaSintetica::new(200, "recuperado"),
    ]);
    let cliente = cliente_local(1);
    let resposta = cliente
        .execute(&HttpRequest::get(servidor.url("/instavel")))
        .expect("retry recupera 503");
    assert_eq!(resposta.status, 200);
    assert_eq!(resposta.body, "recuperado");
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();

    // Timeout de leitura configurável.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, "tarde").com_atraso(Duration::from_millis(300))
    ]);
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.max_retries = 0;
    cfg.connect_timeout = Duration::from_millis(300);
    cfg.read_timeout = Duration::from_millis(60);
    cfg.write_timeout = Duration::from_millis(300);
    cfg.total_timeout = Duration::from_secs(2);
    let lento = ConcreteHttpClient::new(cfg);
    let erro = lento
        .execute(&HttpRequest::get(servidor.url("/lento")))
        .expect_err("timeout de leitura");
    assert_eq!(erro.codigo, TransportErrorCode::Timeout);
    servidor.finalizar();
}

#[test]
fn http_cross_origin_remove_cabecalhos_sensiveis_e_corpo() {
    let cliente = cliente_local(0);

    // GET cross-origin: remove Authorization, Cookie, tenantId e cabeçalhos
    // customizados; também não carrega a query original da origem.
    let servidor_b = ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, "ok-b")]);
    let destino_b = servidor_b.url("/destino");
    let servidor_a = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(302, "").com_header("Location", &destino_b)
    ]);
    let req = HttpRequest::get(servidor_a.url("/inicio?token=SEGREDO-QUERY-A"))
        .with_header("Authorization", "Bearer TOKEN-HEADER-A")
        .with_header("tenantId", "TENANT-HEADER-A")
        .with_header("X-Custom-Segredo", "CUSTOM-HEADER-A")
        .with_header("Cookie", "SESSAO=COOKIE-HEADER-A")
        .with_header("Accept", "application/json")
        .with_secret("SEGREDO-QUERY-A")
        .with_secret("TOKEN-HEADER-A")
        .with_secret("TENANT-HEADER-A")
        .with_secret("CUSTOM-HEADER-A")
        .with_secret("COOKIE-HEADER-A");
    let resposta = cliente.execute(&req).expect("redirect local 302");
    assert_eq!(resposta.status, 200);
    let req_a = servidor_a.requisicoes();
    assert_eq!(req_a.len(), 1);
    assert!(req_a[0].path.contains("token=SEGREDO-QUERY-A"));
    assert_eq!(req_a[0].header("tenantid"), Some("TENANT-HEADER-A"));
    let req_b = servidor_b.requisicoes();
    assert_eq!(req_b.len(), 1);
    assert_eq!(req_b[0].path, "/destino");
    for (nome, valor) in &req_b[0].headers {
        let minusculo = nome.to_ascii_lowercase();
        assert!(
            !matches!(
                minusculo.as_str(),
                "authorization" | "cookie" | "tenantid" | "x-custom-segredo"
            ),
            "cabeçalho {nome} vazou cross-origin"
        );
        for segredo in [
            "SEGREDO-QUERY-A",
            "TOKEN-HEADER-A",
            "TENANT-HEADER-A",
            "CUSTOM-HEADER-A",
            "COOKIE-HEADER-A",
        ] {
            assert!(!valor.contains(segredo), "valor de {nome} vazou segredo");
        }
    }
    assert_eq!(req_b[0].header("accept"), Some("application/json"));
    servidor_a.finalizar();
    servidor_b.finalizar();

    // 301/302/303 cross-origin após POST degradam para GET sem corpo/segredo.
    for status in [301u16, 302, 303] {
        let servidor_b = ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, "ok-b")]);
        let destino = servidor_b.url("/destino");
        let servidor_a = ServidorSintetico::iniciar(vec![
            RespostaSintetica::new(status, "").com_header("Location", &destino)
        ]);
        let req = HttpRequest::post_form(
            servidor_a.url("/consulta"),
            vec![
                (
                    "txtNumChaveDocumento".to_string(),
                    "CHAVE-CORPO-A".to_string(),
                ),
                ("acao".to_string(), "consultar".to_string()),
            ],
        )
        .with_header("Authorization", "Bearer TOKEN-POST-A")
        .with_header("tenantId", "TENANT-POST-A")
        .with_header("X-Sessao", "CUSTOM-POST-A")
        .with_secret("CHAVE-CORPO-A")
        .with_secret("TOKEN-POST-A")
        .with_secret("TENANT-POST-A")
        .with_secret("CUSTOM-POST-A");
        let resposta = cliente
            .execute(&req)
            .expect("redirect cross-origin POST degrada");
        assert_eq!(resposta.status, 200);
        let req_b = servidor_b.requisicoes();
        assert_eq!(req_b.len(), 1);
        assert_eq!(req_b[0].method, "GET");
        assert_eq!(req_b[0].path, "/destino");
        assert!(req_b[0].body.is_empty());
        assert!(req_b[0].header("authorization").is_none());
        assert!(req_b[0].header("tenantid").is_none());
        assert!(req_b[0].header("x-sessao").is_none());
        assert!(!req_b[0].body.contains("CHAVE-CORPO-A"));
        let req_a = servidor_a.requisicoes();
        assert_eq!(req_a.len(), 1);
        assert_eq!(req_a[0].method, "POST");
        assert!(req_a[0].body.contains("CHAVE-CORPO-A"));
        servidor_a.finalizar();
        servidor_b.finalizar();
    }

    // 307/308 cross-origin com POST são abortados sem contatar o destino.
    for status in [307u16, 308] {
        let listener_b = TcpListener::bind(("127.0.0.1", 0)).expect("porta b");
        let porta_b = listener_b.local_addr().expect("addr b").port();
        let destino = format!("http://127.0.0.1:{porta_b}/destino");
        let servidor_a = ServidorSintetico::iniciar(vec![
            RespostaSintetica::new(status, "").com_header("Location", &destino)
        ]);
        let req = HttpRequest::post_form(
            servidor_a.url("/consulta"),
            vec![(
                "txtNumChaveDocumento".to_string(),
                "CHAVE-307-A".to_string(),
            )],
        )
        .with_secret("CHAVE-307-A");
        let erro = cliente
            .execute(&req)
            .expect_err("307/308 cross-origin POST bloqueado");
        assert_eq!(erro.codigo, TransportErrorCode::RedirectBlocked);
        listener_b.set_nonblocking(true).expect("nonblocking");
        match listener_b.accept() {
            Err(erro) if erro.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => panic!("destino cross-origin recebeu conexão após 307/308 bloqueado"),
            Err(erro) => panic!("erro inesperado no listener: {erro}"),
        }
        assert_eq!(servidor_a.requisicoes().len(), 1);
        servidor_a.finalizar();
        drop(listener_b);
    }

    // 307 same-origin preserva método POST e corpo.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(307, "").com_header("Location", "/destino-mesmo-origem"),
        RespostaSintetica::new(200, "ok"),
    ]);
    let req = HttpRequest::post_form(
        servidor.url("/consulta"),
        vec![(
            "txtNumChaveDocumento".to_string(),
            "CHAVE-MESMA-ORIGEM".to_string(),
        )],
    )
    .with_secret("CHAVE-MESMA-ORIGEM");
    let resposta = cliente.execute(&req).expect("307 same-origin permitido");
    assert_eq!(resposta.status, 200);
    let reqs = servidor.requisicoes();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].method, "POST");
    assert!(reqs[1].body.contains("CHAVE-MESMA-ORIGEM"));
    servidor.finalizar();
}

#[test]
fn http_total_timeout_cobre_redirects_retries_e_backoff() {
    // Deadline total cobre a cadeia inteira de redirects (não reseta por salto).
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(302, "")
            .com_header("Location", "/destino")
            .com_atraso(Duration::from_millis(80)),
        RespostaSintetica::new(200, "ok").com_atraso(Duration::from_millis(80)),
    ]);
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.total_timeout = Duration::from_millis(120);
    cfg.read_timeout = Duration::from_secs(5);
    cfg.connect_timeout = Duration::from_secs(1);
    cfg.write_timeout = Duration::from_secs(1);
    cfg.max_retries = 0;
    cfg.max_redirects = 5;
    let cliente = ConcreteHttpClient::new(cfg);
    let inicio = Instant::now();
    let erro = cliente
        .execute(&HttpRequest::get(servidor.url("/inicio")))
        .expect_err("deadline total entre redirects");
    let decorrido = inicio.elapsed();
    assert_eq!(erro.codigo, TransportErrorCode::Timeout);
    assert!(
        decorrido < Duration::from_millis(600),
        "chamada passou do teto total: {decorrido:?}"
    );
    servidor.finalizar();

    // Deadline total também cobre retries/backoff (não espera o Retry-After inteiro).
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(503, "").com_header("Retry-After", "1")
    ]);
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.total_timeout = Duration::from_millis(100);
    cfg.read_timeout = Duration::from_secs(5);
    cfg.connect_timeout = Duration::from_secs(1);
    cfg.write_timeout = Duration::from_secs(1);
    cfg.max_retries = 2;
    cfg.retry_base_delay = Duration::from_secs(1);
    cfg.retry_max_delay = Duration::from_secs(2);
    cfg.retry_min_delay = Duration::ZERO;
    cfg.max_redirects = 0;
    let cliente = ConcreteHttpClient::new(cfg);
    let inicio = Instant::now();
    let erro = cliente
        .execute(&HttpRequest::get(servidor.url("/lento")))
        .expect_err("deadline total em retry/backoff");
    let decorrido = inicio.elapsed();
    assert_eq!(erro.codigo, TransportErrorCode::Timeout);
    assert!(
        decorrido < Duration::from_millis(500),
        "retry/backoff passou do teto total: {decorrido:?}"
    );
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();
}

#[test]
fn http_retry_post_desligado_e_gzip_limitado() {
    // POST não é retentado por padrão (retry_post = false).
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(503, "")]);
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.max_retries = 2;
    cfg.retry_base_delay = Duration::from_millis(1);
    cfg.retry_max_delay = Duration::from_millis(5);
    cfg.retry_min_delay = Duration::ZERO;
    let cliente = ConcreteHttpClient::new(cfg);
    let resposta = cliente
        .execute(&HttpRequest::post_form(
            servidor.url("/consulta"),
            vec![("acao".to_string(), "consultar".to_string())],
        ))
        .expect("POST retorna 503 sem retry automático");
    assert_eq!(resposta.status, 503);
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();

    // Limite de bytes é aplicado após a descompressão gzip.
    let original = vec![b'A'; 4096];
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&original).expect("gzip");
    let comprimido = encoder.finish().expect("gzip fim");
    assert!(comprimido.len() < original.len());
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new_bytes(200, comprimido).com_header("Content-Encoding", "gzip")
    ]);
    let mut cfg = ConcreteHttpConfig::default()
        .with_allowlist(["127.0.0.1"])
        .allow_loopback_http_for_tests();
    cfg.max_retries = 0;
    cfg.max_body_bytes = 128;
    let cliente = ConcreteHttpClient::new(cfg);
    let erro = cliente
        .execute(&HttpRequest::get(servidor.url("/gzip")))
        .expect_err("gzip acima do limite");
    assert_eq!(erro.codigo, TransportErrorCode::ResponseTooLarge);
    servidor.finalizar();

    // Cabeçalho de resposta acima do teto de 64 KiB é recusado.
    let header_grande = "x".repeat(70 * 1024);
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, "ok").com_header("X-Grande", &header_grande)
    ]);
    let erro_cabecalho = cliente
        .execute(&HttpRequest::get(servidor.url("/cabecalho-grande")))
        .expect_err("cabeçalho de resposta acima do limite");
    assert!(
        matches!(
            erro_cabecalho.codigo,
            TransportErrorCode::NetworkError
                | TransportErrorCode::TransportError
                | TransportErrorCode::InvalidUrl
        ),
        "código inesperado: {:?}",
        erro_cabecalho.codigo
    );
    servidor.finalizar();
}

#[test]
fn eproc_local_dois_passos_cookies_captcha_e_chave_invalida() {
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, EPROC_FORM)
            .com_header("Set-Cookie", "JSESSIONID=sessao-sintetica; Path=/"),
        RespostaSintetica::new(200, EPROC_SUCCESS),
    ]);
    let cliente = cliente_local(0);
    let target = EprocSearchTarget {
        id: "portal-eproc-sintetico".to_string(),
        court: "TJRS".to_string(),
        level: 1,
        base_url: format!("{}/eproc/", servidor.origem()),
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica".to_string(),
        allow_insecure_loopback_http: true,
    };
    let resultado = eproc::search_eproc_public_key_for_target(
        &cliente,
        &target,
        CNJ_EPROC,
        CHAVE_EPROC,
        "2026-09-18T12:00:00.000Z",
    )
    .expect("fluxo local eproc completo");
    assert_eq!(resultado.cnj, "50000017920268210016");
    assert_eq!(resultado.parties.len(), 4);
    assert_eq!(resultado.movements.len(), 3);
    assert_eq!(resultado.provenance.transport, "concrete-http-rustls");
    let serializado = serde_json::to_string(&resultado).expect("serializa resultado");
    assert!(!serializado.contains(CHAVE_EPROC));

    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 2);
    assert_eq!(chamadas[0].method, "GET");
    assert!(chamadas[0].path.starts_with(
        "/eproc/externo_controlador.php?acao=processo_consulta_publica_chave/consultar"
    ));
    assert_eq!(chamadas[1].method, "POST");
    assert!(chamadas[1]
        .path
        .starts_with("/eproc/controlador.php?acao=processo_consulta_publica_chave%2Fconsultar"));
    assert_eq!(
        chamadas[1].header("cookie"),
        Some("JSESSIONID=sessao-sintetica")
    );
    let referer_esperado = format!(
        "{}/eproc/externo_controlador.php?acao=processo_consulta_publica_chave/consultar",
        servidor.origem()
    );
    assert_eq!(
        chamadas[1].header("referer"),
        Some(referer_esperado.as_str())
    );
    assert!(chamadas[1]
        .body
        .contains("txtNumProcesso=5000001-79.2026.8.21.0016"));
    assert!(chamadas[1]
        .body
        .contains(&format!("txtNumChaveDocumento={CHAVE_EPROC}")));
    servidor.finalizar();

    // CAPTCHA encerra no GET, sem POST e sem chave em erro.
    let servidor =
        ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, EPROC_CAPTCHA_IMAGE)]);
    let target = EprocSearchTarget {
        id: "portal-eproc-sintetico".to_string(),
        court: "TJRS".to_string(),
        level: 1,
        base_url: format!("{}/eproc/", servidor.origem()),
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica".to_string(),
        allow_insecure_loopback_http: true,
    };
    let falha = eproc::search_eproc_public_key_for_target(
        &cliente,
        &target,
        CNJ_EPROC,
        CHAVE_EPROC,
        "2026-09-18T12:00:00.000Z",
    )
    .expect_err("captcha encerra fluxo");
    assert_eq!(falha.reason, EprocSearchFailureReason::CaptchaRequired);
    assert_eq!(falha.captcha_type, Some(eproc::CaptchaType::Image));
    assert!(!falha.error.contains(CHAVE_EPROC));
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();

    // Chave inválida no POST retorna KEY_INVALID sanitizado e sem vazar a chave.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, EPROC_FORM),
        RespostaSintetica::new(200, "<html><body>Chave de acesso inválida.</body></html>"),
    ]);
    let target = EprocSearchTarget {
        id: "portal-eproc-sintetico".to_string(),
        court: "TJRS".to_string(),
        level: 1,
        base_url: format!("{}/eproc/", servidor.origem()),
        public_search_path: "externo_controlador.php?acao=processo_consulta_publica".to_string(),
        allow_insecure_loopback_http: true,
    };
    let falha = eproc::search_eproc_public_key_for_target(
        &cliente,
        &target,
        CNJ_EPROC,
        CHAVE_EPROC,
        "2026-09-18T12:00:00.000Z",
    )
    .expect_err("chave inválida");
    assert_eq!(falha.reason, EprocSearchFailureReason::KeyInvalid);
    let erros = format!("{falha:?}");
    assert!(!erros.contains(CHAVE_EPROC));
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();
}

#[test]
fn eproc_status_do_get_e_retry_after() {
    let cliente = cliente_local(0);
    let cenarios = [
        (
            429u16,
            Some("2"),
            EprocSearchFailureReason::RateLimited,
            Some(2u64),
            "HTTP_429",
        ),
        (
            401,
            None,
            EprocSearchFailureReason::AuthRequired,
            None,
            "HTTP_401",
        ),
        (
            403,
            None,
            EprocSearchFailureReason::AuthRequired,
            None,
            "HTTP_403",
        ),
        (
            503,
            None,
            EprocSearchFailureReason::PortalUnavailable,
            None,
            "HTTP_503",
        ),
    ];
    for (status, retry_after, reason, retry_segundos, codigo) in cenarios {
        let body = if status == 429 {
            "<html>muitas consultas</html>"
        } else {
            ""
        };
        let mut resposta = RespostaSintetica::new(status, body);
        if let Some(valor) = retry_after {
            resposta = resposta.com_header("Retry-After", valor);
        }
        let servidor = ServidorSintetico::iniciar(vec![resposta]);
        let target = target_eproc_local(&servidor);
        let falha = eproc::search_eproc_public_key_for_target(
            &cliente,
            &target,
            CNJ_EPROC,
            CHAVE_EPROC,
            "2026-09-18T12:00:00.000Z",
        )
        .expect_err("status do GET deve falhar");
        assert_eq!(falha.reason, reason, "status {status}");
        assert_eq!(falha.retry_after_seconds, retry_segundos, "status {status}");
        assert_eq!(falha.error_code.as_deref(), Some(codigo), "status {status}");
        assert!(!falha.error.contains(CHAVE_EPROC));
        assert_eq!(
            servidor.requisicoes().len(),
            1,
            "status {status} não pode gerar POST"
        );
        servidor.finalizar();
    }

    // GET 200 com página de login sem formulário também é AUTH_REQUIRED.
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(
        200,
        "<html><body>Efetue o login para continuar.</body></html>",
    )]);
    let target = target_eproc_local(&servidor);
    let falha = eproc::search_eproc_public_key_for_target(
        &cliente,
        &target,
        CNJ_EPROC,
        CHAVE_EPROC,
        "2026-09-18T12:00:00.000Z",
    )
    .expect_err("página de login");
    assert_eq!(falha.reason, EprocSearchFailureReason::AuthRequired);
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();

    // POST 429 após formulário válido preserva Retry-After no erro tipado.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, EPROC_FORM),
        RespostaSintetica::new(429, "").com_header("Retry-After", "1"),
    ]);
    let target = target_eproc_local(&servidor);
    let falha = eproc::search_eproc_public_key_for_target(
        &cliente,
        &target,
        CNJ_EPROC,
        CHAVE_EPROC,
        "2026-09-18T12:00:00.000Z",
    )
    .expect_err("POST 429");
    assert_eq!(falha.reason, EprocSearchFailureReason::RateLimited);
    assert_eq!(falha.retry_after_seconds, Some(1));
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();
}

#[test]
fn eproc_redige_chave_ecoada_no_resultado_e_json() {
    let html_eco = EPROC_SUCCESS
        .replace(
            "PROCEDIMENTO COMUM CÍVEL",
            &format!("PROCEDIMENTO COMUM CÍVEL {CHAVE_EPROC}"),
        )
        .replace("CLIENTE TESTE", &format!("CLIENTE TESTE {CHAVE_EPROC}"))
        .replace(
            "Juntada de petição",
            &format!("Juntada de petição {CHAVE_EPROC}"),
        )
        .replace("PET2", &format!("PET2-{CHAVE_EPROC}"));
    assert!(html_eco.contains(CHAVE_EPROC));
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, EPROC_FORM),
        RespostaSintetica::new(200, html_eco),
    ]);
    let cliente = cliente_local(0);
    let target = target_eproc_local(&servidor);
    let resultado = eproc::search_eproc_public_key_for_target(
        &cliente,
        &target,
        CNJ_EPROC,
        CHAVE_EPROC,
        "2026-09-18T12:00:00.000Z",
    )
    .expect("consulta com eco da chave");
    let serializado = serde_json::to_string(&resultado).expect("serializa resultado");
    assert!(
        !serializado.contains(CHAVE_EPROC),
        "chave de acesso vazou no JSON do resultado"
    );
    assert!(
        !format!("{resultado:?}").contains(CHAVE_EPROC),
        "chave de acesso vazou no Debug do resultado"
    );
    assert!(
        serializado.contains("***"),
        "resultado deve registrar a redação por valor exato"
    );
    assert!(resultado.metadata.action_class.contains("***"));
    assert!(resultado
        .parties
        .iter()
        .any(|parte| parte.name.contains("***")));
    assert!(resultado
        .movements
        .iter()
        .any(|movimento| movimento.description.contains("***")));
    servidor.finalizar();
}

#[test]
fn datajud_local_busca_sigilo_retry_429_e_erros() {
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, DATAJUD_SEARCH)]);
    let cliente = cliente_local(0);
    let opcoes = DataJudSearchOptions {
        size: Some(25),
        from: Some(10),
        ..DataJudSearchOptions::default()
    };
    let resultado = datajud::search_datajud_processes_at(
        &cliente,
        &servidor.origem(),
        "tjrs",
        &[CNJ_TJRS.to_string()],
        CHAVE_DATAJUD,
        &opcoes,
    )
    .expect("busca DataJud local");
    assert_eq!(resultado.attempts, 1);
    assert_eq!(resultado.status_code, 200);
    assert_eq!(resultado.result.hits.len(), 1);
    assert_eq!(resultado.result.restricted, 1);
    assert!(!resultado.partial);
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(chamadas[0].method, "POST");
    assert_eq!(chamadas[0].path, "/api_publica_tjrs/_search");
    assert_eq!(
        chamadas[0].header("authorization"),
        Some(format!("APIKey {CHAVE_DATAJUD}").as_str())
    );
    let corpo: Value = serde_json::from_str(&chamadas[0].body).expect("corpo JSON");
    assert_eq!(corpo["size"], 25);
    assert_eq!(corpo["from"], 10);
    assert_eq!(
        corpo["query"]["match"]["numeroProcesso"],
        "00012341820248210001"
    );
    let serializado = serde_json::to_string(&resultado).expect("serializa saída");
    assert!(!serializado.contains(CHAVE_DATAJUD));
    servidor.finalizar();

    // 429 com Retry-After e retry limitado até sucesso.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(429, "").com_header("Retry-After", "1"),
        RespostaSintetica::new(200, DATAJUD_SEARCH),
    ]);
    let opcoes = DataJudSearchOptions {
        max_attempts: 2,
        retry_base_delay_ms: 1,
        retry_max_delay_ms: 5,
        min_retry_after_ms: 0,
        size: None,
        from: None,
    };
    let resultado = datajud::search_datajud_processes_at(
        &cliente,
        &servidor.origem(),
        "tjrs",
        &[CNJ_TJRS.to_string()],
        CHAVE_DATAJUD,
        &opcoes,
    )
    .expect("retry após 429");
    assert_eq!(resultado.attempts, 2);
    assert_eq!(resultado.result.hits.len(), 1);
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();

    // 429 persistente: erro tipado com Retry-After e sem chave.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(429, "").com_header("Retry-After", "1"),
        RespostaSintetica::new(429, "").com_header("Retry-After", "1"),
    ]);
    let erro = datajud::search_datajud_processes_at(
        &cliente,
        &servidor.origem(),
        "tjrs",
        &[CNJ_TJRS.to_string()],
        CHAVE_DATAJUD,
        &opcoes,
    )
    .expect_err("429 persistente");
    assert_eq!(erro.kind, DataJudFlowErrorKind::RateLimited);
    assert_eq!(erro.status_code, Some(429));
    assert_eq!(erro.retry_after_seconds, Some(1));
    assert_eq!(erro.attempts, Some(2));
    assert!(!erro.message.contains(CHAVE_DATAJUD));
    servidor.finalizar();

    // 401/403 rejeita a chave sem retry.
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(403, "")]);
    let erro = datajud::search_datajud_processes_at(
        &cliente,
        &servidor.origem(),
        "tjrs",
        &[CNJ_TJRS.to_string()],
        CHAVE_DATAJUD,
        &opcoes,
    )
    .expect_err("403 rejeita chave");
    assert_eq!(erro.kind, DataJudFlowErrorKind::Forbidden);
    assert_eq!(erro.status_code, Some(403));
    assert_eq!(erro.attempts, Some(1));
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();

    // Chave ausente falha antes da rede.
    let sem_chave = datajud::search_datajud_processes_at(
        &cliente,
        "http://127.0.0.1:9",
        "tjrs",
        &[CNJ_TJRS.to_string()],
        "   ",
        &opcoes,
    )
    .expect_err("chave ausente");
    assert_eq!(sem_chave.kind, DataJudFlowErrorKind::NotAuthenticated);

    // Lote acima do limite é rejeitado localmente.
    let lote_grande: Vec<String> = (0..21).map(|_| CNJ_TJRS.to_string()).collect();
    let erro_lote = datajud::search_datajud_processes_at(
        &cliente,
        "http://127.0.0.1:9",
        "tjrs",
        &lote_grande,
        CHAVE_DATAJUD,
        &opcoes,
    )
    .expect_err("lote acima do limite");
    assert_eq!(erro_lote.kind, DataJudFlowErrorKind::InvalidRequest);

    // 500/502/503 são erros de servidor tipados (sem retry quando max_attempts=1).
    let opcoes_uma_tentativa = DataJudSearchOptions {
        max_attempts: 1,
        retry_base_delay_ms: 0,
        retry_max_delay_ms: 0,
        min_retry_after_ms: 0,
        size: None,
        from: None,
    };
    for status in [500u16, 502, 503] {
        let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(status, "")]);
        let erro = datajud::search_datajud_processes_at(
            &cliente,
            &servidor.origem(),
            "tjrs",
            &[CNJ_TJRS.to_string()],
            CHAVE_DATAJUD,
            &opcoes_uma_tentativa,
        )
        .expect_err("erro transitório persistente");
        assert_eq!(erro.kind, DataJudFlowErrorKind::Server, "status {status}");
        assert_eq!(erro.status_code, Some(status));
        assert_eq!(erro.attempts, Some(1));
        assert_eq!(servidor.requisicoes().len(), 1);
        servidor.finalizar();
    }

    // `from` acima do limite público é rejeitado localmente sem rede.
    let opcoes_from = DataJudSearchOptions {
        from: Some(10_001),
        ..DataJudSearchOptions::default()
    };
    let erro_from = datajud::search_datajud_processes_at(
        &cliente,
        "http://127.0.0.1:9",
        "tjrs",
        &[CNJ_TJRS.to_string()],
        CHAVE_DATAJUD,
        &opcoes_from,
    )
    .expect_err("from acima do limite");
    assert_eq!(erro_from.kind, DataJudFlowErrorKind::InvalidRequest);
    assert!(erro_from.message.contains("10000"));

    // Chave resolvida em runtime (argumento > ambiente > vazio; sem embutida).
    assert_eq!(
        datajud::resolve_datajud_api_key(
            Some("  Authorization: APIKey chave-sintetica-arg  "),
            Some(CHAVE_DATAJUD)
        ),
        "chave-sintetica-arg"
    );
    assert_eq!(
        datajud::resolve_datajud_api_key(None, Some(CHAVE_DATAJUD)),
        CHAVE_DATAJUD
    );
    assert_eq!(datajud::resolve_datajud_api_key(None, None), "");
}

#[test]
fn djen_local_pagina_janela_parse_retry_e_limites() {
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, DJEN_PAGE)]);
    let cliente = cliente_local(0);
    let opcoes = DjenFetchOptions {
        allow_loopback_http_test: true,
        ..DjenFetchOptions::default()
    };
    let fim = DateOnly::new(2024, 3, 28).expect("data sintética");
    let janela = djen::djen_query_window(fim, Some(2), None);
    assert_eq!(janela.start, "2024-03-27");
    assert_eq!(janela.end, "2024-03-28");
    let query = DjenQuery::by_process(CNJ_TJRS, &janela.start, &janela.end);
    let resultado = djen::fetch_djen_page(
        &cliente,
        Some(&servidor.url("/api/v1/comunicacao")),
        &query,
        1,
        100,
        &opcoes,
    )
    .expect("página DJEN local");
    assert_eq!(resultado.page.announced_count, 2);
    assert_eq!(resultado.page.items.len(), 2);
    assert_eq!(resultado.raw_received, 2);
    assert_eq!(resultado.attempts, 1);
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(chamadas[0].method, "GET");
    assert!(chamadas[0].path.starts_with("/api/v1/comunicacao?"));
    assert!(chamadas[0]
        .path
        .contains("numeroProcesso=00012341820248210001"));
    assert!(chamadas[0]
        .path
        .contains("dataDisponibilizacaoInicio=2024-03-27"));
    assert!(chamadas[0]
        .path
        .contains("dataDisponibilizacaoFim=2024-03-28"));
    assert!(chamadas[0].path.contains("pagina=1"));
    assert!(chamadas[0].path.contains("itensPorPagina=100"));
    assert!(chamadas[0]
        .header("accept")
        .is_some_and(|valor| valor.contains("application/json")));
    servidor.finalizar();

    // 200 malformado tenta novamente e depois parseia.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, "{\"sem\":\"itens\"}"),
        RespostaSintetica::new(200, DJEN_PAGE),
    ]);
    let opcoes_retry = DjenFetchOptions {
        max_attempts: 2,
        retry_base_delay_ms: 1,
        retry_max_delay_ms: 5,
        min_retry_after_ms: 0,
        allow_loopback_http_test: true,
    };
    let resultado = djen::fetch_djen_page(
        &cliente,
        Some(&servidor.url("/api/v1/comunicacao")),
        &query,
        1,
        100,
        &opcoes_retry,
    )
    .expect("retry de 200 malformado");
    assert_eq!(resultado.attempts, 2);
    assert_eq!(resultado.page.items.len(), 2);
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();

    // 429 persistente honra Retry-After e devolve erro tipado.
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(429, "").com_header("Retry-After", "1"),
        RespostaSintetica::new(429, "").com_header("Retry-After", "1"),
    ]);
    let erro = djen::fetch_djen_page(
        &cliente,
        Some(&servidor.url("/api/v1/comunicacao")),
        &query,
        1,
        100,
        &opcoes_retry,
    )
    .expect_err("429 persistente DJEN");
    assert_eq!(erro.kind, DjenFetchErrorKind::RateLimited);
    assert_eq!(erro.status_code, Some(429));
    assert_eq!(erro.retry_after_seconds, Some(1));
    assert_eq!(erro.attempts, Some(2));
    servidor.finalizar();

    // 403 não é retentado e 500 persistente vira erro de servidor tipado.
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(403, "")]);
    let erro = djen::fetch_djen_page(
        &cliente,
        Some(&servidor.url("/api/v1/comunicacao")),
        &query,
        1,
        100,
        &opcoes_retry,
    )
    .expect_err("403 DJEN");
    assert_eq!(erro.kind, DjenFetchErrorKind::UnexpectedStatus);
    assert_eq!(erro.status_code, Some(403));
    assert_eq!(erro.attempts, Some(1));
    assert_eq!(servidor.requisicoes().len(), 1);
    servidor.finalizar();

    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(500, "").com_header("Retry-After", "1"),
        RespostaSintetica::new(500, "").com_header("Retry-After", "1"),
    ]);
    let erro = djen::fetch_djen_page(
        &cliente,
        Some(&servidor.url("/api/v1/comunicacao")),
        &query,
        1,
        100,
        &opcoes_retry,
    )
    .expect_err("500 persistente DJEN");
    assert_eq!(erro.kind, DjenFetchErrorKind::Server);
    assert_eq!(erro.status_code, Some(500));
    assert_eq!(erro.retry_after_seconds, Some(1));
    assert_eq!(erro.attempts, Some(2));
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();

    // Endpoint fora do oficial sem loopback explícito é bloqueado sem rede.
    let opcoes_padrao = DjenFetchOptions::default();
    let erro_policy = djen::fetch_djen_page(
        &cliente,
        Some("http://127.0.0.1:9/api/v1/comunicacao"),
        &query,
        1,
        100,
        &opcoes_padrao,
    )
    .expect_err("endpoint local sem policy de teste");
    assert_eq!(erro_policy.kind, DjenFetchErrorKind::Policy);
}

#[test]
fn domicilio_local_lista_ticket_central_html_e_normalizacao() {
    let sessao = DomicilioSession {
        access_token: TOKEN_DOMICILIO.to_string(),
        tenant_id: TENANT_DOMICILIO.to_string(),
    };

    // Listagem da API de comunicações do representante.
    let servidor =
        ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, DOMICILIO_COMUNICACOES)]);
    let origens = origens_locais(&servidor);
    let cliente = cliente_local(0);
    let params = DomicilioListingParams::for_window("2026-09-18", "2026-09-19", 0);
    let listagem = domicilio::list_domicilio_communications_with_policy(
        &cliente,
        &servidor.url("/domicilio-eletronico"),
        &sessao,
        &params,
        5,
        &origens,
        true,
    )
    .expect("listagem Domicílio local");
    assert_eq!(listagem.items.len(), 2);
    assert_eq!(listagem.pages.len(), 1);
    assert!(!listagem.truncated);
    assert_eq!(listagem.total_elements, Some(2));
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(chamadas[0].method, "GET");
    assert!(chamadas[0]
        .path
        .starts_with("/domicilio-eletronico/api/v1/comunicacoes-representantes?"));
    assert!(chamadas[0].path.contains("dataInicio=2026-09-18"));
    assert!(chamadas[0].path.contains("dataFim=2026-09-19"));
    assert!(chamadas[0].path.contains("pagina=0"));
    assert_eq!(
        chamadas[0].header("authorization"),
        Some(format!("Bearer {TOKEN_DOMICILIO}").as_str())
    );
    assert_eq!(chamadas[0].header("tenantid"), Some(TENANT_DOMICILIO));
    servidor.finalizar();

    // Ticket oficial por processo/comunicação (GET, sem ciência).
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(
        200,
        "{\"numeroComunicacao\":\"DOM-9001\",\"texto\":\"Intimação sintética\"}",
    )]);
    let origens = origens_locais(&servidor);
    let ticket = domicilio::fetch_domicilio_ticket_with_policy(
        &cliente,
        &servidor.url("/domicilio-eletronico"),
        &sessao,
        CNJ_TJRS,
        "DOM-9001",
        &origens,
        true,
    )
    .expect("ticket Domicílio local");
    assert_eq!(ticket["numeroComunicacao"], "DOM-9001");
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(
        chamadas[0].path,
        "/domicilio-eletronico/api/v1/processo/00012341820248210001/comunicacao/DOM-9001/ticket"
    );
    assert_eq!(
        chamadas[0].header("authorization"),
        Some(format!("Bearer {TOKEN_DOMICILIO}").as_str())
    );
    servidor.finalizar();

    // 401 não vaza token nem corpo remoto.
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(
        401,
        format!("corpo-remoto-com-{TOKEN_DOMICILIO}"),
    )]);
    let origens = origens_locais(&servidor);
    let erro = domicilio::fetch_domicilio_ticket_with_policy(
        &cliente,
        &servidor.url("/domicilio-eletronico"),
        &sessao,
        CNJ_TJRS,
        "DOM-9001",
        &origens,
        true,
    )
    .expect_err("401 sanitizado");
    assert_eq!(erro.code, "DOMICILIO_UNAUTHORIZED");
    assert_eq!(erro.status_code, 401);
    let erro_txt = format!(
        "{erro:?} {}",
        serde_json::to_string(&erro).unwrap_or_default()
    );
    assert!(!erro_txt.contains(TOKEN_DOMICILIO));
    assert!(!erro_txt.contains("corpo-remoto"));
    servidor.finalizar();

    // Página JSON da API da Central.
    let servidor =
        ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, DOMICILIO_CENTRAL_PAGE)]);
    let origens = origens_locais(&servidor);
    let pagina = domicilio::fetch_domicilio_central_page_with_policy(
        &cliente,
        &servidor.url("/api/v1/comunicacao"),
        &sessao,
        "RS",
        "000000",
        "2026-09-18",
        "2026-09-19",
        0,
        &origens,
        true,
    )
    .expect("página da Central local");
    assert_eq!(pagina.items.len(), 1);
    assert_eq!(pagina.total, Some(1));
    assert!(!pagina.has_next);
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(
        chamadas[0].path.split('?').next(),
        Some("/api/v1/comunicacao")
    );
    assert!(chamadas[0].path.contains("ufOab=RS"));
    assert!(chamadas[0].path.contains("numeroOab=000000"));
    assert!(chamadas[0]
        .path
        .contains("dataDisponibilizacaoInicio=2026-09-18"));
    assert!(chamadas[0].path.contains("djen=false"));
    assert!(chamadas[0].path.contains("pagina=1"));
    assert_eq!(
        chamadas[0].header("authorization"),
        Some(format!("Bearer {TOKEN_DOMICILIO}").as_str())
    );
    assert_eq!(chamadas[0].header("tenantid"), Some(TENANT_DOMICILIO));
    servidor.finalizar();

    // Paginação da Central + mapeamento + normalizador existentes.
    let fixture_central: Value =
        serde_json::from_str(DOMICILIO_CENTRAL_PAGE).expect("fixture central JSON");
    let item1 = fixture_central["dadosResposta"]["items"][0].clone();
    let mut item2 = item1.clone();
    item2["numeroComunicacao"] = json!("DOM-CENTRAL-2");
    item2["hash"] = json!("hashCentralSintetico0002");
    let pagina1 = json!({
        "dadosResposta": { "items": [item1], "count": 2, "hasNext": true }
    });
    let pagina2 = json!({
        "dadosResposta": { "items": [item2], "count": 2, "hasNext": false }
    });
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, pagina1.to_string()),
        RespostaSintetica::new(200, pagina2.to_string()),
    ]);
    let origens = origens_locais(&servidor);
    let coleta = domicilio::collect_domicilio_central_communications_with_policy(
        &cliente,
        &servidor.url("/api/v1/comunicacao"),
        &sessao,
        "RS",
        "000000",
        "2026-09-18",
        "2026-09-19",
        5,
        "2026-09-18T12:00:00.000Z",
        &origens,
        true,
    )
    .expect("coleta paginada da Central");
    assert_eq!(coleta.items.len(), 2);
    assert_eq!(coleta.pages.len(), 2);
    assert_eq!(coleta.total, Some(2));
    assert!(!coleta.truncated);
    assert!(coleta.partial_error.is_none());
    assert_eq!(coleta.normalized.intimations.len(), 2);
    assert_eq!(coleta.normalized.resumo.normalizadas, 2);
    assert_eq!(
        coleta.normalized.intimations[0]
            .source_reported_deadline_source
            .as_deref(),
        Some("domicilio")
    );
    let serializado = serde_json::to_string(&coleta).expect("serializa coleta");
    assert!(!serializado.contains(TOKEN_DOMICILIO));
    assert!(!serializado.contains(TENANT_DOMICILIO));
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 2);
    assert!(chamadas[0].path.contains("pagina=1"));
    assert!(chamadas[1].path.contains("pagina=2"));
    servidor.finalizar();

    // HTML Spring da Central via GET real + parser determinístico.
    let servidor =
        ServidorSintetico::iniciar(vec![RespostaSintetica::new(200, DOMICILIO_CENTRAL_HTML)]);
    let origens = origens_locais(&servidor);
    let html = domicilio::fetch_domicilio_central_html_with_policy(
        &cliente,
        &servidor.origem(),
        &sessao,
        &origens,
        true,
    )
    .expect("HTML da Central local");
    assert!(html.has_central_marker);
    assert_eq!(html.forms.len(), 1);
    assert_eq!(
        html.forms[0].action.as_deref(),
        Some("/central-comunicacoes/buscar")
    );
    assert!(!format!("{html:?}").contains("csrf-sintetico-0001"));
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(chamadas[0].method, "GET");
    assert_eq!(chamadas[0].path, "/central-comunicacoes");
    assert!(chamadas[0]
        .header("accept")
        .is_some_and(|valor| valor.contains("text/html")));
    servidor.finalizar();

    // Falha em página posterior preserva itens já lidos e marca leitura parcial.
    let item_parcial = fixture_central["dadosResposta"]["items"][0].clone();
    let pagina_parcial = json!({
        "dadosResposta": { "items": [item_parcial], "count": 2, "hasNext": true }
    });
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(200, pagina_parcial.to_string()),
        RespostaSintetica::new(500, ""),
    ]);
    let origens = origens_locais(&servidor);
    let coleta = domicilio::collect_domicilio_central_communications_with_policy(
        &cliente,
        &servidor.url("/api/v1/comunicacao"),
        &sessao,
        "RS",
        "000000",
        "2026-09-18",
        "2026-09-19",
        5,
        "2026-09-18T12:00:00.000Z",
        &origens,
        true,
    )
    .expect("leitura parcial da Central");
    assert_eq!(coleta.items.len(), 1);
    assert_eq!(coleta.pages.len(), 1);
    assert_eq!(coleta.normalized.intimations.len(), 1);
    assert_eq!(coleta.total, Some(2));
    assert!(coleta.truncated);
    let erro_parcial = coleta.partial_error.expect("erro parcial preservado");
    assert_eq!(erro_parcial.code, "DOMICILIO_UNAVAILABLE");
    assert_eq!(erro_parcial.status_code, 500);
    assert_eq!(servidor.requisicoes().len(), 2);
    servidor.finalizar();

    // Retry-After em data HTTP RFC 7231 no Domicílio.
    let data_retry = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(30));
    let servidor = ServidorSintetico::iniciar(vec![
        RespostaSintetica::new(429, "").com_header("Retry-After", &data_retry)
    ]);
    let origens = origens_locais(&servidor);
    let erro_data = domicilio::fetch_domicilio_ticket_with_policy(
        &cliente,
        &servidor.url("/domicilio-eletronico"),
        &sessao,
        CNJ_TJRS,
        "DOM-9001",
        &origens,
        true,
    )
    .expect_err("429 com Retry-After em data");
    assert_eq!(erro_data.code, "DOMICILIO_RATE_LIMITED");
    assert_eq!(erro_data.status_code, 429);
    let segundos = erro_data
        .retry_after_seconds
        .expect("Retry-After em data deve virar segundos");
    assert!((1..=60).contains(&segundos), "segundos={segundos}");
    servidor.finalizar();
}

struct ClienteFixo {
    chamadas: RefCell<Vec<HttpRequest>>,
    resposta: HttpResponse,
}

impl HttpClient for ClienteFixo {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, http::TransportError> {
        self.chamadas.borrow_mut().push(request.clone());
        Ok(self.resposta.clone())
    }
}

#[test]
fn pje_get_confirmado_guarda_e_auth_pendente() {
    let portal = pje::get_pje_portal_by_id("pje-tjmt-1g").expect("portal PJe confirmado");
    let cliente = ClienteFixo {
        chamadas: RefCell::new(Vec::new()),
        resposta: HttpResponse::new(200, "<html>painel sintético</html>"),
    };
    let resposta =
        pje::fetch_pje_confirmed_route(&cliente, portal, "panel").expect("GET de rota confirmada");
    assert_eq!(resposta.status, 200);
    let chamadas = cliente.chamadas.borrow();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(chamadas[0].method, HttpMethod::Get);
    assert_eq!(chamadas[0].url, portal.confirmed_routes[0].1);
    drop(chamadas);

    // Rota não confirmada no registro não é inventada.
    let erro_rota = pje::fetch_pje_confirmed_route(&cliente, portal, "acervo")
        .expect_err("rota não confirmada");
    assert_eq!(erro_rota.code, "PJE-ROUTE-NOT-CONFIRMED");
    assert_eq!(cliente.chamadas.borrow().len(), 1);

    // POST mutante é bloqueado pela guarda sem chamar transporte.
    let rota_painel = portal.confirmed_routes[0].1;
    let mutante = HttpRequest::post_form(
        rota_painel,
        vec![("acao".to_string(), "darCiencia".to_string())],
    );
    let erro_mutacao = pje::execute_pje_read_only_request(&cliente, portal, &mutante)
        .expect_err("mutação bloqueada");
    assert_eq!(erro_mutacao.code, "PJE-READ-ONLY-BLOCKED");
    assert_eq!(
        erro_mutacao.blocked_reason.as_deref(),
        Some("blocked_mutation")
    );
    assert_eq!(cliente.chamadas.borrow().len(), 1);

    // GET com query mutante também é bloqueado.
    let get_mutante = HttpRequest::get(format!("{rota_painel}?acao=registrarCiencia&expediente=1"));
    let erro_get = pje::execute_pje_read_only_request(&cliente, portal, &get_mutante)
        .expect_err("query mutante bloqueada");
    assert_eq!(erro_get.code, "PJE-READ-ONLY-BLOCKED");
    assert_eq!(cliente.chamadas.borrow().len(), 1);

    // POST de autenticação SSO não é executado pelo transporte direto.
    let auth = HttpRequest::post_form(
        "https://sso.cloud.pje.jus.br/auth/realms/pje/protocol/openid-connect/auth",
        vec![
            ("username".to_string(), "teste@example.test".to_string()),
            ("password".to_string(), "senha-sintetica".to_string()),
        ],
    )
    .with_secret("senha-sintetica");
    let erro_auth = pje::execute_pje_read_only_request(&cliente, portal, &auth)
        .expect_err("auth pendente de navegador/A1");
    assert_eq!(erro_auth.code, "PJE-AUTH-NOT-IMPLEMENTED");
    assert_eq!(cliente.chamadas.borrow().len(), 1);
    assert!(!format!("{erro_auth:?}").contains("senha-sintetica"));

    // GET em origem confiável mas fora das rotas confirmadas é bloqueado.
    let nao_confirmada = HttpRequest::get("https://pje.tjmt.jus.br/pje/rota-nao-confirmada");
    let erro_nao_confirmada = pje::execute_pje_read_only_request(&cliente, portal, &nao_confirmada)
        .expect_err("rota não confirmada bloqueada");
    assert_eq!(erro_nao_confirmada.code, "PJE-READ-ONLY-BLOCKED");
    assert_eq!(
        erro_nao_confirmada.blocked_reason.as_deref(),
        Some("blocked_unconfirmed_route")
    );
    assert_eq!(cliente.chamadas.borrow().len(), 1);
}

type CenarioStatusPje = (
    u16,
    Option<&'static str>,
    &'static str,
    Option<u16>,
    Option<u64>,
);

#[test]
fn pje_local_servidor_status_retry_after_e_override() {
    let portal = pje::get_pje_portal_by_id("pje-tjmt-1g").expect("portal PJe confirmado");
    let cliente = cliente_local(0);
    let rota_painel = portal.confirmed_routes[0].1;
    let caminho_esperado = "/pje/Painel/painel_usuario/advogado.seam";
    assert!(rota_painel.starts_with("https://"));
    assert!(rota_painel.ends_with(caminho_esperado));

    // 200 no servidor local via override explícito de teste.
    let servidor = ServidorSintetico::iniciar(vec![RespostaSintetica::new(
        200,
        "<html>painel sintético</html>",
    )]);
    let resposta = pje::fetch_pje_confirmed_route_with_target(
        &cliente,
        portal,
        "panel",
        Some(&servidor.origem()),
        true,
    )
    .expect("GET PJe local");
    assert_eq!(resposta.status, 200);
    assert_eq!(resposta.body, "<html>painel sintético</html>");
    let chamadas = servidor.requisicoes();
    assert_eq!(chamadas.len(), 1);
    assert_eq!(chamadas[0].method, "GET");
    assert_eq!(chamadas[0].path, caminho_esperado);
    assert!(chamadas[0].header("authorization").is_none());
    servidor.finalizar();

    // Mapeamento de status/Retry-After em erro tipado PJe.
    let cenarios: [CenarioStatusPje; 5] = [
        (401, None, "PJE-AUTH-REQUIRED", Some(401), None),
        (403, None, "PJE-AUTH-REQUIRED", Some(403), None),
        (429, Some("1"), "PJE-RATE-LIMITED", Some(429), Some(1)),
        (503, Some("2"), "PJE-UNAVAILABLE", Some(503), Some(2)),
        (404, None, "PJE-HTTP-ERROR", Some(404), None),
    ];
    for (status, retry, code_esperado, status_esperado, retry_esperado) in cenarios {
        let mut resposta = RespostaSintetica::new(status, "");
        if let Some(valor) = retry {
            resposta = resposta.com_header("Retry-After", valor);
        }
        let servidor = ServidorSintetico::iniciar(vec![resposta]);
        let erro = pje::fetch_pje_confirmed_route_with_target(
            &cliente,
            portal,
            "panel",
            Some(&servidor.origem()),
            true,
        )
        .expect_err("status não-2xx PJe");
        assert_eq!(erro.code, code_esperado, "status {status}");
        assert_eq!(erro.status_code, status_esperado);
        assert_eq!(erro.retry_after_seconds, retry_esperado);
        assert_eq!(servidor.requisicoes().len(), 1);
        servidor.finalizar();
    }

    // Override local exige flag explícita e só aceita 127.0.0.1.
    let erro_flag = pje::fetch_pje_confirmed_route_with_target(
        &cliente,
        portal,
        "panel",
        Some("http://127.0.0.1:9"),
        false,
    )
    .expect_err("override sem flag");
    assert_eq!(erro_flag.code, "PJE-READ-ONLY-BLOCKED");
    assert_eq!(
        erro_flag.blocked_reason.as_deref(),
        Some("test_loopback_flag_required")
    );
    let erro_origem = pje::fetch_pje_confirmed_route_with_target(
        &cliente,
        portal,
        "panel",
        Some("https://exemplo.test"),
        true,
    )
    .expect_err("override fora do loopback");
    assert_eq!(erro_origem.code, "PJE-READ-ONLY-BLOCKED");
    assert_eq!(
        erro_origem.blocked_reason.as_deref(),
        Some("loopback_override_invalid")
    );
}
