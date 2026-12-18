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
use std::time::Duration;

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
    body: String,
    delay: Duration,
}

impl RespostaSintetica {
    fn new(status: u16, body: impl Into<String>) -> Self {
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
                let texto = montar_resposta(&resposta);
                let _ = stream.write_all(texto.as_bytes());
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

fn montar_resposta(resposta: &RespostaSintetica) -> String {
    let motivo = match resposta.status {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        401 => "Unauthorized",
        403 => "Forbidden",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut texto = format!("HTTP/1.1 {} {}\r\n", resposta.status, motivo);
    for (nome, valor) in &resposta.headers {
        texto.push_str(&format!("{nome}: {valor}\r\n"));
    }
    texto.push_str(&format!("Content-Length: {}\r\n", resposta.body.len()));
    texto.push_str("Connection: close\r\n\r\n");
    if resposta.status != 204 {
        texto.push_str(&resposta.body);
    }
    texto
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
}
