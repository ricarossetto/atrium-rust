//! Item 196 (Madrugada 3): fuzzing hostil e soak concorrente contra um servidor
//! TCP real (`serve_with_limits` com os limites de produção, porta efêmera e
//! `data_dir` 0700).
//!
//! O cliente fala HTTP/1.1 direto no socket, para poder enviar bytes que uma
//! biblioteca HTTP recusaria. Nenhuma resposta pode ser `500` e nenhum `panic`
//! pode ocorrer no processo, nem os que o servidor converteria em erro genérico.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Once, PoisonError, RwLock};
use std::time::{Duration, Instant};

use atrium_server::{build_router, serve_with_limits, HttpLimits};
use serde_json::{json, Value};
use tokio::runtime::Runtime;
use tokio::sync::oneshot;

use support::{setup_payload, test_config, PASSWORD, USERNAME};

// ---------------------------------------------------------------------------
// Contagem de panics e exclusão entre os testes deste binário
// ---------------------------------------------------------------------------

static PANICS: AtomicUsize = AtomicUsize::new(0);

/// O soak mede descritores e memória do processo inteiro, então roda sozinho; os
/// testes de fuzzing dividem o processo entre si. Um panic em qualquer um deles
/// aparece também nos que estiverem em curso, o que só torna a falha mais ruidosa.
static PROCESS: RwLock<()> = RwLock::new(());

fn count_panics() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.fetch_add(1, Ordering::SeqCst);
            previous(info);
        }));
    });
}

fn panics() -> usize {
    PANICS.load(Ordering::SeqCst)
}

// ---------------------------------------------------------------------------
// Cliente HTTP/1.1 mínimo
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("corpo não é JSON ({error}): {}", self.text()))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    }

    fn session_cookie(&self) -> String {
        self.head
            .lines()
            .filter_map(|line| line.split_once(':'))
            .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
            .filter_map(|(_, value)| value.split(';').next())
            .map(str::trim)
            .find(|pair| pair.starts_with("atrium_session=") && !pair.ends_with('='))
            .expect("cookie de sessão")
            .to_string()
    }
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).expect("conecta");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("prazo de leitura");
    stream
        .set_write_timeout(Some(Duration::from_secs(60)))
        .expect("prazo de escrita");
    stream
}

/// Lê uma resposta; `None` quando o servidor fecha sem responder.
fn read_reply(stream: &mut TcpStream, head_only: bool) -> Option<Reply> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let mut fill = |buffer: &mut Vec<u8>| match stream.read(&mut chunk) {
        Ok(0) => false,
        Ok(read) => {
            buffer.extend_from_slice(&chunk[..read]);
            true
        }
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::ConnectionReset | ErrorKind::BrokenPipe
            ) =>
        {
            false
        }
        Err(error) => panic!("leitura da resposta: {error}"),
    };
    let head_end = loop {
        if let Some(at) = buffer.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
            break at + 4;
        }
        if !fill(&mut buffer) {
            assert!(buffer.is_empty(), "resposta cortada nos cabeçalhos");
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut reply = Reply {
        status: head
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("linha de status"),
        head,
        body: Vec::new(),
    };
    let mut body = buffer.split_off(head_end);
    if !head_only && !matches!(reply.status, 204 | 304) {
        let length = reply
            .header("content-length")
            .map(|raw| raw.parse::<usize>().expect("content-length"));
        while length.is_none_or(|length| body.len() < length) && fill(&mut body) {}
        assert!(
            length.is_none_or(|length| body.len() == length),
            "corpo cortado"
        );
    }
    reply.body = body;
    Some(reply)
}

/// Envia bytes crus em conexão própria. O servidor pode responder antes de ler
/// tudo (ex.: `413`), então falha de escrita não impede a leitura da resposta.
fn exchange(addr: SocketAddr, request: &[u8]) -> Option<Reply> {
    exchange_raw(addr, request, false)
}

/// `incomplete`: avisa que nada mais virá, para não esperar os prazos do servidor.
fn exchange_raw(addr: SocketAddr, request: &[u8], incomplete: bool) -> Option<Reply> {
    let mut stream = connect(addr);
    let _ = stream.write_all(request);
    if incomplete {
        let _ = stream.shutdown(Shutdown::Write);
    }
    read_reply(&mut stream, request.starts_with(b"HEAD "))
}

#[derive(Clone, Copy)]
struct Auth<'a> {
    cookie: &'a str,
    csrf: &'a str,
}

fn build(
    method: &str,
    path: &str,
    auth: Option<Auth<'_>>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n");
    if let Some(auth) = auth {
        head += &format!("Cookie: {}\r\nX-CSRF-Token: {}\r\n", auth.cookie, auth.csrf);
    }
    let has = |name: &str| extra.iter().any(|(key, _)| key.eq_ignore_ascii_case(name));
    if !body.is_empty() && !has("content-type") {
        head += "Content-Type: application/json\r\n";
    }
    if (!body.is_empty() || method == "POST") && !has("content-length") {
        head += &format!("Content-Length: {}\r\n", body.len());
    }
    for (name, value) in extra {
        head += &format!("{name}: {value}\r\n");
    }
    head += "\r\n";
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

/// Cliente do soak: reaproveita a conexão ou abre uma por requisição.
struct Client {
    addr: SocketAddr,
    keep_alive: bool,
    stream: Option<TcpStream>,
}

impl Client {
    fn new(addr: SocketAddr, keep_alive: bool) -> Self {
        Self {
            addr,
            keep_alive,
            stream: None,
        }
    }

    fn call(
        &mut self,
        method: &str,
        path: &str,
        auth: Option<Auth<'_>>,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let mut extra = extra.to_vec();
        if !self.keep_alive {
            extra.push(("Connection", "close"));
        }
        let request = build(method, path, auth, &extra, body);
        let mut stream = self.stream.take().unwrap_or_else(|| connect(self.addr));
        stream.write_all(&request).expect("envio");
        let reply = read_reply(&mut stream, method == "HEAD").expect("resposta");
        if self.keep_alive {
            self.stream = Some(stream);
        }
        reply
    }
}

// ---------------------------------------------------------------------------
// Servidor real
// ---------------------------------------------------------------------------

struct Server {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    runtime: Runtime,
}

impl Server {
    fn start(data_dir: &Path) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("runtime");
        let router =
            build_router(test_config(data_dir, &data_dir.join("sem-ui"))).expect("roteador");
        let listener = runtime
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .expect("porta efêmera");
        let addr = listener.local_addr().expect("endereço");
        let (stop, stopped) = oneshot::channel::<()>();
        let task = runtime.spawn(serve_with_limits(
            listener,
            router,
            HttpLimits::default(),
            async move {
                let _ = stopped.await;
            },
        ));
        Self {
            addr,
            stop: Some(stop),
            task: Some(task),
            runtime,
        }
    }

    /// Encerramento gracioso: precisa terminar sozinho e sem erro.
    fn stop(mut self) {
        let _ = self.stop.take().expect("sinal").send(());
        let task = self.task.take().expect("tarefa");
        self.runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(30), task).await })
            .expect("encerramento no prazo")
            .expect("servidor sem panic")
            .expect("servidor sem erro");
    }
}

fn private_data_dir(root: &Path) -> PathBuf {
    let data_dir = root.join("data");
    fs::create_dir(&data_dir).expect("data_dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).expect("0700");
    }
    data_dir
}

fn post(addr: SocketAddr, path: &str, auth: Option<Auth<'_>>, body: &Value) -> Reply {
    let request = build("POST", path, auth, &[], body.to_string().as_bytes());
    exchange(addr, &request).expect("resposta")
}

fn get(addr: SocketAddr, path: &str, auth: Auth<'_>) -> Reply {
    exchange(addr, &build("GET", path, Some(auth), &[], b"")).expect("resposta")
}

struct Login {
    cookie: String,
    csrf: String,
}

impl Login {
    fn from(reply: &Reply) -> Self {
        assert_eq!(reply.status, 200, "{}", reply.text());
        Self {
            cookie: reply.session_cookie(),
            csrf: reply.json()["csrfToken"]
                .as_str()
                .expect("csrf")
                .to_string(),
        }
    }

    fn auth(&self) -> Auth<'_> {
        Auth {
            cookie: &self.cookie,
            csrf: &self.csrf,
        }
    }
}

fn setup(addr: SocketAddr) -> Login {
    let begin = post(addr, "/api/auth/setup", None, &setup_payload());
    assert_eq!(begin.status, 200, "{}", begin.text());
    let token = begin.json()["setupToken"].clone();
    Login::from(&post(
        addr,
        "/api/auth/setup/verify",
        None,
        &json!({ "setupToken": token, "skipMfa": true }),
    ))
}

fn assert_healthy(addr: SocketAddr, after: &str) {
    let reply = exchange(addr, &build("GET", "/api/health", None, &[], b"")).expect("saúde");
    assert_eq!(reply.status, 200, "depois de {after}: {}", reply.text());
    let health = reply.json();
    assert_eq!(health["ok"], true, "depois de {after}");
    assert_eq!(health["storeIntegrity"], "ok", "depois de {after}");
}

// ---------------------------------------------------------------------------
// Fuzzing
// ---------------------------------------------------------------------------

/// Resultado aceito de uma requisição hostil. `500` nunca é aceito.
enum Expect {
    /// Exatamente um destes códigos.
    Status(&'static [u16]),
    /// Recusa `4xx`.
    Refused,
    /// Recusa `4xx` ou conexão encerrada: HTTP que nem chega ao roteador.
    RefusedOrClosed,
}

struct Fuzzer {
    addr: SocketAddr,
    data_dir: String,
    sent: usize,
    closed: usize,
    statuses: BTreeMap<u16, usize>,
    failures: Vec<String>,
}

impl Fuzzer {
    fn send(&mut self, name: &str, request: &[u8], expect: &Expect) -> Option<Reply> {
        let before = panics();
        let incomplete = name.starts_with("incompleta:");
        let reply = exchange_raw(self.addr, request, incomplete);
        self.sent += 1;
        let ok = match (&reply, expect) {
            (None, Expect::RefusedOrClosed) => true,
            (None, _) => false,
            (Some(reply), Expect::Status(codes)) => codes.contains(&reply.status),
            (Some(reply), _) => (400..500).contains(&reply.status),
        };
        let status = reply.as_ref().map(|reply| reply.status);
        match status {
            Some(status) => *self.statuses.entry(status).or_default() += 1,
            None => self.closed += 1,
        }
        let text = reply.as_ref().map(Reply::text).unwrap_or_default();
        let excerpt: String = text.chars().take(160).collect();
        if !ok {
            self.failures.push(format!("{name}: {status:?} {excerpt}"));
        }
        if panics() != before {
            self.failures.push(format!("{name}: panic no servidor"));
        }
        if status.is_some_and(|status| status >= 400)
            && (text.contains(&self.data_dir) || text.contains("panicked"))
        {
            self.failures
                .push(format!("{name}: detalhe interno vazou: {excerpt}"));
        }
        reply
    }

    /// Fecha um bloco: relata todas as falhas de uma vez e confere a saúde.
    fn checkpoint(&mut self, block: &str) {
        assert!(
            self.failures.is_empty(),
            "{block}: {} falha(s)\n{}",
            self.failures.len(),
            self.failures.join("\n")
        );
        assert_healthy(self.addr, block);
    }
}

fn base_state() -> Value {
    json!({
        "schemaVersion": 12,
        "settings": { "officeName": "Escritório Sintético", "documentNamingTemplate": "{cliente}" },
        "processes": [{
            "id": "p-1", "number": "0000101-90.2024.8.21.0001", "client": "Cliente Um",
            "feeAmount": 1500.5, "feePercentage": 30, "status": "ativo",
            "feeInstallments": [{ "id": "i-1", "amount": 100, "dueDate": "2025-03-01", "status": "pendente" }],
            "expenses": [{ "id": "e-1", "amount": 10, "date": "2025-01-10" }]
        }],
        "contacts": [{ "id": "c-1", "name": "Contato Um", "email": "um@example.test" }],
        "tasks": [{ "id": "t-1", "title": "Tarefa Um", "dueDate": "2025-04-01", "status": "pendente" }],
        "leads": [{ "id": "l-1", "name": "Lead Um", "status": "novo", "estimatedFee": 900,
                    "registeredAt": "2025-01-02" }],
        "financialEntries": [{ "id": "f-1", "amount": 50, "date": "2025-02-01", "status": "pago" }]
    })
}

fn state_body(state: &Value, revision: &str) -> Vec<u8> {
    json!({ "state": state, "expectedRevision": revision })
        .to_string()
        .into_bytes()
}

/// Cálculos válidos de cada tipo; também são as sementes das mutações.
fn calculation_seeds() -> Vec<Value> {
    vec![
        json!({ "kind": "previdenciario", "payload": {
            "sexo": "masculino", "idadeAnos": 60, "tempoContribuicaoMeses": 420,
            "expectativaSobrevidaAnos": "22.5"
        } }),
        json!({ "kind": "previdenciario", "payload": {
            "sexo": "feminino", "teto": "7786.02", "piso": "1412.00", "divisorMinimo": true,
            "dataNascimento": "1964-05-05", "dataReferencia": "2024-06-01",
            "competencias": [
                { "competencia": "2024-01", "salario": "3000.00" },
                { "competencia": "2024-02", "salario": "3100.00" }
            ]
        } }),
        json!({ "kind": "lc142", "payload": {
            "sex": "M", "birthDate": "1965-01-10", "der": "2025-02-10", "modality": "tempo",
            "periods": [{ "start": "1990-01-01", "end": "2024-12-31", "degree": "leve" }]
        } }),
        json!({ "kind": "tempo_contribuicao", "payload": {
            "dataReferencia": "2025-01-01",
            "vinculos": [{ "inicio": "2000-01-01", "fim": "2010-12-31", "empresa": "Alfa",
                           "tipo": "empregado", "fator": 1.4 }]
        } }),
        json!({ "kind": "civel", "payload": {
            "atualizacaoAte": "2025-01-01", "custasFinais": "10.00",
            "itens": [{ "id": "i-1", "especie": "debito", "data": "2024-01-01", "valor": "1000.00" }]
        } }),
        json!({ "kind": "trabalhista", "payload": {
            "salario": "3000.00", "admissao": "2020-01-10", "desligamento": "2024-06-20",
            "tipoDesligamento": "sem_justa_causa", "diasTrabalhados": 20, "feriasVencidas": 1,
            "saldoFgts": "5000.00", "descontos": [{ "descricao": "Vale", "valor": "10.00" }],
            "tributacao": { "ano": 2026, "dependentes": 1 }
        } }),
        json!({ "kind": "cnis", "payload": { "text": "01/2024 2.500,00\n02/2024 2.700,00\n" } }),
    ]
}

/// Valores que substituem cada folha dos corpos válidos.
fn hostile_values() -> Vec<Value> {
    vec![
        Value::Null,
        json!(true),
        json!(-1),
        json!(i64::MIN),
        json!(i64::MAX),
        json!(u64::MAX),
        json!(1e308),
        json!(-0.000_001),
        json!("NaN"),
        json!("Infinity"),
        json!("-99999999999999999999999999999999999999.99"),
        json!("2025-02-29"),
        json!("0000-01-01"),
        json!("9999-12-31"),
        json!("../../security.json"),
        json!("\u{202E}\u{0000}é́💥"),
        json!("9".repeat(5_000)),
        json!([]),
        json!({ "__proto__": { "admin": true } }),
    ]
}

/// Ponteiros JSON (RFC 6901) de todas as folhas.
fn leaves(value: &Value, at: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => map
            .iter()
            .for_each(|(key, item)| leaves(item, &format!("{at}/{key}"), out)),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(index, item)| leaves(item, &format!("{at}/{index}"), out)),
        _ => out.push(at.to_string()),
    }
}

/// Uma cópia do corpo por folha e valor hostil.
fn mutations(seed: &Value) -> Vec<(String, Value)> {
    let mut pointers = Vec::new();
    leaves(seed, "", &mut pointers);
    let mut out = Vec::new();
    for pointer in pointers {
        for (index, hostile) in hostile_values().into_iter().enumerate() {
            let mut copy = seed.clone();
            *copy.pointer_mut(&pointer).expect("folha") = hostile;
            out.push((format!("{pointer} <- hostil#{index}"), copy));
        }
    }
    out
}

/// JSON inválido, truncado ou aninhado além do razoável.
fn broken_bodies(valid: &str) -> Vec<(&'static str, Vec<u8>)> {
    let half = valid.len() / 2;
    vec![
        ("truncado", valid.as_bytes()[..half].to_vec()),
        ("sem fecho", valid.as_bytes()[..valid.len() - 1].to_vec()),
        ("aninhado aberto", "[".repeat(200_000).into_bytes()),
        (
            "aninhado fechado",
            format!("{}{}", "{\"a\":".repeat(5_000), "1").into_bytes(),
        ),
        ("NaN literal", b"{\"state\":{\"a\":NaN}}".to_vec()),
        ("expoente infinito", b"{\"state\":{\"a\":1e99999}}".to_vec()),
        (
            "utf-8 quebrado",
            b"{\"username\":\"\xff\xfe\xc0\"}".to_vec(),
        ),
        ("surrogate solto", b"{\"username\":\"\\ud800\"}".to_vec()),
        ("lixo no fim", format!("{valid}}}garbage").into_bytes()),
        ("bytes nulos", vec![0; 512]),
    ]
}

fn fuzz_wire(fuzz: &mut Fuzzer, auth: Auth<'_>) {
    let long = "a".repeat(600_000);
    let raw: Vec<(&str, Vec<u8>)> = vec![
        ("incompleta: linha vazia", b"\r\n\r\n\r\n".to_vec()),
        ("lixo binário", (0..=255u8).cycle().take(4096).collect()),
        ("versão HTTP inválida", b"GET /api/health HTTP/9.9\r\n\r\n".to_vec()),
        ("prefácio HTTP/2", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec()),
        ("nome de cabeçalho com espaço", b"GET /api/state HTTP/1.1\r\nHost : x\r\n\r\n".to_vec()),
        ("cabeçalho sem dois-pontos", b"GET /api/state HTTP/1.1\r\nHost\r\n\r\n".to_vec()),
        ("NUL no cabeçalho", b"GET /api/state HTTP/1.1\r\nHost: a\0b\r\n\r\n".to_vec()),
        ("content-length negativo", b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: -5\r\n\r\n".to_vec()),
        ("content-length conflitante", b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nContent-Length: 7\r\n\r\n{}".to_vec()),
        ("content-length gigante", b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999999999999999\r\n\r\n".to_vec()),
        ("chunk inválido", b"POST /api/auth/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\n{}\r\n0\r\n\r\n".to_vec()),
        ("cabeçalho de 600 KB", format!("GET /api/state HTTP/1.1\r\nHost: x\r\nX-Pad: {long}\r\n\r\n").into_bytes()),
        ("URI de 600 KB", format!("GET /api/search?q={long} HTTP/1.1\r\nHost: x\r\n\r\n").into_bytes()),
        ("mil cabeçalhos", format!("GET /api/state HTTP/1.1\r\nHost: x\r\n{}\r\n", "X-A: 1\r\n".repeat(1_000)).into_bytes()),
        ("incompleta: corpo menor que o anunciado", build("POST", "/api/auth/login", None, &[("Content-Length", "500")], b"{")),
        ("método inventado", build("FROB", "/api/state", Some(auth), &[], b"")),
    ];
    for (name, request) in raw {
        fuzz.send(name, &request, &Expect::RefusedOrClosed);
    }
    fuzz.checkpoint("protocolo");
}

fn fuzz_envelope(fuzz: &mut Fuzzer, auth: Auth<'_>) {
    // Método errado em cada rota.
    for (path, methods) in [
        ("/api/state", &["PUT", "DELETE", "PATCH", "OPTIONS"][..]),
        ("/api/search", &["POST", "DELETE"]),
        ("/api/calculations/run", &["GET", "PUT"]),
        ("/api/documents", &["PUT", "PATCH"]),
        ("/api/auth/login", &["GET", "DELETE"]),
        ("/api/auth/trusted-devices", &["POST", "PUT"]),
        ("/api/system/backups", &["DELETE", "PATCH"]),
        ("/api/system/updates", &["POST", "TRACE"]),
    ] {
        for method in methods {
            let request = build(method, path, Some(auth), &[], b"");
            fuzz.send(
                &format!("{method} {path}"),
                &request,
                &Expect::Status(&[405]),
            );
        }
    }

    // Content-Type errado e cookies corrompidos.
    let posts = [
        "/api/state",
        "/api/calculations/run",
        "/api/documents",
        "/api/auth/login",
        "/api/system/backups",
        "/api/system/updates/check",
    ];
    for path in posts {
        for mime in [
            "text/plain",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            ";;;",
            "json",
        ] {
            let request = build("POST", path, Some(auth), &[("Content-Type", mime)], b"{}");
            fuzz.send(
                &format!("{path} como {mime}"),
                &request,
                &Expect::Status(&[415]),
            );
        }
    }
    let token = auth.cookie.split_once('=').expect("cookie").1;
    let cookies = [
        "atrium_session=".to_string(),
        "atrium_session".to_string(),
        "=;=;;;==".to_string(),
        format!("atrium_session={}", &token[..token.len() / 2]),
        format!("atrium_session={token}x"),
        format!("atrium_session=\"{token}"),
        format!("atrium_session={}", "A".repeat(20_000)),
        "atrium_session=../../etc/passwd".to_string(),
        "atrium_session=\u{202E}\u{00E9}".to_string(),
        "atrium_session=%00%ff; keller_session=%00; keller_trusted=%00".to_string(),
        "a=b; ".repeat(2_000),
    ];
    for (index, cookie) in cookies.iter().enumerate() {
        let broken = Auth {
            cookie,
            csrf: auth.csrf,
        };
        for path in [
            "/api/state",
            "/api/search?q=um",
            "/api/documents",
            "/api/auth/trusted-devices",
            "/api/system/backups",
            "/api/system/updates",
        ] {
            let request = build("GET", path, Some(broken), &[], b"");
            fuzz.send(
                &format!("GET {path} cookie#{index}"),
                &request,
                &Expect::Status(&[401]),
            );
        }
        let request = build("POST", "/api/calculations/run", Some(broken), &[], b"{}");
        fuzz.send(
            &format!("POST cálculo cookie#{index}"),
            &request,
            &Expect::Status(&[401]),
        );
    }

    // CSRF, origem e pré-condições.
    let long = "z".repeat(10_000);
    for csrf in ["", "errado", "\u{202E}", long.as_str()] {
        for path in posts.iter().filter(|path| **path != "/api/auth/login") {
            let request = build("POST", path, Some(Auth { csrf, ..auth }), &[], b"{}");
            fuzz.send(
                &format!("{path} csrf {:.10}", csrf),
                &request,
                &Expect::Status(&[403]),
            );
        }
    }
    for (name, value) in [
        ("Origin", "http://atacante.example"),
        ("Origin", "null"),
        ("Origin", "http://a@127.0.0.1"),
        ("Origin", "\u{00E9}"),
        ("Sec-Fetch-Site", "cross-site"),
    ] {
        let request = build("POST", "/api/state", Some(auth), &[(name, value)], b"{}");
        fuzz.send(
            &format!("{name}: {value}"),
            &request,
            &Expect::Status(&[403]),
        );
    }
    for value in ["\"", "W/", "*, *", "\u{202E}", "\"a\", \"b\", c", ",,,,"] {
        let request = build(
            "GET",
            "/api/state",
            Some(auth),
            &[("If-None-Match", value)],
            b"",
        );
        let expect = if value == "*, *" {
            &[200, 304][..]
        } else {
            &[200]
        };
        fuzz.send(
            &format!("If-None-Match {value}"),
            &request,
            &Expect::Status(expect),
        );
        let body = json!({ "state": { "schemaVersion": 12 } }).to_string();
        let request = build(
            "POST",
            "/api/state",
            Some(auth),
            &[("If-Match", value)],
            body.as_bytes(),
        );
        fuzz.send(&format!("If-Match {value}"), &request, &Expect::Refused);
    }
    fuzz.checkpoint("cabeçalhos e sessão");
}

fn fuzz_paths(fuzz: &mut Fuzzer, auth: Auth<'_>) {
    let long = "a".repeat(5_000);
    for id in [
        "../security.json",
        "..%2F..%2Fsecurity.json",
        "%2e%2e%2f%2e%2e%2fsecurity.json",
        "%252e%252e%252fsecurity.json",
        "..%5C..%5Csecurity.json",
        "%E2%80%AEnosj.exe",
        "a%00b",
        "%",
        "%zz",
        "%FF%FE",
        "__proto__",
        long.as_str(),
    ] {
        for prefix in [
            "/api/documents",
            "/api/auth/trusted-devices",
            "/api/admin/invites",
            "/api/judicial/credentials",
        ] {
            let request = build("DELETE", &format!("{prefix}/{id}"), Some(auth), &[], b"");
            fuzz.send(
                &format!("DELETE {prefix}/{id:.40}"),
                &request,
                &Expect::Refused,
            );
        }
    }
    for query in [
        "q=%",
        "q=%zz",
        "q=%FF%FE",
        "q=%00",
        "limit=-1&q=a",
        "limit=NaN&q=a",
        "limit=0&q=a",
        "limit=99999999999999999999&q=a",
        "limit=1e9&q=a",
        "limit=&q=a",
    ] {
        for path in ["/api/search", "/api/documents"] {
            let request = build("GET", &format!("{path}?{query}"), Some(auth), &[], b"");
            fuzz.send(
                &format!("{path}?{query}"),
                &request,
                &Expect::Status(&[200, 400]),
            );
        }
    }
    let over = format!("q={}", "%C3%A9".repeat(201));
    let request = build("GET", &format!("/api/search?{over}"), Some(auth), &[], b"");
    fuzz.send(
        "busca com 201 caracteres",
        &request,
        &Expect::Status(&[400]),
    );
    for query in [
        "q=%E2%80%AE%CC%81%F0%9F%92%A5",
        "q=__proto__",
        "q=..%2F..%2F",
        "q=(.*)%2B%5B",
        "&&&==&q",
    ] {
        let request = build("GET", &format!("/api/search?{query}"), Some(auth), &[], b"");
        fuzz.send(&format!("busca {query}"), &request, &Expect::Status(&[200]));
    }
    fuzz.checkpoint("caminhos e consultas");
}

fn fuzz_state(fuzz: &mut Fuzzer, auth: Auth<'_>, mut revision: String) -> String {
    let valid = base_state();
    let valid_text = String::from_utf8(state_body(&valid, &revision)).expect("utf-8");
    for (name, body) in broken_bodies(&valid_text) {
        let request = build("POST", "/api/state", Some(auth), &[], &body);
        fuzz.send(&format!("estado {name}"), &request, &Expect::Status(&[400]));
    }

    let set = |pointer: &str, value: Value| {
        let mut state = valid.clone();
        *state.pointer_mut(pointer).expect("campo") = value;
        state
    };
    let with_key = |key: &str| {
        let mut state = valid.clone();
        state["contacts"][0][key] = json!({ "admin": true });
        state
    };
    let many: Vec<Value> = (0..501)
        .map(|n| json!({ "id": format!("e{n}"), "amount": 1 }))
        .collect();
    let refused = [
        ("__proto__", with_key("__proto__")),
        ("constructor", with_key("constructor")),
        ("prototype", with_key("prototype")),
        (
            "valor negativo",
            set("/financialEntries/0/amount", json!(-1)),
        ),
        ("valor NaN", set("/financialEntries/0/amount", json!("NaN"))),
        (
            "valor infinito",
            set("/processes/0/feeAmount", json!("inf")),
        ),
        (
            "percentual 101",
            set("/processes/0/feePercentage", json!(101)),
        ),
        (
            "29/02 inexistente",
            set("/financialEntries/0/date", json!("2025-02-29")),
        ),
        (
            "ano zero",
            set("/leads/0/registeredAt", json!("0000-01-01")),
        ),
        (
            "vencimento impossível",
            set(
                "/processes/0/feeInstallments/0/dueDate",
                json!("2025-13-45"),
            ),
        ),
        ("501 despesas", set("/processes/0/expenses", json!(many))),
        (
            "501 parcelas",
            set("/processes/0/feeInstallments", json!(many)),
        ),
        ("status inventado", set("/leads/0/status", json!("root"))),
        (
            "texto gigante",
            set("/leads/0/name", json!("x".repeat(100_000))),
        ),
        (
            "modelo com 11 marcadores",
            set("/settings/documentNamingTemplate", json!("{a}".repeat(11))),
        ),
        ("coleção não é lista", set("/contacts", json!({ "0": "x" }))),
        (
            "item não é objeto",
            set("/financialEntries", json!([1, "x", null])),
        ),
        ("schema futuro", set("/schemaVersion", json!(u64::MAX))),
    ];
    for (name, state) in &refused {
        let request = build(
            "POST",
            "/api/state",
            Some(auth),
            &[],
            &state_body(state, &revision),
        );
        fuzz.send(
            &format!("estado {name}"),
            &request,
            &Expect::Status(&[400, 422]),
        );
    }
    for body in [
        "null",
        "[]",
        "42",
        "\"x\"",
        "{}",
        "{\"state\":null}",
        "{\"state\":[]}",
        "{\"state\":{},\"expectedRevision\":7}",
        "{\"state\":{},\"expectedRevision\":{}}",
    ] {
        let request = build("POST", "/api/state", Some(auth), &[], body.as_bytes());
        fuzz.send(&format!("estado {body}"), &request, &Expect::Status(&[400]));
    }
    // Nada do que foi recusado pode ter sido gravado.
    let now = get(fuzz.addr, "/api/state", auth).json();
    assert_eq!(now["revision"], json!(revision), "recusa não grava");

    // Toda folha do estado trocada por cada valor hostil: aceita ou recusa, nunca quebra.
    for (name, state) in mutations(&valid) {
        let request = build(
            "POST",
            "/api/state",
            Some(auth),
            &[],
            &state_body(&state, &revision),
        );
        let reply = fuzz.send(
            &format!("estado {name}"),
            &request,
            &Expect::Status(&[200, 400, 403, 422]),
        );
        if let Some(reply) = reply.filter(|reply| reply.status == 200) {
            revision = reply.json()["revision"]
                .as_str()
                .expect("revisão")
                .to_string();
            // O que entrou precisa continuar legível e pesquisável.
            for path in ["/api/state", "/api/search?q=um"] {
                let read = build("GET", path, Some(auth), &[], b"");
                fuzz.send(
                    &format!("{path} após {name}"),
                    &read,
                    &Expect::Status(&[200]),
                );
            }
        }
    }
    fuzz.checkpoint("estado");
    revision
}

fn fuzz_calculations(fuzz: &mut Fuzzer, auth: Auth<'_>) {
    let path = "/api/calculations/run";
    for seed in calculation_seeds() {
        let kind = seed["kind"].as_str().expect("tipo").to_string();
        let request = build("POST", path, Some(auth), &[], seed.to_string().as_bytes());
        fuzz.send(&format!("{kind} válido"), &request, &Expect::Status(&[200]));
        for (name, body) in mutations(&seed) {
            let request = build("POST", path, Some(auth), &[], body.to_string().as_bytes());
            fuzz.send(
                &format!("{kind} {name}"),
                &request,
                &Expect::Status(&[200, 400, 422]),
            );
        }
    }
    let valid = calculation_seeds()[4].to_string();
    for (name, body) in broken_bodies(&valid) {
        let request = build("POST", path, Some(auth), &[], &body);
        fuzz.send(
            &format!("cálculo {name}"),
            &request,
            &Expect::Status(&[400]),
        );
    }
    let item = json!({ "id": "i", "especie": "debito", "data": "1900-01-01", "valor": "1.00" });
    let big = json!({ "kind": "civel", "payload": {
        "atualizacaoAte": "2025-01-01", "itens": vec![item; 5_000]
    } });
    let request = build("POST", path, Some(auth), &[], big.to_string().as_bytes());
    fuzz.send(
        "cível com 5000 itens",
        &request,
        &Expect::Status(&[200, 400]),
    );
    let huge = json!({ "kind": "civel", "payload": { "x": "x".repeat(1_100_000) } });
    let request = build("POST", path, Some(auth), &[], huge.to_string().as_bytes());
    fuzz.send("cálculo acima de 1 MiB", &request, &Expect::Status(&[413]));
    fuzz.checkpoint("cálculos");
}

fn fuzz_documents_and_system(fuzz: &mut Fuzzer, auth: Auth<'_>) {
    let seed = json!({ "name": "peca.txt", "mimeType": "text/plain", "contentBase64": "YWJj",
                       "processId": "p-1", "private": false });
    for (name, body) in broken_bodies(&seed.to_string()) {
        let request = build("POST", "/api/documents", Some(auth), &[], &body);
        fuzz.send(
            &format!("documento {name}"),
            &request,
            &Expect::Status(&[400]),
        );
    }
    for (name, body) in mutations(&seed) {
        let request = build(
            "POST",
            "/api/documents",
            Some(auth),
            &[],
            body.to_string().as_bytes(),
        );
        fuzz.send(
            &format!("documento {name}"),
            &request,
            &Expect::Status(&[201, 400, 403]),
        );
    }
    for content in ["", "====", "não é base64", "YWJ"] {
        let mut body = seed.clone();
        body["contentBase64"] = json!(content);
        let request = build(
            "POST",
            "/api/documents",
            Some(auth),
            &[],
            body.to_string().as_bytes(),
        );
        fuzz.send(
            &format!("documento base64 {content}"),
            &request,
            &Expect::Status(&[400]),
        );
    }

    // Backups: sem confirmação de identidade nada acontece; nome hostil não vira caminho.
    let request = build("POST", "/api/system/backups", Some(auth), &[], b"{}");
    fuzz.send("backup sem step-up", &request, &Expect::Status(&[403]));
    for name in [
        "../security.json",
        "/etc/passwd",
        "a\0b",
        "\u{202E}nosj",
        "",
        "..",
        "C:\\x",
        "%2e%2e",
    ] {
        let body = json!({ "name": name }).to_string();
        let headers = [("X-Step-Up-Token", "forjado")];
        let request = build(
            "POST",
            "/api/system/backups/restore",
            Some(auth),
            &headers,
            body.as_bytes(),
        );
        fuzz.send(&format!("restaurar {name:?}"), &request, &Expect::Refused);
    }
    for path in [
        "/api/system/backups",
        "/api/system/updates/check",
        "/api/system/updates/settings",
    ] {
        // Campo desconhecido é ignorado; sem instalação gerenciada a rota diz `503`.
        let expect = if path.ends_with("/settings") {
            // Corpo que o parser ignora ainda chega à exigência de step-up (403).
            &[400, 403, 413, 503][..]
        } else {
            &[400, 413]
        };
        for (name, body) in broken_bodies("{\"channel\":\"beta\"}") {
            let request = build("POST", path, Some(auth), &[], &body);
            fuzz.send(&format!("{path} {name}"), &request, &Expect::Status(expect));
        }
    }
    for body in [
        json!({ "channel": "../x" }),
        json!({ "channel": 1 }),
        json!({ "checkIntervalMinutes": -1 }),
        json!({ "checkIntervalMinutes": u64::MAX }),
        json!({ "autoUpdateEnabled": "sim" }),
    ] {
        let request = build(
            "POST",
            "/api/system/updates/settings",
            Some(auth),
            &[],
            body.to_string().as_bytes(),
        );
        fuzz.send(
            &format!("ajustes {body}"),
            &request,
            &Expect::Status(&[400]),
        );
    }
    for path in [
        "/api/system/updates?x=%00%ff",
        "/api/system/backups?name=../../x",
        "/api/auth/trusted-devices?id=%E2%80%AE",
    ] {
        fuzz.send(
            path,
            &build("GET", path, Some(auth), &[], b""),
            &Expect::Status(&[200]),
        );
    }
    fuzz.checkpoint("documentos, backups e atualizações");
}

fn fuzz_login(fuzz: &mut Fuzzer) {
    let valid = json!({ "username": USERNAME, "password": "errada" }).to_string();
    for (name, body) in broken_bodies(&valid) {
        let request = build("POST", "/api/auth/login", None, &[], &body);
        // `413`: teto de corpo menor; `401`: JSON aceitável, mas sem credenciais.
        fuzz.send(
            &format!("login {name}"),
            &request,
            &Expect::Status(&[400, 401, 413]),
        );
    }
    for body in [
        json!(null),
        json!([]),
        json!({}),
        json!({ "username": null, "password": null }),
        json!({ "username": { "$ne": 1 }, "password": { "$ne": 1 } }),
        json!({ "username": "' OR 1=1 --", "password": "x" }),
        json!({ "username": "\u{202E}\u{0000}", "password": "\u{0000}" }),
        json!({ "username": USERNAME, "password": "x".repeat(8_000) }),
        json!({ "username": "u".repeat(8_000), "password": "x" }),
        json!({ "username": USERNAME, "password": "x", "code": "٣٣٣٣٣٣", "recoveryCode": "../" }),
        json!({ "username": USERNAME, "password": "x", "trustBrowser": "sim" }),
    ] {
        let request = build(
            "POST",
            "/api/auth/login",
            None,
            &[],
            body.to_string().as_bytes(),
        );
        let label: String = body.to_string().chars().take(60).collect();
        fuzz.send(
            &format!("login {label}"),
            &request,
            &Expect::Status(&[400, 401, 429]),
        );
    }
    fuzz.checkpoint("login");
}

/// Roda `blocks` contra um servidor próprio e confere, ao final, que nada quebrou,
/// que a sessão legítima ainda grava e que o disco reabre em outro servidor.
/// `blocks` recebe e devolve a revisão corrente do estado.
fn fuzz_server(
    name: &str,
    minimum: usize,
    blocks: impl FnOnce(&mut Fuzzer, Auth<'_>, String) -> String,
) {
    let _shared = PROCESS.read().unwrap_or_else(PoisonError::into_inner);
    count_panics();
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = private_data_dir(temp.path());
    let server = Server::start(&data_dir);
    let login = setup(server.addr);
    let auth = login.auth();
    let saved = post(
        server.addr,
        "/api/state",
        Some(auth),
        &json!({ "state": base_state() }),
    );
    assert_eq!(saved.status, 200, "{}", saved.text());
    let revision = saved.json()["revision"]
        .as_str()
        .expect("revisão")
        .to_string();
    let panics_before = panics();
    let started = Instant::now();

    let mut fuzz = Fuzzer {
        addr: server.addr,
        data_dir: data_dir.display().to_string(),
        sent: 0,
        closed: 0,
        statuses: BTreeMap::new(),
        failures: Vec::new(),
    };
    let revision = blocks(&mut fuzz, auth, revision);

    eprintln!(
        "[fuzz:{name}] requisições={} encerradas_sem_resposta={} status={:?} panics={} duração={:?}",
        fuzz.sent,
        fuzz.closed,
        fuzz.statuses,
        panics() - panics_before,
        started.elapsed()
    );
    assert!(fuzz.sent >= minimum, "{} requisições", fuzz.sent);
    // `503` só passa onde é o contrato (atualizações sem instalação gerenciada).
    assert!(fuzz.statuses.keys().all(|code| *code < 500 || *code == 503));
    assert_eq!(panics(), panics_before, "nenhum panic no processo");

    let body = state_body(&base_state(), &revision);
    let request = build("POST", "/api/state", Some(auth), &[], &body);
    let saved = exchange(server.addr, &request).expect("resposta");
    assert_eq!(saved.status, 200, "{}", saved.text());
    server.stop();
    let server = Server::start(&data_dir);
    assert_healthy(server.addr, "reabrir após o fuzzing");
    let read = get(server.addr, "/api/state", auth);
    assert_eq!(read.status, 200, "{}", read.text());
    assert_eq!(read.json()["revision"], saved.json()["revision"]);
    server.stop();
}

#[test]
fn fuzz_protocolo_sessao_rotas_calculos_e_documentos() {
    fuzz_server("rotas", 1_000, |fuzz, auth, revision| {
        fuzz_wire(fuzz, auth);
        fuzz_envelope(fuzz, auth);
        fuzz_paths(fuzz, auth);
        fuzz_calculations(fuzz, auth);
        fuzz_documents_and_system(fuzz, auth);
        revision
    });
}

#[test]
fn fuzz_estado_hostil_nao_grava_o_que_recusa() {
    fuzz_server("estado", 1_000, fuzz_state);
}

#[test]
fn fuzz_login_hostil_nao_derruba_a_sessao_legitima() {
    fuzz_server("login", 20, |fuzz, _, revision| {
        fuzz_login(fuzz);
        revision
    });
}

// ---------------------------------------------------------------------------
// Soak
// ---------------------------------------------------------------------------

const WAVES: usize = 8;
const WORKERS: usize = 16;
const WRITERS: usize = 6;
const MAX_FD_DELTA: usize = 5;
/// O normal é crescer cerca de 11 MiB: o estado ganha contatos a cada onda e o
/// alocador guarda arenas. O teto acusa vazamento a partir de ~27 KiB por requisição.
const MAX_RSS_GROWTH_KIB: usize = 32 * 1024;

#[cfg(target_os = "linux")]
fn open_fds() -> usize {
    fs::read_dir("/proc/self/fd").expect("fds").count()
}

#[cfg(target_os = "linux")]
fn rss_kib() -> usize {
    fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse().ok())
        .expect("VmRSS")
}

/// O servidor fecha as conexões logo depois do cliente: espera assentar.
#[cfg(target_os = "linux")]
fn settled_fds(target: usize) -> usize {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let now = open_fds();
        if now <= target || Instant::now() >= deadline {
            return now;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[derive(Default)]
struct Metrics {
    latencies: Vec<Duration>,
    statuses: BTreeMap<u16, usize>,
    conflicts: usize,
    not_modified: usize,
    errors: Vec<String>,
    written: BTreeSet<String>,
}

impl Metrics {
    /// Faz a chamada, mede e registra código fora do esperado.
    fn call(
        &mut self,
        client: &mut Client,
        (method, path, auth, extra): (&str, &str, Option<Auth<'_>>, &[(&str, &str)]),
        body: &[u8],
        expected: &[u16],
    ) -> Reply {
        let started = Instant::now();
        let reply = client.call(method, path, auth, extra, body);
        self.latencies.push(started.elapsed());
        *self.statuses.entry(reply.status).or_default() += 1;
        if !expected.contains(&reply.status) {
            self.errors.push(format!(
                "{method} {path}: {} {}",
                reply.status,
                reply.text()
            ));
        }
        reply
    }

    fn merge(&mut self, other: Self) {
        self.latencies.extend(other.latencies);
        for (status, count) in other.statuses {
            *self.statuses.entry(status).or_default() += count;
        }
        self.conflicts += other.conflicts;
        self.not_modified += other.not_modified;
        self.errors.extend(other.errors);
        self.written.extend(other.written);
    }
}

/// Lê, acrescenta um contato e grava; em conflito de revisão, tenta de novo.
fn add_contact(metrics: &mut Metrics, client: &mut Client, auth: Auth<'_>, id: &str) {
    for _ in 0..200 {
        let read = metrics.call(client, ("GET", "/api/state", Some(auth), &[]), b"", &[200]);
        let read = read.json();
        let mut state = read["state"].clone();
        state["contacts"]
            .as_array_mut()
            .expect("contatos")
            .push(json!({ "id": id, "name": format!("Contato {id}") }));
        let body = state_body(&state, read["revision"].as_str().expect("revisão"));
        let saved = metrics.call(
            client,
            ("POST", "/api/state", Some(auth), &[]),
            &body,
            &[200, 409],
        );
        if saved.status != 409 {
            metrics.written.insert(id.to_string());
            return;
        }
        metrics.conflicts += 1;
    }
    metrics
        .errors
        .push(format!("{id}: sem gravar após 200 conflitos"));
}

fn soak_worker(addr: SocketAddr, auth: Auth<'_>, wave: usize, worker: usize) -> Metrics {
    let mut metrics = Metrics::default();
    let client = &mut Client::new(addr, worker.is_multiple_of(2));
    metrics.call(client, ("GET", "/api/health", None, &[]), b"", &[200]);

    let read = metrics.call(client, ("GET", "/api/state", Some(auth), &[]), b"", &[200]);
    let etag = read.header("etag").expect("etag").to_string();
    let conditional = [("If-None-Match", etag.as_str())];
    let again = metrics.call(
        client,
        ("GET", "/api/state", Some(auth), &conditional),
        b"",
        &[200, 304],
    );
    // `200` só se outra gravação mudou a revisão no intervalo.
    if again.status == 200 && again.header("etag") == Some(etag.as_str()) {
        metrics
            .errors
            .push("200 com a mesma ETag (esperado 304)".to_string());
    }

    let found = metrics.call(
        client,
        ("GET", "/api/search?q=ancora", Some(auth), &[]),
        b"",
        &[200],
    );
    if found.json()["total"] != 1 {
        metrics.errors.push(format!("busca: {}", found.text()));
    }
    metrics.call(
        client,
        ("GET", "/api/auth/trusted-devices", Some(auth), &[]),
        b"",
        &[200],
    );

    let seeds = calculation_seeds();
    let seed = seeds[(wave + worker) % seeds.len()].to_string();
    let route = ("POST", "/api/calculations/run", Some(auth), &[][..]);
    let calculated = metrics.call(client, route, seed.as_bytes(), &[200]);
    if calculated.json()["ok"] != true {
        metrics
            .errors
            .push(format!("cálculo: {}", calculated.text()));
    }
    if worker < WRITERS {
        add_contact(&mut metrics, client, auth, &format!("w{wave}-{worker}"));
    }
    metrics
}

/// Dispara os trabalhadores juntos e junta as medições.
fn parallel(count: usize, work: impl Fn(usize) -> Metrics + Sync) -> Metrics {
    let barrier = std::sync::Barrier::new(count);
    let (barrier, work) = (&barrier, &work);
    let mut total = Metrics::default();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..count)
            .map(|index| {
                scope.spawn(move || {
                    barrier.wait();
                    work(index)
                })
            })
            .collect();
        for handle in handles {
            total.merge(handle.join().expect("trabalhador"));
        }
    });
    total
}

fn soak_wave(addr: SocketAddr, auth: Auth<'_>, wave: usize) -> Metrics {
    let mut total = parallel(WORKERS, |worker| soak_worker(addr, auth, wave, worker));
    // Sem escritas em curso, toda leitura condicional tem de dar 304.
    let etag = get(addr, "/api/state", auth)
        .header("etag")
        .expect("etag")
        .to_string();
    total.merge(parallel(WORKERS, |worker| {
        let mut metrics = Metrics::default();
        let mut client = Client::new(addr, worker.is_multiple_of(2));
        let headers = [("If-None-Match", etag.as_str())];
        let route = ("GET", "/api/state", Some(auth), &headers[..]);
        let reply = metrics.call(&mut client, route, b"", &[304]);
        metrics.not_modified += usize::from(reply.status == 304 && reply.body.is_empty());
        metrics
    }));
    total
}

#[test]
fn soak_concorrente_sem_erro_sem_vazar_fd_e_sem_perder_gravacao() {
    let _alone = PROCESS.write().unwrap_or_else(PoisonError::into_inner);
    count_panics();
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = private_data_dir(temp.path());
    let server = Server::start(&data_dir);
    let login = setup(server.addr);
    let auth = login.auth();
    let mut state = base_state();
    state["contacts"] = json!([{ "id": "c-0", "name": "Âncora" }]);
    let saved = post(
        server.addr,
        "/api/state",
        Some(auth),
        &json!({ "state": state }),
    );
    assert_eq!(saved.status, 200, "{}", saved.text());
    let panics_before = panics();

    // Onda de aquecimento: threads, arenas e arquivos permanentes entram na base.
    let warmup = soak_wave(server.addr, auth, 0);
    assert!(warmup.errors.is_empty(), "{}", warmup.errors.join("\n"));
    let mut expected_ids = warmup.written;
    #[cfg(target_os = "linux")]
    let (fds_before, rss_before) = {
        std::thread::sleep(Duration::from_millis(500));
        (open_fds(), rss_kib())
    };

    let started = Instant::now();
    let mut total = Metrics::default();
    for wave in 1..=WAVES {
        total.merge(soak_wave(server.addr, auth, wave));
    }
    let elapsed = started.elapsed();

    #[cfg(target_os = "linux")]
    {
        let (fds_after, rss_after) = (settled_fds(fds_before), rss_kib());
        eprintln!(
            "[soak] fds antes={fds_before} depois={fds_after} | rss antes={rss_before} KiB depois={rss_after} KiB"
        );
        assert!(
            fds_after <= fds_before + MAX_FD_DELTA,
            "vazamento de descritores: {fds_before} -> {fds_after}"
        );
        assert!(
            rss_after <= rss_before + MAX_RSS_GROWTH_KIB,
            "memória cresceu demais: {rss_before} -> {rss_after} KiB"
        );
    }

    let requests = total.latencies.len();
    total.latencies.sort();
    let percentile = |p: usize| total.latencies[(requests - 1) * p / 100];
    eprintln!(
        "[soak] requisições={requests} ondas={WAVES} trabalhadores={WORKERS} duração={elapsed:?} \
         taxa={:.1} req/s p50={:?} p95={:?} máx={:?} status={:?} conflitos_409={} erros={} panics={}",
        requests as f64 / elapsed.as_secs_f64(),
        percentile(50),
        percentile(95),
        percentile(100),
        total.statuses,
        total.conflicts,
        total.errors.len(),
        panics() - panics_before
    );
    assert!(total.errors.is_empty(), "{}", total.errors.join("\n"));
    assert_eq!(panics(), panics_before, "nenhum panic no processo");
    assert!(requests >= 300, "{requests} requisições");
    assert_eq!(total.not_modified, WAVES * WORKERS);
    assert_eq!(total.written.len(), WAVES * WRITERS);

    // Nenhuma gravação confirmada se perdeu, nem depois de reiniciar o servidor.
    expected_ids.extend(total.written);
    expected_ids.insert("c-0".to_string());
    assert_healthy(server.addr, "soak");
    let live = get(server.addr, "/api/state", auth).json();
    server.stop();
    let server = Server::start(&data_dir);
    let login = Login::from(&post(
        server.addr,
        "/api/auth/login",
        None,
        &json!({ "username": USERNAME, "password": PASSWORD }),
    ));
    let reopened = get(server.addr, "/api/state", login.auth()).json();
    for read in [&live, &reopened] {
        let contacts = read["state"]["contacts"].as_array().expect("contatos");
        assert_eq!(contacts.len(), expected_ids.len(), "sem duplicar");
        let ids: BTreeSet<String> = contacts
            .iter()
            .map(|item| item["id"].as_str().expect("id").to_string())
            .collect();
        assert_eq!(ids, expected_ids);
        for collection in ["processes", "tasks", "leads", "financialEntries"] {
            assert_eq!(
                read["state"][collection].as_array().map(Vec::len),
                Some(1),
                "{collection}"
            );
        }
    }
    assert_eq!(live["revision"], reopened["revision"]);
    assert_eq!(live["state"], reopened["state"]);
    assert_healthy(server.addr, "reabrir após o soak");
    server.stop();
}
