//! Item 194 (Madrugada 1): A3, C4, C5, E5 e limpeza de cookies pela borda HTTP.

mod support;

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use atrium_server::ports::{AuthError, AuthService, Clock, PasswordResetMessage};
use atrium_server::reference::{InMemoryStateRepository, ReferenceAuthService};
use atrium_server::{
    build_router_with_ports, serve_with_limits, AuthStatus, CoreStateValidator, HttpLimits,
    LoginOutcome, PasswordResetDelivery, SecurityAuthService, SessionInfo, SetupInput,
    StateEnvelope, StateRepository, StorageStateRepository, SystemClock,
};
use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::routing::get as route_get;
use axum::Router;
use serde_json::{json, Value};

use support::{
    get, post_json, save_state, send, session_from, setup_admin, test_config, Session,
    TestResponse, EMAIL, PASSWORD, USERNAME,
};

const NEW_PASSWORD: &str = "Nova-Senha-Forte-2026!";

struct StepClock(AtomicU64);

impl StepClock {
    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for StepClock {
    fn now_unix(&self) -> i64 {
        (self.now_unix_ms() / 1_000) as i64
    }
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Default)]
struct Mailbox(Mutex<Option<String>>);

impl PasswordResetDelivery for Mailbox {
    fn deliver(&self, message: PasswordResetMessage) {
        *self.0.lock().expect("caixa") = Some(message.token.expose_secret().to_string());
    }
}

struct Env {
    _temp: tempfile::TempDir,
    data_dir: PathBuf,
    clock: Arc<StepClock>,
    mailbox: Arc<Mailbox>,
    router: Router,
}

fn open_router(data_dir: &Path, clock: &Arc<StepClock>, mailbox: &Arc<Mailbox>) -> Router {
    let config = test_config(data_dir, &data_dir.join("sem-ui"));
    let key = || config.encryption_key().expect("chave");
    let repo =
        StorageStateRepository::new(data_dir, key(), config.version.clone(), Default::default())
            .expect("repo");
    repo.init().expect("init");
    let secret = config
        .session_secret_bytes()
        .map(<[u8]>::to_vec)
        .expect("segredo");
    let auth = SecurityAuthService::new(data_dir, key(), secret, clock.clone())
        .expect("auth")
        .with_password_reset_delivery(mailbox.clone());
    build_router_with_ports(
        config,
        Arc::new(repo),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock.clone(),
    )
}

fn env() -> Env {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data");
    let clock = Arc::new(StepClock(AtomicU64::new(1_780_000_000_000)));
    let mailbox = Arc::new(Mailbox::default());
    let router = open_router(&data_dir, &clock, &mailbox);
    Env {
        _temp: temp,
        data_dir,
        clock,
        mailbox,
        router,
    }
}

/// Convida, aceita e devolve o `id` da conta.
async fn add_member(router: &Router, admin: &Session, username: &str, role: &str) -> String {
    let email = format!("{username}@example.test");
    let invite = support::post_json_step_up(
        router,
        "/api/admin/invites",
        admin,
        "admin:users",
        &json!({ "email": email, "role": role }),
    )
    .await;
    assert_eq!(invite.status, StatusCode::CREATED, "{}", invite.text());
    let accepted = post_json(
        router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite.json()["inviteToken"],
            "username": username,
            "displayName": "Pessoa Sintética",
            "email": email,
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(accepted.status, StatusCode::CREATED, "{}", accepted.text());
    accepted.json()["user"]["id"]
        .as_str()
        .expect("id")
        .to_string()
}

async fn login(router: &Router, username: &str, ua: &str, trust: bool) -> TestResponse {
    let headers = [
        ("content-type".to_string(), "application/json".to_string()),
        ("user-agent".to_string(), ua.to_string()),
    ];
    let body = json!({ "username": username, "password": PASSWORD, "trustBrowser": trust });
    let body = serde_json::to_vec(&body).expect("json");
    let response = send(router, "POST", "/api/auth/login", &headers, body).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response
}

fn trusted_cookie(response: &TestResponse) -> String {
    response
        .set_cookies()
        .iter()
        .filter_map(|header| header.split(';').next().map(str::to_string))
        .find(|pair| pair.starts_with("keller_trusted=") && pair != "keller_trusted=")
        .expect("cookie confiável")
}

fn clears(response: &TestResponse, name: &str) -> bool {
    response
        .set_cookies()
        .iter()
        .any(|header| header.starts_with(&format!("{name}=;")) && header.contains("Max-Age=0"))
}

async fn devices(router: &Router, cookie: &str) -> Vec<Value> {
    let response = get(router, "/api/auth/trusted-devices", Some(cookie)).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text());
    response.json()["devices"]
        .as_array()
        .expect("lista")
        .clone()
}

fn id_of(device: &Value) -> String {
    device["id"].as_str().expect("id").to_string()
}

async fn revoke(router: &Router, session: &Session, csrf: &str, id: &str) -> TestResponse {
    let headers = [
        ("cookie".to_string(), session.cookie.clone()),
        ("x-csrf-token".to_string(), csrf.to_string()),
    ];
    let uri = format!("/api/auth/trusted-devices/{id}");
    send(router, "DELETE", &uri, &headers, Vec::new()).await
}

// ---------------------------------------------------------------------------
// A3
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a3_exclusao_de_registro_com_financeiro_exige_finance_write() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    add_member(&env.router, &admin, "ana", "associate").await;
    let ana = session_from(&login(&env.router, "ana", "UA/1", false).await);
    let state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-fin", "number": "0000101-90.2024.8.21.0001", "client": "A",
              "feeAmount": 987_654, "expenses": [{ "id": "e1", "amount": 987_654 }] },
            { "id": "p-livre", "number": "0000102-75.2024.8.21.0001", "client": "B",
              "feeInstallments": [], "feeAmount": null }
        ],
        "contacts": [
            { "id": "c-fin", "name": "A", "feeInstallments": [{ "id": "i1", "amount": 987_654 }] },
            { "id": "c-livre", "name": "B" }
        ]
    });
    let saved = save_state(&env.router, &admin, state, None).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());

    async fn drop_record(
        router: &Router,
        who: &Session,
        collection: &str,
        id: &str,
    ) -> TestResponse {
        let read = get(router, "/api/state", Some(&who.cookie)).await.json();
        let mut state = read["state"].clone();
        let items = state[collection].as_array_mut().expect("coleção");
        let before = items.len();
        items.retain(|item| item["id"] != id);
        assert_eq!(items.len() + 1, before, "{id} precisa estar visível");
        save_state(router, who, state, read["revision"].as_str()).await
    }

    for (collection, id) in [("processes", "p-fin"), ("contacts", "c-fin")] {
        let denied = drop_record(&env.router, &ana, collection, id).await;
        assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text());
        for leak in ["987654", "fee", "expenses", id] {
            assert!(!denied.text().contains(leak), "{}", denied.text());
        }
    }
    let after = get(&env.router, "/api/state", Some(&admin.cookie))
        .await
        .json();
    assert_eq!(
        after["revision"],
        saved.json()["revision"],
        "nada foi gravado"
    );
    assert_eq!(after["state"]["processes"][0]["feeAmount"], 987_654);

    for (collection, id) in [("processes", "p-livre"), ("contacts", "c-livre")] {
        let ok = drop_record(&env.router, &ana, collection, id).await;
        assert_eq!(ok.status, StatusCode::OK, "{id}: {}", ok.text());
    }
    let after = get(&env.router, "/api/state", Some(&admin.cookie))
        .await
        .json();
    assert_eq!(
        after["state"]["processes"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(after["state"]["processes"][0]["feeAmount"], 987_654);
    assert_eq!(
        after["state"]["contacts"][0]["feeInstallments"][0]["amount"],
        987_654
    );

    for (collection, id) in [("processes", "p-fin"), ("contacts", "c-fin")] {
        let ok = drop_record(&env.router, &admin, collection, id).await;
        assert_eq!(ok.status, StatusCode::OK, "{id}: {}", ok.text());
    }
}

// ---------------------------------------------------------------------------
// C4
// ---------------------------------------------------------------------------

#[tokio::test]
async fn c4_sexto_dispositivo_expulsa_so_o_mais_antigo_da_propria_conta() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    add_member(&env.router, &admin, "ana", "associate").await;
    // O dispositivo mais antigo da instalação é o da outra conta.
    let ana = session_from(&login(&env.router, "ana", "UA/ana", true).await);
    let mut newest_first = Vec::new();
    let mut last = None;
    for index in 0..6 {
        env.clock.advance(1_000);
        let response = login(&env.router, USERNAME, &format!("UA/{index}"), true).await;
        let session = session_from(&response);
        newest_first.insert(0, id_of(&devices(&env.router, &session.cookie).await[0]));
        last = Some((session, trusted_cookie(&response)));
    }
    let (session, trusted) = last.expect("login");
    let expected = &newest_first[..5];

    let both = format!("{}; {trusted}", session.cookie);
    let list = devices(&env.router, &both).await;
    assert_eq!(list.iter().map(id_of).collect::<Vec<_>>(), expected);
    assert_eq!(devices(&env.router, &ana.cookie).await.len(), 1);
    let current: Vec<&Value> = list.iter().map(|device| &device["isCurrent"]).collect();
    assert_eq!(current, [true, false, false, false, false]);

    // Só os campos do contrato: sem token nem hash.
    let token = trusted.split_once('=').expect("cookie").1;
    for device in &list {
        let mut keys: Vec<&String> = device.as_object().expect("objeto").keys().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "createdAtMs",
                "expiresAtMs",
                "id",
                "isCurrent",
                "label",
                "lastUsedAtMs"
            ]
        );
        assert!(!device.to_string().contains(token));
    }

    // O limite vale também depois de reabrir do disco.
    let reopened = open_router(&env.data_dir, &env.clock, &env.mailbox);
    let list = devices(&reopened, &session.cookie).await;
    assert_eq!(list.iter().map(id_of).collect::<Vec<_>>(), expected);
    assert_eq!(devices(&reopened, &ana.cookie).await.len(), 1);
}

#[tokio::test]
async fn c4_lista_e_revogacao_sao_restritas_a_propria_conta() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    add_member(&env.router, &admin, "ana", "associate").await;
    let ana = session_from(&login(&env.router, "ana", "UA/ana", true).await);
    let first = login(&env.router, USERNAME, "UA/1", true).await;
    env.clock.advance(1_000);
    let second = login(&env.router, USERNAME, "UA/2", true).await;
    let owner = session_from(&second);

    let anonymous = get(&env.router, "/api/auth/trusted-devices", None).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let mine = devices(&env.router, &owner.cookie).await;
    let hers = devices(&env.router, &ana.cookie).await;
    assert_eq!((mine.len(), hers.len()), (2, 1));
    assert!(mine.iter().all(|device| device["id"] != hers[0]["id"]));

    // IDOR: o ID alheio responde como o inexistente, e nada muda.
    let foreign = revoke(&env.router, &ana, &ana.csrf, &id_of(&mine[0])).await;
    let missing = revoke(&env.router, &ana, &ana.csrf, "nao-existe").await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND, "{}", foreign.text());
    assert_eq!(foreign.json(), missing.json());
    assert_eq!(devices(&env.router, &owner.cookie).await, mine);

    // CSRF obrigatório nas duas mutações.
    let no_csrf = revoke(&env.router, &owner, "", &id_of(&mine[0])).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    let no_csrf = post_json(
        &env.router,
        "/api/auth/trusted-devices/revoke-all",
        Some(&owner.cookie),
        None,
        &json!({}),
    )
    .await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    assert_eq!(devices(&env.router, &owner.cookie).await.len(), 2);

    // Revogar outro dispositivo mantém o cookie; revogar o atual o apaga.
    let browser = Session {
        cookie: format!("{}; {}", owner.cookie, trusted_cookie(&second)),
        csrf: owner.csrf.clone(),
    };
    let other = revoke(&env.router, &browser, &browser.csrf, &id_of(&mine[1])).await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.text());
    assert!(!clears(&other, "keller_trusted"));
    let current = revoke(&env.router, &browser, &browser.csrf, &id_of(&mine[0])).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.text());
    assert!(clears(&current, "keller_trusted"));

    // Persistido: nem após reabrir os dispositivos revogados voltam.
    let reopened = open_router(&env.data_dir, &env.clock, &env.mailbox);
    assert!(devices(&reopened, &owner.cookie).await.is_empty());
    assert_eq!(devices(&reopened, &ana.cookie).await, hers);
    drop(first);
}

#[tokio::test]
async fn c4_revogar_todos_persiste_apos_reinicio() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    add_member(&env.router, &admin, "ana", "associate").await;
    let ana = session_from(&login(&env.router, "ana", "UA/ana", true).await);
    login(&env.router, USERNAME, "UA/1", true).await;
    let owner = session_from(&login(&env.router, USERNAME, "UA/2", true).await);

    let revoked = post_json(
        &env.router,
        "/api/auth/trusted-devices/revoke-all",
        Some(&owner.cookie),
        Some(&owner.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text());
    assert_eq!(revoked.json()["revoked"], 2);
    assert!(clears(&revoked, "keller_trusted"));
    let reopened = open_router(&env.data_dir, &env.clock, &env.mailbox);
    for router in [&env.router, &reopened] {
        assert!(devices(router, &owner.cookie).await.is_empty());
        assert_eq!(devices(router, &ana.cookie).await.len(), 1);
    }
}

// ---------------------------------------------------------------------------
// Servidor TCP real, para C5 (corpo em trânsito) e E5
// ---------------------------------------------------------------------------

fn limits() -> HttpLimits {
    HttpLimits {
        max_connections: 8,
        header_read_timeout: Duration::from_secs(5),
        body_read_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
    }
}

async fn serve_tcp(router: Router, limits: HttpLimits) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("porta");
    let addr = listener.local_addr().expect("endereço");
    tokio::spawn(serve_with_limits(
        listener,
        router,
        limits,
        std::future::pending(),
    ));
    addr
}

/// Executa cliente TCP bloqueante fora do runtime.
async fn client<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(work).await.expect("cliente")
}

fn connect(addr: SocketAddr) -> StdStream {
    let stream = StdStream::connect(addr).expect("conecta");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("prazo do teste");
    stream
}

/// Lê até a sequência aparecer.
fn read_until(stream: &mut StdStream, marker: &str) -> String {
    let mut seen = Vec::new();
    let mut byte = [0u8; 1];
    while !String::from_utf8_lossy(&seen).contains(marker) {
        let read = stream.read(&mut byte).expect("leitura");
        assert!(read > 0, "fechou antes: {}", String::from_utf8_lossy(&seen));
        seen.push(byte[0]);
    }
    String::from_utf8_lossy(&seen).into_owned()
}

/// Lê até o servidor fechar; devolve o texto recebido.
fn read_to_close(stream: &mut StdStream) -> String {
    let mut text = Vec::new();
    match stream.read_to_end(&mut text) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("o servidor não fechou a conexão: {error}"),
    }
    String::from_utf8_lossy(&text).into_owned()
}

/// Abre `POST /api/state` e para quando o servidor já autorizou e pediu o corpo
/// (`100 Continue` só sai quando o handler começa a ler).
fn start_upload(addr: SocketAddr, cookie: &str, csrf: &str, length: usize) -> StdStream {
    let mut stream = connect(addr);
    write!(
        stream,
        "POST /api/state HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\nConnection: close\r\n\
         Expect: 100-continue\r\n\r\n"
    )
    .expect("cabeçalhos");
    assert!(read_until(&mut stream, "\r\n\r\n").starts_with("HTTP/1.1 100"));
    stream
}

/// Abre `method path` com corpo pendente e para no `100 Continue` emitido
/// quando o handler autoriza e começa a ler o corpo.
fn start_body_upload(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    length: usize,
) -> StdStream {
    let mut stream = connect(addr);
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\n\
         Connection: close\r\nExpect: 100-continue\r\n"
    )
    .expect("cabeçalhos");
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").expect("cabeçalho");
    }
    write!(stream, "\r\n").expect("fim dos cabeçalhos");
    assert!(read_until(&mut stream, "\r\n\r\n").starts_with("HTTP/1.1 100"));
    stream
}

// ---------------------------------------------------------------------------
// C5
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5_mudanca_na_conta_durante_o_envio_impede_a_gravacao() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    let base = json!({ "schemaVersion": 12, "contacts": [{ "id": "c-1", "name": "Original" }] });
    let saved = save_state(&env.router, &admin, base, None).await;
    assert_eq!(saved.status, StatusCode::OK, "{}", saved.text());
    let revision = saved.json()["revision"].clone();
    // Os hashes de senha em modo debug são lentos: o prazo do corpo não é o alvo aqui.
    let limits = HttpLimits {
        body_read_timeout: Duration::from_secs(120),
        ..limits()
    };
    let addr = serve_tcp(env.router.clone(), limits).await;
    let body = json!({
        "state": { "schemaVersion": 12, "contacts": [
            { "id": "c-1", "name": "Original" }, { "id": "c-2", "name": "Tardio" }
        ] },
        "expectedRevision": revision,
    })
    .to_string();

    for change in ["suspensa", "rebaixada", "logout"] {
        let id = add_member(&env.router, &admin, change, "associate").await;
        let first = login(&env.router, change, "UA/1", false).await;
        let member = session_from(&first);
        let (cookie, csrf) = (member.cookie.clone(), member.csrf.clone());
        let length = body.len();
        let mut upload = client(move || start_upload(addr, &cookie, &csrf, length)).await;

        let changed = match change {
            "suspensa" => {
                let uri = format!("/api/admin/users/{id}/status");
                let body = json!({ "status": "suspended" });
                support::post_json_step_up(&env.router, &uri, &admin, "admin:users", &body).await
            }
            "rebaixada" => {
                let uri = format!("/api/admin/users/{id}/role");
                let body = json!({ "role": "intern" });
                support::post_json_step_up(&env.router, &uri, &admin, "admin:users", &body).await
            }
            _ => {
                let (cookie, csrf) = (Some(member.cookie.as_str()), Some(member.csrf.as_str()));
                post_json(&env.router, "/api/auth/logout", cookie, csrf, &json!({})).await
            }
        };
        assert_eq!(
            changed.status,
            StatusCode::OK,
            "{change}: {}",
            changed.text()
        );

        let payload = body.clone();
        let response = client(move || {
            upload.write_all(payload.as_bytes()).expect("corpo");
            read_to_close(&mut upload)
        })
        .await;
        assert!(response.starts_with("HTTP/1.1 401"), "{change}: {response}");
        let now = get(&env.router, "/api/state", Some(&admin.cookie))
            .await
            .json();
        assert_eq!(now["revision"], revision, "{change}: nada pode ser gravado");
    }

    // Controle: sem mudança na conta, o mesmo envio em duas partes grava.
    let (cookie, csrf) = (admin.cookie.clone(), admin.csrf.clone());
    let response = client(move || {
        let mut upload = start_upload(addr, &cookie, &csrf, body.len());
        upload.write_all(body.as_bytes()).expect("corpo");
        read_to_close(&mut upload)
    })
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// Repositório que dispara `hook` na carga, isto é, depois da revalidação feita
/// na chegada do corpo e antes da gravação.
struct HookedRepository {
    inner: InMemoryStateRepository,
    hook: Mutex<Option<Hook>>,
    saves: AtomicUsize,
}

impl StateRepository for HookedRepository {
    fn load(&self) -> Result<Option<StateEnvelope>, atrium_server::ports::StateRepositoryError> {
        if let Some(hook) = self.hook.lock().expect("gancho").take() {
            hook();
        }
        self.inner.load()
    }
    fn save(
        &self,
        expected_revision: Option<&str>,
        next_state: Value,
    ) -> Result<StateEnvelope, atrium_server::ports::StateRepositoryError> {
        self.saves.fetch_add(1, Ordering::SeqCst);
        self.inner.save(expected_revision, next_state)
    }
}

/// Autenticação de referência cuja conta pode ser rebaixada sem cair a sessão.
struct DemotableAuth {
    inner: ReferenceAuthService,
    demoted: AtomicBool,
}

impl AuthService for DemotableAuth {
    fn status(&self, session_token: Option<&str>) -> AuthStatus {
        self.inner.status(session_token)
    }
    fn setup(&self, input: SetupInput) -> Result<LoginOutcome, AuthError> {
        self.inner.setup(input)
    }
    fn login(&self, username: &str, password: &str) -> Result<LoginOutcome, AuthError> {
        self.inner.login(username, password)
    }
    fn resolve(&self, session_token: &str) -> Option<SessionInfo> {
        let mut session = self.inner.resolve(session_token)?;
        if self.demoted.load(Ordering::SeqCst) {
            session.user.role = "collaborator".to_string();
            session.office_role_id = "associate".to_string();
            session.is_principal = false;
            session.permissions.retain(|item| item != "finance.write");
        }
        Some(session)
    }
    fn logout(&self, session_token: &str) {
        self.inner.logout(session_token);
    }
}

#[tokio::test]
async fn c5_revalida_imediatamente_antes_de_gravar() {
    for (case, expected) in [
        ("nada", StatusCode::OK),
        ("sessão revogada", StatusCode::UNAUTHORIZED),
        ("papel rebaixado", StatusCode::FORBIDDEN),
    ] {
        let temp = tempfile::tempdir().expect("tempdir");
        let auth = Arc::new(DemotableAuth {
            inner: ReferenceAuthService::in_memory(),
            demoted: AtomicBool::new(false),
        });
        let repo = Arc::new(HookedRepository {
            inner: InMemoryStateRepository::new(),
            hook: Mutex::new(None),
            saves: AtomicUsize::new(0),
        });
        let router = build_router_with_ports(
            test_config(temp.path(), &temp.path().join("sem-ui")),
            repo.clone(),
            auth.clone(),
            Arc::new(CoreStateValidator),
            Arc::new(SystemClock),
        );
        let admin = setup_admin(&router).await;
        let token = admin.cookie.split_once('=').expect("cookie").1.to_string();
        *repo.hook.lock().expect("gancho") = Some(match case {
            "sessão revogada" => Box::new(move || auth.logout(&token)),
            "papel rebaixado" => Box::new(move || auth.demoted.store(true, Ordering::SeqCst)),
            _ => Box::new(|| {}),
        });
        let state = json!({ "schemaVersion": 12, "contacts": [{ "id": "c-1", "name": "Novo" }] });
        let response = save_state(&router, &admin, state, None).await;
        assert_eq!(response.status, expected, "{case}: {}", response.text());
        assert!(
            repo.hook.lock().expect("gancho").is_none(),
            "gancho disparou"
        );
        let saves = repo.saves.load(Ordering::SeqCst);
        assert_eq!(saves, usize::from(expected == StatusCode::OK), "{case}");
    }
}

// ---------------------------------------------------------------------------
// E5
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e5_corpo_travado_recebe_408_e_libera_a_vaga() {
    let env = env();
    let limits = HttpLimits {
        max_connections: 1,
        body_read_timeout: Duration::from_millis(300),
        ..limits()
    };
    let addr = serve_tcp(env.router.clone(), limits).await;
    client(move || {
        let started = Instant::now();
        let mut slow = connect(addr);
        write!(
            slow,
            "POST /api/auth/login HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Content-Length: 1000\r\n\r\n{{"
        )
        .expect("cabeçalhos");
        let response = read_to_close(&mut slow);
        assert!(started.elapsed() < Duration::from_secs(3));
        assert!(response.starts_with("HTTP/1.1 408"), "{response}");
        assert!(
            response.contains("\"error\":\"REQUEST_TIMEOUT\""),
            "{response}"
        );

        // `slow` segue aberto do lado do cliente; a única vaga já voltou.
        let mut next = connect(addr);
        write!(
            next,
            "GET /api/health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        )
        .expect("requisição");
        assert!(read_to_close(&mut next).starts_with("HTTP/1.1 200"));
    })
    .await;
}

fn probe_router() -> Router {
    Router::new()
        .route(
            "/peer",
            route_get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move {
                format!("peer={peer};")
            }),
        )
        .route(
            "/lento",
            route_get(|| async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                "pronto;"
            }),
        )
        .route(
            "/grande",
            route_get(|| async { "x".repeat(32 * 1024 * 1024) }),
        )
}

/// Prazos curtos de socket (cabeçalho 300 ms, ociosidade 500 ms).
async fn serve_probe() -> SocketAddr {
    let limits = HttpLimits {
        header_read_timeout: Duration::from_millis(300),
        idle_timeout: Duration::from_millis(500),
        ..limits()
    };
    serve_tcp(probe_router(), limits).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e5_conexao_muda_ou_com_cabecalho_pingado_cai_no_prazo() {
    let addr = serve_probe().await;
    let silent = client(move || {
        let started = Instant::now();
        assert_eq!(read_to_close(&mut connect(addr)), "");
        started.elapsed()
    });
    // Um byte por vez não renova o prazo.
    let dripping = client(move || {
        let started = Instant::now();
        let mut stream = connect(addr);
        let mut request = format!("GET /peer HTTP/1.1\r\nHost: {addr}\r\nX-Pad: ").into_bytes();
        request.resize(request.len() + 200, b'a');
        for byte in request {
            if stream.write_all(&[byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(read_to_close(&mut stream), "");
        started.elapsed()
    });
    let (silent, dripping) = tokio::join!(silent, dripping);
    assert!(silent >= Duration::from_millis(250), "{silent:?}");
    assert!(silent < Duration::from_secs(3), "{silent:?}");
    assert!(dripping < Duration::from_secs(3), "{dripping:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e5_keep_alive_e_handler_demorado_nao_sao_cortados() {
    let addr = serve_probe().await;
    client(move || {
        let mut stream = connect(addr);
        let local = stream.local_addr().expect("local");
        write!(stream, "GET /peer HTTP/1.1\r\nHost: {addr}\r\n\r\n").expect("primeira");
        read_until(&mut stream, &format!("peer={local};"));
        std::thread::sleep(Duration::from_millis(200));
        // `/lento` demora mais que os dois prazos de socket.
        write!(stream, "GET /lento HTTP/1.1\r\nHost: {addr}\r\n\r\n").expect("segunda");
        read_until(&mut stream, "pronto;");
        // Ociosa depois da resposta: o servidor encerra.
        let started = Instant::now();
        assert_eq!(read_to_close(&mut stream), "");
        assert!(started.elapsed() < Duration::from_secs(3));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e5_cliente_que_nao_le_a_resposta_nao_segura_a_vaga() {
    let addr = serve_probe().await;
    client(move || {
        let mut stream = connect(addr);
        write!(stream, "GET /grande HTTP/1.1\r\nHost: {addr}\r\n\r\n").expect("pedido");
        std::thread::sleep(Duration::from_millis(1_500));
        let received = read_to_close(&mut stream).len();
        assert!(received < 32 * 1024 * 1024, "resposta cortada: {received}");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e5_teto_de_conexoes_segura_a_excedente_ate_abrir_vaga() {
    let limits = HttpLimits {
        max_connections: 1,
        ..limits()
    };
    let addr = serve_tcp(probe_router(), limits).await;
    client(move || {
        let mut first = connect(addr);
        write!(first, "GET /peer HTTP/1.1\r\nHost: {addr}\r\n\r\n").expect("primeira");
        read_until(&mut first, "peer=");

        let mut second = connect(addr);
        write!(second, "GET /peer HTTP/1.1\r\nHost: {addr}\r\n\r\n").expect("segunda");
        second
            .set_read_timeout(Some(Duration::from_millis(300)))
            .expect("prazo");
        let waiting = second.read(&mut [0u8; 1]).expect_err("sem vaga");
        assert!(matches!(
            waiting.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ));

        drop(first);
        second
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("prazo");
        read_until(&mut second, "peer=");
    })
    .await;
}

// ---------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------

#[tokio::test]
async fn cookies_sao_limpos_na_redefinicao_e_na_troca_de_senha() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    let step_up = support::issue_step_up(&env.router, &admin, "account:password").await;
    let changed = support::post_json_with_step_up(
        &env.router,
        "/api/auth/password/change",
        &admin,
        &step_up,
        &json!({ "currentPassword": PASSWORD, "newPassword": NEW_PASSWORD }),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert!(clears(&changed, "keller_session") && clears(&changed, "keller_trusted"));
    assert!(
        !clears(&changed, "atrium_session"),
        "é o cookie da sessão nova"
    );
    let fresh = session_from(&changed);
    let state = get(&env.router, "/api/state", Some(&fresh.cookie)).await;
    assert_eq!(state.status, StatusCode::OK);

    let forgot = post_json(
        &env.router,
        "/api/auth/password/forgot",
        None,
        None,
        &json!({ "identifier": EMAIL }),
    )
    .await;
    assert_eq!(forgot.status, StatusCode::OK, "{}", forgot.text());
    let token = env.mailbox.0.lock().expect("caixa").take().expect("token");
    let reset = |token: String| {
        let body = json!({ "token": token, "newPassword": PASSWORD });
        async {
            post_json(&env.router, "/api/auth/password/reset", None, None, &{
                body
            })
            .await
        }
    };
    let rejected = reset("token-invalido".to_string()).await;
    assert!(rejected.status.is_client_error());
    assert!(rejected.set_cookies().is_empty(), "falha não desloga");
    let done = reset(token).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text());
    for name in ["atrium_session", "keller_session", "keller_trusted"] {
        assert!(clears(&done, name), "{name}: {:?}", done.set_cookies());
    }
    let state = get(&env.router, "/api/state", Some(&fresh.cookie)).await;
    assert_eq!(state.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn login_limpa_cookies_legados_e_logout_nao_apaga_dispositivo_de_outra_conta() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    add_member(&env.router, &admin, "ana", "associate").await;
    let ua = "UA/compartilhado";

    // Login sem dispositivo confiável novo limpa o legado e o keller_trusted antigo.
    let sem_confiavel = login(&env.router, USERNAME, ua, false).await;
    assert!(clears(&sem_confiavel, "keller_session"));
    assert!(clears(&sem_confiavel, "keller_trusted"));
    assert!(sem_confiavel
        .session_cookie()
        .starts_with("atrium_session="));

    // Login com dispositivo confiável novo limpa o legado, mas não o recém-emitido.
    let com_confiavel = login(&env.router, USERNAME, ua, true).await;
    assert!(clears(&com_confiavel, "keller_session"));
    assert!(!clears(&com_confiavel, "keller_trusted"));

    let ana_login = login(&env.router, "ana", ua, true).await;
    let ana_trusted = trusted_cookie(&ana_login);
    let admin_login = login(&env.router, USERNAME, ua, true).await;
    let admin_session = session_from(&admin_login);
    let admin_trusted = trusted_cookie(&admin_login);
    assert_ne!(ana_trusted, admin_trusted);

    // Logout do admin com o cookie confiável da Ana no mesmo navegador não apaga o da Ana.
    let logout = send(
        &env.router,
        "POST",
        "/api/auth/logout",
        &[
            ("content-type".to_string(), "application/json".to_string()),
            ("user-agent".to_string(), ua.to_string()),
            (
                "cookie".to_string(),
                format!("{}; {}", admin_session.cookie, ana_trusted),
            ),
            ("x-csrf-token".to_string(), admin_session.csrf.clone()),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(logout.status, StatusCode::OK, "{}", logout.text());
    let ana_status = send(
        &env.router,
        "GET",
        "/api/auth/status",
        &[
            ("user-agent".to_string(), ua.to_string()),
            ("cookie".to_string(), ana_trusted.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(ana_status.json()["trustedDevice"], true);

    // Revogação do dispositivo apresentado também só remove o da sessão autenticada.
    let admin_login2 = login(&env.router, USERNAME, ua, true).await;
    let admin_session2 = session_from(&admin_login2);
    let revoke = send(
        &env.router,
        "POST",
        "/api/auth/trusted-device/revoke",
        &[
            ("content-type".to_string(), "application/json".to_string()),
            ("user-agent".to_string(), ua.to_string()),
            (
                "cookie".to_string(),
                format!("{}; {}", admin_session2.cookie, ana_trusted),
            ),
            ("x-csrf-token".to_string(), admin_session2.csrf.clone()),
        ],
        b"{}".to_vec(),
    )
    .await;
    assert_eq!(revoke.status, StatusCode::OK, "{}", revoke.text());
    assert_eq!(revoke.json()["revoked"], false);
    let ana_status2 = send(
        &env.router,
        "GET",
        "/api/auth/status",
        &[
            ("user-agent".to_string(), ua.to_string()),
            ("cookie".to_string(), ana_trusted),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(ana_status2.json()["trustedDevice"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn c5_rebaixamento_durante_corpo_impede_verificacao_de_credencial() {
    let env = env();
    let admin = setup_admin(&env.router).await;
    let target_id = add_member(&env.router, &admin, "gestor.judicial", "office_manager").await;
    let gestor_login = login(&env.router, "gestor.judicial", "UA/judicial", false).await;
    let gestor = session_from(&gestor_login);
    let limits = HttpLimits {
        body_read_timeout: Duration::from_secs(120),
        ..limits()
    };
    let addr = serve_tcp(env.router.clone(), limits).await;
    let payload = json!({ "code": "123456" }).to_string();
    let (cookie, csrf) = (gestor.cookie.clone(), gestor.csrf.clone());
    let length = payload.len();
    let mut upload = client(move || {
        start_body_upload(
            addr,
            "POST",
            "/api/judicial/credentials/cred-inexistente/totp/verify",
            &[
                ("Cookie", cookie.as_str()),
                ("X-CSRF-Token", csrf.as_str()),
                ("User-Agent", "UA/judicial"),
            ],
            length,
        )
    })
    .await;

    let uri = format!("/api/admin/users/{target_id}/role");
    let changed = support::post_json_step_up(
        &env.router,
        &uri,
        &admin,
        "admin:users",
        &json!({ "role": "intern" }),
    )
    .await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());

    let payload = payload.clone();
    let response = client(move || {
        upload.write_all(payload.as_bytes()).expect("corpo");
        read_to_close(&mut upload)
    })
    .await;
    assert!(
        response.starts_with("HTTP/1.1 401") || response.starts_with("HTTP/1.1 403"),
        "credencial não pode executar após rebaixamento durante o corpo: {response}"
    );
    assert!(!response.contains("HTTP/1.1 404"), "{response}");
}
