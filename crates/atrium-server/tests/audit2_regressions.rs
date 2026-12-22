//! Testes de regressão dos achados da Auditoria Total Frente 2/3
//! (`AUDITORIA-TOTAL-2-SERVER-CORE-CALCULOS.md`: B-01, I-01..I-08, S-01, S-03).

mod support;

use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use atrium_core::privacy::SEGREDO_PLACEHOLDER;
use atrium_security::{generate_totp, totp_counter_at, EncryptionKey, TRUSTED_DEVICE_COOKIE_NAME};
use atrium_server::ports::Clock;
use atrium_server::static_files::{resolve_static_file, StaticResolution};
use atrium_server::{
    build_router, build_router_with_ports, CoreStateValidator, FileStateRepository,
    SecurityAuthService, StateRepository, StorageStateRepository,
};
use atrium_storage::{
    CollectorPortal, CollectorQueueStore, CommunicationSource, CommunicationsStore, DocumentsStore,
    EnqueueJobRequest, NewCommunication, PutDocumentInput, VisibilityScope, DEFAULT_WORKSPACE_ID,
};
use axum::http::StatusCode;
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;

use support::{
    get, post_json, save_state, send, setup_admin, test_config, Session, PASSWORD, USERNAME,
};

struct FixedClock(AtomicU64);

impl FixedClock {
    fn new(secs: u64) -> Self {
        Self(AtomicU64::new(secs))
    }

    fn advance_secs(&self, delta: u64) {
        self.0.fetch_add(delta, Ordering::SeqCst);
    }

    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst) * 1000
    }
}

impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        self.0.load(Ordering::SeqCst) as i64
    }
}

fn test_key() -> EncryptionKey {
    let temp = tempfile::tempdir().expect("tempdir");
    test_config(temp.path(), temp.path())
        .encryption_key()
        .expect("key")
}

fn hdrs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
        .collect()
}

const COLLAB_PASSWORD: &str = "Senha-Colab-Audit2-2026!";

fn build_real_env() -> (tempfile::TempDir, std::path::PathBuf, Router) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let config = test_config(&data_dir, &static_dir);
    let router = build_router(config).expect("build_router");
    (temp, data_dir, router)
}

fn build_clock_env() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    Arc<FixedClock>,
    Router,
) {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let static_dir = temp.path().join("ui");
    let config = test_config(&data_dir, &static_dir);
    let clock = Arc::new(FixedClock::new(1_780_000_000));
    let key = config.encryption_key().expect("key");
    let auth_key = config.encryption_key().expect("auth_key");
    let repo = StorageStateRepository::new(
        &data_dir,
        key,
        config.version.clone(),
        atrium_storage::StorageLimits::default(),
    )
    .expect("repo");
    repo.init().expect("init");
    let secret = config
        .session_secret_bytes()
        .map(<[u8]>::to_vec)
        .unwrap_or_else(|| vec![0x77; 48]);
    let auth = SecurityAuthService::new(&data_dir, auth_key, secret, clock.clone()).expect("auth");
    let router = build_router_with_ports(
        config,
        Arc::new(repo),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock.clone(),
    );
    (temp, data_dir, clock, router)
}

async fn invite_and_login_user(
    router: &Router,
    admin: &Session,
    email: &str,
    username: &str,
    role: &str,
    office_role_id: Option<&str>,
) -> (String, Session) {
    let mut payload = json!({
        "email": email,
        "role": role,
    });
    if let Some(office) = office_role_id {
        payload["officeRoleId"] = json!(office);
    }
    let invite_resp =
        support::post_json_step_up(router, "/api/admin/invites", admin, "admin:users", &payload)
            .await;
    assert_eq!(
        invite_resp.status,
        StatusCode::CREATED,
        "convite falhou: {}",
        invite_resp.text()
    );
    let invite_token = invite_resp.json()["inviteToken"]
        .as_str()
        .expect("inviteToken")
        .to_string();

    let accept_resp = post_json(
        router,
        "/api/auth/invite/accept",
        None,
        None,
        &json!({
            "inviteToken": invite_token,
            "username": username,
            "displayName": format!("Usuário {username}"),
            "email": email,
            "password": COLLAB_PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        accept_resp.status,
        StatusCode::CREATED,
        "aceite falhou: {}",
        accept_resp.text()
    );
    let user_id = accept_resp.json()["user"]["id"]
        .as_str()
        .expect("user.id")
        .to_string();

    let login_resp = post_json(
        router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": username, "password": COLLAB_PASSWORD }),
    )
    .await;
    assert_eq!(
        login_resp.status,
        StatusCode::OK,
        "login falhou: {}",
        login_resp.text()
    );
    let session = Session {
        cookie: login_resp.session_cookie(),
        csrf: login_resp.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };
    (user_id, session)
}

#[tokio::test]
async fn regressao_audit2_b01_mascara_sigilo_em_search_communications_e_documents() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let cnj_sigilo = "5004321-89.2025.8.21.0001";

    let state = json!({
        "schemaVersion": 12,
        "processes": [{
            "id": "proc-sigilo-http",
            "number": cnj_sigilo,
            "client": "ParteSigiloHttpUnica",
            "court": "TJRS",
            "nivelSigilo": 2
        }],
        "tasks": [{
            "id": "task-sigilo-http",
            "processId": "proc-sigilo-http",
            "process": cnj_sigilo,
            "title": "TarefaSigiloHttpUnica",
            "description": "DescricaoSigiloHttpUnica"
        }],
        "calculations": [{
            "id": "calc-sigilo-http",
            "tipo": "previdenciario",
            "title": "CalculoSigiloHttpUnico",
            "processId": "proc-sigilo-http",
            "process": cnj_sigilo,
            "client": "ClienteCalcSigiloHttpUnico",
            "entrada": { "processId": "proc-sigilo-http", "process": cnj_sigilo },
            "resultado": {}
        }],
        "documents": [{
            "id": "doc-state-sigilo",
            "name": "DocEstadoSigiloHttpUnico.pdf",
            "processId": "proc-sigilo-http",
            "process": cnj_sigilo
        }],
        "contacts": [
            {
                "id": "contact-sigilo-bool",
                "name": "ContatoSigiloBoolUnico",
                "email": "sigilo.bool@example.test",
                "phone": "51999991111",
                "cpf": "111.222.333-44",
                "notes": "NotaContatoSigiloBoolUnica",
                "segredoJustica": true
            },
            {
                "id": "contact-sigilo-nivel",
                "name": "ContatoSigiloNivelUnico",
                "email": "sigilo.nivel@example.test",
                "phone": "51999992222",
                "cnpj": "12.345.678/0001-99",
                "notes": "NotaContatoSigiloNivelUnica",
                "nivelSigilo": 1
            }
        ]
    });
    let saved = save_state(&router, &admin, state, None).await;
    assert_eq!(saved.status, StatusCode::OK, "save_state: {}", saved.text());

    let key = test_key();
    let docs_store =
        DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, key).expect("docs store");
    docs_store
        .put(
            PutDocumentInput {
                id: "doc-store-sigilo",
                process_id: Some("proc-sigilo-http"),
                title: "PeticaoStoreSigiloHttpUnica.pdf",
                mime_type: "application/pdf",
                visibility_scope: VisibilityScope::Workspace,
                owner_user_id: Some("user-master"),
                bytes: b"%PDF-1.4\n",
            },
            1_780_000_000_000,
        )
        .expect("put doc");

    let key2 = test_key();
    let comms_store = CommunicationsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, key2)
        .expect("comms store");
    comms_store
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("ext-sigilo-1".to_string()),
                process_number: Some(cnj_sigilo.to_string()),
                organ: Some("TJRS".to_string()),
                published_at: Some("2026-05-01".to_string()),
                summary: "ResumoCommSigiloHttpUnico".to_string(),
                body: Some("CorpoCommSigiloHttpUnico".to_string()),
                deadline_ref: None,
            }],
            1_780_000_000_000,
        )
        .expect("upsert comm");

    // 1. Nenhum termo sensível pode ser encontrado via GET /api/search (sem oráculo).
    for token in [
        "ParteSigiloHttpUnica",
        "TarefaSigiloHttpUnica",
        "CalculoSigiloHttpUnico",
        "DocEstadoSigiloHttpUnico",
        "PeticaoStoreSigiloHttpUnica",
        "ResumoCommSigiloHttpUnico",
        "ContatoSigiloBoolUnico",
        "sigilo.bool@example.test",
        "51999991111",
        "111.222.333-44",
        "NotaContatoSigiloBoolUnica",
        "ContatoSigiloNivelUnico",
        "sigilo.nivel@example.test",
        "51999992222",
        "12.345.678/0001-99",
        "NotaContatoSigiloNivelUnica",
    ] {
        let resp = get(
            &router,
            &format!("/api/search?q={token}"),
            Some(&admin.cookie),
        )
        .await;
        assert_eq!(resp.status, StatusCode::OK);
        let items = resp.json()["items"].as_array().cloned().unwrap_or_default();
        assert!(
            items.is_empty(),
            "busca não pode vazar item sigiloso para '{token}': {items:?}"
        );
    }

    // 2. Busca por número do processo ou ID retorna itens mascarados com SEGREDO_PLACEHOLDER.
    let by_cnj = get(
        &router,
        &format!("/api/search?q={cnj_sigilo}"),
        Some(&admin.cookie),
    )
    .await;
    assert_eq!(by_cnj.status, StatusCode::OK);
    let by_cnj_text = by_cnj.text();
    assert!(!by_cnj_text.contains("ParteSigiloHttpUnica"));
    assert!(!by_cnj_text.contains("TarefaSigiloHttpUnica"));
    assert!(!by_cnj_text.contains("ResumoCommSigiloHttpUnico"));
    assert!(by_cnj_text.contains(SEGREDO_PLACEHOLDER));

    // 3. GET /api/communications mascara summary com SEGREDO_PLACEHOLDER.
    let comms = get(&router, "/api/communications", Some(&admin.cookie)).await;
    assert_eq!(comms.status, StatusCode::OK);
    let comms_json = comms.json();
    let comm_items = comms_json["communications"].as_array().expect("comms");
    assert_eq!(comm_items.len(), 1);
    assert_eq!(comm_items[0]["summary"], SEGREDO_PLACEHOLDER);

    // 4. GET /api/documents mascara name com SEGREDO_PLACEHOLDER.
    let docs = get(&router, "/api/documents", Some(&admin.cookie)).await;
    assert_eq!(docs.status, StatusCode::OK);
    let docs_json = docs.json();
    let doc_items = docs_json["documents"].as_array().expect("docs");
    assert_eq!(doc_items.len(), 1);
    assert_eq!(doc_items[0]["name"], SEGREDO_PLACEHOLDER);
}

#[tokio::test]
async fn regressao_audit2_i01_lc142_run_e_step_up_contrato_ui() {
    let (_temp, _data_dir, clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;

    // 1. POST /api/calculations/run com kind="lc142" aceito (200 OK).
    let lc142_payload = json!({
        "kind": "lc142",
        "payload": {
            "sex": "M",
            "birthDate": "1965-01-10",
            "der": "2025-02-10",
            "modality": "tempo",
            "periods": [{
                "start": "1990-01-01",
                "end": "2024-12-31",
                "degree": "leve"
            }]
        }
    });
    let calc_resp = post_json(
        &router,
        "/api/calculations/run",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &lc142_payload,
    )
    .await;
    assert_eq!(
        calc_resp.status,
        StatusCode::OK,
        "lc142 em /api/calculations/run falhou: {}",
        calc_resp.text()
    );
    let calc_json = calc_resp.json();
    assert_eq!(calc_json["ok"], true);
    assert_eq!(calc_json["kind"], "lc142");
    assert_eq!(calc_json["result"]["legal_validation_performed"], false);
    assert_eq!(calc_json["result"]["status"], "blocked");

    // 2. POST /api/auth/step-up sem nenhum fator devolve 400 STEP_UP_FACTOR_REQUIRED.
    let empty_su = post_json(
        &router,
        "/api/auth/step-up",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "scope": "account:mfa" }),
    )
    .await;
    assert_eq!(empty_su.status, StatusCode::BAD_REQUEST);
    assert_eq!(empty_su.json()["code"], "STEP_UP_FACTOR_REQUIRED");

    // 3. Sem MFA habilitado, enviar apenas code sem senha continua falhando fechado (401).
    let no_mfa_su = post_json(
        &router,
        "/api/auth/step-up",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "scope": "account:mfa", "code": "123456" }),
    )
    .await;
    assert_eq!(no_mfa_su.status, StatusCode::UNAUTHORIZED);

    // 4. Ativa MFA e testa step-up apenas com código TOTP válido (sem senha) + rejeição de senha errada.
    let enroll = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await
    .json();
    let secret = enroll["manualSecret"].as_str().expect("secret").to_string();
    let enroll_token = enroll["enrollToken"]
        .as_str()
        .expect("enrollToken")
        .to_string();
    let code1 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let verify = post_json(
        &router,
        "/api/auth/mfa/verify",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({ "enrollToken": enroll_token, "code": code1 }),
    )
    .await;
    assert_eq!(verify.status, StatusCode::OK, "verify: {}", verify.text());

    clock.advance_secs(30);
    let code2 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    // Senha incorreta + TOTP válido ainda deve ser recusado!
    let wrong_pw = post_json(
        &router,
        "/api/auth/step-up",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "scope": "account:mfa",
            "password": "Senha-Errada-999!",
            "code": code2,
        }),
    )
    .await;
    assert_eq!(wrong_pw.status, StatusCode::UNAUTHORIZED);

    // TOTP válido sem password (fluxo StepUpRequest::new da UI) deve emitir token step-up!
    let totp_only = post_json(
        &router,
        "/api/auth/step-up",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({
            "scope": "account:mfa",
            "code": code2,
        }),
    )
    .await;
    assert_eq!(
        totp_only.status,
        StatusCode::OK,
        "step-up só com TOTP deveria funcionar: {}",
        totp_only.text()
    );
    assert!(totp_only.json()["stepUpToken"].as_str().is_some());
}

#[tokio::test]
async fn regressao_audit2_i02_mfa_disable_revoga_trusted_devices_e_limpa_cookie() {
    let (_temp, _data_dir, clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;

    // Ativa MFA.
    let enroll = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await
    .json();
    let secret = enroll["manualSecret"].as_str().expect("secret").to_string();
    let enroll_token = enroll["enrollToken"]
        .as_str()
        .expect("enrollToken")
        .to_string();
    let code1 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    assert_eq!(
        post_json(
            &router,
            "/api/auth/mfa/verify",
            Some(&admin.cookie),
            Some(&admin.csrf),
            &json!({ "enrollToken": enroll_token, "code": code1 }),
        )
        .await
        .status,
        StatusCode::OK
    );

    // Faz login com trustBrowser: true e User-Agent para obter cookie atrium_trusted.
    clock.advance_secs(30);
    let code2 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let ua = "AtriumTestUA/1.0";
    let login_body = serde_json::to_vec(&json!({
        "username": USERNAME,
        "password": PASSWORD,
        "code": code2,
        "trustBrowser": true,
    }))
    .expect("json");
    let login = send(
        &router,
        "POST",
        "/api/auth/login",
        &hdrs(&[("user-agent", ua), ("content-type", "application/json")]),
        login_body,
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "login: {}", login.text());
    let trusted_prefix = format!("{TRUSTED_DEVICE_COOKIE_NAME}=");
    let trusted_cookie = login
        .set_cookies()
        .into_iter()
        .find_map(|hdr| {
            let first = hdr.split(';').next()?.trim().to_string();
            first.starts_with(&trusted_prefix).then_some(first)
        })
        .expect("cookie trusted device emitido");
    let login_session = Session {
        cookie: login.session_cookie(),
        csrf: login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // Antes do disable o dispositivo é reconhecido, sem autenticar sozinho.
    let pre_status = send(
        &router,
        "GET",
        "/api/auth/status",
        &hdrs(&[("cookie", trusted_cookie.as_str()), ("user-agent", ua)]),
        Vec::new(),
    )
    .await;
    assert_eq!(pre_status.json()["authenticated"], false);
    assert_eq!(pre_status.json()["trustedDevice"], true);

    // Desativa MFA.
    clock.advance_secs(30);
    let code3 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let disable = post_json(
        &router,
        "/api/auth/mfa/disable",
        Some(&login_session.cookie),
        Some(&login_session.csrf),
        &json!({ "password": PASSWORD, "code": code3 }),
    )
    .await;
    assert_eq!(
        disable.status,
        StatusCode::OK,
        "disable: {}",
        disable.text()
    );

    // Deve emitir Set-Cookie expirando o cookie de dispositivo confiável.
    let cleared_trusted = disable
        .set_cookies()
        .into_iter()
        .any(|hdr| hdr.contains(&trusted_prefix) && hdr.contains("Max-Age=0"));
    assert!(
        cleared_trusted,
        "mfa_disable deve limpar cookie atrium_trusted: {:?}",
        disable.set_cookies()
    );

    // Trusted device anterior não é mais reconhecido!
    let post_status = send(
        &router,
        "GET",
        "/api/auth/status",
        &hdrs(&[("cookie", trusted_cookie.as_str()), ("user-agent", ua)]),
        Vec::new(),
    )
    .await;
    assert_eq!(
        post_status.json()["trustedDevice"],
        false,
        "dispositivo confiável antigo não pode seguir reconhecido após mfa_disable"
    );
}

#[tokio::test]
async fn regressao_audit2_i03_secretary_bloqueada_em_documentos_privados() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let (sec_id, _) = invite_and_login_user(
        &router,
        &admin,
        "secretaria@escritorio.test",
        "secretaria.teste",
        "collaborator",
        Some("paralegal"),
    )
    .await;

    // Marca a conta como `secretary` em security.json (contrato de papel restrito) e reconstrói router.
    let sec_path = data_dir.join("security.json");
    let mut sec_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&sec_path).expect("read sec")).expect("json");
    for user in sec_json["users"].as_array_mut().expect("users") {
        if user["username"] == "secretaria.teste" {
            user["role"] = json!("secretary");
            user["officeRoleId"] = json!("secretary");
        }
    }
    fs::write(
        &sec_path,
        serde_json::to_string_pretty(&sec_json).expect("ser"),
    )
    .expect("write sec");
    let static_dir = data_dir.parent().expect("parent").join("ui");
    let router = build_router(test_config(&data_dir, &static_dir)).expect("router2");
    let sec_login = post_json(
        &router,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "secretaria.teste", "password": COLLAB_PASSWORD }),
    )
    .await;
    assert_eq!(sec_login.status, StatusCode::OK, "{}", sec_login.text());
    let sec_session = Session {
        cookie: sec_login.session_cookie(),
        csrf: sec_login.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // 1. Secretary não pode enviar documento private: true (403 FORBIDDEN).
    let upload = post_json(
        &router,
        "/api/documents",
        Some(&sec_session.cookie),
        Some(&sec_session.csrf),
        &json!({
            "name": "privado_sec.txt",
            "mimeType": "text/plain",
            "contentBase64": STANDARD.encode(b"sigilo"),
            "private": true,
        }),
    )
    .await;
    assert_eq!(upload.status, StatusCode::FORBIDDEN);

    // 2. Mesmo se um documento privado pertencer ao ID da secretária no store,
    //    GET /api/documents não pode retorná-lo a ela.
    let key = test_key();
    let store = DocumentsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, key).expect("store");
    store
        .put(
            PutDocumentInput {
                id: "doc-priv-sec",
                process_id: None,
                title: "DocPrivadoLegadoSec.txt",
                mime_type: "text/plain",
                visibility_scope: VisibilityScope::Private,
                owner_user_id: Some(&sec_id),
                bytes: b"conteudo",
            },
            1_780_000_000_000,
        )
        .expect("put");

    let list = get(&router, "/api/documents", Some(&sec_session.cookie)).await;
    assert_eq!(list.status, StatusCode::OK);
    let docs = list.json()["documents"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        docs.iter().all(|d| d["id"] != "doc-priv-sec"),
        "secretary não pode visualizar documento privado: {docs:?}"
    );
}

#[test]
fn regressao_audit2_i04_static_files_revalida_allowlist_pos_symlink_e_case_insensitive() {
    let temp = tempfile::tempdir().expect("tempdir");
    let root = temp.path();
    fs::create_dir_all(root.join("assets")).expect("assets");
    fs::create_dir_all(root.join("Data")).expect("Data");
    fs::write(root.join("outro.toml"), "secret = true\n").expect("outro.toml");
    fs::write(root.join("Cargo.TOML"), "[package]\n").expect("Cargo.TOML");
    fs::write(root.join("Data/segredo.txt"), "segredo\n").expect("Data/segredo.txt");

    // Case-insensitive denylist.
    assert_eq!(
        resolve_static_file(root, "/Data/segredo.txt"),
        StaticResolution::NotFound
    );
    assert_eq!(
        resolve_static_file(root, "/Cargo.TOML"),
        StaticResolution::NotFound
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(root.join("outro.toml"), root.join("assets/leak.txt")).expect("symlink 1");
        symlink(root.join("Data/segredo.txt"), root.join("assets/leak2.txt")).expect("symlink 2");
        assert_eq!(
            resolve_static_file(root, "/assets/leak.txt"),
            StaticResolution::NotFound,
            "symlink para arquivo fora da allowlist deve ser bloqueado"
        );
        assert_eq!(
            resolve_static_file(root, "/assets/leak2.txt"),
            StaticResolution::NotFound,
            "symlink para diretório privado com maiúsculas deve ser bloqueado"
        );
    }
}

#[tokio::test]
async fn regressao_audit2_i06_run_judicial_job_nao_reserva_job_de_terceiros_em_409() {
    let (_temp, data_dir, clock, router) = build_clock_env();
    let admin = setup_admin(&router).await;
    let key = test_key();
    let store =
        CollectorQueueStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, key).expect("queue");

    let t0 = clock.now_unix_ms() as i64;
    let mut req1 = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    req1.term_id = Some("cnj-race-1".to_string());
    let job1 = store.enqueue_job(&req1, t0).expect("job1");
    let mut req2 = EnqueueJobRequest::for_portal(CollectorPortal::Djen);
    req2.term_id = Some("cnj-race-2".to_string());
    let job2 = store.enqueue_job(&req2, t0 + 1000).expect("job2");
    assert_ne!(job1.job_id, job2.job_id);

    // Reserva job1 com lease curto (1_000 ms) e avança o relógio além do lease.
    let claimed1 = store
        .claim_next_due_job("other-worker", Some(CollectorPortal::Djen), Some(1_000), t0)
        .expect("claim")
        .expect("claimed1");
    assert_eq!(claimed1.job.job_id, job1.job_id);
    clock.advance_secs(5);

    // Tentar executar job2 enquanto job1 ainda está Running com lease expirado deve retornar 409
    // SEM re-reservar job1 em Running com um novo lease de 120s!
    let run2 = post_json(
        &router,
        &format!("/api/judicial/jobs/{}/run", job2.job_id),
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await;
    assert_eq!(run2.status, StatusCode::CONFLICT);
    assert_eq!(run2.json()["code"], "JOB_NOT_CLAIMABLE");

    // Verifica que o lease de job1 NÃO foi renovado por "server-http".
    let portal_state = store
        .portal_state(CollectorPortal::Djen)
        .expect("portal state");
    let renewed_by_http = portal_state
        .active_lease
        .as_ref()
        .is_some_and(|lease| lease.worker_id == "server-http");
    assert!(
        !renewed_by_http,
        "run_judicial_job não pode sequestrar lease de outro job ao retornar 409"
    );
}

#[tokio::test]
async fn regressao_audit2_i07_access_mode_shadow_em_communications() {
    let (_temp, data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;
    let (_lawyer_id, lawyer_session) = invite_and_login_user(
        &router,
        &admin,
        "adv@escritorio.test",
        "adv.shadow",
        "collaborator",
        None,
    )
    .await;

    let key = test_key();
    let store =
        CommunicationsStore::for_workspace(&data_dir, DEFAULT_WORKSPACE_ID, key).expect("comms");
    store
        .upsert_batch(
            &[NewCommunication {
                source: CommunicationSource::Djen,
                external_id: Some("comm-sem-proc".to_string()),
                process_number: None,
                organ: Some("DJEN".to_string()),
                published_at: Some("2026-05-01".to_string()),
                summary: "PublicacaoAvulsaShadowUnica".to_string(),
                body: None,
                deadline_ref: None,
            }],
            1_780_000_000_000,
        )
        .expect("upsert");

    let comms = get(&router, "/api/communications", Some(&lawyer_session.cookie)).await;
    assert_eq!(comms.status, StatusCode::OK);
    let list = comms.json()["communications"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        list.len(),
        1,
        "advogado em AccessMode::Shadow deve ver comunicação sem processo vinculado"
    );

    let search = get(
        &router,
        "/api/search?q=PublicacaoAvulsaShadowUnica",
        Some(&lawyer_session.cookie),
    )
    .await;
    assert_eq!(search.status, StatusCode::OK);
    let hits = search.json()["items"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(hits.len(), 1);
}

#[tokio::test]
async fn regressao_audit2_i08_username_legado_com_maiusculas() {
    let (_temp, data_dir, _clock, router) = build_clock_env();
    let _admin = setup_admin(&router).await;

    // Reescreve security.json simulando conta legada com maiúsculas em username.
    let security_path = data_dir.join("security.json");
    let raw = fs::read_to_string(&security_path).expect("read security.json");
    let patched = raw.replace(
        &format!("\"username\": \"{USERNAME}\""),
        "\"username\": \"Admin.Teste\"",
    );
    fs::write(&security_path, patched).expect("write security.json");

    // Reconstrói o router lendo o security.json legado.
    let static_dir = data_dir.parent().expect("parent").join("ui");
    let config = test_config(&data_dir, &static_dir);
    let router2 = build_router(config).expect("router2");

    let login = post_json(
        &router2,
        "/api/auth/login",
        None,
        None,
        &json!({ "username": "admin.teste", "password": PASSWORD }),
    )
    .await;
    assert_eq!(
        login.status,
        StatusCode::OK,
        "login de conta legada com maiúsculas falhou: {}",
        login.text()
    );
    let cookie = login.session_cookie();
    let status = get(&router2, "/api/auth/status", Some(&cookie)).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["authenticated"], true);
}

#[tokio::test]
async fn regressao_audit2_s01_logout_e_trusted_device_validam_content_type_e_limite() {
    let (_temp, _data_dir, router) = build_real_env();
    let admin = setup_admin(&router).await;

    // Content-Type inválido em POST /api/auth/logout -> 415.
    let bad_ct = send(
        &router,
        "POST",
        "/api/auth/logout",
        &hdrs(&[
            ("host", "127.0.0.1:4173"),
            ("cookie", admin.cookie.as_str()),
            ("x-csrf-token", admin.csrf.as_str()),
            ("origin", "http://127.0.0.1:4173"),
            ("content-type", "text/plain"),
        ]),
        b"texto".to_vec(),
    )
    .await;
    assert_eq!(bad_ct.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Content-Type inválido em POST /api/auth/trusted-device/revoke -> 415.
    let bad_ct_td = send(
        &router,
        "POST",
        "/api/auth/trusted-device/revoke",
        &hdrs(&[
            ("host", "127.0.0.1:4173"),
            ("cookie", admin.cookie.as_str()),
            ("x-csrf-token", admin.csrf.as_str()),
            ("origin", "http://127.0.0.1:4173"),
            ("content-type", "text/plain"),
        ]),
        b"texto".to_vec(),
    )
    .await;
    assert_eq!(bad_ct_td.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // Corpo vazio sem Content-Type continua funcionando (200 OK).
    let ok_td = send(
        &router,
        "POST",
        "/api/auth/trusted-device/revoke",
        &hdrs(&[
            ("host", "127.0.0.1:4173"),
            ("cookie", admin.cookie.as_str()),
            ("x-csrf-token", admin.csrf.as_str()),
            ("origin", "http://127.0.0.1:4173"),
        ]),
        Vec::new(),
    )
    .await;
    assert_eq!(ok_td.status, StatusCode::OK);

    let ok_logout = send(
        &router,
        "POST",
        "/api/auth/logout",
        &hdrs(&[
            ("host", "127.0.0.1:4173"),
            ("cookie", admin.cookie.as_str()),
            ("x-csrf-token", admin.csrf.as_str()),
            ("origin", "http://127.0.0.1:4173"),
        ]),
        Vec::new(),
    )
    .await;
    assert_eq!(ok_logout.status, StatusCode::OK);
}

#[test]
fn regressao_audit2_s03_reference_repository_sobrescreve_arquivo_atomico() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = FileStateRepository::new(temp.path().join("state.json"));
    let first = repo
        .save(None, json!({ "schemaVersion": 12, "processes": [] }))
        .expect("save 1");
    let second = repo
        .save(
            first.revision.as_deref(),
            json!({ "schemaVersion": 12, "processes": [{ "id": "p1" }] }),
        )
        .expect("save 2");
    assert_ne!(first.revision, second.revision);
    let loaded = repo.load().expect("load").expect("some");
    assert_eq!(loaded.revision, second.revision);
}

#[tokio::test]
async fn regressao_audit2_r2_b2_mfa_disable_revoga_trusted_device_em_conta_legada_caixa_mista() {
    let (_temp, data_dir, clock, router) = build_clock_env();
    // Cria conta inicial "admin.teste" para que security.json e sessions.enc.json
    // registrem trusted_device com "admin.teste".
    let begin = post_json(
        &router,
        "/api/auth/setup",
        None,
        None,
        &json!({
            "username": "admin.teste",
            "displayName": "Admin Legado",
            "email": "admin.teste@example.test",
            "password": PASSWORD,
        }),
    )
    .await;
    assert_eq!(
        begin.status,
        StatusCode::OK,
        "setup begin: {}",
        begin.text()
    );
    let setup_token = begin.json()["setupToken"]
        .as_str()
        .expect("setupToken")
        .to_string();
    let complete = post_json(
        &router,
        "/api/auth/setup/verify",
        None,
        None,
        &json!({ "setupToken": setup_token, "skipMfa": true }),
    )
    .await;
    assert_eq!(
        complete.status,
        StatusCode::OK,
        "setup complete: {}",
        complete.text()
    );
    let admin = Session {
        cookie: complete.session_cookie(),
        csrf: complete.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    // Ativa MFA na conta original.
    let enroll = post_json(
        &router,
        "/api/auth/mfa/enroll",
        Some(&admin.cookie),
        Some(&admin.csrf),
        &json!({}),
    )
    .await
    .json();
    let secret = enroll["manualSecret"].as_str().expect("secret").to_string();
    let enroll_token = enroll["enrollToken"]
        .as_str()
        .expect("enrollToken")
        .to_string();
    let code1 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    assert_eq!(
        post_json(
            &router,
            "/api/auth/mfa/verify",
            Some(&admin.cookie),
            Some(&admin.csrf),
            &json!({ "enrollToken": enroll_token, "code": code1 }),
        )
        .await
        .status,
        StatusCode::OK
    );

    // Faz login com trustBrowser: true gerando trusted_device com username "admin.teste".
    clock.advance_secs(30);
    let code2 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let ua = "AtriumLegacyCaseUA/1.0";
    let login = send(
        &router,
        "POST",
        "/api/auth/login",
        &hdrs(&[("user-agent", ua), ("content-type", "application/json")]),
        serde_json::to_vec(&json!({
            "username": "admin.teste",
            "password": PASSWORD,
            "code": code2,
            "trustBrowser": true,
        }))
        .expect("json"),
    )
    .await;
    assert_eq!(login.status, StatusCode::OK, "login: {}", login.text());
    let trusted_prefix = format!("{TRUSTED_DEVICE_COOKIE_NAME}=");
    let trusted_cookie = login
        .set_cookies()
        .into_iter()
        .find_map(|hdr| {
            let first = hdr.split(';').next()?.trim().to_string();
            first.starts_with(&trusted_prefix).then_some(first)
        })
        .expect("cookie trusted device emitido");

    // Simula security.json legado com divergência de caixa:
    // users[].username = "Admin.Teste" e trustedDevices[].username = "admin.teste".
    let security_path = data_dir.join("security.json");
    let raw = fs::read_to_string(&security_path).expect("read security.json");
    let mut parsed: serde_json::Value = serde_json::from_str(&raw).expect("parse security.json");
    parsed["username"] = json!("Admin.Teste");
    let mut patched_users = 0usize;
    if let Some(users) = parsed
        .get_mut("users")
        .and_then(serde_json::Value::as_array_mut)
    {
        for user in users {
            if user.get("username").and_then(serde_json::Value::as_str) == Some("admin.teste") {
                user["username"] = json!("Admin.Teste");
                patched_users += 1;
            }
        }
    }
    assert_eq!(patched_users, 1, "esperava 1 usuário legado para patch");
    let device_count = parsed
        .get("trustedDevices")
        .and_then(serde_json::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|d| {
                    d.get("username").and_then(serde_json::Value::as_str) == Some("admin.teste")
                })
                .count()
        })
        .unwrap_or(0);
    assert_eq!(
        device_count, 1,
        "esperava 1 trusted device com username em minúsculas"
    );
    fs::write(
        &security_path,
        serde_json::to_string_pretty(&parsed).expect("serialize security.json"),
    )
    .expect("write security.json");

    // Reconstrói router com o mesmo clock lendo o security.json legado.
    let static_dir = data_dir.parent().expect("parent").join("ui");
    let config = test_config(&data_dir, &static_dir);
    let key = config.encryption_key().expect("key");
    let auth_key = config.encryption_key().expect("auth_key");
    let repo = StorageStateRepository::new(
        &data_dir,
        key,
        config.version.clone(),
        atrium_storage::StorageLimits::default(),
    )
    .expect("repo");
    let session_secret = config
        .session_secret_bytes()
        .map(<[u8]>::to_vec)
        .unwrap_or_else(|| vec![0x77; 48]);
    let auth =
        SecurityAuthService::new(&data_dir, auth_key, session_secret, clock.clone()).expect("auth");
    let router2 = build_router_with_ports(
        config,
        Arc::new(repo),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock.clone(),
    );

    // Antes do mfa/disable, o trusted device legado é reconhecido.
    let pre_status = send(
        &router2,
        "GET",
        "/api/auth/status",
        &hdrs(&[("cookie", trusted_cookie.as_str()), ("user-agent", ua)]),
        Vec::new(),
    )
    .await;
    assert_eq!(pre_status.json()["authenticated"], false);
    assert_eq!(pre_status.json()["trustedDevice"], true);

    // Faz login interativo e desativa MFA.
    clock.advance_secs(30);
    let code3 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let login2 = post_json(
        &router2,
        "/api/auth/login",
        None,
        None,
        &json!({
            "username": "admin.teste",
            "password": PASSWORD,
            "code": code3,
        }),
    )
    .await;
    assert_eq!(login2.status, StatusCode::OK, "login2: {}", login2.text());
    let session2 = Session {
        cookie: login2.session_cookie(),
        csrf: login2.json()["csrfToken"]
            .as_str()
            .expect("csrf")
            .to_string(),
    };

    clock.advance_secs(30);
    let code4 = generate_totp(&secret, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let disable = post_json(
        &router2,
        "/api/auth/mfa/disable",
        Some(&session2.cookie),
        Some(&session2.csrf),
        &json!({ "password": PASSWORD, "code": code4 }),
    )
    .await;
    assert_eq!(
        disable.status,
        StatusCode::OK,
        "mfa_disable em conta legada falhou: {}",
        disable.text()
    );

    // Dispositivo confiável com caixa divergente ("admin.teste" vs "Admin.Teste") foi revogado!
    let post_status = send(
        &router2,
        "GET",
        "/api/auth/status",
        &hdrs(&[("cookie", trusted_cookie.as_str()), ("user-agent", ua)]),
        Vec::new(),
    )
    .await;
    assert_eq!(
        post_status.json()["trustedDevice"],
        false,
        "trusted device legado não pode seguir reconhecido após mfa/disable: {}",
        post_status.text()
    );
}
