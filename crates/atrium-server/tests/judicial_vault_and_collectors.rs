//! Testes de integração das rotas do cofre judicial e do diagnóstico
//! estritamente somente leitura de coletores (`atrium-server`).
//!
//! Todos os dados são sintéticos e nenhum teste acessa rede externa: os testes
//! de coleta ao vivo usam servidores HTTP locais em `127.0.0.1:0`.

mod support;

use std::fs;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use atrium_judicial::domicilio::DomicilioSession;
use atrium_judicial::eproc::EprocSearchTarget;
use atrium_security::{base64_encode, generate_totp, totp_counter_at};
use atrium_server::ports::{
    AuthError, AuthService, AuthStatus, AuthUser, Clock, LoginOutcome, SessionInfo, SetupInput,
};
use atrium_server::{
    build_router_with_ports, build_router_with_ports_and_judicial, vault_audit_path,
    vault_file_path, CollectorRuntime, CoreStateValidator, JudicialVaultService,
    SecurityAuthService, ServerConfig, StorageStateRepository,
};
use axum::body::Body;
use axum::extract::State as AxumState;
use axum::http::{header, Request, StatusCode};
use axum::routing::{get as axum_get, post as axum_post};
use axum::{response::IntoResponse, Router};
use serde_json::{json, Value};

use support::pki::{generate_synthetic_pki, SYNTHETIC_HOLDER_CPF, SYNTHETIC_PFX_PASSWORD};
use support::{
    get, send, setup_admin, test_config, Session, TEST_ENCRYPTION_KEY, TEST_SESSION_SECRET,
};

const SYNTHETIC_TOTP_SECRET: &str = "JBSWY3DPEHPK3PXP";
const SYNTHETIC_TOTP_URI: &str =
    "otpauth://totp/TJRS:teste?secret=JBSWY3DPEHPK3PXP&issuer=TJRS&algorithm=SHA1&digits=6&period=30";
const SYNTHETIC_CNJ: &str = "5000001-79.2026.8.21.0016";
const SYNTHETIC_ACCESS_KEY: &str = "CHAVE-ACESSO-SINTETICA-7766";
const SYNTHETIC_DATAJUD_KEY: &str = "DATAJUD-API-KEY-SINTETICA-5544";
const SYNTHETIC_DOMICILIO_TOKEN: &str = "BEARER-DOMICILIO-SINTETICO-3322";
const SYNTHETIC_DOMICILIO_TENANT: &str = "TENANT-DOMICILIO-SINTETICO-1100";

const EPROC_FORM_PLAIN: &str = r#"<!DOCTYPE html>
<html><body>
<form id="frmConsultaPublica" method="post" action="controlador.php?acao=processo_consulta_publica_chave%2Fconsultar">
<input type="hidden" name="hdnInfraCaptcha" value="0" />
<input type="text" name="txtNumProcesso" value="" />
<input type="text" name="txtNumChaveDocumento" value="" />
</form></body></html>"#;

const EPROC_FORM_CAPTCHA: &str = r#"<!DOCTYPE html>
<html><body>
<form method="post" action="controlador.php?acao=x">
<div id="divInfraCaptcha"><img src="data:image/png;base64,AAAA" /><input type="text" id="txtInfraCaptcha" name="txtInfraCaptcha" /></div>
<input type="text" name="txtNumProcesso" value="" />
<input type="text" name="txtNumChaveDocumento" value="" />
</form></body></html>"#;

const EPROC_RESP_OK: &str = r#"<!doctype html>
<html><body>
<table class="infraTable">
<tr><th>Classe</th><td id="txtClasse">PROCEDIMENTO COMUM CÍVEL</td></tr>
<tr><th>Órgão Julgador</th><td id="txtOrgaoJulgador">1ª Vara Teste</td></tr>
<tr><th>Situação</th><td id="txtSituacao">ATIVO</td></tr>
</table>
<p>Número do processo: 5000001-79.2026.8.21.0016</p>
<table id="tblPartesERepresentantes">
<tr><th>Polo Ativo</th><th>Polo Passivo</th></tr>
<tr><td>CLIENTE TESTE (000.000.000-00)</td><td>EMPRESA TESTE</td></tr>
</table>
<table id="tblEventos">
<tr><th>Seq.</th><th>Data</th><th>Evento</th><th>Usuário</th><th>Documento</th></tr>
<tr><td>1</td><td>10/02/2026 16:00</td><td>Distribuição</td><td>Sistema</td><td>INIC1</td></tr>
</table>
</body></html>"#;

#[derive(Debug)]
struct ManualClock {
    now_ms: AtomicI64,
}

impl ManualClock {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms: AtomicI64::new(now_ms as i64),
        }
    }

    fn advance_ms(&self, delta_ms: i64) {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_unix(&self) -> i64 {
        self.now_ms.load(Ordering::SeqCst) / 1000
    }

    fn now_unix_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst).max(0) as u64
    }
}

fn build_real_router(
    config: ServerConfig,
    clock: Arc<ManualClock>,
    runtime: Arc<CollectorRuntime>,
) -> Router {
    let repository = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("chave storage"),
        config.version.clone(),
        Default::default(),
    )
    .expect("storage");
    repository.init().expect("init");
    let auth = SecurityAuthService::new(
        &config.data_dir,
        config.encryption_key().expect("chave auth"),
        config
            .session_secret_bytes()
            .map(Vec::from)
            .unwrap_or_else(|| atrium_security::random_bytes(48)),
        clock.clone(),
    )
    .expect("auth");
    let vault = JudicialVaultService::new(
        &config.data_dir,
        config.encryption_key().expect("chave vault"),
        clock.clone(),
    );
    build_router_with_ports_and_judicial(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
        Some(Arc::new(vault)),
        runtime,
    )
}

async fn send_json_with_session(
    router: &Router,
    method: &str,
    uri: &str,
    session: &Session,
    extra: &[(&str, &str)],
    payload: Option<Value>,
) -> support::TestResponse {
    let mut headers = vec![
        ("cookie".to_string(), session.cookie.clone()),
        ("x-csrf-token".to_string(), session.csrf.clone()),
    ];
    for (k, v) in extra {
        headers.push(((*k).to_string(), (*v).to_string()));
    }
    let body = payload
        .map(|value| serde_json::to_vec(&value).expect("json"))
        .unwrap_or_default();
    send(router, method, uri, &headers, body).await
}

fn assert_no_secrets(haystack: &str, context: &str, pfx_bytes: &[u8], extra_secrets: &[&str]) {
    let pfx_b64 = base64_encode(pfx_bytes);
    let mut secrets = vec![
        pfx_b64.as_str(),
        SYNTHETIC_HOLDER_CPF,
        SYNTHETIC_PFX_PASSWORD,
        SYNTHETIC_TOTP_SECRET,
        SYNTHETIC_TOTP_URI,
        "otpauth://totp/",
        SYNTHETIC_ACCESS_KEY,
        SYNTHETIC_DATAJUD_KEY,
        SYNTHETIC_DOMICILIO_TOKEN,
        SYNTHETIC_DOMICILIO_TENANT,
    ];
    secrets.extend_from_slice(extra_secrets);
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        assert!(
            !haystack.contains(secret),
            "segredo vazou em {context}: encontrado trecho proibido"
        );
    }
}

struct RoleAuthService {
    token: String,
    csrf: String,
    admin: bool,
}

impl AuthService for RoleAuthService {
    fn status(&self, session_token: Option<&str>) -> AuthStatus {
        let session = session_token.and_then(|t| self.resolve(t));
        AuthStatus {
            configured: true,
            authenticated: session.is_some(),
            user: session.as_ref().map(|s| s.user.clone()),
            csrf_token: session.map(|s| s.csrf_token),
            mfa_required: false,
            trusted_device: false,
        }
    }

    fn setup(&self, _input: SetupInput) -> Result<LoginOutcome, AuthError> {
        Err(AuthError::AlreadyConfigured)
    }

    fn login(&self, _username: &str, _password: &str) -> Result<LoginOutcome, AuthError> {
        Err(AuthError::InvalidCredentials)
    }

    fn resolve(&self, session_token: &str) -> Option<SessionInfo> {
        if session_token != self.token {
            return None;
        }
        let (role, permissions, is_principal) = if self.admin {
            (
                "office_principal",
                vec![
                    "office.principal".to_string(),
                    "integrations.manage".to_string(),
                ],
                true,
            )
        } else {
            ("associate", vec!["processes.create".to_string()], false)
        };
        Some(SessionInfo {
            user: AuthUser {
                id: "usr-sintetico".to_string(),
                username: "usuario".to_string(),
                display_name: "Usuário Sintético".to_string(),
                email: "usuario@example.test".to_string(),
                role: role.to_string(),
                oab: None,
                oab_uf: None,
                judicial_monitoring_enabled: false,
                workspace_id: "ws-default".to_string(),
                office_role_id: role.to_string(),
                permissions: permissions.clone(),
                is_principal,
                team_ids: Vec::new(),
                mfa_enabled: false,
            },
            csrf_token: self.csrf.clone(),
            expires_at_unix: i64::MAX / 2,
            workspace_id: "ws-default".to_string(),
            access_mode: "enforced".to_string(),
            office_role_id: role.to_string(),
            permissions,
            is_principal,
            team_ids: Vec::new(),
        })
    }

    fn logout(&self, _session_token: &str) {}
}

#[tokio::test]
async fn crud_completo_do_cofre_cifrado_0600_totp_antireplay_e_auditoria_sem_segredos() {
    let pki = generate_synthetic_pki();
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_760_000_040_000));
    let router = build_real_router(config, clock.clone(), Arc::new(CollectorRuntime::default()));
    let admin = setup_admin(&router).await;

    // Lista inicialmente vazia.
    let initial = get(&router, "/api/judicial/credentials", Some(&admin.cookie)).await;
    assert_eq!(initial.status, StatusCode::OK);
    assert_eq!(initial.json()["credentials"], json!([]));

    // Cookie legado `keller_session` também autentica.
    let legacy_cookie = admin.cookie.replace("atrium_session=", "keller_session=");
    let legacy_get = get(&router, "/api/judicial/credentials", Some(&legacy_cookie)).await;
    assert_eq!(legacy_get.status, StatusCode::OK);

    // Criação com PFX em data URL + password (contrato da atrium-ui) + totpUri + totpCode inicial.
    let pfx_b64 = base64_encode(&pki.client_pfx);
    let initial_code =
        generate_totp(SYNTHETIC_TOTP_SECRET, totp_counter_at(clock.now_unix_ms())).expect("totp");
    let created = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "TJRS Principal",
            "portal": "TJRS",
            "oab": "000000",
            "oabUf": "rs",
            "holderName": "Titular Sintético",
            "pfxBase64": format!("data:application/x-pkcs12;base64,{pfx_b64}"),
            "pfxFileName": "sintetico.pfx",
            "password": SYNTHETIC_PFX_PASSWORD,
            "otpauthUri": SYNTHETIC_TOTP_URI,
            "totpCode": initial_code,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text());
    assert_no_secrets(
        &created.text(),
        "POST create",
        &pki.client_pfx,
        &[&initial_code],
    );
    let cred_json = created.json();
    let cred_id = cred_json["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    assert_eq!(cred_json["credential"]["portal"], "tjrs");
    assert_eq!(cred_json["credential"]["oab"], "000000");
    assert!(
        cred_json["credential"].get("oabNumber").is_none(),
        "oabNumber duplicado quebra consumidores serde(alias)"
    );
    assert_eq!(cred_json["credential"]["oabUf"], "RS");
    assert_eq!(cred_json["credential"]["hasPfx"], true);
    assert!(
        cred_json["credential"].get("hasCertificate").is_none(),
        "hasCertificate duplicado quebra consumidores serde(alias)"
    );
    assert_eq!(cred_json["credential"]["hasTotp"], true);
    assert_eq!(
        cred_json["credential"]["certificate"]["hasPrivateKey"],
        true
    );
    assert!(cred_json["credential"]["certificate"]["algorithm"]
        .as_str()
        .is_some_and(|alg| !alg.is_empty()));
    assert!(cred_json["credential"]["certificate"]["issuer"]
        .as_str()
        .is_some_and(|issuer| issuer.contains("AC Raiz Sintetica ATRIUM")));
    assert!(
        cred_json["credential"]["certificate"]["fingerprintSha256Masked"]
            .as_str()
            .is_some_and(|fp| !fp.is_empty())
    );

    // Contrato espelho com serde(alias) (como atrium-ui@017cb74): não pode dar duplicate field.
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct AliasUiCredentialMetadata {
        id: String,
        #[serde(default, alias = "oabNumber")]
        oab: String,
        #[serde(default, alias = "hasCertificate")]
        has_pfx: bool,
        #[serde(default)]
        has_totp: bool,
    }
    let parsed_post: AliasUiCredentialMetadata =
        serde_json::from_value(cred_json["credential"].clone())
            .expect("POST deve desserializar em struct com alias sem duplicate field");
    assert_eq!(parsed_post.id, cred_id);
    assert_eq!(parsed_post.oab, "000000");
    assert!(parsed_post.has_pfx);
    assert!(parsed_post.has_totp);

    // Verifica arquivo cifrado em disco e permissão 0600 (data_dir, workspaces e ws-default 0700).
    let vault_path = vault_file_path(&data_dir, "ws-default").expect("vault path");
    assert!(vault_path.is_file());
    let vault_disk = fs::read_to_string(&vault_path).expect("ler cofre");
    assert_no_secrets(
        &vault_disk,
        "arquivo cifrado em disco",
        &pki.client_pfx,
        &[&initial_code],
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let file_mode = fs::metadata(&vault_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        let ws_dir = vault_path.parent().expect("dir");
        let workspaces_dir = ws_dir.parent().expect("workspaces dir");
        let dir_mode = fs::metadata(ws_dir).expect("stat").permissions().mode() & 0o777;
        let workspaces_mode = fs::metadata(workspaces_dir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        let data_mode = fs::metadata(&data_dir).expect("stat").permissions().mode() & 0o777;
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
        assert_eq!(workspaces_mode, 0o700);
        assert_eq!(data_mode, 0o700);
    }

    // GET lista apenas metadados redigidos e compatíveis com serde(alias).
    let listed = get(&router, "/api/judicial/credentials", Some(&admin.cookie)).await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_no_secrets(
        &listed.text(),
        "GET list",
        &pki.client_pfx,
        &[&initial_code],
    );
    let listed_items = listed.json()["credentials"]
        .as_array()
        .expect("arr")
        .clone();
    assert_eq!(listed_items.len(), 1);
    let parsed_get: AliasUiCredentialMetadata = serde_json::from_value(listed_items[0].clone())
        .expect("GET deve desserializar em struct com alias sem duplicate field");
    assert_eq!(parsed_get.id, cred_id);
    assert_eq!(parsed_get.oab, "000000");
    assert!(parsed_get.has_pfx);
    assert!(parsed_get.has_totp);

    // Anti-replay: o código consumido no cadastro é recusado em /totp/verify.
    let replay_initial = send_json_with_session(
        &router,
        "POST",
        &format!("/api/judicial/credentials/{cred_id}/totp/verify"),
        &admin,
        &[],
        Some(json!({ "code": initial_code })),
    )
    .await;
    assert_eq!(replay_initial.status, StatusCode::OK);
    assert_eq!(replay_initial.json()["valid"], json!(false));

    // Update de rótulo preserva certificado, TOTP e anti-replay.
    let updated = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "id": cred_id,
            "label": "TJRS Atualizado",
            "portal": "tjrs",
            "oab": "000000",
            "oabUf": "RS",
        })),
    )
    .await;
    assert_eq!(updated.status, StatusCode::OK, "{}", updated.text());
    assert_eq!(updated.json()["credential"]["label"], "TJRS Atualizado");
    assert_eq!(updated.json()["credential"]["hasPfx"], true);
    assert_eq!(updated.json()["credential"]["hasTotp"], true);
    assert_no_secrets(
        &updated.text(),
        "POST update",
        &pki.client_pfx,
        &[&initial_code],
    );

    // Avança 30 s: novo código TOTP é válido uma única vez.
    clock.advance_ms(30_000);
    let next_code = generate_totp(SYNTHETIC_TOTP_SECRET, totp_counter_at(clock.now_unix_ms()))
        .expect("next totp");
    let valid_resp = send_json_with_session(
        &router,
        "POST",
        &format!("/api/judicial/credentials/{cred_id}/totp/verify"),
        &admin,
        &[],
        Some(json!({ "code": next_code })),
    )
    .await;
    assert_eq!(valid_resp.status, StatusCode::OK);
    assert_eq!(valid_resp.json(), json!({ "valid": true }));
    assert_no_secrets(
        &valid_resp.text(),
        "verify ok",
        &pki.client_pfx,
        &[&next_code],
    );

    let replay_resp = send_json_with_session(
        &router,
        "POST",
        &format!("/api/judicial/credentials/{cred_id}/totp/verify"),
        &admin,
        &[],
        Some(json!({ "code": next_code })),
    )
    .await;
    assert_eq!(replay_resp.status, StatusCode::OK);
    assert_eq!(replay_resp.json(), json!({ "valid": false }));

    // Rejeições de validação não vazam segredos.
    let bad_conflict = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Conflito",
            "portal": "eproc",
            "totpSecret": "MFRGGZDFMZTWQ2LK",
            "totpUri": SYNTHETIC_TOTP_URI,
        })),
    )
    .await;
    assert_eq!(bad_conflict.status, StatusCode::BAD_REQUEST);
    assert_no_secrets(
        &bad_conflict.text(),
        "erro conflito TOTP",
        &pki.client_pfx,
        &["MFRGGZDFMZTWQ2LK"],
    );

    let bad_pass_only = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "id": cred_id,
            "label": "Sem PFX",
            "portal": "tjrs",
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(bad_pass_only.status, StatusCode::BAD_REQUEST);
    assert_no_secrets(
        &bad_pass_only.text(),
        "erro senha sem PFX",
        &pki.client_pfx,
        &[],
    );

    // Remoção sem corpo e sem Content-Type (contrato exato da atrium-ui).
    let deleted = send(
        &router,
        "DELETE",
        &format!("/api/judicial/credentials/{cred_id}"),
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.text());
    assert_eq!(deleted.json()["deleted"], json!(true));

    let after_delete = get(&router, "/api/judicial/credentials", Some(&admin.cookie)).await;
    assert_eq!(after_delete.json()["credentials"], json!([]));

    let delete_missing = send(
        &router,
        "DELETE",
        &format!("/api/judicial/credentials/{cred_id}"),
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(delete_missing.status, StatusCode::NOT_FOUND);

    // Verifica trilha de auditoria (0600, eventos esperados, zero segredos).
    let audit_path = vault_audit_path(&data_dir, "ws-default").expect("audit path");
    let audit_text = fs::read_to_string(&audit_path).expect("ler auditoria");
    assert_no_secrets(
        &audit_text,
        "auditoria",
        &pki.client_pfx,
        &[&initial_code, &next_code],
    );
    assert!(audit_text.contains("credential.created"));
    assert!(audit_text.contains("credential.updated"));
    assert!(audit_text.contains("credential.totp_verified"));
    assert!(audit_text.contains("credential.deleted"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&audit_path)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
}

#[tokio::test]
async fn exige_sessao_admin_csrf_content_type_e_origem() {
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_760_000_040_000));
    let router = build_real_router(
        config.clone(),
        clock.clone(),
        Arc::new(CollectorRuntime::default()),
    );
    let admin = setup_admin(&router).await;

    // 401 sem sessão em todas as rotas.
    assert_eq!(
        get(&router, "/api/judicial/credentials", None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &router,
            "POST",
            "/api/judicial/credentials",
            &[("content-type".into(), "application/json".into())],
            b"{}".to_vec()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &router,
            "DELETE",
            "/api/judicial/credentials/cred-1",
            &[],
            Vec::new()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &router,
            "POST",
            "/api/judicial/credentials/cred-1/totp/verify",
            &[("content-type".into(), "application/json".into())],
            b"{}".to_vec()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(
            &router,
            "POST",
            "/api/judicial/collectors/diagnose",
            &[("content-type".into(), "application/json".into())],
            b"{}".to_vec()
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );

    // 403 sem CSRF ou com CSRF inválido.
    for (method, uri, body) in [
        (
            "POST",
            "/api/judicial/credentials",
            br#"{"label":"x","portal":"tjrs"}"#.to_vec(),
        ),
        ("DELETE", "/api/judicial/credentials/cred-1", Vec::new()),
        (
            "POST",
            "/api/judicial/credentials/cred-1/totp/verify",
            br#"{"code":"123456"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/judicial/collectors/diagnose",
            br#"{"portal":"tjrs","dryRun":true}"#.to_vec(),
        ),
    ] {
        let missing_csrf = send(
            &router,
            method,
            uri,
            &[("cookie".into(), admin.cookie.clone())],
            body.clone(),
        )
        .await;
        assert_eq!(missing_csrf.status, StatusCode::FORBIDDEN, "{method} {uri}");
        let wrong_csrf = send(
            &router,
            method,
            uri,
            &[
                ("cookie".into(), admin.cookie.clone()),
                ("x-csrf-token".into(), "csrf-incorreto".into()),
            ],
            body,
        )
        .await;
        assert_eq!(wrong_csrf.status, StatusCode::FORBIDDEN, "{method} {uri}");
    }

    // 415 sem Content-Type JSON em POSTs.
    for uri in [
        "/api/judicial/credentials",
        "/api/judicial/credentials/cred-1/totp/verify",
        "/api/judicial/collectors/diagnose",
    ] {
        let resp = send(
            &router,
            "POST",
            uri,
            &[
                ("cookie".into(), admin.cookie.clone()),
                ("x-csrf-token".into(), admin.csrf.clone()),
                ("content-type".into(), "text/plain".into()),
            ],
            b"{}".to_vec(),
        )
        .await;
        assert_eq!(resp.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{uri}");
    }

    // 415 em DELETE quando Content-Type inválido é enviado.
    let bad_del_ct = send(
        &router,
        "DELETE",
        "/api/judicial/credentials/cred-1",
        &[
            ("cookie".into(), admin.cookie.clone()),
            ("x-csrf-token".into(), admin.csrf.clone()),
            ("content-type".into(), "text/plain".into()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(bad_del_ct.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    // 403 para Origin divergente e Sec-Fetch-Site cross-site.
    let bad_origin = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[
            ("host", "127.0.0.1:4179"),
            ("origin", "https://evil.example"),
        ],
        Some(json!({ "portal": "tjrs", "dryRun": true })),
    )
    .await;
    assert_eq!(bad_origin.status, StatusCode::FORBIDDEN);
    assert_eq!(bad_origin.json()["code"], "ORIGIN_NOT_ALLOWED");

    let bad_site = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[("sec-fetch-site", "cross-site")],
        Some(json!({ "label": "x", "portal": "tjrs" })),
    )
    .await;
    assert_eq!(bad_site.status, StatusCode::FORBIDDEN);

    // 403 para usuário autenticado sem permissão administrativa.
    let non_admin_auth = Arc::new(RoleAuthService {
        token: "tok-assoc".to_string(),
        csrf: "csrf-assoc".to_string(),
        admin: false,
    });
    let repo = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("key"),
        config.version.clone(),
        Default::default(),
    )
    .expect("repo");
    repo.init().expect("init");
    let non_admin_router = build_router_with_ports(
        config,
        Arc::new(repo),
        non_admin_auth,
        Arc::new(CoreStateValidator),
        clock,
    );
    let assoc = Session {
        cookie: "atrium_session=tok-assoc".to_string(),
        csrf: "csrf-assoc".to_string(),
    };
    assert_eq!(
        get(
            &non_admin_router,
            "/api/judicial/credentials",
            Some(&assoc.cookie)
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json_with_session(
            &non_admin_router,
            "POST",
            "/api/judicial/credentials",
            &assoc,
            &[],
            Some(json!({"label":"x","portal":"tjrs","totpSecret":SYNTHETIC_TOTP_SECRET}))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json_with_session(
            &non_admin_router,
            "DELETE",
            "/api/judicial/credentials/cred-1",
            &assoc,
            &[],
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json_with_session(
            &non_admin_router,
            "POST",
            "/api/judicial/credentials/cred-1/totp/verify",
            &assoc,
            &[],
            Some(json!({"code":"123456"}))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send_json_with_session(
            &non_admin_router,
            "POST",
            "/api/judicial/collectors/diagnose",
            &assoc,
            &[],
            Some(json!({"portal":"tjrs","dryRun":true}))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );

    // 503 limpo quando o roteador é montado sem ATRIUM_ENCRYPTION_KEY.
    let keyless = ServerConfig::new(temp.path().join("keyless"), temp.path().join("ui-k"));
    let keyless_router = build_router_with_ports(
        keyless,
        Arc::new(atrium_server::InMemoryStateRepository::new()),
        Arc::new(RoleAuthService {
            token: "tok-a".into(),
            csrf: "csrf-a".into(),
            admin: true,
        }),
        Arc::new(CoreStateValidator),
        Arc::new(ManualClock::new(1_760_000_040_000)),
    );
    let unavailable = get(
        &keyless_router,
        "/api/judicial/credentials",
        Some("atrium_session=tok-a"),
    )
    .await;
    assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unavailable.json()["code"], "VAULT_UNAVAILABLE");
    let _ = (TEST_ENCRYPTION_KEY, TEST_SESSION_SECRET);
}

#[derive(Clone)]
struct MockServerState {
    eproc_captcha: bool,
    eproc_posts: Arc<AtomicUsize>,
    pje_login: bool,
    djen_methods: Arc<Mutex<Vec<String>>>,
}

async fn spawn_local_mock_server(state: MockServerState) -> String {
    let app = Router::new()
        .route(
            "/api/v1/comunicacao",
            axum_get(|AxumState(st): AxumState<MockServerState>, req: Request<Body>| async move {
                if let Ok(mut methods) = st.djen_methods.lock() {
                    methods.push(req.method().to_string());
                }
                axum::Json(json!({
                    "count": 1,
                    "items": [{
                        "id": 1,
                        "numeroprocessocommascara": SYNTHETIC_CNJ,
                        "siglaTribunal": "TJRS",
                        "nomeOrgao": "1ª Vara Sintética",
                        "tipoComunicacao": "Intimação",
                        "data_disponibilizacao": "2026-10-10",
                        "texto": "Intimação sintética de teste.",
                        "destinatarioadvogados": [{
                            "advogado": {"nome": "Advogada Sintética", "numero_oab": "000000", "uf_oab": "RS"}
                        }]
                    }]
                }))
            }),
        )
        .route(
            "/api_publica_tjrs/_search",
            axum_post(|req: Request<Body>| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != format!("APIKey {SYNTHETIC_DATAJUD_KEY}") {
                    return (StatusCode::FORBIDDEN, "forbidden").into_response();
                }
                axum::Json(json!({
                    "_shards": {"total": 1, "successful": 1, "failed": 0},
                    "timed_out": false,
                    "hits": {
                        "total": {"value": 2},
                        "hits": [
                            {"_source": {
                                "numeroProcesso": "50000017920268210016",
                                "tribunal": "TJRS",
                                "nivelSigilo": 0,
                                "dataHoraUltimaAtualizacao": "2026-10-10T12:00:00Z"
                            }},
                            {"_source": {
                                "numeroProcesso": "50000026420268210016",
                                "tribunal": "TJRS",
                                "nivelSigilo": 2,
                                "dataHoraUltimaAtualizacao": "2026-10-10T12:00:00Z"
                            }}
                        ]
                    }
                }))
                .into_response()
            }),
        )
        .route(
            "/eproc/externo_controlador.php",
            axum_get(|AxumState(st): AxumState<MockServerState>| async move {
                if st.eproc_captcha {
                    (StatusCode::OK, EPROC_FORM_CAPTCHA)
                } else {
                    (StatusCode::OK, EPROC_FORM_PLAIN)
                }
            }),
        )
        .route(
            "/eproc/controlador.php",
            axum_post(|AxumState(st): AxumState<MockServerState>| async move {
                st.eproc_posts.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, EPROC_RESP_OK)
            }),
        )
        .route(
            "/primeirograu/Painel/painel_usuario/list.seam",
            axum_get(|AxumState(st): AxumState<MockServerState>| async move {
                if st.pje_login {
                    (
                        StatusCode::OK,
                        "<html><body><form><input type=\"password\" name=\"password\" /></form></body></html>",
                    )
                } else {
                    (
                        StatusCode::OK,
                        "<html><body><p>Processo 5000001-79.2026.8.21.0016 em pauta.</p></body></html>",
                    )
                }
            }),
        )
        .route(
            "/api/v1/comunicacoes-representantes",
            axum_get(|req: Request<Body>| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != format!("Bearer {SYNTHETIC_DOMICILIO_TOKEN}") {
                    return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                }
                axum::Json(json!({
                    "content": [{
                        "id": "dom-1",
                        "numeroProcesso": SYNTHETIC_CNJ
                    }],
                    "totalPages": 1,
                    "totalElements": 1,
                    "last": true
                }))
                .into_response()
            }),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn diagnose_dry_run_e_ao_vivo_contra_servidor_local_sem_vazar_segredos() {
    let pki = generate_synthetic_pki();
    let eproc_posts = Arc::new(AtomicUsize::new(0));
    let djen_methods = Arc::new(Mutex::new(Vec::new()));
    let base_url = spawn_local_mock_server(MockServerState {
        eproc_captcha: false,
        eproc_posts: eproc_posts.clone(),
        pje_login: false,
        djen_methods: djen_methods.clone(),
    })
    .await;

    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_760_000_040_000));
    let runtime = Arc::new(
        CollectorRuntime::default()
            .with_allow_loopback_http_test(true)
            .with_djen_endpoint_override(format!("{base_url}/api/v1/comunicacao"))
            .with_datajud_api_base_override(base_url.clone())
            .with_datajud_api_key(SYNTHETIC_DATAJUD_KEY)
            .with_eproc_target_override(EprocSearchTarget {
                id: "tjrs-eproc-1g".to_string(),
                court: "TJRS".to_string(),
                level: 1,
                base_url: format!("{base_url}/eproc/"),
                public_search_path: "externo_controlador.php?acao=processo_consulta_publica"
                    .to_string(),
                allow_insecure_loopback_http: true,
            })
            .with_pje_base_url_override(base_url.clone())
            .with_domicilio_session(
                DomicilioSession {
                    access_token: SYNTHETIC_DOMICILIO_TOKEN.to_string(),
                    tenant_id: SYNTHETIC_DOMICILIO_TENANT.to_string(),
                },
                Some(base_url.clone()),
            ),
    );
    let router = build_real_router(config, clock.clone(), runtime);
    let admin = setup_admin(&router).await;

    // Cadastra credencial TJRS completa.
    let created = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "TJRS Teste",
            "portal": "tjrs",
            "oab": "000000",
            "oabUf": "RS",
            "pfxBase64": base64_encode(&pki.client_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
            "totpUri": SYNTHETIC_TOTP_URI,
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED);
    let cred_id = created.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();
    let totp_code =
        generate_totp(SYNTHETIC_TOTP_SECRET, totp_counter_at(clock.now_unix_ms())).expect("totp");

    // 1. TJRS dry-run com credencial A1 válida e TOTP válido -> ok (sem tocar rede).
    let tjrs_dry = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "totpCode": totp_code,
            "dryRun": true,
        })),
    )
    .await;
    assert_eq!(tjrs_dry.status, StatusCode::OK);
    assert_no_secrets(
        &tjrs_dry.text(),
        "tjrs dry-run",
        &pki.client_pfx,
        &[&totp_code],
    );
    let tjrs_json = tjrs_dry.json();
    assert_eq!(tjrs_json["ok"], true);
    assert_eq!(tjrs_json["readOnly"], true);
    assert_eq!(tjrs_json["status"], "ok");
    assert_eq!(tjrs_json["credentialSummary"]["oabMasked"], "OAB/RS ***000");
    assert_eq!(tjrs_json["credentialSummary"]["hasCertificate"], true);
    assert_eq!(tjrs_json["credentialSummary"]["hasTotp"], true);
    assert_eq!(
        tjrs_json["credentialSummary"]["certificate"]["hasPrivateKey"],
        true
    );

    // 2. TJRS dry-run com TOTP inválido -> auth_required.
    let tjrs_bad_totp = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "tjrs",
            "credentialId": cred_id,
            "totpCode": "000000",
            "dryRun": true,
        })),
    )
    .await;
    assert_eq!(tjrs_bad_totp.json()["status"], "auth_required");
    assert_eq!(tjrs_bad_totp.json()["readOnly"], true);

    // 3. DJEN ao vivo contra 127.0.0.1 (GET apenas).
    let djen = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "djen",
            "credentialId": cred_id,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(djen.status, StatusCode::OK);
    assert_no_secrets(&djen.text(), "djen live", &pki.client_pfx, &[]);
    assert_eq!(djen.json()["ok"], true);
    assert_eq!(djen.json()["readOnly"], true);
    assert_eq!(djen.json()["status"], "ok");
    assert_eq!(djen.json()["itemsFound"], 1);
    assert_eq!(
        djen_methods.lock().expect("methods").as_slice(),
        &["GET".to_string()]
    );

    // 4. DataJud ao vivo contra 127.0.0.1 (omite restrito, sem vazar API key).
    let datajud = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "datajud",
            "cnj": SYNTHETIC_CNJ,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(datajud.status, StatusCode::OK);
    assert_no_secrets(&datajud.text(), "datajud live", &pki.client_pfx, &[]);
    assert_eq!(datajud.json()["ok"], true);
    assert_eq!(datajud.json()["readOnly"], true);
    assert_eq!(datajud.json()["itemsFound"], 1);

    // 5. eproc consulta pública por chave contra 127.0.0.1.
    let eproc = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "eproc",
            "cnj": SYNTHETIC_CNJ,
            "accessKey": SYNTHETIC_ACCESS_KEY,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(eproc.status, StatusCode::OK);
    assert_no_secrets(&eproc.text(), "eproc live", &pki.client_pfx, &[]);
    assert_eq!(eproc.json()["ok"], true);
    assert_eq!(eproc.json()["readOnly"], true);
    assert_eq!(eproc.json()["itemsFound"], 1);
    assert_eq!(eproc_posts.load(Ordering::SeqCst), 1);

    // 6. PJe painel somente leitura contra 127.0.0.1.
    let pje = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "pje",
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(pje.status, StatusCode::OK);
    assert_no_secrets(&pje.text(), "pje live", &pki.client_pfx, &[]);
    assert_eq!(pje.json()["ok"], true);
    assert_eq!(pje.json()["readOnly"], true);
    assert_eq!(pje.json()["itemsFound"], 1);

    // 7. Domicílio com sessão em memória contra 127.0.0.1.
    let domicilio = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "domicilio",
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(domicilio.status, StatusCode::OK);
    assert_no_secrets(&domicilio.text(), "domicilio live", &pki.client_pfx, &[]);
    assert_eq!(domicilio.json()["ok"], true);
    assert_eq!(domicilio.json()["readOnly"], true);
    assert_eq!(domicilio.json()["itemsFound"], 1);

    // Auditoria não contém nenhum segredo usado no diagnóstico.
    let audit_text = fs::read_to_string(vault_audit_path(&data_dir, "ws-default").expect("path"))
        .expect("ler auditoria");
    assert_no_secrets(
        &audit_text,
        "auditoria apos diagnose",
        &pki.client_pfx,
        &[&totp_code],
    );
    assert!(audit_text.contains("collector.diagnosed"));
}

#[tokio::test]
async fn diagnose_eproc_captcha_e_pje_login_e_domicilio_sem_sessao() {
    let eproc_posts = Arc::new(AtomicUsize::new(0));
    let base_url = spawn_local_mock_server(MockServerState {
        eproc_captcha: true,
        eproc_posts: eproc_posts.clone(),
        pje_login: true,
        djen_methods: Arc::new(Mutex::new(Vec::new())),
    })
    .await;

    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_760_000_040_000));
    let runtime = Arc::new(
        CollectorRuntime::default()
            .with_allow_loopback_http_test(true)
            .with_eproc_target_override(EprocSearchTarget {
                id: "tjrs-eproc-1g".to_string(),
                court: "TJRS".to_string(),
                level: 1,
                base_url: format!("{base_url}/eproc/"),
                public_search_path: "externo_controlador.php?acao=processo_consulta_publica"
                    .to_string(),
                allow_insecure_loopback_http: true,
            })
            .with_pje_base_url_override(base_url),
    );
    let router = build_real_router(config, clock, runtime);
    let admin = setup_admin(&router).await;

    // eproc com CAPTCHA: nunca faz POST, reporta captcha_required.
    let eproc_cap = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({
            "portal": "eproc",
            "cnj": SYNTHETIC_CNJ,
            "accessKey": SYNTHETIC_ACCESS_KEY,
            "dryRun": false,
        })),
    )
    .await;
    assert_eq!(eproc_cap.status, StatusCode::OK);
    assert_eq!(eproc_cap.json()["status"], "captcha_required");
    assert_eq!(eproc_cap.json()["ok"], false);
    assert_eq!(eproc_cap.json()["readOnly"], true);
    assert_eq!(eproc_posts.load(Ordering::SeqCst), 0);
    assert_no_secrets(&eproc_cap.text(), "eproc captcha", &[], &[]);

    // PJe pedindo login: reporta auth_required.
    let pje_auth = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({ "portal": "pje", "dryRun": false })),
    )
    .await;
    assert_eq!(pje_auth.json()["status"], "auth_required");
    assert_eq!(pje_auth.json()["ok"], false);
    assert_eq!(pje_auth.json()["readOnly"], true);

    // Domicílio sem sessão em memória: reporta auth_required.
    let dom = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({ "portal": "domicilio", "dryRun": false })),
    )
    .await;
    assert_eq!(dom.json()["status"], "auth_required");
    assert_eq!(dom.json()["ok"], false);
    assert_eq!(dom.json()["readOnly"], true);

    // DataJud sem DATAJUD_API_KEY: reporta config_missing.
    let dj = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/collectors/diagnose",
        &admin,
        &[],
        Some(json!({ "portal": "datajud", "cnj": SYNTHETIC_CNJ, "dryRun": true })),
    )
    .await;
    assert_eq!(dj.json()["status"], "config_missing");
    assert_eq!(dj.json()["ok"], false);
}

#[tokio::test]
async fn rejeita_envelope_acima_do_teto_com_413_sem_corromper_cofre() {
    let pki = generate_synthetic_pki();
    let temp = tempfile::tempdir().expect("tempdir");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&data_dir).expect("data_dir");
    let config = test_config(&data_dir, &temp.path().join("ui"));
    let clock = Arc::new(ManualClock::new(1_760_000_040_000));
    let repository = StorageStateRepository::new(
        &config.data_dir,
        config.encryption_key().expect("chave storage"),
        config.version.clone(),
        Default::default(),
    )
    .expect("storage");
    repository.init().expect("init");
    let auth = SecurityAuthService::new(
        &config.data_dir,
        config.encryption_key().expect("chave auth"),
        config
            .session_secret_bytes()
            .map(Vec::from)
            .unwrap_or_else(|| atrium_security::random_bytes(48)),
        clock.clone(),
    )
    .expect("auth");
    // Teto reduzido (6 KiB) para comportar o PFX EC P-256 inicial (~2 KiB em base64)
    // e recusar o segundo PFX RSA-2048 válido antes de gravar, sem alocar >64 MiB.
    let vault = JudicialVaultService::new(
        &config.data_dir,
        config.encryption_key().expect("chave vault"),
        clock.clone(),
    )
    .with_max_envelope_bytes(6144);
    let router = build_router_with_ports_and_judicial(
        config,
        Arc::new(repository),
        Arc::new(auth),
        Arc::new(CoreStateValidator),
        clock,
        Some(Arc::new(vault)),
        Arc::new(CollectorRuntime::default()),
    );
    let admin = setup_admin(&router).await;

    // 1. Primeira credencial cabe com folga no teto de 6144 bytes.
    let first = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Credencial Inicial",
            "portal": "tjrs",
            "oab": "000000",
            "oabUf": "RS",
            "pfxBase64": base64_encode(&pki.client_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text());
    let first_id = first.json()["credential"]["id"]
        .as_str()
        .expect("id")
        .to_string();

    let vault_path = vault_file_path(&data_dir, "ws-default").expect("vault path");
    let snapshot_before = fs::read(&vault_path).expect("ler cofre");
    assert!(snapshot_before.len() <= 6144);

    // 2. Segunda credencial (PFX RSA-2048 válido) excede o teto -> 413 VAULT_TOO_LARGE antes de gravar.
    let large_pfx = &pki.large_pfx;
    let rejected = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "label": "Credencial Grande",
            "portal": "eproc",
            "oab": "000001",
            "oabUf": "RS",
            "pfxBase64": base64_encode(large_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(
        rejected.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        rejected.text()
    );
    assert_eq!(rejected.json()["code"], "VAULT_TOO_LARGE");
    assert_no_secrets(&rejected.text(), "413 VAULT_TOO_LARGE", large_pfx, &[]);

    // 3. Atualização da primeira credencial também é recusada com 413 se estourar o teto.
    let rejected_update = send_json_with_session(
        &router,
        "POST",
        "/api/judicial/credentials",
        &admin,
        &[],
        Some(json!({
            "id": first_id,
            "label": "Credencial Inicial",
            "portal": "tjrs",
            "oab": "000000",
            "oabUf": "RS",
            "pfxBase64": base64_encode(large_pfx),
            "certificatePassword": SYNTHETIC_PFX_PASSWORD,
        })),
    )
    .await;
    assert_eq!(rejected_update.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(rejected_update.json()["code"], "VAULT_TOO_LARGE");

    // 4. O arquivo em disco permanece intacto e o cofre segue legível e removível.
    assert_eq!(fs::read(&vault_path).expect("ler cofre"), snapshot_before);
    let listed = get(&router, "/api/judicial/credentials", Some(&admin.cookie)).await;
    assert_eq!(listed.status, StatusCode::OK);
    let items = listed.json()["credentials"]
        .as_array()
        .expect("arr")
        .clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["id"], first_id);

    let deleted = send(
        &router,
        "DELETE",
        &format!("/api/judicial/credentials/{first_id}"),
        &[
            ("cookie".to_string(), admin.cookie.clone()),
            ("x-csrf-token".to_string(), admin.csrf.clone()),
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(deleted.status, StatusCode::OK, "{}", deleted.text());
    let after = get(&router, "/api/judicial/credentials", Some(&admin.cookie)).await;
    assert_eq!(after.json()["credentials"], json!([]));
}
