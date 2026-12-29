//! Regressões dos itens 7 e 8 da auditoria Ponytail (sessão/arquivos na UI).

use atrium_ui::api::{parse_state, ApiError, AuthStatus, AuthUser};
use atrium_ui::state::{App, AuthMode, DataSource, LoadState, Screen};

fn user(id: &str, username: &str) -> AuthUser {
    AuthUser {
        id: id.to_string(),
        username: username.to_string(),
        display_name: username.to_string(),
        role: "admin".to_string(),
        ..AuthUser::default()
    }
}

fn state_sintetico() -> atrium_ui::api::LoadedState {
    parse_state(
        r#"{
            "stateStatus": "READY",
            "revision": "rev-1",
            "schemaVersion": 12,
            "state": {
                "schemaVersion": 12,
                "processes": [{"id": "p1", "number": "00099998820268210001", "client": "Cliente Sigiloso", "court": "TJRS"}],
                "tasks": [{"id": "t1", "title": "Tarefa Sigilosa", "status": "pendente"}]
            }
        }"#,
    )
    .expect("estado")
}

fn sessao_com_dados() -> App {
    let mut app = App::default();
    app.auth_signed_in(user("u-a", "alice"), Some("csrf-alice".to_string()));
    app.api_loaded_state(state_sintetico());
    app.process_query = "Cliente Sigiloso".to_string();
    app.task_draft.title = "Rascunho Sigiloso".to_string();
    app
}

#[test]
fn apply_auth_status_troca_usuario_limpa_estado_e_avanca_epoca() {
    let mut app = sessao_com_dados();
    let epoch = app.auth_epoch;
    app.apply_auth_status(AuthStatus {
        authenticated: true,
        configured: Some(true),
        user: Some(user("u-b", "bruno")),
        csrf_token: Some("csrf-bruno".to_string()),
        mfa_required: Some(false),
        trusted_device: None,
    });
    assert_eq!(app.auth_epoch, epoch.wrapping_add(1));
    assert_eq!(app.auth_user.as_ref().map(|u| u.id.as_str()), Some("u-b"));
    assert_eq!(app.csrf_token.as_deref(), Some("csrf-bruno"));
    assert!(app.data.processes.is_empty());
    assert!(app.process_query.is_empty());
    assert!(app.task_draft.title.is_empty());
    assert_eq!(app.source, DataSource::Demo);
    assert!(app.raw_state.is_none());
}

#[test]
fn apply_auth_status_mesmo_usuario_preserva_estado() {
    let mut app = sessao_com_dados();
    let epoch = app.auth_epoch;
    app.apply_auth_status(AuthStatus {
        authenticated: true,
        configured: Some(true),
        user: Some(user("u-a", "alice")),
        csrf_token: Some("csrf-novo".to_string()),
        mfa_required: None,
        trusted_device: None,
    });
    assert_eq!(app.auth_epoch, epoch);
    assert_eq!(app.process_query, "Cliente Sigiloso");
    assert_eq!(app.data.processes.len(), 1);
    assert_eq!(app.csrf_token.as_deref(), Some("csrf-novo"));
}

#[test]
fn apply_auth_status_sem_sessao_limpa_estado_e_credenciais() {
    let mut app = sessao_com_dados();
    let epoch = app.auth_epoch;
    app.apply_auth_status(AuthStatus {
        authenticated: false,
        configured: Some(true),
        user: None,
        csrf_token: None,
        mfa_required: None,
        trusted_device: None,
    });
    assert_eq!(app.auth_epoch, epoch.wrapping_add(1));
    assert!(!app.is_authenticated());
    assert!(app.csrf_token.is_none());
    assert!(app.data.processes.is_empty());
    assert!(app.process_query.is_empty());
    assert!(app.task_draft.title.is_empty());
    assert!(app.raw_state.is_none());
}

#[test]
fn api_unauthenticated_401_zera_perfil_csrf_e_estado() {
    let mut app = sessao_com_dados();
    let epoch = app.auth_epoch;
    app.api_unauthenticated("Sessão expirada (401).");
    assert_eq!(app.auth_epoch, epoch.wrapping_add(1));
    assert!(!app.is_authenticated());
    assert!(app.auth_user.is_none());
    assert!(app.csrf_token.is_none());
    assert!(app.data.processes.is_empty());
    assert!(app.process_query.is_empty());
    assert_eq!(app.screen, Screen::Acesso);
    assert!(matches!(app.load, LoadState::Unauthorized(_)));
    assert_eq!(app.api.authenticated, Some(false));
}

#[test]
fn erro_unauthorized_da_api_tambem_expira_sessao() {
    let mut app = sessao_com_dados();
    app.apply_api_error(&ApiError::Unauthorized {
        detail: Some("Sessão expirada.".to_string()),
    });
    assert!(app.auth_user.is_none());
    assert!(app.csrf_token.is_none());
    assert!(app.data.processes.is_empty());
}

#[test]
fn apply_auth_status_authenticated_sem_usuario_nao_deixa_csrf_residual() {
    let mut app = sessao_com_dados();
    app.apply_auth_status(AuthStatus {
        authenticated: true,
        configured: Some(true),
        user: None,
        csrf_token: Some("csrf-residual".to_string()),
        mfa_required: Some(false),
        trusted_device: None,
    });
    assert!(app.auth_user.is_none());
    assert!(app.csrf_token.is_none());
    assert!(app.data.processes.is_empty());
    assert!(app.process_query.is_empty());
}

#[test]
fn apply_auth_status_sondagem_inicial_sem_sessao_nao_avanca_epoca_nem_limpa_formulario() {
    let mut app = App::default();
    app.auth_form.username = "ana".to_string();
    app.auth_form.password = "senha-sintetica".to_string();
    let epoch = app.auth_epoch;
    let reset = app.apply_auth_status(AuthStatus {
        authenticated: false,
        configured: Some(true),
        user: None,
        csrf_token: None,
        mfa_required: Some(false),
        trusted_device: None,
    });
    assert!(!reset);
    assert_eq!(app.auth_epoch, epoch);
    assert_eq!(app.auth_form.username, "ana");
    assert_eq!(app.auth_form.password, "senha-sintetica");
    assert_eq!(app.auth_mode, AuthMode::Login);
    assert!(!app.is_authenticated());
}

fn function_body<'a>(src: &'a str, signature: &str) -> &'a str {
    let start = src
        .find(signature)
        .unwrap_or_else(|| panic!("função ausente: {signature}"));
    let rest = &src[start..];
    let end = rest
        .find("\n}\n")
        .unwrap_or_else(|| panic!("fim da função ausente: {signature}"));
    &rest[..end]
}

fn assert_reader_guarded(src: &str, signature: &str, pending: &str, permission: &str) {
    let body = function_body(src, signature);
    let epoch_pos = body
        .find("let epoch = current_auth_epoch();")
        .unwrap_or_else(|| panic!("{signature} sem captura de época"));
    let promise_pos = body
        .find("Blob::array_buffer")
        .unwrap_or_else(|| panic!("{signature} sem leitura de Blob"));
    assert!(epoch_pos < promise_pos, "{signature}: época após await");
    let after_await = body
        .split("JsFuture::from(promise).await")
        .nth(1)
        .unwrap_or_else(|| panic!("{signature} sem await do Blob"));
    let pending_pos = after_await
        .find(pending)
        .unwrap_or_else(|| panic!("{signature} sem {pending}"));
    let before_pending = &after_await[..pending_pos];
    assert!(
        before_pending.contains("current_auth_epoch() != epoch"),
        "{signature}: callback não exige a mesma época"
    );
    assert!(
        before_pending.contains(permission),
        "{signature}: callback não exige a mesma permissão"
    );
    assert!(
        before_pending.contains("bytes.fill(0)"),
        "{signature}: buffer não é zerado quando descartado"
    );
}

#[test]
fn leitores_async_de_arquivo_exigem_mesma_epoca_e_permissao() {
    let src = include_str!("../src/wasm.rs");
    assert_reader_guarded(
        &src,
        "fn handle_pfx_file(",
        "PENDING_PFX.with",
        "admin_gate()",
    );
    assert_reader_guarded(
        &src,
        "fn handle_cnis_file(",
        "PENDING_CNIS_FILE.with",
        "is_authenticated()",
    );
    assert_reader_guarded(
        &src,
        "fn handle_document_file(",
        "PENDING_DOCUMENT.with",
        "is_authenticated()",
    );
}

#[test]
fn login_limpa_segredos_pendentes_e_probe_limpa_troca_sem_sessao() {
    let src = include_str!("../src/wasm.rs");
    let login = function_body(src, "fn apply_session_success(");
    let clear_login = login
        .find("clear_all_pending_secrets();")
        .expect("login deve limpar segredos pendentes da sessão anterior");
    let signed_in = login
        .find("auth_signed_in(")
        .expect("auth_signed_in no login");
    assert!(
        clear_login < signed_in,
        "segredos pendentes devem ser limpos antes de aplicar a nova sessão"
    );
    let probe = function_body(src, "async fn probe_api()");
    let apply_pos = probe
        .find("apply_auth_status(auth)")
        .expect("apply_auth_status");
    let clear_pos = probe
        .find("clear_all_pending_secrets();")
        .expect("limpeza no probe");
    assert!(apply_pos < clear_pos);
    let unauthenticated = probe
        .find("if !authenticated")
        .expect("ramo não autenticado");
    let logout = probe
        .find("emit_cross_tab_logout();")
        .expect("logout entre abas");
    assert!(unauthenticated < logout);
    let non2xx = probe
        .find("if !(200..300).contains(&outcome.status)")
        .expect("ramo não-2xx do probe");
    let non2xx_end = probe[non2xx..]
        .find("let auth = match parse_auth_status")
        .map(|offset| non2xx + offset)
        .expect("fim do ramo não-2xx");
    let branch = &probe[non2xx..non2xx_end];
    assert!(
        branch.contains("handle_session_401"),
        "401/não-2xx de auth/status deve usar o fluxo de sessão expirada"
    );
    let handle = function_body(src, "fn handle_session_401(");
    assert!(handle.contains("clear_all_pending_secrets();"));
    assert!(handle.contains("emit_cross_tab_logout();"));
}
