//! Testes de integração da Onda 3B-3 (`crates/atrium-ui`):
//! - Remoção do papel inválido `"secretary"` de `ADMIN_ASSIGNABLE_ROLES`;
//! - Fluxo completo de aceite de convite (`POST /api/auth/invite/accept`) e redação em `Debug`;
//! - Busca global (`GET /api/search?q=<termo>&limit=25`) com degradação `404`/`501`;
//! - Fila de coleta judicial (`GET|POST /api/judicial/jobs`, `POST /api/judicial/jobs/{id}/run`);
//! - Comunicações capturadas (`GET /api/communications?limit=50`);
//! - Documentos cifrados (`GET|POST /api/documents`, `DELETE /api/documents/{id}`);
//! - Workspaces (`GET /api/workspaces`);
//! - Escape estrito contra XSS em todo texto vindo do servidor e preservação das 10 telas.

use atrium_ui::api::{
    communications_list_path, document_delete_path, documents_list_path, encode_base64,
    format_file_size, format_invite_accept_error, global_search_path, judicial_job_run_path,
    map_status_with_retry_after, parse_communications, parse_document_delete_response,
    parse_document_saved, parse_documents, parse_global_search_response,
    parse_invite_accept_response, parse_judicial_job_response, parse_judicial_jobs,
    parse_workspaces, role_display_label, sanitize_document_name, validate_base64_size_limit,
    AcceptInviteRequest, ApiError, AuthUser, CreateJudicialJobRequest, UploadDocumentRequest,
    ADMIN_ASSIGNABLE_ROLES, COMMUNICATIONS_LIMIT, DOCUMENTS_LIMIT, GLOBAL_SEARCH_LIMIT,
    MAX_DOCUMENT_BYTES,
};
use atrium_ui::render::{parse_auth_mode, render_app};
use atrium_ui::state::{
    App, AuthMode, GlobalSearchState, IntegrationsTab, ProcessesTab, PublicationsTab,
    RemoteListState, Screen,
};

fn authenticated_app() -> App {
    let mut app = App {
        auth_checked: true,
        auth_configured: Some(true),
        ..App::default()
    };
    app.auth_signed_in(
        AuthUser {
            id: "u-1".to_string(),
            username: "adv.teste".to_string(),
            display_name: "Dra. Teste".to_string(),
            email: "dra@example.test".to_string(),
            role: "collaborator".to_string(),
            office_role_id: "partner".to_string(),
            mfa_enabled: Some(true),
            ..AuthUser::default()
        },
        Some("csrf-sintetico-123".to_string()),
    );
    app
}

#[test]
fn preserva_exatamente_onze_variantes_de_screen() {
    assert_eq!(Screen::all().len(), 9);
    assert_eq!(Screen::extras().len(), 2);
    assert_eq!(Screen::all().len() + Screen::extras().len(), 11);
}

#[test]
fn remove_secretary_e_mantem_papeis_validos_de_fabrica() {
    assert!(
        !ADMIN_ASSIGNABLE_ROLES.contains(&"secretary"),
        "secretary não existe em RoleCatalog::factory_roles() e retorna 400 no servidor"
    );
    for expected in [
        "office_manager",
        "partner",
        "associate",
        "contractor",
        "paralegal",
        "intern",
        "finance",
        "operations",
        "admin",
        "collaborator",
    ] {
        assert!(
            ADMIN_ASSIGNABLE_ROLES.contains(&expected),
            "papel esperado ausente: {expected}"
        );
    }
    assert_eq!(ADMIN_ASSIGNABLE_ROLES.len(), 10);
    assert_eq!(ADMIN_ASSIGNABLE_ROLES[3], "associate");
    assert_eq!(role_display_label("secretary"), "Secretaria");

    let user = AuthUser {
        role: "collaborator".to_string(),
        office_role_id: "partner".to_string(),
        ..AuthUser::default()
    };
    assert_eq!(user.role_label(), "Sócio(a)");

    let mut app = authenticated_app();
    app.navigate(Screen::Acesso);
    app.auth_user = Some(AuthUser {
        id: "u-admin".to_string(),
        username: "admin".to_string(),
        role: "master_admin".to_string(),
        is_principal: true,
        ..AuthUser::default()
    });
    app.account_tab = atrium_ui::state::AccountTab::Admin;
    let html = render_app(&app);
    assert!(!html.contains("value=\"secretary\""));
    assert!(html.contains("value=\"paralegal\""));
}

#[test]
fn aceite_de_convite_valida_serializa_redige_debug_e_redireciona_login() {
    assert_eq!(
        parse_auth_mode("invite-accept"),
        Some(AuthMode::InviteAccept)
    );
    assert_eq!(parse_auth_mode("invite"), Some(AuthMode::InviteAccept));

    assert!(
        AcceptInviteRequest::new("", "maria", "Maria Silva", "SenhaFort3!", "SenhaFort3!", "")
            .is_err()
    );
    assert!(
        AcceptInviteRequest::new("tok", "ab", "Maria Silva", "SenhaFort3!", "SenhaFort3!", "")
            .is_err()
    );
    assert!(AcceptInviteRequest::new("tok", "maria", "Maria Silva", "fraca", "fraca", "").is_err());
    assert!(AcceptInviteRequest::new(
        "tok",
        "maria",
        "Maria Silva",
        "SenhaFort3!",
        "OutraFort3!",
        ""
    )
    .is_err());
    assert!(AcceptInviteRequest::new(
        "tok",
        "maria",
        "Maria Silva",
        "SenhaFort3!",
        "SenhaFort3!",
        "invalido"
    )
    .is_err());

    let req = AcceptInviteRequest::new(
        "CONV-TOK-SECRETO-999",
        "Maria.Silva",
        "Maria Silva",
        "SenhaFort3!2026",
        "SenhaFort3!2026",
        "",
    )
    .expect("requisição válida");

    let dbg = format!("{req:?}");
    assert!(
        !dbg.contains("CONV-TOK-SECRETO-999"),
        "vazou inviteToken em Debug: {dbg}"
    );
    assert!(
        !dbg.contains("SenhaFort3!2026"),
        "vazou password em Debug: {dbg}"
    );
    assert!(dbg.contains("[redigido]"));
    assert!(dbg.contains("[redigida]"));

    let json: serde_json::Value = serde_json::to_value(&req).expect("serializa");
    assert_eq!(json["inviteToken"], "CONV-TOK-SECRETO-999");
    assert_eq!(json["username"], "maria.silva");
    assert_eq!(json["displayName"], "Maria Silva");
    assert_eq!(json["password"], "SenhaFort3!2026");
    assert!(json.get("email").is_none(), "email vazio deve ser omitido");

    let req_with_email = AcceptInviteRequest::new(
        "CONV-TOK-2",
        "joao",
        "João Souza",
        "SenhaFort3!2026",
        "SenhaFort3!2026",
        "joao@example.test",
    )
    .expect("com email");
    let json_email: serde_json::Value = serde_json::to_value(&req_with_email).expect("serializa");
    assert_eq!(json_email["email"], "joao@example.test");

    let resp = parse_invite_accept_response(
        r#"{
            "ok": true,
            "user": {
                "id": "usr-42",
                "username": "maria.silva",
                "displayName": "Maria <script>alert(1)</script>",
                "email": "maria@example.test",
                "role": "collaborator",
                "officeRoleId": "associate",
                "status": "active"
            }
        }"#,
    )
    .expect("resposta 201 válida");
    assert!(resp.ok);
    assert_eq!(resp.user.id, "usr-42");
    assert_eq!(resp.user.effective_role(), "associate");

    // Tela de acesso exibe aba "Aceitar convite" e não vaza segredos em HTML nem Debug.
    let mut app = App::default();
    app.navigate(Screen::Acesso);
    app.set_auth_mode(AuthMode::InviteAccept);
    app.auth_form.invite_token = "INV-SENSIVEL-DOM".to_string();
    app.auth_form.password = "SenhaSuperSecreta1!".to_string();
    app.auth_form.confirm_password = "SenhaSuperSecreta1!".to_string();
    let app_dbg = format!("{app:?}");
    assert!(!app_dbg.contains("INV-SENSIVEL-DOM"));
    assert!(!app_dbg.contains("SenhaSuperSecreta1!"));
    let html = render_app(&app);
    assert!(html.contains("id=\"auth-tab-invite-accept\""));
    assert!(html.contains("id=\"auth-invite-token\""));
    assert!(html.contains("data-mode=\"invite-accept\""));
    assert!(!html.contains("INV-SENSIVEL-DOM"));
    assert!(!html.contains("SenhaSuperSecreta1!"));

    app.invite_accepted("maria.silva", "active");
    assert_eq!(app.auth_mode, AuthMode::Login);
    assert!(app.auth_form.invite_token.is_empty());
    assert!(app.auth_form.password.is_empty());
    assert_eq!(app.auth_form.username, "maria.silva");
    assert!(app
        .auth_notice
        .as_deref()
        .unwrap_or("")
        .contains("Convite aceito com sucesso"));

    app.set_auth_mode(AuthMode::InviteAccept);
    app.invite_accepted("carlos", "pending_approval");
    assert_eq!(app.auth_mode, AuthMode::Login);
    assert!(app
        .auth_notice
        .as_deref()
        .unwrap_or("")
        .contains("aprovação"));
}

#[test]
fn busca_global_parseia_sete_tipos_escapa_xss_e_degrada_404_501() {
    assert_eq!(
        global_search_path("ação civil", GLOBAL_SEARCH_LIMIT),
        "/api/search?q=a%C3%A7%C3%A3o%20civil&limit=25"
    );

    let parsed = parse_global_search_response(
        r#"{
            "ok": true,
            "query": "<img src=x onerror=alert(1)>",
            "total": 7,
            "items": [
                {"kind":"process","id":"proc-1","title":"<b>Processo 1</b>","subtitle":"TJRS","matchedField":"number","updatedAt":"2026-12-19T01:00:00Z"},
                {"kind":"contact","id":"c-1","title":"Contato X","subtitle":"","matchedField":"name","updatedAt":""},
                {"kind":"task","id":"t-1","title":"Tarefa Y","subtitle":"Urgente","matchedField":"title","updatedAt":""},
                {"kind":"publication","id":"pub-1","title":"Publicação Z","subtitle":"DJEN","matchedField":"summary","updatedAt":""},
                {"kind":"calculation","id":"calc-1","title":"Cálculo CNIS","subtitle":"R$ 100","matchedField":"title","updatedAt":""},
                {"kind":"document","id":"doc-1","title":"Petição.pdf","subtitle":"application/pdf","matchedField":"name","updatedAt":""},
                {"kind":"communication","id":"com-1","title":"Intimação","subtitle":"<script>boom()</script>","matchedField":"<svg onload=1>","updatedAt":""}
            ]
        }"#,
    )
    .expect("busca válida");
    assert_eq!(parsed.total, 7);
    assert_eq!(parsed.items.len(), 7);
    assert_eq!(parsed.items[0].kind_label(), "Processo");
    assert_eq!(parsed.items[5].kind_label(), "Documento");
    assert_eq!(parsed.items[6].kind_label(), "Comunicação");

    let mut app = authenticated_app();
    let seq1 = app.begin_global_search("termo");
    let seq2 = app.begin_global_search("novo");
    app.global_search_loaded(seq1, parsed.clone());
    assert!(matches!(
        app.global_search_state,
        GlobalSearchState::Loading
    ));
    app.global_search_loaded(seq2, parsed);
    let html = render_app(&app);
    assert!(html.contains("id=\"global-search-panel\""));
    assert!(!html.contains("<img src=x onerror=alert(1)>"));
    assert!(!html.contains("<script>boom()</script>"));
    assert!(!html.contains("<svg onload=1>"));
    assert!(!html.contains("<b>Processo 1</b>"));
    assert!(html.contains("&lt;script&gt;boom()&lt;/script&gt;"));
    assert!(html.contains("&lt;b&gt;Processo 1&lt;/b&gt;"));

    let seq3 = app.begin_global_search("x");
    app.global_search_failed(seq3, &ApiError::NotFound("não encontrado".to_string()));
    assert!(matches!(
        app.global_search_state,
        GlobalSearchState::Unavailable(_)
    ));
    let seq4 = app.begin_global_search("y");
    app.global_search_failed(seq4, &ApiError::Server(501, "não implementado".to_string()));
    assert!(matches!(
        app.global_search_state,
        GlobalSearchState::Unavailable(_)
    ));
    let html = render_app(&app);
    assert!(html.contains("A busca não está disponível neste servidor"));

    app.open_global_search_item("document", "doc-1");
    assert_eq!(app.screen, Screen::Processos);
    assert_eq!(app.processes_tab, ProcessesTab::Documents);
    assert!(!app.global_search_open);

    app.open_global_search_item("communication", "com-1");
    assert_eq!(app.screen, Screen::Publicacoes);
    assert_eq!(app.publications_tab, PublicationsTab::Communications);
}

#[test]
fn fila_de_coleta_comunicacoes_documentos_e_workspaces_com_xss_escapado() {
    // 1. Fila de coleta judicial
    assert_eq!(
        judicial_job_run_path("job/a b"),
        "/api/judicial/jobs/job%2Fa%20b/run"
    );
    let job_req = CreateJudicialJobRequest::new(
        "TJRS",
        true,
        "collect",
        "",
        "123456",
        "rs",
        "0000000-00.2026.8.21.0001",
    )
    .expect("job válido");
    let job_json: serde_json::Value = serde_json::to_value(&job_req).expect("serializa job");
    assert_eq!(job_json["portal"], "tjrs");
    assert_eq!(job_json["dryRun"], true);
    assert_eq!(job_json["oabUf"], "RS");
    assert!(CreateJudicialJobRequest::new("invalido", true, "", "", "", "", "").is_err());

    let jobs = parse_judicial_jobs(
        r#"{
            "ok": true,
            "jobs": [{
                "id": "job-<1>",
                "portal": "tjrs",
                "kind": "collect",
                "status": "failed",
                "dryRun": true,
                "attempts": 2,
                "maxAttempts": 3,
                "lastError": "<img src=x onerror=alert(9)> timeout redigido",
                "updatedAt": "2026-12-19T02:00:00Z"
            }]
        }"#,
    )
    .expect("jobs válidos");
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].attempts_label(), "2/3");
    assert_eq!(jobs[0].mode_label(), "Simulação");

    let ran = parse_judicial_job_response(
        r#"{"ok":true,"job":{"id":"job-1","portal":"djen","status":"running","dryRun":false,"attempts":1}}"#,
    )
    .expect("job run válido");
    assert!(ran.is_running());

    let mut app = authenticated_app();
    app.open_integrations_tab(IntegrationsTab::Jobs);
    app.judicial_jobs_loaded(jobs);
    let html_jobs = render_app(&app);
    assert!(html_jobs.contains("id=\"judicial-jobs-panel\""));
    assert!(html_jobs.contains("2/3"));
    assert!(!html_jobs.contains("<img src=x onerror=alert(9)>"));
    assert!(html_jobs.contains("&lt;img src=x onerror=alert(9)&gt;"));

    // 2. Comunicações
    assert_eq!(
        communications_list_path(COMMUNICATIONS_LIMIT),
        "/api/communications?limit=50"
    );
    let comms = parse_communications(
        r#"{
            "ok": true,
            "communications": [{
                "id": "comm-1",
                "processCnj": "5001234-56.2026.8.21.0001",
                "court": "TJRS",
                "kind": "Intimação",
                "summary": "<script>alert('comm')</script> Prazo de manifestação",
                "recipient": "Dra. <b onmouseover=x>Ana</b>",
                "publishedAt": "2026-12-18T12:00:00Z",
                "status": "nova"
            }]
        }"#,
    )
    .expect("comunicações válidas");
    app.open_publications_tab(PublicationsTab::Communications);
    app.communications_loaded(comms);
    let html_comms = render_app(&app);
    assert!(html_comms.contains("id=\"communications-panel\""));
    assert!(!html_comms.contains("<script>alert('comm')</script>"));
    assert!(!html_comms.contains("<b onmouseover=x>"));
    assert!(html_comms.contains("&lt;script&gt;alert(&#39;comm&#39;)&lt;/script&gt;"));

    // 3. Documentos cifrados
    assert_eq!(
        documents_list_path(DOCUMENTS_LIMIT),
        "/api/documents?limit=50"
    );
    assert_eq!(document_delete_path("doc/1"), "/api/documents/doc%2F1");
    assert_eq!(
        sanitize_document_name("/tmp/evil/../peticao.pdf").unwrap(),
        "peticao.pdf"
    );
    assert!(sanitize_document_name("..").is_err());
    assert_eq!(format_file_size(512), "512 B");
    assert_eq!(format_file_size(2048), "2,0 KiB");
    assert_eq!(format_file_size(2 * 1024 * 1024), "2,0 MiB");

    let sample_b64 = encode_base64(b"conteudo-sigiloso-pdf");
    let upload =
        UploadDocumentRequest::new("peticao.pdf", "application/pdf", &sample_b64, "proc-1")
            .expect("upload válido");
    let upload_dbg = format!("{upload:?}");
    assert!(
        !upload_dbg.contains(&sample_b64),
        "vazou base64 em Debug: {upload_dbg}"
    );
    assert!(upload_dbg.contains("[redigido]"));
    let upload_json: serde_json::Value = serde_json::to_value(&upload).expect("serializa upload");
    assert_eq!(upload_json["name"], "peticao.pdf");
    assert_eq!(upload_json["mimeType"], "application/pdf");
    assert_eq!(upload_json["contentBase64"], sample_b64);
    assert_eq!(upload_json["processId"], "proc-1");

    // Rejeita arquivo acima de 5 MiB.
    let too_big_b64 = "A".repeat(((MAX_DOCUMENT_BYTES + 3) / 3) * 4);
    assert!(validate_base64_size_limit(&too_big_b64, MAX_DOCUMENT_BYTES).is_err());
    assert!(validate_base64_size_limit("!!!", MAX_DOCUMENT_BYTES).is_err());

    let docs = parse_documents(
        r#"{
            "ok": true,
            "documents": [{
                "id": "doc-1",
                "name": "<svg onload=alert(7)>contrato.pdf",
                "mimeType": "application/pdf",
                "sizeBytes": 4096,
                "processId": "proc-1",
                "encrypted": true,
                "createdAt": "2026-12-19T00:00:00Z"
            }]
        }"#,
    )
    .expect("documentos válidos");
    let saved = parse_document_saved(
        r#"{"ok":true,"document":{"id":"doc-2","name":"anexo.txt","mimeType":"text/plain","sizeBytes":12}}"#,
    )
    .expect("saved doc válido");
    assert_eq!(saved.encrypted, None);
    let del =
        parse_document_delete_response(r#"{"ok":true,"deleted":true}"#).expect("delete válido");
    assert!(del.deleted);

    app.open_processes_tab(ProcessesTab::Documents);
    app.documents_loaded(docs);
    app.request_document_delete("doc-1");
    let html_docs = render_app(&app);
    assert!(html_docs.contains("id=\"documents-panel\""));
    // Só a exceção (documento sem cifra) recebe selo.
    assert!(!html_docs.contains("Não cifrado"));
    assert!(html_docs.contains("Confirmar remoção"));
    assert!(!html_docs.contains("<svg onload=alert(7)>"));
    assert!(html_docs.contains("&lt;svg onload=alert(7)&gt;"));

    // 4. Workspaces
    let ws = parse_workspaces(
        r#"{
            "ok": true,
            "activeWorkspaceId": "ws-main",
            "workspaces": [
                {"id":"ws-main","name":"Escritório <script>x</script>","active":true},
                {"id":"ws-2","name":"Filial Sul","active":false}
            ]
        }"#,
    )
    .expect("workspaces válidos");
    assert_eq!(
        ws.active_workspace().map(|w| w.id.as_str()),
        Some("ws-main")
    );

    app.workspaces_loaded(ws);
    app.navigate(Screen::Acesso);
    let html_ws = render_app(&app);
    assert!(html_ws.contains("id=\"workspace-chip\""));
    assert!(html_ws.contains("id=\"active-workspace-value\""));
    assert!(!html_ws.contains("<script>x</script>"));
    assert!(html_ws.contains("&lt;script&gt;x&lt;/script&gt;"));

    app.auth_signed_out(None);
    assert!(matches!(app.workspaces, RemoteListState::NotLoaded));
    assert!(app.active_workspace_id.is_none());
    assert!(matches!(app.documents, RemoteListState::NotLoaded));
    assert!(matches!(app.communications, RemoteListState::NotLoaded));
    assert!(matches!(app.judicial_jobs, RemoteListState::NotLoaded));
    assert!(!app.global_search_open);
}

#[test]
fn regressao_r2_dtos_reais_atrium_core_e_storage() {
    // 1. SearchResult de atrium-core (entityType, context, snippet, results).
    let search = parse_global_search_response(
        r#"{
            "ok": true,
            "query": "contrato",
            "results": [
                {
                    "entityType": "appointment",
                    "target": "/trabalho/agenda",
                    "id": "ag-1",
                    "title": "Audiência <script>alert(1)</script>",
                    "context": "Sala 2",
                    "snippet": "Testemunha convocada",
                    "matchedField": "title",
                    "relevance": 120
                },
                {
                    "entityType": "movement",
                    "target": "/trabalho/processos",
                    "id": "mov-1",
                    "title": "Despacho",
                    "context": "1ª Vara Cível",
                    "snippet": "",
                    "matchedField": "summary",
                    "relevance": 80
                }
            ]
        }"#,
    )
    .expect("SearchResult real");
    assert_eq!(search.items.len(), 2);
    assert_eq!(search.items[0].kind, "appointment");
    assert_eq!(search.items[0].kind_label(), "Compromisso");
    assert_eq!(search.items[0].subtitle, "Testemunha convocada");
    assert_eq!(search.items[0].target_screen_key(), Some("agenda"));
    assert_eq!(search.items[1].kind_label(), "Andamento");
    assert_eq!(search.items[1].subtitle, "1ª Vara Cível");
    // S-1: Debug redige título e trecho.
    let search_dbg = format!("{:?}", search.items[0]);
    assert!(!search_dbg.contains("Audiência"));
    assert!(!search_dbg.contains("Testemunha convocada"));
    assert!(search_dbg.contains("[redigido]"));

    let mut app = authenticated_app();
    app.open_global_search_item("appointment", "ag-1");
    assert_eq!(app.screen, Screen::Agenda);
    app.open_global_search_item("lead", "lead-1");
    assert_eq!(app.screen, Screen::Contatos);
    app.open_global_search_item("note", "note-1");
    assert_eq!(app.screen, Screen::Publicacoes);
    assert_eq!(app.publications_tab, PublicationsTab::Publications);
    app.open_global_search_item("movement", "mov-1");
    assert_eq!(app.screen, Screen::Processos);
    assert_eq!(app.processes_tab, ProcessesTab::Processes);

    // 2. WorkspaceRecord de atrium-storage (workspaceId, displayName, isDefault).
    let ws = parse_workspaces(
        r#"{
            "ok": true,
            "workspaces": [
                {
                    "workspaceId": "ws-default",
                    "displayName": "Escritório Principal",
                    "status": "active",
                    "isDefault": true,
                    "createdAt": "2026-12-19T00:00:00Z",
                    "updatedAt": "2026-12-19T00:00:00Z"
                }
            ]
        }"#,
    )
    .expect("WorkspaceRecord real");
    assert_eq!(
        ws.active_workspace().map(|w| w.label()),
        Some("Escritório Principal".to_string())
    );
    assert_eq!(ws.active_workspace_id.as_deref(), Some("ws-default"));

    // Quando outro workspace está explicitamente `active: true`, ele vence `isDefault`.
    let ws_multi = parse_workspaces(
        r#"{
            "ok": true,
            "workspaces": [
                {"workspaceId": "ws-default", "displayName": "Padrão", "isDefault": true},
                {"workspaceId": "ws-filial", "displayName": "Filial", "active": true}
            ]
        }"#,
    )
    .expect("múltiplos workspaces");
    assert_eq!(ws_multi.active_workspace_id.as_deref(), Some("ws-filial"));
    assert_eq!(
        ws_multi.active_workspace().map(|w| w.id.as_str()),
        Some("ws-filial")
    );
    assert!(!ws_multi.items[0].active);
    assert!(ws_multi.items[1].active);

    // 3. CollectorJob de atrium-storage (jobId, mode, status=failed_permanent, *AtMs, lastErrorKind).
    let jobs = parse_judicial_jobs(
        r#"{
            "ok": true,
            "jobs": [
                {
                    "jobId": "cj-99",
                    "portal": "djen",
                    "mode": "first_capture",
                    "status": "failed_permanent",
                    "attempts": 5,
                    "maxAttempts": 5,
                    "createdAtMs": 1766102400000,
                    "updatedAtMs": 1766106000000,
                    "nextAttemptAtMs": 1766109600000,
                    "lastErrorKind": "certificate_error"
                }
            ]
        }"#,
    )
    .expect("CollectorJob real");
    assert_eq!(jobs[0].id, "cj-99");
    assert_eq!(jobs[0].status_label(), "Falhou permanentemente");
    assert_eq!(jobs[0].mode_label(), "Primeira captura");
    assert_eq!(jobs[0].last_error, "certificate_error");
    assert!(!jobs[0].created_at.is_empty());
    assert!(!jobs[0].updated_at.is_empty());
    assert!(!jobs[0].next_run_at.is_empty());
    app.open_integrations_tab(IntegrationsTab::Jobs);
    app.judicial_jobs_loaded(jobs);
    let jobs_html = render_app(&app);
    assert!(jobs_html.contains("Falhou permanentemente"));
    assert!(jobs_html.contains("badge is-danger"));
    assert!(jobs_html.contains("certificate_error"));

    // 4. CommunicationRecord de atrium-storage (processNumber, organ, treatmentStatus, ingestedAt).
    let comms = parse_communications(
        r#"{
            "ok": true,
            "communications": [
                {
                    "id": "cm-1",
                    "source": "djen",
                    "processNumber": "5009999-11.2026.8.21.0001",
                    "organ": "2ª Vara Federal",
                    "publishedAt": null,
                    "summary": "Teor sigiloso de intimação",
                    "treatmentStatus": "untreated",
                    "ingestedAt": "2026-12-19T03:00:00Z",
                    "updatedAt": "2026-12-19T03:05:00Z"
                }
            ]
        }"#,
    )
    .expect("CommunicationRecord real");
    assert_eq!(comms[0].court, "2ª Vara Federal");
    assert_eq!(comms[0].status, "untreated");
    assert_eq!(comms[0].published_at, "2026-12-19T03:00:00Z");
    let comm_dbg = format!("{:?}", comms[0]);
    assert!(!comm_dbg.contains("5009999-11.2026.8.21.0001"));
    assert!(!comm_dbg.contains("Teor sigiloso"));
    assert!(comm_dbg.contains("[redigido]"));

    // S-1: DocumentItem redige nome, vínculo e digest em Debug.
    let doc_dbg = format!(
        "{:?}",
        parse_document_saved(
            r#"{"ok":true,"document":{"id":"d-7","name":"ContratoConfidencial.pdf","mimeType":"application/pdf","sizeBytes":100,"processId":"proc-sigiloso","sha256":"abcdef123456"}}"#
        )
        .expect("doc salvo")
    );
    assert!(!doc_dbg.contains("ContratoConfidencial.pdf"));
    assert!(!doc_dbg.contains("proc-sigiloso"));
    assert!(!doc_dbg.contains("abcdef123456"));
    assert!(doc_dbg.contains("[redigido]"));
}

#[test]
fn regressao_r2_invite_erros_validacao_e_docs_buffer_ux() {
    // I-4: mensagens contextuais de aceite de convite para 401, 409, 404/501, 400 e 429.
    let err_401 = map_status_with_retry_after(
        401,
        r#"{"code":"INVALID_INVITE","message":"Convite inválido ou expirado."}"#,
        None,
    )
    .expect("401");
    let msg_401 = format_invite_accept_error(&err_401);
    assert!(msg_401.starts_with("Convite inválido ou expirado (401)."));
    assert!(!msg_401.contains("Sessão não autenticada"));

    let err_409 = map_status_with_retry_after(
        409,
        r#"{"message":"Já existe uma conta cadastrada com estes dados."}"#,
        None,
    )
    .expect("409");
    let msg_409 = format_invite_accept_error(&err_409);
    assert!(msg_409.starts_with("Não foi possível criar a conta (409)."));
    assert!(!msg_409.contains("Conflito de revisão"));
    assert!(!msg_409.contains("recarregue"));

    let err_404 = ApiError::NotFound("rota ausente".to_string());
    assert!(format_invite_accept_error(&err_404)
        .contains("Os convites não estão disponíveis neste servidor."));
    let err_501 = ApiError::Server(501, "não implementado".to_string());
    assert!(format_invite_accept_error(&err_501)
        .contains("Os convites não estão disponíveis neste servidor."));

    let err_429 =
        map_status_with_retry_after(429, r#"{"message":"Muitas tentativas."}"#, Some("45"))
            .expect("429");
    assert!(format_invite_accept_error(&err_429).contains("45"));

    // S-2: pré-validação estrita de AcceptInviteRequest::new.
    assert!(AcceptInviteRequest::new(
        "tok com espaco",
        "maria",
        "Maria Silva",
        "SenhaFort3!",
        "SenhaFort3!",
        ""
    )
    .is_err());
    assert!(AcceptInviteRequest::new(
        &"x".repeat(2049),
        "maria",
        "Maria Silva",
        "SenhaFort3!",
        "SenhaFort3!",
        ""
    )
    .is_err());
    assert!(AcceptInviteRequest::new(
        "tok-valido",
        ".maria",
        "Maria Silva",
        "SenhaFort3!",
        "SenhaFort3!",
        ""
    )
    .is_err());
    assert!(AcceptInviteRequest::new(
        "tok-valido",
        "maria",
        "Ma",
        "SenhaFort3!",
        "SenhaFort3!",
        ""
    )
    .is_err());
    assert!(AcceptInviteRequest::new(
        "tok-valido",
        "maria",
        &"N".repeat(101),
        "SenhaFort3!",
        "SenhaFort3!",
        ""
    )
    .is_err());

    // B-1 / S-2: validate_base64_size_limit parametriza a mensagem de limite a partir de max_bytes.
    let err_limit = validate_base64_size_limit("QUJDREVGR0hJSktM", 4).expect_err("acima de 4 B");
    assert!(
        err_limit.contains("4 B"),
        "mensagem inesperada: {err_limit}"
    );
    assert!(!err_limit.contains("5 MiB"));

    // I-2 / S-2: falha de DELETE não apaga seleção pendente de upload; botão "Remover arquivo" aparece.
    let mut app = authenticated_app();
    app.open_processes_tab(ProcessesTab::Documents);
    app.document_upload_name = Some("peticao.pdf".to_string());
    app.document_upload_mime = "application/pdf".to_string();
    let html_with_file = render_app(&app);
    assert!(html_with_file.contains("id=\"document-clear-file\""));
    assert!(html_with_file.contains("Remover arquivo"));

    app.document_delete_failed(&ApiError::Server(500, "erro ao excluir".to_string()));
    assert_eq!(app.document_upload_name.as_deref(), Some("peticao.pdf"));
    assert_eq!(app.document_upload_mime, "application/pdf");
    assert!(app
        .document_error
        .as_deref()
        .unwrap_or("")
        .contains("O servidor falhou (500)"));

    app.begin_document_upload();
    assert!(app.document_upload_name.is_none());
    assert!(app.document_upload_mime.is_empty());

    app.document_upload_name = Some("anexo.pdf".to_string());
    app.document_upload_mime = "application/pdf".to_string();
    app.clear_document_selection();
    assert!(app.document_upload_name.is_none());
    assert!(app.document_upload_mime.is_empty());
}
