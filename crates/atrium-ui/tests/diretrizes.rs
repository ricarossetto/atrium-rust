//! Diretrizes permanentes da interface: texto direto, sem termos internos,
//! uma ação principal por tela e endereços estritos.

use atrium_ui::api::{
    parse_credential_audit_response, parse_documents, parse_judicial_jobs, ApiError, AuthUser,
    CredentialMetadata, SetupChallenge, STEP_UP_SCOPES,
};
use atrium_ui::model::{demo_data, ContactRole, DemoData};
use atrium_ui::render::render_app;
use atrium_ui::state::{
    format_deep_link_query, parse_deep_link, AccountTab, App, AuthMode, CredentialsTab,
    IntegrationsTab, ProcessesTab, PublicationFilter, PublicationsTab, Screen, TaskViewMode,
};

const STYLES: &str = include_str!("../styles.css");

/// Termos internos que nunca aparecem para quem usa o sistema.
const JARGON: &[&str] = &[
    "/api/",
    "get /api",
    "post /api",
    "if-match",
    "x-csrf-token",
    "statestatus",
    "storestatus",
    "storeintegrity",
    "new_install",
    "readonly",
    "ok=true",
    "dry-run",
    "dryrun",
    "x-step-up-token",
    "account:mfa",
    "stepuptoken",
    "setuptoken",
    "invitetoken",
    "webassembly",
    "backend",
    "workspace",
    "step-up",
    "payload",
    "json",
    "totp",
    "2fa",
    "mfa",
];

const CONTACT_ROLES: [ContactRole; 7] = [
    ContactRole::Cliente,
    ContactRole::Testemunha,
    ContactRole::Perito,
    ContactRole::Adverso,
    ContactRole::Correspondente,
    ContactRole::Preposto,
    ContactRole::Outro,
];

/// Texto visível: sem etiquetas nem atributos.
fn visible_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push('\n');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn signed_in(role: &str, mfa: Option<bool>, data: DemoData) -> App {
    let mut app = App::default();
    app.auth_signed_in(
        AuthUser {
            id: "u-1".to_string(),
            username: "pessoa.teste".to_string(),
            display_name: "Pessoa Teste".to_string(),
            role: role.to_string(),
            is_principal: role == "master_admin",
            mfa_enabled: mfa,
            ..AuthUser::default()
        },
        Some("csrf".to_string()),
    );
    app.data = data;
    app
}

/// Todas as telas, abas e modos, em cada situação de acesso relevante.
fn every_view() -> Vec<(String, App)> {
    let mut views = Vec::new();
    let bases: Vec<(&str, App)> = vec![
        ("demonstração", App::default()),
        (
            "titular",
            signed_in("master_admin", Some(true), demo_data()),
        ),
        ("membro", signed_in("associate", Some(false), demo_data())),
        (
            "escritório vazio",
            signed_in("master_admin", None, DemoData::default()),
        ),
    ];
    for (base, app) in &bases {
        for screen in Screen::all().into_iter().chain(Screen::extras()) {
            let mut view = app.clone();
            view.navigate(screen);
            views.push((format!("{base}, {screen:?}"), view));
        }
        for tab in [AccountTab::Account, AccountTab::Admin, AccountTab::Backups] {
            let mut view = app.clone();
            view.open_account_tab(tab);
            views.push((format!("{base}, conta {tab:?}"), view));
        }
        for tab in [
            CredentialsTab::Vault,
            CredentialsTab::Create,
            CredentialsTab::Diagnose,
            CredentialsTab::Audit,
        ] {
            let mut view = app.clone();
            view.open_credentials_tab(tab);
            views.push((format!("{base}, credenciais {tab:?}"), view));
        }
        let mut view = app.clone();
        view.open_processes_tab(ProcessesTab::Documents);
        views.push((format!("{base}, documentos"), view));
        let mut view = app.clone();
        view.open_publications_tab(PublicationsTab::Communications);
        views.push((format!("{base}, comunicações"), view));
        let mut view = app.clone();
        view.open_integrations_tab(IntegrationsTab::Jobs);
        views.push((format!("{base}, coletas"), view));
        let mut view = app.clone();
        view.navigate(Screen::Tarefas);
        view.task_mode = TaskViewMode::Kanban;
        views.push((format!("{base}, quadro"), view));
    }
    for mode in [
        AuthMode::Login,
        AuthMode::Setup,
        AuthMode::SetupVerify,
        AuthMode::Totp,
        AuthMode::Forgot,
        AuthMode::Reset,
        AuthMode::InviteAccept,
    ] {
        let mut view = App::default();
        view.navigate(Screen::Acesso);
        if mode == AuthMode::SetupVerify {
            view.auth_setup_challenge(SetupChallenge {
                setup_token: "token-oculto".to_string(),
                manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
                otpauth_url: "otpauth://totp/ATRIUM:teste?secret=JBSWY3DPEHPK3PXP".to_string(),
                expires_at_ms: Some(2_000_000_000_000),
                qr_data_url: None,
                demo_preview: false,
            });
        } else {
            view.set_auth_mode(mode);
        }
        views.push((format!("acesso {mode:?}"), view));
    }
    views.extend(filled_views());
    views
}

/// Listas vindas do servidor e falhas, com os dados que o servidor manda.
/// Formulários, confirmações, erros e conflitos dos três cadastros.
fn cadastro_views() -> Vec<(String, App)> {
    let state = |phone: &str| {
        let body = serde_json::json!({ "revision": "1", "state": {
            "schemaVersion": 12,
            "contacts": [{ "id": "c-1", "name": "Contato", "phone": phone }, 42],
            "processes": [
                { "id": "p-1", "client": "Contato", "noNumberReason": "Sem protocolo",
                  "receipts": [{ "id": "r-1", "amount": "3", "status": "recebido" }] },
                { "id": "p-2", "client": "Outro", "noNumberReason": "Sem protocolo" }
            ],
            "officeExpenses": [{ "id": "e-1", "description": "Custas", "amount": null,
                "legacyAmount": 12.345, "status": "pendente" }]
        } });
        atrium_ui::api::parse_state(&body.to_string()).expect("estado")
    };
    let base = |screen| {
        let mut app = signed_in("master_admin", Some(true), DemoData::default());
        app.api_loaded_state(state("51911110000"));
        app.navigate(screen);
        app
    };
    let mut views = Vec::new();
    let mut add = |name: &str, screen, act: &dyn Fn(&mut App)| {
        let mut app = base(screen);
        act(&mut app);
        views.push((format!("cadastro, {name}"), app));
    };
    add("contato novo", Screen::Contatos, &|app| {
        app.open_contact_create();
        app.save_contact_draft("x".into(), "2026-12-25T12:00:00Z")
            .unwrap_err();
    });
    add("contato em conflito", Screen::Contatos, &|app| {
        app.open_contact_edit("c-1");
        app.edit_cadastro_field("contact-phone", "51922220000");
        app.api_loaded_state(state("51933330000"));
        assert_eq!(app.cadastro_conflicts.len(), 1);
    });
    add("arquivar contato", Screen::Contatos, &|app| {
        app.select_contact("c-1");
        app.ask_delete_cadastro("contact", "c-1");
    });
    add(
        "processo novo",
        Screen::Processos,
        &App::open_process_create,
    );
    add("exclusão recusada", Screen::Processos, &|app| {
        app.select_process("p-1");
        app.ask_delete_cadastro("process", "p-1");
    });
    add("excluir processo", Screen::Processos, &|app| {
        app.select_process("p-2");
        app.ask_delete_cadastro("process", "p-2");
    });
    add(
        "lançamento novo",
        Screen::Financeiro,
        &App::open_finance_create,
    );
    add("valor ilegível", Screen::Financeiro, &|app| {
        app.open_finance_edit("e-1");
    });
    add("excluir lançamento", Screen::Financeiro, &|app| {
        app.open_finance_edit("e-1");
        app.ask_delete_cadastro("finance", "e-1");
    });
    views
}

fn filled_views() -> Vec<(String, App)> {
    let admin = || signed_in("master_admin", Some(true), demo_data());
    let mut views = Vec::new();

    let mut view = admin();
    view.open_credentials_tab(CredentialsTab::Vault);
    view.credentials_loaded(vec![CredentialMetadata {
        id: "c1".to_string(),
        label: "Acesso principal".to_string(),
        portal: "tjrs".to_string(),
        oab: "123456".to_string(),
        oab_uf: "RS".to_string(),
        has_pfx: true,
        has_totp: true,
        ..CredentialMetadata::default()
    }]);
    views.push(("credenciais preenchidas".to_string(), view));

    let mut view = admin();
    view.open_credentials_tab(CredentialsTab::Audit);
    view.credential_audit_loaded(
        parse_credential_audit_response(
            r#"{"ok":true,"total":2,"truncated":true,"entries":[
                {"timestamp":"2026-12-19T06:00:00Z","action":"totp_verify","credentialId":"c1",
                 "portal":"eproc","actor":"pessoa","outcome":"failed","detail":""},
                {"timestamp":"2026-12-19T06:00:00Z","action":"qr_inspect","credentialId":"c1",
                 "portal":"pje","actor":"pessoa","outcome":"partial","detail":""}]}"#,
        )
        .expect("histórico"),
    );
    views.push(("histórico preenchido".to_string(), view));

    let mut view = admin();
    view.open_integrations_tab(IntegrationsTab::Jobs);
    view.judicial_jobs_loaded(
        parse_judicial_jobs(
            r#"{"ok":true,"jobs":[{"id":"j1","portal":"tjrs","kind":"collect","status":"failed",
                "dryRun":true,"attempts":2,"maxAttempts":3,"updatedAt":"2026-12-19T02:00:00Z"}]}"#,
        )
        .expect("coletas"),
    );
    views.push(("coletas preenchidas".to_string(), view));

    let mut view = admin();
    view.open_processes_tab(ProcessesTab::Documents);
    view.documents_loaded(
        parse_documents(
            r#"{"ok":true,"documents":[{"id":"d1","name":"peca.pdf","mimeType":"application/pdf",
                "sizeBytes":2048,"encrypted":false}]}"#,
        )
        .expect("documentos"),
    );
    views.push(("documentos preenchidos".to_string(), view));

    for error in [
        ApiError::Unauthorized { detail: None },
        ApiError::Forbidden { detail: None },
        ApiError::NotFound("rota".to_string()),
        ApiError::Conflict("revisão".to_string()),
        ApiError::Server(500, "stack".to_string()),
        ApiError::Unavailable("fetch".to_string()),
    ] {
        let label = format!("falha {:?}", error.status_code());
        let mut view = App::default();
        view.state_load_failed(&error);
        views.push((label.clone(), view));

        let mut view = admin();
        view.open_credentials_tab(CredentialsTab::Vault);
        view.credentials_failed(&error);
        views.push((format!("{label} nas credenciais"), view));

        let mut view = admin();
        view.open_credentials_tab(CredentialsTab::Diagnose);
        view.collector_diagnose_failed(&error);
        views.push((format!("{label} no diagnóstico"), view));
    }
    views.extend(cadastro_views());
    for scope in STEP_UP_SCOPES {
        let mut view = admin();
        view.open_account_tab(AccountTab::Account);
        view.open_step_up_modal_for(scope, "Confirme sua identidade para continuar.");
        views.push((format!("confirmação {scope}"), view));
    }
    views
}

#[test]
fn nenhum_termo_interno_no_texto_visivel() {
    for (name, app) in every_view() {
        let text = visible_text(&render_app(&app)).to_lowercase();
        for jargon in JARGON {
            // O endereço do autenticador é um dado a copiar, não um rótulo.
            let mut lines = text.lines().filter(|line| !line.starts_with("otpauth://"));
            if let Some(line) = lines.find(|line| line.contains(jargon)) {
                panic!("{jargon:?} visível em {name}: {line:?}");
            }
        }
    }
}

#[test]
fn nenhum_ponto_medio_como_separador() {
    for (name, app) in every_view() {
        let html = render_app(&app);
        if let Some(line) = visible_text(&html).lines().find(|line| line.contains('·')) {
            panic!("separador em {name}: {line:?}");
        }
        assert!(!html.contains(" · "), "separador em atributo de {name}");
    }
}

#[test]
fn no_maximo_uma_acao_principal_por_tela() {
    let primaries = |html: &str| html.matches("button-primary").count();
    for (name, app) in every_view() {
        let html = render_app(&app);
        // Sob o diálogo a página fica inerte: cada camada conta a sua ação.
        let (page, modal) = match html.find("id=\"step-up-modal\"") {
            Some(at) => {
                assert!(
                    html.contains(" inert"),
                    "página ativa sob o diálogo: {name}"
                );
                html.split_at(at)
            }
            None => (html.as_str(), ""),
        };
        assert!(
            primaries(page) <= 1,
            "{} principais em {name}",
            primaries(page)
        );
        assert!(
            primaries(modal) <= 1,
            "diálogo com várias principais: {name}"
        );
    }
}

#[test]
fn elementos_abertos_e_fechados_em_igual_numero() {
    for (name, app) in every_view() {
        let html = render_app(&app);
        for tag in [
            "section", "div", "form", "ul", "li", "table", "tr", "td", "details", "main", "nav",
            "button", "select", "p", "span", "dl", "fieldset",
        ] {
            let opened = html.matches(&format!("<{tag} ")).count()
                + html.matches(&format!("<{tag}>")).count();
            let closed = html.matches(&format!("</{tag}>")).count();
            assert_eq!(opened, closed, "<{tag}> desequilibrado em {name}");
        }
    }
}

#[test]
fn tela_de_entrada_nao_repete_o_motivo_em_aviso() {
    let banner = "Entre na sua conta para acessar os dados";
    let mut app = App::default();
    app.api_unauthenticated("");
    assert!(!render_app(&app).contains(banner));

    app.auth_signed_out(Some("Sessão encerrada.".to_string()));
    let html = render_app(&app);
    assert!(!html.contains(banner));
    assert_eq!(html.matches("Sessão encerrada.").count(), 1);

    // Um motivo que o formulário ainda não mostra continua visível.
    app.api_unauthenticated("Entre novamente para continuar (401).");
    let html = render_app(&app);
    assert!(html.contains(banner));
    assert!(html.contains("(401)"));
}

#[test]
fn css_sem_caixa_alta_e_sem_negrito_700() {
    let compact: String = STYLES.split_whitespace().collect();
    for forbidden in [
        "text-transform:uppercase",
        "font-weight:700",
        "font-weight:bold",
    ] {
        assert!(!compact.contains(forbidden), "CSS com {forbidden}");
    }
}

#[test]
fn enderecos_de_abas_e_filtros_vao_voltam_e_recusam_tela_errada() {
    let mut views: Vec<App> = Vec::new();
    let mut at = |configure: &dyn Fn(&mut App)| {
        let mut app = App::default();
        configure(&mut app);
        views.push(app);
    };
    at(&|app| app.open_processes_tab(ProcessesTab::Documents));
    at(&|app| app.open_publications_tab(PublicationsTab::Communications));
    at(&|app| app.open_integrations_tab(IntegrationsTab::Jobs));
    at(&|app| {
        app.navigate(Screen::Tarefas);
        app.task_mode = TaskViewMode::Kanban;
    });
    for filter in PublicationFilter::ALL {
        at(&|app| {
            app.navigate(Screen::Publicacoes);
            app.publication_filter = filter;
        });
    }
    for role in CONTACT_ROLES {
        at(&|app| {
            app.navigate(Screen::Contatos);
            app.contact_role = Some(role);
        });
    }
    at(&|app| {
        app.navigate(Screen::Financeiro);
        app.finance_filter = atrium_ui::cadastros::FinanceFilter::Despesa;
    });

    for mut app in views {
        // O texto digitado na busca nunca vai para o endereço.
        app.process_query = "Nome Protegido".to_string();
        app.publication_query = "Nome Protegido".to_string();
        app.contact_query = "Nome Protegido".to_string();
        let query = app.deep_link_query();
        assert!(!query.contains("Nome"), "busca no endereço: {query}");

        let link = parse_deep_link(&query).unwrap_or_else(|| panic!("recusou {query}"));
        let mut restored = App::default();
        restored.apply_deep_link(link);
        assert_eq!(restored.screen, app.screen, "{query}");
        assert_eq!(restored.processes_tab, app.processes_tab, "{query}");
        assert_eq!(restored.publications_tab, app.publications_tab, "{query}");
        assert_eq!(restored.integrations_tab, app.integrations_tab, "{query}");
        assert_eq!(
            restored.publication_filter, app.publication_filter,
            "{query}"
        );
        assert_eq!(restored.task_mode, app.task_mode, "{query}");
        assert_eq!(restored.contact_role, app.contact_role, "{query}");
        assert_eq!(restored.finance_filter, app.finance_filter, "{query}");
        assert_eq!(restored.deep_link_query(), query);

        // O mesmo parâmetro em outra tela é recusado.
        let Some((_, extra)) = query.split_once('&') else {
            continue;
        };
        for other in Screen::all().into_iter().chain(Screen::extras()) {
            if other == app.screen {
                continue;
            }
            let base = format_deep_link_query(other, AccountTab::Account);
            let base = base.split('&').next().unwrap_or_default();
            let wrong = format!("{base}&{extra}");
            assert_eq!(parse_deep_link(&wrong), None, "aceitou {wrong}");
        }
    }
    for bad in [
        "?screen=processos&q=Nome",
        "?screen=publicacoes&filter=tudo",
        "?screen=publicacoes&filter=unread&filter=unread",
        "?screen=tarefas&mode=Kanban",
        "?screen=contatos&role=",
    ] {
        assert_eq!(parse_deep_link(bad), None, "aceitou {bad}");
    }
}
