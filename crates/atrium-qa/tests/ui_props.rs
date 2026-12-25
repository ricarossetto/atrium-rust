//! Testes de propriedades e invariantes de `atrium-ui` no host.
//!
//! Cobrem `escape_html`, renderização de todas as telas/estados sem pânico,
//! escaping de valores sintéticos, NEW_INSTALL como sucesso de instalação nova,
//! identificação do fallback de demonstração e busca de processos sob segredo
//! de justiça. Sem DOM e sem rede.

use atrium_ui::api::{parse_health, AuthUser, StateSummary};
use atrium_ui::model::{DemoData, Process, Publication, Treatment};
use atrium_ui::render::{escape_html, render_app, screen_data_key};
use atrium_ui::state::{App, DataSource, LoadState, Screen, Theme};
use proptest::prelude::*;

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=64).prop_map(|chars| chars.into_iter().collect())
}

/// As 8 telas do escopo Basic mais as administrativas (Acesso/Credenciais).
fn all_screens() -> Vec<Screen> {
    Screen::all().into_iter().chain(Screen::extras()).collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn escape_html_neutraliza_metacaracteres(text in arb_text()) {
        let escaped = escape_html(&text);
        prop_assert!(!escaped.contains('<'));
        prop_assert!(!escaped.contains('>'));
        prop_assert!(!escaped.contains('"'));
        prop_assert!(!escaped.contains('\''));
        // Todo '&' restante inicia uma entidade conhecida.
        for (index, _) in escaped.match_indices('&') {
            let tail = &escaped[index..];
            prop_assert!(
                tail.starts_with("&amp;")
                    || tail.starts_with("&lt;")
                    || tail.starts_with("&gt;")
                    || tail.starts_with("&quot;")
                    || tail.starts_with("&#39;"),
                "entidade desconhecida em {tail:?}"
            );
        }
        // Determinismo.
        prop_assert_eq!(escape_html(&text), escaped);
    }

    #[test]
    fn render_app_nunca_panica_e_escapa_texto_arbitrario(
        text in arb_text(),
        screen_index in 0usize..11,
        dark in any::<bool>(),
    ) {
        let app = App {
            screen: all_screens()[screen_index],
            theme: if dark { Theme::Dark } else { Theme::Light },
            process_query: text.clone(),
            publication_query: text.clone(),
            task_query: text.clone(),
            agenda_query: text.clone(),
            contact_query: text.clone(),
            notice: Some(text.clone()),
            api: atrium_ui::api::ApiInfo {
                detail: Some(text.clone()),
                ..atrium_ui::api::ApiInfo::default()
            },
            load: LoadState::Error(text.clone()),
            ..App::default()
        };

        let html = render_app(&app);
        prop_assert!(html.contains("id=\"appMain\""));
        prop_assert!(!html.contains("<script"), "texto injetado não pode virar tag script");
        if !text.is_empty() {
            prop_assert!(
                html.contains(&escape_html(&text)),
                "texto injetado precisa aparecer escapado"
            );
        }
        prop_assert_eq!(render_app(&app), html);
    }
}

#[test]
fn render_todas_as_telas_e_estados_sem_panico() {
    let loads = [
        LoadState::CheckingApi,
        LoadState::DemoReady,
        LoadState::ApiReady,
        LoadState::Error("falha sintética <x>".to_string()),
        LoadState::Conflict("revisão 409".to_string()),
        LoadState::Unauthorized("sessão 401".to_string()),
    ];
    for screen in all_screens() {
        for theme in [Theme::Light, Theme::Dark] {
            for load in &loads {
                let mut app = App {
                    screen,
                    theme,
                    load: load.clone(),
                    ..App::default()
                };
                if matches!(load, LoadState::ApiReady) {
                    app.api.state = Some(StateSummary {
                        state_status: Some("READY".to_string()),
                        revision: Some("AAAA".to_string()),
                        schema_version: Some(12),
                        processes: 2,
                        publications: 3,
                        tasks: 4,
                        agenda: 1,
                        contacts: 5,
                        message: None,
                        ..StateSummary::default()
                    });
                }
                let html = render_app(&app);
                assert!(html.contains("id=\"appMain\""), "tela {screen:?} sem main");
                // A tela ativa precisa estar marcada na navegação e o conteúdo
                // principal precisa ser o da tela (não apenas o shell).
                let key = screen_data_key(screen);
                let nav_start = html
                    .find(&format!("id=\"nav-{key}\""))
                    .unwrap_or_else(|| panic!("botão de navegação ausente para {screen:?}"));
                let nav_end = nav_start
                    + html[nav_start..]
                        .find('>')
                        .unwrap_or_else(|| panic!("botão sem fechamento para {screen:?}"));
                let nav_button = &html[nav_start..=nav_end];
                assert!(
                    nav_button.contains("aria-current=\"page\""),
                    "tela {screen:?} não está ativa: {nav_button}"
                );
                let title = match screen {
                    Screen::Dashboard => "Visão geral",
                    Screen::Processos => "Processos",
                    Screen::Publicacoes => "Publicações",
                    Screen::Tarefas => "Tarefas",
                    Screen::Agenda => "Agenda",
                    Screen::Contatos => "Contatos",
                    Screen::Financeiro => "Financeiro",
                    Screen::Calculos => "Cálculos",
                    Screen::Integracoes => "Integrações e fontes",
                    Screen::Acesso => "Acesso",
                    Screen::Credenciais => "Credenciais judiciais",
                };
                let expected_title =
                    if matches!(app.load, LoadState::CheckingApi) && !app.auth_checked {
                        "Verificando conexão com o escritório…"
                    } else {
                        title
                    };
                assert!(
                    html.contains(&format!(
                        "<h1 id=\"page-title\" tabindex=\"-1\">{expected_title}</h1>"
                    )),
                    "conteúdo principal de {screen:?} ausente ({expected_title})"
                );
                assert_eq!(
                    html.matches("class=\"nav-item is-active\"").count(),
                    1,
                    "deve haver exatamente uma tela ativa na navegação"
                );
                assert!(html.contains(&format!("theme-{}", theme.as_str())));
            }
        }
    }
}

#[test]
fn render_com_colecoes_vazias_nao_panica() {
    for screen in all_screens() {
        let app = App {
            screen,
            data: DemoData::default(),
            ..App::default()
        };
        let html = render_app(&app);
        assert!(html.contains("id=\"appMain\""));
    }
}

const PAYLOAD: &str = "\"><script>alert('x')</script>&";

#[test]
fn render_escapa_html_de_valores_sinteticos() {
    let mut app = App {
        notice: Some(PAYLOAD.to_string()),
        load: LoadState::Error(PAYLOAD.to_string()),
        process_query: PAYLOAD.to_string(),
        publication_query: PAYLOAD.to_string(),
        data: DemoData {
            processes: vec![Process {
                id: "proc-x".to_string(),
                number: "123".to_string(),
                court: PAYLOAD.to_string(),
                client: PAYLOAD.to_string(),
                opposing: PAYLOAD.to_string(),
                secrecy: false,
                area: PAYLOAD.to_string(),
                action_type: PAYLOAD.to_string(),
                last_movement: PAYLOAD.to_string(),
                movements: Vec::new(),
                notes: PAYLOAD.to_string(),
            }],
            publications: vec![Publication {
                id: "pub-x".to_string(),
                court: PAYLOAD.to_string(),
                process_number: String::new(),
                client: PAYLOAD.to_string(),
                summary: PAYLOAD.to_string(),
                published_on: "2026-01-01".to_string(),
                read: false,
                treatment: Treatment::Untreated,
                particular: false,
                owner: "advogada.teste".to_string(),
                secrecy: false,
                deadline: None,
                fatal_deadline: None,
            }],
            ..DemoData::default()
        },
        ..App::default()
    };
    app.api.detail = Some(PAYLOAD.to_string());
    let html = render_app(&app);
    assert!(!html.contains("<script>alert"), "payload não pode sair cru");
    assert!(html.contains("&lt;script&gt;alert"));
    assert!(html.contains("&quot;&gt;"));
    assert!(html.contains("&amp;"));
}

#[test]
fn new_install_e_sucesso_de_instalacao_nova_sem_banner_degradado() {
    let mut app = App::default();
    app.api_health_recorded(true);
    app.api_health_details(Some("NEW_INSTALL".to_string()), Some("ok".to_string()));
    app.auth_signed_in(
        AuthUser {
            username: "admin".to_string(),
            role: "admin".to_string(),
            ..AuthUser::default()
        },
        Some("csrf-test".to_string()),
    );
    app.api_state_loaded(StateSummary {
        state_status: Some("NEW_INSTALL".to_string()),
        message: Some("Instalação nova: ainda não há estado persistido.".to_string()),
        schema_version: Some(12),
        ..StateSummary::default()
    });
    assert!(matches!(app.load, LoadState::ApiReady));

    app.navigate(Screen::Integracoes);
    let html = render_app(&app);
    assert!(html.contains("instalação nova"));
    assert!(!html.contains("NEW_INSTALL"));
    assert!(!html.contains("stateStatus"));
    assert!(!html.contains("Não foi possível carregar os dados do escritório"));
    assert!(!html.contains("saúde degradada"));
    assert!(!html.contains("resposta degradada"));

    // O contrato de saúde também trata NEW_INSTALL/ok como operacional.
    let health = parse_health(
        r#"{"ok":true,"storeStatus":"NEW_INSTALL","storeIntegrity":"ok","schemaVersion":12}"#,
    )
    .expect("health NEW_INSTALL");
    assert!(health.is_operational());
    assert!(health.is_new_install());
    assert!(health.degradation_detail().is_none());
    assert!(!atrium_ui::api::should_use_demo(Some(&health)));
}

#[test]
fn fallback_demo_e_identificado_e_nao_presume_sucesso() {
    let mut app = App::default();
    app.api_fallback_demo("fetch recusado na sondagem sintética");
    assert_eq!(app.source, DataSource::Demo);
    assert_eq!(app.load, LoadState::DemoReady);
    assert!(!app.api.connected());
    let html = render_app(&app);
    assert!(html.contains("Modo demonstração"));
    // O detalhe técnico fica só no registro do navegador.
    assert!(!html.contains("fetch recusado na sondagem sintética"));
    assert!(html.contains("Dados sintéticos"));
}

#[test]
#[allow(clippy::field_reassign_with_default)]
fn busca_de_processos_sob_segredo_nao_casa_nome_bruto() {
    let mut app = App::default();
    for query in ["Nome Protegido", "nome", "protegido", "NOME PROTEGIDO"] {
        app.process_query = query.to_string();
        assert!(
            app.filtered_processes().is_empty(),
            "query {query:?} não pode casar o nome mascarado"
        );
    }
    app.process_query = "Segredo de justiça".to_string();
    let found = app.filtered_processes();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "proc-3");
    assert_eq!(found[0].display_client(), "Segredo de justiça");
    // Número/área continuam pesquisáveis sem expor o nome.
    app.process_query = "2005555".to_string();
    assert_eq!(app.filtered_processes().len(), 1);
    app.process_query = "Família".to_string();
    let found = app.filtered_processes();
    assert_eq!(found.len(), 1);
    assert_ne!(found[0].display_client(), "Nome Protegido");
}

#[test]
fn contrato_b1_agenda_date_hostil_nunca_sai_sem_escape_no_dashboard() {
    let payload = "0<style>body{display:none}</style><button data-action=\"logout\">x</button>";
    let dto: atrium_ui::api::StateDto = serde_json::from_value(serde_json::json!({
        "agenda": [
            {
                "id": "ag-hostil",
                "title": "Audiência",
                "date": payload,
                "status": "Audiência"
            },
            {
                "id": "ag-valido",
                "title": "Reunião normal",
                "date": "2026-12-20",
                "status": "Reunião"
            }
        ]
    }))
    .expect("StateDto");

    let mut app = App {
        screen: Screen::Dashboard,
        ..App::default()
    };
    app.data = dto.to_view_data();
    let html = render_app(&app);
    assert!(
        !html.contains("<style>body{display:none}</style>"),
        "CSS injetado em agenda[].date não pode sair sem escape no Dashboard"
    );
    assert!(
        !html.contains("<button data-action=\"logout\">x</button>"),
        "data-action forjado em agenda[].date não pode sair sem escape no Dashboard"
    );
    assert!(html.contains("&lt;style&gt;body{display:none}&lt;/style&gt;"));
    assert!(html.contains("&lt;button data-action=&quot;logout&quot;&gt;x&lt;/button&gt;"));
}

#[test]
fn contrato_b2_sigilo_oficial_e_propagacao_em_html_e_busca() {
    let dto: atrium_ui::api::StateDto = serde_json::from_value(serde_json::json!({
        "processes": [
            {
                "id": "p-segredo",
                "number": "5001000-11.2025.8.21.0001",
                "client": "Sigilo Nome Processo Um",
                "opposing": "Adverso Secreto Um",
                "court": "TJRS",
                "segredoJustica": true
            },
            {
                "id": "p-nivel-num",
                "number": "5002000-22.2025.8.21.0001",
                "client": "Sigilo Nivel Numerico",
                "opposing": "Adverso Nivel Numerico",
                "court": "TJRS",
                "nivelSigilo": 1
            },
            {
                "id": "p-nivel-str",
                "number": "5003000-33.2025.8.21.0001",
                "client": "Sigilo Nivel String",
                "opposing": "Adverso Nivel String",
                "court": "TJRS",
                "nivelSigilo": "2"
            },
            {
                "id": "p-domicilio",
                "number": "5004000-44.2025.8.21.0001",
                "client": "Sigilo Domicilio Meta",
                "opposing": "Adverso Domicilio Meta",
                "court": "TJRS",
                "domicilioMeta": { "segredoJustica": true }
            }
        ],
        "intimations": [
            {
                "id": "pub-from-proc",
                "processNumber": "50010001120258210001",
                "client": "Sigilo Nome Processo Um",
                "description": "Intimação propagada do processo",
                "court": "TJRS"
            },
            {
                "id": "pub-domicilio-nivel",
                "processNumber": "5005000-55.2025.8.21.0001",
                "client": "Sigilo Publicacao Domicilio",
                "description": "Intimação com domicilioMeta.nivelSigilo",
                "court": "TJRS",
                "domicilioMeta": { "nivelSigilo": 2 }
            }
        ],
        "tasks": [
            {
                "id": "t-from-proc-id",
                "title": "Cumprir prazo",
                "processId": "p-segredo",
                "client": "Sigilo Nome Processo Um"
            },
            {
                "id": "t-from-proc-cnj",
                "title": "Protocolar recurso",
                "process": "5002000-22.2025.8.21.0001",
                "client": "Sigilo Nivel Numerico"
            }
        ],
        "agenda": [
            {
                "id": "ag-direct-segredo",
                "title": "Audiência Secreta Direta",
                "date": "2026-12-20",
                "status": "Audiência",
                "client": "Sigilo Agenda Direto",
                "segredoJustica": true
            },
            {
                "id": "ag-from-proc-id",
                "title": "Reunião Processo ID",
                "date": "2026-12-21",
                "status": "Reunião",
                "processId": "p-segredo",
                "client": "Sigilo Nome Processo Um"
            },
            {
                "id": "ag-from-proc-cnj",
                "title": "Atendimento Processo CNJ",
                "date": "2026-12-22",
                "status": "Atendimento",
                "process": "50020002220258210001",
                "client": "Sigilo Nivel Numerico"
            }
        ],
        "contacts": [
            {
                "id": "ct-direct-segredo",
                "name": "Contato Sigilo Direto QA",
                "email": "contato.sigilo@example.test",
                "phone": "(51) 97777-0001",
                "type": "cliente",
                "segredoJustica": true
            },
            {
                "id": "ct-from-proc-cnj",
                "name": "Contato Sigilo Propagado QA",
                "email": "contato.prop@example.test",
                "phone": "(51) 97777-0002",
                "type": "cliente",
                "relatedProcessNumbers": ["5001000-11.2025.8.21.0001"]
            }
        ]
    }))
    .expect("StateDto");

    let mut app = App {
        data: dto.to_view_data(),
        ..App::default()
    };

    assert!(app.data.processes.iter().all(|p| p.secrecy));
    assert!(app.data.publications.iter().all(|p| p.secrecy));
    assert!(app.data.tasks.iter().all(|t| t.secrecy));
    assert!(app.data.agenda.iter().all(|a| a.secrecy));
    assert!(app.data.contacts.iter().all(|c| c.secrecy));

    let forbidden = [
        "Sigilo Nome Processo Um",
        "Adverso Secreto Um",
        "Sigilo Nivel Numerico",
        "Adverso Nivel Numerico",
        "Sigilo Nivel String",
        "Adverso Nivel String",
        "Sigilo Domicilio Meta",
        "Adverso Domicilio Meta",
        "Sigilo Publicacao Domicilio",
        "Sigilo Agenda Direto",
        "Audiência Secreta Direta",
        "Contato Sigilo Direto QA",
        "contato.sigilo@example.test",
        "97777-0001",
        "Contato Sigilo Propagado QA",
        "contato.prop@example.test",
        "97777-0002",
    ];

    for screen in [
        Screen::Dashboard,
        Screen::Processos,
        Screen::Publicacoes,
        Screen::Tarefas,
        Screen::Agenda,
        Screen::Contatos,
    ] {
        app.navigate(screen);
        let html = render_app(&app);
        for secret_name in &forbidden {
            assert!(
                !html.contains(secret_name),
                "nome protegido {secret_name:?} vazou no HTML da tela {screen:?}"
            );
        }
    }

    app.process_query = "Sigilo Nome Processo Um".to_string();
    assert!(app.filtered_processes().is_empty());
    app.publication_query = "Sigilo Publicacao Domicilio".to_string();
    assert!(app.filtered_publications().is_empty());
    app.task_query = "Sigilo Nivel Numerico".to_string();
    assert!(app.filtered_tasks().is_empty());
    app.agenda_query = "Sigilo Agenda Direto".to_string();
    assert!(app.filtered_agenda().is_empty());
    app.contact_query = "contato.sigilo@example.test".to_string();
    assert!(app.filtered_contacts().is_empty());
}

#[test]
fn item123_bloco_b_next_agenda_paginacao_busca_sem_acentos_copy_e_announcer() {
    // 1. next_agenda_item ignora compromissos passados e exibe fallback no Dashboard.
    let mut app = App {
        today_iso: "2026-12-20".to_string(),
        ..App::default()
    };
    app.data.agenda = vec![atrium_ui::model::AgendaEvent {
        id: "ag-passado".to_string(),
        date: "2026-12-18".to_string(),
        time: "09:00".to_string(),
        title: "Audiência já ocorrida".to_string(),
        kind: "Audiência".to_string(),
        detail: String::new(),
        secrecy: false,
    }];
    assert!(app.next_agenda_item().is_none());
    app.navigate(Screen::Dashboard);
    let dash_html = render_app(&app);
    assert!(dash_html.contains("Sem compromissos futuros"));
    assert!(!dash_html.contains("18/12/2026"));

    // 2. Paginação client-side (50 itens + Mostrar mais + reset ao navegar).
    let mut app = App::default();
    app.data.publications = (0..120)
        .map(|i| atrium_ui::model::Publication {
            id: format!("pub-{i}"),
            summary: if i == 0 {
                "Petição protocolada com acento".to_string()
            } else {
                format!("Publicação sintética #{i}")
            },
            court: "TJRS".to_string(),
            process_number: format!("5000{i:03}-11.2026.8.21.0001"),
            client: format!("Cliente {i}"),
            published_on: "2026-12-20".to_string(),
            deadline: None,
            fatal_deadline: None,
            read: false,
            treatment: atrium_ui::model::Treatment::Untreated,
            particular: false,
            owner: String::new(),
            secrecy: false,
        })
        .collect();
    app.navigate(Screen::Publicacoes);
    let html_50 = render_app(&app);
    assert!(html_50.contains("id=\"list-region\""));
    assert!(html_50.contains("Exibindo 50 de 120"));
    assert!(html_50.contains("Mostrar mais"));
    assert!(html_50.contains("pub-record-pub-49"));
    assert!(!html_50.contains("pub-record-pub-50"));

    assert!(app.load_more("publications"));
    let html_100 = atrium_ui::render::render_list_region(&app).expect("list region");
    assert!(html_100.contains("Exibindo 100 de 120"));
    assert!(html_100.contains("pub-record-pub-99"));
    assert!(!html_100.contains("pub-record-pub-100"));

    // 3. Busca normalizada sem acentos ("peticao" -> "Petição").
    app.publication_query = "peticao".to_string();
    app.reset_region_limit("publications");
    let found = app.filtered_publications();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, "pub-0");

    // 4. Ausência de jargão técnico cru no HTML renderizado do estado ApiReady.
    let mut app = App::default();
    app.api_health_recorded(true);
    app.api_authenticated();
    app.api_loaded_state(
        atrium_ui::api::parse_state(r#"{"revision":"1","state":{"processes":[]}}"#)
            .expect("state válido"),
    );
    for screen in [
        Screen::Dashboard,
        Screen::Processos,
        Screen::Publicacoes,
        Screen::Tarefas,
        Screen::Agenda,
        Screen::Contatos,
        Screen::Calculos,
        Screen::Integracoes,
    ] {
        app.navigate(screen);
        let html = render_app(&app);
        for jargon in [
            "/api/health",
            "/api/auth/status",
            "/api/state",
            "If-Match",
            "X-CSRF-Token",
            "dryRun: true",
            "Payload JSON",
            "stateStatus",
            "storeStatus",
            "storeIntegrity",
            "NEW_INSTALL",
            "readOnly",
            "ok=true",
            "WebAssembly",
            "backend",
        ] {
            assert!(
                !html.contains(jargon),
                "jargão técnico cru {jargon:?} encontrado na tela {screen:?} em ApiReady"
            );
        }
        assert!(
            !html.contains("id=\"announcer\""),
            "#announcer deve viver fora de #app em index.html, não em render_app()"
        );
    }

    // 5. #announcer fora de #app em crates/atrium-ui/index.html.
    let index_html = include_str!("../../atrium-ui/index.html");
    let app_pos = index_html.find("id=\"app\"").expect("#app em index.html");
    let announcer_pos = index_html
        .find("id=\"announcer\"")
        .expect("#announcer em index.html");
    assert!(
        announcer_pos > app_pos,
        "#announcer deve ser irmão persistente após #app"
    );
    let app_close = index_html[app_pos..]
        .find("</div>")
        .expect("fechamento de #app");
    assert!(
        announcer_pos > app_pos + app_close,
        "#announcer deve ficar fora do fechamento de #app"
    );
}
