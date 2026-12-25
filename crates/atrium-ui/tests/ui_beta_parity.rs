//! Testes de paridade da UI Beta (Steps + Densidade + Motion)
//! adotada como interface padrão completa do `atrium-rust`.

use atrium_ui::model::{Priority, Task, TaskStatus};
use atrium_ui::render::render_app;
use atrium_ui::state::{App, Screen, TaskUrgency, TaskViewMode, Theme};

const STYLES_CSS: &str = include_str!("../styles.css");
const INDEX_HTML: &str = include_str!("../index.html");

#[test]
fn tarefas_vencidas_e_vence_hoje_sempre_primeiro() {
    let mut app = App {
        screen: Screen::Tarefas,
        today_iso: "2026-06-18".to_string(),
        ..App::default()
    };
    app.data.tasks = vec![
        Task {
            id: "t-done".to_string(),
            title: "Tarefa concluída".to_string(),
            client: "Cliente Teste".to_string(),
            due_on: "2026-06-01".to_string(),
            priority: Priority::High,
            status: TaskStatus::Done,
            fatal: false,
            secrecy: false,
        },
        Task {
            id: "t-future".to_string(),
            title: "Tarefa futura".to_string(),
            client: "Cliente Teste".to_string(),
            due_on: "2026-06-25".to_string(),
            priority: Priority::High,
            status: TaskStatus::Pending,
            fatal: false,
            secrecy: false,
        },
        Task {
            id: "t-today".to_string(),
            title: "Tarefa vence hoje".to_string(),
            client: "Cliente Teste".to_string(),
            due_on: "2026-06-18".to_string(),
            priority: Priority::Normal,
            status: TaskStatus::InProgress,
            fatal: true,
            secrecy: false,
        },
        Task {
            id: "t-overdue".to_string(),
            title: "Tarefa vencida".to_string(),
            client: "Cliente Teste".to_string(),
            due_on: "2026-06-10".to_string(),
            priority: Priority::Low,
            status: TaskStatus::Review,
            fatal: false,
            secrecy: false,
        },
    ];

    let ordered = app.filtered_tasks();
    let ids: Vec<&str> = ordered.iter().map(|t| t.id.as_str()).collect();
    assert_eq!(ids, vec!["t-overdue", "t-today", "t-future", "t-done"]);
    assert_eq!(app.task_urgency(ordered[0]), TaskUrgency::Overdue);
    assert_eq!(app.task_urgency(ordered[1]), TaskUrgency::DueToday);
    assert_eq!(app.task_urgency(ordered[2]), TaskUrgency::Upcoming);
    assert_eq!(app.task_urgency(ordered[3]), TaskUrgency::Closed);

    // No HTML renderizado (modo Lista), "Tarefa vencida" aparece antes de "Tarefa vence hoje",
    // que aparece antes de "Tarefa futura", com badges explícitos.
    app.task_mode = TaskViewMode::List;
    let html = render_app(&app);
    assert!(html.contains("Vencida"));
    assert!(html.contains("Vence hoje"));
    assert!(html.contains("<span class=\"badge is-danger\">Vencida</span>"));
    assert!(html.contains("<span class=\"badge is-warning\">Vence hoje</span>"));
    let pos_overdue = html.find("Tarefa vencida").expect("vencida presente");
    let pos_today = html.find("Tarefa vence hoje").expect("vence hoje presente");
    let pos_future = html.find("Tarefa futura").expect("futura presente");
    assert!(pos_overdue < pos_today && pos_today < pos_future);
}

#[test]
fn telas_de_lista_usam_largura_estendida_1920_e_demais_1560() {
    let wide_screens = [
        Screen::Processos,
        Screen::Publicacoes,
        Screen::Tarefas,
        Screen::Contatos,
        Screen::Financeiro,
    ];
    for screen in wide_screens {
        let app = App {
            screen,
            ..App::default()
        };
        let html = render_app(&app);
        assert!(
            html.contains(&format!("data-screen=\"{}\"", screen.slug()))
                && STYLES_CSS.contains(&format!(".app-main[data-screen=\"{}\"]", screen.slug())),
            "tela de lista {screen:?} deve habilitar largura estendida (até 1920px)"
        );
    }

    let standard_screens = [
        Screen::Dashboard,
        Screen::Agenda,
        Screen::Calculos,
        Screen::Integracoes,
        Screen::Acesso,
        Screen::Credenciais,
    ];
    for screen in standard_screens {
        let app = App {
            screen,
            ..App::default()
        };
        let html = render_app(&app);
        assert!(
            !STYLES_CSS.contains(&format!(".app-main[data-screen=\"{}\"]", screen.slug()))
                && html.contains("class=\"app-main\""),
            "tela {screen:?} deve permanecer na largura máxima padrão de 1560px"
        );
    }
}

#[test]
fn primitivos_beta_presentes_no_dom_e_no_css() {
    // Visão geral: listas em cartões
    let dash_html = render_app(&App {
        screen: Screen::Dashboard,
        ..App::default()
    });
    assert!(dash_html.contains("class=\"card"));

    // Processos e Publicações: campos de detalhe
    let proc_html = render_app(&App {
        screen: Screen::Processos,
        ..App::default()
    });
    assert!(proc_html.contains("class=\"facts"));

    let pub_html = render_app(&App {
        screen: Screen::Publicacoes,
        ..App::default()
    });
    assert!(pub_html.contains("class=\"facts"));

    // Acesso: #authTabs sem borda dupla e confirmação de identidade em diálogo modal
    let access_html = render_app(&App {
        screen: Screen::Acesso,
        step_up_modal_open: true,
        theme: Theme::Dark,
        ..App::default()
    });
    assert!(access_html.contains("id=\"authTabs\" class=\"segmented auth-tabs\""));
    assert!(access_html.contains("class=\"modal-dialog\" role=\"dialog\""));
    assert!(access_html.contains("id=\"step-up-modal-title\""));

    // Tokens Steps, primitivos de densidade e motion em styles.css e index.html
    assert!(INDEX_HTML.contains("content=\"#F5F5F7\""));
    for needle in [
        "--v2-color-background: #101014;",
        "--v2-color-background: #F5F5F7;",
        "--v2-action-primary-bg: #141416;",
        "--v2-action-primary-bg: #F4F4F6;",
        "--v2-ease-steps: cubic-bezier(.22, 1, .36, 1);",
        ".facts",
        ".segmented",
        ".modal-dialog",
        "@keyframes atrium-steps-enter",
        "@media (prefers-reduced-motion: reduce)",
        "max-width: 1920px;",
        "max-width: 1560px;",
    ] {
        assert!(
            STYLES_CSS.contains(needle),
            "styles.css deve conter o token/primitivo Beta: {needle}"
        );
    }
}
