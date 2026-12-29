//! UI alternativa Beta (acabamento do conceito F) — opt-in, default desligado.
//!
//! Garante que a UI padrão continua intacta e que a alternativa Beta aplica
//! apenas tokens/motion/markup acessório sem mudar telas, fluxos ou textos.

use atrium_ui::render::render_app;
use atrium_ui::state::{
    parse_ui_beta_query, strip_ui_query_param, App, Screen, Theme, UI_MODE_BETA_VALUE,
    UI_MODE_STORAGE_KEY,
};

const STYLES_CSS: &str = include_str!("../styles.css");
const README: &str = include_str!("../README.md");

fn visible_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn main_visible_text(html: &str) -> String {
    let start = html.find("<main ").expect("main presente");
    let end = html[start..].find("</main>").expect("fim do main") + start + 7;
    visible_text(&html[start..end])
}

#[test]
fn ui_padrao_continua_intacta_e_desligada_por_padrao() {
    let app = App::default();
    assert!(!app.ui_beta, "UI alternativa Beta nasce desligada");
    let html = render_app(&app);
    for marker in [
        "data-ui-variant=\"beta\"",
        "id=\"ui-beta-toggle\"",
        "data-action=\"toggle-ui-beta\"",
        "data-odometer",
        "ui-odometer",
        "aria-keyshortcuts",
    ] {
        assert!(
            !html.contains(marker),
            "UI padrão não pode conter marcador Beta: {marker}"
        );
    }
    assert!(html
        .contains("class=\"atrium-app theme-light\" data-theme=\"light\" data-density=\"basic\">"));
}

#[test]
fn ui_beta_preserva_estrutura_e_textos_das_telas() {
    let mut padrao = App::default();
    let mut beta = App {
        ui_beta: true,
        ..App::default()
    };
    for screen in Screen::all().into_iter().chain(Screen::extras()) {
        padrao.navigate(screen);
        beta.navigate(screen);
        let html_padrao = render_app(&padrao);
        let html_beta = render_app(&beta);
        assert!(
            html_beta.contains("data-ui-variant=\"beta\""),
            "marcador Beta ausente em {screen:?}"
        );
        assert!(
            html_beta.contains("id=\"ui-beta-toggle\""),
            "toggle explícito ausente em {screen:?}"
        );
        assert_eq!(
            main_visible_text(&html_beta),
            main_visible_text(&html_padrao),
            "textos do conteúdo mudaram em {screen:?}"
        );
        for tag in [
            "section", "div", "form", "ul", "li", "table", "tr", "td", "details", "main", "button",
            "select", "p", "span", "dl",
        ] {
            let opened = html_beta.matches(&format!("<{tag} ")).count()
                + html_beta.matches(&format!("<{tag}>")).count();
            let closed = html_beta.matches(&format!("</{tag}>")).count();
            assert_eq!(opened, closed, "<{tag}> desequilibrado em {screen:?}");
        }
    }
}

#[test]
fn ui_beta_usa_odometro_estavel_nos_numeros_da_visao_geral() {
    let app = App {
        ui_beta: true,
        ..App::default()
    };
    let html = render_app(&app);
    assert!(html.contains("data-odometer=\"metric-publicacoes\""));
    assert!(html.contains("data-odometer=\"metric-tarefas\""));
    assert!(html.contains("class=\"ui-odometer-digit\""));
    assert!(html.contains("class=\"ui-odometer-digits\" aria-hidden=\"true\""));
    assert!(html.contains("class=\"sr-only\""));
    // A data do próximo compromisso não é número e continua texto simples.
    assert!(html.contains("metric-value metric-date"));
    assert!(!html.contains("data-odometer=\"metric-agenda\""));

    let padrao = App::default();
    let html_padrao = render_app(&padrao);
    assert!(!html_padrao.contains("ui-odometer"));
}

#[test]
fn ui_beta_marca_botao_ocupado_e_atalho_de_busca() {
    let mut app = App {
        ui_beta: true,
        state_save_busy: true,
        ..App::default()
    };
    app.navigate(Screen::Tarefas);
    let html = render_app(&app);
    assert!(html.contains("data-action=\"task-add-submit\" disabled aria-busy=\"true\">"));
    assert!(html.contains(
        "id=\"global-search-input\" name=\"q\" type=\"search\" data-input=\"global-search-query\""
    ));
    assert!(html.contains("aria-keyshortcuts=\"Control+K Meta+K /\""));

    let mut padrao = App {
        state_save_busy: true,
        ..App::default()
    };
    padrao.navigate(Screen::Tarefas);
    let html_padrao = render_app(&padrao);
    assert!(!html_padrao.contains("aria-keyshortcuts"));
    assert!(!html_padrao.contains("data-action=\"task-add-submit\" disabled aria-busy=\"true\">"));
}

#[test]
fn toggle_e_tema_nao_mexem_em_dados_nem_na_ui_padrao() {
    let mut app = App::default();
    let theme_antes = app.theme;
    assert!(!app.ui_beta);
    app.toggle_ui_beta();
    assert!(app.ui_beta);
    assert_eq!(app.theme, theme_antes);
    app.toggle_ui_beta();
    assert!(!app.ui_beta);
    app.toggle_theme();
    assert_eq!(app.theme, Theme::Dark);
    assert!(!app.ui_beta);
}

#[test]
fn parametro_ui_e_limpeza_da_query_sao_estritos() {
    assert_eq!(parse_ui_beta_query("?ui=beta"), Some(true));
    assert_eq!(parse_ui_beta_query("?screen=tarefas&ui=beta"), Some(true));
    assert_eq!(parse_ui_beta_query("?ui=padrao"), Some(false));
    assert_eq!(parse_ui_beta_query("?ui=default"), Some(false));
    assert_eq!(parse_ui_beta_query("?ui=off"), Some(false));
    assert_eq!(parse_ui_beta_query("?ui=v2"), Some(false));
    assert_eq!(parse_ui_beta_query("?ui=outro"), None);
    assert_eq!(parse_ui_beta_query("?screen=tarefas"), None);
    assert_eq!(parse_ui_beta_query(""), None);

    assert_eq!(strip_ui_query_param("?ui=beta"), Some(String::new()));
    assert_eq!(
        strip_ui_query_param("?screen=tarefas&ui=beta"),
        Some("?screen=tarefas".to_string())
    );
    assert_eq!(
        strip_ui_query_param("?ui=beta&screen=tarefas"),
        Some("?screen=tarefas".to_string())
    );
    assert_eq!(strip_ui_query_param("?screen=tarefas"), None);
    assert_eq!(UI_MODE_STORAGE_KEY, "atrium_ui_mode");
    assert_eq!(UI_MODE_BETA_VALUE, "beta");
}

#[test]
fn css_beta_e_escopado_sem_gradiente_roxo_ou_caixa_alta() {
    let marker = "UI alternativa Beta — acabamento do conceito F";
    let start = STYLES_CSS
        .find(marker)
        .expect("bloco CSS da UI alternativa Beta presente");
    let beta_css = &STYLES_CSS[start..];
    for needle in [
        "html[data-ui-variant=\"beta\"]",
        ".atrium-app[data-ui-variant=\"beta\"]",
        "--v2-color-background: #121417;",
        "--v2-color-background: #F7F4EC;",
        "--v2-color-primary: #8DB4E8;",
        "--v2-color-primary: #1E4B39;",
        ".ui-odometer-digit",
        "@keyframes atrium-beta-odometer-roll",
        "@keyframes atrium-beta-busy-spin",
        "@keyframes atrium-beta-fold-in",
        "@keyframes atrium-beta-tab-expand",
        "@keyframes atrium-beta-theme-reveal",
        "is-theme-revealing",
        "::view-transition-new(root)",
        "button[aria-busy=\"true\"]",
        "summary:focus-visible",
        "prefers-reduced-motion: reduce",
        ".ui-beta-toggle",
    ] {
        assert!(beta_css.contains(needle), "CSS Beta deve conter: {needle}");
    }
    let compact: String = beta_css.split_whitespace().collect();
    for forbidden in [
        "gradient(",
        "text-transform:uppercase",
        "font-weight:700",
        "font-weight:bold",
        "IconSparkles",
        "#818CF8",
    ] {
        assert!(
            !compact.contains(forbidden),
            "CSS Beta com padrão proibido: {forbidden}"
        );
    }
    // Todas as animações do bloco Beta ficam na faixa discreta de 90–550 ms.
    for duration in [
        "420ms", "520ms", "280ms", "240ms", "220ms", "180ms", "150ms", "120ms",
    ] {
        assert!(
            compact.contains(duration),
            "duração esperada ausente: {duration}"
        );
    }
    for duration in ["600ms", "700ms", "720ms", "800ms", "900ms", "1.3s", "0.7s"] {
        assert!(
            !compact.contains(duration),
            "duração acima da faixa discreta no bloco Beta: {duration}"
        );
    }
}

#[test]
fn readme_documenta_ativar_e_desativar_ui_beta() {
    for needle in [
        "UI alternativa Beta",
        "?ui=beta",
        "?ui=padrao",
        "atrium_ui_mode",
        "Voltar ao padrão",
        "prefers-reduced-motion",
    ] {
        assert!(
            README.contains(needle),
            "README deve documentar a UI alternativa Beta: {needle}"
        );
    }
}
