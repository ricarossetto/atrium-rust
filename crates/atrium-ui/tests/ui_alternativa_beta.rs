//! UI alternativa Beta (acabamento do conceito F) — opt-in, default desligado.
//!
//! Garante que a UI padrão continua intacta e que a alternativa Beta aplica
//! apenas tokens/motion/markup acessório sem mudar telas, fluxos ou textos.

use atrium_ui::api::CredentialMetadata;
use atrium_ui::render::render_app;
use atrium_ui::state::{
    parse_deep_link, parse_ui_beta_query, strip_ui_query_param, AccountTab, App, CalcMemorialState,
    CalcRunState, CnisImportState, CredentialsState, CredentialsTab, DiagnoseState,
    IntegrationsTab, ProcessesTab, PublicationsTab, Screen, Theme, UI_MODE_BETA_VALUE,
    UI_MODE_STORAGE_KEY,
};

const STYLES_CSS: &str = include_str!("../styles.css");
const README: &str = include_str!("../README.md");
const WASM_RS: &str = include_str!("../src/wasm.rs");

fn element_tag<'a>(html: &'a str, id: &str) -> &'a str {
    let needle = format!("id=\"{id}\"");
    let pos = html
        .find(&needle)
        .unwrap_or_else(|| panic!("elemento #{id} ausente no HTML"));
    let start = html[..pos].rfind('<').expect("início da tag");
    let end = html[pos..].find('>').expect("fim da tag") + pos + 1;
    &html[start..end]
}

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
        if screen != Screen::Dashboard {
            let main_start_p = html_padrao.find("<main ").expect("main padrão");
            let main_end_p =
                html_padrao[main_start_p..].find("</main>").expect("fim") + main_start_p + 7;
            let main_start_b = html_beta.find("<main ").expect("main beta");
            let main_end_b =
                html_beta[main_start_b..].find("</main>").expect("fim") + main_start_b + 7;
            assert_eq!(
                &html_beta[main_start_b..main_end_b],
                &html_padrao[main_start_p..main_end_p],
                "HTML de <main> divergiu sem estado ocupado em {screen:?}"
            );
        }
    }
}

#[test]
fn ui_beta_preserva_abas_e_modal_sem_alterar_conteudo() {
    let assert_same_main = |label: &str, mut setup: Box<dyn FnMut(&mut App)>| {
        let mut padrao = App::default();
        let mut beta = App {
            ui_beta: true,
            ..App::default()
        };
        setup(&mut padrao);
        setup(&mut beta);
        let html_padrao = render_app(&padrao);
        let html_beta = render_app(&beta);
        let main_p = &html_padrao
            [html_padrao.find("<main ").unwrap()..html_padrao.find("</main>").unwrap() + 7];
        let main_b =
            &html_beta[html_beta.find("<main ").unwrap()..html_beta.find("</main>").unwrap() + 7];
        assert_eq!(main_b, main_p, "HTML de <main> mudou em {label}");
    };

    for tab in [
        CredentialsTab::Vault,
        CredentialsTab::Create,
        CredentialsTab::Diagnose,
        CredentialsTab::Audit,
    ] {
        assert_same_main(
            &format!("Credenciais/{tab:?}"),
            Box::new(move |app| {
                app.navigate(Screen::Credenciais);
                app.open_credentials_tab(tab);
            }),
        );
    }
    for tab in [AccountTab::Account, AccountTab::Admin, AccountTab::Backups] {
        assert_same_main(
            &format!("Acesso/{tab:?}"),
            Box::new(move |app| {
                app.navigate(Screen::Acesso);
                app.account_tab = tab;
            }),
        );
    }
    for tab in [ProcessesTab::Processes, ProcessesTab::Documents] {
        assert_same_main(
            &format!("Processos/{tab:?}"),
            Box::new(move |app| {
                app.navigate(Screen::Processos);
                app.processes_tab = tab;
            }),
        );
    }
    for tab in [
        PublicationsTab::Publications,
        PublicationsTab::Communications,
    ] {
        assert_same_main(
            &format!("Publicacoes/{tab:?}"),
            Box::new(move |app| {
                app.navigate(Screen::Publicacoes);
                app.publications_tab = tab;
            }),
        );
    }
    for tab in [IntegrationsTab::Sources, IntegrationsTab::Jobs] {
        assert_same_main(
            &format!("Integracoes/{tab:?}"),
            Box::new(move |app| {
                app.navigate(Screen::Integracoes);
                app.integrations_tab = tab;
            }),
        );
    }

    // Modal de confirmação de identidade (step-up) preserva estrutura e textos.
    let mut padrao = App {
        step_up_modal_open: true,
        step_up_modal_scope: "credentials:write".to_string(),
        ..App::default()
    };
    let mut beta = App {
        ui_beta: true,
        step_up_modal_open: true,
        step_up_modal_scope: "credentials:write".to_string(),
        ..App::default()
    };
    padrao.navigate(Screen::Credenciais);
    beta.navigate(Screen::Credenciais);
    let html_padrao = render_app(&padrao);
    let html_beta = render_app(&beta);
    let modal_p = &html_padrao[html_padrao.find("id=\"step-up-modal\"").unwrap()..];
    let modal_b = &html_beta[html_beta.find("id=\"step-up-modal\"").unwrap()..];
    assert_eq!(modal_b, modal_p, "modal step-up divergiu na UI Beta");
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
fn busy_button_marca_o_alvo_real_de_cada_acao_sem_heuristica() {
    let mut app = App {
        ui_beta: true,
        ..App::default()
    };
    app.navigate(Screen::Credenciais);
    app.open_credentials_tab(CredentialsTab::Create);
    app.begin_qr_inspect();
    let html = render_app(&app);
    let inspect = element_tag(&html, "credential-qr-inspect");
    let submit = element_tag(&html, "credential-submit");
    assert!(
        inspect.contains("aria-busy=\"true\""),
        "Ler código deve receber o estado ocupado: {inspect}"
    );
    assert!(
        !submit.contains("aria-busy"),
        "Salvar credencial não pode receber o estado ocupado de Ler código: {submit}"
    );

    let mut app = App {
        ui_beta: true,
        credential_busy: true,
        ..App::default()
    };
    app.navigate(Screen::Credenciais);
    app.open_credentials_tab(CredentialsTab::Create);
    let html = render_app(&app);
    assert!(element_tag(&html, "credential-submit").contains("aria-busy=\"true\""));
    assert!(!element_tag(&html, "credential-qr-inspect").contains("aria-busy"));

    let mut app = App {
        ui_beta: true,
        cnis_state: CnisImportState::Loading,
        calc_run_state: CalcRunState::Running,
        calc_memorial_state: CalcMemorialState::Generating,
        ..App::default()
    };
    app.navigate(Screen::Calculos);
    let html = render_app(&app);
    assert!(element_tag(&html, "cnis-import-submit").contains("aria-busy=\"true\""));
    assert!(element_tag(&html, "calc-run-submit").contains("aria-busy=\"true\""));
    assert!(element_tag(&html, "calc-memorial-generate").contains("aria-busy=\"true\""));
    assert!(!html.contains("id=\"calc-memorial-download\""));

    let mut app = App {
        ui_beta: true,
        diagnose_state: DiagnoseState::Running,
        ..App::default()
    };
    app.navigate(Screen::Credenciais);
    app.open_credentials_tab(CredentialsTab::Diagnose);
    let html = render_app(&app);
    assert!(element_tag(&html, "diagnose-submit").contains("aria-busy=\"true\""));

    let mut app = App {
        ui_beta: true,
        credentials: CredentialsState::Loaded(vec![CredentialMetadata {
            id: "cred-1".to_string(),
            label: "Acesso".to_string(),
            portal: "tjrs".to_string(),
            has_totp: true,
            ..CredentialMetadata::default()
        }]),
        credential_pending_totp_verify: Some("cred-1".to_string()),
        credential_totp_busy: true,
        ..App::default()
    };
    app.navigate(Screen::Credenciais);
    let html = render_app(&app);
    let verify = element_tag(&html, "totp-verify-code-cred-1");
    assert!(verify.contains("name=\"code\""));
    assert!(html.contains("data-form=\"credential-totp-verify\""));
    let totp_form_start = html.find("data-form=\"credential-totp-verify\"").unwrap();
    let totp_form = &html[totp_form_start..];
    let totp_button_end = totp_form.find("Verificar código").unwrap();
    assert!(totp_form[..totp_button_end].contains("aria-busy=\"true\""));

    // Com a Beta desligada, nenhum aria-busy novo é emitido nos botões.
    let mut padrao = App::default();
    padrao.navigate(Screen::Credenciais);
    padrao.open_credentials_tab(CredentialsTab::Create);
    padrao.begin_qr_inspect();
    let html_padrao = render_app(&padrao);
    assert!(!element_tag(&html_padrao, "credential-qr-inspect").contains("aria-busy"));
    assert!(!WASM_RS.contains(".button-primary:not([disabled])"));
    assert!(!WASM_RS.contains("query_selector_all(\"[aria-busy=\\\"true\\\"]\")"));
}

#[test]
fn link_direto_tolera_ui_em_memoria_e_carrega_a_tela() {
    for search in [
        "?screen=tarefas&ui=beta",
        "?ui=beta&screen=tarefas",
        "?ui=invalido&screen=tarefas",
        "?ui=beta&ui=padrao&screen=tarefas",
    ] {
        let link = parse_deep_link(search).unwrap_or_else(|| panic!("recusou {search}"));
        let mut app = App::default();
        app.apply_deep_link(link);
        assert_eq!(app.screen, Screen::Tarefas, "tela errada para {search}");
        let html = render_app(&app);
        assert!(
            html.contains("data-screen=\"tarefas\""),
            "data-screen para {search}"
        );
        assert!(
            html.contains(">Tarefas</h1>"),
            "título carregado para {search}"
        );
    }
    // O restante continua fail-closed.
    assert_eq!(parse_deep_link("?screen=tarefas&q=extra"), None);
    assert_eq!(parse_deep_link("?screen=tarefas&screen=contatos"), None);
    assert_eq!(parse_deep_link("?screen=desconhecida&ui=beta"), None);
    assert_eq!(parse_deep_link("?ui=beta"), None);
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

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut chars = css.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            while let Some(next) = chars.next() {
                if next == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    break;
                }
            }
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn validate_scoped_rules(css: &str) {
    let bytes = css.as_bytes();
    let mut i = 0usize;
    while i < css.len() {
        while i < css.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= css.len() {
            break;
        }
        let Some(open_rel) = css[i..].find('{') else {
            break;
        };
        let open = i + open_rel;
        let prelude = css[i..open].trim();
        assert!(!prelude.is_empty(), "bloco CSS sem seletor");
        if prelude.starts_with('@') {
            let mut depth = 0usize;
            let mut end = None;
            for (offset, ch) in css[open..].char_indices() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(open + offset);
                        break;
                    }
                }
            }
            let end = end.unwrap_or_else(|| panic!("bloco sem fechamento: {prelude}"));
            if prelude.starts_with("@media") {
                validate_scoped_rules(&css[open + 1..end]);
            } else if prelude.starts_with("@keyframes") {
                let name = prelude.trim_start_matches("@keyframes").trim();
                assert!(
                    name.starts_with("atrium-beta-"),
                    "keyframe sem prefixo Beta: {name}"
                );
            } else {
                panic!("at-rule inesperada no bloco Beta: {prelude}");
            }
            i = end + 1;
        } else {
            let close_rel = css[open + 1..]
                .find('}')
                .unwrap_or_else(|| panic!("regra sem fechamento: {prelude}"));
            let end = open + 1 + close_rel;
            for selector in prelude.split(',') {
                let selector = selector.trim();
                assert!(
                    selector.contains("[data-ui-variant=\"beta\"]"),
                    "seletor do bloco Beta sem escopo: {selector}"
                );
            }
            i = end + 1;
        }
    }
}

fn hue_degrees(r: f64, g: f64, b: f64) -> Option<f64> {
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    if delta <= 0.15 {
        return None;
    }
    let mut hue = if (max - r).abs() < f64::EPSILON {
        60.0 * (((g - b) / delta) % 6.0)
    } else if (max - g).abs() < f64::EPSILON {
        60.0 * ((b - r) / delta + 2.0)
    } else {
        60.0 * ((r - g) / delta + 4.0)
    };
    if hue < 0.0 {
        hue += 360.0;
    }
    Some(hue)
}

fn assert_no_purple(compact: &str) {
    let bytes = compact.as_bytes();
    let mut i = 0usize;
    while i + 7 <= bytes.len() {
        if bytes[i] == b'#' && bytes[i + 1..i + 7].iter().all(|b| b.is_ascii_hexdigit()) {
            let hex = &compact[i + 1..i + 7];
            let r = f64::from(u8::from_str_radix(&hex[0..2], 16).expect("r")) / 255.0;
            let g = f64::from(u8::from_str_radix(&hex[2..4], 16).expect("g")) / 255.0;
            let b = f64::from(u8::from_str_radix(&hex[4..6], 16).expect("b")) / 255.0;
            if let Some(hue) = hue_degrees(r, g, b) {
                assert!(
                    !(245.0..=330.0).contains(&hue),
                    "cor roxa no bloco Beta: #{hex} (hue {hue:.1})"
                );
            }
            i += 7;
        } else {
            i += 1;
        }
    }
    let mut pos = 0usize;
    while let Some(rel) = compact[pos..].find("rgb") {
        let at = pos + rel;
        if let Some(paren) = compact[at..].find('(') {
            let inner_start = at + paren + 1;
            if let Some(close) = compact[inner_start..].find(')') {
                let inner = &compact[inner_start..inner_start + close];
                let parts: Vec<&str> = inner
                    .split([',', '/', ' '])
                    .filter(|part| !part.is_empty())
                    .collect();
                if parts.len() >= 3 {
                    let channel = |part: &str| {
                        part.trim_end_matches('%')
                            .parse::<f64>()
                            .ok()
                            .map(|value| (value / 255.0).clamp(0.0, 1.0))
                    };
                    if let (Some(r), Some(g), Some(b)) =
                        (channel(parts[0]), channel(parts[1]), channel(parts[2]))
                    {
                        if let Some(hue) = hue_degrees(r, g, b) {
                            assert!(
                                !(245.0..=330.0).contains(&hue),
                                "cor roxa em rgb no bloco Beta: {internal} (hue {hue:.1})",
                                internal = &compact[at..inner_start + close]
                            );
                        }
                    }
                }
            }
        }
        pos = at + 3;
    }
}

#[test]
fn css_beta_e_escopado_sem_gradiente_roxo_ou_caixa_alta() {
    let marker = "UI alternativa Beta — acabamento do conceito F";
    let marker_at = STYLES_CSS
        .find(marker)
        .expect("bloco CSS da UI alternativa Beta presente");
    let start = STYLES_CSS[..marker_at]
        .rfind("/*")
        .expect("início do comentário do bloco Beta");
    let beta_css = strip_css_comments(&STYLES_CSS[start..]);
    validate_scoped_rules(&beta_css);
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
        "details.is-fold-opening[open]",
    ] {
        assert!(beta_css.contains(needle), "CSS Beta deve conter: {needle}");
    }
    assert!(
        !beta_css.contains("details[open] > :not(summary)"),
        "Fold não pode animar todo details[open] em re-render"
    );
    let compact: String = beta_css.split_whitespace().collect();
    for forbidden in [
        "gradient(",
        "text-transform:uppercase",
        "font-weight:700",
        "font-weight:bold",
        "IconSparkles",
        "#818CF8",
        "filter:blur",
        "text-shadow",
        "drop-shadow",
    ] {
        assert!(
            !compact.contains(forbidden),
            "CSS Beta com padrão proibido: {forbidden}"
        );
    }
    assert_no_purple(&compact);
    // Todas as animações do bloco Beta ficam na faixa discreta de 90–550 ms.
    for duration in [
        "420ms", "520ms", "280ms", "240ms", "220ms", "180ms", "150ms", "120ms",
    ] {
        assert!(
            compact.contains(duration),
            "duração esperada ausente: {duration}"
        );
    }
    let mut cursor = 0usize;
    while let Some(rel) = compact[cursor..].find("ms") {
        let end = cursor + rel;
        let mut begin = end;
        while begin > 0 && compact.as_bytes()[begin - 1].is_ascii_digit() {
            begin -= 1;
        }
        if begin < end {
            let value: u32 = compact[begin..end].parse().expect("duração ms");
            assert!(
                value <= 550,
                "duração acima da faixa discreta no bloco Beta: {value}ms"
            );
        }
        cursor = end + 2;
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
