//! Testes unitários e de integração de host para Item 99 (`atrium-ui`):
//! - Round-trip pure-Rust `qrcodegen -> RGBA -> rqrr` (`otpauth://` e
//!   `otpauth-migration://`), sem quiet zone, com fundo transparente, invertido
//!   (modo escuro), escala pequena (1 px/módulo), grande (> 1200 px) e limpeza
//!   de buffer RGBA (`decode_qr_from_rgba_scrubbing`).
//! - Rejeição segura de imagens vazias, oversized (> 4096×4096), buffer
//!   incompatível e ruído sem pânico e sem eco de payload QR.
//! - `render_qr_svg`: `<svg`, `viewBox`, `<path`, `class="qr-svg"`, CSP estrita
//!   (sem `<script`, `javascript:`, `style=`, payload cru).
//! - Setup 2FA (`SetupVerify`): QR SVG inline, chave manual em `<details>`,
//!   botão de 1 clique `"Continuar sem verificação em duas etapas"` sem checkbox redundante.
//! - `Screen::Credenciais`: 10 variantes de `Screen` preservadas, 4 abas
//!   (`Vault`/`Create`/`Diagnose`/`Audit`), deep-link fail-closed, validação
//!   com `aria-invalid`/erro inline/alerta próximo ao submit, badge de `.pfx`
//!   carregado com escape XSS e tamanho em KiB, toggle `dryRun` vs ao vivo.

use atrium_ui::api::{
    build_credential_payload_detailed, AuthUser, CredentialDraft, CredentialMetadata,
    CredentialSecrets,
};
use atrium_ui::qr::{
    decode_qr_from_luma, decode_qr_from_rgba, decode_qr_from_rgba_scrubbing,
    render_qr_rgba_for_test, render_qr_svg, MAX_QR_IMAGE_DIM, MAX_QR_SVG_PAYLOAD_BYTES,
};
use atrium_ui::render::render_app;
use atrium_ui::state::{
    format_deep_link_query, format_deep_link_query_full, parse_deep_link,
    should_preserve_qr_on_credential_error, AccountTab, App, CredentialsTab, DeepLink, Screen,
    SetupVerifyAction,
};

const SAMPLE_OTPAUTH: &str =
    "otpauth://totp/ATRIUM:advogada.sintetica@example.test?secret=JBSWY3DPEHPK3PXP&issuer=ATRIUM";
const SAMPLE_MIGRATION: &str = "otpauth-migration://offline?data=CjAKCkhlbGxvV29ybGQSEnRlc3RAZXhhbXBsZS50ZXN0GgZBVEJJVU0gASgBMAIQARgB";

fn admin_app() -> App {
    let mut app = App::default();
    app.auth_signed_in(
        AuthUser {
            username: "admin.sintetico".to_string(),
            display_name: "Admin Sintético".to_string(),
            role: "master_admin".to_string(),
            ..AuthUser::default()
        },
        Some("csrf-sintetico-nao-renderizar".to_string()),
    );
    app
}

#[test]
fn invariante_onze_variantes_de_screen_preservadas() {
    assert_eq!(Screen::all().len(), 9);
    assert_eq!(Screen::extras().len(), 2);
}

#[test]
fn qr_round_trip_otpauth_e_migration_incluindo_recorte_e_transparencia() {
    let cases = [
        (
            "otpauth normal",
            SAMPLE_OTPAUTH,
            4,
            4,
            [0, 0, 0, 255],
            [255, 255, 255, 255],
        ),
        (
            "otpauth sem quiet zone",
            SAMPLE_OTPAUTH,
            4,
            0,
            [0, 0, 0, 255],
            [255, 255, 255, 255],
        ),
        (
            "otpauth fundo transparente",
            SAMPLE_OTPAUTH,
            4,
            2,
            [0, 0, 0, 255],
            [0, 0, 0, 0],
        ),
        (
            "otpauth modo escuro",
            SAMPLE_OTPAUTH,
            4,
            4,
            [245, 245, 245, 255],
            [20, 20, 20, 255],
        ),
        (
            "otpauth 1px por modulo",
            SAMPLE_OTPAUTH,
            1,
            2,
            [0, 0, 0, 255],
            [255, 255, 255, 255],
        ),
        (
            "migration normal",
            SAMPLE_MIGRATION,
            4,
            4,
            [0, 0, 0, 255],
            [255, 255, 255, 255],
        ),
        (
            "migration sem quiet zone",
            SAMPLE_MIGRATION,
            4,
            0,
            [0, 0, 0, 255],
            [255, 255, 255, 255],
        ),
        (
            "migration transparente sem margem",
            SAMPLE_MIGRATION,
            4,
            0,
            [10, 10, 10, 255],
            [255, 255, 255, 0],
        ),
    ];

    for (label, payload, module_px, quiet, dark, light) in cases {
        let (rgba, w, h) = render_qr_rgba_for_test(payload, module_px, quiet, dark, light)
            .expect("render RGBA deve funcionar");
        let decoded = decode_qr_from_rgba(&rgba, w, h)
            .unwrap_or_else(|err| panic!("falha no round-trip '{label}' ({w}x{h}): {err}"));
        assert_eq!(decoded, payload, "payload divergente no caso '{label}'");
    }
}

#[test]
fn qr_round_trip_imagem_grande_e_scrub_do_buffer() {
    let (mut rgba, w, h) =
        render_qr_rgba_for_test(SAMPLE_OTPAUTH, 32, 4, [0, 0, 0, 255], [255, 255, 255, 255])
            .expect("render grande deve caber em 4096");
    assert!(
        w > 1200 && h > 1200,
        "esperado imagem >1200px, obtido {w}x{h}"
    );
    let decoded = decode_qr_from_rgba_scrubbing(&mut rgba, w, h).expect("decode grande");
    assert_eq!(decoded, SAMPLE_OTPAUTH);
    assert!(
        rgba.iter().all(|&b| b == 0),
        "buffer RGBA deve ser zerado após decode_qr_from_rgba_scrubbing"
    );
}

#[test]
fn qr_rejeita_imagens_invalidas_oversized_e_ruido_sem_panico_nem_eco() {
    assert!(decode_qr_from_rgba(&[], 0, 0).is_err());
    assert!(decode_qr_from_rgba(&[], 10, 0).is_err());
    assert!(decode_qr_from_rgba(&[], 0, 10).is_err());
    assert!(decode_qr_from_rgba(&[255u8; 16], MAX_QR_IMAGE_DIM + 1, 1).is_err());
    assert!(decode_qr_from_rgba(&[255u8; 16], 1, MAX_QR_IMAGE_DIM + 1).is_err());
    assert!(decode_qr_from_rgba(&[255u8; 10], 2, 2).is_err());
    assert!(decode_qr_from_luma(&[255u8; 3], 2, 2).is_err());

    let noise: Vec<u8> = (0..(128 * 128 * 4))
        .map(|i| ((i * 73) % 251) as u8)
        .collect();
    let err = decode_qr_from_rgba(&noise, 128, 128).expect_err("ruído não deve decodificar QR");
    assert!(!err.contains("JBSWY3DPEHPK3PXP"));
    assert!(!err.contains("secret="));
}

#[test]
fn render_qr_svg_respeita_csp_e_nao_vaza_payload_nem_em_erro() {
    let svg = render_qr_svg(SAMPLE_OTPAUTH).expect("SVG válido");
    assert!(svg.starts_with("<svg "));
    assert!(svg.ends_with("</svg>"));
    assert!(svg.contains("viewBox=\"0 0 "));
    assert!(svg.contains("<path d=\""));
    assert!(svg.contains("class=\"qr-svg\""));
    assert!(!svg.to_ascii_lowercase().contains("<script"));
    assert!(!svg.to_ascii_lowercase().contains("javascript:"));
    assert!(!svg.to_ascii_lowercase().contains("style="));
    assert!(!svg.contains("JBSWY3DPEHPK3PXP"));
    assert!(!svg.contains("advogada.sintetica@example.test"));

    assert!(render_qr_svg("").is_err());
    assert!(render_qr_svg("   ").is_err());
    let ctrl_err = render_qr_svg("SEGREDO_CONTROLE\nX").expect_err("rejeita controle");
    assert!(!ctrl_err.contains("SEGREDO_CONTROLE"));
    let huge = format!(
        "otpauth://totp/X?secret={}",
        "A".repeat(MAX_QR_SVG_PAYLOAD_BYTES + 10)
    );
    let huge_err = render_qr_svg(&huge).expect_err("rejeita payload gigante");
    assert!(!huge_err.contains("otpauth://"));
}

#[test]
fn setup_verify_exibe_qr_svg_details_e_continuar_sem_2fa_um_clique() {
    let mut app = App::default();
    app.navigate(Screen::Acesso);
    app.auth_setup_challenge(atrium_ui::api::SetupChallenge {
        setup_token: "SETUP-TOKEN-OCULTO".to_string(),
        manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
        otpauth_url: SAMPLE_OTPAUTH.to_string(),
        expires_at_ms: Some(1_700_000_000_000),
        qr_data_url: None,
        demo_preview: false,
    });
    let html = render_app(&app);
    assert!(html.contains("id=\"setup-qr-svg-wrap\""));
    assert!(html.contains("<svg "));
    assert!(html.contains("class=\"qr-svg\""));
    assert!(html.contains("<details id=\"setup-manual-details\""));
    assert!(html.contains("id=\"setup-manual-secret\""));
    assert!(html.contains("id=\"setup-skip-mfa\""));
    assert!(html.contains("data-action=\"setup-skip-mfa\""));
    assert!(html.contains("Continuar sem verificação em duas etapas"));
    assert!(!html.contains("id=\"auth-skip-mfa\""));
    assert!(!html.contains("SETUP-TOKEN-OCULTO"));
    assert!(!html.contains("<script"));
}

#[test]
fn credenciais_quatro_abas_e_deep_link_fail_closed() {
    for tab in [
        CredentialsTab::Vault,
        CredentialsTab::Create,
        CredentialsTab::Diagnose,
        CredentialsTab::Audit,
    ] {
        let query = format_deep_link_query_full(Screen::Credenciais, AccountTab::Account, tab);
        if tab == CredentialsTab::Vault {
            assert_eq!(query, "?screen=credenciais");
            let parsed_explicit =
                parse_deep_link("?screen=credenciais&tab=vault").expect("vault explícito");
            assert_eq!(parsed_explicit.screen, Screen::Credenciais);
            assert_eq!(parsed_explicit.credentials_tab, Some(CredentialsTab::Vault));
            assert_eq!(parsed_explicit.account_tab, None);
        } else {
            assert_eq!(query, format!("?screen=credenciais&tab={}", tab.key()));
            let parsed = parse_deep_link(&query).expect("deep-link credenciais válido");
            assert_eq!(parsed.screen, Screen::Credenciais);
            assert_eq!(parsed.credentials_tab, Some(tab));
            assert_eq!(parsed.account_tab, None);
        }
    }

    // Assinatura legada preservada para atrium-qa.
    assert_eq!(
        format_deep_link_query(Screen::Credenciais, AccountTab::Admin),
        "?screen=credenciais"
    );

    // Combinações cruzadas devem falhar fechadas.
    for bad in [
        "?screen=credenciais&tab=account",
        "?screen=credenciais&tab=admin",
        "?screen=credenciais&tab=backups",
        "?screen=acesso&tab=vault",
        "?screen=acesso&tab=create",
        "?screen=dashboard&tab=create",
        "?screen=credenciais&tab=invalido",
        "?screen=credenciais&tab=create&tab=audit",
    ] {
        assert_eq!(parse_deep_link(bad), None, "deve rejeitar {bad}");
    }

    let mut app = admin_app();
    app.apply_deep_link(DeepLink {
        screen: Screen::Credenciais,
        account_tab: None,
        credentials_tab: Some(CredentialsTab::Diagnose),
        ..DeepLink::new(Screen::Credenciais)
    });
    assert_eq!(app.screen, Screen::Credenciais);
    assert_eq!(app.credentials_tab, CredentialsTab::Diagnose);

    // Aba padrão é Cofre com botão rápido "Nova credencial".
    app.navigate(Screen::Credenciais);
    let html_vault = render_app(&app);
    assert!(html_vault.contains("id=\"credentials-tab-vault\""));
    assert!(html_vault.contains("id=\"credentials-tab-create\""));
    assert!(html_vault.contains("id=\"credentials-tab-diagnose\""));
    assert!(html_vault.contains("id=\"credentials-tab-audit\""));
    assert!(html_vault.contains("id=\"credentials-go-create\""));
    assert!(html_vault.contains(">Nova credencial</button>"));
    assert!(html_vault.contains("credentials-tab-vault\" class=\"segmented-button is-active\""));
    assert!(!html_vault.contains("data-form=\"credential\""));
}

#[test]
fn validacao_de_rotulo_vazio_destaca_campo_inline_e_perto_do_submit() {
    let draft = CredentialDraft::with_defaults();
    let secrets = CredentialSecrets::default();
    let err =
        build_credential_payload_detailed(&draft, &secrets).expect_err("rótulo vazio deve falhar");
    assert_eq!(err.field, "credential-label");

    let mut app = admin_app();
    app.navigate(Screen::Credenciais);
    app.credential_failed_on_field(err.field, err.message);
    assert_eq!(app.credentials_tab, CredentialsTab::Create);
    let html = render_app(&app);
    assert!(html.contains("id=\"credential-label-wrap\""));
    assert!(html.contains("class=\"field is-invalid\" id=\"credential-label-wrap\""));
    assert!(html.contains("id=\"credential-label\""));
    assert!(html.contains("aria-invalid=\"true\""));
    assert!(html.contains("id=\"credential-label-error\" role=\"alert\""));
    assert!(html.contains("id=\"credential-submit-error\" role=\"alert\""));
    // Sem repetir o mesmo erro em um terceiro aviso no topo da aba.
    assert!(!html.contains("id=\"credential-feedback-error\""));
    assert!(html.contains("Informe um rótulo para a credencial."));

    // Limpar campo inválido remove aria-invalid.
    assert!(app.clear_credential_invalid_field("credential-label"));
    assert!(!app.clear_credential_invalid_field("credential-label"));
    let html_cleared = render_app(&app);
    assert!(!html_cleared.contains("id=\"credential-label-error\""));
}

#[test]
fn pfx_carregado_exibe_badge_escapado_tamanho_kib_e_limpa_ao_remover_ou_logout() {
    let mut app = admin_app();
    app.open_credentials_tab(CredentialsTab::Create);
    app.set_credential_pfx_loaded("cert<script>x</script>.pfx".to_string(), 2_560);
    let html = render_app(&app);
    assert!(html.contains("id=\"credential-pfx-status\""));
    assert!(html.contains("cert&lt;script&gt;x&lt;/script&gt;.pfx"));
    assert!(!html.contains("<script>x</script>"));
    assert!(html.contains("2,5 KiB"));
    assert!(html.contains("id=\"credential-pfx-clear\""));

    // Remover PFX limpa nome e tamanho.
    app.clear_credential_pfx();
    let html_after_clear = render_app(&app);
    assert!(!html_after_clear.contains("id=\"credential-pfx-clear\""));
    assert!(!html_after_clear.contains("cert&lt;script&gt;"));

    // Salvar com sucesso limpa badge e muda para Cofre.
    app.set_credential_pfx_loaded("ok.pfx".to_string(), 1_536);
    app.credentials_loaded(Vec::new());
    app.credential_submitted(
        Some(CredentialMetadata {
            id: "c1".to_string(),
            label: "TJRS E2E".to_string(),
            portal: "tjrs".to_string(),
            has_pfx: true,
            ..CredentialMetadata::default()
        }),
        None,
        None,
    );
    assert_eq!(app.credentials_tab, CredentialsTab::Vault);
    assert!(app.credential_draft.pfx_file_name.is_empty());
    assert_eq!(app.credential_pfx_size_bytes, None);

    // Logout limpa tudo também.
    app.set_credential_pfx_loaded("logout.pfx".to_string(), 2_048);
    app.auth_signed_out(None);
    assert!(app.credential_draft.pfx_file_name.is_empty());
    assert_eq!(app.credential_pfx_size_bytes, None);
    assert_eq!(app.credential_invalid_field, None);
    assert_eq!(app.credentials_tab, CredentialsTab::Vault);
}

#[test]
fn diagnostico_diferencia_simulacao_local_de_ao_vivo_somente_leitura() {
    let mut app = admin_app();
    app.open_credentials_tab(CredentialsTab::Diagnose);

    // Padrão: simulação local (sem consulta externa).
    assert!(app.diagnose_draft.dry_run);
    let html_dry = render_app(&app);
    assert!(html_dry.contains("Simulação"));
    assert!(html_dry.contains("Ao vivo"));
    assert!(html_dry.contains("id=\"diagnose-mode-dry-run\""));
    assert!(html_dry.contains("id=\"diagnose-mode-live\""));
    assert!(html_dry.contains("Simular diagnóstico"));
    assert!(html_dry.contains("Não consulta o portal."));

    // Ao vivo somente leitura (dryRun: false).
    app.diagnose_draft.dry_run = false;
    let html_live = render_app(&app);
    assert!(html_live.contains("Executar diagnóstico ao vivo"));
    assert!(html_live.contains("Só leitura. Não registra ciência nem peticiona."));
    assert!(!html_live.contains("Não consulta o portal."));
}

#[test]
fn regressao_b1_setup_verify_impede_downgrade_silencioso_de_2fa() {
    let mut app = App::default();
    app.navigate(Screen::Acesso);
    app.auth_setup_challenge(atrium_ui::api::SetupChallenge {
        setup_token: "tok-b1".to_string(),
        manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
        otpauth_url: SAMPLE_OTPAUTH.to_string(),
        expires_at_ms: Some(2_000_000_000_000),
        qr_data_url: None,
        demo_preview: false,
    });

    // 1. Clique explícito em "Continuar sem verificação em duas etapas" retorna skip_mfa=true sem grudar no estado.
    let skip_action = app.resolve_setup_verify_submit("", true, 1_700_000_000_000);
    assert_eq!(
        skip_action,
        SetupVerifyAction::Send {
            setup_token: "tok-b1".to_string(),
            code: None,
            skip_mfa: true,
        }
    );
    assert!(!app.auth_form.skip_mfa);

    // 2. Falha subsequente zera skip_mfa mesmo se forçado manualmente.
    app.auth_form.skip_mfa = true;
    app.auth_failed("Erro transitório no servidor");
    assert!(!app.auth_form.skip_mfa);

    // 3. Mesmo com skip_mfa=true residual, enviar código TOTP sempre força skip_mfa=false.
    app.auth_form.skip_mfa = true;
    let totp_action = app.resolve_setup_verify_submit("123456", false, 1_700_000_000_000);
    assert_eq!(
        totp_action,
        SetupVerifyAction::Send {
            setup_token: "tok-b1".to_string(),
            code: Some("123456".to_string()),
            skip_mfa: false,
        }
    );
    assert!(!app.auth_form.skip_mfa);

    // 4. Código vazio sem clique explícito cita o botão "Continuar sem verificação em duas etapas".
    let empty_action = app.resolve_setup_verify_submit("   ", false, 1_700_000_000_000);
    match empty_action {
        SetupVerifyAction::Failed(msg) => {
            assert!(msg.contains("Continuar sem verificação em duas etapas"));
            assert!(!msg.contains("marque a opção"));
        }
        other => panic!("esperado Failed, obtido {other:?}"),
    }
    assert!(!app.auth_form.skip_mfa);

    // 5. auth_signed_in e auth_signed_out também limpam skip_mfa.
    app.auth_form.skip_mfa = true;
    app.auth_signed_in(
        AuthUser {
            username: "admin.sintetico".to_string(),
            role: "master_admin".to_string(),
            ..AuthUser::default()
        },
        None,
    );
    assert!(!app.auth_form.skip_mfa);
    app.auth_form.skip_mfa = true;
    app.auth_signed_out(None);
    assert!(!app.auth_form.skip_mfa);
}

#[test]
fn regressao_i1_i2_i3_i4_e_s1_s2_s3() {
    // I-2: contagem exata de pacotes [[package]] em Cargo.lock confere com NOTICE.md.
    let cargo_lock = include_str!("../../../Cargo.lock");
    let pkg_count = cargo_lock
        .lines()
        .filter(|line| *line == "[[package]]")
        .count();
    let notice = include_str!("../../../NOTICE.md");
    assert!(
        notice.contains(&format!("({pkg_count} pacotes)")),
        "NOTICE.md deve refletir exatamente {pkg_count} pacotes em Cargo.lock"
    );

    // I-3: preservação de QR/inspeção em erro de validação de outro campo.
    assert!(should_preserve_qr_on_credential_error("credential-label"));
    assert!(should_preserve_qr_on_credential_error("credential-oab-uf"));
    assert!(should_preserve_qr_on_credential_error(
        "credential-password"
    ));
    assert!(should_preserve_qr_on_credential_error("credential-portal"));
    assert!(should_preserve_qr_on_credential_error(
        "credential-holder-name"
    ));
    assert!(!should_preserve_qr_on_credential_error("credential-totp"));

    // S-2: clear_missing_factor_pfx_invalid só limpa erro de ausência de fator, nunca base64 inválido.
    let mut app = admin_app();
    app.navigate(Screen::Credenciais);
    app.credential_failed_on_field(
        "credential-pfx",
        "Anexe o certificado A1 ou informe o código do autenticador.",
    );
    assert!(app.clear_missing_factor_pfx_invalid());
    assert_eq!(app.credential_invalid_field, None);

    app.credential_failed_on_field(
        "credential-pfx",
        "O certificado A1 deve estar em base64 (PFX/P12).",
    );
    assert!(!app.clear_missing_factor_pfx_invalid());
    assert_eq!(app.credential_invalid_field, Some("credential-pfx"));

    // S-3: mfa_enroll_panel reutiliza QR SVG pure-Rust inline em Screen::Acesso.
    app.open_account_tab(AccountTab::Account);
    app.mfa_enroll_challenge = Some(atrium_ui::api::MfaEnrollChallenge {
        enroll_token: "ENROLL-TOK-OCULTO".to_string(),
        manual_secret: "JBSWY3DPEHPK3PXP".to_string(),
        otpauth_url: SAMPLE_OTPAUTH.to_string(),
        expires_at_ms: Some(2_000_000_000_000),
        qr_data_url: None,
        is_rotation: false,
    });
    let mfa_html = render_app(&app);
    assert!(mfa_html.contains("id=\"mfa-qr-svg-wrap\""));
    assert!(mfa_html.contains("class=\"qr-svg\""));
    assert!(!mfa_html.contains("ENROLL-TOK-OCULTO"));
    assert!(!mfa_html.contains("<script"));

    // Contratos estáticos de wasm.rs (B-1, I-1, I-4, S-1, S-3).
    let wasm_src = include_str!("../src/wasm.rs");
    let wasm_compact: String = wasm_src.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(!wasm_src.contains("\"auth-skip-mfa\""));
    assert!(!wasm_src.contains("#auth-skip-mfa"));
    assert!(!wasm_src.contains("app.auth_form.skip_mfa"));
    assert!(!wasm_src.contains("\"diagnose-dry-run\""));
    assert!(wasm_src.contains("resolve_setup_verify_submit"));
    assert!(wasm_compact.contains("app.screen == Screen::Credenciais"));
    assert!(wasm_src.contains("replace_deep_link();"));
    assert!(wasm_src.contains("async fn decode_qr_image_blob(blob: web_sys::Blob) -> bool"));
    assert!(wasm_src.contains("if decode_qr_image_blob(blob).await"));
    assert!(wasm_src.contains("bytes.fill(0);"));
    assert!(wasm_compact.contains(
        "if let Some((_, mut prev)) = cell.borrow_mut().replace((name.clone(), encoded))"
    ));
}
