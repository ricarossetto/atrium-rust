//! Testes de propriedades e invariantes de `atrium-ui` Wave 5 no host:
//! - deep-link SPA (`format_deep_link_query` / `parse_deep_link`) para todas as 10 telas
//!   (`Screen::all()` [8] + `Screen::extras()` [2]) e todas as variantes de `AccountTab`,
//!   com rejeição fail-closed sem pânico;
//! - sanitização de `filename` do memorial (`sanitize_memorial_filename`) garantindo
//!   `[a-zA-Z0-9._-]`, sufixo `.html`, ausência de `/`, `\`, `..`, controles e idempotência;
//! - redação em `Debug` dos DTOs Wave 5 (`CredentialAuditEntry`, `QrInspectRequest`,
//!   `QrAccountInfo`, `CalculationMemorialRequest`, `CalculationMemorialResponse`) e
//!   rejeição fail-closed de `ok: false` nos parsers Wave 5.
//!
//! Os 8 testes existentes de `ui_props.rs` permanecem intactos.
//! Somente APIs públicas e dados 100% sintéticos.

use atrium_ui::api::{
    parse_calculation_memorial_response, parse_credential_audit_response,
    parse_qr_inspect_response, sanitize_memorial_filename, CalculationMemorialRequest,
    CalculationMemorialResponse, CredentialAuditEntry, QrAccountInfo, QrInspectRequest,
};
use atrium_ui::state::{format_deep_link_query, parse_deep_link, AccountTab, Screen};
use proptest::prelude::*;
use serde_json::json;

fn all_screens() -> Vec<Screen> {
    Screen::all().into_iter().chain(Screen::extras()).collect()
}

fn arb_text() -> impl Strategy<Value = String> {
    // S-3: inclui strings acima de 120 chars para acionar truncamento de stem em sanitize_memorial_filename.
    proptest::collection::vec(any::<char>(), 0..=220).prop_map(|chars| chars.into_iter().collect())
}

fn arb_secret_marker(prefix: &'static str) -> impl Strategy<Value = String> {
    "[A-Za-z0-9]{10,20}".prop_map(move |s| format!("{prefix}_{s}"))
}

#[test]
fn deep_link_roundtrip_todas_as_telas_e_account_tabs() {
    let screens = all_screens();
    assert_eq!(screens.len(), 10);
    let tabs = [AccountTab::Account, AccountTab::Admin, AccountTab::Backups];

    for screen in screens {
        for tab in tabs {
            let query = format_deep_link_query(screen, tab);
            let parsed = parse_deep_link(&query)
                .unwrap_or_else(|| panic!("falha ao parsear {query} ({screen:?}, {tab:?})"));
            assert_eq!(parsed.screen, screen);
            if screen == Screen::Acesso {
                assert_eq!(parsed.account_tab, Some(tab));
            } else {
                assert_eq!(parsed.account_tab, None);
                // `tab=` em tela diferente de `Acesso` deve falhar fechado.
                let bad = format!("{query}&tab={}", tab.key());
                assert!(
                    parse_deep_link(&bad).is_none(),
                    "tab em tela não-acesso deve ser rejeitado: {bad}"
                );
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn deep_link_fail_closed_query_strings_arbitrarias(
        raw in arb_text(),
        extra_key in "[a-z]{1,8}",
        extra_val in arb_text(),
    ) {
        let _ = parse_deep_link(&raw);

        // Se aceitar, o formato tem de pertencer ao conjunto restrito de telas/abas válidas.
        if let Some(link) = parse_deep_link(&raw) {
            if link.screen != Screen::Acesso {
                prop_assert!(link.account_tab.is_none());
            }
            let expected = format_deep_link_query(
                link.screen,
                link.account_tab.unwrap_or(AccountTab::Account),
            );
            let reparsed = parse_deep_link(&expected)
                .ok_or_else(|| TestCaseError::fail(format!("roundtrip falhou: {expected}")))?;
            prop_assert_eq!(reparsed.screen, link.screen);
        }

        // Parâmetro extra desconhecido ou duplicata sempre falham fechado.
        if extra_key != "screen" && extra_key != "tab" {
            let with_extra = format!("?screen=dashboard&{extra_key}={extra_val}");
            prop_assert!(parse_deep_link(&with_extra).is_none());
        }
        prop_assert!(parse_deep_link("?screen=dashboard&screen=processos").is_none());
        prop_assert!(parse_deep_link("?screen=acesso&tab=admin&tab=backups").is_none());
    }

    #[test]
    fn sanitize_memorial_filename_invariantes_e_idempotencia(raw in arb_text()) {
        let safe = sanitize_memorial_filename(&raw);
        prop_assert!(!safe.is_empty());
        prop_assert!(safe.ends_with(".html"), "deve terminar em .html: {safe:?}");
        prop_assert!(!safe.contains('/'));
        prop_assert!(!safe.contains('\\'));
        prop_assert!(!safe.contains(".."));
        prop_assert!(safe.len() <= 125, "stem excedeu 120 chars: {safe:?}");
        for ch in safe.chars() {
            prop_assert!(
                ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'),
                "caractere inválido {ch:?} em {safe:?}"
            );
            prop_assert!(!ch.is_control());
        }
        // Idempotência.
        prop_assert_eq!(sanitize_memorial_filename(&safe), safe);
    }

    #[test]
    fn wave5_dtos_debug_redige_segredos_e_parsers_fail_closed(
        cred_id in arb_secret_marker("CREDID"),
        actor in arb_secret_marker("ACTOR"),
        detail in arb_secret_marker("DETAIL"),
        qr_secret in arb_secret_marker("QRSEC"),
        masked_acc in arb_secret_marker("ACC"),
        masked_lbl in arb_secret_marker("LBL"),
        titulo in arb_secret_marker("TIT"),
        proc_num in arb_secret_marker("PROC"),
        interessado in arb_secret_marker("INT"),
        html_secret in arb_secret_marker("HTMLBODY"),
        raw_body in arb_text(),
    ) {
        // CredentialAuditEntry
        let audit_entry = CredentialAuditEntry {
            timestamp: "2026-01-15T12:00:00.000Z".to_string(),
            action: "totp.verify".to_string(),
            credential_id: cred_id.clone(),
            portal: "djen".to_string(),
            actor: actor.clone(),
            outcome: "ok".to_string(),
            detail: detail.clone(),
        };
        let audit_dbg = format!("{audit_entry:?}");
        prop_assert!(!audit_dbg.contains(&cred_id));
        prop_assert!(!audit_dbg.contains(&actor));
        prop_assert!(!audit_dbg.contains(&detail));

        // QrInspectRequest
        let qr_req = QrInspectRequest::new(&format!("otpauth://totp/TJRS:a?secret={qr_secret}"))
            .map_err(|e| TestCaseError::fail(format!("QrInspectRequest::new: {e}")))?;
        let qr_req_dbg = format!("{qr_req:?}");
        prop_assert!(!qr_req_dbg.contains(&qr_secret));

        // QrAccountInfo
        let qr_acc = QrAccountInfo {
            index: 0,
            issuer: "TJRS".to_string(),
            account_masked: masked_acc.clone(),
            label_masked: masked_lbl.clone(),
            algorithm: "SHA1".to_string(),
            digits: 6,
            otp_type: "TOTP".to_string(),
            totp_compatible: true,
        };
        let qr_acc_dbg = format!("{qr_acc:?}");
        prop_assert!(!qr_acc_dbg.contains(&masked_acc));
        prop_assert!(!qr_acc_dbg.contains(&masked_lbl));

        // CalculationMemorialRequest
        let mem_req = CalculationMemorialRequest::new(
            "previdenciario",
            &titulo,
            &proc_num,
            &interessado,
            &json!({ "marker": html_secret }).to_string(),
        )
        .map_err(|e| TestCaseError::fail(format!("CalculationMemorialRequest::new: {e}")))?;
        let mem_req_dbg = format!("{mem_req:?}");
        prop_assert!(!mem_req_dbg.contains(&titulo));
        prop_assert!(!mem_req_dbg.contains(&proc_num));
        prop_assert!(!mem_req_dbg.contains(&interessado));
        prop_assert!(!mem_req_dbg.contains(&html_secret));

        // CalculationMemorialResponse
        let mem_resp = CalculationMemorialResponse {
            ok: true,
            kind: "previdenciario".to_string(),
            filename: "../../evil..memorial.html".to_string(),
            content_type: "text/html; charset=utf-8".to_string(),
            sha256: "0123456789abcdef0123456789abcdef".to_string(),
            memorial: json!({ "segredo": detail }),
            html: format!("<!DOCTYPE html><html><body>{html_secret}</body></html>"),
        };
        let mem_resp_dbg = format!("{mem_resp:?}");
        prop_assert!(!mem_resp_dbg.contains(&html_secret));
        prop_assert!(!mem_resp_dbg.contains(&detail));
        prop_assert!(!mem_resp_dbg.contains(".."));

        // Parsers Wave 5 nunca panicam em texto arbitrário.
        let _ = parse_calculation_memorial_response(&raw_body);
        let _ = parse_qr_inspect_response(&raw_body);
        let _ = parse_credential_audit_response(&raw_body);

        // E sempre rejeitam `ok: false` mesmo com todos os demais campos válidos.
        let mem_false = json!({
            "ok": false,
            "kind": "previdenciario",
            "filename": "ok.html",
            "html": "<html></html>"
        })
        .to_string();
        prop_assert!(parse_calculation_memorial_response(&mem_false).is_err());

        let qr_false = json!({
            "ok": false,
            "format": "otpauth-migration",
            "count": 1,
            "accounts": [{
                "index": 0,
                "issuer": "TJRS",
                "accountMasked": "al***@exemplo.invalid",
                "labelMasked": "TJRS:al***@exemplo.invalid",
                "algorithm": "SHA1",
                "digits": 6,
                "otpType": "TOTP",
                "totpCompatible": true
            }]
        })
        .to_string();
        prop_assert!(parse_qr_inspect_response(&qr_false).is_err());

        let audit_false = json!({
            "ok": false,
            "workspaceId": "ws-alpha",
            "total": 1,
            "entries": [{
                "timestamp": "2026-01-15T12:00:00.000Z",
                "action": "totp.verify",
                "credentialId": "c1",
                "portal": "djen",
                "actor": "a1",
                "outcome": "ok",
                "detail": "d1"
            }]
        })
        .to_string();
        prop_assert!(parse_credential_audit_response(&audit_false).is_err());
    }
}

#[test]
fn sanitize_memorial_filename_trunca_stem_acima_de_120_chars() {
    let long_input = format!("{}.html", "m".repeat(200));
    let safe = sanitize_memorial_filename(&long_input);
    assert!(safe.ends_with(".html"));
    assert_eq!(safe.len(), 125); // 120 chars + ".html"
    assert_eq!(sanitize_memorial_filename(&safe), safe);
}
