//! Testes de propriedades e invariantes de `atrium-judicial`.
//!
//! Parsers e normalizadores públicos (CNJ, datas, texto/HTML, DJEN, DataJud,
//! eproc, Domicílio, PJe e mascaramento) recebem entradas arbitrárias e nunca
//! podem entrar em pânico. A guarda PJe é default-deny para POST desconhecido
//! mutante e aceita GET permitido. Somente dados sintéticos, sem rede.

use atrium_judicial::cnj::{
    clean_cnj, compute_check_digits, court_from_cnj, describe_cnj, format_cnj, is_valid_cnj,
    segment_info, suggest_cnj_correction,
};
use atrium_judicial::datajud::{
    classify_datajud_failure, datajud_filed_at, extract_public_key_from_wiki_html,
    group_datajud_queries, normalize_api_key, normalize_datajud_alias, normalize_datajud_datetime,
    parse_datajud_record, parse_datajud_search_response,
};
use atrium_judicial::dates::{
    br_datetime_to_iso, derive_publication_date, find_br_dates, normalize_datetime_to_iso,
    scan_br_date, DateOnly,
};
use atrium_judicial::djen::{
    format_djen_lawyers, merge_djen_lawyers, normalize_capture_error_message,
    normalize_djen_capture_errors_queue, normalize_djen_identity, parse_djen_item,
    parse_djen_response, publication_matches_term_oab, summarize_djen_capture_errors,
    term_key_for_capture_errors, valid_djen_item,
};
use atrium_judicial::domicilio::{
    extract_domicilio_items, map_domicilio_portal_item, normalize_domicilio_batch,
    normalize_domicilio_comunicacao, normalize_domicilio_sync_state, parse_domicilio_central_html,
    parse_domicilio_central_response, parse_domicilio_listing_response,
    summarize_domicilio_intimation,
};
use atrium_judicial::eproc::{
    detect_eproc_captcha, extract_eproc_access_key, extract_process_secrecy, get_eproc_portal,
    normalize_eproc_portal_id, parse_eproc_case_details, parse_eproc_parties,
    parse_eproc_public_key_form, portals_for_cnj,
};
use atrium_judicial::error::{redact_secrets, sanitize_error_message};
use atrium_judicial::pje::{
    assert_safe_pje_control, assert_trusted_pje_target, classify_pje_request,
    find_pje_mutation_tokens, find_pje_read_only_tokens, get_allowed_pje_origins,
    get_pje_portal_by_id, normalize_pje_action_text, parse_pje_situation_list,
    sanitize_pje_url_for_telemetry, PjeRequestInput, PJE_CONFIRMED_PORTALS,
};
use atrium_judicial::secrecy::{
    looks_like_secrecy_signal, mask_document_for_secrecy, mask_name_for_secrecy,
};
use atrium_judicial::text::{
    clean_html_fragment, collapse_whitespace, decode_html_entities, digits_only, folded_chars,
    html_to_text, looks_like_html, normalize_identity_text, remove_tagged_blocks,
    strip_accents_char, truncate_chars,
};
use proptest::prelude::*;
use serde_json::{json, Map, Value};

fn arb_text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..=96).prop_map(|chars| chars.into_iter().collect())
}

fn arb_json() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|value| json!(value)),
        arb_text().prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 32, 5, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..5).prop_map(Value::Array),
            proptest::collection::vec((arb_text(), inner), 0..5)
                .prop_map(|pairs| Value::Object(pairs.into_iter().collect::<Map<String, Value>>())),
        ]
    })
}

fn first_portal() -> &'static atrium_judicial::pje::PjePortal {
    PJE_CONFIRMED_PORTALS
        .first()
        .expect("há ao menos um portal PJe confirmado")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn parsers_judiciais_nunca_panicam(
        text in arb_text(),
        other in arb_text(),
        value in arb_json(),
    ) {
        // Texto/HTML.
        let _ = digits_only(&text);
        let _ = collapse_whitespace(&text, 40);
        let _ = truncate_chars(&text, 20);
        let _ = strip_accents_char(text.chars().next().unwrap_or('a'));
        let _ = normalize_identity_text(&text);
        let _ = folded_chars(&text);
        let _ = decode_html_entities(&text);
        if looks_like_html(&text) {
            let _ = html_to_text(&text);
        }
        let _ = remove_tagged_blocks(&text, &["script", "style"]);
        let _ = clean_html_fragment(&text);

        // CNJ.
        let _ = clean_cnj(&text);
        let formatted = format_cnj(&text);
        prop_assert_eq!(clean_cnj(&formatted), clean_cnj(&text));
        let _ = compute_check_digits(&text);
        let _ = is_valid_cnj(&text);
        let _ = suggest_cnj_correction(&text);
        let _ = describe_cnj(&text);
        let _ = court_from_cnj(&text);
        let _ = segment_info(&text);
        if let Some(info) = describe_cnj(&text) {
            prop_assert!(info.unmasked.chars().all(|c| c.is_ascii_digit()));
            prop_assert_eq!(info.unmasked.len(), 20);
        }

        // Datas.
        let _ = scan_br_date(&text);
        let _ = find_br_dates(&text);
        let _ = br_datetime_to_iso(&text);
        let _ = normalize_datetime_to_iso(&text);
        let _ = derive_publication_date(&text);
        let _ = DateOnly::parse_any(&text);
        let _ = DateOnly::parse_iso(&text);
        let _ = DateOnly::parse_br(&text);

        // DJEN.
        let _ = normalize_djen_identity(&text);
        let _ = valid_djen_item(&value);
        let _ = parse_djen_item(&value);
        let _ = parse_djen_response(&value);
        let _ = format_djen_lawyers(&[]);
        let _ = merge_djen_lawyers(&[], &[]);
        let _ = publication_matches_term_oab(&[], &text, &other, &text);
        let _ = normalize_capture_error_message(&text, 40);
        let _ = term_key_for_capture_errors(&value);
        let _ = normalize_djen_capture_errors_queue(Some(&value));
        let _ = summarize_djen_capture_errors(Some(&value));

        // DataJud.
        let _ = normalize_datajud_alias(&text);
        let _ = normalize_api_key(&text);
        let _ = extract_public_key_from_wiki_html(&text);
        let _ = normalize_datajud_datetime(&text);
        let _ = datajud_filed_at(&text);
        let _ = parse_datajud_record(&value, Some(&text));
        let _ = parse_datajud_search_response(&value, Some(&text));
        let _ = group_datajud_queries(&[text.clone(), other.clone()], 10);
        let _ = classify_datajud_failure(&text);

        // eproc.
        let _ = normalize_eproc_portal_id(&text);
        let _ = get_eproc_portal(&text);
        let _ = portals_for_cnj(&text);
        let _ = detect_eproc_captcha(&text);
        let _ = parse_eproc_public_key_form(&text, &other);
        let _ = extract_process_secrecy(&text);
        let _ = extract_eproc_access_key(&text);
        let _ = parse_eproc_case_details(&text);
        let _ = parse_eproc_parties(&text);

        // Domicílio.
        let _ = normalize_domicilio_comunicacao(&value, &other);
        let _ = normalize_domicilio_batch(&[value.clone(), Value::Null], &other);
        let _ = normalize_domicilio_sync_state(Some(&value));
        let _ = parse_domicilio_listing_response(&value, 1);
        let _ = parse_domicilio_central_response(&value, 1);
        let _ = parse_domicilio_central_html(&text);
        let _ = extract_domicilio_items(&value);
        let _ = map_domicilio_portal_item(&value);
        if let Some(item) = normalize_domicilio_comunicacao(&value, "2026-01-01T00:00:00.000Z") {
            let _ = summarize_domicilio_intimation(&item);
        }

        // PJe (guarda somente leitura).
        let portal = first_portal();
        let input = PjeRequestInput {
            method: &text,
            url: &text,
            body: &other,
            portal: Some(portal),
            resource_type: &other,
            allow_local_helper: true,
        };
        let _ = classify_pje_request(&input);
        let _ = assert_trusted_pje_target(&text, &other, portal);
        let _ = assert_safe_pje_control(&text, &other, &text, portal);
        let _ = normalize_pje_action_text(&text);
        let _ = find_pje_mutation_tokens(&text);
        let _ = find_pje_read_only_tokens(&text);
        let _ = sanitize_pje_url_for_telemetry(&text);
        let _ = parse_pje_situation_list(&text, Some(&["Ativo", "Baixado"]));
        let _ = get_pje_portal_by_id(&text);
        let _ = get_allowed_pje_origins(portal);

        // Mascaramento e erros.
        let _ = looks_like_secrecy_signal(&text);
        let _ = mask_name_for_secrecy(&text);
        let _ = mask_document_for_secrecy(&text);
        let _ = redact_secrets(&text, &[other.as_str()]);
        let _ = sanitize_error_message(&text, &[other.as_str()]);
    }
}

#[test]
fn guarda_pje_default_deny_para_post_desconhecido_e_get_permitido() {
    let portal = first_portal();
    let origin = get_allowed_pje_origins(portal)
        .into_iter()
        .next()
        .expect("origem permitida do portal");

    // GET em origem confiável é leitura permitida.
    let get = classify_pje_request(&PjeRequestInput {
        method: "GET",
        url: &format!("{origin}/consulta/publica"),
        body: "",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    assert!(get.allowed, "GET confiável deveria ser aceito: {get:?}");
    assert_eq!(get.reason, "read_only");

    // POST desconhecido, sem marcadores de leitura: default-deny.
    let unknown_post = classify_pje_request(&PjeRequestInput {
        method: "POST",
        url: &format!("{origin}/painel/acao-desconhecida"),
        body: "campo=valor",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    assert!(
        !unknown_post.allowed,
        "POST desconhecido não pode ser aceito: {unknown_post:?}"
    );
    assert_eq!(unknown_post.reason, "blocked_unknown_mutation_risk");

    // POST com token mutante é bloqueado explicitamente.
    let mutation_post = classify_pje_request(&PjeRequestInput {
        method: "POST",
        url: &format!("{origin}/painel"),
        body: "acao=excluir&id=1",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    assert!(!mutation_post.allowed);
    assert_eq!(mutation_post.reason, "blocked_mutation");
    assert!(!mutation_post.matched.is_empty());

    // Método fora da allowlist e origem não confiável são recusados.
    let put = classify_pje_request(&PjeRequestInput {
        method: "PUT",
        url: &format!("{origin}/consulta"),
        body: "",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    assert!(!put.allowed);
    assert_eq!(put.reason, "blocked_method");

    let evil = classify_pje_request(&PjeRequestInput {
        method: "GET",
        url: "https://exemplo.invalido.jus.br/consulta",
        body: "",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: false,
    });
    assert!(!evil.allowed);
    assert_eq!(evil.reason, "blocked_untrusted_origin");

    // Helper local só é aceito com a flag explícita.
    let helper = classify_pje_request(&PjeRequestInput {
        method: "GET",
        url: "http://127.0.0.1:8800/pjeoffice/status",
        body: "",
        portal: None,
        resource_type: "document",
        allow_local_helper: false,
    });
    assert!(!helper.allowed);
    assert_eq!(helper.reason, "blocked_local_helper_identity");
    let helper_allowed = classify_pje_request(&PjeRequestInput {
        method: "GET",
        url: "http://127.0.0.1:8800/pjeoffice/status",
        body: "",
        portal: None,
        resource_type: "document",
        allow_local_helper: true,
    });
    assert!(helper_allowed.allowed);
    assert_eq!(helper_allowed.reason, "local_helper");
}

#[test]
fn domicilio_nunca_converte_ciencia_em_prazo() {
    let raw = json!({
        "numeroComunicacao": 10,
        "dataFinalCiencia": "2026-02-10",
        "prazo": "2026-02-20",
        "tipoComunicacao": "Intimação",
        "texto": "<p>Olá &amp; mundo</p>",
    });
    let item = normalize_domicilio_comunicacao(&raw, "2026-01-05T00:00:00.000Z")
        .expect("comunicação normalizada");
    assert_eq!(item.notice_deadline_at.as_deref(), Some("2026-02-10"));
    assert_eq!(
        item.source_reported_deadline_at.as_deref(),
        Some("2026-02-20")
    );
    assert_eq!(
        item.source_reported_deadline_source.as_deref(),
        Some("domicilio")
    );
    let serialized = serde_json::to_value(&item).expect("serializa");
    assert!(serialized.get("deadline").is_none());
    assert!(serialized.get("fatalDeadline").is_none());

    // Só `dataFinalCiencia`: vira referência de ciência, nunca prazo.
    let only_notice = normalize_domicilio_comunicacao(
        &json!({ "numeroComunicacao": 11, "dataFinalCiencia": "2026-02-10" }),
        "",
    )
    .expect("comunicação sem prazo");
    assert_eq!(
        only_notice.notice_deadline_at.as_deref(),
        Some("2026-02-10")
    );
    assert_eq!(only_notice.source_reported_deadline_at, None);
    let serialized = serde_json::to_value(&only_notice).expect("serializa");
    assert!(serialized.get("deadline").is_none());
    assert!(serialized.get("fatalDeadline").is_none());

    // Só `prazo` (sem `dataFinalCiencia`): vira referência da fonte e não
    // inventa `noticeDeadlineAt`.
    let only_deadline = normalize_domicilio_comunicacao(
        &json!({ "numeroComunicacao": 12, "prazo": "2026-02-20" }),
        "",
    )
    .expect("comunicação com prazo");
    assert_eq!(
        only_deadline.source_reported_deadline_at.as_deref(),
        Some("2026-02-20")
    );
    assert_eq!(only_deadline.notice_deadline_at, None);
    let serialized = serde_json::to_value(&only_deadline).expect("serializa");
    assert!(serialized.get("deadline").is_none());

    // Lote com JSON arbitrário nunca panica e conta honestamente.
    let batch = normalize_domicilio_batch(
        &[raw, Value::Null, json!([1, 2, 3])],
        "2026-01-05T00:00:00.000Z",
    );
    assert_eq!(batch.resumo.recebidas, 3);
    assert_eq!(batch.resumo.normalizadas, 1);
    assert_eq!(batch.resumo.ignoradas, 2);
}

#[test]
fn mascaramento_de_segredo_nao_preserva_nome_bruto() {
    let masked = mask_name_for_secrecy("Nome Protegido");
    assert_eq!(masked, "N*** P***");
    assert!(!masked.contains("Nome"));
    assert!(!masked.contains("Protegido"));
    assert_eq!(mask_document_for_secrecy("123.456.789-00"), "***8900");
    assert_eq!(mask_document_for_secrecy(""), "");

    assert!(looks_like_secrecy_signal("Segredo de Justiça"));
    assert!(looks_like_secrecy_signal("Nível de sigilo: 2"));
    assert!(!looks_like_secrecy_signal("Sem Sigilo (Nível 0)"));
    assert!(!looks_like_secrecy_signal("Processo não sigiloso"));
    assert!(!looks_like_secrecy_signal(""));
}
