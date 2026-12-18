//! Testes de integração com fixtures 100% sintéticas em `tests/fixtures`.
//!
//! Nenhum teste acessa rede ou portal: os transportes são implementações
//! sintéticas em memória. Os dados usam apenas Advogada/Advogado Teste,
//! Cliente Teste, teste@example.test, OAB/RS 000000 e CNJs fictícios válidos.

use std::cell::RefCell;

use atrium_judicial::{
    cnj, datajud, dates, djen, domicilio, eproc, http, identities, pje, secrecy, text,
};
use serde_json::{json, Value};

const DJEN_PAGE: &str = include_str!("fixtures/djen_page.json");
const DJEN_ERRORS: &str = include_str!("fixtures/djen_capture_errors.json");
const DATAJUD_SEARCH: &str = include_str!("fixtures/datajud_search.json");
const EPROC_FORM: &str = include_str!("fixtures/eproc_key_form.html");
const EPROC_CAPTCHA_IMAGE: &str = include_str!("fixtures/eproc_key_form_captcha_image.html");
const EPROC_CAPTCHA_TURNSTILE: &str = include_str!("fixtures/eproc_key_form_turnstile.html");
const EPROC_SUCCESS: &str = include_str!("fixtures/eproc_key_success.html");
const EPROC_MISMATCH: &str = include_str!("fixtures/eproc_key_cnj_mismatch.html");
const EPROC_RESTRICTED: &str = include_str!("fixtures/eproc_key_restricted.html");
const DOMICILIO_COMUNICACOES: &str = include_str!("fixtures/domicilio_comunicacoes.json");
const DOMICILIO_CENTRAL_PAGE: &str = include_str!("fixtures/domicilio_central_page.json");
const DOMICILIO_CENTRAL_HTML: &str = include_str!("fixtures/domicilio_central.html");
const DOMICILIO_SYNC: &str = include_str!("fixtures/domicilio_sync_state.json");
const PJE_INVENTORY: &str = include_str!("fixtures/pje_inventory.json");

const CNJ_TJRS: &str = "0001234-18.2024.8.21.0001";
const CNJ_EPROC: &str = "5000001-79.2026.8.21.0016";
const CNJ_EPROC_DIGITS: &str = "50000017920268210016";
const CHAVE_SINTETICA: &str = "CHAVE-SINTETICA-TESTE-0001";

fn json_fixture(texto: &str) -> Value {
    serde_json::from_str(texto).expect("fixture JSON sintética válida")
}

#[test]
fn djen_fixture_parser_identidades_e_fila() {
    let payload = json_fixture(DJEN_PAGE);
    let pagina = djen::parse_djen_response(&payload).expect("página DJEN válida");
    assert_eq!(pagina.announced_count, 2);
    assert_eq!(pagina.items.len(), 2);
    assert_eq!(pagina.skipped_invalid, 0);

    let primeira = &pagina.items[0];
    assert_eq!(primeira.external_id, "djen:910101");
    assert_eq!(primeira.process, CNJ_TJRS);
    assert_eq!(primeira.title, "Intimação · Despacho");
    assert_eq!(primeira.text, "Fica a parte intimada & consulte os autos.");
    assert!(primeira.has_html);
    assert!(primeira
        .raw_html
        .as_deref()
        .expect("HTML preservado")
        .contains("<script>"));
    assert_eq!(primeira.available_at, "2024-03-28");
    assert_eq!(primeira.published_at, "2024-04-01");
    assert!(primeira.publication_derivation.shifted);
    assert_eq!(primeira.recipients.len(), 2);
    assert_eq!(primeira.recipient_names, "Advogada Teste · Cliente Teste");
    assert_eq!(primeira.publication_lawyers.len(), 2);
    assert_eq!(
        primeira.lawyers,
        "Advogada Teste (OAB/RS 000000) · Advogado Teste (OAB/RS 000001)"
    );
    assert!(primeira.certificate_url.is_some());
    assert_eq!(
        primeira.official_link.as_deref(),
        Some("https://www.tjrs.jus.br/processos/910101")
    );

    let segunda = &pagina.items[1];
    assert_eq!(segunda.external_id, "djen:910102");
    assert_eq!(segunda.process, "0031337-74.2021.8.07.0042");
    assert!(segunda.official_link.is_none(), "http fica fora do acervo");
    assert_eq!(segunda.published_at, "2024-04-01");

    // A comunicação normalizada é elegível na identidade oficial (fonte DJEN).
    let valor = serde_json::to_value(primeira).expect("serializa comunicação");
    let identidade = identities::compute_intimation_identity(&valor);
    assert_eq!(identidade.source, "djen");
    assert!(identidade.eligible);
    assert!(identidade.matchable);
    assert_eq!(identidade.cnj, "00012341820248210001");

    // Fila de falhas do fixture: ordenada e com filtro de escopo privado.
    let fila_raw = json_fixture(DJEN_ERRORS);
    let fila = djen::normalize_djen_capture_errors_queue(Some(&fila_raw));
    assert_eq!(fila.terms.len(), 2);
    assert_eq!(fila.terms[0].term_id, "term-a");
    let termos = vec![
        json!({"id": "term-private", "scope": "private", "privateOwnerUserId": "usr-1"}),
        json!({"id": "term-a", "scope": "office"}),
    ];
    let dona = identities::SessionIdentity {
        id: Some("usr-1".to_string()),
        user_id: None,
        username: None,
    };
    let vista_dona = djen::filter_capture_errors_for_session(Some(&fila_raw), &dona, &termos);
    assert_eq!(vista_dona.terms.len(), 2);
    let outra = identities::SessionIdentity {
        id: Some("usr-2".to_string()),
        user_id: None,
        username: None,
    };
    let vista_outra = djen::filter_capture_errors_for_session(Some(&fila_raw), &outra, &termos);
    assert_eq!(vista_outra.terms.len(), 1);
    assert_eq!(vista_outra.terms[0].term_id, "term-a");
}

#[test]
fn datajud_fixture_parser_processo_e_restricao() {
    let payload = json_fixture(DATAJUD_SEARCH);
    let resultado =
        datajud::parse_datajud_search_response(&payload, None).expect("resposta DataJud válida");
    assert_eq!(resultado.shards_failed, 0);
    assert_eq!(
        resultado.restricted, 1,
        "nivelSigilo > 0 não entra no acervo"
    );
    assert_eq!(resultado.skipped_invalid, 0);
    assert_eq!(resultado.hits.len(), 1);

    let processo = &resultado.hits[0];
    assert_eq!(processo.number, CNJ_TJRS);
    assert_eq!(processo.alias.as_deref(), Some("tjrs"));
    assert_eq!(
        processo.court.as_deref(),
        Some("TJRS · 1º grau · 1ª Vara Cível de Cidade Teste")
    );
    assert_eq!(
        processo.action_class.as_deref(),
        Some("Procedimento Comum Cível")
    );
    assert_eq!(
        processo.subject.as_deref(),
        Some("Obrigação de fazer · Consumidor")
    );
    assert_eq!(processo.filed_at.as_deref(), Some("2024-02-10"));
    assert_eq!(processo.movements.len(), 2);
    assert_eq!(processo.movements[0].name, "Juntada de petição");
    assert_eq!(
        processo.movements[0].at.as_deref(),
        Some("2024-03-04T12:00:00.000Z")
    );
    assert_eq!(
        processo.last_movement.as_deref(),
        Some("Juntada de petição")
    );
    assert_eq!(processo.parties.len(), 2);
    assert_eq!(processo.parties[0].name, "Cliente Teste");
    assert_eq!(
        processo.parties[0].lawyers[0].oab.as_deref(),
        Some("000000")
    );
    assert_eq!(processo.parties[0].lawyers[0].uf.as_deref(), Some("RS"));
    assert_eq!(processo.secrecy_level, 0);
}

struct ClienteSintetico {
    respostas: Vec<http::HttpResponse>,
    chamadas: RefCell<Vec<http::HttpRequest>>,
}

impl http::HttpClient for ClienteSintetico {
    fn execute(
        &self,
        request: &http::HttpRequest,
    ) -> Result<http::HttpResponse, http::TransportError> {
        self.chamadas.borrow_mut().push(request.clone());
        let indice = self.chamadas.borrow().len() - 1;
        self.respostas.get(indice).cloned().ok_or_else(|| {
            http::TransportError::new(
                http::TransportErrorCode::NetworkError,
                "transporte sintético sem resposta",
            )
        })
    }

    fn transport_id(&self) -> &str {
        "sintetico-memoria"
    }
}

#[test]
fn eproc_fixtures_formulario_fluxo_e_erros() {
    let portal = eproc::get_eproc_portal("tjrs-eproc-1g").expect("portal conhecido");
    let form = eproc::parse_eproc_public_key_form(EPROC_FORM, portal.base_url)
        .expect("formulário reconhecido");
    assert_eq!(form.process_field, "txtNumProcesso");
    assert_eq!(form.key_field, "txtNumChaveDocumento");
    assert_eq!(form.field("hdnInfraCaptcha"), Some("0"));
    assert_eq!(
        eproc::detect_eproc_captcha(EPROC_CAPTCHA_IMAGE),
        Some(eproc::CaptchaType::Image)
    );
    assert_eq!(
        eproc::detect_eproc_captcha(EPROC_CAPTCHA_TURNSTILE),
        Some(eproc::CaptchaType::Turnstile)
    );
    assert_eq!(eproc::detect_eproc_captcha(EPROC_FORM), None);

    let ok = eproc::interpret_eproc_key_search_response(EPROC_SUCCESS, CNJ_EPROC, 200)
        .expect("consulta pública confirmada");
    assert_eq!(ok.cnj, CNJ_EPROC_DIGITS);
    assert_eq!(ok.metadata.action_class, "PROCEDIMENTO COMUM CÍVEL");
    assert_eq!(ok.metadata.secrecy_level, 0);
    assert_eq!(ok.parties.len(), 4);
    assert_eq!(ok.parties[1].oab.as_deref(), Some("RS000000"));
    assert_eq!(
        ok.movements.iter().map(|m| m.sequence).collect::<Vec<_>>(),
        vec![3, 2, 1]
    );
    assert_eq!(ok.documents.len(), 3);

    let divergente = eproc::interpret_eproc_key_search_response(EPROC_MISMATCH, CNJ_EPROC, 200)
        .expect_err("CNJ divergente não é sucesso");
    assert_eq!(
        divergente.reason,
        eproc::EprocSearchFailureReason::ParseError
    );
    assert!(divergente.error.contains("divergente"));
    let restrito = eproc::interpret_eproc_key_search_response(EPROC_RESTRICTED, CNJ_EPROC, 200)
        .expect_err("documento restrito não é sucesso");
    assert_eq!(
        restrito.reason,
        eproc::EprocSearchFailureReason::DocumentRestricted
    );

    let cliente = ClienteSintetico {
        respostas: vec![
            http::HttpResponse::new(200, EPROC_FORM),
            http::HttpResponse::new(200, EPROC_SUCCESS),
        ],
        chamadas: RefCell::new(Vec::new()),
    };
    let resultado = eproc::search_eproc_public_key(
        &cliente,
        "tjrs-eproc-1g",
        CNJ_EPROC,
        CHAVE_SINTETICA,
        "2026-09-18T12:00:00.000Z",
    )
    .expect("fluxo completo sintético");
    assert_eq!(resultado.cnj, CNJ_EPROC_DIGITS);
    assert_eq!(resultado.source, eproc::EPROC_PUBLIC_SEARCH_SOURCE);
    assert_eq!(resultado.provenance.transport, "sintetico-memoria");
    assert!(resultado.provenance.validation.cnj_matched);
    assert_eq!(cliente.chamadas.borrow().len(), 2);
    assert_eq!(cliente.chamadas.borrow()[0].method, http::HttpMethod::Get);
    assert_eq!(cliente.chamadas.borrow()[1].method, http::HttpMethod::Post);
    let serializado = serde_json::to_string(&resultado).expect("serializa resultado");
    assert!(!serializado.contains(CHAVE_SINTETICA));

    // CAPTCHA encerra sem POST.
    let captcha = ClienteSintetico {
        respostas: vec![http::HttpResponse::new(200, EPROC_CAPTCHA_IMAGE)],
        chamadas: RefCell::new(Vec::new()),
    };
    let falha = eproc::search_eproc_public_key(
        &captcha,
        "tjrs-eproc-1g",
        CNJ_EPROC,
        CHAVE_SINTETICA,
        "2026-09-18T12:00:00.000Z",
    )
    .expect_err("captcha encerra consulta");
    assert_eq!(
        falha.reason,
        eproc::EprocSearchFailureReason::CaptchaRequired
    );
    assert_eq!(falha.captcha_type, Some(eproc::CaptchaType::Image));
    assert_eq!(captcha.chamadas.borrow().len(), 1);
}

#[test]
fn domicilio_fixtures_lista_central_html_e_janela() {
    let payload = json_fixture(DOMICILIO_COMUNICACOES);
    let pagina = domicilio::parse_domicilio_listing_response(&payload, 0)
        .expect("listagem sintética reconhecida");
    assert_eq!(pagina.items.len(), 2);
    assert_eq!(pagina.info.page, 0);
    assert_eq!(pagina.info.total_pages, Some(1));
    assert_eq!(pagina.info.total_elements, Some(2));
    assert!(pagina.info.last);

    let lote = domicilio::normalize_domicilio_batch(&pagina.items, "2026-09-18T12:00:00.000Z");
    assert_eq!(lote.intimations.len(), 2);
    assert_eq!(lote.resumo.normalizadas, 2);
    assert_eq!(lote.resumo.com_referencia_de_prazo, 1);
    assert_eq!(lote.resumo.com_referencia_de_ciencia, 2);
    assert_eq!(lote.resumo.urgentes, 1);

    let primeira = &lote.intimations[0];
    assert_eq!(primeira.external_id, "domicilio:DOM-9001");
    assert_eq!(primeira.process, CNJ_TJRS);
    assert_eq!(primeira.disponibilizado_em.as_deref(), Some("2026-09-18"));
    assert_eq!(
        primeira.source_reported_deadline_at.as_deref(),
        Some("2026-09-30")
    );
    assert_eq!(
        primeira.source_reported_deadline_source.as_deref(),
        Some("domicilio")
    );
    assert_eq!(primeira.notice_deadline_at.as_deref(), Some("2026-09-25"));
    assert_eq!(primeira.treatment_status, "untreated");
    assert!(!primeira.domicilio_meta.ciente);
    assert_eq!(
        primeira.source_documents.as_deref(),
        Some(&["https://docs.exemplo.test/intimacao-sintetica.pdf".to_string()][..])
    );
    assert_eq!(
        primeira
            .publication_lawyers
            .as_ref()
            .expect("advogados")
            .len(),
        1
    );
    let valor = serde_json::to_value(primeira).expect("serializa intimação");
    assert!(valor.get("deadline").is_none());
    assert!(valor.get("fatalDeadline").is_none());
    assert!(valor["fullText"]
        .as_str()
        .expect("fullText")
        .contains("Intimação sintética"));
    assert!(!valor["fullText"]
        .as_str()
        .expect("fullText")
        .contains("ignorar()"));
    let identidade = identities::compute_intimation_identity(&valor);
    assert_eq!(identidade.source, "domicilio");
    assert!(identidade.eligible);
    assert_eq!(identidade.data_iso.as_deref(), Some("2026-09-18"));

    let segunda = &lote.intimations[1];
    assert_eq!(segunda.external_id, "domicilio:DOM-9002");
    assert!(segunda.source_reported_deadline_at.is_none());
    assert!(segunda.source_reported_deadline_source.is_none());
    assert!(segunda.domicilio_meta.ciente, "ciência é estado da fonte");
    assert_eq!(segunda.notice_deadline_at.as_deref(), Some("2026-09-26"));
    assert!(segunda.domicilio_meta.urgente);

    // Resposta da Central -> mapeamento -> normalização (mesmas regras).
    let central_payload = json_fixture(DOMICILIO_CENTRAL_PAGE);
    let central = domicilio::parse_domicilio_central_response(&central_payload, 0)
        .expect("resposta da Central reconhecida");
    assert_eq!(central.items.len(), 1);
    assert_eq!(central.total, Some(1));
    assert!(!central.has_next);
    let mapeado = domicilio::map_domicilio_portal_item(&central.items[0]);
    let item_central =
        domicilio::normalize_domicilio_comunicacao(&mapeado, "2026-09-18T12:00:00.000Z")
            .expect("item da Central normalizado");
    assert_eq!(item_central.external_id, "domicilio:DOM-CENTRAL-1");
    assert_eq!(item_central.process, CNJ_TJRS);
    assert_eq!(
        item_central.source_reported_deadline_at.as_deref(),
        Some("2026-09-30")
    );
    assert_eq!(
        item_central.source_reported_deadline_source.as_deref(),
        Some("domicilio")
    );
    assert_eq!(
        item_central.notice_deadline_at.as_deref(),
        Some("2026-09-25")
    );

    // HTML Spring da Central: formulário/campos/marcadores sem executar nada.
    let html = domicilio::parse_domicilio_central_html(DOMICILIO_CENTRAL_HTML);
    assert!(html.has_central_marker);
    assert!(!html.suggests_auth);
    assert!(!html.suggests_captcha);
    assert_eq!(html.forms.len(), 1);
    assert_eq!(
        html.forms[0].action.as_deref(),
        Some("/central-comunicacoes/buscar")
    );
    assert!(html.forms[0]
        .fields
        .iter()
        .any(|(nome, valor)| nome == "_csrf" && valor == "csrf-sintetico-0001"));
    assert_eq!(html.api_paths, vec!["/api/v1/comunicacao"]);

    // Marcador durável de janela (7 dias na primeira, 2 depois; sem PII).
    let sync_raw = json_fixture(DOMICILIO_SYNC);
    let sync = domicilio::normalize_domicilio_sync_state(Some(&sync_raw));
    assert_eq!(sync.captures, 2);
    assert_eq!(
        sync.first_captured_at.as_deref(),
        Some("2026-09-21T12:00:00.000Z")
    );
    let now = dates::DateOnly::new(2026, 9, 21).expect("data válida");
    let rotina = domicilio::compute_domicilio_window(&sync, now);
    assert_eq!(rotina.days, 2);
    assert_eq!(rotina.data_inicio, "2026-09-20");
    assert_eq!(rotina.data_fim, "2026-09-21");
    let primeira_janela = domicilio::capture_window(now, true);
    assert_eq!(primeira_janela.days, 7);
    assert_eq!(primeira_janela.data_inicio, "2026-09-15");
    assert!(!serde_json::to_string(&sync)
        .expect("serializa estado")
        .contains("Advogada"));
}

#[test]
fn pje_fixture_inventario_projecao_e_guarda() {
    let inventory = json_fixture(PJE_INVENTORY);
    let agora = "2026-10-03T12:00:00.000Z";
    let comunicacoes = pje::build_pje_communications(&inventory, "ws-teste", agora);
    assert_eq!(comunicacoes.len(), 2);
    assert_eq!(comunicacoes[0].id, "pje:ws-teste:pje-tjmt-2g:id:90000001");
    assert_eq!(comunicacoes[0].source_reported_at, "2026-09-30");
    assert_eq!(comunicacoes[0].source_reported_deadline_at, "2026-10-10");
    assert_eq!(comunicacoes[0].deadline_source.as_deref(), Some("pje"));
    assert_eq!(comunicacoes[0].status, "new");
    assert_eq!(comunicacoes[1].kind, "Despacho");

    let projecoes = pje::project_pje_communications_to_intimations(&comunicacoes, agora);
    assert_eq!(projecoes.len(), 2);
    let item = &projecoes[0];
    assert_eq!(item.external_id, "pje:pje-tjmt-2g:id:90000001");
    assert_eq!(item.process, "5000000-91.2026.8.12.0001");
    assert_eq!(item.treatment_status, "untreated");
    assert!(item.unread);
    assert_eq!(item.source_reported_deadline_source, "pje");
    let valor = serde_json::to_value(item).expect("serializa projeção");
    assert!(valor.get("deadline").is_none());
    assert!(valor.get("fatalDeadline").is_none());
    let identidade = identities::compute_intimation_identity(&valor);
    assert_eq!(identidade.source, "pje");
    assert!(identidade.eligible);
    assert_eq!(identidade.data_iso.as_deref(), Some("2026-09-30"));

    let existente = json!({
        "id": item.external_id,
        "externalId": item.external_id,
        "treatmentStatus": "treated",
        "unread": false,
        "linkedTaskIds": ["tarefa-1"],
        "deadline": "2026-10-08",
        "fatalDeadline": true,
        "client": "Cliente Teste"
    });
    let (unido, contadores) =
        pje::merge_projected_pje_intimations(&[existente], std::slice::from_ref(&valor));
    assert_eq!(unido.len(), 1);
    assert_eq!(contadores.pje_intimations_updated, 1);
    assert_eq!(unido[0]["treatmentStatus"], "treated");
    assert_eq!(unido[0]["unread"], false);
    assert_eq!(unido[0]["deadline"], "2026-10-08");
    assert_eq!(unido[0]["fatalDeadline"], true);
    assert_eq!(unido[0]["client"], "Cliente Teste");

    // Guarda read-only: GET confiável permite; POST de ciência bloqueia.
    let portal = pje::get_pje_portal_by_id("pje-tjmt-2g").expect("portal PJe");
    let get = pje::classify_pje_request(&pje::PjeRequestInput {
        method: "GET",
        url: "https://pje2.tjmt.jus.br/pje2/Painel/painel_usuario/advogado.seam",
        body: "",
        portal: Some(portal),
        resource_type: "document",
        allow_local_helper: true,
    });
    assert!(get.allowed);
    let mutacao = pje::classify_pje_request(&pje::PjeRequestInput {
        method: "POST",
        url: "https://pje2.tjmt.jus.br/pje2/Painel/painel_usuario/advogado.seam",
        body: "acao=darCiencia&expediente=90000001",
        portal: Some(portal),
        resource_type: "xhr",
        allow_local_helper: true,
    });
    assert!(!mutacao.allowed);
    assert_eq!(mutacao.reason, "blocked_mutation");
    assert!(!mutacao.matched.is_empty());
}

#[test]
fn mascaramento_janelas_cnj_datas_e_propriedades() {
    // Sigilo conservador e mascaramento local documentado.
    assert!(!secrecy::looks_like_secrecy_signal("Sem Sigilo (Nível 0)"));
    assert!(!secrecy::looks_like_secrecy_signal("Sigilo: 0"));
    assert!(secrecy::looks_like_secrecy_signal("Segredo de Justiça"));
    assert!(secrecy::looks_like_secrecy_signal("Nível de sigilo: 2"));
    assert_eq!(identities::mask_oab("000000", "RS"), "***000/RS");
    assert_eq!(
        secrecy::mask_name_for_secrecy("Advogada Teste"),
        "A*** T***"
    );
    assert_eq!(identities::mask_oab("000000", "rs"), "***000/RS");

    // Redação de segredo em texto e forma percentualmente codificada.
    let segredo = "chave/segredo sintetico";
    let texto = format!(
        "erro com {segredo} e {}",
        http::percent_encode_component(segredo)
    );
    let redigido = atrium_judicial::redact_secrets(&texto, &[segredo]);
    assert!(!redigido.contains(segredo));
    assert!(redigido.contains("***"));

    // Janelas por workspace: DJEN 60/2; Domicílio 7/2; fuso de São Paulo.
    let inicial = djen::resolve_djen_capture_window(None, None);
    assert!(inicial.initial_capture);
    assert_eq!(inicial.lookback_days, 60);
    let marcador = djen::DjenMarker {
        initial_capture_completed_at: Some("2026-09-21T12:00:00.000Z".to_string()),
        last_successful_sync_at: None,
        term_cursor: None,
    };
    let rotina = djen::resolve_djen_capture_window(Some(&marcador), None);
    assert_eq!(rotina.lookback_days, 2);
    assert_eq!(rotina.intimation_tracking_since, None);
    let unix_meia_noite = 1_789_984_800; // 2026-09-21T10:00:00Z
    assert_eq!(
        djen::sao_paulo_date_from_unix(unix_meia_noite).to_iso_string(),
        "2026-09-21"
    );
    assert_eq!(
        domicilio::capture_window_from_unix(unix_meia_noite, false).data_inicio,
        "2026-09-20"
    );

    // Propriedades determinísticas de CNJ (sem rede): formatar/limpar preservam
    // os 20 dígitos, CNJs válidos continuam válidos e descrevem tribunal/grau.
    let validos = [
        "0001234-18.2024.8.21.0001",
        "5000001-79.2026.8.21.0016",
        "0031337-74.2021.8.07.0042",
        "0000042-26.2025.4.04.0000",
        "5000002-64.2026.8.21.0016",
    ];
    for original in validos {
        let digitos = cnj::clean_cnj(original);
        assert_eq!(digitos.len(), 20);
        assert!(cnj::is_valid_cnj(original), "{original} deveria ser válido");
        let formatado = cnj::format_cnj(&digitos);
        assert_eq!(formatado, original);
        assert_eq!(cnj::clean_cnj(&formatado), digitos);
        assert_eq!(cnj::suggest_cnj_correction(original), None);
        let info = cnj::describe_cnj(original).expect("descrição CNJ");
        assert!(info.valid);
        assert_eq!(info.unmasked, digitos);
        assert_eq!(info.formatted, original);
        assert!(info.segment.len() == 4);
    }
    let mut errado = cnj::clean_cnj("5000001-79.2026.8.21.0016");
    errado.replace_range(7..9, "00");
    assert!(!cnj::is_valid_cnj(&errado));
    assert_eq!(
        cnj::suggest_cnj_correction(&errado).as_deref(),
        Some("5000001-79.2026.8.21.0016")
    );
    assert!(cnj::describe_cnj("123").is_none());

    // Propriedades de datas: soma/volta de dias preserva o calendário.
    let base = dates::DateOnly::new(2024, 1, 1).expect("data base");
    for dias in -800..=800 {
        assert_eq!(base.add_days(dias).add_days(-dias), base);
    }
    assert_eq!(
        dates::derive_publication_date("2024-03-28")
            .published_at
            .map(|d| d.to_iso_string()),
        Some("2024-04-01".to_string())
    );
    assert_eq!(
        dates::br_datetime_to_iso("05/03/2024 10:30:15").as_deref(),
        Some("2024-03-05T10:30:15.000Z")
    );

    // Texto de identidade: idempotente e sem acentos/ordinais.
    let amostra = "  Intimação   Nº 123/2024 — João D`Ávila  ";
    let normalizado = text::normalize_identity_text(amostra);
    assert_eq!(normalizado, "intimacao n 123 2024 joao d avila");
    assert_eq!(text::normalize_identity_text(&normalizado), normalizado);
    assert_eq!(
        text::decode_html_entities("A&amp;B &ccedil;&#227;o &#x41;"),
        "A&B ção A"
    );
}
