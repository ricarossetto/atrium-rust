//! Testes de regressão da auditoria cruzada Senda R12–R15 (Classe 2 — Parsers judiciais).

use atrium_judicial::djen::{build_djen_page_request_with_policy, parse_djen_item, DjenQuery};
use atrium_judicial::domicilio::parse_domicilio_central_html;
use atrium_judicial::eproc::{parse_eproc_movements, parse_eproc_public_key_form};
use atrium_judicial::pje::{
    build_pje_communications, parse_pje_jt_acervo_row, parse_pje_process_rows,
    select_expediente_cells, PjeExpedienteCandidate, PjeProcessRowInput,
};
use serde_json::json;
use std::time::Instant;

#[test]
fn classe2_pje_rejeita_datas_e_horas_invalidas() {
    let inventory = json!({
        "portalId": "pje-tjrs",
        "portalName": "PJe TJRS",
        "expedientes": {
            "expedientes": [{
                "expedienteIdentity": "exp-bad",
                "processNumber": "0001234-56.2025.8.21.0001",
                "lastDate": "29/02/2025",
                "cienciaAt": "99/99/9999",
                "prazoFinal": "31/04/2025",
                "summary": "Intimação teste"
            }]
        }
    });
    let comms = build_pje_communications(&inventory, "ws-1", "2026-04-10T00:00:00Z");
    assert_eq!(comms.len(), 1);
    assert_eq!(comms[0].source_reported_at, "");
    assert_eq!(comms[0].source_reported_science_at, "");
    assert_eq!(comms[0].source_reported_deadline_at, "");
    assert_eq!(comms[0].deadline, "");

    let selected = select_expediente_cells(&[PjeExpedienteCandidate {
        row_id: "form:tbExpedientes:12345:j_id1".into(),
        external_id: "ext-1".into(),
        text: "0001234-56.2025.8.21.0001 (12345) 29/02/2025 99/99/9999 28/02/2025".into(),
    }]);
    assert_eq!(selected.rows.len(), 1);
    assert_eq!(selected.rows[0].dates, vec!["28/02/2025"]);

    let rows = parse_pje_process_rows(&[PjeProcessRowInput {
        id: "r1".into(),
        text: "0001234-56.2025.8.21.0001 29/02/2025 15/03/2025".into(),
    }]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].dates, vec!["15/03/2025"]);

    let parsed_bad =
        parse_pje_jt_acervo_row("0001234-56.2025.5.04.0001 Audiência em 29/02/2025 99:99")
            .expect("row com CNJ");
    assert!(
        parsed_bad.hearing.is_none(),
        "audiência com data/hora inválida não deve ser aceita"
    );

    let parsed_bad_time =
        parse_pje_jt_acervo_row("0001234-56.2025.5.04.0001 Audiência em 28/02/2025 25:61")
            .expect("row com CNJ");
    assert!(
        parsed_bad_time.hearing.is_none(),
        "audiência com hora > 23 / minuto > 59 deve ser rejeitada"
    );
}

#[test]
fn classe2_djen_rejeita_janela_invalida_e_nao_propaga_data_invalida() {
    let bad_query = DjenQuery {
        oab_number: Some("12345".into()),
        oab_uf: Some("RS".into()),
        process_number: None,
        start: "2025-02-29".into(),
        end: "2025-03-01".into(),
    };
    let req = build_djen_page_request_with_policy(
        Some("https://comunicaapi.pje.jus.br/api/v1/comunicacao"),
        &bad_query,
        1,
        10,
        false,
    );
    assert!(req.is_err(), "data inicial inválida 2025-02-29 deve falhar");

    let item = json!({
        "id": 9001,
        "numero_processo": "0001234-56.2025.8.21.0001",
        "data_disponibilizacao": "2025-02-29",
        "texto": "Conteúdo de intimação"
    });
    let parsed = parse_djen_item(&item).expect("parse item");
    assert_eq!(parsed.available_at, "");
    assert_eq!(parsed.published_at, "");
}

#[test]
fn classe2_eproc_rejeita_hora_invalida_e_formularios_sao_lineares() {
    let html_bad_time = r#"
        <table id="tblEventos">
            <tr><td>1</td><td>28/02/2025 99:99:99</td><td>Despacho</td></tr>
        </table>
    "#;
    let movs = parse_eproc_movements(html_bad_time);
    assert!(
        movs.iter().all(|m| m.occurred_at.is_none()),
        "hora inválida 99:99:99 não deve produzir ISO"
    );

    // 15.000 campos distintos devem ser processados em tempo linear (sem O(M^2)).
    let mut eproc_html = String::from(
        r#"<form action="/consulta"><input name="txtNumProcesso" value="" /><input name="txtNumChaveDocumento" value="" />"#,
    );
    for i in 0..15_000 {
        use std::fmt::Write as _;
        let _ = write!(eproc_html, r#"<input name="k{i}" value="v{i}" />"#);
    }
    eproc_html.push_str("</form>");

    let started = Instant::now();
    let form = parse_eproc_public_key_form(&eproc_html, "https://eproc1g.tjrs.jus.br")
        .expect("form valido");
    assert!(
        started.elapsed().as_secs_f32() < 3.0,
        "parse_eproc_public_key_form deve ser linear"
    );
    assert!(form.fields.len() <= 1024, "teto defensivo de campos");

    let mut dom_html = String::from(r#"<form action="/buscar" method="post">"#);
    for i in 0..15_000 {
        use std::fmt::Write as _;
        let _ = write!(dom_html, r#"<input name="d{i}" value="v{i}" />"#);
    }
    dom_html.push_str("</form>");

    let started_dom = Instant::now();
    let dom = parse_domicilio_central_html(&dom_html);
    assert!(
        started_dom.elapsed().as_secs_f32() < 3.0,
        "parse_domicilio_central_html deve ser linear"
    );
    assert_eq!(dom.forms.len(), 1);
    assert!(dom.forms[0].fields.len() <= 1024);
}
