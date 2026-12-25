//! Item 195: esquema estrito de finanças e `leads` (D1/D2), modelo de nomes,
//! carteira em centavos e busca com os dois vínculos de contato.

use atrium_core::entities::{Contato, Processo};
use atrium_core::office_insights::finance_portfolio;
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
    WriteMergePolicy,
};
use atrium_core::record_rules::{
    form_note_id, normalize_legacy_records, FINANCE_STATUSES, LEAD_STATUSES,
};
use atrium_core::roles::UserAccess;
use atrium_core::search::{search_state, SearchOptions};
use atrium_core::state::{validate_state, AppState, CURRENT_SCHEMA_VERSION};
use serde_json::{json, Value};

fn state(collection: &str, records: Value) -> Value {
    let mut state = json!({ "schemaVersion": CURRENT_SCHEMA_VERSION });
    state[collection] = records;
    state
}

fn accepts(state: &Value) {
    if let Err(error) = validate_state(state, None) {
        panic!("deveria aceitar {state}: {error}");
    }
}

fn rejects(state: &Value, field: &str) {
    match validate_state(state, None) {
        Ok(_) => panic!("deveria recusar {state}"),
        Err(error) => assert!(error.to_string().contains(field), "{field}: {error}"),
    }
}

/// Um item financeiro em cada lugar onde o estado o aceita.
fn places(item: &Value) -> Vec<Value> {
    let mut out = vec![state("financialEntries", json!([item]))];
    for owner in ["processes", "contacts"] {
        for list in ["expenses", "feeInstallments", "receipts"] {
            let mut record = json!({ "id": "r-1" });
            record[list] = json!([item]);
            out.push(state(owner, json!([record])));
        }
    }
    out
}

fn with(field: &str, value: Value) -> Value {
    let mut item = json!({ "id": "x" });
    item[field] = value;
    item
}

const BAD_DATES: [&str; 6] = [
    "2025-02-29",
    "9999-99-99",
    "0000-01-01",
    "2026-13-01",
    "01/02/2026",
    "2026-01-01Tlixo",
];

fn bad_amounts() -> [Value; 5] {
    [
        json!(-0.01),
        json!("abc"),
        json!("inf"),
        json!("NaN"),
        json!([1]),
    ]
}

#[test]
fn d1_itens_financeiros_recusam_valores_impossiveis_em_todos_os_lugares() {
    for amount in bad_amounts() {
        for state in places(&with("amount", amount)) {
            rejects(&state, "amount");
        }
    }
    for field in ["date", "dueDate", "paidAt"] {
        for date in BAD_DATES {
            for state in places(&with(field, json!(date))) {
                rejects(&state, field);
            }
        }
    }
    for state in places(&with("status", json!("qualquer"))) {
        rejects(&state, "status");
    }
    for state in places(&with("description", json!("é".repeat(501)))) {
        rejects(&state, "description");
    }
    for state in places(&json!("não é objeto")) {
        rejects(&state, "objeto");
    }
}

#[test]
fn d1_itens_financeiros_aceitam_formas_validas_e_campos_opcionais() {
    for state in places(&json!({
        "id": "ok", "description": "é".repeat(500), "amount": 0, "status": "paga",
        "date": "2024-02-29", "dueDate": "2026-01-01T12:00:00.000Z", "paidAt": ""
    })) {
        accepts(&state);
    }
    for state in places(&json!({
        "description": null, "amount": null, "status": null, "date": null, "notes": null
    })) {
        accepts(&state);
    }
    for status in FINANCE_STATUSES {
        for state in places(&with("status", json!(status))) {
            accepts(&state);
        }
    }
}

#[test]
fn d1_campos_do_processo_e_do_contato_e_limite_de_subitens() {
    for owner in ["processes", "contacts"] {
        for field in ["feeAmount", "feeMonthly", "requisitionAmount", "rpvAmount"] {
            for amount in bad_amounts() {
                rejects(&state(owner, json!([with(field, amount)])), field);
            }
            for amount in [
                json!(null),
                json!(""),
                json!(0),
                json!(1500.55),
                json!("2500"),
            ] {
                accepts(&state(owner, json!([with(field, amount)])));
            }
        }
        for bad in [json!(100.01), json!(-1), json!("trinta")] {
            rejects(
                &state(owner, json!([with("feePercentage", bad)])),
                "feePercentage",
            );
        }
        for good in [json!(0), json!(100), json!(null)] {
            accepts(&state(owner, json!([with("feePercentage", good)])));
        }
        for list in ["expenses", "feeInstallments", "receipts"] {
            let items = |n: usize| json!([with(list, Value::Array(vec![json!({}); n]))]);
            accepts(&state(owner, items(500)));
            rejects(&state(owner, items(501)), list);
            rejects(&state(owner, json!([with(list, json!({}))])), list);
        }
    }
    rejects(&state("financialEntries", json!({})), "financialEntries");
}

#[test]
fn d1_datas_de_despesas_do_escritorio() {
    let expense = |date: Value| {
        state(
            "officeExpenses",
            json!([{ "id": "e", "description": "Aluguel", "amount": 1, "status": "pago", "date": date }]),
        )
    };
    for date in BAD_DATES {
        rejects(&expense(json!(date)), "date");
    }
    for date in [json!(null), json!(""), json!("2026-12-22")] {
        accepts(&expense(date));
    }
}

#[test]
fn d2_leads() {
    let lead = |field: &str, value: Value| state("leads", json!([with(field, value)]));
    for status in LEAD_STATUSES {
        accepts(&lead("status", json!(status)));
    }
    for (field, good) in [
        ("status", json!("")),
        ("estimatedFee", json!(null)),
        ("estimatedFee", json!(5000.5)),
        ("registeredAt", json!("")),
        ("registeredAt", json!("2026-09-18T12:00:00.000Z")),
        ("client", json!("é".repeat(500))),
        ("notes", json!("é".repeat(5000))),
    ] {
        accepts(&lead(field, good));
    }
    rejects(&lead("status", json!("ganho")), "status");
    for amount in bad_amounts() {
        rejects(&lead("estimatedFee", amount), "estimatedFee");
    }
    for date in BAD_DATES {
        rejects(&lead("registeredAt", json!(date)), "registeredAt");
    }
    rejects(&lead("client", json!("é".repeat(501))), "client");
    rejects(&lead("notes", json!("é".repeat(5001))), "notes");
    rejects(&state("leads", json!({})), "leads");
    rejects(&state("leads", json!([null])), "leads");
}

#[test]
fn p3_modelo_de_nomes_de_documentos() {
    let template = |value: Value| state("settings", json!({ "documentNamingTemplate": value }));
    accepts(&template(json!("")));
    accepts(&template(json!("é".repeat(240))));
    accepts(&template(json!("{a}{{b}}".repeat(5))));
    for bad in [
        json!("é".repeat(241)),
        json!("{a}".repeat(11)),
        json!("{{a}}".repeat(11)),
        json!(7),
        json!({}),
    ] {
        rejects(&template(bad), "documentNamingTemplate");
    }
}

#[test]
fn base_antiga_fora_das_regras_e_adequada_sem_perder_o_original() {
    let mut old = json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "settings": { "documentNamingTemplate": "{a}".repeat(11) },
        "financialEntries": [
            { "amount": "R$ 1.500,50", "date": "01/12/2022", "status": "Pago" },
            { "amount": -10, "date": "2025-02-29", "status": "estranho" },
            "texto solto"
        ],
        "officeExpenses": [
            { "id": "e", "description": "Luz", "amount": 1, "status": "pago", "date": "31/02/2025" }
        ],
        "processes": [{
            "id": "p", "feeAmount": -5, "feePercentage": 130, "feeNotes": "combinado",
            "rpvAmount": "1.234.567,8", "expenses": [{ "description": "z".repeat(600) }],
            "receipts": "nenhum"
        }],
        "leads": [
            { "status": "ganho", "registeredAt": "5/3/2024", "estimatedFee": "a combinar" },
            { "status": "Em análise", "client": "x".repeat(501) }
        ]
    });
    assert!(validate_state(&old, None).is_err());
    normalize_legacy_records(&mut old);
    accepts(&old);

    let entries = &old["financialEntries"];
    assert_eq!(
        entries[0],
        json!({ "amount": 1500.5, "date": "2022-12-01", "status": "pago" })
    );
    assert_eq!(
        entries[1],
        json!({ "legacyAmount": -10, "legacyDate": "2025-02-29", "legacyStatus": "estranho" })
    );
    assert_eq!(entries[2], json!({ "legacyValue": "texto solto" }));
    assert_eq!(old["officeExpenses"][0]["legacyDate"], "31/02/2025");

    // Valor do processo só pode ir para campo já restrito ao financeiro.
    let process = &old["processes"][0];
    assert_eq!(process["rpvAmount"], 1_234_567.8);
    assert_eq!(
        process["feeNotes"],
        "combinado\n[Valor antigo inválido em feeAmount: -5]\n\
         [Valor antigo inválido em feePercentage: 130]"
    );
    assert!(process.get("legacyFeeAmount").is_none());
    assert_eq!(process["expenses"][0]["legacyDescription"], "z".repeat(600));
    assert_eq!(process["receipts"], json!([{ "legacyValue": "nenhum" }]));

    assert_eq!(
        old["leads"][0],
        json!({
            "status": "novo", "legacyStatus": "ganho",
            "registeredAt": "2024-03-05", "legacyEstimatedFee": "a combinar"
        })
    );
    assert_eq!(old["leads"][1]["legacyClient"], "x".repeat(501));
    assert!(old["settings"]["legacyDocumentNamingTemplate"].is_string());

    let again = old.clone();
    normalize_legacy_records(&mut old);
    assert_eq!(old, again, "a adequação deve ser idempotente");
}

#[test]
fn p3_carteira_soma_em_centavos_e_ignora_negativos() {
    let process = |fee: Value, requisition: Value| {
        let mut process = Processo {
            responsible: "Advogada Teste".into(),
            ..Processo::default()
        };
        process.extra.insert("feeAmount".into(), fee);
        process
            .extra
            .insert("requisitionAmount".into(), requisition);
        process
    };
    let portfolio = finance_portfolio(&AppState {
        processes: vec![
            process(json!(0.1), json!(1.1)),
            process(json!(0.2), json!(2.2)),
            process(json!(-1000), json!("inf")),
        ],
        ..AppState::default()
    });
    assert_eq!(portfolio.rows.len(), 1);
    assert_eq!(portfolio.rows[0].processes, 2);
    assert_eq!(portfolio.rows[0].fees, 0.3);
    assert_eq!(portfolio.rows[0].requisitions, 3.3);
    assert_eq!(portfolio.totals.fees, 0.3);
    assert_eq!(portfolio.totals.requisitions, 3.3);
}

#[test]
fn p3_busca_confere_contact_id_e_client_contact_id() {
    let contacts = vec![
        Contato {
            id: "visivel".into(),
            name: "Contato Aberto".into(),
            ..Contato::default()
        },
        Contato {
            id: "oculto".into(),
            name: "Contato Particular".into(),
            scope: Some("private".into()),
            private_owner_user_id: Some("u-outra".into()),
            ..Contato::default()
        },
    ];
    let mut state = AppState {
        contacts,
        ..AppState::default()
    };
    let cases = [
        (
            "LeadAbertoUnico",
            json!({ "contactId": "visivel", "clientContactId": "visivel" }),
            true,
        ),
        (
            "LeadSegundoUnico",
            json!({ "contactId": "visivel", "clientContactId": "oculto" }),
            false,
        ),
        (
            "LeadPrimeiroUnico",
            json!({ "contactId": "oculto", "clientContactId": "visivel" }),
            false,
        ),
        (
            "LeadSozinhoUnico",
            json!({ "clientContactId": "oculto" }),
            false,
        ),
        (
            "LeadVazioUnico",
            json!({ "contactId": " ", "clientContactId": "oculto" }),
            false,
        ),
    ];
    let leads = cases
        .iter()
        .map(|(client, links, _)| {
            let mut lead = links.clone();
            lead["id"] = json!(client);
            lead["client"] = json!(client);
            lead
        })
        .collect();
    state.extra.insert("leads".into(), Value::Array(leads));

    let manager = UserAccess::with_permissions(
        "u-gestora",
        "gestora",
        ["office.manage", "clients.read_all", "crm.read_all"],
    );
    for user in [Some(&manager), None] {
        let options = SearchOptions {
            user,
            ..SearchOptions::default()
        };
        for (client, _, visible) in &cases {
            let found = !search_state(&state, client, &options).is_empty();
            assert_eq!(found, *visible, "{client} com usuária={}", user.is_some());
        }
    }
}

#[test]
fn valor_antigo_fora_da_regra_vira_pendencia_e_valor_enviado_continua_recusado() {
    let with_amount = |amount: Value| {
        json!({
            "schemaVersion": CURRENT_SCHEMA_VERSION,
            "officeExpenses": [
                { "id": "e", "description": "Custas", "amount": amount, "status": "pendente" }
            ]
        })
    };
    for amount in [json!(12.345), json!(1_000_000_000), json!("12.345")] {
        assert!(validate_state(&with_amount(amount.clone()), None).is_err());
        let mut old = with_amount(amount.clone());
        normalize_legacy_records(&mut old);
        accepts(&old);
        assert_eq!(old["officeExpenses"][0]["legacyAmount"], amount);
        let again = old.clone();
        normalize_legacy_records(&mut old);
        assert_eq!(old, again);
    }
}

#[test]
fn recorrente_antiga_com_mais_de_dois_decimais_continua_aceita() {
    let rule = |amount: Value| {
        json!({
            "schemaVersion": CURRENT_SCHEMA_VERSION,
            "officeRecurringExpenses": [{ "id": "r", "description": "Luz", "amount": amount,
                "dayOfMonth": 5, "startMonth": "2026-01", "active": true }]
        })
    };
    for amount in [json!(33.333), json!("33.33"), json!(0)] {
        accepts(&rule(amount));
    }
    for amount in [json!(-1), json!("33.333")] {
        assert!(validate_state(&rule(amount), None).is_err());
    }
}

#[test]
fn lancamento_tipado_le_o_texto_gravado_pelo_cadastro() {
    for (amount, expected) in [
        (json!("1500.50"), 1500.5),
        (json!(10), 10.0),
        (Value::Null, 0.0),
    ] {
        let entry: atrium_core::entities::LancamentoFinanceiro =
            serde_json::from_value(json!({ "id": "e", "amount": amount })).expect("lançamento");
        assert_eq!(entry.amount, expected);
    }
}

#[test]
fn busca_nao_mostra_zero_para_valor_antigo_ilegivel() {
    let state = AppState::from_value(&json!({
        "schemaVersion": 12,
        "officeExpenses": [{
            "id": "e-1", "description": "Conta antiga", "status": "pendente",
            "amount": null, "legacyAmount": 12.345
        }]
    }))
    .expect("estado");
    let hits = search_state(&state, "ilegível", &SearchOptions::default());
    assert_eq!(hits.len(), 1);
    assert!(hits[0].snippet.contains("Valor ilegível"), "{hits:?}");
    assert!(search_state(&state, "0.00", &SearchOptions::default()).is_empty());
}

#[test]
fn anotacao_antiga_em_texto_vira_item_da_lista_e_o_processo_volta_a_salvar() {
    let mut state = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-1", "client": "Cliente", "notes": " Linha um\nLinha dois " },
            { "id": "p-2", "client": "Cliente", "notes": [{ "id": "n-1", "text": "Fica" }] },
            { "id": "p-3", "client": "Cliente", "notes": "" },
            { "id": "p-4", "client": "Cliente", "notes": { "a": 1 } }
        ]
    });
    let who = PrincipalContext::from_role("u-1", "um", PrincipalRole::OfficeManager);
    let save = |state: &Value| {
        let view = project_state_for_principal(state, &who).unwrap().state;
        merge_projected_write(state, &view, &who, &WriteMergePolicy::default())
    };
    assert!(save(&state).is_err(), "texto corrido trava toda gravação");
    normalize_legacy_records(&mut state);
    let once = state.clone();
    normalize_legacy_records(&mut state);
    assert_eq!(state, once);
    let processes = &state["processes"];
    assert_eq!(
        processes[0]["notes"],
        json!([{ "id": form_note_id("p-1"), "text": "Linha um\nLinha dois" }])
    );
    assert_eq!(
        processes[1]["notes"],
        json!([{ "id": "n-1", "text": "Fica" }])
    );
    assert!(processes[2].get("notes").is_none());
    assert_eq!(processes[3]["legacyNotes"], json!({ "a": 1 }));
    save(&state).expect("grava depois de adequar");
}
