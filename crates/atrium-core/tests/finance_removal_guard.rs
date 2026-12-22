//! A3: sem `finance.write`, excluir (omitir) processo, contato ou lead visível
//! com dado financeiro é recusado; sem dado financeiro, continua permitido.

use atrium_core::projection::{
    merge_projected_write, AccessMode, PrincipalContext, PrincipalRole, ProjectionError,
    WriteMergePolicy,
};
use serde_json::{json, Value};

fn associate() -> PrincipalContext {
    PrincipalContext::with_permissions(
        "u-1",
        "ana",
        PrincipalRole::Associate,
        ["clients.read_all", "processes.read_all", "crm.read_all"],
    )
    .with_workspace("ws-1")
    .with_access_mode(AccessMode::Shadow)
}

fn secretary() -> PrincipalContext {
    PrincipalContext::with_permissions(
        "u-2",
        "sec",
        PrincipalRole::Secretary,
        ["clients.read_all", "processes.read_all", "crm.read_all"],
    )
    .with_workspace("ws-1")
    .with_access_mode(AccessMode::Shadow)
}

fn owner() -> PrincipalContext {
    PrincipalContext::with_permissions(
        "u-0",
        "dona",
        PrincipalRole::OfficePrincipal,
        ["office.manage", "finance.write"],
    )
    .with_workspace("ws-1")
}

fn state(collection: &str, records: Value) -> Value {
    let mut state = json!({ "schemaVersion": 12 });
    state[collection] = records;
    state
}

fn merge(
    persisted: &Value,
    incoming: &Value,
    who: &PrincipalContext,
) -> Result<Value, ProjectionError> {
    merge_projected_write(persisted, incoming, who, &WriteMergePolicy::default())
        .map(|result| result.state)
}

fn record(id: &str, key: &str, value: Value) -> Value {
    let mut record = json!({ "id": id, "name": "Registro Sintético", "client": "Cliente" });
    record[key] = value;
    record
}

const COLLECTIONS: [&str; 3] = ["processes", "contacts", "leads"];

#[test]
fn omissao_com_dado_financeiro_e_recusada_sem_revelar_o_motivo() {
    let blocked_owner = owner().with_finance_blocked(true);
    for collection in COLLECTIONS {
        for (key, value) in [
            ("feeAmount", json!(987_654)),
            ("feeAmount", json!(0)),
            ("feeMonthly", json!("987654")),
            (
                "feeInstallments",
                json!([{ "id": "p1", "amount": 987_654 }]),
            ),
            ("receipts", json!([{ "amount": 987_654 }])),
            ("expenses", json!([{ "amount": 987_654 }])),
            ("requisitionAmount", json!(987_654)),
            ("rpvAmount", json!(987_654)),
        ] {
            let persisted = state(collection, json!([record("r-1", key, value)]));
            for who in [&associate(), &secretary(), &blocked_owner] {
                let error = merge(&persisted, &state(collection, json!([])), who)
                    .expect_err(&format!("{collection}.{key}"));
                assert_eq!(error.status_code(), 403, "{collection}.{key}");
                let text = format!("{error} {error:?}");
                assert!(!text.contains(key), "{text}");
                assert!(!text.contains("987654") && !text.contains("r-1"), "{text}");
            }
            // Controle: quem tem `finance.write` exclui normalmente.
            let merged = merge(&persisted, &state(collection, json!([])), &owner()).expect("dona");
            assert_eq!(merged[collection], json!([]));
        }
    }
}

#[test]
fn omissao_sem_conteudo_financeiro_segue_permitida() {
    for collection in COLLECTIONS {
        for value in [json!(null), json!([]), json!(""), json!("  "), json!([{}])] {
            let persisted = state(collection, json!([record("r-1", "feeInstallments", value)]));
            for who in [&associate(), &secretary()] {
                let merged = merge(&persisted, &state(collection, json!([])), who)
                    .unwrap_or_else(|error| panic!("{collection}: {error}"));
                assert_eq!(merged[collection], json!([]), "{collection}");
            }
        }
    }
}

#[test]
fn registro_mantido_ou_colecao_ausente_preserva_o_financeiro() {
    let persisted = state(
        "processes",
        json!([record("r-1", "feeAmount", json!(10)), { "id": "r-2", "client": "Outro" }]),
    );
    // Reenvia só o registro com honorários (já sem o campo) e exclui o outro.
    let incoming = state("processes", json!([{ "id": "r-1", "client": "Cliente" }]));
    let merged = merge(&persisted, &incoming, &associate()).expect("merge");
    assert_eq!(merged["processes"].as_array().map(Vec::len), Some(1));
    assert_eq!(merged["processes"][0]["feeAmount"], 10);

    let untouched =
        merge(&persisted, &json!({ "schemaVersion": 12 }), &associate()).expect("merge");
    assert_eq!(untouched["processes"].as_array().map(Vec::len), Some(2));
}

#[test]
fn troca_de_identificador_nao_disfarca_a_exclusao() {
    // `r-1` e `r-2` partilham `externalId`: um único item não pode valer pelos dois.
    let mut first = record("r-1", "feeAmount", json!(10));
    first["externalId"] = json!("ext");
    let persisted = state(
        "contacts",
        json!([first, { "id": "r-2", "externalId": "ext", "name": "Outro" }]),
    );
    for incoming in [
        json!([{ "id": "novo", "externalId": "ext", "name": "Outro" }]),
        json!([{ "id": "novo", "name": "Registro Sintético" }]),
    ] {
        let error = merge(&persisted, &state("contacts", incoming), &associate())
            .expect_err("exclusão disfarçada");
        assert_eq!(error.status_code(), 403);
    }
}

#[test]
fn registro_oculto_com_financeiro_continua_preservado_em_silencio() {
    let mut hidden = record("oculto", "feeAmount", json!(10));
    hidden["scope"] = json!("private");
    hidden["privateOwnerUserId"] = json!("u-outro");
    for collection in ["processes", "contacts"] {
        let persisted = state(
            collection,
            json!([hidden, { "id": "r-2", "name": "Visível" }]),
        );
        let merged = merge(&persisted, &state(collection, json!([])), &associate()).expect("merge");
        let left = merged[collection].as_array().expect("lista");
        assert_eq!(left.len(), 1, "{collection}");
        assert_eq!(left[0]["id"], "oculto");
        assert_eq!(left[0]["feeAmount"], 10);
    }
}
