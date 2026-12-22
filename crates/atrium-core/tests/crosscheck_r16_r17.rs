//! Regressões da auditoria cruzada Senda R16–R17 (A1 e A2): campos financeiros
//! aninhados em contatos/leads e `rpvAmount` legado em processos.

use atrium_core::office_insights::PROCESS_FINANCE_FIELDS;
use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, AccessMode, PrincipalContext,
    PrincipalRole, WriteMergePolicy, SECRETARY_REDACTED_PROCESS_FIELDS,
};
use atrium_core::state::CURRENT_SCHEMA_VERSION;
use serde_json::{json, Value};

const NOW_MS: i64 = 1_780_000_000_000;

fn persisted() -> Value {
    json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "dataVersion": CURRENT_SCHEMA_VERSION,
        "contacts": [{
            "id": "ct-1",
            "name": "Cliente Teste",
            "workspaceId": "ws-1",
            "feeInstallments": [{ "id": "parc-1", "amount": 987654 }],
            "feeAmount": 987654
        }],
        "leads": [{
            "id": "lead-1",
            "name": "Lead Teste",
            "workspaceId": "ws-1",
            "feeInstallments": [{ "id": "parc-2", "amount": 987654 }]
        }],
        // Formato pós-migração: valor copiado e campo de origem mantido.
        "processes": [{
            "id": "proc-1",
            "number": "0000101-90.2024.8.21.0001",
            "client": "Cliente Teste",
            "workspaceId": "ws-1",
            "rpvAmount": 987654,
            "requisitionAmount": 987654
        }]
    })
}

fn with_role(role: PrincipalRole, permissions: &[&str], mode: AccessMode) -> PrincipalContext {
    PrincipalContext::with_permissions("u-1", "usuaria.teste", role, permissions.iter().copied())
        .with_workspace("ws-1")
        .with_access_mode(mode)
        .with_now_ms(NOW_MS)
}

const NO_FINANCE: [&str; 4] = [
    "processes.create",
    "clients.read_all",
    "crm.read_all",
    "processes.read_all",
];

/// Principais sem leitura nem escrita financeira, nos dois modos de acesso.
fn without_finance() -> Vec<(String, PrincipalContext)> {
    let mut out = Vec::new();
    for mode in [AccessMode::Shadow, AccessMode::Enforced] {
        for role in [PrincipalRole::Associate, PrincipalRole::Secretary] {
            for blocked in [false, true] {
                out.push((
                    format!("{role:?}/{mode:?}/bloqueado={blocked}"),
                    with_role(role, &NO_FINANCE, mode).with_finance_blocked(blocked),
                ));
            }
        }
    }
    out
}

/// `(coleção, id, campo)` que devem ser tratados como financeiros.
const PROTECTED: [(&str, &str); 4] = [
    ("contacts", "feeInstallments"),
    ("contacts", "feeAmount"),
    ("leads", "feeInstallments"),
    ("processes", "rpvAmount"),
];

/// Valor válido para o tipo do campo: a forma errada é recusada antes, pelo
/// esquema, e não provaria a regra de permissão.
fn sample(field: &str) -> Value {
    if field == "feeInstallments" {
        json!([{ "id": "p", "amount": 1 }])
    } else {
        json!(1)
    }
}

fn write(base: &Value, incoming: &Value, who: &PrincipalContext) -> Result<Value, String> {
    merge_projected_write(base, incoming, who, &WriteMergePolicy::default())
        .map(|result| result.state)
        .map_err(|error| error.to_string())
}

#[test]
fn a1_a2_leitura_sem_permissao_financeira_nao_recebe_os_campos() {
    let base = persisted();
    for (label, who) in without_finance() {
        let view = project_state_for_principal(&base, &who)
            .expect("projeção")
            .state;
        for (collection, field) in PROTECTED {
            let record = &view[collection][0];
            assert!(record.is_object(), "{label}: {collection} deve ser visível");
            assert!(
                record.get(field).is_none(),
                "{label}: vazou {collection}.{field}"
            );
        }
        assert!(!view.to_string().contains("987654"), "{label}: valor vazou");
    }
}

#[test]
fn a1_a2_escrita_sem_permissao_financeira_e_recusada_em_registro_existente_e_novo() {
    let base = persisted();
    for (label, who) in without_finance() {
        let view = project_state_for_principal(&base, &who)
            .expect("projeção")
            .state;
        for (collection, field) in PROTECTED {
            // Existente: nem o valor idêntico é aceito, para não virar oráculo.
            for value in [sample(field), base[collection][0][field].clone()] {
                let mut incoming = view.clone();
                incoming[collection][0][field] = value;
                let error = write(&base, &incoming, &who).expect_err(&label);
                assert!(error.contains("finance.write"), "{label}: {error}");
            }
            // Novo.
            let mut incoming = view.clone();
            incoming[collection]
                .as_array_mut()
                .expect("lista")
                .push(json!({
                    "id": "novo-1",
                    "name": "Registro Novo",
                    "number": "0000102-75.2024.8.21.0001",
                    "client": "Cliente Novo",
                    "workspaceId": "ws-1",
                    field: sample(field)
                }));
            let error = write(&base, &incoming, &who).expect_err(&label);
            // Secretaria é barrada antes, por não poder criar processos.
            let cannot_create = collection == "processes" && label.starts_with("Secretary");
            let expected = if cannot_create {
                "processes.create"
            } else {
                "finance.write"
            };
            assert!(error.contains(expected), "{label}: {error}");
        }
    }
}

#[test]
fn a1_a2_omitir_os_campos_preserva_o_valor_do_servidor() {
    let base = persisted();
    for (label, who) in without_finance() {
        let mut incoming = project_state_for_principal(&base, &who)
            .expect("projeção")
            .state;
        incoming["contacts"][0]["name"] = json!("Cliente Renomeado");
        let saved = write(&base, &incoming, &who).expect(&label);
        assert_eq!(saved["contacts"][0]["name"], "Cliente Renomeado", "{label}");
        for (collection, field) in PROTECTED {
            assert_eq!(
                saved[collection][0][field], base[collection][0][field],
                "{label}: {collection}.{field}"
            );
        }
    }
}

#[test]
fn a1_a2_bloqueio_financeiro_impede_escrita_mesmo_de_quem_le_o_financeiro() {
    let base = persisted();
    for mode in [AccessMode::Shadow, AccessMode::Enforced] {
        let admin = PrincipalContext::from_role("u-adm", "adm.teste", PrincipalRole::MasterAdmin)
            .with_workspace("ws-1")
            .with_access_mode(mode)
            .with_now_ms(NOW_MS);
        let view = project_state_for_principal(&base, &admin)
            .expect("projeção")
            .state;
        for (collection, field) in PROTECTED {
            assert_eq!(view[collection][0][field], base[collection][0][field]);
            let mut incoming = view.clone();
            incoming[collection][0][field] = sample(field);
            assert!(write(&base, &incoming, &admin).is_ok());
            let blocked = admin.clone().with_finance_blocked(true);
            assert!(write(&base, &incoming, &blocked).is_err());
            // Reenviar o que a pessoa já lê, sem alterar, continua permitido.
            assert!(write(&base, &view, &blocked).is_ok());
        }
    }
}

#[test]
fn a2_rpv_amount_consta_das_listas_publicas() {
    assert!(SECRETARY_REDACTED_PROCESS_FIELDS.contains(&"rpvAmount"));
    assert!(PROCESS_FINANCE_FIELDS.contains(&"rpvAmount"));
}
