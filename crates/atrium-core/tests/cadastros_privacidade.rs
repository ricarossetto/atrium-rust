//! Privacidade de lançamento financeiro aninhado. Dados sintéticos.

use atrium_core::projection::{
    merge_projected_write, project_state_for_principal, PrincipalContext, PrincipalRole,
    WriteMergePolicy,
};
use atrium_core::state::validate_state;
use serde_json::json;

fn finance_reader() -> PrincipalContext {
    PrincipalContext::with_permissions(
        "u-leitura",
        "leitura.teste",
        PrincipalRole::Associate,
        ["processes.read_all", "clients.read_all", "finance.read"],
    )
    .with_workspace("ws-alpha")
}

fn owner() -> PrincipalContext {
    PrincipalContext::from_role("u-dono", "dono.teste", PrincipalRole::MasterAdmin)
        .with_workspace("ws-alpha")
}

fn state_with_private_nested() -> serde_json::Value {
    json!({
        "schemaVersion": 12,
        "processes": [{
            "id": "p-office",
            "number": "0000101-59.2026.8.21.0001",
            "client": "Cliente Teste",
            "scope": "office",
            "workspaceId": "ws-alpha",
            "expenses": [
                {
                    "id": "exp-publica",
                    "description": "Despesa publica",
                    "amount": 10,
                    "status": "pendente",
                    "scope": "office"
                },
                {
                    "id": "exp-proc-privada",
                    "description": "Despesa privada processo",
                    "amount": 77.77,
                    "status": "pendente",
                    "scope": "private",
                    "privateOwnerUserId": "u-dono"
                }
            ],
            "feeInstallments": [{
                "id": "parc-privada",
                "description": "Parcela privada",
                "amount": 12.5,
                "status": "pendente",
                "scope": "private",
                "privateOwnerUserId": "u-dono"
            }],
            "receipts": [{
                "id": "rec-privado",
                "description": "Recebimento privado",
                "amount": 8,
                "status": "recebido",
                "scope": "private",
                "privateOwnerUserId": "u-dono"
            }]
        }],
        "contacts": [{
            "id": "c-office",
            "name": "Cliente Teste",
            "scope": "office",
            "workspaceId": "ws-alpha",
            "expenses": [{
                "id": "exp-contact-privada",
                "description": "Despesa privada contato",
                "amount": 66.66,
                "status": "pendente",
                "scope": "private",
                "privateOwnerUserId": "u-dono"
            }]
        }],
        "officeExpenses": [{
            "id": "exp-topo-privada",
            "description": "Despesa privada topo",
            "amount": 5,
            "status": "pendente",
            "scope": "private",
            "privateOwnerUserId": "u-dono"
        }]
    })
}

#[test]
fn leitura_financeira_nao_ve_lancamento_privado_de_outro_usuario() {
    let state = state_with_private_nested();
    validate_state(&state, Some(12)).expect("estado sintético válido");
    let projected = project_state_for_principal(&state, &finance_reader()).expect("projeção");
    let text = projected.state.to_string();
    assert!(!text.contains("exp-proc-privada"), "{text}");
    assert!(!text.contains("exp-contact-privada"), "{text}");
    assert!(!text.contains("parc-privada"), "{text}");
    assert!(!text.contains("rec-privado"), "{text}");
    assert!(!text.contains("exp-topo-privada"), "{text}");
    assert!(text.contains("exp-publica"), "{text}");

    let owner_view = project_state_for_principal(&state, &owner()).expect("dono");
    let owner_text = owner_view.state.to_string();
    assert!(owner_text.contains("exp-proc-privada"));
    assert!(owner_text.contains("exp-contact-privada"));
}

#[test]
fn salvar_processo_preserva_lancamento_privado_oculto() {
    let persisted = state_with_private_nested();
    let reader = finance_reader();
    let projected = project_state_for_principal(&persisted, &reader).expect("projeção");
    let mut incoming = projected.state.clone();
    incoming["processes"][0]["client"] = json!("Cliente Teste Editado");
    let merged =
        merge_projected_write(&persisted, &incoming, &reader, &WriteMergePolicy::default())
            .expect("gravação do leitor");
    let text = merged.state.to_string();
    assert!(
        text.contains("exp-proc-privada"),
        "o lançamento oculto precisa permanecer: {text}"
    );
    assert!(text.contains("parc-privada"), "{text}");
    assert!(text.contains("rec-privado"), "{text}");
}

fn finance_writer() -> PrincipalContext {
    PrincipalContext::with_permissions(
        "u-escrita",
        "escrita.teste",
        PrincipalRole::Associate,
        [
            "processes.read_all",
            "clients.read_all",
            "finance.read",
            "finance.write",
        ],
    )
    .with_workspace("ws-alpha")
}

#[test]
fn excluir_pai_nao_apaga_lancamento_privado_oculto() {
    let persisted = state_with_private_nested();
    let writer = finance_writer();
    let projected = project_state_for_principal(&persisted, &writer).expect("projeção");
    let mut incoming = projected.state.clone();
    incoming["contacts"] = json!([]);
    incoming["processes"] = json!([]);
    let merged =
        merge_projected_write(&persisted, &incoming, &writer, &WriteMergePolicy::default());
    match merged {
        Err(_) => {}
        Ok(result) => {
            let text = result.state.to_string();
            assert!(
                text.contains("exp-contact-privada") && text.contains("exp-proc-privada"),
                "excluir o pai não pode apagar lançamento oculto: {text}"
            );
        }
    }
}

#[test]
fn quem_escreve_o_financeiro_nao_apaga_o_que_nao_ve() {
    let persisted = state_with_private_nested();
    let writer = finance_writer();
    let mut incoming = project_state_for_principal(&persisted, &writer)
        .expect("projeção")
        .state;
    assert!(!incoming.to_string().contains("exp-proc-privada"));
    incoming["processes"][0]["client"] = json!("Cliente Teste Editado");
    let merged =
        merge_projected_write(&persisted, &incoming, &writer, &WriteMergePolicy::default())
            .expect("gravação de quem escreve")
            .state;
    assert_eq!(merged["processes"][0]["client"], "Cliente Teste Editado");
    let text = merged.to_string();
    for id in [
        "exp-proc-privada",
        "parc-privada",
        "rec-privado",
        "exp-contact-privada",
    ] {
        assert!(text.contains(id), "{id} sumiu");
    }
}

#[test]
fn escopo_antigo_visivel_edita_sem_mudar_e_escopo_malformado_continua_oculto() {
    let persisted = json!({
        "schemaVersion": 12,
        "processes": [
            { "id": "p-visivel", "client": "Cliente", "court": "Vara A", "scope": "particular" },
            { "id": "p-malformado", "client": "Cliente", "scope": 123 },
            { "id": "p-sem-dono", "client": "Cliente", "privateOwnerUserId": "u-inexistente" }
        ]
    });
    let admin = owner();
    let mut incoming = project_state_for_principal(&persisted, &admin)
        .expect("projeção")
        .state;
    assert_eq!(incoming["processes"].as_array().unwrap().len(), 1);
    incoming["processes"][0]["court"] = json!("Vara B");
    let merged = merge_projected_write(&persisted, &incoming, &admin, &WriteMergePolicy::default())
        .expect("edição sem mexer no escopo")
        .state;
    let processes = merged["processes"].as_array().unwrap();
    assert_eq!(processes.len(), 3, "o que está oculto continua guardado");
    let edited = processes
        .iter()
        .find(|item| item["id"] == "p-visivel")
        .unwrap();
    assert_eq!(
        (&edited["court"], &edited["scope"]),
        (&json!("Vara B"), &json!("particular"))
    );
}
