//! Testes abrangentes de projeção por principal, escopo privado,
//! `captureSuppressed`, segregação financeira e guarda de escrita
//! (`merge_projected_write`).
//!
//! Todos os dados são 100% sintéticos (Advogado Teste, Cliente Teste,
//! Empresa Teste S/A, CNJs fictícios e segredos de teste claramente marcados).

use atrium_core::cnj::{compute_check_digits, format_cnj};
use atrium_core::projection::{
    classify_visibility, merge_projected_write, project_state_for_principal, AccessMode,
    PrincipalContext, PrincipalRole, ProjectionError, VisibilityScope, WriteMergePolicy,
    SECRETARY_REDACTED_PROCESS_FIELDS, SECRETARY_RESTRICTED_COLLECTIONS,
};
use atrium_core::state::{validate_state, CURRENT_SCHEMA_VERSION};
use proptest::prelude::*;
use serde_json::{json, Value};

const NOW_MS: i64 = 1_766_000_000_000; // referência sintética fixa

fn cnj(sequential: &str, year: &str, justice: &str, tribunal: &str, origin: &str) -> String {
    let base = format!("{sequential}{year}{justice}{tribunal}{origin}");
    let check = compute_check_digits(&base).expect("base CNJ sintética válida");
    format_cnj(&format!(
        "{sequential}{check}{year}{justice}{tribunal}{origin}"
    ))
}

fn by_id<'a>(state: &'a Value, collection: &str, id: &str) -> Option<&'a Value> {
    state
        .get(collection)?
        .as_array()?
        .iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
}

fn ids_of(state: &Value, collection: &str) -> Vec<String> {
    let mut ids: Vec<String> = state
        .get(collection)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    ids.sort();
    ids
}

fn rich_synthetic_state() -> Value {
    let cnj_office_a = cnj("0000101", "2024", "8", "21", "0001");
    let cnj_office_team = cnj("0000102", "2024", "8", "21", "0001");
    let cnj_office_other = cnj("0000103", "2024", "8", "21", "0001");
    let cnj_private_alice = cnj("0000201", "2024", "8", "21", "0001");
    let cnj_suppressed = cnj("0000301", "2024", "8", "21", "0001");
    let cnj_promoted = cnj("0000401", "2024", "8", "21", "0001");
    let cnj_grant_active = cnj("0000501", "2024", "8", "21", "0001");
    let cnj_grant_expired = cnj("0000502", "2024", "8", "21", "0001");
    let cnj_other_ws = cnj("0000601", "2024", "8", "21", "0001");

    json!({
        "schemaVersion": 12,
        "dataVersion": 12,
        "appVersion": "3.5.1",
        "terms": [
            {
                "id": "term-office",
                "name": "Advogado Teste Escritório",
                "registration": "OAB/RS 100001",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "active": true
            },
            {
                "id": "term-priv-alice",
                "name": "Advogada Teste Particular",
                "registration": "OAB/RS 100002",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "ownerUserId": "u-alice",
                "workspaceId": "ws-alpha",
                "active": true
            },
            {
                "id": "term-suppressed",
                "name": "Termo Suprimido Teste",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "captureSuppressed": true,
                "workspaceId": "ws-alpha",
                "active": false
            }
        ],
        "sources": [
            {
                "id": "djen-cnj",
                "name": "DJEN / CNJ Teste",
                "short": "CNJ",
                "method": "API pública oficial",
                "status": "ok",
                "lastCheck": "2025-12-01T10:00:00.000Z",
                "detail": "Ativo",
                "endpointUrl": "https://portal-sintetico.example/djen",
                "bearerToken": "sintetico-token-nao-real",
                "headers": {
                    "authorization": "Bearer sintetico-header-nao-real",
                    "accept": "application/json"
                }
            }
        ],
        "processes": [
            {
                "id": "proc-office-bob",
                "number": cnj_office_a,
                "client": "Empresa Teste S/A",
                "court": "TJRS",
                "status": "ativo",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "responsibleUserIds": ["u-bob"],
                "assignedTeamIds": ["team-civel"],
                "feeType": "fixo",
                "feeAmount": 12000,
                "feeNotes": "Honorários contratuais teste",
                "feeInstallments": [{ "id": "inst-1", "amount": 6000 }],
                "receipts": [{ "id": "rec-1", "amount": 6000 }],
                "expenses": [{ "id": "pexp-1", "amount": 250 }],
                "requisitionAmount": 5000,
                "financialSummary": { "total": 12000 },
                "movements": [
                    { "id": "mov-pub-1", "description": "Juntada de petição teste" },
                    {
                        "id": "mov-priv-alice",
                        "description": "Anotação particular secreta da Alice",
                        "scope": "private",
                        "privateOwnerUserId": "u-alice"
                    },
                    {
                        "id": "mov-sup-1",
                        "description": "Movimento suprimido teste",
                        "captureSuppressed": true
                    }
                ]
            },
            {
                "id": "proc-office-team",
                "number": cnj_office_team,
                "client": "Cliente Equipe Teste",
                "court": "TRT4",
                "status": "ativo",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "responsibleUserIds": ["u-carol"],
                "assignedTeamIds": ["team-trabalhista"],
                "feeAmount": 8500
            },
            {
                "id": "proc-office-other",
                "number": cnj_office_other,
                "client": "Cliente Alheio Escritório Teste",
                "court": "TJRS",
                "status": "ativo",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "responsibleUserIds": ["u-carol"],
                "assignedTeamIds": ["team-tributario"],
                "feeAmount": 9900
            },
            {
                "id": "proc-priv-alice",
                "number": cnj_private_alice,
                "client": "Cliente Particular Alice SEGREDO-ALICE",
                "court": "TJRS",
                "status": "ativo",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha",
                "feeAmount": 30000
            },
            {
                "id": "proc-suppressed",
                "number": cnj_suppressed,
                "client": "Cliente Suprimido SEGREDO-SUPRIMIDO",
                "court": "TJRS",
                "status": "inativo",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "captureSuppressed": true,
                "responsibleUserIds": ["u-bob"]
            },
            {
                "id": "proc-promoted-office",
                "number": cnj_promoted,
                "client": "Cliente Promovido Escritório Teste",
                "court": "TJRS",
                "status": "ativo",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "responsibleUserIds": ["u-bob"]
            },
            {
                "id": "proc-promoted-priv-sup",
                "number": cnj_promoted,
                "client": "Cópia Privada Suprimida SEGREDO-PROMO",
                "court": "TJRS",
                "status": "ativo",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "captureSuppressed": true,
                "officialProcessId": "proc-promoted-office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "proc-grant-active",
                "number": cnj_grant_active,
                "client": "Cliente Concessão Ativa Teste",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "accessGrants": [
                    { "userId": "u-bob", "expiresAtMs": NOW_MS + 60_000 }
                ]
            },
            {
                "id": "proc-grant-expired",
                "number": cnj_grant_expired,
                "client": "Cliente Concessão Expirada Teste",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "accessGrants": [
                    { "userId": "u-bob", "expiresAtMs": NOW_MS - 1_000 }
                ]
            },
            {
                "id": "proc-grant-bad-date",
                "number": cnj("0000503", "2024", "8", "21", "0001"),
                "client": "Cliente Concessão Data Inválida",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "accessGrants": [
                    { "userId": "u-bob", "expiresAt": "data-invalida" }
                ]
            },
            {
                "id": "proc-other-ws",
                "number": cnj_other_ws,
                "client": "Cliente Outro Workspace SEGREDO-WS",
                "scope": "office",
                "workspaceId": "ws-beta",
                "responsibleUserIds": ["u-admin"]
            }
        ],
        "tasks": [
            {
                "id": "task-bob",
                "title": "Protocolar réplica teste",
                "status": "aberta",
                "processId": "proc-office-bob",
                "process": cnj_office_a,
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assigneeUserId": "u-bob"
            },
            {
                "id": "task-priv-alice",
                "title": "Tarefa vinculada a processo privado Alice SEGREDO-TASK",
                "status": "aberta",
                "processId": "proc-priv-alice",
                "process": cnj_private_alice,
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "task-priv-alice-cnj-only",
                "title": "Tarefa privada por CNJ SEGREDO-TASK-CNJ",
                "status": "aberta",
                "process": cnj_private_alice,
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "task-sup-proc-link",
                "title": "Tarefa ligada ao processo suprimido",
                "status": "aberta",
                "processId": "proc-promoted-priv-sup",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "task-suppressed",
                "title": "Tarefa diretamente suprimida",
                "status": "aberta",
                "processId": "proc-office-bob",
                "captureSuppressed": true,
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "task-linked-priv-pub",
                "title": "Tarefa ligada a publicação privada",
                "status": "aberta",
                "intimationId": "pub-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assigneeUserId": "u-bob"
            },
            {
                "id": "tarefa-alias-priv-pub",
                "title": "Tarefa ligada a alias de publicação privada",
                "status": "aberta",
                "publicationId": "pub-alias-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "assigneeUserId": "u-bob"
            },
            {
                "id": "task-other-team",
                "title": "Tarefa da equipe trabalhista",
                "status": "aberta",
                "processId": "proc-office-team",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "intimations": [
            {
                "id": "pub-office-bob",
                "externalId": "djen:1001",
                "processId": "proc-office-bob",
                "process": cnj_office_a,
                "title": "Intimação escritório teste",
                "treatmentStatus": "untreated",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "pub-promoted-cnj",
                "externalId": "djen:1004",
                "process": cnj_promoted,
                "title": "Publicação do processo promovido",
                "treatmentStatus": "untreated",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "pub-priv-alice",
                "externalId": "djen:2001:private:u-alice",
                "processId": "proc-priv-alice",
                "process": cnj_private_alice,
                "title": "Publicação privada Alice SEGREDO-PUB",
                "treatmentStatus": "untreated",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "pub-alias-priv-alice",
                "externalId": "djen:2001-alias",
                "mergedInto": "pub-priv-alice",
                "title": "Alias privado Alice",
                "treatmentStatus": "untreated",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "pub-alias-office",
                "externalId": "djen:1001-alias",
                "mergedInto": "pub-office-bob",
                "processId": "proc-office-bob",
                "title": "Alias de fusão escritório",
                "treatmentStatus": "treated",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "pub-suppressed",
                "externalId": "djen:3001",
                "processId": "proc-office-bob",
                "captureSuppressed": true,
                "title": "Publicação suprimida teste",
                "treatmentStatus": "untreated",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "communications": [
            {
                "id": "comm-office-bob",
                "processId": "proc-office-bob",
                "title": "Comunicação PJe escritório teste",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "comm-priv-alice",
                "processId": "proc-priv-alice",
                "title": "Comunicação privada Alice",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            }
        ],
        "movements": [
            {
                "id": "mv-office-bob",
                "processId": "proc-office-bob",
                "description": "Movimento visível teste",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "mv-priv-alice",
                "processId": "proc-priv-alice",
                "description": "Movimento privado Alice SEGREDO-MOV",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "notes": [
            {
                "id": "note-office-bob",
                "processId": "proc-office-bob",
                "text": "Nota visível teste",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "note-priv-alice",
                "processId": "proc-priv-alice",
                "text": "Nota privada Alice SEGREDO-NOTE",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "deadlines": [
            {
                "id": "dl-office-bob",
                "processId": "proc-office-bob",
                "title": "Prazo escritório teste",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "dl-priv-alice",
                "processId": "proc-priv-alice",
                "title": "Prazo privado Alice SEGREDO-DL",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "agenda": [
            {
                "id": "ag-office-bob",
                "title": "Audiência Empresa Teste S/A",
                "processId": "proc-office-bob",
                "date": "2026-01-15",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "ag-priv-alice",
                "title": "Reunião privada Alice SEGREDO-AGENDA",
                "processId": "proc-priv-alice",
                "date": "2026-01-16",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "ag-suppressed",
                "title": "Evento suprimido teste",
                "processId": "proc-office-bob",
                "captureSuppressed": true,
                "date": "2026-01-17",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "contacts": [
            {
                "id": "ct-mixed",
                "name": "Empresa Teste S/A",
                "email": "contato@empresateste.example",
                "phone": "51999990001",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "relatedProcessNumbers": [cnj_office_a, cnj_private_alice, cnj_suppressed],
                "linkedProcessIds": ["proc-office-bob", "proc-priv-alice", "proc-suppressed"],
                "financialSummary": { "totalBilled": 12000, "pendingAmount": 6000 },
                "balance": 6000
            },
            {
                "id": "ct-only-priv",
                "name": "Contato Só Privado SEGREDO-CONTATO",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "relatedProcessNumbers": [cnj_private_alice]
            },
            {
                "id": "ct-priv-alice",
                "name": "Contato Privado Alice",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            }
        ],
        "documents": [
            {
                "id": "doc-office-bob",
                "title": "Petição Inicial Teste",
                "ownerType": "process",
                "ownerId": "proc-office-bob",
                "processId": "proc-office-bob",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "doc-priv-owner-proc",
                "title": "Documento Privado Owner SEGREDO-DOC",
                "ownerType": "process",
                "ownerId": "proc-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "doc-priv-contact",
                "title": "Documento de contato privado Alice",
                "ownerType": "contact",
                "ownerId": "ct-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "doc-missing-owner",
                "title": "Documento órfão fail-closed",
                "ownerType": "process",
                "ownerId": "proc-inexistente",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "doc-suppressed",
                "title": "Documento suprimido",
                "ownerType": "process",
                "ownerId": "proc-office-bob",
                "captureSuppressed": true,
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "calculations": [
            {
                "id": "calc-bob",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo processo Bob",
                "entrada": { "processId": "proc-office-bob" },
                "resultado": { "resumo": { "total": 12000 } },
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "calc-priv-alice",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo privado Alice SEGREDO-CALC",
                "entrada": { "processId": "proc-priv-alice" },
                "resultado": { "resumo": { "total": 30000 } },
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "calc-unlinked-no-creator",
                "schemaVersion": 1,
                "tipo": "trabalhista",
                "titulo": "Cálculo avulso sem criador",
                "entrada": {},
                "resultado": { "resumo": { "total": 1500 } },
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "officeExpenses": [
            {
                "id": "exp-office",
                "description": "Custas judiciais teste",
                "amount": 350,
                "status": "pendente",
                "processId": "proc-office-bob",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "exp-priv-alice",
                "description": "Despesa privada Alice SEGREDO-FIN",
                "amount": 900,
                "status": "pago",
                "processId": "proc-priv-alice",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "exp-suppressed",
                "description": "Despesa suprimida teste",
                "amount": 100,
                "status": "pago",
                "captureSuppressed": true,
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "financialEntries": [
            {
                "id": "fe-office",
                "description": "Honorário recebido teste",
                "amount": 6000,
                "status": "pago",
                "processId": "proc-office-bob",
                "scope": "office",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "fe-priv-alice",
                "description": "Honorário privado Alice",
                "amount": 15000,
                "status": "pago",
                "processId": "proc-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "officeRecurringExpenses": [
            {
                "id": "rec-office",
                "description": "Aluguel sala teste",
                "amount": 4500,
                "dayOfMonth": 10,
                "startMonth": "2025-01",
                "active": true,
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "officeImportRules": [
            {
                "id": "imp-rule-1",
                "pattern": "CUSTAS TESTE",
                "direction": "out",
                "linkId": "office",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }
        ],
        "invoices": [
            { "id": "inv-office", "amount": 6000, "scope": "office", "workspaceId": "ws-alpha" }
        ],
        "financialSummary": { "totalFees": 60400, "totalExpenses": 1350 },
        "financePortfolio": { "rows": [], "totals": { "fees": 60400 } },
        "insights": {
            "openTasks": 5,
            "financePortfolio": { "fees": 60400 },
            "revenueSummary": { "monthly": 10000 }
        },
        "audit": [
            {
                "id": "aud-office-1",
                "at": "2025-12-01T10:00:00.000Z",
                "action": "Processo atualizado",
                "detail": "Atualização sintética escritório",
                "actor": "Advogado Teste",
                "processId": "proc-office-bob",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "aud-priv-alice",
                "at": "2025-12-01T11:00:00.000Z",
                "action": "Processo privado criado SEGREDO-AUDIT",
                "detail": "Privado Alice",
                "actor": "Advogada Teste",
                "processId": "proc-priv-alice",
                "workspaceId": "ws-alpha"
            }
        ],
        "customPrompts": [
            { "id": "prompt-1", "title": "Resumo teste", "scope": "office", "workspaceId": "ws-alpha" }
        ],
        "customLinks": [
            { "id": "link-1", "title": "Tribunal teste", "scope": "office", "workspaceId": "ws-alpha" }
        ],
        "contactMergeHistory": [
            { "id": "cmh-1", "detail": "Histórico interno de fusão" }
        ],
        "migrationHistory": [
            { "from": 11, "to": 12, "at": "2025-12-01T00:00:00.000Z" }
        ],
        "settings": {
            "officeName": "Escritório Teste",
            "officeSlogan": "Sociedade Sintética",
            "deadlineMode": "auto",
            "dismissedBanner": false,
            "dashboardWidgets": { "enabled": true, "hidden": ["insights"] },
            "suspensions": [{ "start": "2026-12-20", "end": "2027-01-20", "label": "Recesso" }],
            "accessMode": "enforced",
            "smtpHost": "smtp.interno.example",
            "smtpPassword": "sintetico-smtp-nao-real",
            "geminiApiKey": "sintetico-gemini-nao-real",
            "aiProvider": "gemini"
        },
        "configuration": {
            "teams": [{ "id": "team-civel", "name": "Cível" }],
            "apiSecret": "sintetico-cfg-nao-real",
            "adminPolicy": "strict"
        }
    })
}

fn master_admin() -> PrincipalContext {
    PrincipalContext::from_role("u-admin", "admin.teste", PrincipalRole::MasterAdmin)
        .with_workspace("ws-alpha")
        .with_now_ms(NOW_MS)
}

fn office_principal() -> PrincipalContext {
    PrincipalContext::from_role(
        "u-principal",
        "titular.teste",
        PrincipalRole::OfficePrincipal,
    )
    .with_workspace("ws-alpha")
    .with_now_ms(NOW_MS)
}

fn alice_owner() -> PrincipalContext {
    PrincipalContext::from_role("u-alice", "alice.teste", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_now_ms(NOW_MS)
}

fn bob_associate() -> PrincipalContext {
    PrincipalContext::from_role("u-bob", "bob.teste", PrincipalRole::Associate)
        .with_workspace("ws-alpha")
        .with_now_ms(NOW_MS)
}

fn team_lawyer() -> PrincipalContext {
    PrincipalContext::from_role("u-team", "equipe.teste", PrincipalRole::Partner)
        .with_workspace("ws-alpha")
        .with_teams(["team-trabalhista"])
        .with_now_ms(NOW_MS)
}

fn secretary() -> PrincipalContext {
    PrincipalContext::from_role("u-sec", "secretaria.teste", PrincipalRole::Secretary)
        .with_workspace("ws-alpha")
        .with_now_ms(NOW_MS)
}

fn intern() -> PrincipalContext {
    PrincipalContext::from_role("u-intern", "estagiario.teste", PrincipalRole::Intern)
        .with_workspace("ws-alpha")
        .with_allowed_processes(["proc-office-bob"])
        .with_now_ms(NOW_MS)
}

fn finance_user() -> PrincipalContext {
    PrincipalContext::from_role("u-fin", "financeiro.teste", PrincipalRole::Finance)
        .with_workspace("ws-alpha")
        .with_now_ms(NOW_MS)
}

fn operations_user() -> PrincipalContext {
    PrincipalContext::from_role("u-ops", "operacoes.teste", PrincipalRole::Operations)
        .with_workspace("ws-alpha")
        .with_now_ms(NOW_MS)
}

#[test]
fn matriz_master_admin_e_office_principal_respeitam_privado_suprimido_e_segredos() {
    let persisted = rich_synthetic_state();
    let original_clone = persisted.clone();

    for principal in [master_admin(), office_principal()] {
        let proj = project_state_for_principal(&persisted, &principal).expect("projeção válida");
        assert!(validate_state(&proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());

        let serialized = serde_json::to_string(&proj.state).expect("serializa JSON");
        for marker in [
            "SEGREDO-ALICE",
            "SEGREDO-SUPRIMIDO",
            "SEGREDO-PROMO",
            "SEGREDO-TASK",
            "SEGREDO-PUB",
            "SEGREDO-MOV",
            "SEGREDO-NOTE",
            "SEGREDO-DL",
            "SEGREDO-AGENDA",
            "SEGREDO-CONTATO",
            "SEGREDO-DOC",
            "SEGREDO-CALC",
            "SEGREDO-FIN",
            "SEGREDO-AUDIT",
            "SEGREDO-WS",
            "sintetico-gemini-nao-real",
            "sintetico-smtp-nao-real",
            "sintetico-cfg-nao-real",
            "sintetico-token-nao-real",
            "sintetico-header-nao-real",
        ] {
            assert!(
                !serialized.contains(marker),
                "vazou marcador '{marker}' para {}",
                principal.role.as_str()
            );
        }

        // Processos visíveis do escritório (sem privado alheio, sem suprimidos, sem outro ws).
        assert_eq!(
            ids_of(&proj.state, "processes"),
            vec![
                "proc-grant-active",
                "proc-grant-bad-date",
                "proc-grant-expired",
                "proc-office-bob",
                "proc-office-other",
                "proc-office-team",
                "proc-promoted-office",
            ]
        );
        // Financeiro do escritório visível, privado/suprimido ocultos.
        assert_eq!(ids_of(&proj.state, "officeExpenses"), vec!["exp-office"]);
        assert_eq!(ids_of(&proj.state, "financialEntries"), vec!["fe-office"]);
        // Auditoria do escritório visível, entrada vinculada a processo privado oculta.
        assert_eq!(ids_of(&proj.state, "audit"), vec!["aud-office-1"]);
        // Aliases de fusão nunca aparecem na leitura.
        assert_eq!(
            ids_of(&proj.state, "intimations"),
            vec!["pub-office-bob", "pub-promoted-cnj"]
        );
        // contactMergeHistory nunca sai na leitura.
        assert!(proj.state.get("contactMergeHistory").is_none());
        // Settings admin não-secreta preservada, segredos removidos.
        assert_eq!(proj.state["settings"]["accessMode"], json!("enforced"));
        assert!(proj.state["settings"].get("geminiApiKey").is_none());
        assert!(proj.state["settings"].get("smtpPassword").is_none());
        assert!(proj.state["configuration"].get("apiSecret").is_none());
        assert!(proj.state["sources"][0].get("bearerToken").is_none());
        assert!(proj.state["sources"][0]["headers"]
            .get("authorization")
            .is_none());
    }

    assert_eq!(
        persisted, original_clone,
        "estado original não pode ser mutado"
    );
}

#[test]
fn dona_do_processo_privado_enxerga_seu_proprio_acervo_mas_nao_suprimido() {
    let persisted = rich_synthetic_state();
    let proj = project_state_for_principal(&persisted, &alice_owner()).expect("projeção Alice");
    assert!(validate_state(&proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());

    assert_eq!(ids_of(&proj.state, "processes"), vec!["proc-priv-alice"]);
    // Tarefas vinculadas apenas à publicação privada (mas atribuídas a Bob) ficam
    // ocultas tanto para Bob (cascata) quanto para Alice (atribuídas a terceiro).
    assert_eq!(
        ids_of(&proj.state, "tasks"),
        vec!["task-priv-alice", "task-priv-alice-cnj-only"]
    );
    assert_eq!(ids_of(&proj.state, "intimations"), vec!["pub-priv-alice"]);
    assert_eq!(
        ids_of(&proj.state, "communications"),
        vec!["comm-priv-alice"]
    );
    assert_eq!(ids_of(&proj.state, "movements"), vec!["mv-priv-alice"]);
    assert_eq!(ids_of(&proj.state, "notes"), vec!["note-priv-alice"]);
    assert_eq!(ids_of(&proj.state, "deadlines"), vec!["dl-priv-alice"]);
    assert_eq!(ids_of(&proj.state, "agenda"), vec!["ag-priv-alice"]);
    assert_eq!(
        ids_of(&proj.state, "documents"),
        vec!["doc-priv-contact", "doc-priv-owner-proc"]
    );
    assert_eq!(ids_of(&proj.state, "calculations"), vec!["calc-priv-alice"]);
    assert_eq!(ids_of(&proj.state, "terms"), vec!["term-priv-alice"]);
    // Alice é associate sem finance.read: mesmo seu lançamento privado não sai na projeção.
    assert_eq!(ids_of(&proj.state, "officeExpenses"), Vec::<String>::new());
    // Cópia privada suprimida continua invisível até para a dona.
    assert!(by_id(&proj.state, "processes", "proc-promoted-priv-sup").is_none());
    assert!(by_id(&proj.state, "terms", "term-suppressed").is_none());
}

#[test]
fn advogado_comum_equipe_estagiario_secretaria_financeiro_e_operacoes() {
    let persisted = rich_synthetic_state();

    // Advogado comum (bob): responsável por proc-office-bob + promovido + grant ativo.
    let bob_proj = project_state_for_principal(&persisted, &bob_associate()).expect("bob");
    assert!(validate_state(&bob_proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
    assert_eq!(
        ids_of(&bob_proj.state, "processes"),
        vec![
            "proc-grant-active",
            "proc-office-bob",
            "proc-promoted-office"
        ]
    );
    let bob_proc = by_id(&bob_proj.state, "processes", "proc-office-bob").expect("proc bob");
    for fin_field in SECRETARY_REDACTED_PROCESS_FIELDS {
        assert!(bob_proc.get(fin_field).is_none(), "campo {fin_field} vazou");
    }
    assert!(bob_proc.get("financialSummary").is_none());
    // Sub-itens aninhados: apenas mov-pub-1 sobrevive.
    let movs: Vec<&str> = bob_proc["movements"]
        .as_array()
        .expect("movements")
        .iter()
        .filter_map(|m| m.get("id").and_then(Value::as_str))
        .collect();
    assert_eq!(movs, vec!["mov-pub-1"]);
    // Contato misto mantém apenas a referência visível e remove financeiro.
    let ct = by_id(&bob_proj.state, "contacts", "ct-mixed").expect("ct-mixed");
    assert_eq!(
        ct["relatedProcessNumbers"],
        json!([persisted["processes"][0]["number"]])
    );
    assert_eq!(ct["linkedProcessIds"], json!(["proc-office-bob"]));
    assert!(ct.get("financialSummary").is_none());
    assert!(ct.get("balance").is_none());
    assert!(by_id(&bob_proj.state, "contacts", "ct-only-priv").is_none());
    // Financeiro zerado e blocos financeiros de topo/insights removidos.
    for col in [
        "officeExpenses",
        "financialEntries",
        "officeRecurringExpenses",
        "officeImportRules",
        "invoices",
        "audit",
        "migrationHistory",
    ] {
        assert_eq!(
            bob_proj.state[col],
            json!([]),
            "coleção {col} deveria estar vazia para associado"
        );
    }
    assert!(bob_proj.state.get("financialSummary").is_none());
    assert!(bob_proj.state.get("financePortfolio").is_none());
    assert_eq!(bob_proj.state["insights"], json!({ "openTasks": 5 }));
    assert_eq!(bob_proj.state["configuration"], json!({}));
    assert!(bob_proj.state["settings"].get("accessMode").is_none());
    assert!(bob_proj.state["settings"].get("smtpHost").is_none());
    assert!(bob_proj.state["settings"].get("geminiApiKey").is_none());
    assert_eq!(
        bob_proj.state["settings"]["officeName"],
        json!("Escritório Teste")
    );
    assert!(bob_proj.state["sources"][0].get("endpointUrl").is_none());
    assert_eq!(bob_proj.state["sources"][0]["status"], json!("ok"));
    assert!(!serde_json::to_string(&bob_proj.state)
        .expect("json")
        .contains("SEGREDO-"));
    // CNJ do processo privado não aparece em lugar nenhum para bob.
    let priv_cnj = persisted["processes"][3]["number"]
        .as_str()
        .expect("cnj priv");
    assert!(!serde_json::to_string(&bob_proj.state)
        .expect("json")
        .contains(priv_cnj));

    // Advogado de equipe específica (team-trabalhista).
    let team_proj = project_state_for_principal(&persisted, &team_lawyer()).expect("equipe");
    assert_eq!(
        ids_of(&team_proj.state, "processes"),
        vec!["proc-office-team"]
    );
    assert_eq!(ids_of(&team_proj.state, "tasks"), vec!["task-other-team"]);

    // Estagiário (permissões vazias legítimas, allowed_process_ids: ["proc-office-bob"]).
    let intern_proj = project_state_for_principal(&persisted, &intern()).expect("estagiario");
    assert!(validate_state(&intern_proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
    assert_eq!(
        ids_of(&intern_proj.state, "processes"),
        vec!["proc-office-bob"]
    );
    assert_eq!(
        ids_of(&intern_proj.state, "officeExpenses"),
        Vec::<String>::new()
    );
    assert_eq!(ids_of(&intern_proj.state, "audit"), Vec::<String>::new());
    assert_eq!(ids_of(&intern_proj.state, "calculations"), vec!["calc-bob"]);

    // Secretaria: restringe as 9 coleções mesmo em AccessMode::Shadow!
    let sec_shadow = secretary().with_access_mode(AccessMode::Shadow);
    let sec_proj = project_state_for_principal(&persisted, &sec_shadow).expect("secretaria");
    assert!(validate_state(&sec_proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
    for col in SECRETARY_RESTRICTED_COLLECTIONS {
        assert_eq!(
            sec_proj.state[col],
            json!([]),
            "secretaria não pode ver {col}"
        );
    }
    assert!(by_id(&sec_proj.state, "processes", "proc-office-bob").is_some());
    assert!(by_id(&sec_proj.state, "processes", "proc-priv-alice").is_none());
    let sec_proc = by_id(&sec_proj.state, "processes", "proc-office-bob").expect("proc sec");
    for field in SECRETARY_REDACTED_PROCESS_FIELDS {
        assert!(sec_proc.get(field).is_none());
    }

    // Financeiro: vê coleções financeiras do escritório (exceto privado/suprimido) e clientes.
    let fin_proj = project_state_for_principal(&persisted, &finance_user()).expect("financeiro");
    assert!(validate_state(&fin_proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
    assert_eq!(
        ids_of(&fin_proj.state, "officeExpenses"),
        vec!["exp-office"]
    );
    assert_eq!(
        ids_of(&fin_proj.state, "financialEntries"),
        vec!["fe-office"]
    );
    assert_eq!(ids_of(&fin_proj.state, "processes"), Vec::<String>::new());
    assert_eq!(ids_of(&fin_proj.state, "audit"), Vec::<String>::new());
    assert!(fin_proj.state.get("financialSummary").is_some());

    // Operações: vê auditoria (sem refs privadas) e settings/configuration, zero financeiro.
    let ops_proj = project_state_for_principal(&persisted, &operations_user()).expect("operacoes");
    assert_eq!(ids_of(&ops_proj.state, "audit"), vec!["aud-office-1"]);
    assert_eq!(ops_proj.state["settings"]["accessMode"], json!("enforced"));
    assert_eq!(
        ids_of(&ops_proj.state, "officeExpenses"),
        Vec::<String>::new()
    );
    assert_eq!(ids_of(&ops_proj.state, "processes"), Vec::<String>::new());
}

#[test]
fn fail_closed_papel_desconhecido_e_permissoes_vazias() {
    let persisted = rich_synthetic_state();

    // Papel desconhecido mesmo com permissões forjadas e allowed_process_ids.
    let evil_unknown = PrincipalContext::with_permissions(
        "u-evil",
        "evil.teste",
        PrincipalRole::Unknown,
        [
            "office.manage",
            "office.principal",
            "processes.read_all",
            "finance.read",
            "finance.write",
            "audit.read",
            "settings.manage",
        ],
    )
    .with_workspace("ws-alpha")
    .with_allowed_processes(["proc-office-bob", "proc-priv-alice"]);
    assert!(evil_unknown.effective_permissions().is_empty());
    assert!(!evil_unknown.can_read_finance());
    assert!(!evil_unknown.can_write_finance());
    assert!(!evil_unknown.can_read_audit());
    assert!(!evil_unknown.can_manage_settings());

    let proj = project_state_for_principal(&persisted, &evil_unknown).expect("projeção unknown");
    assert!(validate_state(&proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
    for col in [
        "processes",
        "tasks",
        "intimations",
        "communications",
        "movements",
        "notes",
        "deadlines",
        "agenda",
        "contacts",
        "documents",
        "calculations",
        "terms",
        "officeExpenses",
        "financialEntries",
        "officeRecurringExpenses",
        "officeImportRules",
        "invoices",
        "audit",
        "sources",
        "customPrompts",
        "customLinks",
        "migrationHistory",
    ] {
        assert_eq!(proj.state[col], json!([]), "unknown viu {col}");
    }
    assert_eq!(proj.state["settings"], json!({}));
    assert_eq!(proj.state["configuration"], json!({}));

    // OfficeManager construído com conjunto vazio de permissões não recebe privilégio.
    let empty_mgr = PrincipalContext::with_permissions(
        "u-empty",
        "empty.teste",
        PrincipalRole::OfficeManager,
        Vec::<String>::new(),
    )
    .with_workspace("ws-alpha");
    assert!(empty_mgr.effective_permissions().is_empty());
    assert!(!empty_mgr.is_manager());
    assert!(!empty_mgr.can_read_finance());
    assert!(!empty_mgr.can_read_audit());
    let empty_proj = project_state_for_principal(&persisted, &empty_mgr).expect("empty mgr");
    assert_eq!(ids_of(&empty_proj.state, "processes"), Vec::<String>::new());
    assert_eq!(
        ids_of(&empty_proj.state, "officeExpenses"),
        Vec::<String>::new()
    );
    assert_eq!(ids_of(&empty_proj.state, "audit"), Vec::<String>::new());

    // Deserialização de papel desconhecido e alias officeId.
    let parsed: PrincipalContext = serde_json::from_value(json!({
        "userId": "u-x",
        "username": "x.teste",
        "role": "super_hacker",
        "officeId": "ws-alpha",
        "permissions": ["office.manage"]
    }))
    .expect("desserializa fail-closed");
    assert_eq!(parsed.role, PrincipalRole::Unknown);
    assert_eq!(parsed.workspace_id.as_deref(), Some("ws-alpha"));
    assert!(parsed.effective_permissions().is_empty());

    // OfficeManager não recebe office.principal mesmo se listado manualmente.
    let spoofed_principal = PrincipalContext::with_permissions(
        "u-mgr",
        "mgr.teste",
        PrincipalRole::OfficeManager,
        ["office.manage", "office.principal"],
    );
    assert!(!spoofed_principal.has_permission("office.principal"));

    // Principal sem workspace_id falha fechado contra registros marcados com workspaceId.
    let no_ws_admin =
        PrincipalContext::from_role("u-nows", "nows.teste", PrincipalRole::MasterAdmin)
            .with_now_ms(NOW_MS);
    let no_ws_proj = project_state_for_principal(&persisted, &no_ws_admin).expect("sem ws");
    assert_eq!(ids_of(&no_ws_proj.state, "processes"), Vec::<String>::new());
}

#[test]
fn roundtrip_completo_preserva_100_porcento_dos_ocultos_e_salva_edicao_legitima() {
    let persisted = rich_synthetic_state();
    let policy = WriteMergePolicy::default();

    // 1. Roundtrip como associado (bob)
    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("projeção bob");
    let mut edited = proj.state.clone();
    // Edição legítima em tarefa visível, contato visível e preferência pessoal de UI.
    if let Some(tasks) = edited["tasks"].as_array_mut() {
        for task in tasks {
            if task["id"] == "task-bob" {
                task["title"] = json!("Réplica protocolada (editada por bob)");
            }
        }
    }
    if let Some(contacts) = edited["contacts"].as_array_mut() {
        for ct in contacts {
            if ct["id"] == "ct-mixed" {
                ct["phone"] = json!("51988887777");
            }
        }
    }
    edited["settings"]["dismissedBanner"] = json!(true);

    let merged = merge_projected_write(&persisted, &edited, &bob, &policy)
        .expect("mesclagem legítima deve passar");
    assert!(validate_state(&merged.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());

    // Edição legítima foi salva.
    assert_eq!(
        by_id(&merged.state, "tasks", "task-bob").expect("task-bob")["title"],
        json!("Réplica protocolada (editada por bob)")
    );
    assert_eq!(
        by_id(&merged.state, "contacts", "ct-mixed").expect("ct-mixed")["phone"],
        json!("51988887777")
    );
    assert_eq!(merged.state["settings"]["dismissedBanner"], json!(true));
    assert!(merged.modified_collections.contains(&"tasks".to_string()));
    assert!(merged
        .modified_collections
        .contains(&"contacts".to_string()));
    assert!(merged
        .modified_collections
        .contains(&"settings".to_string()));

    // 100% dos registros ocultos sobreviveram intactos.
    for (col, id) in [
        ("processes", "proc-priv-alice"),
        ("processes", "proc-suppressed"),
        ("processes", "proc-promoted-priv-sup"),
        ("processes", "proc-office-other"),
        ("processes", "proc-other-ws"),
        ("tasks", "task-priv-alice"),
        ("tasks", "task-priv-alice-cnj-only"),
        ("tasks", "task-sup-proc-link"),
        ("tasks", "task-suppressed"),
        ("tasks", "task-linked-priv-pub"),
        ("tasks", "tarefa-alias-priv-pub"),
        ("intimations", "pub-priv-alice"),
        ("intimations", "pub-alias-priv-alice"),
        ("intimations", "pub-alias-office"),
        ("intimations", "pub-suppressed"),
        ("communications", "comm-priv-alice"),
        ("movements", "mv-priv-alice"),
        ("notes", "note-priv-alice"),
        ("deadlines", "dl-priv-alice"),
        ("agenda", "ag-priv-alice"),
        ("agenda", "ag-suppressed"),
        ("contacts", "ct-only-priv"),
        ("contacts", "ct-priv-alice"),
        ("documents", "doc-priv-owner-proc"),
        ("documents", "doc-priv-contact"),
        ("documents", "doc-suppressed"),
        ("calculations", "calc-priv-alice"),
        ("calculations", "calc-unlinked-no-creator"),
        ("officeExpenses", "exp-office"),
        ("officeExpenses", "exp-priv-alice"),
        ("officeExpenses", "exp-suppressed"),
        ("financialEntries", "fe-office"),
        ("financialEntries", "fe-priv-alice"),
        ("officeRecurringExpenses", "rec-office"),
        ("officeImportRules", "imp-rule-1"),
        ("invoices", "inv-office"),
        ("audit", "aud-office-1"),
        ("audit", "aud-priv-alice"),
        ("terms", "term-office"),
        ("terms", "term-priv-alice"),
        ("terms", "term-suppressed"),
    ] {
        assert_eq!(
            by_id(&merged.state, col, id),
            by_id(&persisted, col, id),
            "registro oculto {col}:{id} não sobreviveu intacto"
        );
    }

    // Campos financeiros e referências ocultas em registros visíveis sobreviveram.
    let proc_bob = by_id(&merged.state, "processes", "proc-office-bob").expect("proc-bob");
    assert_eq!(proc_bob["feeAmount"], json!(12000));
    assert_eq!(
        proc_bob["feeInstallments"],
        persisted["processes"][0]["feeInstallments"]
    );
    // Sub-itens aninhados: ordem determinística [ocultos..., visíveis...], todos intactos.
    assert_eq!(
        ids_of(proc_bob, "movements"),
        vec!["mov-priv-alice", "mov-pub-1", "mov-sup-1"]
    );
    for mov_id in ["mov-priv-alice", "mov-pub-1", "mov-sup-1"] {
        assert_eq!(
            by_id(proc_bob, "movements", mov_id),
            by_id(&persisted["processes"][0], "movements", mov_id)
        );
    }

    let ct_mixed = by_id(&merged.state, "contacts", "ct-mixed").expect("ct-mixed");
    assert_eq!(
        ct_mixed["financialSummary"],
        persisted["contacts"][0]["financialSummary"]
    );
    assert_eq!(
        ct_mixed["relatedProcessNumbers"],
        persisted["contacts"][0]["relatedProcessNumbers"]
    );
    assert_eq!(
        ct_mixed["linkedProcessIds"],
        persisted["contacts"][0]["linkedProcessIds"]
    );

    // Blocos admin/financeiros de topo, contactMergeHistory e migrationHistory preservados.
    assert_eq!(
        merged.state["financialSummary"],
        persisted["financialSummary"]
    );
    assert_eq!(
        merged.state["financePortfolio"],
        persisted["financePortfolio"]
    );
    assert_eq!(merged.state["insights"], persisted["insights"]);
    assert_eq!(
        merged.state["migrationHistory"],
        persisted["migrationHistory"]
    );
    assert_eq!(
        merged.state["contactMergeHistory"],
        persisted["contactMergeHistory"]
    );
    assert_eq!(merged.state["settings"]["accessMode"], json!("enforced"));
    assert_eq!(
        merged.state["settings"]["smtpHost"],
        json!("smtp.interno.example")
    );
    assert_eq!(
        merged.state["configuration"]["adminPolicy"],
        json!("strict")
    );
    assert_eq!(
        merged.state["sources"][0]["endpointUrl"],
        json!("https://portal-sintetico.example/djen")
    );
    // Segredos residuais do persistido nunca são regravados.
    assert!(merged.state["settings"].get("geminiApiKey").is_none());
    assert!(merged.state["settings"].get("smtpPassword").is_none());
    assert!(merged.state["configuration"].get("apiSecret").is_none());
    assert!(merged.state["sources"][0].get("bearerToken").is_none());
    assert!(merged.stripped_secret_keys >= 4);

    // 2. Roundtrip como secretaria em modo sombra
    let sec = secretary().with_access_mode(AccessMode::Shadow);
    let sec_proj = project_state_for_principal(&persisted, &sec).expect("projeção sec");
    let mut sec_edit = sec_proj.state.clone();
    if let Some(procs) = sec_edit["processes"].as_array_mut() {
        for p in procs {
            if p["id"] == "proc-office-bob" {
                p["status"] = json!("em_revisao_etiqueta");
            }
        }
    }
    let sec_merged =
        merge_projected_write(&persisted, &sec_edit, &sec, &policy).expect("roundtrip secretaria");
    assert!(validate_state(&sec_merged.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
    assert_eq!(
        by_id(&sec_merged.state, "processes", "proc-office-bob").expect("p")["status"],
        json!("em_revisao_etiqueta")
    );
    assert_eq!(
        by_id(&sec_merged.state, "processes", "proc-office-bob").expect("p")["feeAmount"],
        json!(12000)
    );
    assert_eq!(
        ids_of(&sec_merged.state, "intimations"),
        ids_of(&persisted, "intimations")
    );
    assert_eq!(
        ids_of(&sec_merged.state, "officeExpenses"),
        ids_of(&persisted, "officeExpenses")
    );
}

#[test]
fn guardas_de_escrita_recusam_colisao_financeiro_admin_e_remocao_de_auditoria() {
    let persisted = rich_synthetic_state();
    let policy = WriteMergePolicy::default();
    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("proj bob");

    // 1. Colisão com ID de processo privado oculto.
    let mut attack = proj.state.clone();
    attack["processes"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "proc-priv-alice",
            "client": "Sobrescrita maliciosa",
            "scope": "office"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::HiddenRecordCollision { collection, record_id })
        if collection == "processes" && record_id == "proc-priv-alice"
    ));

    // 2. Colisão com externalId de publicação oculta.
    let mut attack = proj.state.clone();
    attack["intimations"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "pub-forjada",
            "externalId": "djen:2001:private:u-alice",
            "title": "Tentativa de colisão"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::HiddenRecordCollision { collection, .. })
        if collection == "intimations"
    ));

    // 3. Injeção financeira sem finance.write.
    let mut attack = proj.state.clone();
    attack["officeExpenses"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "exp-forjada",
            "description": "Despesa fabricada",
            "amount": 99999,
            "status": "pago"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "officeExpenses"
    ));

    // 4. Alterar honorários em processo visível sem finance.write.
    let mut attack = proj.state.clone();
    attack["processes"][0]["feeAmount"] = json!(1);
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "processes.feeAmount"
    ));

    // 5. Alterar bloco financeiro de topo sem finance.write.
    let mut attack = proj.state.clone();
    attack["financialSummary"] = json!({ "totalFees": 0 });
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "financialSummary"
    ));

    // 6. Alterar configuração administrativa ou injetar geminiApiKey.
    let mut attack = proj.state.clone();
    attack["settings"]["accessMode"] = json!("shadow");
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "settings.accessMode"
    ));
    let mut attack = proj.state.clone();
    attack["settings"]["officeName"] = json!("Escritório Sequestrado");
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "settings.officeName"
    ));
    let mut attack = proj.state.clone();
    attack["settings"]["geminiApiKey"] = json!("sintetico-injecao");
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "settings.geminiApiKey"
    ));

    // 7. Remover entrada de auditoria (mesmo por master_admin!).
    let admin = master_admin();
    let admin_proj = project_state_for_principal(&persisted, &admin).expect("proj admin");
    let mut admin_attack = admin_proj.state.clone();
    admin_attack["audit"] = json!([]);
    assert!(matches!(
        merge_projected_write(&persisted, &admin_attack, &admin, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "audit"
    ));

    // 8. Colisão com entrada de auditoria oculta para não-auditor.
    let mut attack = proj.state.clone();
    attack["audit"] = json!([{ "id": "aud-office-1", "action": "forjada" }]);
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::HiddenRecordCollision { collection, record_id })
        if collection == "audit" && record_id == "aud-office-1"
    ));

    // 9. Alterar configuration ou sources sem permissão.
    let mut attack = proj.state.clone();
    attack["configuration"] = json!({ "adminPolicy": "off" });
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "configuration"
    ));
    let mut attack = proj.state.clone();
    attack["sources"][0]["status"] = json!("off");
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "sources"
    ));

    // 10. Escalonamento: trocar escopo de office para private ou alterar assignedTeamIds.
    let mut attack = proj.state.clone();
    attack["processes"][0]["scope"] = json!("private");
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "processes"
    ));
    let mut attack = proj.state.clone();
    attack["processes"][0]["assignedTeamIds"] = json!(["team-trabalhista"]);
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "processes"
    ));

    // 11. Plantar novo registro privado em nome de terceiro ou vinculado a processo oculto.
    let mut attack = proj.state.clone();
    attack["tasks"].as_array_mut().expect("arr").push(json!({
        "id": "task-plantada",
        "title": "Plantada",
        "scope": "private",
        "privateOwnerUserId": "u-alice"
    }));
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "tasks"
    ));
    let mut attack = proj.state.clone();
    attack["tasks"].as_array_mut().expect("arr").push(json!({
        "id": "task-vinculo-oculto",
        "title": "Tentativa",
        "processId": "proc-priv-alice"
    }));
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "tasks"
    ));

    // 12. Financeiro somente leitura (finance.read sem finance.write) e finance_blocked_by_plan.
    let fin_ro = PrincipalContext::with_permissions(
        "u-fin-ro",
        "finro.teste",
        PrincipalRole::Finance,
        ["finance.read"],
    )
    .with_workspace("ws-alpha");
    let fin_ro_proj = project_state_for_principal(&persisted, &fin_ro).expect("proj fin ro");
    assert!(merge_projected_write(&persisted, &fin_ro_proj.state, &fin_ro, &policy).is_ok());
    let mut fin_ro_attack = fin_ro_proj.state.clone();
    fin_ro_attack["officeExpenses"][0]["amount"] = json!(1);
    assert!(matches!(
        merge_projected_write(&persisted, &fin_ro_attack, &fin_ro, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "officeExpenses"
    ));

    let fin_blocked = finance_user().with_finance_blocked(true);
    let fin_b_proj = project_state_for_principal(&persisted, &fin_blocked).expect("fin blocked");
    let mut fin_b_attack = fin_b_proj.state.clone();
    fin_b_attack["officeExpenses"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "exp-blocked",
            "description": "Bloqueada pelo plano",
            "amount": 50,
            "status": "pendente"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &fin_b_attack, &fin_blocked, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "officeExpenses"
    ));

    // 13. Financeiro com finance.write pode criar lançamento de escritório,
    // mas não pode colidir com lançamento privado de Alice.
    let fin = finance_user();
    let fin_proj = project_state_for_principal(&persisted, &fin).expect("proj fin");
    let mut fin_ok = fin_proj.state.clone();
    fin_ok["officeExpenses"]
        .as_array_mut()
        .expect("arr")
        .push(json!({
            "id": "exp-nova-fin",
            "description": "Nova custa escritório",
            "amount": 220,
            "status": "pendente",
            "processId": "proc-office-bob"
        }));
    let fin_merged =
        merge_projected_write(&persisted, &fin_ok, &fin, &policy).expect("finance write ok");
    assert_eq!(
        by_id(&fin_merged.state, "officeExpenses", "exp-nova-fin").expect("nova")
            ["createdByUserId"],
        json!("u-fin")
    );
    assert_eq!(
        by_id(&fin_merged.state, "officeExpenses", "exp-priv-alice"),
        by_id(&persisted, "officeExpenses", "exp-priv-alice")
    );

    // 14. Chave perigosa e downgrade/schema futuro são recusados.
    let mut proto_attack = proj.state.clone();
    proto_attack["__proto__"] = json!({ "polluted": true });
    assert!(matches!(
        merge_projected_write(&persisted, &proto_attack, &bob, &policy),
        Err(ProjectionError::InvalidState(_))
    ));
    let mut downgrade = proj.state.clone();
    downgrade["schemaVersion"] = json!(11);
    assert!(matches!(
        merge_projected_write(&persisted, &downgrade, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "schemaVersion"
    ));
    let mut future = proj.state.clone();
    future["schemaVersion"] = json!(13);
    assert!(matches!(
        merge_projected_write(&persisted, &future, &bob, &policy),
        Err(ProjectionError::InvalidState(_))
    ));
}

#[test]
fn politica_strict_criacao_privada_determinismo_e_etag() {
    let persisted = rich_synthetic_state();
    let bob = bob_associate();

    // Política strict bloqueia edição direta em documents e communications.
    let strict = WriteMergePolicy::strict();
    let bob_proj = project_state_for_principal(&persisted, &bob).expect("proj bob");
    let mut doc_edit = bob_proj.state.clone();
    doc_edit["documents"][0]["title"] = json!("Alterado diretamente");
    assert!(matches!(
        merge_projected_write(&persisted, &doc_edit, &bob, &strict),
        Err(ProjectionError::UnauthorizedMutation { target, .. })
        if target == "documents"
    ));

    // Criação privada autorizada pela política carimba o ator.
    let priv_policy = WriteMergePolicy {
        allow_private_creation: true,
        ..WriteMergePolicy::default()
    };
    let mut priv_add = bob_proj.state.clone();
    priv_add["tasks"].as_array_mut().expect("arr").push(json!({
        "id": "task-bob-priv",
        "title": "Tarefa particular Bob",
        "scope": "private"
    }));
    let merged = merge_projected_write(&persisted, &priv_add, &bob, &priv_policy)
        .expect("criação privada legítima");
    let created = by_id(&merged.state, "tasks", "task-bob-priv").expect("criada");
    assert_eq!(created["scope"], json!("private"));
    assert_eq!(created["privateOwnerUserId"], json!("u-bob"));

    // Determinismo e unicidade de principal_tag / ETag.
    let p1 = project_state_for_principal(&persisted, &bob).expect("p1");
    let p2 = project_state_for_principal(&persisted, &bob).expect("p2");
    assert_eq!(p1.state, p2.state);
    assert_eq!(p1.principal_tag, p2.principal_tag);
    assert_eq!(
        bob.etag_for_revision("rev-1"),
        bob.etag_for_revision("rev-1")
    );
    assert_ne!(
        bob.etag_for_revision("rev-1"),
        team_lawyer().etag_for_revision("rev-1")
    );
    assert_ne!(
        bob.etag_for_revision("rev-1"),
        bob.clone()
            .with_access_mode(AccessMode::Shadow)
            .etag_for_revision("rev-1")
    );
    assert_ne!(
        bob.etag_for_revision("rev-1"),
        bob.clone()
            .with_allowed_processes(["proc-x"])
            .etag_for_revision("rev-1")
    );

    // classify_visibility
    assert_eq!(
        classify_visibility(&persisted["processes"][0]),
        VisibilityScope::Office
    );
    assert_eq!(
        classify_visibility(&persisted["processes"][3]),
        VisibilityScope::Private
    );
    assert_eq!(
        classify_visibility(&persisted["processes"][4]),
        VisibilityScope::Suppressed
    );
    assert_eq!(
        classify_visibility(&persisted["intimations"][4]),
        VisibilityScope::Suppressed
    );
}

proptest! {
    #[test]
    fn prop_roundtrip_nao_vaza_privado_e_preserva_registro_oculto(
        edited_title in "[A-Za-z0-9 ]{1,40}",
        user_idx in 0usize..4usize
    ) {
        let persisted = rich_synthetic_state();
        let principal = match user_idx {
            0 => bob_associate(),
            1 => team_lawyer(),
            2 => secretary(),
            _ => intern(),
        };
        let proj = project_state_for_principal(&persisted, &principal).expect("projeção");
        prop_assert!(validate_state(&proj.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());

        let json_out = serde_json::to_string(&proj.state).expect("json");
        prop_assert!(!json_out.contains("SEGREDO-ALICE"));
        prop_assert!(!json_out.contains("SEGREDO-SUPRIMIDO"));
        prop_assert!(!json_out.contains("sintetico-gemini-nao-real"));

        let mut edited = proj.state.clone();
        if let Some(tasks) = edited.get_mut("tasks").and_then(Value::as_array_mut) {
            if let Some(first) = tasks.first_mut() {
                first["title"] = Value::String(edited_title);
            }
        }
        let merged = merge_projected_write(
            &persisted,
            &edited,
            &principal,
            &WriteMergePolicy::default(),
        )
        .expect("roundtrip");
        prop_assert!(validate_state(&merged.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());
        prop_assert_eq!(
            by_id(&merged.state, "processes", "proc-priv-alice"),
            by_id(&persisted, "processes", "proc-priv-alice")
        );
        prop_assert_eq!(
            by_id(&merged.state, "officeExpenses", "exp-priv-alice"),
            by_id(&persisted, "officeExpenses", "exp-priv-alice")
        );
        prop_assert_eq!(
            by_id(&merged.state, "audit", "aud-priv-alice"),
            by_id(&persisted, "audit", "aud-priv-alice")
        );
    }
}

// ---------------------------------------------------------------------------
// Regressões dos achados de REV-CORE-PROJECTION (B-1..B-7, I-1..I-4, S-1)
// ---------------------------------------------------------------------------

#[test]
fn regressao_b1_calculos_ocultos_nao_sao_evictados_pelo_teto_200_e_s1_metadados() {
    let mut persisted = rich_synthetic_state();
    // Inclui externalId e promotedFromPrivateAt em cálculo oculto (S-1).
    persisted["calculations"][1]["externalId"] = json!("calc-ext-alice");
    persisted["calculations"][1]["promotedFromPrivateAt"] = json!("2025-12-01T00:00:00.000Z");

    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("projeção bob");
    let mut attack = proj.state.clone();
    let mut many: Vec<Value> = Vec::with_capacity(200);
    for i in 0..200 {
        many.push(json!({
            "id": format!("calc-flood-{i}"),
            "schemaVersion": 1,
            "tipo": "civel",
            "titulo": format!("Flood {i}"),
            "entrada": { "processId": "proc-office-bob" },
            "resultado": { "resumo": { "total": i } },
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    }
    attack["calculations"] = Value::Array(many);

    // 200 visíveis + ocultos (> MAX_CALCULATIONS) deve falhar fechado em vez de destruir ocultos.
    let err = merge_projected_write(&persisted, &attack, &bob, &WriteMergePolicy::default())
        .expect_err("excesso de cálculos deve ser recusado");
    assert!(matches!(err, ProjectionError::InvalidState(_)));

    // Roundtrip legítimo preserva externalId e promotedFromPrivateAt (S-1).
    let ok = merge_projected_write(&persisted, &proj.state, &bob, &WriteMergePolicy::default())
        .expect("roundtrip válido");
    let priv_calc = by_id(&ok.state, "calculations", "calc-priv-alice").expect("calc alice");
    assert_eq!(priv_calc["externalId"], json!("calc-ext-alice"));
    assert_eq!(
        priv_calc["promotedFromPrivateAt"],
        json!("2025-12-01T00:00:00.000Z")
    );
}

#[test]
fn regressao_b2_bloqueia_plantio_privado_via_office_com_owner_user_id() {
    let persisted = rich_synthetic_state();
    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("proj bob");
    let policy = WriteMergePolicy::default(); // allow_private_creation: false

    for (id, owner_id) in [("trojan-alice", "u-alice"), ("trojan-bob-self", "u-bob")] {
        let mut attack = proj.state.clone();
        attack["tasks"].as_array_mut().expect("tasks").push(json!({
            "id": id,
            "title": "Trojan privado",
            "scope": "office",
            "ownerUserId": owner_id,
            "workspaceId": "ws-alpha"
        }));
        assert!(
            matches!(
                merge_projected_write(&persisted, &attack, &bob, &policy),
                Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
            ),
            "deve bloquear {id}"
        );
    }

    // Sem scope explícito mas com ownerUserId também deve ser barrado.
    let mut attack = proj.state.clone();
    attack["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "trojan-no-scope",
        "title": "Trojan sem scope",
        "ownerUserId": "u-alice",
        "workspaceId": "ws-alpha"
    }));
    assert!(matches!(
        merge_projected_write(&persisted, &attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
    ));

    // Mesmo com allow_private_creation: true, scope:"office" + ownerUserId conflita e é recusado.
    let priv_policy = WriteMergePolicy {
        allow_private_creation: true,
        ..WriteMergePolicy::default()
    };
    let mut conflict = proj.state.clone();
    conflict["tasks"]
        .as_array_mut()
        .expect("tasks")
        .push(json!({
            "id": "trojan-conflict",
            "title": "Conflito de escopo",
            "scope": "office",
            "ownerUserId": "u-bob",
            "workspaceId": "ws-alpha"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &conflict, &bob, &priv_policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
    ));

    // Tipo não string para scope/ownerUserId também falha fechado.
    let mut malformed = proj.state.clone();
    malformed["tasks"]
        .as_array_mut()
        .expect("tasks")
        .push(json!({
            "id": "trojan-malformed",
            "title": "Tipo inválido",
            "ownerUserId": 123,
            "workspaceId": "ws-alpha"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &malformed, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
    ));
}

#[test]
fn regressao_b3_workspace_imutavel_relink_subitens_e_termos_oficiais() {
    let persisted = rich_synthetic_state();
    let policy = WriteMergePolicy::default();
    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("proj bob");

    // 1. Escape cross-workspace em update (usuário comum e gestor com processes.assign).
    let mut ws_task = proj.state.clone();
    ws_task["tasks"][0]["workspaceId"] = json!("ws-beta");
    assert!(matches!(
        merge_projected_write(&persisted, &ws_task, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
    ));

    let admin = master_admin();
    let admin_proj = project_state_for_principal(&persisted, &admin).expect("proj admin");
    let mut ws_proc = admin_proj.state.clone();
    ws_proc["processes"][0]["workspaceId"] = json!("ws-beta");
    assert!(matches!(
        merge_projected_write(&persisted, &ws_proc, &admin, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "processes"
    ));

    // 2. Re-vinculação de tarefa visível e contato visível a processo privado.
    let mut relink_task = proj.state.clone();
    relink_task["tasks"][0]["processId"] = json!("proc-priv-alice");
    assert!(matches!(
        merge_projected_write(&persisted, &relink_task, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
    ));

    let mut relink_ct = proj.state.clone();
    relink_ct["contacts"][0]["processId"] = json!("proc-priv-alice");
    assert!(matches!(
        merge_projected_write(&persisted, &relink_ct, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "contacts"
    ));

    // Contato visível para gestor amplo também não aceita novo linkId/entrada/contactId privado.
    let mut relink_ct_broad = admin_proj.state.clone();
    relink_ct_broad["contacts"][0]["linkId"] = json!("process:proc-priv-alice");
    assert!(matches!(
        merge_projected_write(&persisted, &relink_ct_broad, &admin, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "contacts"
    ));

    // 3. Novo cálculo com entrada.processId privado.
    let mut calc_attack = proj.state.clone();
    calc_attack["calculations"]
        .as_array_mut()
        .expect("calcs")
        .push(json!({
            "id": "calc-planted",
            "schemaVersion": 1,
            "tipo": "civel",
            "titulo": "Plantado",
            "entrada": { "processId": "proc-priv-alice" },
            "resultado": { "resumo": { "total": 1 } },
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &calc_attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "calculations"
    ));

    // 4. Injeção de sub-item privado/suprimido em processo sem sub-itens ocultos prévios e em processo novo.
    let mut sub_attack = proj.state.clone();
    sub_attack["processes"][0]["notes"] = json!([{
        "id": "note-sub-evil",
        "text": "Privada injetada",
        "scope": "private",
        "privateOwnerUserId": "u-alice"
    }]);
    assert!(matches!(
        merge_projected_write(&persisted, &sub_attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "processes.notes"
    ));

    let mut sub_sup_attack = proj.state.clone();
    sub_sup_attack["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-new-sub-evil",
            "number": cnj("0000911", "2024", "8", "21", "0001"),
            "scope": "office",
            "workspaceId": "ws-alpha",
            "movements": [{ "id": "mv-sup", "captureSuppressed": 1 }]
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &sub_sup_attack, &bob, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "processes.movements"
    ));

    // 5. officeImportRules com linkId apontando para processo ou contato privado.
    let fin = finance_user();
    let fin_proj = project_state_for_principal(&persisted, &fin).expect("proj fin");
    for bad_link in [
        "process:proc-priv-alice",
        "contact:ct-priv-alice",
        "contact:ct-only-priv",
    ] {
        let mut rule_attack = fin_proj.state.clone();
        rule_attack["officeImportRules"]
            .as_array_mut()
            .expect("rules")
            .push(json!({
                "id": "imp-bad",
                "pattern": "PRIVADO",
                "direction": "out",
                "linkId": bad_link,
                "scope": "office",
                "workspaceId": "ws-alpha"
            }));
        assert!(
            matches!(
                merge_projected_write(&persisted, &rule_attack, &fin, &policy),
                Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "officeImportRules"
            ),
            "deve recusar linkId {bad_link}"
        );
    }

    // 6. Exclusão/edição de termo oficial sem office.manage em modo Shadow.
    let bob_shadow = bob_associate().with_access_mode(AccessMode::Shadow);
    let shadow_proj = project_state_for_principal(&persisted, &bob_shadow).expect("proj shadow");
    assert!(by_id(&shadow_proj.state, "terms", "term-office").is_some());
    assert!(
        merge_projected_write(&persisted, &shadow_proj.state, &bob_shadow, &policy).is_ok(),
        "reenvio inalterado em shadow deve passar"
    );
    let mut wipe_terms = shadow_proj.state.clone();
    wipe_terms["terms"] = json!([]);
    assert!(matches!(
        merge_projected_write(&persisted, &wipe_terms, &bob_shadow, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "terms"
    ));
}

#[test]
fn regressao_b4_bloqueia_colisao_cnj_privado_e_criacao_por_estagiario() {
    let persisted = rich_synthetic_state();
    let policy = WriteMergePolicy::default();
    let priv_cnj = persisted["processes"][3]["number"]
        .as_str()
        .expect("cnj priv");
    let priv_digits: String = priv_cnj.chars().filter(char::is_ascii_digit).collect();

    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("proj bob");

    // Colisão formatada e somente dígitos com CNJ de processo privado oculto.
    for candidate in [priv_cnj, priv_digits.as_str()] {
        let mut hijack = proj.state.clone();
        hijack["processes"]
            .as_array_mut()
            .expect("procs")
            .push(json!({
                "id": "proc-hijack",
                "number": candidate,
                "client": "Tentativa Hijack",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }));
        assert!(
            matches!(
                merge_projected_write(&persisted, &hijack, &bob, &policy),
                Err(ProjectionError::HiddenRecordCollision { collection, .. }) if collection == "processes"
            ),
            "deve bloquear colisão de CNJ {candidate}"
        );
    }

    // Estagiário (sem processes.create) não pode criar novo processo.
    let est = intern();
    let est_proj = project_state_for_principal(&persisted, &est).expect("proj intern");
    let mut est_create = est_proj.state.clone();
    est_create["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-intern-new",
            "number": cnj("0000999", "2024", "8", "21", "0001"),
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &est_create, &est, &policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "processes"
    ));
}

#[test]
fn regressao_b5_access_grant_numerico_expirado_e_invalido_falham_fechado() {
    let mut state = rich_synthetic_state();
    state["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-grant-num-expired",
            "number": cnj("0000511", "2024", "8", "21", "0001"),
            "scope": "office",
            "workspaceId": "ws-alpha",
            "accessGrants": [{ "userId": "u-bob", "expiresAt": 1000 }]
        }));
    state["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-grant-bad-ms",
            "number": cnj("0000512", "2024", "8", "21", "0001"),
            "scope": "office",
            "workspaceId": "ws-alpha",
            "accessGrants": [{ "userId": "u-bob", "expiresAtMs": "invalido" }]
        }));
    state["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-grant-num-valid",
            "number": cnj("0000513", "2024", "8", "21", "0001"),
            "scope": "office",
            "workspaceId": "ws-alpha",
            "accessGrants": [{ "userId": "u-bob", "expiresAt": NOW_MS + 60_000 }]
        }));

    let proj = project_state_for_principal(&state, &bob_associate()).expect("proj bob");
    assert!(by_id(&proj.state, "processes", "proc-grant-num-expired").is_none());
    assert!(by_id(&proj.state, "processes", "proc-grant-bad-ms").is_none());
    assert!(by_id(&proj.state, "processes", "proc-grant-num-valid").is_some());
}

#[test]
fn regressao_b6_leitura_suprimido_cnj_truthy_multiref_contato_cross_ws_e_unknown() {
    let mut state = rich_synthetic_state();
    let cnj_sup = state["processes"][4]["number"]
        .as_str()
        .expect("cnj sup")
        .to_string();
    let cnj_priv = state["processes"][3]["number"]
        .as_str()
        .expect("cnj priv")
        .to_string();

    // (a) Cascata captureSuppressed por CNJ (sem processId) e contato só-suprimido.
    state["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "tarefa-sup-cnj",
        "title": "VAZA-SUP-CNJ",
        "process": cnj_sup,
        "scope": "office",
        "workspaceId": "ws-alpha"
    }));
    state["contacts"]
        .as_array_mut()
        .expect("contacts")
        .push(json!({
            "id": "ct-only-sup",
            "name": "CONTATO-SO-SUP",
            "relatedProcessNumbers": [cnj_sup],
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["officeExpenses"]
        .as_array_mut()
        .expect("exps")
        .push(json!({
            "id": "exp-sup-cnj",
            "description": "DESPESA-SUP-CNJ",
            "amount": 50,
            "status": "pago",
            "process": cnj_sup,
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));

    // (b) captureSuppressed truthy não booleano.
    state["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-sup-num1",
            "number": cnj("0000701", "2024", "8", "21", "0001"),
            "captureSuppressed": 1,
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-sup-str",
            "number": cnj("0000702", "2024", "8", "21", "0001"),
            "captureSuppressed": "true",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));

    // (c) Multi-referência e entrada.processId inexistente.
    state["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "tarefa-multiref",
        "title": "MULTIREF-PRIV",
        "ownerType": "process",
        "ownerId": "proc-office-bob",
        "processId": "proc-priv-alice",
        "process": cnj_priv,
        "scope": "office",
        "workspaceId": "ws-alpha"
    }));
    state["calculations"]
        .as_array_mut()
        .expect("calcs")
        .push(json!({
            "id": "calc-multiref",
            "schemaVersion": 1,
            "tipo": "civel",
            "titulo": "CALC-MULTIREF",
            "processId": "proc-office-bob",
            "entrada": { "processId": "proc-priv-alice" },
            "resultado": { "resumo": { "total": 10 } },
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["calculations"]
        .as_array_mut()
        .expect("calcs")
        .push(json!({
            "id": "calc-entrada-missing",
            "schemaVersion": 1,
            "tipo": "civel",
            "titulo": "CALC-ORFAO",
            "entrada": { "processId": "proc-inexistente" },
            "resultado": { "resumo": { "total": 10 } },
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));

    // (d) Documento via contato só-privado, officeImportRules.linkId privado e contactId privado.
    state["documents"]
        .as_array_mut()
        .expect("docs")
        .push(json!({
            "id": "doc-via-ct-only-priv",
            "title": "DOC-VIA-CT-PRIV",
            "ownerType": "contact",
            "ownerId": "ct-only-priv",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["officeImportRules"]
        .as_array_mut()
        .expect("rules")
        .push(json!({
            "id": "rule-priv-proc",
            "pattern": "REGRA-PRIV",
            "direction": "out",
            "linkId": "process:proc-priv-alice",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "tarefa-contact-priv",
        "title": "TASK-CT-PRIV",
        "contactId": "ct-priv-alice",
        "scope": "office",
        "workspaceId": "ws-alpha"
    }));

    // (e) Cross-workspace em cascata (mesmo com workspaceId local ws-alpha).
    state["documents"]
        .as_array_mut()
        .expect("docs")
        .push(json!({
            "id": "doc-cross-ws",
            "title": "DOC-CROSS-WS",
            "processId": "proc-other-ws",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["officeExpenses"]
        .as_array_mut()
        .expect("exps")
        .push(json!({
            "id": "exp-cross-ws",
            "description": "EXP-CROSS-WS",
            "amount": 10,
            "status": "pago",
            "processId": "proc-other-ws",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));

    // (f) Segredo dentro de insights e extensão extra de topo.
    state["insights"]["geminiApiKey"] = json!("sintetico-insights-key");
    state["documentTemplates"] = json!([{ "id": "tpl-1", "name": "Procuração Confidencial" }]);

    // Valida contra master_admin.
    let admin_proj = project_state_for_principal(&state, &master_admin()).expect("proj admin");
    assert!(by_id(&admin_proj.state, "tasks", "tarefa-sup-cnj").is_none());
    assert!(by_id(&admin_proj.state, "contacts", "ct-only-sup").is_none());
    assert!(by_id(&admin_proj.state, "officeExpenses", "exp-sup-cnj").is_none());
    assert!(by_id(&admin_proj.state, "processes", "proc-sup-num1").is_none());
    assert!(by_id(&admin_proj.state, "processes", "proc-sup-str").is_none());
    assert!(by_id(&admin_proj.state, "tasks", "tarefa-multiref").is_none());
    assert!(by_id(&admin_proj.state, "calculations", "calc-multiref").is_none());
    assert!(by_id(&admin_proj.state, "calculations", "calc-entrada-missing").is_none());
    assert!(by_id(&admin_proj.state, "documents", "doc-via-ct-only-priv").is_none());
    assert!(by_id(&admin_proj.state, "officeImportRules", "rule-priv-proc").is_none());
    assert!(by_id(&admin_proj.state, "tasks", "tarefa-contact-priv").is_none());
    assert!(by_id(&admin_proj.state, "documents", "doc-cross-ws").is_none());
    assert!(by_id(&admin_proj.state, "officeExpenses", "exp-cross-ws").is_none());
    assert!(admin_proj.state["insights"].get("geminiApiKey").is_none());

    // Valida contra PrincipalRole::Unknown (leitura e mutação de metadados).
    let unknown = PrincipalContext::from_role("u-unk", "unk", PrincipalRole::Unknown)
        .with_workspace("ws-alpha");
    let unk_proj = project_state_for_principal(&state, &unknown).expect("proj unk");
    assert_eq!(unk_proj.state["insights"], json!({}));
    assert!(unk_proj.state.get("documentTemplates").is_none());
    let mut unk_meta = unk_proj.state.clone();
    unk_meta["appVersion"] = json!("pwned-by-unknown");
    assert!(matches!(
        merge_projected_write(&state, &unk_meta, &unknown, &WriteMergePolicy::default()),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "appVersion"
    ));

    // Escrita com captureSuppressed truthy (1) também é recusada (B-6b).
    let bob_proj = project_state_for_principal(&state, &bob_associate()).expect("proj bob");
    let mut sup_num = bob_proj.state.clone();
    sup_num["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "tarefa-sup-num-write",
        "title": "Sup",
        "captureSuppressed": 1,
        "workspaceId": "ws-alpha"
    }));
    assert!(matches!(
        merge_projected_write(&state, &sup_num, &bob_associate(), &WriteMergePolicy::default()),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "tasks"
    ));
}

#[test]
fn regressao_b7_merge_audit_e_colisao_case_insensitive_e_process_id() {
    let mut persisted = rich_synthetic_state();
    persisted["processes"][3]["processId"] = json!("legacy-priv-alice-id");
    let bob = bob_associate();
    let proj = project_state_for_principal(&persisted, &bob).expect("proj bob");
    let policy = WriteMergePolicy::default();

    // Colisão case-insensitive com processo oculto.
    let mut case_col = proj.state.clone();
    case_col["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "PROC-PRIV-ALICE",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &case_col, &bob, &policy),
        Err(ProjectionError::HiddenRecordCollision { collection, .. }) if collection == "processes"
    ));

    // Colisão com processId legado oculto.
    let mut pid_col = proj.state.clone();
    pid_col["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "legacy-priv-alice-id",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    assert!(matches!(
        merge_projected_write(&persisted, &pid_col, &bob, &policy),
        Err(ProjectionError::HiddenRecordCollision { collection, .. }) if collection == "processes"
    ));

    // Secretaria não pode anexar em audit (nem sob default nem sob strict).
    let sec = secretary();
    let sec_proj = project_state_for_principal(&persisted, &sec).expect("proj sec");
    for pol in [WriteMergePolicy::default(), WriteMergePolicy::strict()] {
        let mut sec_audit = sec_proj.state.clone();
        sec_audit["audit"] =
            json!([{ "id": "aud-sec", "action": "Forjada", "workspaceId": "ws-alpha" }]);
        assert!(matches!(
            merge_projected_write(&persisted, &sec_audit, &sec, &pol),
            Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "audit"
        ));
    }

    // Bob não pode anexar em audit com ws alheio, processId privado ou geminiApiKey.
    for bad_entry in [
        json!({ "id": "aud-ws", "action": "ok", "workspaceId": "ws-beta" }),
        json!({ "id": "aud-priv", "action": "ok", "processId": "proc-priv-alice", "workspaceId": "ws-alpha" }),
        json!({ "id": "aud-sec-key", "action": "ok", "geminiApiKey": "sintetico", "workspaceId": "ws-alpha" }),
    ] {
        let mut bad_audit = proj.state.clone();
        bad_audit["audit"] = Value::Array(vec![bad_entry]);
        assert!(
            matches!(
                merge_projected_write(&persisted, &bad_audit, &bob, &policy),
                Err(ProjectionError::UnauthorizedMutation { .. })
            ),
            "audit malicioso deve ser recusado"
        );
    }
}

#[test]
fn regressao_i1_i2_i3_i4_oraculo_politica_admin_borda_leitura_e_segredos_eproc() {
    let mut state = rich_synthetic_state();
    // I-3: contato de outra equipe para finance, alias privado pendente, monitoredTermIds e chave eproc.
    let team_proc_number = state["processes"][1]["number"].clone();
    state["contacts"]
        .as_array_mut()
        .expect("contacts")
        .push(json!({
            "id": "ct-fin-other-team",
            "name": "Cliente Outra Equipe",
            "processId": "proc-office-team",
            "process": team_proc_number,
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["processes"][0]["intimations"] = json!([
        { "id": "nested-int-1", "title": "Intimação aninhada", "workspaceId": "ws-alpha" }
    ]);
    state["intimations"]
        .as_array_mut()
        .expect("pubs")
        .push(json!({
            "id": "pub-priv-dangling-alias",
            "mergedInto": "pub-inexistente",
            "scope": "private",
            "privateOwnerUserId": "u-alice",
            "workspaceId": "ws-alpha"
        }));
    state["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "tarefa-dangling-priv-alias",
        "title": "Vinculada a alias privado pendente",
        "publicationId": "pub-priv-dangling-alias",
        "scope": "office",
        "workspaceId": "ws-alpha",
        "assigneeUserId": "u-bob"
    }));
    state["tasks"].as_array_mut().expect("tasks").push(json!({
        "id": "tarefa-monitored-priv",
        "title": "Somente termo privado Alice",
        "monitoredTermIds": ["term-priv-alice"],
        "scope": "office",
        "workspaceId": "ws-alpha"
    }));
    state["processes"][0]["chaveAcesso"] = json!("sintetico-eproc-chave");

    let bob = bob_associate();
    let bob_proj = project_state_for_principal(&state, &bob).expect("proj bob");

    // I-1: palpite exato de feeAmount oculto (12000) também é recusado (zero oráculo!).
    let mut guess_proc = bob_proj.state.clone();
    guess_proc["processes"][0]["feeAmount"] = json!(12000);
    assert!(matches!(
        merge_projected_write(&state, &guess_proc, &bob, &WriteMergePolicy::default()),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "processes.feeAmount"
    ));
    let mut guess_cmh = bob_proj.state.clone();
    guess_cmh["contactMergeHistory"] = state["contactMergeHistory"].clone();
    assert!(matches!(
        merge_projected_write(&state, &guess_cmh, &bob, &WriteMergePolicy::default()),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "contactMergeHistory"
    ));
    let mut guess_mig = bob_proj.state.clone();
    guess_mig["migrationHistory"] = state["migrationHistory"].clone();
    assert!(matches!(
        merge_projected_write(&state, &guess_mig, &bob, &WriteMergePolicy::default()),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "migrationHistory"
    ));

    // I-2: operations com allow_admin_settings_write: false faz roundtrip inalterado sem erro.
    let ops = operations_user();
    let ops_proj = project_state_for_principal(&state, &ops).expect("proj ops");
    let no_admin_policy = WriteMergePolicy {
        allow_admin_settings_write: false,
        ..WriteMergePolicy::default()
    };
    assert!(merge_projected_write(&state, &ops_proj.state, &ops, &no_admin_policy).is_ok());
    let mut ops_mut = ops_proj.state.clone();
    ops_mut["settings"]["accessMode"] = json!("shadow");
    assert!(matches!(
        merge_projected_write(&state, &ops_mut, &ops, &no_admin_policy),
        Err(ProjectionError::UnauthorizedMutation { target, .. }) if target == "settings.accessMode"
    ));

    // I-3: finance não vê processId/process inacessíveis em contato; secretary não vê intimations aninhadas;
    // alias privado pendente e monitoredTermIds privado ficam ocultos.
    let fin_proj = project_state_for_principal(&state, &finance_user()).expect("proj fin");
    let fin_ct = by_id(&fin_proj.state, "contacts", "ct-fin-other-team").expect("ct fin");
    assert!(fin_ct.get("processId").is_none());
    assert!(fin_ct.get("process").is_none());
    let sec_proj = project_state_for_principal(&state, &secretary()).expect("proj sec");
    let sec_proc = by_id(&sec_proj.state, "processes", "proc-office-bob").expect("proc sec");
    assert_eq!(sec_proc["intimations"], json!([]));
    assert!(by_id(&bob_proj.state, "tasks", "tarefa-dangling-priv-alias").is_none());
    let admin_proj = project_state_for_principal(&state, &master_admin()).expect("proj admin");
    assert!(by_id(&admin_proj.state, "tasks", "tarefa-monitored-priv").is_none());

    // I-4: from_legacy_strict case-insensitive e remoção de chaveAcesso do eproc.
    assert_eq!(
        PrincipalRole::from_legacy_strict("ADMIN"),
        PrincipalRole::OfficeManager
    );
    assert_eq!(
        PrincipalRole::from_legacy_strict("MASTER_ADMIN"),
        PrincipalRole::OfficePrincipal
    );
    assert!(by_id(&admin_proj.state, "processes", "proc-office-bob")
        .expect("proc")
        .get("chaveAcesso")
        .is_none());
}

// ---------------------------------------------------------------------------
// Regressões dos achados de REV-CORE-PROJECTION-R2 (B-R2-1, B-R2-2, I-R2-1, I-R2-2, S-R2-1)
// ---------------------------------------------------------------------------

#[test]
fn regressao_r2_b_r2_1_bloqueia_colisao_cnj_outra_equipe_e_legado_case_insensitive() {
    let mut persisted = rich_synthetic_state();
    let cnj_other_team = persisted["processes"][1]["number"]
        .as_str()
        .expect("cnj equipe carol")
        .to_string();
    let cnj_other_team_digits: String = cnj_other_team
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    persisted["tasks"]
        .as_array_mut()
        .expect("tasks")
        .push(json!({
            "id": "tarefa-carol-cnj",
            "title": "SEGREDO-EQUIPE-CAROL",
            "process": cnj_other_team,
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    persisted["processes"]
        .as_array_mut()
        .expect("procs")
        .push(json!({
            "id": "proc-legado-carol",
            "number": "LEGADO-EQUIPE-CAROL",
            "scope": "office",
            "workspaceId": "ws-alpha",
            "responsibleUserIds": ["u-carol"],
            "assignedTeamIds": ["team-trabalhista"]
        }));

    let bob = bob_associate();
    let bob_proj = project_state_for_principal(&persisted, &bob).expect("proj bob");
    assert!(by_id(&bob_proj.state, "tasks", "tarefa-carol-cnj").is_none());

    let policy = WriteMergePolicy::default();
    // Tentativa de criar processo office com CNJ (formatado, só dígitos) ou legado (outra caixa) de outra equipe.
    for candidate in [
        cnj_other_team.as_str(),
        cnj_other_team_digits.as_str(),
        "legado-equipe-carol",
    ] {
        let mut hijack = bob_proj.state.clone();
        hijack["processes"]
            .as_array_mut()
            .expect("procs")
            .push(json!({
                "id": "proc-bob-hijack-office-cnj",
                "number": candidate,
                "scope": "office",
                "workspaceId": "ws-alpha"
            }));
        assert!(
            matches!(
                merge_projected_write(&persisted, &hijack, &bob, &policy),
                Err(ProjectionError::HiddenRecordCollision { collection, .. }) if collection == "processes"
            ),
            "deve bloquear colisão de processo de outra equipe para '{candidate}'"
        );
    }

    // Tentativa de renomear processo visível existente para CNJ de outra equipe também falha.
    let mut rename_hijack = bob_proj.state.clone();
    rename_hijack["processes"][0]["number"] = json!(cnj_other_team);
    assert!(matches!(
        merge_projected_write(&persisted, &rename_hijack, &bob, &policy),
        Err(ProjectionError::HiddenRecordCollision { collection, .. }) if collection == "processes"
    ));

    // Roundtrip benigno de Carol (dona da equipe trabalhista) continua passando.
    let carol = team_lawyer();
    let carol_proj = project_state_for_principal(&persisted, &carol).expect("proj carol");
    assert!(by_id(&carol_proj.state, "tasks", "tarefa-carol-cnj").is_some());
    assert!(merge_projected_write(&persisted, &carol_proj.state, &carol, &policy).is_ok());
}

#[test]
fn regressao_r2_b_r2_2_calculos_ocultos_preservam_metadados_apos_roundtrip() {
    let mut persisted = rich_synthetic_state();
    persisted["calculations"]
        .as_array_mut()
        .expect("calcs")
        .extend([
            json!({
                "id": "calc-term-priv",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo termo privado Alice",
                "entrada": {},
                "resultado": { "resumo": { "total": 100 } },
                "monitoredTermIds": ["term-priv-alice"],
                "scope": "office",
                "workspaceId": "ws-alpha"
            }),
            json!({
                "id": "calc-contact-priv",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo contato privado Alice",
                "entrada": {},
                "resultado": { "resumo": { "total": 200 } },
                "contactId": "ct-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }),
            json!({
                "id": "calc-client-contact-priv",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo clientContactId privado Alice",
                "entrada": {},
                "resultado": { "resumo": { "total": 300 } },
                "clientContactId": "ct-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }),
            json!({
                "id": "calc-linkid-priv",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo linkId privado Alice",
                "entrada": {},
                "resultado": { "resumo": { "total": 400 } },
                "linkId": "process:proc-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }),
            json!({
                "id": "calc-pub-priv",
                "schemaVersion": 1,
                "tipo": "civel",
                "titulo": "Cálculo publicação privada Alice",
                "entrada": {},
                "resultado": { "resumo": { "total": 500 } },
                "publicationId": "pub-priv-alice",
                "scope": "office",
                "workspaceId": "ws-alpha"
            }),
        ]);

    let hidden_calc_ids = [
        "calc-term-priv",
        "calc-contact-priv",
        "calc-client-contact-priv",
        "calc-linkid-priv",
        "calc-pub-priv",
    ];

    // Antes do roundtrip de Bob, nem master_admin nem finance veem esses cálculos.
    let admin_before =
        project_state_for_principal(&persisted, &master_admin()).expect("admin before");
    let fin_before = project_state_for_principal(&persisted, &finance_user()).expect("fin before");
    for cid in hidden_calc_ids {
        assert!(by_id(&admin_before.state, "calculations", cid).is_none());
        assert!(by_id(&fin_before.state, "calculations", cid).is_none());
    }

    // Roundtrip benigno de Bob.
    let bob = bob_associate();
    let bob_proj = project_state_for_principal(&persisted, &bob).expect("proj bob");
    let mut edited = bob_proj.state.clone();
    edited["tasks"][0]["title"] = json!("Edição benigna de Bob");
    let merged = merge_projected_write(&persisted, &edited, &bob, &WriteMergePolicy::default())
        .expect("roundtrip benigno de Bob deve passar");
    assert!(validate_state(&merged.state, Some(CURRENT_SCHEMA_VERSION)).is_ok());

    // Todos os campos determinantes de ocultação sobrevivem intactos no estado mesclado.
    assert_eq!(
        by_id(&merged.state, "calculations", "calc-term-priv").expect("term")["monitoredTermIds"],
        json!(["term-priv-alice"])
    );
    assert_eq!(
        by_id(&merged.state, "calculations", "calc-contact-priv").expect("ct")["contactId"],
        json!("ct-priv-alice")
    );
    assert_eq!(
        by_id(&merged.state, "calculations", "calc-client-contact-priv").expect("cct")
            ["clientContactId"],
        json!("ct-priv-alice")
    );
    assert_eq!(
        by_id(&merged.state, "calculations", "calc-linkid-priv").expect("link")["linkId"],
        json!("process:proc-priv-alice")
    );
    assert_eq!(
        by_id(&merged.state, "calculations", "calc-pub-priv").expect("pub")["publicationId"],
        json!("pub-priv-alice")
    );

    // Após o roundtrip de Bob, master_admin e finance continuam sem ver nenhum deles.
    let admin_after =
        project_state_for_principal(&merged.state, &master_admin()).expect("admin after");
    let fin_after = project_state_for_principal(&merged.state, &finance_user()).expect("fin after");
    for cid in hidden_calc_ids {
        assert!(by_id(&admin_after.state, "calculations", cid).is_none());
        assert!(by_id(&fin_after.state, "calculations", cid).is_none());
    }
}

#[test]
fn regressao_r2_i_r2_1_e_i_r2_2_contato_outra_equipe_e_publicacao_oculta() {
    let mut state = rich_synthetic_state();
    let team_proc_number = state["processes"][1]["number"].clone();
    state["contacts"].as_array_mut().expect("contacts").extend([
        json!({
            "id": "ct-fin-other-team",
            "name": "Cliente Outra Equipe",
            "processId": "proc-office-team",
            "process": team_proc_number,
            "scope": "office",
            "workspaceId": "ws-alpha"
        }),
        json!({
            "id": "ct-linked-priv-pub",
            "name": "Contato ligado a publicação privada",
            "publicationId": "pub-priv-alice",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }),
    ]);
    state["documents"]
        .as_array_mut()
        .expect("docs")
        .push(json!({
            "id": "doc-via-ct-priv-pub",
            "title": "Documento via contato ligado a publicação privada",
            "ownerType": "contact",
            "ownerId": "ct-linked-priv-pub",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    state["calculations"]
        .as_array_mut()
        .expect("calcs")
        .push(json!({
            "id": "calc-linked-priv-pub",
            "schemaVersion": 1,
            "tipo": "civel",
            "titulo": "Cálculo ligado a publicação privada",
            "entrada": { "intimationId": "pub-priv-alice" },
            "resultado": { "resumo": { "total": 99 } },
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));

    // I-R2-1: contato de outra equipe é oculto para Bob e não pode ser referenciado (nem oráculo).
    let bob = bob_associate();
    let bob_proj = project_state_for_principal(&state, &bob).expect("proj bob");
    assert!(by_id(&bob_proj.state, "contacts", "ct-fin-other-team").is_none());
    let policy = WriteMergePolicy::default();

    let mut link_hidden_ct = bob_proj.state.clone();
    link_hidden_ct["documents"]
        .as_array_mut()
        .expect("docs")
        .push(json!({
            "id": "doc-planted-carol-ct",
            "title": "Tentativa",
            "ownerType": "contact",
            "ownerId": "ct-fin-other-team",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    let mut link_missing_ct = bob_proj.state.clone();
    link_missing_ct["documents"]
        .as_array_mut()
        .expect("docs")
        .push(json!({
            "id": "doc-planted-missing-ct",
            "title": "Tentativa",
            "ownerType": "contact",
            "ownerId": "ct-does-not-exist",
            "scope": "office",
            "workspaceId": "ws-alpha"
        }));
    let err_hidden = merge_projected_write(&state, &link_hidden_ct, &bob, &policy)
        .expect_err("contato oculto de outra equipe deve falhar");
    let err_missing = merge_projected_write(&state, &link_missing_ct, &bob, &policy)
        .expect_err("contato inexistente deve falhar");
    assert!(matches!(
        err_hidden,
        ProjectionError::UnauthorizedMutation { ref target, .. } if target == "documents"
    ));
    assert!(matches!(
        err_missing,
        ProjectionError::UnauthorizedMutation { ref target, .. } if target == "documents"
    ));

    // I-R2-2: contatos e cálculos ligados a publicação oculta (inclusive via entrada)
    // e documentos ligados a esses contatos ficam ocultos até para master_admin.
    let admin_proj = project_state_for_principal(&state, &master_admin()).expect("proj admin");
    assert!(by_id(&admin_proj.state, "contacts", "ct-linked-priv-pub").is_none());
    assert!(by_id(&admin_proj.state, "documents", "doc-via-ct-priv-pub").is_none());
    assert!(by_id(&admin_proj.state, "calculations", "calc-linked-priv-pub").is_none());
}

#[test]
fn item_14_nested_finance_existente_valida_vinculos_e_workspace() {
    let persisted = json!({
        "schemaVersion": CURRENT_SCHEMA_VERSION,
        "dataVersion": CURRENT_SCHEMA_VERSION,
        "processes": [
            {
                "id": "p-own",
                "number": "0000101-11.2024.8.21.0001",
                "client": "Cliente Próprio",
                "scope": "office",
                "workspaceId": "ws-alpha",
                "expenses": [
                    { "id": "exp-1", "description": "Custas", "amount": 100, "scope": "office" }
                ]
            },
            {
                "id": "p-alice",
                "number": "0000201-22.2024.8.21.0001",
                "client": "Cliente Alheio",
                "scope": "private",
                "privateOwnerUserId": "u-alice",
                "workspaceId": "ws-alpha"
            },
            {
                "id": "p-beta",
                "number": "0000301-33.2024.8.21.0001",
                "client": "Cliente Outro",
                "scope": "office",
                "workspaceId": "ws-beta"
            }
        ]
    });
    let fin = PrincipalContext::with_permissions(
        "u-fin",
        "financeiro.teste",
        PrincipalRole::Associate,
        [
            "finance.write",
            "clients.read_all",
            "crm.read_all",
            "processes.read_all",
        ],
    )
    .with_workspace("ws-alpha")
    .with_now_ms(NOW_MS);

    let view = project_state_for_principal(&persisted, &fin)
        .expect("projeção")
        .state;
    let mut by_hidden = view.clone();
    by_hidden["processes"][0]["expenses"][0]["processId"] = json!("p-alice");
    let err = merge_projected_write(&persisted, &by_hidden, &fin, &WriteMergePolicy::default())
        .expect_err("vínculo com processo privado alheio deve ser recusado");
    assert!(err.to_string().contains("processo"), "{err}");

    let mut by_other_ws = view.clone();
    by_other_ws["processes"][0]["expenses"][0]["workspaceId"] = json!("ws-beta");
    let err = merge_projected_write(&persisted, &by_other_ws, &fin, &WriteMergePolicy::default())
        .expect_err("mover lançamento para outro workspace deve ser recusado");
    assert!(err.to_string().contains("workspace"), "{err}");

    let mut by_beta_proc = view;
    by_beta_proc["processes"][0]["expenses"][0]["processId"] = json!("p-beta");
    let err = merge_projected_write(
        &persisted,
        &by_beta_proc,
        &fin,
        &WriteMergePolicy::default(),
    )
    .expect_err("vínculo com processo de outro workspace deve ser recusado");
    assert!(err.to_string().contains("processo"), "{err}");
}
