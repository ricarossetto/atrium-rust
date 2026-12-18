//! Vínculo automático conservador entre contato-cliente e
//! processo/publicação (port de `lib/contacts/auto-link.mjs`).
//!
//! Contrato (`specs/relationship-crm.md`):
//! - só vincula quando a identidade é **exata** e o candidato é **único**:
//!   documento com os mesmos dígitos ou nome normalizado idêntico;
//! - homônimos, nome genérico ("SIGILO", "não informado", "Geral"), contato
//!   adverso e alvo já vinculado a outro contato nunca são sobrescritos —
//!   viram pendência de conferência;
//! - nunca cria contato, nunca troca o cliente de um alvo já preenchido por
//!   outro nome e nunca decide por semelhança;
//! - o plano é puro e [`apply_contact_auto_links`] aplica no estado oficial
//!   com auditoria sem PII e idempotente.

use crate::entities::{Contato, Processo, Publicacao};
use crate::privacy::is_private_scope;
use crate::state::AppState;
use crate::text::strip_accents_lowercase;
use serde_json::{Map, Value};

/// Tipo de alvo do vínculo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContactLinkKind {
    /// Processo judicial.
    Process,
    /// Publicação/intimação.
    Intimation,
}

impl ContactLinkKind {
    /// Nome JSON do tipo (`process`/`intimation`).
    pub fn as_str(&self) -> &'static str {
        match self {
            ContactLinkKind::Process => "process",
            ContactLinkKind::Intimation => "intimation",
        }
    }
}

/// Vínculo aplicável encontrado pelo plano.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactLink {
    /// Tipo do alvo.
    pub kind: ContactLinkKind,
    /// Identificador do alvo (id ou externalId).
    pub id: String,
    /// Contato candidato único.
    pub contact_id: String,
    /// Nome do contato.
    pub contact_name: String,
    /// Critério (`documento` ou `nome`).
    pub matched_by: &'static str,
    /// Nome do cliente exibido no alvo.
    pub client_name: String,
}

/// Pendência de conferência por homônimo/documento duplicado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactAmbiguity {
    /// Tipo do alvo.
    pub kind: ContactLinkKind,
    /// Identificador do alvo.
    pub id: String,
    /// Critério ambíguo.
    pub matched_by: &'static str,
    /// Contatos candidatos.
    pub candidates: Vec<String>,
}

/// Alvo descartado do vínculo com motivo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactSkipped {
    /// Tipo do alvo.
    pub kind: ContactLinkKind,
    /// Identificador do alvo.
    pub id: String,
    /// Motivo (`ja-vinculado`, `vinculo-externo`, `cliente-generico`,
    /// `sem-candidato-documento`, `djen-destinatario-nao-confirmado`,
    /// `sem-candidato`).
    pub reason: &'static str,
    /// Contato já vinculado, quando aplicável.
    pub contact_id: Option<String>,
}

/// Plano puro de vínculo de contatos.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactAutoLinkPlan {
    /// Vínculos aplicáveis.
    pub links: Vec<ContactLink>,
    /// Ambiguidades (pendência humana).
    pub ambiguous: Vec<ContactAmbiguity>,
    /// Alvos ignorados com motivo.
    pub skipped: Vec<ContactSkipped>,
}

/// Resultado da aplicação do plano no estado.
#[derive(Debug, Clone, PartialEq)]
pub struct ContactAutoLinkOutcome {
    /// Houve alteração efetiva.
    pub changed: bool,
    /// Quantidade de alvos vinculados.
    pub linked: usize,
    /// Entradas de auditoria (somente alvos não particulares).
    pub audit_entries: Vec<Value>,
    /// Quantidade de ambiguidades do plano.
    pub ambiguous: usize,
}

/// Normaliza nome de contato: sem acento, minúsculas e espaços colapsados
/// (preserva pontuação, como `normalizeContactName` do Senda).
pub fn normalize_contact_name(value: &str) -> String {
    strip_accents_lowercase(value)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extrai apenas os dígitos de um documento.
pub fn document_digits(value: &str) -> String {
    value.chars().filter(|c| c.is_ascii_digit()).collect()
}

const NON_CLIENT_ROLES: [&str; 7] = [
    "adverso",
    "adversa",
    "parte contraria",
    "testemunha",
    "terceiro",
    "outro",
    "",
];

/// Nome genérico/sigiloso nunca vira vínculo automático.
pub fn is_generic_client_name(value: &str) -> bool {
    let name = normalize_contact_name(value);
    if name.is_empty() {
        return true;
    }
    name.starts_with("sigilo")
        || name.starts_with("segredo")
        || name.contains("nao informad")
        || name.contains("sem cliente")
        || name.contains("parte desconhecida")
        || name.split_whitespace().any(|word| word == "geral")
        || name == "cliente"
}

/// Papel de contato que pode ser cliente (exclui parte adversa etc.).
pub fn is_client_role(role: &str) -> bool {
    let normalized = normalize_contact_name(role);
    if normalized.is_empty() {
        return true;
    }
    !NON_CLIENT_ROLES.contains(&normalized.as_str())
}

fn extra_str<'a>(record: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    record
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn scope_key(scope: Option<&str>, private_owner: Option<&str>, owner: Option<&str>) -> String {
    if is_private_scope(scope, private_owner, owner) {
        let owner = private_owner
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| owner.map(str::trim).filter(|s| !s.is_empty()))
            .unwrap_or("");
        format!("private:{owner}")
    } else {
        "office".to_string()
    }
}

fn is_djen_auto_link_target(kind: ContactLinkKind, reference: &str, source: &str) -> bool {
    if kind != ContactLinkKind::Intimation {
        return false;
    }
    let key = reference.trim().to_ascii_lowercase();
    key.starts_with("djen:")
        || key.starts_with("intimation:djen:")
        || source.trim().eq_ignore_ascii_case("djen")
}

fn contact_scope_key(contact: &Contato) -> String {
    scope_key(
        contact.scope.as_deref(),
        contact.private_owner_user_id.as_deref(),
        contact.owner_user_id.as_deref(),
    )
}

fn process_scope_key(process: &Processo) -> String {
    scope_key(
        process.scope.as_deref(),
        process.private_owner_user_id.as_deref(),
        process.owner_user_id.as_deref(),
    )
}

fn publication_scope_key(publication: &Publicacao) -> String {
    scope_key(
        publication.scope.as_deref(),
        publication.private_owner_user_id.as_deref(),
        publication.owner_user_id.as_deref(),
    )
}

fn contact_document(contact: &Contato) -> String {
    let raw = [
        extra_str(&contact.extra, "document"),
        extra_str(&contact.extra, "cpf"),
        extra_str(&contact.extra, "cnpj"),
    ]
    .into_iter()
    .flatten()
    .next()
    .unwrap_or("");
    document_digits(raw)
}

fn contact_display_name(contact: &Contato) -> String {
    let name = if !contact.name.trim().is_empty() {
        contact.name.trim()
    } else {
        extra_str(&contact.extra, "displayName").unwrap_or("")
    };
    name.to_string()
}

fn contact_role(contact: &Contato) -> String {
    if !contact.contact_type.trim().is_empty() {
        return contact.contact_type.clone();
    }
    extra_str(&contact.extra, "contactRole")
        .or_else(|| extra_str(&contact.extra, "role"))
        .unwrap_or("")
        .to_string()
}

fn merged_or_suppressed_extra(extra: &Map<String, Value>, suppressed: bool) -> bool {
    suppressed || extra_str(extra, "mergedInto").is_some()
}

fn push_skipped(
    skipped: &mut Vec<ContactSkipped>,
    kind: ContactLinkKind,
    id: &str,
    reason: &'static str,
    contact_id: Option<String>,
) {
    skipped.push(ContactSkipped {
        kind,
        id: id.to_string(),
        reason,
        contact_id,
    });
}

/// Planeja vínculos automáticos conservadores sem alterar as entradas.
pub fn plan_contact_auto_links(
    contacts: &[Contato],
    processes: &[Processo],
    intimations: &[Publicacao],
) -> ContactAutoLinkPlan {
    let mut plan = ContactAutoLinkPlan::default();
    let mut contact_by_id: std::collections::HashMap<String, &Contato> =
        std::collections::HashMap::new();
    let mut by_document: std::collections::HashMap<String, Vec<&Contato>> =
        std::collections::HashMap::new();
    let mut by_name: std::collections::HashMap<String, Vec<&Contato>> =
        std::collections::HashMap::new();

    for contact in contacts {
        let id = contact.id.trim();
        if id.is_empty() || merged_or_suppressed_extra(&contact.extra, contact.capture_suppressed) {
            continue;
        }
        contact_by_id.entry(id.to_string()).or_insert(contact);
        if !is_client_role(&contact_role(contact)) {
            continue;
        }
        let display = contact_display_name(contact);
        let name = normalize_contact_name(&display);
        if name.is_empty() || is_generic_client_name(&display) {
            continue;
        }
        let scope = contact_scope_key(contact);
        let document = contact_document(contact);
        if document.len() >= 11 {
            by_document
                .entry(format!("{scope}|{document}"))
                .or_default()
                .push(contact);
        }
        by_name
            .entry(format!("{scope}|{name}"))
            .or_default()
            .push(contact);
    }

    enum Target<'a> {
        Process(&'a Processo),
        Intimation(&'a Publicacao),
    }
    let mut targets: Vec<Target<'_>> = Vec::new();
    for process in processes {
        targets.push(Target::Process(process));
    }
    for publication in intimations {
        targets.push(Target::Intimation(publication));
    }

    for target in targets {
        let (
            kind,
            reference,
            scope,
            client_name,
            current_contact_id,
            document,
            suppressed,
            merged,
            source,
        ) = match target {
            Target::Process(process) => {
                let reference = if !process.id.trim().is_empty() {
                    process.id.trim().to_string()
                } else {
                    process.number.trim().to_string()
                };
                let document_raw = [
                    extra_str(&process.extra, "clientDocument"),
                    extra_str(&process.extra, "contactDocument"),
                ]
                .into_iter()
                .flatten()
                .next()
                .unwrap_or("");
                (
                    ContactLinkKind::Process,
                    reference,
                    process_scope_key(process),
                    process.client.trim().to_string(),
                    process
                        .contact_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    document_digits(document_raw),
                    process.capture_suppressed,
                    merged_or_suppressed_extra(&process.extra, false),
                    String::new(),
                )
            }
            Target::Intimation(publication) => {
                let reference = if !publication.id.trim().is_empty() {
                    publication.id.trim().to_string()
                } else {
                    publication.external_id.trim().to_string()
                };
                let document_raw = [
                    extra_str(&publication.extra, "clientDocument"),
                    extra_str(&publication.extra, "contactDocument"),
                ]
                .into_iter()
                .flatten()
                .next()
                .unwrap_or("");
                let client = if !publication.client.trim().is_empty() {
                    publication.client.trim().to_string()
                } else {
                    extra_str(&publication.extra, "clientName")
                        .unwrap_or("")
                        .to_string()
                };
                (
                    ContactLinkKind::Intimation,
                    reference,
                    publication_scope_key(publication),
                    client,
                    publication
                        .contact_id
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string),
                    document_digits(document_raw),
                    publication.capture_suppressed,
                    publication.is_alias(),
                    if !publication.source.trim().is_empty() {
                        publication.source.clone()
                    } else {
                        publication.pub_type.clone()
                    },
                )
            }
        };
        if merged || suppressed || reference.is_empty() {
            continue;
        }
        if let Some(existing) = &current_contact_id {
            if contact_by_id.contains_key(existing) {
                push_skipped(
                    &mut plan.skipped,
                    kind,
                    &reference,
                    "ja-vinculado",
                    Some(existing.clone()),
                );
            } else {
                push_skipped(&mut plan.skipped, kind, &reference, "vinculo-externo", None);
            }
            continue;
        }
        let normalized_name = normalize_contact_name(&client_name);
        let generic_name = is_generic_client_name(&client_name);
        if document.is_empty() && generic_name {
            push_skipped(
                &mut plan.skipped,
                kind,
                &reference,
                "cliente-generico",
                None,
            );
            continue;
        }
        if !document.is_empty() {
            let matches = by_document
                .get(&format!("{scope}|{document}"))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            if matches.len() == 1 {
                let contact = matches[0];
                plan.links.push(ContactLink {
                    kind,
                    id: reference,
                    contact_id: contact.id.trim().to_string(),
                    contact_name: contact_display_name(contact),
                    matched_by: "documento",
                    client_name: client_name.clone(),
                });
            } else if matches.len() > 1 {
                plan.ambiguous.push(ContactAmbiguity {
                    kind,
                    id: reference,
                    matched_by: "documento",
                    candidates: matches.iter().map(|c| c.id.trim().to_string()).collect(),
                });
            } else {
                push_skipped(
                    &mut plan.skipped,
                    kind,
                    &reference,
                    "sem-candidato-documento",
                    None,
                );
            }
            continue;
        }
        if is_djen_auto_link_target(kind, &reference, &source) {
            push_skipped(
                &mut plan.skipped,
                kind,
                &reference,
                "djen-destinatario-nao-confirmado",
                None,
            );
            continue;
        }
        let matches = if generic_name || normalized_name.is_empty() {
            &[][..]
        } else {
            by_name
                .get(&format!("{scope}|{normalized_name}"))
                .map(Vec::as_slice)
                .unwrap_or(&[])
        };
        if matches.len() == 1 {
            let contact = matches[0];
            plan.links.push(ContactLink {
                kind,
                id: reference,
                contact_id: contact.id.trim().to_string(),
                contact_name: contact_display_name(contact),
                matched_by: "nome",
                client_name: client_name.clone(),
            });
        } else if matches.len() > 1 {
            plan.ambiguous.push(ContactAmbiguity {
                kind,
                id: reference,
                matched_by: "nome",
                candidates: matches.iter().map(|c| c.id.trim().to_string()).collect(),
            });
        } else {
            push_skipped(&mut plan.skipped, kind, &reference, "sem-candidato", None);
        }
    }
    plan
}

fn audit_entry(
    now_iso: &str,
    linked: usize,
    link: &ContactLink,
    contact_name: &str,
    actor: &str,
) -> Value {
    let kind = link.kind;
    let id = link.id.as_str();
    let contact_id = link.contact_id.as_str();
    let matched_by = link.matched_by;
    let mut entry = Map::new();
    entry.insert(
        "id".into(),
        Value::String(format!(
            "aud-vinculo-{}-{linked}",
            now_iso.chars().take(10).collect::<String>()
        )),
    );
    entry.insert("at".into(), Value::String(now_iso.to_string()));
    entry.insert(
        "action".into(),
        Value::String("Vínculo automático de cliente".into()),
    );
    entry.insert(
        "detail".into(),
        Value::String(
            format!(
                "{} {} · {} (correspondência exata de {})",
                if kind == ContactLinkKind::Process {
                    "Processo"
                } else {
                    "Publicação"
                },
                id,
                if contact_name.is_empty() {
                    contact_id
                } else {
                    contact_name
                },
                matched_by
            )
            .chars()
            .take(500)
            .collect::<String>(),
        ),
    );
    entry.insert(
        "actor".into(),
        Value::String(actor.chars().take(100).collect::<String>()),
    );
    Value::Object(entry)
}

/// Aplica o plano no estado oficial: preenche `contactId` e o cliente
/// vazio, preserva divergências e alvos já vinculados, registra auditoria
/// apenas de alvos não particulares e é idempotente. Nunca cria contato.
pub fn apply_contact_auto_links(
    state: &mut AppState,
    plan: &ContactAutoLinkPlan,
    actor: &str,
    now_iso: &str,
    max_audit: usize,
) -> ContactAutoLinkOutcome {
    let actor = if actor.trim().is_empty() {
        "Sincronização".to_string()
    } else {
        actor.trim().to_string()
    };
    let contacts: std::collections::HashMap<String, Contato> = state
        .contacts
        .iter()
        .filter(|contact| !contact.id.trim().is_empty())
        .map(|contact| (contact.id.trim().to_string(), contact.clone()))
        .collect();
    let mut linked = 0usize;
    let mut audit_entries: Vec<Value> = Vec::new();

    for link in &plan.links {
        let Some(contact) = contacts.get(&link.contact_id) else {
            continue;
        };
        let contact_name = contact_display_name(contact);
        match link.kind {
            ContactLinkKind::Process => {
                let Some(record) = state
                    .processes
                    .iter_mut()
                    .find(|item| item.id.trim() == link.id || item.number.trim() == link.id)
                else {
                    continue;
                };
                if record
                    .contact_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    continue;
                }
                let current_client = record.client.trim().to_string();
                if !current_client.is_empty()
                    && normalize_contact_name(&current_client)
                        != normalize_contact_name(&contact_name)
                {
                    continue;
                }
                record.contact_id = Some(link.contact_id.clone());
                if current_client.is_empty() && !contact_name.is_empty() {
                    record.client = contact_name.clone();
                }
                record
                    .extra
                    .insert("autoLinkedAt".into(), Value::String(now_iso.to_string()));
                record.extra.insert(
                    "autoLinkedBy".into(),
                    Value::String(format!("correspondência exata ({})", link.matched_by)),
                );
                record
                    .extra
                    .insert("updatedAt".into(), Value::String(now_iso.to_string()));
                linked += 1;
                let private = is_private_scope(
                    record.scope.as_deref(),
                    record.private_owner_user_id.as_deref(),
                    record.owner_user_id.as_deref(),
                ) || is_private_scope(
                    contact.scope.as_deref(),
                    contact.private_owner_user_id.as_deref(),
                    contact.owner_user_id.as_deref(),
                );
                if !private && audit_entries.len() < max_audit {
                    audit_entries.push(audit_entry(now_iso, linked, link, &contact_name, &actor));
                }
            }
            ContactLinkKind::Intimation => {
                let Some(record) = state
                    .intimations
                    .iter_mut()
                    .find(|item| item.id.trim() == link.id || item.external_id.trim() == link.id)
                else {
                    continue;
                };
                if record
                    .contact_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    continue;
                }
                let current_client = record.client.trim().to_string();
                if !current_client.is_empty()
                    && normalize_contact_name(&current_client)
                        != normalize_contact_name(&contact_name)
                {
                    continue;
                }
                record.contact_id = Some(link.contact_id.clone());
                if current_client.is_empty() && !contact_name.is_empty() {
                    record.client = contact_name.clone();
                    record
                        .extra
                        .insert("clientName".into(), Value::String(contact_name.clone()));
                }
                record
                    .extra
                    .insert("autoLinkedAt".into(), Value::String(now_iso.to_string()));
                record.extra.insert(
                    "autoLinkedBy".into(),
                    Value::String(format!("correspondência exata ({})", link.matched_by)),
                );
                record.updated_at = Some(now_iso.to_string());
                linked += 1;
                let private = is_private_scope(
                    record.scope.as_deref(),
                    record.private_owner_user_id.as_deref(),
                    record.owner_user_id.as_deref(),
                ) || is_private_scope(
                    contact.scope.as_deref(),
                    contact.private_owner_user_id.as_deref(),
                    contact.owner_user_id.as_deref(),
                );
                if !private && audit_entries.len() < max_audit {
                    audit_entries.push(audit_entry(now_iso, linked, link, &contact_name, &actor));
                }
            }
        }
    }
    if audit_entries.is_empty() {
        ContactAutoLinkOutcome {
            changed: linked > 0,
            linked,
            audit_entries,
            ambiguous: plan.ambiguous.len(),
        }
    } else {
        let mut audit = audit_entries.clone();
        audit.extend(state.audit.clone());
        audit.truncate(1000);
        state.audit = audit;
        ContactAutoLinkOutcome {
            changed: true,
            linked,
            audit_entries,
            ambiguous: plan.ambiguous.len(),
        }
    }
}
